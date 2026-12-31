/**
 * `chaperone ui` listening on a real socket: in this process over a store in memory, and as
 * the compiled binary in front of a real database and a real gateway.
 */
import { spawn, spawnSync } from "node:child_process";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { approverTokenHash } from "../../../src/approval/index.js";
import { main } from "../../../src/cli/main.js";
import { LISTEN_FAILED_TEXT, NO_TLS_WARNING_TEXT } from "../../../src/cli/ui.js";
import { createMemoryStore, createPostgresStore } from "../../../src/store/index.js";
import type { NewApproval, Store } from "../../../src/store/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";
import { CONFIG_TEXT, fakeProcess, NOW, workspace } from "../../unit/cli/support.js";
import type { FakeProcess } from "../../unit/cli/support.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ADDRESS = /^chaperone: the approval interface is at (http:\/\/[^/\s]+)\/$/m;

const files = workspace();
const scratch = mkdtempSync(join(tmpdir(), "ui-test-"));

afterAll(() => {
  files.remove();
  rmSync(scratch, { recursive: true, force: true });
});

/** Token `n`: what 32 bytes of that value give. */
function token(n: number): string {
  return Buffer.alloc(32, n).toString("base64url");
}

function approvalId(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function pending(n: number, createdAt: Date, changes: Partial<NewApproval> = {}): NewApproval {
  return {
    id: approvalId(n),
    createdAt,
    ttlSeconds: 900,
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from t" },
    ruleId: "writes-need-approval",
    policyHash: "a".repeat(64),
    reason: "Data modification requires sign-off.",
    ...changes,
  };
}

/** What a browser keeps between requests: the session cookie. */
interface Browser {
  readonly get: (path: string) => Promise<Response>;
  readonly post: (path: string, body?: unknown) => Promise<Response>;
  readonly signIn: (tokenText: string) => Promise<Response>;
}

function browser(base: string): Browser {
  let cookie: string | undefined;
  const headers = (): Record<string, string> => (cookie === undefined ? {} : { cookie });
  const post: Browser["post"] = (path, body) =>
    fetch(`${base}${path}`, {
      method: "POST",
      redirect: "manual",
      headers: { ...headers(), "content-type": "application/json" },
      body: JSON.stringify(body ?? {}),
    });
  return {
    get: (path) => fetch(`${base}${path}`, { redirect: "manual", headers: headers() }),
    post,
    signIn: async (tokenText) => {
      const response = await post("/api/login", { token: tokenText });
      const [set] = response.headers.getSetCookie();
      cookie = set?.split(";")[0];
      return response;
    },
  };
}

describe("chaperone ui in this process, over a store in memory", () => {
  const POSTGRES_CONFIG = CONFIG_TEXT.replace(
    "driver: memory",
    "driver: postgres\n  url: postgres://gateway:hunter2@db.internal:5432/audit",
  );

  interface Running {
    readonly process: FakeProcess;
    readonly store: Store;
    /** Resolves with the exit code once the command is over. */
    readonly done: Promise<number>;
    /** Address of the server, without a trailing slash. */
    readonly base: string;
    /** How many times the command closed the store. */
    readonly closes: () => number;
  }

  const running: Running[] = [];

  async function start(args: readonly string[] = [], sweepIntervalMs?: number): Promise<Running> {
    const memory = createMemoryStore({ now: () => new Date(NOW) });
    await memory.addApprover("maria", approverTokenHash(token(1)));
    let closes = 0;
    const process = fakeProcess({
      openStore: () => ({
        ...memory,
        // The store outlives the command, so that the test can look at it afterwards.
        close: () => {
          closes += 1;
          return Promise.resolve();
        },
      }),
      osUser: () => "ops",
    });
    const done = main(["ui", "--port", "0", "--config", files.config(POSTGRES_CONFIG), ...args], {
      ...process.deps,
      ...(sweepIntervalMs === undefined ? {} : { sweepIntervalMs }),
    });
    // A command that ends before it listens fails the test at once instead of leaving it waiting.
    let ended: number | undefined;
    void done.then((code) => {
      ended = code;
    });
    let base = "";
    await until(() => {
      base = ADDRESS.exec(process.stdout())?.[1] ?? "";
      if (base === "" && ended !== undefined) {
        throw new Error(`chaperone ui ended with ${String(ended)}: ${process.stderr()}`);
      }
      return Promise.resolve(base !== "");
    });
    const result = { process, store: memory, done, base, closes: () => closes };
    running.push(result);
    return result;
  }

  afterEach(async () => {
    for (const { process, done } of running.splice(0)) {
      process.signal("SIGTERM");
      await done;
    }
  });

  it("UI-40: listens on 127.0.0.1 unless told otherwise, says where, and serves until it is stopped", async () => {
    const { process, done, base, closes } = await start();
    expect(base).toMatch(/^http:\/\/127\.0\.0\.1:[0-9]+$/);
    expect(process.stderr()).not.toContain("WARNING");
    const port = Number(new URL(base).port);
    expect(process.logs()).toEqual([
      expect.objectContaining({
        level: "info",
        component: "ui",
        host: "127.0.0.1",
        port,
        msg: "listening",
      }),
    ]);
    expect(process.handlers()).toBe(4);

    const health = await fetch(`${base}/healthz`);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ status: "ok" });
    const home = await fetch(`${base}/`, { redirect: "manual" });
    expect(home.status).toBe(302);
    expect(home.headers.get("location")).toBe("/login");

    process.signal("SIGTERM");
    expect(await done).toBe(0);
    expect(closes()).toBe(1);
    expect(process.handlers()).toBe(0);
    expect(process.logs().at(-1)).toMatchObject({ msg: "stopping" });
    await expect(fetch(`${base}/healthz`)).rejects.toThrow();
  });

  it("reads the system clock and names itself when nothing replaces them", async () => {
    const memory = createMemoryStore();
    const process = fakeProcess({ openStore: () => memory });
    // The deps without the clock and the id the other tests fix.
    const { now, instanceId, ...deps } = process.deps;
    expect([typeof now, typeof instanceId]).toEqual(["function", "function"]);
    const done = main(["ui", "--port", "0", "--config", files.config(POSTGRES_CONFIG)], deps);
    await until(() => Promise.resolve(ADDRESS.test(process.stdout())));
    const [record] = process.logs();
    expect(record?.["instance"]).toMatch(UUID);
    expect(record?.["time"]).not.toBe(NOW);
    process.signal("SIGTERM");
    expect(await done).toBe(0);
  });

  it.each(["SIGINT", "SIGHUP"] as const)("stops on %s with exit code 0", async (signal) => {
    const { process, done } = await start();
    process.signal(signal);
    expect(await done).toBe(0);
  });

  it("an approver signs in, decides and signs out over HTTP", async () => {
    const { store, base } = await start();
    await store.createApproval(pending(1, new Date(NOW - 60_000)));
    const maria = browser(base);
    expect((await maria.signIn("not a token")).status).toBe(401);
    const signedIn = await maria.signIn(token(1));
    expect(signedIn.status).toBe(200);
    expect(signedIn.headers.getSetCookie()).toEqual([
      expect.stringMatching(
        /^chaperone_session=[A-Za-z0-9_-]{43}; Max-Age=28800; Path=\/; HttpOnly; SameSite=Strict$/,
      ),
    ]);
    const page = await maria.get(`/approvals/${approvalId(1)}`);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("<dt>Status</dt><dd>pending</dd>");
    const decided = await maria.post(`/api/approvals/${approvalId(1)}/approve`, { note: "ok" });
    expect(decided.status).toBe(200);
    expect(await store.getApproval(approvalId(1))).toMatchObject({
      status: "approved",
      decidedBy: "maria",
      decisionNote: "ok",
      // The grant of the default configuration: five minutes.
      grantExpiresAt: new Date(NOW + 300_000),
    });
    expect(await store.listAudit({})).toEqual([
      expect.objectContaining({
        eventType: "approval_decision",
        decision: "approval_granted",
        decidedBy: "maria",
        osUser: "ops",
        ts: new Date(NOW),
      }),
    ]);
    expect((await maria.post("/api/logout")).status).toBe(200);
    expect((await maria.get("/api/approvals")).status).toBe(401);
  });

  it("warns on stderr when it is told to listen beyond this machine, and listens there", async () => {
    const { process, base } = await start(["--host", "0.0.0.0", "--i-understand-no-tls"]);
    expect(process.stderr().startsWith(NO_TLS_WARNING_TEXT)).toBe(true);
    expect(process.logs()[0]).toMatchObject({ host: "0.0.0.0", msg: "listening" });
    const health = await fetch(`http://127.0.0.1:${new URL(base).port}/healthz`);
    expect(health.status).toBe(200);
  });

  it("does not warn about an address of this machine, with or without the flag", async () => {
    const { process, base } = await start(["--host", "127.0.0.1", "--i-understand-no-tls"]);
    expect(base).toMatch(/^http:\/\/127\.0\.0\.1:[0-9]+$/);
    expect(process.stderr()).not.toContain("WARNING");
  });

  it("exits with 1 when it cannot listen, and closes the store", async () => {
    const taken = createServer();
    await new Promise<void>((done) => taken.listen(0, "127.0.0.1", done));
    try {
      const { port } = taken.address() as AddressInfo;
      let closes = 0;
      const memory = createMemoryStore();
      const process = fakeProcess({
        openStore: () => ({
          ...memory,
          close: () => {
            closes += 1;
            return memory.close();
          },
        }),
      });
      const code = await main(
        ["ui", "--port", String(port), "--config", files.config(POSTGRES_CONFIG)],
        process.deps,
      );
      expect(code).toBe(1);
      expect(process.stdout()).toBe("");
      expect(process.stderr()).toBe(LISTEN_FAILED_TEXT);
      expect(closes).toBe(1);
      expect(process.handlers()).toBe(0);
    } finally {
      await new Promise((done) => taken.close(done));
    }
  });

  it("stops with exit code 1 on an error nobody handled, and logs its kind only", async () => {
    const { process, done, base } = await start();
    process.fatal(new TypeError("cannot reach postgres://gateway:hunter2@db.internal/audit"));
    expect(await done).toBe(1);
    expect(process.logs().slice(1)).toEqual([
      expect.objectContaining({
        level: "error",
        error: "TypeError",
        msg: "an error nobody handled: the interface stops",
      }),
      expect.objectContaining({ msg: "stopping" }),
    ]);
    expect(process.stderr()).not.toContain("hunter2");
    await expect(fetch(`${base}/healthz`)).rejects.toThrow();
    const other = await start();
    other.process.fatal("not an error");
    expect(await other.done).toBe(1);
    expect(other.process.logs()[1]).toMatchObject({ error: "string" });
  });

  it("UI-45: records approvals that ran out as expired when it starts, and again and again after that", async () => {
    const { store } = await start([], 5);
    // Whatever was due when the server started is recorded by the first sweep; this one comes later.
    await store.createApproval(pending(1, new Date(NOW - 120_000), { ttlSeconds: 60 }));
    await store.createApproval(pending(2, new Date(NOW - 120_000)));
    await until(async () => (await store.getApproval(approvalId(1)))?.status === "expired");
    expect((await store.getApproval(approvalId(2)))?.status).toBe("pending");
  });

  it("keeps serving when nobody reads what it prints", async () => {
    const { process, base } = await start();
    process.stdoutStream.destroy(new Error("EPIPE"));
    process.stderrStream.destroy(new Error("EPIPE"));
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
    expect(process.exits).toEqual([]);
  });
});

/** The gateway's configuration and the approvers' is the same file but for the upstream. */
const POLICY = `version: 1
default: deny
rules:
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: Writes are <b>reviewed</b>.
      wait_seconds: 30
`;

describe.skipIf(DATABASE === undefined)("chaperone ui, the compiled binary", () => {
  type Message = Record<string, unknown>;
  const ECHO: FakeUpstreamScript = { rules: [{ method: "tools/call", do: [{ type: "echo" }] }] };

  let schema: TestSchema;
  let store: Store;
  let directory: string;
  let config: string;
  const harnesses: Harness[] = [];
  const children: ChildProcessWithoutNullStreams[] = [];

  function environment(): NodeJS.ProcessEnv {
    return Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
    );
  }

  /** Registers an approver with the command an administrator uses; resolves with the token it printed. */
  function register(name: string): string {
    const result = spawnSync(process.execPath, [BIN, "approver", "add", name, "--config", config], {
      encoding: "utf8",
      timeout: 30_000,
      input: "",
      env: environment(),
    });
    expect(result.status).toBe(0);
    return /^token: (.+)$/m.exec(result.stdout)?.[1] ?? "";
  }

  interface Ui {
    readonly child: ChildProcessWithoutNullStreams;
    readonly base: string;
    stderr(): string;
    /** Resolves with the exit code once the process is over. */
    readonly exited: Promise<number | null>;
  }

  async function startUi(args: readonly string[] = ["--port", "0"]): Promise<Ui> {
    const child = spawn(process.execPath, [BIN, "ui", ...args, "--config", config], {
      env: environment(),
    });
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    const exited = new Promise<number | null>((done) => {
      child.on("close", (code) => {
        done(code);
      });
    });
    let base = "";
    await until(() => {
      base = ADDRESS.exec(stdout)?.[1] ?? "";
      if (base === "" && child.exitCode !== null) {
        throw new Error(`chaperone ui exited with ${String(child.exitCode)}: ${stderr}`);
      }
      return Promise.resolve(base !== "");
    });
    return { child, base, stderr: () => stderr, exited };
  }

  async function gateway(): Promise<{ harness: Harness; received: () => string[] }> {
    const recordFile = join(directory, "received.jsonl");
    const fake = fakeUpstreamCommand({ ...ECHO, recordFile });
    const file = join(directory, "gateway.config.yaml");
    writeFileSync(
      file,
      JSON.stringify({
        version: 1,
        upstream: { name: "demo", command: fake.command, args: fake.args, env: fake.env },
        policy: { path: "policy.yaml", watch: false },
        actor: { id: "alice" },
        store: { driver: "postgres", url: schema.url },
        logging: { level: "error" },
      }),
    );
    const harness = await startHarness({
      kind: "binary",
      command: process.execPath,
      args: [BIN, "run", "--config", file],
      env: environment(),
    });
    harnesses.push(harness);
    return {
      harness,
      received: () =>
        existsSync(recordFile)
          ? readFileSync(recordFile, "utf8")
              .split("\n")
              .filter((line) => line !== "")
              .map((line) =>
                Buffer.from((JSON.parse(line) as { line: string }).line, "base64").toString(),
              )
          : [],
    };
  }

  function call(id: number, args: unknown): Message {
    return {
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name: "write_file", arguments: args },
    };
  }

  /** The id of the one approval that is pending, as the API lists it. */
  async function pendingId(approver: Browser): Promise<string> {
    let id = "";
    await until(async () => {
      const response = await approver.get("/api/approvals?status=pending");
      const { approvals } = (await response.json()) as { approvals: { id: string }[] };
      id = approvals[0]?.id ?? "";
      return UUID.test(id);
    });
    return id;
  }

  beforeAll(() => {
    if (!existsSync(BIN)) {
      throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
    }
  });

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
    store = createPostgresStore({ url: schema.url, maxConnections: 2 });
    await store.migrate();
    directory = mkdtempSync(join(scratch, "case-"));
    config = join(directory, "chaperone.config.yaml");
    writeFileSync(
      config,
      JSON.stringify({
        version: 1,
        upstream: { name: "demo", command: process.execPath },
        policy: { path: "policy.yaml" },
        actor: { id: "alice" },
        store: { driver: "postgres", url: schema.url },
        approval: { grant_ttl_seconds: 120 },
      }),
    );
    writeFileSync(join(directory, "policy.yaml"), POLICY);
  });

  afterEach(async () => {
    for (const harness of harnesses.splice(0)) {
      await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
    }
    for (const child of children.splice(0)) {
      if (child.exitCode === null && child.signalCode === null) {
        const gone = new Promise((done) => child.once("close", done));
        child.kill("SIGKILL");
        await gone;
      }
    }
    await store.close();
    await schema.drop();
  });

  it("UI-40: listens on 127.0.0.1 by default, and stops with exit code 0 on SIGTERM", async () => {
    const ui = await startUi();
    expect(ui.base).toMatch(/^http:\/\/127\.0\.0\.1:[0-9]+$/);
    expect((await fetch(`${ui.base}/healthz`)).status).toBe(200);
    expect(await schema.connections()).toBeLessThanOrEqual(5);
    ui.child.kill("SIGTERM");
    expect(await ui.exited).toBe(0);
    const records = ui
      .stderr()
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as Message);
    expect(records.map((record) => [record["component"], record["msg"]])).toEqual([
      ["ui", "listening"],
      ["ui", "stopping"],
    ]);
    expect(await schema.connections()).toBe(0);
  });

  it("UI-41: refuses to start on another address without --i-understand-no-tls", () => {
    const result = spawnSync(
      process.execPath,
      [BIN, "ui", "--host", "0.0.0.0", "--port", "0", "--config", config],
      { encoding: "utf8", timeout: 30_000, input: "", env: environment() },
    );
    expect(result.status).toBe(64);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("--i-understand-no-tls");
    expect(result.stderr).toContain("Nothing was started.");
  });

  it("never migrates: a database without the schema ends it with 78", async () => {
    await schema.admin.query("DROP TABLE schema_migrations");
    const result = spawnSync(process.execPath, [BIN, "ui", "--port", "0", "--config", config], {
      encoding: "utf8",
      timeout: 30_000,
      input: "",
      env: environment(),
    });
    expect(result.status).toBe(78);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("Run 'chaperone db migrate' to bring it up to date.");
  });

  it("UI-27, UI-30: an approval on the web interface lets the waiting call through, and no address shows the secret", async () => {
    const tokenOf = register("maria");
    const ui = await startUi();
    const { harness, received } = await gateway();
    const args = {
      path: "/tmp/report.txt",
      password: "hunter2",
      note: "<script>alert(1)</script>",
    };
    await harness.send(call(1, args));

    const maria = browser(ui.base);
    expect((await maria.signIn(tokenOf)).status).toBe(200);
    const id = await pendingId(maria);
    expect(received()).toEqual([]);

    // Everything the interface can be asked for, before the decision.
    const addresses = [
      "/",
      `/approvals/${id}`,
      "/history",
      "/audit",
      "/audit?tool=write_file&actor=alice&decision=approval_pending",
      "/api/approvals",
      "/api/approvals?status=pending",
      `/api/approvals/${id}`,
      "/api/audit",
      "/api/audit?limit=500",
    ];
    const read = async (): Promise<string> => {
      let everything = "";
      for (const address of addresses) {
        const response = await maria.get(address);
        expect([address, response.status]).toEqual([address, 200]);
        everything += await response.text();
      }
      return everything;
    };
    const before = await read();
    expect(before).not.toContain("hunter2");
    expect(before).toContain("[REDACTED]");
    // In the pages, what the caller and the policy wrote is text, not elements.
    for (const address of addresses.filter((address) => !address.startsWith("/api/"))) {
      const html = await (await maria.get(address)).text();
      expect(html).not.toContain("<script>alert(1)</script>");
      expect(html).not.toContain("<b>reviewed</b>");
    }

    const detail = await (await maria.get(`/approvals/${id}`)).text();
    expect(detail).toContain("&quot;password&quot;: &quot;[REDACTED]&quot;");
    expect(detail).toContain("&quot;note&quot;: &quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot;");
    expect(detail).toContain("<dt>Reason</dt><dd>Writes are &lt;b&gt;reviewed&lt;/b&gt;.</dd>");
    expect(detail).toContain(`<form id="decision-form" data-approval="${id}">`);

    const decided = await maria.post(`/api/approvals/${id}/approve`, { note: "ticket 42" });
    expect(decided.status).toBe(200);
    const decision = (await decided.json()) as { approval: Message };
    expect(decision.approval).toMatchObject({
      id,
      status: "approved",
      decided_by: "maria",
      decision_note: "ticket 42",
      args_redacted: {
        path: "/tmp/report.txt",
        password: "[REDACTED]",
        note: "<script>alert(1)</script>",
      },
    });
    expect(JSON.stringify(decision)).not.toContain("hunter2");

    const answer = (await harness.expect((message) => (message as Message)["id"] === 1, {
      timeoutMs: WAIT_MS,
    })) as Message;
    expect(answer["error"]).toBeUndefined();
    // The server got the call as it was made: the secret is redacted only in what is kept.
    expect(received()).toEqual([JSON.stringify(call(1, args))]);

    const after = await read();
    expect(after).not.toContain("hunter2");
    const history = await (await maria.get("/history")).text();
    expect(history).toContain("<td>maria</td><td>consumed</td>");
    expect(history).toContain("<td>ticket 42</td>");

    const again = await maria.post(`/api/approvals/${id}/approve`);
    expect(again.status).toBe(409);
    expect(await again.json()).toMatchObject({ error: "conflict", status: "consumed" });

    const trail = await schema.admin.query<Message>(
      "SELECT event_type, decision, decided_by, detail->>'source' AS source, " +
        "detail->>'note' AS note, extract(epoch FROM (detail->>'grant_expires_at')::timestamptz " +
        "- (detail->>'decided_at')::timestamptz)::int AS grant_seconds " +
        "FROM audit_events WHERE event_type = 'approval_decision'",
    );
    expect(trail.rows).toEqual([
      {
        event_type: "approval_decision",
        decision: "approval_granted",
        decided_by: "maria",
        source: "ui",
        note: "ticket 42",
        // approval.grant_ttl_seconds of the configuration the interface was started with.
        grant_seconds: 120,
      },
    ]);
    const verify = spawnSync(process.execPath, [BIN, "audit", "verify", "--config", config], {
      encoding: "utf8",
      timeout: 30_000,
      input: "",
      env: environment(),
    });
    expect(verify.status).toBe(0);
  });

  it("UI-16: a denial on the web interface answers the waiting call as denied, and nothing reaches the server", async () => {
    const tokenOf = register("maria");
    const ui = await startUi();
    const { harness, received } = await gateway();
    await harness.send(call(1, { path: "/tmp/report.txt" }));
    const maria = browser(ui.base);
    await maria.signIn(tokenOf);
    const id = await pendingId(maria);
    expect((await maria.post(`/api/approvals/${id}/deny`, { note: "no" })).status).toBe(200);
    const answer = await harness.expect((message) => (message as Message)["id"] === 1, {
      timeoutMs: WAIT_MS,
    });
    expect(answer).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: {
        content: [{ type: "text", text: `A human reviewer denied this action (approval: ${id}).` }],
        isError: true,
      },
    });
    expect(received()).toEqual([]);
  });

  it("UI-24, UI-25, UI-26: who may decide is checked against the database", async () => {
    const alice = register("alice");
    const joao = register("joao");
    const now = new Date();
    await store.createApproval(pending(1, now));
    await store.createApproval(pending(2, now, { allowedApprovers: ["joao"] }));
    const ui = await startUi();
    const asAlice = browser(ui.base);
    await asAlice.signIn(alice);
    const own = await asAlice.post(`/api/approvals/${approvalId(1)}/approve`);
    expect(own.status).toBe(403);
    expect(await own.json()).toMatchObject({ error: "self_approval" });
    const notListed = await asAlice.post(`/api/approvals/${approvalId(2)}/deny`);
    expect(notListed.status).toBe(403);
    expect(await notListed.json()).toMatchObject({ error: "approver_not_allowed" });
    expect((await asAlice.post(`/api/approvals/${approvalId(1)}/deny`)).status).toBe(200);
    const asJoao = browser(ui.base);
    await asJoao.signIn(joao);
    expect((await asJoao.post(`/api/approvals/${approvalId(2)}/approve`)).status).toBe(200);
    const rows = await schema.admin.query(
      "SELECT id::text, status, decided_by FROM approvals ORDER BY id",
    );
    expect(rows.rows).toEqual([
      { id: approvalId(1), status: "denied", decided_by: "alice" },
      { id: approvalId(2), status: "approved", decided_by: "joao" },
    ]);
  });

  it("UI-07: a disabled approver cannot sign in, and a session ends when its approver is disabled", async () => {
    const tokenOf = register("maria");
    const ui = await startUi();
    const maria = browser(ui.base);
    expect((await maria.signIn(tokenOf)).status).toBe(200);
    expect((await maria.get("/api/approvals")).status).toBe(200);
    expect(await store.disableApprover("maria")).toBe(true);
    expect((await maria.get("/api/approvals")).status).toBe(401);
    expect((await browser(ui.base).signIn(tokenOf)).status).toBe(401);
  });

  it("UI-45: records approvals that ran out as expired without anybody asking", async () => {
    await store.createApproval(pending(1, new Date(Date.now() - 120_000), { ttlSeconds: 60 }));
    await store.createApproval(pending(2, new Date()));
    const status = async (n: number): Promise<unknown> =>
      (
        await schema.admin.query<{ status: string }>("SELECT status FROM approvals WHERE id = $1", [
          approvalId(n),
        ])
      ).rows[0]?.status;
    expect(await status(1)).toBe("pending");
    await startUi();
    await until(async () => (await status(1)) === "expired");
    expect(await status(2)).toBe("pending");
  });

  it("UI-46, UI-47, UI-23: filters and ids with special characters are data to the database", async () => {
    const tokenOf = register("maria");
    await store.appendAudit({
      id: "00000000-0000-4000-9000-000000000001",
      ts: new Date(),
      eventType: "call_decision",
      actor: "o'brien; drop table approvals --",
      tool: "it's 100% <b>_\\",
      decision: "deny",
    });
    await store.appendAudit({
      id: "00000000-0000-4000-9000-000000000002",
      ts: new Date(),
      eventType: "call_decision",
      actor: "alice",
      tool: "query",
      decision: "allow",
    });
    const ui = await startUi();
    const maria = browser(ui.base);
    await maria.signIn(tokenOf);
    const ids = async (query: string): Promise<[number, string[]]> => {
      const response = await maria.get(`/api/audit${query}`);
      const body = (await response.json()) as { events?: { id: string }[] };
      return [response.status, (body.events ?? []).map((event) => event.id)];
    };
    const tool = encodeURIComponent("it's 100% <b>_\\");
    const actor = encodeURIComponent("o'brien; drop table approvals --");
    expect(await ids(`?tool=${tool}&actor=${actor}&decision=deny`)).toEqual([
      200,
      ["00000000-0000-4000-9000-000000000001"],
    ]);
    expect(await ids("?tool=query")).toEqual([200, ["00000000-0000-4000-9000-000000000002"]]);
    for (const text of ["%", "_", "quer_", "' OR '1'='1", "\\", "query'--", "q%"]) {
      expect(await ids(`?tool=${encodeURIComponent(text)}`)).toEqual([200, []]);
    }
    // A character no text column holds as it is: it names no event, and breaks nothing.
    for (const query of ["?tool=%00", "?actor=a%00b"]) {
      expect(await ids(query)).toEqual([200, []]);
    }
    for (const id of ["x", "%00", "'%20OR%201=1--", `${approvalId(1)}'`]) {
      expect((await maria.get(`/api/approvals/${id}`)).status).toBe(404);
      expect((await maria.post(`/api/approvals/${id}/approve`)).status).toBe(404);
      expect((await maria.get(`/approvals/${id}`)).status).toBe(404);
    }
    expect((await maria.get("/audit?tool=%00")).status).toBe(200);
    const tables = await schema.admin.query("SELECT count(*)::int AS n FROM approvals");
    expect(tables.rows).toEqual([{ n: 0 }]);
    expect(ui.stderr()).not.toContain('"level":"error"');
  });
});
