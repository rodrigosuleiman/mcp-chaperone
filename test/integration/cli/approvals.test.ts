/** The approvals commands of the compiled binary, in front of a real database and a real gateway. */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import {
  APPROVAL_UNKNOWN_TEXT,
  APPROVER_NOT_ALLOWED_TEXT,
  APPROVER_TOKEN_ENV,
  NO_APPROVALS_TEXT,
  NO_TOKEN_TEXT,
  notPendingText,
  SELF_APPROVAL_TEXT,
  TOKEN_REFUSED_TEXT,
} from "../../../src/cli/approvals.js";
import { USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import { createPostgresStore } from "../../../src/store/index.js";
import type { NewApproval, Store } from "../../../src/store/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;

// A test here starts the compiled binary up to a dozen times, one after the other, and on a
// slow machine each start takes about half a second: the default of five seconds per test
// is not enough for that. A guard against a test that never ends, never a measurement.
vi.setConfig({ testTimeout: 60_000 });
const scratch = mkdtempSync(join(tmpdir(), "approvals-cli-test-"));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The configuration the approvers use: a grant of two minutes, so that it can be told from the default. */
const CONFIG = `version: 1
upstream:
  name: demo
  command: ${JSON.stringify(process.execPath)}
policy:
  path: policy.yaml
actor:
  id: alice
store:
  driver: postgres
  url: \${CHAPERONE_DATABASE_URL}
approval:
  grant_ttl_seconds: 120
`;

const POLICY = `version: 1
default: deny
rules:
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: Writes are reviewed.
      wait_seconds: 30
  - id: echo
    tool: echo
    action: allow
`;

function environment(databaseUrl: string, token: string | undefined): NodeJS.ProcessEnv {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  return {
    ...inherited,
    CHAPERONE_CONFIG: join(scratch, "chaperone.config.yaml"),
    CHAPERONE_DATABASE_URL: databaseUrl,
    ...(token === undefined ? {} : { [APPROVER_TOKEN_ENV]: token }),
  };
}

interface Outcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runBin(args: readonly string[], databaseUrl: string, token?: string): Outcome {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    input: "",
    cwd: scratch,
    env: environment(databaseUrl, token),
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** Runs the binary without waiting for it, so that several can run at once. */
function startBin(args: readonly string[], databaseUrl: string, token: string): Promise<Outcome> {
  const child = spawn(process.execPath, [BIN, ...args], {
    cwd: scratch,
    env: environment(databaseUrl, token),
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  child.stdin.end();
  return new Promise<Outcome>((done) => {
    child.on("close", (status) => {
      done({ status, stdout, stderr });
    });
  });
}

function approvalId(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function pending(n: number, changes: Partial<NewApproval> = {}): NewApproval {
  return {
    id: approvalId(n),
    createdAt: new Date(Date.now() - 60_000 + n),
    ttlSeconds: 900,
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from t", password: "[REDACTED]" },
    ruleId: "writes-need-approval",
    policyHash: "a".repeat(64),
    reason: "Data modification requires sign-off.",
    ...changes,
  };
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(scratch, "chaperone.config.yaml"), CONFIG);
  writeFileSync(join(scratch, "policy.yaml"), POLICY);
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe.skipIf(DATABASE === undefined)("approvals commands of the compiled binary", () => {
  let schema: TestSchema;
  let store: Store;
  /** The tokens `approver add` printed, by name. */
  let tokens: Record<string, string>;
  const harnesses: Harness[] = [];

  /** Registers an approver with the command an administrator uses, and keeps the token it printed. */
  function register(name: string): string {
    const outcome = runBin(["approver", "add", name], schema.url);
    expect(outcome.status).toBe(0);
    const token = /^token: (.+)$/m.exec(outcome.stdout)?.[1] ?? "";
    tokens[name] = token;
    return token;
  }

  /** The events of the trail that record a decision of an approver, as the table holds them. */
  async function decisions(): Promise<Record<string, unknown>[]> {
    const result = await schema.admin.query<Record<string, unknown>>(
      "SELECT event_type, decision, approval_id::text AS approval_id, decided_by, actor, tool, " +
        "args_redacted, detail->>'note' AS note, detail->>'source' AS source, " +
        "gateway_instance, call_id FROM audit_events " +
        "WHERE event_type = 'approval_decision' ORDER BY seq",
    );
    return result.rows;
  }

  async function row(n: number): Promise<Record<string, unknown>> {
    const result = await schema.admin.query<Record<string, unknown>>(
      "SELECT status, decided_by, decision_note, " +
        "extract(epoch FROM grant_expires_at - decided_at)::int AS grant_seconds " +
        "FROM approvals WHERE id = $1",
      [approvalId(n)],
    );
    return result.rows[0] ?? {};
  }

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
    store = createPostgresStore({ url: schema.url, maxConnections: 2 });
    await store.migrate();
    tokens = {};
  });

  afterEach(async () => {
    for (const harness of harnesses.splice(0)) {
      await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
    }
    await store.close();
    await schema.drop();
  });

  it("CL-17 approvals list prints the approvals as text and, with --json, as JSON lines", async () => {
    expect(runBin(["approvals", "list"], schema.url)).toEqual({
      status: 0,
      stdout: NO_APPROVALS_TEXT,
      stderr: "",
    });
    await store.createApproval(pending(1));
    await store.createApproval(pending(2, { tool: "write\nfile", allowedApprovers: ["maria"] }));
    await store.createApproval(pending(3, { createdAt: new Date(Date.now() - 3_600_000) }));

    const text = runBin(["approvals", "list"], schema.url);
    expect(text).toMatchObject({ status: 0, stderr: "" });
    const lines = text.stdout.split("\n");
    expect(lines).toHaveLength(4);
    expect(lines[0]).toMatch(
      new RegExp(
        `^${approvalId(2)} pending created=\\S+Z actor=alice upstream=demo tool="write\\\\nfile" rule=writes-need-approval expires=\\S+Z$`,
      ),
    );
    expect(lines[1]).toMatch(new RegExp(`^${approvalId(1)} pending .* tool=query `));
    // Nothing recorded the expiry: the table still says pending.
    expect(lines[2]).toMatch(new RegExp(`^${approvalId(3)} expired `));
    expect(text.stdout).not.toContain("expires=undefined");

    const json = runBin(["approvals", "list", "--json", "--status", "pending"], schema.url);
    expect(json).toMatchObject({ status: 0, stderr: "" });
    const objects = json.stdout
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(objects.map((object) => object["id"])).toEqual([approvalId(2), approvalId(1)]);
    expect(objects[0]).toMatchObject({
      status: "pending",
      actor: "alice",
      upstream: "demo",
      tool: "write\nfile",
      fingerprint: "f".repeat(64),
      args_redacted: { sql: "delete from t", password: "[REDACTED]" },
      args_truncated: false,
      rule_id: "writes-need-approval",
      policy_hash: "a".repeat(64),
      reason: "Data modification requires sign-off.",
      allowed_approvers: ["maria"],
      decided_by: null,
      decision_note: null,
      grant_expires_at: null,
    });
    expect(runBin(["approvals", "list", "--status", "expired"], schema.url).stdout).toMatch(
      new RegExp(`^${approvalId(3)} expired [^\\n]*\\n$`),
    );
  });

  it("approvals show prints one approval, and exits 1 for an id nobody has", async () => {
    await store.createApproval(pending(1));
    const shown = runBin(["approvals", "show", approvalId(1)], schema.url);
    expect(shown).toMatchObject({ status: 0, stderr: "" });
    expect(shown.stdout).toContain(`approval: ${approvalId(1)}\nstatus: pending\n`);
    expect(shown.stdout).toContain(
      'arguments (secrets redacted):\n  {\n    "password": "[REDACTED]",\n    "sql": "delete from t"\n  }\n',
    );
    const json = runBin(["approvals", "show", approvalId(1), "--json"], schema.url);
    expect(JSON.parse(json.stdout)).toMatchObject({ id: approvalId(1), status: "pending" });
    expect(runBin(["approvals", "show", approvalId(9)], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVAL_UNKNOWN_TEXT,
    });
  });

  it("CL-18 approvals approve without CHAPERONE_APPROVER_TOKEN fails and says what is missing", async () => {
    await store.createApproval(pending(1));
    for (const action of ["approve", "deny"]) {
      expect(runBin(["approvals", action, approvalId(1)], schema.url)).toEqual({
        status: 64,
        stdout: "",
        stderr: NO_TOKEN_TEXT,
      });
    }
    expect(await row(1)).toMatchObject({ status: "pending", decided_by: null });
    expect(await decisions()).toEqual([]);
  });

  it("CL-19 approvals approve with a valid token decides, and the trail says who did", async () => {
    await store.createApproval(pending(1));
    const outcome = runBin(["approvals", "approve", approvalId(1)], schema.url, register("maria"));
    expect(outcome).toMatchObject({ status: 0, stderr: "" });
    expect(outcome.stdout).toMatch(
      new RegExp(`^chaperone: approval ${approvalId(1)} was approved by maria\\. `),
    );
    // approval.grant_ttl_seconds of the configuration the command read.
    expect(await row(1)).toEqual({
      status: "approved",
      decided_by: "maria",
      decision_note: null,
      grant_seconds: 120,
    });
    expect(await decisions()).toEqual([
      {
        event_type: "approval_decision",
        decision: "approval_granted",
        approval_id: approvalId(1),
        decided_by: "maria",
        actor: "alice",
        tool: "query",
        args_redacted: { sql: "delete from t", password: "[REDACTED]" },
        note: null,
        source: "cli",
        gateway_instance: null,
        call_id: null,
      },
    ]);
    // The event is chained like every other one.
    expect(runBin(["audit", "verify"], schema.url).status).toBe(0);
    expect(runBin(["approvals", "list", "--status", "approved"], schema.url).stdout).toMatch(
      new RegExp(`^${approvalId(1)} approved .* by=maria grant_expires=\\S+Z\\n$`),
    );
  });

  it("CL-20 approvals approve does not take the token as an argument or an option", async () => {
    await store.createApproval(pending(1));
    const token = register("maria");
    for (const args of [
      ["approvals", "approve", approvalId(1), "--token", token],
      ["approvals", "approve", approvalId(1), `--token=${token}`],
      ["approvals", "approve", approvalId(1), token],
      ["approvals", "deny", approvalId(1), "--token", token],
    ]) {
      // Refused with a valid token in the environment too: the command line never carries one.
      for (const env of [undefined, token]) {
        const outcome = runBin(args, schema.url, env);
        expect(outcome).toEqual({ status: 64, stdout: "", stderr: USAGE_ERROR_TEXT });
      }
    }
    expect(await row(1)).toMatchObject({ status: "pending" });
    expect(await decisions()).toEqual([]);
  });

  it("CL-21 approvals deny with a note records the note", async () => {
    await store.createApproval(pending(1));
    const note = "not on a Friday; see ticket 42";
    const outcome = runBin(
      ["approvals", "deny", approvalId(1), "--note", note],
      schema.url,
      register("joao"),
    );
    expect(outcome).toEqual({
      status: 0,
      stdout: `chaperone: approval ${approvalId(1)} was denied by joao.\n`,
      stderr: "",
    });
    expect(await row(1)).toEqual({
      status: "denied",
      decided_by: "joao",
      decision_note: note,
      grant_seconds: null,
    });
    expect(await decisions()).toMatchObject([
      { decision: "approval_denied", decided_by: "joao", approval_id: approvalId(1), note },
    ]);
    const shown = runBin(["approvals", "show", approvalId(1)], schema.url).stdout;
    expect(shown).toContain(`decided by: joao\n`);
    expect(shown).toContain(`note: ${JSON.stringify(note)}\n`);
  });

  it("CL-16 the token of a disabled approver, and a token nobody holds, decide nothing", async () => {
    await store.createApproval(pending(1));
    await store.createApproval(pending(2));
    const token = register("maria");
    expect(runBin(["approvals", "approve", approvalId(1)], schema.url, token).status).toBe(0);
    expect(runBin(["approver", "disable", "maria"], schema.url).status).toBe(0);
    const nobody = Buffer.alloc(32, 7).toString("base64url");
    for (const value of [token, nobody, `${token} `, "hunter2"]) {
      for (const action of ["approve", "deny"]) {
        const outcome = runBin(["approvals", action, approvalId(2)], schema.url, value);
        expect(outcome).toEqual({ status: 1, stdout: "", stderr: TOKEN_REFUSED_TEXT });
      }
    }
    expect(await row(2)).toMatchObject({ status: "pending", decided_by: null });
    expect(await decisions()).toHaveLength(1);
  });

  it("an approver the rule does not list, and one who approves its own call, are refused", async () => {
    await store.createApproval(pending(1, { allowedApprovers: ["maria"] }));
    await store.createApproval(pending(2));
    register("maria");
    register("joao");
    register("alice");
    expect(runBin(["approvals", "approve", approvalId(1)], schema.url, tokens["joao"])).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVER_NOT_ALLOWED_TEXT,
    });
    expect(runBin(["approvals", "approve", approvalId(2)], schema.url, tokens["alice"])).toEqual({
      status: 1,
      stdout: "",
      stderr: SELF_APPROVAL_TEXT,
    });
    expect(await decisions()).toEqual([]);
    expect(runBin(["approvals", "deny", approvalId(2)], schema.url, tokens["alice"]).status).toBe(
      0,
    );
    expect(
      runBin(["approvals", "approve", approvalId(1)], schema.url, tokens["maria"]).status,
    ).toBe(0);
    expect((await decisions()).map((event) => event["decided_by"])).toEqual(["alice", "maria"]);
  });

  it("an approval that was decided, expired or does not exist is not decided", async () => {
    await store.createApproval(pending(1));
    await store.createApproval(pending(2, { createdAt: new Date(Date.now() - 3_600_000) }));
    const token = register("maria");
    expect(runBin(["approvals", "deny", approvalId(1)], schema.url, token).status).toBe(0);
    expect(runBin(["approvals", "approve", approvalId(1)], schema.url, token)).toEqual({
      status: 1,
      stdout: "",
      stderr: notPendingText("denied"),
    });
    expect(runBin(["approvals", "approve", approvalId(2)], schema.url, token)).toEqual({
      status: 1,
      stdout: "",
      stderr: notPendingText("expired"),
    });
    expect(runBin(["approvals", "approve", approvalId(9)], schema.url, token)).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVAL_UNKNOWN_TEXT,
    });
    expect(await decisions()).toHaveLength(1);
  });

  it("of several decisions about one approval at once, one is recorded and audited", async () => {
    await store.createApproval(pending(1));
    register("maria");
    register("joao");
    const outcomes = await Promise.all(
      [0, 1, 2, 3, 4, 5].map((n) =>
        startBin(
          ["approvals", n % 2 === 0 ? "approve" : "deny", approvalId(1)],
          schema.url,
          tokens[n % 3 === 0 ? "maria" : "joao"] ?? "",
        ),
      ),
    );
    expect(outcomes.map((outcome) => outcome.status).sort()).toEqual([0, 1, 1, 1, 1, 1]);
    const events = await decisions();
    expect(events).toHaveLength(1);
    const recorded = await row(1);
    expect(events[0]?.["decided_by"]).toBe(recorded["decided_by"]);
    expect(events[0]?.["decision"]).toBe(
      recorded["status"] === "approved" ? "approval_granted" : "approval_denied",
    );
    for (const outcome of outcomes.filter((candidate) => candidate.status === 1)) {
      expect(outcome.stdout).toBe("");
      expect(outcome.stderr).toMatch(/^chaperone: this approval can no longer be decided: it is /);
    }
  });

  it("no command prints the token or its hash", async () => {
    await store.createApproval(pending(1));
    const token = register("maria");
    const outputs = [
      runBin(["approvals", "approve", approvalId(9)], schema.url, token),
      runBin(["approvals", "approve", approvalId(1), "--note", "n"], schema.url, token),
      runBin(["approvals", "deny", approvalId(1)], schema.url, token),
      runBin(["approvals", "show", approvalId(1), "--json"], schema.url, token),
      runBin(["approvals", "list", "--json"], schema.url, token),
      runBin(["audit", "tail", "--json"], schema.url, token),
    ];
    const text = outputs.map((outcome) => outcome.stdout + outcome.stderr).join("");
    expect(text).not.toContain(token);
    const hashes = await schema.admin.query<{ token_hash: string }>(
      "SELECT token_hash FROM approvers",
    );
    expect(hashes.rows).toHaveLength(1);
    expect(text).not.toContain(hashes.rows[0]?.token_hash);
  });

  describe("with a gateway that holds a call", () => {
    type Message = Record<string, unknown>;
    const ECHO: FakeUpstreamScript = { rules: [{ method: "tools/call", do: [{ type: "echo" }] }] };

    async function gateway(): Promise<{ harness: Harness; received: () => string[] }> {
      const directory = mkdtempSync(join(scratch, "gateway-"));
      const recordFile = join(directory, "received.jsonl");
      const fake = fakeUpstreamCommand({ ...ECHO, recordFile });
      const file = join(directory, "chaperone.config.yaml");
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
      writeFileSync(join(directory, "policy.yaml"), POLICY);
      const harness = await startHarness({
        kind: "binary",
        command: process.execPath,
        args: [BIN, "run", "--config", file],
        env: Object.fromEntries(
          Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
        ),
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

    /** The id of the approval the gateway asked for, as `approvals list` prints it. */
    async function listed(): Promise<string> {
      let id = "";
      await until(() => {
        const { stdout } = runBin(["approvals", "list", "--status", "pending"], schema.url);
        id = stdout.split(" ")[0] ?? "";
        return Promise.resolve(UUID.test(id));
      });
      return id;
    }

    it("CL-19 approvals approve lets the waiting call through, once", async () => {
      const token = register("maria");
      const { harness, received } = await gateway();
      const args = { path: "/tmp/report.txt", password: "hunter2" };
      await harness.send(call(1, args));
      const id = await listed();
      // What the approver is shown is what the trail keeps: the secret is not in it.
      const shown = runBin(["approvals", "show", id], schema.url).stdout;
      expect(shown).toContain('"password": "[REDACTED]"');
      expect(shown).toContain('reason: "Writes are reviewed."');
      expect(shown).not.toContain("hunter2");
      expect(received()).toEqual([]);

      expect(runBin(["approvals", "approve", id, "--note", "ok"], schema.url, token).status).toBe(
        0,
      );
      const answer = (await harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      })) as Message;
      expect(answer["error"]).toBeUndefined();
      expect(received()).toEqual([JSON.stringify(call(1, args))]);
      expect(runBin(["approvals", "show", id], schema.url).stdout).toContain("status: consumed\n");
      expect(runBin(["approvals", "approve", id], schema.url, token)).toEqual({
        status: 1,
        stdout: "",
        stderr: notPendingText("consumed"),
      });
      const trail = await schema.admin.query<{ event_type: string; decision: string | null }>(
        "SELECT event_type, decision FROM audit_events WHERE approval_id = $1 OR " +
          "event_type = 'call_decision' ORDER BY seq",
        [id],
      );
      const events = trail.rows.map((event) => `${event.event_type} ${String(event.decision)}`);
      // The approver's event and the gateway's are written by two processes: either may come first.
      expect(events.filter((event) => !event.startsWith("approval_decision"))).toEqual([
        "call_decision approval_pending",
        "approval_requested approval_pending",
        "call_decision approval_granted",
        "call_completed approval_granted",
      ]);
      expect(events.filter((event) => event.startsWith("approval_decision"))).toEqual([
        "approval_decision approval_granted",
      ]);
      expect(events.indexOf("approval_decision approval_granted")).toBeGreaterThan(1);
    });

    it("CL-21 approvals deny answers the waiting call as denied, and nothing reaches the server", async () => {
      const token = register("maria");
      const { harness, received } = await gateway();
      await harness.send(call(1, { path: "/tmp/report.txt" }));
      const id = await listed();
      expect(runBin(["approvals", "deny", id, "--note", "no"], schema.url, token).status).toBe(0);
      const answer = await harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      });
      expect(answer).toEqual({
        jsonrpc: "2.0",
        id: 1,
        result: {
          content: [
            { type: "text", text: `A human reviewer denied this action (approval: ${id}).` },
          ],
          isError: true,
        },
      });
      expect(received()).toEqual([]);
    });
  });

  it("the commands leave no connection behind", async () => {
    await store.createApproval(pending(1));
    const token = register("maria");
    runBin(["approvals", "list"], schema.url);
    runBin(["approvals", "show", approvalId(1)], schema.url);
    runBin(["approvals", "approve", approvalId(1)], schema.url, token);
    runBin(["approvals", "deny", approvalId(1)], schema.url, token);
    await store.close();
    // The server takes a moment to notice that a connection was closed.
    await until(async () => (await schema.connections()) === 0);
  });
});

describe.skipIf(DATABASE === undefined)("approvals commands without a usable database", () => {
  const TOKEN = Buffer.alloc(32, 7).toString("base64url");
  const COMMANDS = [
    ["approvals", "list"],
    ["approvals", "show", approvalId(1)],
    ["approvals", "approve", approvalId(1)],
    ["approvals", "deny", approvalId(1)],
  ];

  it("exit 78 on a schema that was not migrated, and say how to migrate", async () => {
    const schema = await createTestSchema(String(DATABASE));
    try {
      for (const args of COMMANDS) {
        expect(runBin(args, schema.url, TOKEN)).toEqual({
          status: 78,
          stdout: "",
          stderr:
            "chaperone: the database schema is at version 0 and this version of chaperone works " +
            "with version 2. Run 'chaperone db migrate' to bring it up to date.\n",
        });
      }
    } finally {
      await schema.drop();
    }
  });

  it("CL-32 exit 1 without printing the connection URL when the database cannot be reached", () => {
    // Nothing listens on port 1.
    const url = "postgres://gateway:hunter2@127.0.0.1:1/audit";
    for (const args of COMMANDS) {
      expect(runBin(args, url, TOKEN)).toEqual({
        status: 1,
        stdout: "",
        stderr: "chaperone: the database cannot be reached.\n",
      });
    }
  });
});
