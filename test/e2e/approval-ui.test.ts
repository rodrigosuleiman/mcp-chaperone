/**
 * Approval on the web interface from end to end, in each protocol era: a client built with the
 * official MCP SDK starts the compiled gateway, which holds a call while it waits for a
 * decision. The approver is somebody else, signed in to the compiled `chaperone ui` over HTTP.
 * Gateway and interface are two processes that share nothing but a real PostgreSQL database.
 */
import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { approvalDeniedText } from "../../src/approval/index.js";
import { createPostgresStore } from "../../src/store/index.js";
import type { Store } from "../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../fixtures/postgres.js";
import type { TestSchema } from "../fixtures/postgres.js";
import { SDK_QUERY_ROWS } from "../fixtures/sdk-server-shared.js";
import { scenarios, textOf } from "./scenarios.js";
import type { Scenario, SdkClient, ToolResult } from "./scenarios.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const TEST_TIMEOUT_MS = 60_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ADDRESS = /^chaperone: the approval interface is at (http:\/\/[^/\s]+)\/$/m;

/** A statement that changes rows waits up to half a minute for a reviewer; any other query goes through. */
const POLICY = `version: 1
default: deny
rules:
  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^(insert|update|delete) "
    action: require_approval
    approval:
      reason: Data modification requires sign-off.
      wait_seconds: 30
  - id: read-only-sql
    tool: query
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "e2e-approval-ui-"));
let counter = 0;

const clients: SdkClient[] = [];
const schemas: TestSchema[] = [];
const stores: Store[] = [];
const daemons: ChildProcess[] = [];

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const client of clients.splice(0)) {
    await client.close();
  }
  for (const daemon of daemons.splice(0)) {
    if (daemon.exitCode === null && daemon.signalCode === null) {
      const gone = new Promise((done) => daemon.once("close", done));
      daemon.kill("SIGTERM");
      await gone;
    }
  }
  for (const store of stores.splice(0)) {
    await store.close();
  }
  for (const schema of schemas.splice(0)) {
    await schema.drop();
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

interface Stage {
  readonly store: Store;
  readonly client: SdkClient;
  /** What the client's transport reported as errors. */
  readonly errors: Error[];
  /** Signs the approver in and resolves with what sends requests in that session. */
  readonly approver: {
    readonly get: (path: string) => Promise<Response>;
    readonly post: (path: string, body: unknown) => Promise<Response>;
  };
  /** Runs the compiled command line with the same configuration; resolves with its exit code. */
  readonly chaperone: (args: readonly string[]) => number | null;
}

/** A database, a gateway in front of an SDK server, the web interface, and an approver signed in to it. */
async function stage(scenario: Scenario): Promise<Stage> {
  const schema = await createTestSchema(String(DATABASE));
  schemas.push(schema);
  const store = createPostgresStore({ url: schema.url, maxConnections: 2 });
  stores.push(store);
  await store.migrate();

  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const file = join(directory, "chaperone.config.yaml");
  // JSON is YAML.
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "sdk", command: scenario.server.command, args: scenario.server.args },
      policy: { path: "policy.yaml" },
      actor: { id: "agent" },
      store: { driver: "postgres", url: schema.url },
      logging: { level: "error" },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), POLICY);
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  const run = (args: readonly string[]): { status: number | null; stdout: string } =>
    spawnSync(process.execPath, [BIN, ...args, "--config", file], {
      encoding: "utf8",
      timeout: 30_000,
      input: "",
      env,
    });
  const token = /^token: (.+)$/m.exec(run(["approver", "add", "maria"]).stdout)?.[1] ?? "";

  const daemon = spawn(process.execPath, [BIN, "ui", "--port", "0", "--config", file], { env });
  daemons.push(daemon);
  let printed = "";
  daemon.stdout.on("data", (chunk: Buffer) => (printed += chunk.toString("utf8")));
  let base = "";
  await until(() => {
    base = ADDRESS.exec(printed)?.[1] ?? "";
    if (base === "" && daemon.exitCode !== null) {
      throw new Error(`chaperone ui exited with ${String(daemon.exitCode)}`);
    }
    return Promise.resolve(base !== "");
  });
  // What the interface's own script sends: a fixed word to sign in, and from then on the
  // value tied to the session.
  const login = await fetch(`${base}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-chaperone-csrf": "sign-in" },
    body: JSON.stringify({ token }),
  });
  expect(login.status).toBe(200);
  const cookie = login.headers.getSetCookie()[0]?.split(";")[0] ?? "";
  const { csrf } = (await login.json()) as { csrf: string };

  const errors: Error[] = [];
  const client = await scenario.connect(
    { command: process.execPath, args: [BIN, "run", "--config", file], stderr: "pipe" },
    errors,
  );
  clients.push(client);
  return {
    store,
    client,
    errors,
    approver: {
      get: (path) => fetch(`${base}${path}`, { headers: { cookie } }),
      post: (path, body) =>
        fetch(`${base}${path}`, {
          method: "POST",
          headers: { cookie, "content-type": "application/json", "x-chaperone-csrf": csrf },
          body: JSON.stringify(body),
        }),
    },
    chaperone: (args) => run(args).status,
  };
}

/** The id of the one approval that waits for a decision, once the interface lists it. */
async function pendingId(approver: Stage["approver"]): Promise<string> {
  let id = "";
  await until(async () => {
    const response = await approver.get("/api/approvals?status=pending");
    const { approvals } = (await response.json()) as { approvals: { id: string }[] };
    id = approvals[0]?.id ?? "";
    return UUID.test(id);
  });
  return id;
}

describe.skipIf(DATABASE === undefined).each(scenarios)(
  "$title",
  { timeout: TEST_TIMEOUT_MS },
  (scenario) => {
    it("E2E-06: a call waits, is approved on the web interface, and comes back with the server's answer", async () => {
      const { store, client, errors, approver, chaperone } = await stage(scenario);
      const args = { sql: "DELETE FROM users WHERE id = 7" };

      // 1. The call: the gateway holds it. The client is still waiting for its answer.
      let answered = false;
      const waiting: Promise<ToolResult> = client.callTool("query", args).then((result) => {
        answered = true;
        return result;
      });

      // 2. The approver finds it on the interface, reads it and approves it.
      const id = await pendingId(approver);
      const detail = await approver.get(`/api/approvals/${id}`);
      expect(detail.status).toBe(200);
      expect(((await detail.json()) as { approval: unknown }).approval).toMatchObject({
        status: "pending",
        actor: "agent",
        upstream: "sdk",
        tool: "query",
        rule_id: "writes-need-approval",
        reason: "Data modification requires sign-off.",
        args_redacted: args,
      });
      expect(answered).toBe(false);
      const decided = await approver.post(`/api/approvals/${id}/approve`, { note: "ticket 42" });
      expect(decided.status).toBe(200);

      // 3. The gateway learns of it through the database and lets the call through.
      const result = await waiting;
      expect(result["isError"]).not.toBe(true);
      expect(JSON.parse(textOf(result))).toEqual({ sql: args.sql, rows: SDK_QUERY_ROWS });
      expect(errors).toEqual([]);

      // 4. The trail tells the whole story, and it is intact.
      // The gateway records the end of the call after it has answered: wait for that event.
      await until(async () =>
        (await store.listAudit({ limit: 100 })).some(
          (event) => event.eventType === "call_completed" && event.decision === "approval_granted",
        ),
      );
      expect((await store.getApproval(id))?.status).toBe("consumed");
      const trail = (await store.listAudit({ limit: 100 }))
        .filter((event) => event.approvalId === id || event.eventType === "call_decision")
        .map((event) => [event.eventType, event.decision, event.decidedBy, event.outcome]);
      // The approver's event and the gateway's are written by two processes: either may come first.
      expect(trail.filter(([type]) => type !== "approval_decision")).toEqual([
        ["call_decision", "approval_pending", null, null],
        ["approval_requested", "approval_pending", null, null],
        ["call_decision", "approval_granted", null, null],
        ["call_completed", "approval_granted", null, "forwarded_ok"],
      ]);
      expect(trail.filter(([type]) => type === "approval_decision")).toEqual([
        ["approval_decision", "approval_granted", "maria", null],
      ]);
      expect(chaperone(["audit", "verify"])).toBe(0);
    });

    it("E2E-08: a call waits, is denied on the web interface, and the client is told so", async () => {
      const { store, client, errors, approver, chaperone } = await stage(scenario);
      const waiting = client.callTool("query", { sql: "DELETE FROM users" });
      const id = await pendingId(approver);
      const decided = await approver.post(`/api/approvals/${id}/deny`, { note: "not today" });
      expect(decided.status).toBe(200);

      const result = await waiting;
      expect(result["isError"]).toBe(true);
      expect(textOf(result)).toBe(approvalDeniedText(id));
      expect(errors).toEqual([]);

      await until(async () =>
        (await store.listAudit({ limit: 100 })).some(
          (event) => event.eventType === "call_completed",
        ),
      );
      expect(await store.getApproval(id)).toMatchObject({
        status: "denied",
        decidedBy: "maria",
        decisionNote: "not today",
      });
      const completed = (await store.listAudit({ limit: 100 })).filter(
        (event) => event.eventType === "call_completed",
      );
      expect(completed.map((event) => [event.decision, event.outcome])).toEqual([
        ["approval_denied", "not_forwarded"],
      ]);
      expect(chaperone(["audit", "verify"])).toBe(0);
    });
  },
);
