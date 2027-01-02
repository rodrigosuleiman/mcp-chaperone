/**
 * What is left in the database after whole sessions: a client built with the official MCP SDK
 * starts the compiled gateway, which keeps its approvals and its audit trail in a real
 * PostgreSQL database and starts a server built with the official SDK. The trail is then read
 * the way an operator reads it, with the compiled command line, and straight from the store.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { approvalPendingText } from "../../src/approval/index.js";
import { APPROVER_TOKEN_ENV } from "../../src/cli/approvals.js";
import { DEFAULT_DENIAL_TEXT, ruleDenialText } from "../../src/enforcement/index.js";
import { createPostgresStore } from "../../src/store/index.js";
import type { AuditEventRecord, Store } from "../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../fixtures/postgres.js";
import type { TestSchema } from "../fixtures/postgres.js";
import { SDK_FAIL_TEXT, SDK_QUERY_ROWS } from "../fixtures/sdk-server-shared.js";
import { scenarios, textOf } from "./scenarios.js";
import type { Scenario, SdkClient } from "./scenarios.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const TEST_TIMEOUT_MS = 120_000;
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/;
const NO_DDL_MESSAGE = "Schema changes are not allowed through the agent.";

/**
 * Reads go through, a statement that changes rows waits one second for a reviewer, a statement
 * that changes the schema is refused, `echo` and `fail` are open, and nothing else is mentioned.
 */
const POLICY = `version: 1
default: deny
rules:
  - id: no-ddl
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^(drop|alter|truncate) "
    action: deny
    message: "${NO_DDL_MESSAGE}"
  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^(insert|update|delete) "
    action: require_approval
    approval:
      reason: Data modification requires sign-off.
      wait_seconds: 1
  - id: read-only-sql
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^select "
    action: allow
  - id: allow-echo
    tool: echo
    action: allow
  - id: allow-fail
    tool: fail
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "e2e-audit-"));
let counter = 0;

const clients: SdkClient[] = [];
const schemas: TestSchema[] = [];
const stores: Store[] = [];

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const client of clients.splice(0)) {
    await client.close();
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

/** A migrated database of its own, and a store to read it with. */
async function database(): Promise<{ schema: TestSchema; store: Store }> {
  const schema = await createTestSchema(String(DATABASE));
  schemas.push(schema);
  const store = createPostgresStore({ url: schema.url, maxConnections: 2 });
  stores.push(store);
  await store.migrate();
  return { schema, store };
}

interface Installation {
  /** The configuration file. */
  readonly file: string;
  /** Opens a session: the client starts a gateway with this configuration. */
  connect(nodeOptions?: readonly string[]): Promise<{ client: SdkClient; errors: Error[] }>;
}

/** Writes a configuration and a policy for one actor, with the server of a scenario behind it. */
function install(scenario: Scenario, schema: TestSchema, actor: string): Installation {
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
      actor: { id: actor },
      store: { driver: "postgres", url: schema.url },
      logging: { level: "error" },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), POLICY);
  return {
    file,
    connect: async (nodeOptions = []) => {
      const errors: Error[] = [];
      const client = await scenario.connect(
        {
          command: process.execPath,
          args: [...nodeOptions, BIN, "run", "--config", file],
          stderr: "pipe",
        },
        errors,
      );
      clients.push(client);
      return { client, errors };
    },
  };
}

interface Run {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

/** The operator's terminal: the compiled command line, with the configuration of an installation. */
function chaperone(file: string, args: readonly string[], token?: string): Run {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  const result = spawnSync(process.execPath, [BIN, ...args, "--config", file], {
    encoding: "utf8",
    timeout: 30_000,
    input: "",
    env: { ...inherited, ...(token === undefined ? {} : { [APPROVER_TOKEN_ENV]: token }) },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** The same, for a command that must succeed and say nothing on stderr. Gives what it printed. */
function ok(file: string, args: readonly string[], token?: string): string {
  const result = chaperone(file, args, token);
  expect({ args, status: result.status, stderr: result.stderr }).toEqual({
    args,
    status: 0,
    stderr: "",
  });
  return result.stdout;
}

function addApprover(file: string, name: string): string {
  return /^token: (.+)$/m.exec(ok(file, ["approver", "add", name]))?.[1] ?? "";
}

async function trailOf(store: Store): Promise<AuditEventRecord[]> {
  const events: AuditEventRecord[] = [];
  for await (const event of store.iterateAudit()) {
    events.push(event);
  }
  return events;
}

/** Resolves once as many gateways have recorded that they stopped as recorded that they started. */
async function allStopped(store: Store, atLeast: number): Promise<void> {
  await until(async () => {
    const events = await trailOf(store);
    const started = events.filter((event) => event.eventType === "gateway_start").length;
    const stopped = events.filter((event) => event.eventType === "gateway_stop").length;
    return started >= atLeast && stopped === started;
  });
}

/** The id of the approval a "still pending" answer names, after checking the answer is that one. */
function pendingId(result: Readonly<Record<string, unknown>>): string {
  expect(result["isError"]).toBe(true);
  const id = UUID.exec(textOf(result))?.[0] ?? "";
  expect(textOf(result)).toBe(approvalPendingText(id));
  return id;
}

/**
 * What must hold of any trail: positions grow, every call that was decided is completed exactly
 * once, by the same gateway and after its decisions, and no completion comes alone. A call has
 * one decision, or two when it first had to wait and then used an approval.
 */
function expectPairedCalls(events: readonly AuditEventRecord[]): void {
  expect(events.map((event) => event.seq)).toEqual(
    [...events.map((event) => event.seq)].sort((a, b) => a - b),
  );
  expect(new Set(events.map((event) => event.seq)).size).toBe(events.length);
  const open = new Map<string, AuditEventRecord[]>();
  const closed = new Set<string>();
  let completed = 0;
  for (const event of events) {
    if (event.eventType === "call_decision") {
      expect(event.callId).not.toBeNull();
      const callId = String(event.callId);
      expect(closed.has(callId)).toBe(false);
      const earlier = open.get(callId) ?? [];
      expect(
        earlier.map((decision) => [decision.decision, decision.gatewayInstance, decision.tool]),
      ).toEqual(
        earlier.length === 0 ? [] : [["approval_pending", event.gatewayInstance, event.tool]],
      );
      open.set(callId, [...earlier, event]);
    } else if (event.eventType === "call_completed") {
      const callId = String(event.callId);
      const decisions = open.get(callId) ?? [];
      expect(decisions.length).toBeGreaterThan(0);
      expect(event.gatewayInstance).toBe(decisions[0]?.gatewayInstance);
      expect(event.tool).toBe(decisions[0]?.tool);
      // What the call ended as is what was last decided about it.
      expect(event.decision).toBe(decisions.at(-1)?.decision);
      open.delete(callId);
      closed.add(callId);
      completed += 1;
    }
  }
  expect([...open.keys()]).toEqual([]);
  expect(completed).toBeGreaterThan(0);
}

/** The line of `audit verify` and of `audit head` that gives the hash of the last event. */
function hashLine(output: string, label: string): string {
  return new RegExp(`^${label}: ([0-9a-f]{64})$`, "m").exec(output)?.[1] ?? "";
}

describe.skipIf(DATABASE === undefined).each(scenarios)(
  "$title",
  { timeout: TEST_TIMEOUT_MS },
  (scenario) => {
    it("E2E-14: after a session with every kind of outcome, `audit verify` passes", async () => {
      const { schema, store } = await database();
      const installation = install(scenario, schema, "agent");
      const { file } = installation;
      const token = addApprover(file, "maria");
      const { client, errors } = await installation.connect();

      // Allowed, and answered by the server.
      const sql = "SELECT id, name FROM users";
      const read = await client.callTool("query", { sql });
      expect(JSON.parse(textOf(read))).toEqual({ sql, rows: SDK_QUERY_ROWS });
      // Allowed, and the tool itself reports an error.
      const failed = await client.callTool("fail", {});
      expect(failed["isError"]).toBe(true);
      expect(textOf(failed)).toBe(SDK_FAIL_TEXT);
      // Denied by a rule, and denied because no rule is about the tool.
      const dropped = await client.callTool("query", { sql: "DROP TABLE users" });
      expect(dropped["isError"]).toBe(true);
      expect(textOf(dropped)).toBe(ruleDenialText("no-ddl", NO_DDL_MESSAGE));
      const unknown = await client.callTool("write_file", { path: "/etc/passwd", content: "x" });
      expect(unknown["isError"]).toBe(true);
      expect(textOf(unknown)).toBe(DEFAULT_DENIAL_TEXT);
      // Held for a reviewer, approved, and let through when repeated.
      const removal = { sql: "DELETE FROM users WHERE id = 7" };
      const approved = pendingId(await client.callTool("query", removal));
      expect(ok(file, ["approvals", "approve", approved, "--note", "ticket 42"], token)).toContain(
        `approval ${approved} was approved by maria`,
      );
      const removed = await client.callTool("query", removal);
      expect(JSON.parse(textOf(removed))).toEqual({ sql: removal.sql, rows: SDK_QUERY_ROWS });
      // Held for a reviewer and denied. Repeated, it is not let through: it is held again,
      // for a new decision.
      const change = { sql: "UPDATE users SET name = 'x'" };
      const denied = pendingId(await client.callTool("query", change));
      expect(denied).not.toBe(approved);
      expect(ok(file, ["approvals", "deny", denied], token)).toContain(
        `approval ${denied} was denied by maria`,
      );
      const heldAgain = pendingId(await client.callTool("query", change));
      expect([approved, denied]).not.toContain(heldAgain);

      expect(errors).toEqual([]);
      await client.close();
      await allStopped(store, 1);

      // The trail holds the session, in order.
      const events = await trailOf(store);
      expectPairedCalls(events);
      expect(events.at(-1)?.eventType).toBe("gateway_stop");
      const calls = events
        .filter((event) => event.eventType === "call_completed")
        .map((event) => [event.decision, event.ruleId, event.approvalId, event.outcome]);
      expect(calls).toEqual([
        ["allow", "read-only-sql", null, "forwarded_ok"],
        ["allow", "allow-fail", null, "forwarded_tool_error"],
        ["deny", "no-ddl", null, "not_forwarded"],
        ["deny", "__default__", null, "not_forwarded"],
        ["approval_pending", "writes-need-approval", approved, "not_forwarded"],
        ["approval_granted", "writes-need-approval", approved, "forwarded_ok"],
        ["approval_pending", "writes-need-approval", denied, "not_forwarded"],
        ["approval_pending", "writes-need-approval", heldAgain, "not_forwarded"],
      ]);
      expect(ok(file, ["approvals", "show", approved])).toContain("status: consumed\n");
      expect(ok(file, ["approvals", "show", denied])).toContain("status: denied\n");
      // Nobody was waiting for the last one when the client left, so it stays open for a
      // reviewer until it expires.
      expect(ok(file, ["approvals", "show", heldAgain])).toContain("status: pending\n");
      const decisions = events
        .filter((event) => event.eventType === "approval_decision")
        .map((event) => [event.approvalId, event.decision, event.decidedBy]);
      expect(decisions).toEqual([
        [approved, "approval_granted", "maria"],
        [denied, "approval_denied", "maria"],
      ]);

      // And the operator's command agrees that nothing in it was changed.
      const verified = ok(file, ["audit", "verify"]);
      expect(verified).toMatch(/^audit trail: intact$/m);
      const last = events.at(-1);
      expect(verified).toContain(`head seq: ${String(last?.seq)}\n`);
      const head = hashLine(verified, "head hash");
      expect(head).toBe((await store.auditHead())?.hash);
      expect(hashLine(ok(file, ["audit", "head"]), "hash")).toBe(head);
      // Anchored to that hash it passes as well, and anchored to any other it does not: the
      // command is not one that passes whatever it is given.
      expect(ok(file, ["audit", "verify", "--expect-head", head])).toContain(
        "expected head: matched\n",
      );
      const elsewhere = chaperone(file, ["audit", "verify", "--expect-head", "0".repeat(64)]);
      expect(elsewhere.status).toBe(1);
      expect(elsewhere.stdout + elsewhere.stderr).toContain("audit trail: NOT intact");
    });

    it("E2E-20: a thousand allowed calls in a row are all answered and all recorded, within a fixed amount of memory", async () => {
      const CALLS = 1000;
      /** Each call carries this much text and gets it back. */
      const TEXT_BYTES = 64 * 1024;
      /**
       * The gateway's JavaScript heap may not pass this. The calls move about twice as much
       * through it, half in arguments and half in results, so a gateway that kept what it
       * relayed would run out and end, and the calls after that would fail.
       */
      const HEAP_MEBIBYTES = 64;
      expect(CALLS * TEXT_BYTES * 2).toBeGreaterThan(1.9 * HEAP_MEBIBYTES * 1024 * 1024);

      const { schema, store } = await database();
      const installation = install(scenario, schema, "agent");
      const { client, errors } = await installation.connect([
        `--max-old-space-size=${String(HEAP_MEBIBYTES)}`,
      ]);

      const padding = "x".repeat(TEXT_BYTES - 16);
      let answered = 0;
      for (let index = 0; index < CALLS; index += 1) {
        // No two calls are alike, so an answer can only belong to its own call.
        const text = `${String(index).padStart(15, "0")}:${padding}`;
        const result = await client.callTool("echo", { text });
        if (result["isError"] === true || textOf(result) !== text) {
          throw new Error(`call ${String(index)} was not answered with its own text`);
        }
        answered += 1;
      }
      expect(answered).toBe(CALLS);
      expect(errors).toEqual([]);

      // The gateway is still the one that was started, and still at work.
      expect(textOf(await client.callTool("echo", { text: "still here" }))).toBe("still here");
      await client.close();
      await allStopped(store, 1);

      // Every call is in the trail once, decided before it was completed, by one gateway.
      const events = await trailOf(store);
      expectPairedCalls(events);
      const completions = events.filter((event) => event.eventType === "call_completed");
      expect(completions).toHaveLength(CALLS + 1);
      expect(new Set(completions.map((event) => event.gatewayInstance)).size).toBe(1);
      expect(new Set(completions.map((event) => event.callId)).size).toBe(CALLS + 1);
      expect(new Set(completions.map((event) => event.requestId)).size).toBe(CALLS + 1);
      expect(
        completions.filter(
          (event) => event.decision !== "allow" || event.outcome !== "forwarded_ok",
        ),
      ).toEqual([]);
      expect(
        completions.slice(0, CALLS).filter((event) => Number(event.resultBytes) < TEXT_BYTES),
      ).toEqual([]);
      // What the trail keeps of each call is cut to a fixed size; it is not the argument.
      const decided = events.filter((event) => event.eventType === "call_decision");
      expect(decided).toHaveLength(CALLS + 1);
      expect(decided.slice(0, CALLS).filter((event) => event.argsTruncated !== true)).toEqual([]);
      expect(decided.filter((event) => JSON.stringify(event.argsRedacted).length > 8192)).toEqual(
        [],
      );

      expect(ok(installation.file, ["audit", "verify"])).toMatch(/^audit trail: intact$/m);
    });
  },
);

describe.skipIf(DATABASE === undefined)(
  "two gateways at once on one database, one in each era",
  { timeout: TEST_TIMEOUT_MS },
  () => {
    it("E2E-15: the trail stays intact and an approval given to one actor does nothing for the other", async () => {
      const [legacy, modern] = scenarios;
      if (legacy === undefined || modern === undefined) {
        throw new Error("the two eras are missing");
      }
      const { schema, store } = await database();
      const a = install(legacy, schema, "agent-a");
      const b = install(modern, schema, "agent-b");
      const token = addApprover(a.file, "maria");
      const [first, second] = await Promise.all([a.connect(), b.connect()]);

      // Taking turns: each gateway appends to a trail whose last event the other one wrote.
      const TURNS = 10;
      for (let turn = 0; turn < TURNS; turn += 1) {
        for (const { client, actor } of [
          { client: first.client, actor: "agent-a" },
          { client: second.client, actor: "agent-b" },
        ]) {
          const text = `${actor} turn ${String(turn)}`;
          expect(textOf(await client.callTool("echo", { text }))).toBe(text);
        }
      }

      // Then both at once, each with calls of its own in flight together.
      const BURST = 40;
      const CALLS = TURNS + BURST;
      const texts = (actor: string): string[] =>
        Array.from({ length: BURST }, (_, index) => `${actor} call ${String(index)}`);
      const [fromA, fromB] = await Promise.all(
        [
          { client: first.client, actor: "agent-a" },
          { client: second.client, actor: "agent-b" },
        ].map(({ client, actor }) =>
          Promise.all(
            texts(actor).map(async (text) => textOf(await client.callTool("echo", { text }))),
          ),
        ),
      );
      expect(fromA).toEqual(texts("agent-a"));
      expect(fromB).toEqual(texts("agent-b"));

      // The very same call from both: each actor gets an approval of its own to wait for.
      const removal = { sql: "DELETE FROM users WHERE id = 7" };
      const [pendingA, pendingB] = await Promise.all([
        first.client.callTool("query", removal),
        second.client.callTool("query", removal),
      ]);
      const idA = pendingId(pendingA);
      const idB = pendingId(pendingB);
      expect(idA).not.toBe(idB);
      const listed = ok(a.file, ["approvals", "list", "--status", "pending"]);
      expect(listed).toMatch(new RegExp(`^${idA} pending [^\\n]* actor=agent-a `, "m"));
      expect(listed).toMatch(new RegExp(`^${idB} pending [^\\n]* actor=agent-b `, "m"));
      // The two gateways read the same database, whichever configuration the operator uses.
      expect(ok(b.file, ["approvals", "list", "--status", "pending"])).toBe(listed);

      // The first actor's call is approved. Only the first actor's call goes through.
      ok(a.file, ["approvals", "approve", idA], token);
      const [retriedA, retriedB] = await Promise.all([
        first.client.callTool("query", removal),
        second.client.callTool("query", removal),
      ]);
      expect(JSON.parse(textOf(retriedA))).toEqual({ sql: removal.sql, rows: SDK_QUERY_ROWS });
      // The second actor is still waiting, for the approval it already had.
      expect(pendingId(retriedB)).toBe(idB);

      // The second actor's call is denied: repeated, it is held again, for a new decision. The
      // first actor's approval, used once, does not cover a second call of either actor.
      ok(b.file, ["approvals", "deny", idB], token);
      const [againA, againB] = await Promise.all([
        first.client.callTool("query", removal),
        second.client.callTool("query", removal),
      ]);
      const again = pendingId(againA);
      const heldAgain = pendingId(againB);
      expect(new Set([idA, idB, again, heldAgain]).size).toBe(4);

      expect(ok(a.file, ["approvals", "show", idA])).toContain("status: consumed\n");
      expect(ok(a.file, ["approvals", "show", idB])).toContain("status: denied\n");
      expect([...first.errors, ...second.errors]).toEqual([]);
      await Promise.all([first.client.close(), second.client.close()]);
      await allStopped(store, 2);

      // One trail, written by both, with the events of each in the order it made them.
      const events = await trailOf(store);
      expectPairedCalls(events);
      for (const actor of ["agent-a", "agent-b"]) {
        const echoed = events
          .filter(
            (event) =>
              event.eventType === "call_completed" &&
              event.actor === actor &&
              event.tool === "echo",
          )
          .map((event) => [event.decision, event.outcome]);
        expect(echoed).toEqual(Array.from({ length: CALLS }, () => ["allow", "forwarded_ok"]));
      }
      const instances = (actor: string): Set<string | null> =>
        new Set(
          events
            .filter((event) => event.actor === actor && event.eventType === "call_completed")
            .map((event) => event.gatewayInstance),
        );
      expect(instances("agent-a").size).toBe(1);
      expect(instances("agent-b").size).toBe(1);
      expect([...instances("agent-a")]).not.toEqual([...instances("agent-b")]);
      // The turns are in the trail as they were taken. A decision is recorded before the call
      // is forwarded, so each one is there before the next turn began; a completion is
      // recorded once the answer is on its way, so it may come after the next decision.
      const turns = events
        .filter((event) => event.eventType === "call_decision" && event.tool === "echo")
        .slice(0, TURNS * 2)
        .map((event) => event.actor);
      expect(turns).toEqual(Array.from({ length: TURNS }, () => ["agent-a", "agent-b"]).flat());
      const queries = (actor: string): unknown[] =>
        events
          .filter(
            (event) =>
              event.eventType === "call_completed" &&
              event.actor === actor &&
              event.tool === "query",
          )
          .map((event) => [event.decision, event.approvalId, event.outcome]);
      expect(queries("agent-a")).toEqual([
        ["approval_pending", idA, "not_forwarded"],
        ["approval_granted", idA, "forwarded_ok"],
        ["approval_pending", again, "not_forwarded"],
      ]);
      expect(queries("agent-b")).toEqual([
        ["approval_pending", idB, "not_forwarded"],
        ["approval_pending", idB, "not_forwarded"],
        ["approval_pending", heldAgain, "not_forwarded"],
      ]);

      const verified = ok(a.file, ["audit", "verify"]);
      expect(verified).toMatch(/^audit trail: intact$/m);
      expect(hashLine(verified, "head hash")).toBe((await store.auditHead())?.hash);
      expect(ok(b.file, ["audit", "verify"])).toBe(verified);
    });
  },
);
