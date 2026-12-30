import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { fingerprint } from "../../../src/canonical/index.js";
import { createPostgresStore } from "../../../src/store/index.js";
import type { Approval, AuditEventRecord, Store } from "../../../src/store/index.js";
import { policyOf } from "../../fixtures/enforcement.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import type { TestSchema } from "../../fixtures/postgres.js";
import { createTestSchema, testDatabaseUrl } from "../../fixtures/postgres.js";
import { startRelay } from "../../fixtures/relay.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const scratch = mkdtempSync(join(tmpdir(), "approval-wait-test-"));
const databaseUrl = testDatabaseUrl();

const POLICY = `version: 1
default: deny
rules:
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: Writes are reviewed.
      wait_seconds: 30
      approvers: [bob]
  - id: quick
    tool: quick
    action: require_approval
    approval:
      wait_seconds: 1
  - id: brief
    tool: brief
    action: require_approval
    approval:
      wait_seconds: 5
  - id: at-once
    tool: at_once
    action: require_approval
    approval:
      wait_seconds: 0
  - id: unhurried
    tool: unhurried
    action: require_approval
  - id: echo
    tool: echo
    action: allow
`;
const HASH = policyOf(POLICY).hash;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STORE_TEXT =
  "Blocked: this action requires human approval and the approval store is unavailable.";

type Message = Record<string, unknown>;

async function until<T>(
  probe: () => T | undefined | false | Promise<T | undefined | false>,
  what: string,
): Promise<T> {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const found = await probe();
    if (found !== undefined && found !== false) {
      return found;
    }
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function call(id: number | string, name: string, args?: unknown, meta?: unknown): Message {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: {
      name,
      ...(args === undefined ? {} : { arguments: args }),
      ...(meta === undefined ? {} : { _meta: meta }),
    },
  };
}

function denial(id: number | string, text: string): Message {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

function pendingText(id: string): string {
  return (
    `This action requires human approval and is still pending (approval: ${id}). ` +
    "Do not change the arguments. Retry the exact same call after it has been approved."
  );
}

const ECHO: FakeUpstreamScript = { rules: [{ method: "tools/call", do: [{ type: "echo" }] }] };
const harnesses: Harness[] = [];
const schemas: TestSchema[] = [];
const stores: Store[] = [];
let cases = 0;

interface Running {
  readonly harness: Harness;
  /** Where the policy of this gateway is read from. */
  readonly policyFile: string;
  /** The lines the upstream has received, read from the file it keeps. */
  received(): string[];
  /** The answer to request `id`. */
  answer(id: number | string): Promise<unknown>;
}

async function startBinary(
  store: Record<string, unknown>,
  approval: Record<string, unknown> = {},
  options: { watch?: boolean; level?: string; actor?: string } = {},
): Promise<Running> {
  cases += 1;
  const directory = join(scratch, `case-${String(cases)}`);
  mkdirSync(directory);
  const recordFile = join(directory, "received.jsonl");
  const fake = fakeUpstreamCommand({ ...ECHO, recordFile });
  const file = join(directory, "chaperone.config.yaml");
  const policyFile = join(directory, "policy.yaml");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml", watch: options.watch ?? false },
      actor: { id: options.actor ?? "tester" },
      store,
      approval,
      logging: { level: options.level ?? "error" },
    }),
  );
  writeFileSync(policyFile, POLICY);
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const harness = await startHarness({
    kind: "binary",
    command: process.execPath,
    args: [BIN, "run", "--config", file],
    env,
  });
  harnesses.push(harness);
  return {
    harness,
    policyFile,
    received: () =>
      existsSync(recordFile)
        ? readFileSync(recordFile, "utf8")
            .split("\n")
            .filter((line) => line !== "")
            .map((line) =>
              Buffer.from((JSON.parse(line) as { line: string }).line, "base64").toString(),
            )
        : [],
    answer: (id) =>
      harness.expect((message) => (message as Message)["id"] === id, { timeoutMs: WAIT_MS }),
  };
}

/** A migrated schema of its own, and a store on it for the test to decide and to read with. */
async function database(): Promise<{ schema: TestSchema; store: Store }> {
  const schema = await createTestSchema(databaseUrl ?? "");
  schemas.push(schema);
  const store = createPostgresStore({ url: schema.url, maxConnections: 2 });
  stores.push(store);
  await store.migrate();
  return { schema, store };
}

/** The approvals that are pending right now, once there are `count` of them. */
async function pendingApprovals(store: Store, count = 1): Promise<Approval[]> {
  return until(
    async () => {
      const pending = await store.listApprovals({ status: "pending", at: new Date() });
      return pending.length === count ? pending : undefined;
    },
    `${String(count)} pending approval(s)`,
  );
}

async function approve(store: Store, id: string, approver = "bob"): Promise<void> {
  const decided = await store.decideApproval(
    id,
    { action: "approve", approver, grantTtlSeconds: 300, forbidSelfApproval: true },
    new Date(),
  );
  expect(decided).toMatchObject({ ok: true });
}

async function deny(store: Store, id: string): Promise<void> {
  const decided = await store.decideApproval(id, { action: "deny", approver: "bob" }, new Date());
  expect(decided).toMatchObject({ ok: true });
}

/** The events of the trail about calls and approvals, as `[type, decision, outcome]`. */
function summary(events: readonly AuditEventRecord[]): unknown[] {
  return events
    .filter((event) => event.eventType !== "gateway_start" && event.eventType !== "gateway_stop")
    .map((event) => [event.eventType, event.decision, event.outcome]);
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const harness of harnesses.splice(0)) {
    await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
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

describe.skipIf(databaseUrl === undefined)("chaperone run: calls that require approval", () => {
  it("AW-01 AW-25 a call that requires approval leaves a pending approval and an event, and reaches nobody", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const args = { path: "/tmp/report.txt", password: "hunter2" };
    await gateway.harness.send(call(1, "write_file", args));
    const [approval] = await pendingApprovals(store);
    expect(approval).toMatchObject({
      status: "pending",
      actor: "tester",
      upstream: "fake",
      tool: "write_file",
      fingerprint: fingerprint({ upstream: "fake", tool: "write_file", arguments: args }),
      argsRedacted: { path: "/tmp/report.txt", password: "[REDACTED]" },
      argsTruncated: false,
      ruleId: "reviewed",
      policyHash: HASH,
      reason: "Writes are reviewed.",
      allowedApprovers: ["bob"],
    });
    expect(approval?.id).toMatch(UUID);
    // Fifteen minutes to decide, unless the configuration says otherwise.
    expect((approval?.expiresAt.getTime() ?? 0) - (approval?.createdAt.getTime() ?? 0)).toBe(
      900_000,
    );
    const events = await until(async () => {
      const trail = await store.listAudit({});
      return trail.length === 3 ? trail : undefined;
    }, "the request to be on record");
    expect(summary(events)).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
    ]);
    expect(events[2]).toMatchObject({
      approvalId: approval?.id,
      callId: events[1]?.callId,
      requestId: "n:1",
      actor: "tester",
      tool: "write_file",
      ruleId: "reviewed",
      policyHash: HASH,
      argsRedacted: { path: "/tmp/report.txt", password: "[REDACTED]" },
      argsFingerprint: approval?.fingerprint,
    });
    // Nothing reached the upstream and the client has no answer yet.
    expect(gateway.received()).toEqual([]);
    expect(gateway.harness.messages()).toEqual([]);
    // The secret is nowhere: not in the approval, not in the trail, not in the log.
    expect(JSON.stringify([approval, events])).not.toContain("hunter2");
    expect(gateway.harness.stderrLines().join("\n")).not.toContain("hunter2");
  }, 30_000);

  it("AW-02 AW-26 AW-27 approved during the wait: the call is forwarded as it was asked about and the answer comes back", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    // Written by hand: a key twice and members out of order. What goes out is what was evaluated.
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"path":"/etc/passwd","path":"/tmp/report.txt"},"name":"write_file"}}\n',
    );
    const [approval] = await pendingApprovals(store);
    expect(approval?.argsRedacted).toEqual({ path: "/tmp/report.txt" });
    expect(gateway.received()).toEqual([]);
    await approve(store, approval?.id ?? "");
    const forwarded =
      '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"path":"/tmp/report.txt"},"name":"write_file"}}';
    expect(await gateway.answer(7)).toEqual({
      jsonrpc: "2.0",
      id: 7,
      result: { line: Buffer.from(forwarded).toString("base64") },
    });
    expect(gateway.received()).toEqual([forwarded]);
    expect((await gateway.harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

    const events = await store.listAudit({});
    expect(summary(events)).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
      ["call_decision", "approval_granted", null],
      ["call_completed", "approval_granted", "forwarded_ok"],
    ]);
    const about = events.slice(1, 5);
    expect(new Set(about.map((event) => event.callId)).size).toBe(1);
    expect(about.slice(1).map((event) => event.approvalId)).toEqual(
      Array.from({ length: 3 }, () => approval?.id),
    );
    // The grant was used once, by this gateway process.
    expect(await store.getApproval(approval?.id ?? "")).toMatchObject({
      status: "consumed",
      decidedBy: "bob",
      consumedByInstance: events[0]?.gatewayInstance,
    });
  }, 30_000);

  it("AW-03 AW-26 denied during the wait: the client is told a reviewer denied it, and nothing is forwarded", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    await deny(store, approval?.id ?? "");
    expect(await gateway.answer(1)).toEqual(
      denial(1, `A human reviewer denied this action (approval: ${approval?.id ?? ""}).`),
    );
    expect(gateway.received()).toEqual([]);
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(summary(await store.listAudit({}))).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
      ["call_completed", "approval_denied", "not_forwarded"],
    ]);
  }, 30_000);

  it("AW-04 AW-26 nobody decides within the wait: the client is told the approval is pending, and it stays open", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "quick", { n: 1 }));
    const [approval] = await pendingApprovals(store);
    expect(await gateway.answer(1)).toEqual(denial(1, pendingText(approval?.id ?? "")));
    expect(await store.getApproval(approval?.id ?? "")).toMatchObject({ status: "pending" });
    expect(gateway.received()).toEqual([]);
    // Still open: somebody can decide it after the client was answered.
    await approve(store, approval?.id ?? "", "carol");
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(summary(await store.listAudit({}))).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
      ["call_completed", "approval_pending", "not_forwarded"],
    ]);
  }, 30_000);

  it("AW-14 AW-15 the wait of the rule replaces the configured one, in both directions", async () => {
    const { schema, store } = await database();
    // Configured not to wait at all.
    const gateway = await startBinary({ driver: "postgres", url: schema.url }, { wait_seconds: 0 });
    // A rule without a wait of its own: answered at once.
    await gateway.harness.send(call(1, "unhurried", {}));
    const first = await gateway.answer(1);
    const unhurried = (await pendingApprovals(store)).find(
      (approval) => approval.tool === "unhurried",
    );
    expect(first).toEqual(denial(1, pendingText(unhurried?.id ?? "")));
    // A rule that says zero itself: the same.
    await gateway.harness.send(call(2, "at_once", {}));
    const second = await gateway.answer(2);
    const atOnce = (await pendingApprovals(store, 2)).find(
      (approval) => approval.tool === "at_once",
    );
    expect(second).toEqual(denial(2, pendingText(atOnce?.id ?? "")));
    // A rule that waits thirty seconds: held, whatever the configuration says.
    await gateway.harness.send(call(3, "write_file", {}));
    const held = (await pendingApprovals(store, 3)).find(
      (approval) => approval.tool === "write_file",
    );
    await gateway.harness.send(call(4, "echo", {}));
    await gateway.answer(4);
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([
      1, 2, 4,
    ]);
    await deny(store, held?.id ?? "");
    expect(await gateway.answer(3)).toMatchObject({ result: { isError: true } });
  }, 30_000);

  it("AW-16 an actor at its limit of pending approvals is told to try later, and no approval is created", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary(
      { driver: "postgres", url: schema.url },
      { max_pending: 2, wait_seconds: 0 },
    );
    await gateway.harness.send(call(1, "unhurried", { n: 1 }));
    await gateway.answer(1);
    await gateway.harness.send(call(2, "unhurried", { n: 2 }));
    await gateway.answer(2);
    await gateway.harness.send(call(3, "unhurried", { n: 3 }));
    expect(await gateway.answer(3)).toEqual(
      denial(3, "Too many actions are already waiting for approval. Try again later."),
    );
    expect(await store.listApprovals({})).toHaveLength(2);
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    const events = await store.listAudit({});
    expect(summary(events).slice(-2)).toEqual([
      ["call_decision", "approval_pending", null],
      ["call_completed", "deny", "not_forwarded"],
    ]);
    expect(events.at(-2)).toMatchObject({ detail: { reason: "approval_limit" }, approvalId: null });
  }, 30_000);

  it("AW-17 AW-26 a cancellation during the wait cancels the approval: no answer, nothing forwarded, and nobody can approve it afterwards", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    await gateway.harness.send({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: 1 },
    });
    await until(
      async () => (await store.getApproval(approval?.id ?? ""))?.status === "cancelled",
      "the approval to be cancelled",
    );
    const late = await store.decideApproval(
      approval?.id ?? "",
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      new Date(),
    );
    expect(late).toMatchObject({ ok: false, reason: "conflict", status: "cancelled" });
    // The gateway goes on working, and the cancelled call got no answer of any kind.
    await gateway.harness.send(call(2, "echo", {}));
    await gateway.answer(2);
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([2]);
    // The upstream saw the other call and nothing else: not even the cancellation.
    expect(gateway.received()).toHaveLength(1);
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(summary(await store.listAudit({})).slice(0, 3)).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
      ["call_completed", "approval_cancelled", "not_forwarded"],
    ]);
  }, 30_000);

  it("AW-19 the client closes its end during the wait: the gateway cancels its own approvals, records it and exits", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "write_file", { n: 1 }));
    await gateway.harness.send(call(2, "write_file", { n: 2 }));
    const approvals = await pendingApprovals(store, 2);
    expect((await gateway.harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);
    for (const approval of approvals) {
      expect(await store.getApproval(approval.id)).toMatchObject({ status: "cancelled" });
    }
    expect(gateway.received()).toEqual([]);
    const events = await store.listAudit({});
    // Both calls are closed in the trail before the gateway says it stopped.
    expect(events.at(-1)).toMatchObject({ eventType: "gateway_stop" });
    // In whichever order the two cancellations got through.
    expect(
      events
        .filter((event) => event.eventType === "call_completed")
        .map((event) => [event.decision, event.outcome, event.approvalId])
        .sort(),
    ).toEqual(
      approvals.map((approval) => ["approval_cancelled", "not_forwarded", approval.id]).sort(),
    );
  }, 30_000);

  it("AW-22 a call that waits for approval holds back neither other calls nor other messages", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    for (let id = 2; id <= 6; id += 1) {
      await gateway.harness.send(call(id, "echo", { n: id }));
      await gateway.answer(id);
    }
    await gateway.harness.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    await gateway.harness.send(call(7, "echo", {}));
    await gateway.answer(7);
    expect(gateway.received()).toHaveLength(7);
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([
      2, 3, 4, 5, 6, 7,
    ]);
    // And the waiting call is still there to be decided.
    await approve(store, approval?.id ?? "");
    expect(await gateway.answer(1)).toMatchObject({
      id: 1,
      result: { line: expect.any(String) as string },
    });
  }, 30_000);

  it("AW-11 an approval that expires while the call waits ends the wait, and cannot be decided any more", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url }, { ttl_seconds: 1 });
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    const id = approval?.id ?? "";
    expect(await gateway.answer(1)).toEqual(
      denial(
        1,
        `The approval request for this action ended without a decision (approval: ${id}). ` +
          "Retry the exact same call to ask again.",
      ),
    );
    // The gateway recorded the expiry it saw, and a decision now is a conflict.
    expect(await store.getApproval(id)).toMatchObject({ status: "expired" });
    const late = await store.decideApproval(
      id,
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      new Date(),
    );
    expect(late).toMatchObject({ ok: false, reason: "conflict", status: "expired" });
    expect(gateway.received()).toEqual([]);
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(summary(await store.listAudit({})).at(-1)).toEqual([
      "call_completed",
      "approval_expired",
      "not_forwarded",
    ]);
  }, 30_000);

  it("AW-20 the policy changes to deny between the request and the approval: the call is denied and the grant stays used", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary(
      { driver: "postgres", url: schema.url },
      {},
      { watch: true, level: "info" },
    );
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    writeFileSync(
      gateway.policyFile,
      POLICY.replace(
        "    action: require_approval\n    approval:\n      reason: Writes are reviewed.\n      wait_seconds: 30\n      approvers: [bob]\n",
        "    action: deny\n    message: Writes are closed.\n",
      ),
    );
    await gateway.harness.expectStderr((line) => line.includes('"msg":"policy reloaded"'), {
      timeoutMs: WAIT_MS,
    });
    await approve(store, approval?.id ?? "");
    expect(await gateway.answer(1)).toEqual(
      denial(1, "Blocked by policy (rule: reviewed). Writes are closed."),
    );
    expect(gateway.received()).toEqual([]);
    expect(await store.getApproval(approval?.id ?? "")).toMatchObject({ status: "consumed" });
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    const events = await store.listAudit({});
    const completed = events.find((event) => event.eventType === "call_completed");
    expect(completed).toMatchObject({
      decision: "deny",
      outcome: "not_forwarded",
      ruleId: "reviewed",
      approvalId: approval?.id,
      detail: { reason: "policy_denied" },
    });
    // The event names the policy that denied the call, not the one that asked.
    expect(completed?.policyHash).not.toBe(HASH);
  }, 30_000);

  it("AW-21 the policy changes to allow between the request and the approval: the call is forwarded", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary(
      { driver: "postgres", url: schema.url },
      {},
      { watch: true, level: "info" },
    );
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    const [approval] = await pendingApprovals(store);
    writeFileSync(
      gateway.policyFile,
      POLICY.replace(
        "    action: require_approval\n    approval:\n      reason: Writes are reviewed.\n      wait_seconds: 30\n      approvers: [bob]\n",
        "    action: allow\n",
      ),
    );
    await gateway.harness.expectStderr((line) => line.includes('"msg":"policy reloaded"'), {
      timeoutMs: WAIT_MS,
    });
    await approve(store, approval?.id ?? "");
    expect(await gateway.answer(1)).toMatchObject({
      id: 1,
      result: { line: expect.any(String) as string },
    });
    expect(gateway.received()).toEqual([JSON.stringify(call(1, "write_file", { path: "/tmp/x" }))]);
  }, 30_000);

  it("AW-32 the database goes away during the wait: when the wait is over the call ends denied, and nothing is forwarded", async () => {
    const { schema, store } = await database();
    const target = new URL(schema.url);
    const relay = await startRelay(
      target.hostname,
      Number(target.port === "" ? 5432 : target.port),
    );
    target.hostname = "127.0.0.1";
    target.port = String(relay.port);
    try {
      const gateway = await startBinary({ driver: "postgres", url: target.toString() });
      // Five seconds of wait: a database that comes back within the wait would be found again.
      await gateway.harness.send(call(1, "brief", { path: "/tmp/x" }));
      const [approval] = await pendingApprovals(store);
      await until(async () => (await store.listAudit({})).length === 3, "the request on record");
      await relay.cut();
      // Whether it was approved meanwhile cannot be read: it is not forwarded on a guess.
      await approve(store, approval?.id ?? "");
      expect(
        await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
          timeoutMs: 30_000,
        }),
      ).toEqual(denial(1, STORE_TEXT));
      expect(gateway.received()).toEqual([]);
      await gateway.harness.send(call(2, "echo", {}));
      expect(await gateway.answer(2)).toEqual(denial(2, "Blocked: the audit log is unavailable."));
      await gateway.harness.close({ timeoutMs: WAIT_MS });
      expect(gateway.received()).toEqual([]);
      const lost = gateway.harness
        .stderrLines()
        .filter((line) => line.includes("audit event could not be recorded"))
        .map((line) => (JSON.parse(line) as { event: Message }).event);
      expect(lost[0]).toMatchObject({
        event_type: "call_completed",
        decision: "deny",
        outcome: "not_forwarded",
        approval_id: approval?.id,
        detail: { reason: "approval_unavailable" },
      });
    } finally {
      await relay.cut();
    }
  }, 60_000);
});

describe.skipIf(databaseUrl === undefined)("chaperone run: grants and shared approvals", () => {
  const ARGS = { path: "/tmp/report.txt", options: { append: true, mode: "w" } };

  /** The events of the trail about calls and approvals, once there are `count` of them. */
  async function trail(store: Store, count: number): Promise<AuditEventRecord[]> {
    return until(
      async () => {
        const events = (await store.listAudit({})).filter(
          (event) => event.eventType !== "gateway_start" && event.eventType !== "gateway_stop",
        );
        return events.length >= count ? events : undefined;
      },
      `${String(count)} events about calls on record`,
    );
  }

  /**
   * Two identical calls, 1 and 2, that wait for one approval. Resolves with
   * it once the gateway has both: a call it answers afterwards was read
   * after them, and went through the trail after them.
   */
  async function twoWaiting(gateway: Running, store: Store): Promise<Approval> {
    await gateway.harness.send(call(1, "write_file", ARGS));
    await gateway.harness.send(call(2, "write_file", ARGS));
    await trail(store, 3);
    await gateway.harness.send(call("after", "echo", {}));
    await gateway.answer("after");
    const [shared] = await pendingApprovals(store);
    expect(await store.listApprovals({})).toHaveLength(1);
    if (shared === undefined) {
      throw new Error("there is no pending approval");
    }
    return shared;
  }

  /** Asks without waiting, has the approval approved, and returns it. */
  async function approvedBefore(
    gateway: Running,
    store: Store,
    grantTtlSeconds = 300,
  ): Promise<Approval> {
    await gateway.harness.send(call("first", "at_once", ARGS));
    const [approval] = await pendingApprovals(store);
    expect(await gateway.answer("first")).toEqual(denial("first", pendingText(approval?.id ?? "")));
    const decided = await store.decideApproval(
      approval?.id ?? "",
      { action: "approve", approver: "bob", grantTtlSeconds, forbidSelfApproval: true },
      new Date(),
    );
    if (!decided.ok) {
      throw new Error(`the approval was not approved: ${decided.reason}`);
    }
    return decided.approval;
  }

  it("AW-05 AW-08 AW-26 AW-27 approved after the wait was over: the identical call, its keys in another order, is forwarded and nobody is asked again", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const approval = await approvedBefore(gateway, store);
    expect(gateway.received()).toEqual([]);

    const retry = call(2, "at_once", { options: { mode: "w", append: true }, path: ARGS.path });
    await gateway.harness.send(retry);
    // What goes out is the retry as it was evaluated, not the call that was asked about.
    const forwarded = JSON.stringify(retry);
    expect(await gateway.answer(2)).toEqual({
      jsonrpc: "2.0",
      id: 2,
      result: { line: Buffer.from(forwarded).toString("base64") },
    });
    expect(gateway.received()).toEqual([forwarded]);
    await gateway.harness.close({ timeoutMs: WAIT_MS });

    const events = await store.listAudit({});
    expect(summary(events)).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", null],
      ["call_completed", "approval_pending", "not_forwarded"],
      // The retry: it asked for nothing, and the grant it used is on record before it went out.
      ["call_decision", "approval_pending", null],
      ["call_decision", "approval_granted", null],
      ["call_completed", "approval_granted", "forwarded_ok"],
    ]);
    const [, , requested, , second, granted, completed] = events;
    expect([granted?.approvalId, completed?.approvalId]).toEqual([approval.id, approval.id]);
    expect(new Set([second?.callId, granted?.callId, completed?.callId]).size).toBe(1);
    expect(second?.callId).not.toBe(requested?.callId);
    expect(second?.argsFingerprint).toBe(approval.fingerprint);
    expect(await store.listApprovals({})).toHaveLength(1);
    expect(await store.getApproval(approval.id)).toMatchObject({
      status: "consumed",
      consumedByInstance: events[0]?.gatewayInstance,
    });
  }, 30_000);

  it("AW-06 a third identical call, after the grant was used, asks again", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const approval = await approvedBefore(gateway, store);
    await gateway.harness.send(call(2, "at_once", ARGS));
    expect(await gateway.answer(2)).toMatchObject({
      result: { line: expect.any(String) as string },
    });

    await gateway.harness.send(call(3, "at_once", ARGS));
    const [again] = await pendingApprovals(store);
    expect(again?.id).not.toBe(approval.id);
    expect(await gateway.answer(3)).toEqual(denial(3, pendingText(again?.id ?? "")));
    expect(gateway.received()).toHaveLength(1);
  }, 30_000);

  it("AW-07 a call with other arguments does not use the grant, and the grant stays for the call it was given to", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const approval = await approvedBefore(gateway, store);
    const variations = [
      { ...ARGS, path: "/etc/passwd" },
      { ...ARGS, extra: true },
      { ...ARGS, path: `${ARGS.path} ` },
      { path: ARGS.path },
    ];
    for (const [n, args] of variations.entries()) {
      await gateway.harness.send(call(10 + n, "at_once", args));
      const answer = (await gateway.answer(10 + n)) as { result: { content: { text: string }[] } };
      expect(answer.result.content[0]?.text).toContain("is still pending");
      expect(answer.result.content[0]?.text).not.toContain(approval.id);
    }
    expect(await pendingApprovals(store, variations.length)).toHaveLength(variations.length);
    expect(gateway.received()).toEqual([]);
    expect(await store.getApproval(approval.id)).toMatchObject({ status: "approved" });
    // The call it was given to still goes through.
    await gateway.harness.send(call(2, "at_once", ARGS));
    expect(await gateway.answer(2)).toMatchObject({
      result: { line: expect.any(String) as string },
    });
  }, 30_000);

  it("AW-09 the identical call of a gateway that runs for another actor does not use the grant", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const approval = await approvedBefore(gateway, store);
    const other = await startBinary(
      { driver: "postgres", url: schema.url },
      {},
      { actor: "other" },
    );
    await other.harness.send(call(2, "at_once", ARGS));
    const [theirs] = await pendingApprovals(store);
    expect(theirs).toMatchObject({ actor: "other", fingerprint: approval.fingerprint });
    expect(await other.answer(2)).toEqual(denial(2, pendingText(theirs?.id ?? "")));
    expect(other.received()).toEqual([]);
    expect(await store.getApproval(approval.id)).toMatchObject({ status: "approved" });
  }, 30_000);

  it("AW-10 a grant that ran out is not used: the call asks again", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const approval = await approvedBefore(gateway, store, 1);
    await until(
      async () => (await store.findGrant(approval.fingerprint, "tester", new Date())) === null,
      "the grant to run out",
    );
    await gateway.harness.send(call(2, "at_once", ARGS));
    const [again] = await pendingApprovals(store);
    expect(again?.id).not.toBe(approval.id);
    expect(await gateway.answer(2)).toEqual(denial(2, pendingText(again?.id ?? "")));
    expect(gateway.received()).toEqual([]);
    expect(await store.getApproval(approval.id)).toMatchObject({ consumedAt: null });
  }, 30_000);

  it("AW-12 AW-13 two identical calls at once share one approval; approved, one is forwarded and the other asks again", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    await gateway.harness.send(call(1, "write_file", ARGS));
    await gateway.harness.send(call(2, "write_file", ARGS));
    // Two decisions, one request.
    expect(summary(await trail(store, 3)).sort()).toEqual([
      ["approval_requested", "approval_pending", null],
      ["call_decision", "approval_pending", null],
      ["call_decision", "approval_pending", null],
    ]);
    const [shared] = await pendingApprovals(store);
    expect(await store.listApprovals({})).toHaveLength(1);
    expect(gateway.harness.messages()).toEqual([]);

    await approve(store, shared?.id ?? "");
    const [again] = await pendingApprovals(store);
    expect(again?.id).not.toBe(shared?.id);
    expect(again).toMatchObject({ fingerprint: shared?.fingerprint, actor: "tester" });
    await until(() => gateway.received().length === 1, "one call to be forwarded");
    const through = JSON.parse(gateway.received()[0] ?? "null") as Message;
    expect(await gateway.answer(through["id"] as number)).toMatchObject({
      result: { line: expect.any(String) as string },
    });
    // The other call waits for the approval it asked for in its turn.
    const held = through["id"] === 1 ? 2 : 1;
    await deny(store, again?.id ?? "");
    expect(await gateway.answer(held)).toEqual(
      denial(held, `A human reviewer denied this action (approval: ${again?.id ?? ""}).`),
    );
    expect(gateway.received()).toHaveLength(1);
    expect(await store.getApproval(shared?.id ?? "")).toMatchObject({ status: "consumed" });
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    const events = await store.listAudit({});
    expect(events.filter((event) => event.eventType === "approval_requested")).toHaveLength(2);
    expect(summary(events.filter((event) => event.eventType === "call_completed")).sort()).toEqual([
      ["call_completed", "approval_denied", "not_forwarded"],
      ["call_completed", "approval_granted", "forwarded_ok"],
    ]);
  }, 30_000);

  it("AW-12 AW-13 two gateways of one actor share the approval of an identical call, and one of them uses the grant", async () => {
    const { schema, store } = await database();
    const gateways = [
      await startBinary({ driver: "postgres", url: schema.url }),
      await startBinary({ driver: "postgres", url: schema.url }),
    ] as const;
    await Promise.all(gateways.map((gateway) => gateway.harness.send(call(1, "write_file", ARGS))));
    await trail(store, 3);
    const [shared] = await pendingApprovals(store);
    expect(await store.listApprovals({})).toHaveLength(1);

    await approve(store, shared?.id ?? "");
    const [again] = await pendingApprovals(store);
    expect(again?.id).not.toBe(shared?.id);
    await until(
      () => gateways.some((gateway) => gateway.received().length === 1),
      "one gateway to forward the call",
    );
    expect(gateways.map((gateway) => gateway.received().length).sort()).toEqual([0, 1]);
    expect(await store.listApprovals({})).toHaveLength(2);
  }, 30_000);

  it("AW-18 AW-26 one of two calls that wait for an approval is cancelled: the approval stays, and the other call is forwarded once it is approved", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const shared = await twoWaiting(gateway, store);
    await gateway.harness.send({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: 1 },
    });
    const events = await until(async () => {
      const ended = (await store.listAudit({})).filter(
        (event) => event.eventType === "call_completed" && event.requestId === "n:1",
      );
      return ended.length === 1 ? ended : undefined;
    }, "the cancelled call to be on record");
    expect(events[0]).toMatchObject({
      decision: "approval_cancelled",
      outcome: "not_forwarded",
      approvalId: shared.id,
    });
    expect(await store.getApproval(shared.id)).toMatchObject({ status: "pending" });

    await approve(store, shared.id);
    expect(await gateway.answer(2)).toMatchObject({
      result: { line: expect.any(String) as string },
    });
    const forwarded = gateway.received().map((line) => (JSON.parse(line) as Message)["id"]);
    expect(forwarded).toEqual(["after", 2]);
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([
      "after",
      2,
    ]);
    expect(await store.listApprovals({})).toHaveLength(1);
  }, 30_000);

  it("AW-18 both calls that wait for an approval are cancelled: the approval is cancelled with the last", async () => {
    const { schema, store } = await database();
    const gateway = await startBinary({ driver: "postgres", url: schema.url });
    const shared = await twoWaiting(gateway, store);
    for (const requestId of [2, 1]) {
      await gateway.harness.send({
        jsonrpc: "2.0",
        method: "notifications/cancelled",
        params: { requestId },
      });
    }
    await until(
      async () => (await store.getApproval(shared.id))?.status === "cancelled",
      "the approval to be cancelled",
    );
    expect(gateway.received()).toHaveLength(1);
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([
      "after",
    ]);
  }, 30_000);
});

describe("chaperone run: calls that require approval with the memory store", () => {
  it("AW-28 the call is denied in the words of that store, at once, and nobody is asked", async () => {
    const gateway = await startBinary({ driver: "memory" });
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x" }));
    expect(await gateway.answer(1)).toEqual(denial(1, "approvals require the postgres store"));
    expect(gateway.received()).toEqual([]);
    await gateway.harness.close({ timeoutMs: WAIT_MS });
    const events = gateway.harness
      .stderrLines()
      .filter((line) => line.includes('"msg":"audit event"'))
      .map((line) => (JSON.parse(line) as { event: Message }).event);
    expect(events.map((event) => [event["event_type"], event["decision"]])).toEqual([
      ["gateway_start", null],
      ["call_decision", "deny"],
      ["call_completed", "deny"],
      ["gateway_stop", null],
    ]);
    expect(events[1]).toMatchObject({ detail: { reason: "approval_unavailable" } });
  }, 30_000);
});
