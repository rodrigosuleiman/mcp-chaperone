import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { createPostgresStore } from "../../../src/store/index.js";
import type { Approval, Store } from "../../../src/store/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import type { TestSchema } from "../../fixtures/postgres.js";
import { createTestSchema, testDatabaseUrl } from "../../fixtures/postgres.js";
import type { WebhookRequest, WebhookServer } from "../../fixtures/webhook.js";
import { startWebhook, unusedWebhookUrl } from "../../fixtures/webhook.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const scratch = mkdtempSync(join(tmpdir(), "approval-notify-test-"));
const databaseUrl = testDatabaseUrl();

const POLICY = `version: 1
default: deny
rules:
  - id: at-once
    tool: at_once
    action: require_approval
    approval:
      reason: Writes are reviewed.
      wait_seconds: 0
  - id: held
    tool: held
    action: require_approval
    approval:
      wait_seconds: 30
  - id: echo
    tool: echo
    action: allow
`;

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

function call(id: number, name: string, args: unknown = {}): Message {
  return { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } };
}

function pendingAnswer(id: number, approvalId: string): Message {
  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [
        {
          type: "text",
          text:
            `This action requires human approval and is still pending (approval: ${approvalId}). ` +
            "Do not change the arguments. Retry the exact same call after it has been approved.",
        },
      ],
      isError: true,
    },
  };
}

const ECHO: FakeUpstreamScript = { rules: [{ method: "tools/call", do: [{ type: "echo" }] }] };
const harnesses: Harness[] = [];
const schemas: TestSchema[] = [];
const stores: Store[] = [];
const servers: WebhookServer[] = [];
let cases = 0;

interface Running {
  readonly harness: Harness;
  readonly store: Store;
  /** The lines the upstream has received. */
  received(): string[];
  /** Sends a call and resolves with its answer. */
  ask(id: number, name: string, args?: unknown): Promise<unknown>;
  /** The log records about notifications. */
  notices(): Record<string, unknown>[];
  /** The one approval that is pending for these arguments. */
  pending(args: unknown): Promise<Approval>;
}

async function webhook(respond?: (request: WebhookRequest) => void): Promise<WebhookServer> {
  const server = await startWebhook(respond);
  servers.push(server);
  return server;
}

/** The compiled gateway on a schema of its own, with the given notification settings. */
async function gateway(notify: Record<string, unknown> | undefined): Promise<Running> {
  cases += 1;
  const directory = join(scratch, `case-${String(cases)}`);
  mkdirSync(directory);
  const schema = await createTestSchema(databaseUrl ?? "");
  schemas.push(schema);
  const store = createPostgresStore({ url: schema.url, maxConnections: 2 });
  stores.push(store);
  await store.migrate();

  const recordFile = join(directory, "received.jsonl");
  const fake = fakeUpstreamCommand({ ...ECHO, recordFile });
  const file = join(directory, "chaperone.config.yaml");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml", watch: false },
      actor: { id: "tester" },
      store: { driver: "postgres", url: schema.url },
      approval: notify === undefined ? {} : { notify },
      logging: { level: "warn" },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), POLICY);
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
    store,
    received: () =>
      existsSync(recordFile)
        ? readFileSync(recordFile, "utf8")
            .split("\n")
            .filter((line) => line !== "")
            .map((line) =>
              Buffer.from((JSON.parse(line) as { line: string }).line, "base64").toString(),
            )
        : [],
    ask: async (id, name, args) => {
      await harness.send(call(id, name, args));
      return harness.expect((message) => (message as Message)["id"] === id, {
        timeoutMs: WAIT_MS,
      });
    },
    notices: () =>
      harness
        .stderrLines()
        .filter((line) => line.startsWith("{"))
        .map((line) => JSON.parse(line) as Record<string, unknown>)
        .filter((record) => record["component"] === "notify"),
    pending: (args) =>
      until(async () => {
        const pending = await store.listApprovals({ status: "pending", at: new Date() });
        return pending.find(
          (approval) => JSON.stringify(approval.argsRedacted) === JSON.stringify(args),
        );
      }, "the pending approval"),
  };
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  // The servers first: a gateway that stops waits for the notifications a webhook still holds.
  for (const server of servers.splice(0)) {
    await server.close();
  }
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

describe.skipIf(databaseUrl === undefined)("chaperone run: approval notifications", () => {
  it("AW-29 the webhook is told once when an approval is created, without the arguments", async () => {
    const server = await webhook();
    const g = await gateway({ webhook_url: server.url });
    const args = { path: "/srv/report.txt", password: "hunter2" };
    const answer = await g.ask(1, "at_once", args);
    const approval = await g.pending({ path: "/srv/report.txt", password: "[REDACTED]" });
    expect(answer).toEqual(pendingAnswer(1, approval.id));

    const [request] = await until(
      () => server.requests.length > 0 && server.requests,
      "the notification",
    );
    expect(request?.method).toBe("POST");
    expect(request?.path).toBe("/hook");
    expect(request?.headers["content-type"]).toBe("application/json; charset=utf-8");
    expect(JSON.parse(request?.body ?? "")).toEqual({
      text:
        "Approval needed: `at_once` on `fake` requested by `tester` (rule `at-once`). " +
        `http://127.0.0.1:8787/approvals/${approval.id}`,
    });
    for (const part of ["report.txt", "hunter2", "password", "REDACTED"]) {
      expect(request?.body).not.toContain(part);
    }

    // The approval is on record before anybody is told about it.
    const events = await g.store.listAudit({});
    expect(
      events.filter((event) => event.eventType === "approval_requested").map((e) => e.approvalId),
    ).toEqual([approval.id]);
    // An allowed call afterwards: by then a second notification would have arrived.
    await g.ask(2, "echo", { n: 1 });
    expect(server.requests).toHaveLength(1);
    expect(g.notices()).toEqual([]);
    expect(g.received()).toHaveLength(1);
  });

  it("AW-29 NT-02 NT-04 the json format carries the fields, the link of the configured interface and, when asked, the redacted arguments", async () => {
    const server = await webhook();
    const g = await gateway({
      webhook_url: server.url,
      format: "json",
      ui_base_url: "https://ops.example.test/chaperone/",
      include_args: true,
    });
    await g.ask(1, "at_once", { path: "/srv/report.txt", password: "hunter2" });
    const approval = await g.pending({ path: "/srv/report.txt", password: "[REDACTED]" });
    const [request] = await until(
      () => server.requests.length > 0 && server.requests,
      "the notification",
    );
    expect(JSON.parse(request?.body ?? "")).toEqual({
      id: approval.id,
      actor: "tester",
      upstream: "fake",
      tool: "at_once",
      rule_id: "at-once",
      reason: "Writes are reviewed.",
      expires_at: approval.expiresAt.toISOString(),
      url: `https://ops.example.test/chaperone/approvals/${approval.id}`,
      args: { path: "/srv/report.txt", password: "[REDACTED]" },
      args_truncated: false,
    });
    expect(request?.body).not.toContain("hunter2");
  });

  it("AW-30 a webhook that holds its answer delays nothing: the call is answered, an approval during the wait goes through, other calls go on", async () => {
    const server = await webhook(() => undefined);
    const g = await gateway({ webhook_url: server.url, timeout_ms: 600_000 });

    // Answered as pending while the notification is still unanswered.
    const first = await g.ask(1, "at_once", { n: 1 });
    const approval = await g.pending({ n: 1 });
    expect(first).toEqual(pendingAnswer(1, approval.id));
    const [request] = await until(
      () => server.requests.length > 0 && server.requests,
      "the notification",
    );
    expect(request?.answered()).toBe(false);

    // A call that waits is approved and forwarded, its own notification unanswered too.
    await g.harness.send(call(2, "held", { n: 2 }));
    const held = await g.pending({ n: 2 });
    await until(() => server.requests.length === 2, "the second notification");
    const decided = await g.store.decideApproval(
      held.id,
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      new Date(),
    );
    expect(decided).toMatchObject({ ok: true });
    await g.harness.expect((message) => (message as Message)["id"] === 2, { timeoutMs: WAIT_MS });
    await g.ask(3, "echo", { n: 3 });
    expect(g.received().map((line) => (JSON.parse(line) as Message)["id"])).toEqual([2, 3]);

    expect(server.requests.map((held) => held.answered())).toEqual([false, false]);
    expect(g.notices()).toEqual([]);
  });

  it("AW-30 a webhook that is not there is a warning: the call is answered as pending and the gateway runs on", async () => {
    const g = await gateway({ webhook_url: await unusedWebhookUrl() });
    const answer = await g.ask(1, "at_once", { n: 1 });
    const approval = await g.pending({ n: 1 });
    expect(answer).toEqual(pendingAnswer(1, approval.id));
    const [notice] = await until(() => g.notices().length > 0 && g.notices(), "the warning");
    expect(notice).toMatchObject({
      level: "warn",
      approval: approval.id,
      reason: "network",
      msg: "approval notification not delivered: the approval is pending all the same",
    });
    // Neither the address of the webhook nor what the network said is in the log.
    expect(g.harness.stderrLines().join("\n")).not.toMatch(/127\.0\.0\.1:\d+\/hook|ECONNREFUSED/);
    // The approval can be decided, and the gateway still serves calls.
    await g.ask(2, "echo", { n: 2 });
    expect(g.received()).toHaveLength(1);
    expect(await g.store.getApproval(approval.id)).toMatchObject({ status: "pending" });
  });

  it("AW-30 a webhook that does not answer in time is given up, with a warning", async () => {
    const server = await webhook(() => undefined);
    const g = await gateway({ webhook_url: server.url, timeout_ms: 300 });
    await g.ask(1, "at_once", { n: 1 });
    const approval = await g.pending({ n: 1 });
    const [notice] = await until(() => g.notices().length > 0 && g.notices(), "the warning");
    expect(notice).toMatchObject({ level: "warn", approval: approval.id, reason: "timeout" });
    // On a slow machine the limit may pass before the request has arrived: never more than one.
    expect(server.requests.length).toBeLessThanOrEqual(1);
    expect(server.requests.every((request) => !request.answered())).toBe(true);
    await g.ask(2, "echo", { n: 2 });
    expect(g.notices()).toHaveLength(1);
  });

  it("AW-30 a webhook that answers with an error or a redirection is not asked again, and nothing is sent elsewhere", async () => {
    const elsewhere = await webhook();
    const answers = [500, 302];
    const server = await webhook((request) => {
      request.answer(answers.shift() ?? 200, { location: elsewhere.url });
    });
    const g = await gateway({ webhook_url: server.url });
    await g.ask(1, "at_once", { n: 1 });
    await g.ask(2, "at_once", { n: 2 });
    const notices = await until(() => g.notices().length === 2 && g.notices(), "two warnings");
    expect(notices.map((notice) => [notice["reason"], notice["status"]])).toEqual([
      ["status", 500],
      ["network", undefined],
    ]);
    await g.ask(3, "echo", { n: 3 });
    expect(server.requests).toHaveLength(2);
    expect(elsewhere.requests).toEqual([]);
  });

  it("AW-31 the webhook is not told again when the approval is reused, nor when its grant is used", async () => {
    const server = await webhook();
    const g = await gateway({ webhook_url: server.url });
    const args = { mode: "w", path: "/srv/report.txt" };
    const first = await g.ask(1, "at_once", args);
    const approval = await g.pending(args);
    // The identical call, its keys in another order: the same approval, and nobody is told.
    expect(await g.ask(2, "at_once", { path: "/srv/report.txt", mode: "w" })).toEqual({
      ...(first as Message),
      id: 2,
    });

    // Approved after the fact; the identical call uses the grant: nobody is told.
    const decided = await g.store.decideApproval(
      approval.id,
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      new Date(),
    );
    expect(decided).toMatchObject({ ok: true });
    await g.ask(3, "at_once", args);
    expect(g.received()).toHaveLength(1);

    // Another call is another approval: its notification is the second one, not the fourth.
    await g.ask(4, "at_once", { path: "/srv/other.txt" });
    const other = await g.pending({ path: "/srv/other.txt" });
    await until(() => server.requests.length >= 2, "the second notification");
    await g.ask(5, "echo", {});
    expect(
      server.requests.map((request) =>
        (JSON.parse(request.body) as { text: string }).text.split("/approvals/").at(-1),
      ),
    ).toEqual([approval.id, other.id]);
  });

  it("without a webhook in the configuration nobody is told, and nothing is logged about it", async () => {
    const g = await gateway({ format: "json" });
    const answer = await g.ask(1, "at_once", { n: 1 });
    const approval = await g.pending({ n: 1 });
    expect(answer).toEqual(pendingAnswer(1, approval.id));
    await g.ask(2, "echo", {});
    expect(g.notices()).toEqual([]);
  });

  it("a notification the webhook has not answered does not keep the gateway from stopping", async () => {
    const server = await webhook(() => undefined);
    const g = await gateway({ webhook_url: server.url, timeout_ms: 600_000 });
    await g.ask(1, "at_once", { n: 1 });
    await until(() => server.requests.length === 1, "the notification");
    // Three seconds at most, whatever the time limit of the notification.
    const exit = await g.harness.close({ timeoutMs: WAIT_MS });
    expect(exit.code).toBe(0);
    expect(await g.pending({ n: 1 })).toMatchObject({ status: "pending" });
    expect(g.notices()).toMatchObject([{ level: "warn", reason: "stopped" }]);
  });
});
