import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { createAuditor, verifyChain } from "../../../src/audit/index.js";
import type { UnrecordedProblem } from "../../../src/audit/index.js";
import type { ProxyExit, ProxyUpstream } from "../../../src/proxy/index.js";
import { StdioProxy } from "../../../src/proxy/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import { createMemoryStore, createPostgresStore, StoreError } from "../../../src/store/index.js";
import type { AuditEventInput, AuditEventRecord, Store } from "../../../src/store/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";
import { enforcerFor, policyOf } from "../../fixtures/enforcement.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import type { TestSchema } from "../../fixtures/postgres.js";
import { createTestSchema, testDatabaseUrl } from "../../fixtures/postgres.js";
import { startRelay } from "../../fixtures/relay.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const scratch = mkdtempSync(join(tmpdir(), "audit-test-"));
const databaseUrl = testDatabaseUrl();

const POLICY = `version: 1
default: deny
rules:
  - id: no-drop
    tool: query
    when:
      arg: sql
      matches: "(?i)drop"
    action: deny
  - id: read-only
    tool: query
    when:
      arg: sql
      matches: "^select "
    action: allow
  - id: echo
    tool: echo
    action: allow
`;
const HASH = policyOf(POLICY).hash;
const INSTANCE = "00000000-0000-4000-8000-000000000001";
const START = Date.UTC(2026, 11, 28, 4, 0, 0);
const AUDIT_TEXT = "Blocked: the audit log is unavailable.";
const RESULT_MARKER = "RESULT-CONTENT-7c1e";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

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

function toolResult(id: number | string): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text: RESULT_MARKER }] },
  });
}

function denial(id: number | string, text: string): Message {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

// --- the proxy, the enforcer and the auditor in this process, on a real store ----------

/** Where the trail of one test is kept, and how to take it away. */
interface Trail {
  /** What the gateway writes to. */
  readonly store: Store;
  /** Reads the trail on connections of its own, also after `sever()`. */
  readonly reader: Store;
  /** Makes the store unusable for the gateway. */
  sever(): Promise<void>;
  close(): Promise<void>;
}

interface Driver {
  readonly name: string;
  open(): Promise<Trail>;
}

const memoryDriver: Driver = {
  name: "memory",
  open: () => {
    const memory = createMemoryStore();
    let severed = false;
    return Promise.resolve({
      // The memory store has no connection to lose: this stands in for losing one.
      store: {
        ...memory,
        appendAudit: (event) =>
          severed ? Promise.reject(new StoreError("unavailable")) : memory.appendAudit(event),
      },
      reader: memory,
      sever: () => {
        severed = true;
        return Promise.resolve();
      },
      close: () => memory.close(),
    });
  },
};

/** The gateway reaches the database through a relay, which the test can cut. */
function postgresDriver(url: string): Driver {
  return {
    name: "postgres",
    open: async () => {
      const schema = await createTestSchema(url);
      const reader = createPostgresStore({ url: schema.url, maxConnections: 1 });
      await reader.migrate();
      const target = new URL(schema.url);
      const relay = await startRelay(
        target.hostname,
        Number(target.port === "" ? 5432 : target.port),
      );
      target.hostname = "127.0.0.1";
      target.port = String(relay.port);
      const store = createPostgresStore({ url: target.toString(), connectTimeoutMs: 2000 });
      return {
        store,
        reader,
        sever: () => relay.cut(),
        close: async () => {
          await store.close();
          await relay.cut();
          await reader.close();
          await schema.drop();
        },
      };
    },
  };
}

const drivers: Driver[] = [
  memoryDriver,
  ...(databaseUrl === undefined ? [] : [postgresDriver(databaseUrl)]),
];

const CLEAN_EXIT: UpstreamExit = {
  code: 0,
  signal: null,
  stopRequested: false,
  escalation: "none",
  producedOutput: true,
  failure: undefined,
  abandoned: false,
};

class StubUpstream implements ProxyUpstream {
  readonly exited: Promise<UpstreamExit>;
  readonly lines: string[] = [];
  /** Runs when a line arrives, before the proxy is told it was taken. */
  onReceive: (line: string) => Promise<void> = () => Promise.resolve();
  #resolveExited: (exit: UpstreamExit) => void = () => undefined;

  constructor() {
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
  }

  async sendRaw(line: Uint8Array): Promise<void> {
    const text = new TextDecoder().decode(line);
    this.lines.push(text);
    await this.onReceive(text);
  }

  stop(): Promise<UpstreamExit> {
    this.#resolveExited(CLEAN_EXIT);
    return this.exited;
  }

  end(code: number): void {
    this.#resolveExited({ ...CLEAN_EXIT, code });
  }
}

interface Gateway {
  readonly trail: Trail;
  readonly upstream: StubUpstream;
  readonly done: Promise<ProxyExit>;
  /** Events that did not get into the trail, with why. */
  readonly unrecorded: [AuditEventInput, UnrecordedProblem][];
  /** Moves the gateway's clock. */
  advance(ms: number): void;
  send(message: unknown): void;
  /** Hands a line to the gateway as the upstream's. */
  answer(line: string): Promise<void>;
  replies(): Message[];
  /** The trail, oldest first, read on a connection the gateway does not use. */
  events(): Promise<AuditEventRecord[]>;
  /** Waits until the trail holds this many events. */
  recorded(count: number): Promise<AuditEventRecord[]>;
}

const trails: Trail[] = [];

async function startGateway(
  driver: Driver,
  onFailure: "deny" | "allow" = "deny",
): Promise<Gateway> {
  const trail = await driver.open();
  trails.push(trail);
  const redactor = createRedactor({ maxArgBytes: 200 });
  if (!redactor.ok) {
    throw new Error("the redactor of the tests could not be created");
  }
  let time = START;
  const unrecorded: [AuditEventInput, UnrecordedProblem][] = [];
  const audit = createAuditor({
    store: trail.store,
    redactor: redactor.redactor,
    onFailure,
    gatewayInstance: INSTANCE,
    actor: "alice",
    osUser: "svc-agent",
    upstream: "warehouse",
    policyHash: () => HASH,
    now: () => new Date(time),
    onUnrecorded: (event, problem) => unrecorded.push([event, problem]),
  });
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  output.on("data", (chunk: Buffer) => {
    text += chunk.toString("utf8");
  });
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: 65_536,
    enforce: enforcerFor(POLICY),
    audit,
  });
  const upstream = new StubUpstream();
  const events = (): Promise<AuditEventRecord[]> => trail.reader.listAudit({ limit: 1000 });
  return {
    trail,
    upstream,
    done: proxy.run(upstream),
    unrecorded,
    advance: (ms) => {
      time += ms;
    },
    send: (message) => {
      input.write(`${JSON.stringify(message)}\n`);
    },
    answer: async (line) => {
      await proxy.onUpstreamFrame({
        type: "message",
        raw: new TextEncoder().encode(line),
        value: JSON.parse(line) as unknown,
      });
    },
    replies: () =>
      text
        .split("\n")
        .slice(0, -1)
        .map((line) => JSON.parse(line) as Message),
    events,
    recorded: (count) =>
      until(
        async () => {
          const found = await events();
          return found.length >= count && found;
        },
        `${String(count)} audit events`,
      ),
  };
}

afterEach(async () => {
  for (const trail of trails.splice(0)) {
    await trail.close().catch(() => undefined);
  }
});

describe.each(drivers)("the audit trail of tool calls, $name store", (driver) => {
  it("AU-01 AU-04 AU-09 an allowed call leaves a decision and a completion with the same call id", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(7, "query", { sql: "select 1" }));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    gateway.advance(125);
    const answer = toolResult(7);
    await gateway.answer(answer);
    const [decision, completion] = await gateway.recorded(2);

    const common = {
      gatewayInstance: INSTANCE,
      actor: "alice",
      osUser: "svc-agent",
      upstream: "warehouse",
      requestId: "n:7",
      tool: "query",
      ruleId: "read-only",
      policyHash: HASH,
      decision: "allow",
      clientName: null,
      clientVersion: null,
      protocolVersion: null,
      traceId: null,
      approvalId: null,
      decidedBy: null,
      detail: null,
    };
    expect(decision).toMatchObject({
      ...common,
      eventType: "call_decision",
      ts: new Date(START),
      argsRedacted: { sql: "select 1" },
      argsTruncated: false,
      outcome: null,
      durationMs: null,
      resultBytes: null,
    });
    expect(decision?.callId).toMatch(UUID);
    expect(decision?.argsFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(completion).toMatchObject({
      ...common,
      eventType: "call_completed",
      ts: new Date(START + 125),
      callId: decision?.callId,
      argsFingerprint: decision?.argsFingerprint,
      argsRedacted: null,
      outcome: "forwarded_ok",
      durationMs: 125,
      resultBytes: Buffer.byteLength(answer),
    });
    // Chained: the completion follows the decision.
    expect(completion?.prevHash).toBe(decision?.hash);
    expect(gateway.replies()).toEqual([JSON.parse(answer)]);
    expect(gateway.unrecorded).toEqual([]);
  });

  it("AU-02 the decision is already in the trail, for anyone to read, when the upstream receives the call", async () => {
    const gateway = await startGateway(driver);
    let seen: AuditEventRecord[] | undefined;
    gateway.upstream.onReceive = async () => {
      // Asked by the upstream itself, on a connection that is not the gateway's.
      seen = await gateway.events();
    };
    gateway.send(call(1, "echo", { text: "hi" }));
    await until(() => seen, "the upstream to have looked at the trail");
    expect(
      seen?.map((event) => [event.eventType, event.decision, event.tool, event.requestId]),
    ).toEqual([["call_decision", "allow", "echo", "n:1"]]);
  });

  it("AU-03 a denied call leaves both events, says it was not forwarded, and reaches nobody", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call("d", "query", { sql: "DROP TABLE users" }));
    const [decision, completion] = await gateway.recorded(2);
    expect(decision).toMatchObject({
      eventType: "call_decision",
      decision: "deny",
      ruleId: "no-drop",
      tool: "query",
      requestId: "s:d",
      argsRedacted: { sql: "DROP TABLE users" },
      outcome: null,
    });
    expect(completion).toMatchObject({
      eventType: "call_completed",
      callId: decision?.callId,
      decision: "deny",
      ruleId: "no-drop",
      outcome: "not_forwarded",
      resultBytes: null,
    });
    expect(gateway.upstream.lines).toEqual([]);
    expect(gateway.replies()).toEqual([denial("d", "Blocked by policy (rule: no-drop).")]);
  });

  it("AU-05 a legacy client is recorded by the name it gave and the revision the upstream chose", async () => {
    const gateway = await startGateway(driver);
    gateway.send({
      jsonrpc: "2.0",
      id: 0,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "claude-desktop", version: "1.2.3" },
      },
    });
    await until(() => gateway.upstream.lines.length === 1, "the handshake");
    await gateway.answer(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 0,
        result: { protocolVersion: "2025-06-18", capabilities: {} },
      }),
    );
    gateway.send(call(1, "echo"));
    gateway.send(call(2, "unknown"));
    const events = await gateway.recorded(3);
    for (const event of events) {
      expect(event).toMatchObject({
        clientName: "claude-desktop",
        clientVersion: "1.2.3",
        protocolVersion: "2025-06-18",
      });
    }
  });

  it("AU-06 AU-07 a modern request is recorded by what it says of itself, with its trace id", async () => {
    const gateway = await startGateway(driver);
    const meta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "agent-sdk", version: "9.0" },
      traceparent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
    };
    gateway.send(call(1, "echo", {}, meta));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    await gateway.answer(toolResult(1));
    gateway.send(call(2, "echo", {}, { traceparent: "not-a-trace" }));
    const events = await gateway.recorded(3);
    for (const event of events.slice(0, 2)) {
      expect(event).toMatchObject({
        clientName: "agent-sdk",
        clientVersion: "9.0",
        protocolVersion: "2026-07-28",
        traceId: "0af7651916cd43dd8448eb211c80319c",
      });
    }
    // A request without a revision of its own is a legacy one, and a malformed trace context is none.
    expect(events[2]).toMatchObject({ requestId: "n:2", clientName: null, traceId: null });
  });

  it("AU-08 arguments are recorded redacted and cut, and forwarded as they came", async () => {
    const gateway = await startGateway(driver);
    const args = {
      text: "x".repeat(300),
      password: "hunter2",
      note: "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here",
      nested: { api_key: ["sk-live-1", "sk-live-2"] },
    };
    gateway.send(call(1, "echo", args));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    const [decision] = await gateway.recorded(1);
    expect(decision).toMatchObject({
      argsRedacted: {
        text: "[TRUNCATED 300 bytes]",
        password: "[REDACTED]",
        note: "token [REDACTED] here",
        nested: { api_key: "[REDACTED]" },
      },
      argsTruncated: true,
    });
    const recorded = JSON.stringify(decision);
    for (const secret of ["hunter2", "eyJhbGci", "sk-live"]) {
      expect(recorded).not.toContain(secret);
    }
    // What the upstream got is the call itself.
    expect(JSON.parse(gateway.upstream.lines[0] ?? "")).toEqual(call(1, "echo", args));
  });

  it("AU-10 nothing of a result is recorded but its size and how the call ended", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo"));
    gateway.send(call(2, "echo"));
    await until(() => gateway.upstream.lines.length === 2, "the forwarded calls");
    await gateway.answer(toolResult(1));
    const failed = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      result: { content: [{ type: "text", text: RESULT_MARKER }], isError: true },
    });
    await gateway.answer(failed);
    const events = await gateway.recorded(4);
    expect(events.map((event) => event.outcome)).toEqual([
      null,
      null,
      "forwarded_ok",
      "forwarded_tool_error",
    ]);
    expect(JSON.stringify(events)).not.toContain(RESULT_MARKER);
    expect(events[3]?.resultBytes).toBe(Buffer.byteLength(failed));
  });

  it("AU-11 with the store gone, an allowed call is denied in the words of the audit and nothing is forwarded", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo"));
    await until(() => gateway.upstream.lines.length === 1, "the first call");
    await gateway.answer(toolResult(1));
    await gateway.recorded(2);

    await gateway.trail.sever();
    gateway.send(call(2, "echo", { text: "hi" }));
    await until(() => gateway.replies().length === 2, "the answer");
    expect(gateway.replies()[1]).toEqual(denial(2, AUDIT_TEXT));
    expect(gateway.upstream.lines).toHaveLength(1);
    // A denied call is still answered as the policy says.
    gateway.send(call(3, "query", { sql: "drop table t" }));
    await until(() => gateway.replies().length === 3, "the denial");
    expect(gateway.replies()[2]).toEqual(denial(3, "Blocked by policy (rule: no-drop)."));

    expect(await gateway.events()).toHaveLength(2);
    expect(
      gateway.unrecorded.map(([event, problem]) => [event.eventType, event.decision, problem]),
    ).toEqual([
      ["call_decision", "allow", "unavailable"],
      ["call_completed", "error", "unavailable"],
      ["call_decision", "deny", "unavailable"],
      ["call_completed", "deny", "unavailable"],
    ]);
  }, 30_000);

  it("AU-12 with the store gone and failures let through, the call is forwarded and the event handed over", async () => {
    const gateway = await startGateway(driver, "allow");
    await gateway.trail.sever();
    gateway.send(call(1, "echo", { password: "hunter2" }));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    await gateway.answer(toolResult(1));
    expect(gateway.replies()).toEqual([JSON.parse(toolResult(1))]);
    await until(() => gateway.unrecorded.length === 2, "both events to be handed over");
    expect(gateway.unrecorded[0]?.[0]).toMatchObject({
      eventType: "call_decision",
      decision: "allow",
      tool: "echo",
      argsRedacted: { password: "[REDACTED]" },
    });
    expect(gateway.unrecorded[1]?.[0]).toMatchObject({
      eventType: "call_completed",
      outcome: "forwarded_ok",
    });
    expect(await gateway.events()).toEqual([]);
  }, 30_000);

  it("AU-13 a completion that cannot be recorded leaves the client's answer as it is", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo"));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    await gateway.recorded(1);
    await gateway.trail.sever();
    const answer = toolResult(1);
    await gateway.answer(answer);
    expect(gateway.replies()).toEqual([JSON.parse(answer)]);
    expect(
      gateway.unrecorded.map(([event, problem]) => [event.eventType, event.outcome, problem]),
    ).toEqual([["call_completed", "forwarded_ok", "unavailable"]]);
    // What is left is a decision without its pair.
    expect((await gateway.events()).map((event) => event.eventType)).toEqual(["call_decision"]);
  }, 30_000);

  it("AU-16 a malformed call is recorded as denied under the reserved rule id, without arguments", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo", ["not", "an", "object"]));
    gateway.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: 7 } });
    gateway.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "echo" } });
    gateway.send({ jsonrpc: "2.0", id: 4, method: "TOOLS/CALL", params: { name: "echo" } });
    const events = await gateway.recorded(8);
    expect(
      events.map((event) => [
        event.eventType,
        event.requestId,
        event.tool,
        event.decision,
        event.ruleId,
        event.outcome,
        event.detail,
      ]),
    ).toEqual([
      [
        "call_decision",
        "n:1",
        "echo",
        "deny",
        "__malformed__",
        null,
        { reason: "malformed_arguments" },
      ],
      ["call_completed", "n:1", "echo", "deny", "__malformed__", "not_forwarded", null],
      ["call_decision", "n:2", null, "deny", "__malformed__", null, { reason: "malformed_name" }],
      ["call_completed", "n:2", null, "deny", "__malformed__", "not_forwarded", null],
      [
        "call_decision",
        null,
        null,
        "deny",
        "__malformed__",
        null,
        { reason: "tools_call_notification" },
      ],
      ["call_completed", null, null, "deny", "__malformed__", "not_forwarded", null],
      [
        "call_decision",
        "n:4",
        null,
        "deny",
        "__malformed__",
        null,
        { reason: "tools_call_lookalike" },
      ],
      ["call_completed", "n:4", null, "deny", "__malformed__", "not_forwarded", null],
    ]);
    for (const event of events) {
      expect(event).toMatchObject({
        argsRedacted: null,
        argsFingerprint: null,
        policyHash: HASH,
        actor: "alice",
      });
    }
    expect(gateway.upstream.lines).toEqual([]);
  });

  it("AU-17 the number 1 and the string 1 are recorded as two different request ids", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo"));
    gateway.send(call("1", "echo"));
    await until(() => gateway.upstream.lines.length === 2, "both calls");
    const events = await gateway.recorded(2);
    expect(events.map((event) => event.requestId)).toEqual(["n:1", "s:1"]);
    expect(events[0]?.callId).not.toBe(events[1]?.callId);
  });

  it("AU-20 a call the upstream left unanswered when it ended is recorded as such", async () => {
    const gateway = await startGateway(driver);
    gateway.send(call(1, "echo"));
    await until(() => gateway.upstream.lines.length === 1, "the forwarded call");
    gateway.upstream.end(3);
    const exit = await gateway.done;
    expect(exit.failedCalls).toBe(1);
    expect(gateway.replies()).toEqual([
      { jsonrpc: "2.0", id: 1, error: { code: -32603, message: "upstream exited" } },
    ]);
    // Recorded by the time the proxy says it is done: nothing is left to write after it.
    const [decision, completion] = await gateway.events();
    expect(completion).toMatchObject({
      eventType: "call_completed",
      callId: decision?.callId,
      decision: "allow",
      outcome: "upstream_unavailable",
      resultBytes: null,
    });
  });

  it("records calls made at once in the order the gateway decided them, each with its own pair", async () => {
    const gateway = await startGateway(driver);
    for (let id = 1; id <= 10; id += 1) {
      gateway.send(call(id, id % 2 === 0 ? "echo" : "unknown"));
    }
    await until(() => gateway.upstream.lines.length === 5, "the allowed calls");
    for (let id = 10; id >= 2; id -= 2) {
      await gateway.answer(toolResult(id));
    }
    const events = await gateway.recorded(20);
    const decisions = events.filter((event) => event.eventType === "call_decision");
    expect(decisions.map((event) => event.requestId)).toEqual(
      Array.from({ length: 10 }, (_, index) => `n:${String(index + 1)}`),
    );
    for (const decision of decisions) {
      const pair = events.filter((event) => event.callId === decision.callId);
      expect(pair.map((event) => event.eventType)).toEqual(["call_decision", "call_completed"]);
      expect(pair[1]?.outcome).toBe(
        decision.decision === "allow" ? "forwarded_ok" : "not_forwarded",
      );
    }
    // One chain from the first event to the last.
    for (let index = 1; index < events.length; index += 1) {
      expect(events[index]?.prevHash).toBe(events[index - 1]?.hash);
    }
  });

  it("AU-19 the chain is intact after 100 calls of every kind", async () => {
    const gateway = await startGateway(driver);
    /** What each call is, by its id: the kinds repeat every five calls. */
    const kinds = ["allowed", "tool_error", "denied_by_rule", "denied_by_default", "malformed"];
    const kindOf = (id: number): string => kinds[id % kinds.length] ?? "";
    for (let id = 1; id <= 100; id += 1) {
      const kind = kindOf(id);
      if (kind === "allowed" || kind === "tool_error") {
        gateway.send(call(id, "query", { sql: `select ${String(id)}`, token: "s3cr3t" }));
      } else if (kind === "denied_by_rule") {
        gateway.send(call(id, "query", { sql: "drop table t" }));
      } else if (kind === "denied_by_default") {
        gateway.send(call(id, "unknown", { n: id }));
      } else {
        gateway.send({ jsonrpc: "2.0", id, method: "tools/call", params: { name: 7 } });
      }
      gateway.advance(3);
    }
    await until(() => gateway.upstream.lines.length === 40, "the allowed calls");
    // Answered out of order, some with a tool error and some with a JSON-RPC error.
    for (let id = 100; id >= 1; id -= 1) {
      if (kindOf(id) === "allowed") {
        await gateway.answer(toolResult(id));
      } else if (kindOf(id) === "tool_error") {
        await gateway.answer(
          id % 2 === 0
            ? JSON.stringify({ jsonrpc: "2.0", id, result: { content: [], isError: true } })
            : JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: "no" } }),
        );
      }
    }
    await until(() => gateway.replies().length === 100, "the answers");
    await gateway.recorded(200);

    const records: AuditEventRecord[] = [];
    for await (const record of gateway.trail.reader.iterateAudit()) {
      records.push(record);
    }
    expect(records).toHaveLength(200);
    expect(await verifyChain(records)).toEqual({
      ok: true,
      events: 200,
      head: await gateway.trail.reader.auditHead(),
    });
    expect(await verifyChain(gateway.trail.reader.iterateAudit())).toMatchObject({ ok: true });
    const outcomes = new Map<string, number>();
    for (const record of records) {
      const key = `${record.eventType} ${String(record.decision)} ${String(record.outcome)}`;
      outcomes.set(key, (outcomes.get(key) ?? 0) + 1);
    }
    expect(Object.fromEntries(outcomes)).toEqual({
      "call_decision allow null": 40,
      "call_decision deny null": 60,
      "call_completed allow forwarded_ok": 20,
      "call_completed allow forwarded_tool_error": 10,
      "call_completed allow forwarded_rpc_error": 10,
      "call_completed deny not_forwarded": 60,
    });
    expect(gateway.unrecorded).toEqual([]);
  }, 60_000);
});

// --- the compiled gateway as a process -----------------------------------------------

const harnesses: Harness[] = [];
const schemas: TestSchema[] = [];
let cases = 0;

interface Running {
  readonly harness: Harness;
  /** The audit events the gateway wrote to stderr, as the records carry them. */
  stderrEvents(): Message[];
  /** The lines the upstream has received, read from the file it keeps. */
  received(): string[];
}

async function startBinary(
  store: Record<string, unknown>,
  script: FakeUpstreamScript,
  audit: Record<string, unknown> = {},
): Promise<Running> {
  cases += 1;
  const directory = join(scratch, `case-${String(cases)}`);
  mkdirSync(directory);
  const recordFile = join(directory, "received.jsonl");
  const fake = fakeUpstreamCommand({ ...script, recordFile });
  const file = join(directory, "chaperone.config.yaml");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml", watch: false },
      actor: { id: "tester" },
      store,
      audit,
      logging: { level: "error" },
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
    stderrEvents: () =>
      harness
        .stderrLines()
        .filter((line) => line.includes('"msg":"audit event"'))
        .map((line) => (JSON.parse(line) as { event: Message }).event),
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

const ECHO: FakeUpstreamScript = { rules: [{ method: "tools/call", do: [{ type: "echo" }] }] };

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const harness of harnesses.splice(0)) {
    await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
  }
  for (const schema of schemas.splice(0)) {
    await schema.drop();
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("chaperone run: the audit trail with the memory store", () => {
  it("AU-14 AU-18 writes every event to stderr as JSON, from start to stop, and nothing but the protocol to stdout", async () => {
    const gateway = await startBinary({ driver: "memory" }, ECHO);
    await gateway.harness.send(call(1, "echo", { text: "hi", secret: "s3cr3t-value" }));
    await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
      timeoutMs: WAIT_MS,
    });
    await gateway.harness.send(call(2, "query", { sql: "drop table t" }));
    await gateway.harness.expect((message) => (message as Message)["id"] === 2, {
      timeoutMs: WAIT_MS,
    });
    expect((await gateway.harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

    const events = gateway.stderrEvents();
    expect(
      events.map((event) => [event["event_type"], event["decision"], event["outcome"]]),
    ).toEqual([
      ["gateway_start", null, null],
      ["call_decision", "allow", null],
      ["call_completed", "allow", "forwarded_ok"],
      ["call_decision", "deny", null],
      ["call_completed", "deny", "not_forwarded"],
      ["gateway_stop", null, null],
    ]);
    const [start] = events;
    expect(start).toMatchObject({
      actor: "tester",
      upstream: "fake",
      policy_hash: HASH,
      detail: { store: "memory", on_failure: "deny", policy_watch: false },
    });
    expect(start?.["gateway_instance"]).toMatch(UUID);
    expect(typeof start?.["os_user"]).toBe("string");
    expect(events.at(-1)).toMatchObject({
      gateway_instance: start?.["gateway_instance"],
      detail: { reason: "client_closed", exit_code: 0 },
    });
    expect(events[1]).toMatchObject({
      tool: "echo",
      request_id: "n:1",
      args_redacted: { text: "hi", secret: "[REDACTED]" },
    });
    // Each event is chained to the one before it.
    events.forEach((event, index) => {
      expect(event["seq"]).toBe(index + 1);
      expect(event["prev_hash"]).toBe(index === 0 ? null : events[index - 1]?.["hash"]);
    });
    expect(gateway.harness.stderrLines().join("\n")).not.toContain("s3cr3t-value");

    // stdout carried the two answers and nothing else.
    expect(gateway.harness.invalidStdoutLines()).toEqual([]);
    expect(gateway.harness.unterminatedStdout()).toBe("");
    expect(gateway.harness.messages().map((message) => (message as Message)["id"])).toEqual([1, 2]);
    expect(gateway.harness.stdoutLines().join("\n")).not.toContain("event_type");
  });

  it("AU-20 an upstream that exits in the middle of a call leaves a completion that says so", async () => {
    const gateway = await startBinary(
      { driver: "memory" },
      { exitAfter: { messages: 1, code: 7 } },
    );
    await gateway.harness.send(call(1, "echo"));
    expect(
      await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      }),
    ).toEqual({ jsonrpc: "2.0", id: 1, error: { code: -32603, message: "upstream exited" } });
    expect((await gateway.harness.exited()).code).toBe(7);
    const events = gateway.stderrEvents();
    expect(events.map((event) => [event["event_type"], event["outcome"]])).toEqual([
      ["gateway_start", null],
      ["call_decision", null],
      ["call_completed", "upstream_unavailable"],
      ["gateway_stop", null],
    ]);
    expect(events[3]).toMatchObject({ detail: { reason: "upstream_exited", exit_code: 7 } });
  });
});

describe.skipIf(databaseUrl === undefined)("chaperone run: the audit trail in PostgreSQL", () => {
  async function database(): Promise<{ schema: TestSchema; store: Store }> {
    const schema = await createTestSchema(databaseUrl ?? "");
    schemas.push(schema);
    const store = createPostgresStore({ url: schema.url, maxConnections: 1 });
    await store.migrate();
    return { schema, store };
  }

  it("AU-01 AU-14 records the start, each call and the stop in the database, and nothing of it on stderr", async () => {
    const { schema, store } = await database();
    try {
      const gateway = await startBinary({ driver: "postgres", url: schema.url }, ECHO);
      await gateway.harness.send(call(1, "echo", { text: "hi" }));
      await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      });
      expect((await gateway.harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

      const events = await store.listAudit({});
      expect(events.map((event) => [event.eventType, event.outcome])).toEqual([
        ["gateway_start", null],
        ["call_decision", null],
        ["call_completed", "forwarded_ok"],
        ["gateway_stop", null],
      ]);
      expect(new Set(events.map((event) => event.gatewayInstance)).size).toBe(1);
      expect(events[1]?.callId).toBe(events[2]?.callId);
      expect(events[2]?.durationMs).toBeGreaterThanOrEqual(0);
      expect(events[2]?.resultBytes).toBeGreaterThan(0);
      expect(events[3]?.detail).toEqual({ reason: "client_closed", exit_code: 0 });
      expect(gateway.stderrEvents()).toEqual([]);
      expect(gateway.harness.stderrLines().join("\n")).not.toContain("call_decision");
    } finally {
      await store.close();
    }
  }, 30_000);

  it("PG-10 two gateway processes writing to one database at once leave one intact chain", async () => {
    const { schema, store } = await database();
    try {
      const gateways = [
        await startBinary({ driver: "postgres", url: schema.url }, ECHO),
        await startBinary({ driver: "postgres", url: schema.url }, ECHO),
      ];
      const calls = 25;
      // Every call of both gateways is on its way before any answer is awaited.
      const sent: Promise<void>[] = [];
      for (let id = 1; id <= calls; id += 1) {
        for (const gateway of gateways) {
          sent.push(
            gateway.harness.send(
              id % 5 === 0 ? call(id, "query", { sql: "drop table t" }) : call(id, "echo", { id }),
            ),
          );
        }
      }
      await Promise.all(sent);
      for (const gateway of gateways) {
        await until(
          () => gateway.harness.messages().length === calls,
          "every answer of one gateway",
        );
        expect((await gateway.harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);
      }

      const records: AuditEventRecord[] = [];
      for await (const record of store.iterateAudit()) {
        records.push(record);
      }
      // A start, a stop and two events per call, from each process.
      const expected = 2 * (2 + 2 * calls);
      expect(await verifyChain(records)).toEqual({
        ok: true,
        events: expected,
        head: await store.auditHead(),
      });
      const instances = new Map<string | null, number>();
      for (const record of records) {
        instances.set(record.gatewayInstance, (instances.get(record.gatewayInstance) ?? 0) + 1);
      }
      expect([...instances.values()]).toEqual([expected / 2, expected / 2]);
      // The two processes were writing over the same stretch of the trail, not one after the other.
      const first = records[0]?.gatewayInstance;
      const lastOfFirst = records.findLastIndex((record) => record.gatewayInstance === first);
      const firstOfSecond = records.findIndex((record) => record.gatewayInstance !== first);
      expect(firstOfSecond).toBeLessThan(lastOfFirst);
    } finally {
      await store.close();
    }
  }, 60_000);

  it("AU-02 AU-15 a gateway killed in the middle of a call leaves a decision without its pair", async () => {
    const { schema, store } = await database();
    try {
      // An upstream that takes the call and never answers it.
      const gateway = await startBinary({ driver: "postgres", url: schema.url }, { rules: [] });
      await gateway.harness.send(call(1, "echo", { text: "hi" }));
      await until(() => gateway.received().length === 1, "the upstream to receive the call");
      // The upstream has the call: the decision was committed before that.
      const before = await store.listAudit({});
      expect(before.map((event) => event.eventType)).toEqual(["gateway_start", "call_decision"]);

      expect(gateway.harness.signal("SIGKILL")).toBe(true);
      expect((await gateway.harness.exited()).signal).toBe("SIGKILL");
      const after = await store.listAudit({});
      expect(after.map((event) => event.eventType)).toEqual(["gateway_start", "call_decision"]);
      expect(after[1]).toMatchObject({ decision: "allow", tool: "echo", requestId: "n:1" });
    } finally {
      await store.close();
    }
  }, 30_000);

  it("AU-11 with the database gone the gateway denies what it would have forwarded, and says why on stderr", async () => {
    const { schema, store } = await database();
    const target = new URL(schema.url);
    const relay = await startRelay(
      target.hostname,
      Number(target.port === "" ? 5432 : target.port),
    );
    target.hostname = "127.0.0.1";
    target.port = String(relay.port);
    try {
      const gateway = await startBinary({ driver: "postgres", url: target.toString() }, ECHO);
      await gateway.harness.send(call(1, "echo"));
      await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      });
      // The client has its answer before the end of the call is recorded: wait for that too.
      await until(async () => (await store.listAudit({})).length === 3, "the first call's events");
      await relay.cut();
      await gateway.harness.send(call(2, "echo", { password: "hunter2" }));
      expect(
        await gateway.harness.expect((message) => (message as Message)["id"] === 2, {
          timeoutMs: WAIT_MS,
        }),
      ).toEqual(denial(2, AUDIT_TEXT));
      expect(gateway.received()).toHaveLength(1);
      await gateway.harness.close({ timeoutMs: WAIT_MS });

      const errors = gateway.harness
        .stderrLines()
        .filter((line) => line.includes("audit event could not be recorded"))
        .map((line) => JSON.parse(line) as { reason: string; event: Message });
      expect(errors.map((record) => [record.reason, record.event["event_type"]])).toEqual([
        ["unavailable", "call_decision"],
        ["unavailable", "call_completed"],
        ["unavailable", "gateway_stop"],
      ]);
      expect(errors[0]?.event).toMatchObject({
        tool: "echo",
        decision: "allow",
        args_redacted: { password: "[REDACTED]" },
      });
      const stderr = gateway.harness.stderrLines().join("\n");
      expect(stderr).not.toContain("hunter2");
      expect(stderr).not.toContain(target.host);
      expect((await store.listAudit({})).map((event) => event.eventType)).toEqual([
        "gateway_start",
        "call_decision",
        "call_completed",
      ]);
    } finally {
      await relay.cut();
      await store.close();
    }
  }, 30_000);

  it("AU-12 with audit.on_failure allow and the database gone, the call is forwarded and the event is on stderr", async () => {
    const { schema, store } = await database();
    const target = new URL(schema.url);
    const relay = await startRelay(
      target.hostname,
      Number(target.port === "" ? 5432 : target.port),
    );
    target.hostname = "127.0.0.1";
    target.port = String(relay.port);
    try {
      const gateway = await startBinary({ driver: "postgres", url: target.toString() }, ECHO, {
        on_failure: "allow",
      });
      // Starting needs the database: it is taken away once the gateway is up.
      await until(async () => (await store.listAudit({})).length === 1, "the gateway to start");
      await relay.cut();
      await gateway.harness.send(call(1, "echo", { text: "hi" }));
      const answer = (await gateway.harness.expect((message) => (message as Message)["id"] === 1, {
        timeoutMs: WAIT_MS,
      })) as Message;
      expect(answer["result"]).toBeDefined();
      expect(gateway.received()).toHaveLength(1);
      await gateway.harness.close({ timeoutMs: WAIT_MS });
      const events = gateway.harness
        .stderrLines()
        .filter((line) => line.includes("audit event could not be recorded"))
        .map((line) => (JSON.parse(line) as { event: Message }).event);
      expect(events.map((event) => [event["event_type"], event["outcome"]])).toEqual([
        ["call_decision", null],
        ["call_completed", "forwarded_ok"],
        ["gateway_stop", null],
      ]);
      expect(gateway.harness.invalidStdoutLines()).toEqual([]);
    } finally {
      await relay.cut();
      await store.close();
    }
  }, 30_000);
});
