import { createHash } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  createAuditor,
  MAX_AUDITED_REQUEST_ID_LENGTH,
  MAX_QUEUED_AUDIT_EVENTS,
} from "../../../src/audit/index.js";
import type {
  Auditor,
  AuditorOptions,
  CallContext,
  CallDecision,
  UnrecordedProblem,
} from "../../../src/audit/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import type { Redactor } from "../../../src/redaction/index.js";
import { createMemoryStore, MAX_AUDIT_INTEGER, StoreError } from "../../../src/store/index.js";
import type { AuditEventInput, AuditEventRecord, Store } from "../../../src/store/index.js";

const INSTANCE = "00000000-0000-4000-8000-000000000001";
const POLICY_HASH = "a".repeat(64);
const START = Date.UTC(2026, 11, 28, 4, 0, 0);

function redactorOf(maxArgBytes = 8192): Redactor {
  const created = createRedactor({ maxArgBytes });
  if (!created.ok) {
    throw new Error("the redactor of the tests could not be created");
  }
  return created.redactor;
}

/** Ids `00000000-0000-4000-8000-0000000000NN`, counting from 10. */
function counter(): () => string {
  let next = 10;
  return () => {
    next += 1;
    return `00000000-0000-4000-8000-${String(next).padStart(12, "0")}`;
  };
}

interface Setup {
  readonly auditor: Auditor;
  readonly store: Store;
  /** Events that did not get into the trail, with why. */
  readonly unrecorded: [AuditEventInput, UnrecordedProblem][];
  readonly recorded: AuditEventRecord[];
  /** Moves the clock. */
  advance(ms: number): void;
  events(): Promise<AuditEventRecord[]>;
}

function setup(
  options: Partial<AuditorOptions> = {},
  failing?: (event: AuditEventInput) => unknown,
): Setup {
  const memory = createMemoryStore();
  let time = START;
  const unrecorded: [AuditEventInput, UnrecordedProblem][] = [];
  const recorded: AuditEventRecord[] = [];
  const store: Pick<Store, "appendAudit"> = {
    appendAudit: (event) => {
      const failure = failing?.(event);
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- stores that reject with anything are part of what is tested
      return failure === undefined ? memory.appendAudit(event) : Promise.reject(failure);
    },
  };
  const auditor = createAuditor({
    store,
    redactor: redactorOf(),
    onFailure: "deny",
    gatewayInstance: INSTANCE,
    actor: "alice",
    osUser: "svc-agent",
    upstream: "postgres",
    policyHash: () => POLICY_HASH,
    now: () => new Date(time),
    newId: counter(),
    onRecorded: (record) => recorded.push(record),
    onUnrecorded: (event, problem) => unrecorded.push([event, problem]),
    ...options,
  });
  return {
    auditor,
    store: memory,
    unrecorded,
    recorded,
    advance: (ms) => {
      time += ms;
    },
    events: () => memory.listAudit({}),
  };
}

const CONTEXT: CallContext = {
  requestId: 7,
  clientName: "claude-desktop",
  clientVersion: "1.2.3",
  protocolVersion: "2025-11-25",
  traceId: "0af7651916cd43dd8448eb211c80319c",
};

function allowed(...given: [unknown] | []): CallDecision {
  const args = given.length === 0 ? { sql: "select 1" } : given[0];
  return {
    decision: "allow",
    ruleId: "read-only",
    policyHash: "b".repeat(64),
    tool: "query",
    evaluated: true,
    arguments: args,
    reason: undefined,
  };
}

function denied(overrides: Partial<CallDecision> = {}): CallDecision {
  return { ...allowed({ sql: "drop table t" }), decision: "deny", ruleId: "no-drop", ...overrides };
}

function fingerprintOf(args: unknown): string {
  // Written out by hand: keys in order, no spaces.
  return createHash("sha256")
    .update(`{"arguments":${JSON.stringify(args)},"tool":"query","upstream":"postgres"}`, "utf8")
    .digest("hex");
}

afterEach(() => {
  vi.useRealTimers();
});

describe("createAuditor, an allowed call", () => {
  it("AU-01 AU-04 records the decision and then the completion, with the same call id and who is behind the call", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    expect(ticket).toEqual({ proceed: true });
    expect(Object.isFrozen(ticket)).toBe(true);
    // The decision is in the trail before anybody is told the call may proceed.
    expect(await s.events()).toHaveLength(1);
    s.advance(42);
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1234 });

    const [decision, completion] = await s.events();
    const common = {
      gatewayInstance: INSTANCE,
      actor: "alice",
      osUser: "svc-agent",
      upstream: "postgres",
      callId: "00000000-0000-4000-8000-000000000011",
      requestId: "n:7",
      clientName: "claude-desktop",
      clientVersion: "1.2.3",
      protocolVersion: "2025-11-25",
      traceId: "0af7651916cd43dd8448eb211c80319c",
      tool: "query",
      ruleId: "read-only",
      policyHash: "b".repeat(64),
      argsFingerprint: fingerprintOf({ sql: "select 1" }),
      decision: "allow",
      approvalId: null,
      decidedBy: null,
      detail: null,
    };
    expect(decision).toEqual({
      ...common,
      seq: 1,
      prevHash: null,
      hash: expect.stringMatching(/^[0-9a-f]{64}$/) as string,
      id: "00000000-0000-4000-8000-000000000012",
      ts: new Date(START),
      eventType: "call_decision",
      argsRedacted: { sql: "select 1" },
      argsTruncated: false,
      outcome: null,
      durationMs: null,
      resultBytes: null,
    });
    expect(completion).toEqual({
      ...common,
      seq: 2,
      prevHash: decision?.hash,
      hash: expect.stringMatching(/^[0-9a-f]{64}$/) as string,
      id: "00000000-0000-4000-8000-000000000013",
      ts: new Date(START + 42),
      eventType: "call_completed",
      argsRedacted: null,
      argsTruncated: null,
      outcome: "forwarded_ok",
      durationMs: 42,
      resultBytes: 1234,
    });
    expect(s.recorded).toEqual([decision, completion]);
    expect(s.unrecorded).toEqual([]);
  });

  it("AU-08 records the arguments redacted and cut, and takes the fingerprint from the original ones", async () => {
    const s = setup({ redactor: redactorOf(120) });
    // Keys in the order the canonical form has them, so that the digest can be written by hand.
    const args = {
      header: "Bearer abcdefghijklmnopqrstuvwxyz012345",
      note: "x".repeat(500),
      password: "hunter2",
    };
    await s.auditor.decided(CONTEXT, allowed(args));
    const [decision] = await s.events();
    expect(decision?.argsRedacted).toEqual({
      password: "[REDACTED]",
      note: "[TRUNCATED 500 bytes]",
      header: "[REDACTED]",
    });
    expect(decision?.argsTruncated).toBe(true);
    expect(decision?.argsFingerprint).toBe(fingerprintOf(args));
    expect(JSON.stringify(decision)).not.toContain("hunter2");
  });

  it.each([
    ["absent", undefined],
    ["null", null],
  ])("records %s arguments as an empty object, with the fingerprint of one", async (_, args) => {
    const s = setup();
    await s.auditor.decided(CONTEXT, allowed(args));
    const [decision] = await s.events();
    expect(decision?.argsRedacted).toEqual({});
    expect(decision?.argsFingerprint).toBe(fingerprintOf({}));
  });

  it.each([
    ["forwarded_tool_error", "forwarded_tool_error"],
    ["forwarded_rpc_error", "forwarded_rpc_error"],
    ["AU-20 upstream_unavailable", "upstream_unavailable"],
  ] as const)("records %s as the outcome", async (_, end) => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    await s.auditor.completed(ticket, { end, resultBytes: undefined });
    const [, completion] = await s.events();
    expect(completion).toMatchObject({ outcome: end, resultBytes: null, detail: null });
  });

  it("records a cancelled call without an outcome: nobody knows whether it ran", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    await s.auditor.completed(ticket, { end: "cancelled", resultBytes: undefined });
    const [, completion] = await s.events();
    expect(completion).toMatchObject({
      eventType: "call_completed",
      decision: "allow",
      outcome: null,
      detail: { ended: "cancelled" },
    });
  });

  it("counts a ticket once, and ignores one it did not hand out", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    await s.auditor.completed({ proceed: true }, { end: "forwarded_ok", resultBytes: 1 });
    expect(await s.events()).toHaveLength(2);
  });

  it("AU-09 keeps the duration and the size within what the store takes, whatever the clock does", async () => {
    const s = setup();
    const back = await s.auditor.decided(CONTEXT, allowed());
    s.advance(-5000);
    await s.auditor.completed(back, { end: "forwarded_ok", resultBytes: -1 });
    const long = await s.auditor.decided(CONTEXT, allowed());
    s.advance(40 * 24 * 3600 * 1000);
    await s.auditor.completed(long, { end: "forwarded_ok", resultBytes: 2 ** 40 });
    const fraction = await s.auditor.decided(CONTEXT, allowed());
    await s.auditor.completed(fraction, { end: "forwarded_ok", resultBytes: 12.9 });
    const odd = await s.auditor.decided(CONTEXT, allowed());
    await s.auditor.completed(odd, { end: "forwarded_ok", resultBytes: Number.NaN });

    const completions = (await s.events()).filter((event) => event.eventType === "call_completed");
    expect(completions.map((event) => [event.durationMs, event.resultBytes])).toEqual([
      [0, 0],
      [MAX_AUDIT_INTEGER, MAX_AUDIT_INTEGER],
      [0, 12],
      [0, 0],
    ]);
    expect(s.unrecorded).toEqual([]);
  });
});

describe("createAuditor, the request", () => {
  it.each([
    [1, "n:1"],
    ["1", "s:1"],
    [-0, "n:0"],
    ["", "s:"],
    ["x".repeat(MAX_AUDITED_REQUEST_ID_LENGTH), `s:${"x".repeat(MAX_AUDITED_REQUEST_ID_LENGTH)}`],
  ])("AU-17 records the id %o with its type", async (id, text) => {
    const s = setup();
    await s.auditor.decided({ ...CONTEXT, requestId: id }, allowed());
    const [decision] = await s.events();
    expect(decision).toMatchObject({ requestId: text, detail: null });
  });

  it("leaves an id above the limit out, and says so", async () => {
    const s = setup();
    const id = "x".repeat(MAX_AUDITED_REQUEST_ID_LENGTH + 1);
    const ticket = await s.auditor.decided({ ...CONTEXT, requestId: id }, allowed());
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 2 });
    const [decision, completion] = await s.events();
    expect(decision).toMatchObject({ requestId: null, detail: { request_id: "too_long" } });
    expect(completion).toMatchObject({ requestId: null });
    expect(JSON.stringify([decision, completion])).not.toContain("xxxx");
  });

  it("records what a request without an id and without anything about its sender leaves", async () => {
    const s = setup({ osUser: undefined });
    const context: CallContext = {
      requestId: undefined,
      clientName: undefined,
      clientVersion: undefined,
      protocolVersion: undefined,
      traceId: undefined,
    };
    await s.auditor.decided(context, allowed());
    const [decision] = await s.events();
    expect(decision).toMatchObject({
      requestId: null,
      clientName: null,
      clientVersion: null,
      protocolVersion: null,
      traceId: null,
      osUser: null,
      detail: null,
    });
  });
});

describe("createAuditor, a denied call", () => {
  it("AU-03 records both events and does not let the call proceed", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, denied());
    expect(ticket.proceed).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    const [decision, completion] = await s.events();
    expect(decision).toMatchObject({
      eventType: "call_decision",
      decision: "deny",
      ruleId: "no-drop",
      tool: "query",
      argsRedacted: { sql: "drop table t" },
      argsFingerprint: fingerprintOf({ sql: "drop table t" }),
      outcome: null,
      detail: null,
    });
    expect(completion).toMatchObject({
      eventType: "call_completed",
      callId: decision?.callId,
      decision: "deny",
      outcome: "not_forwarded",
      durationMs: 0,
      resultBytes: null,
      detail: null,
    });
  });

  it("AU-16 records a call that was never evaluated without arguments or a fingerprint, with the reason", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(
      CONTEXT,
      denied({
        ruleId: "__malformed__",
        policyHash: undefined,
        tool: undefined,
        evaluated: false,
        // Whatever comes with a call that was not evaluated is not looked at.
        arguments: { secret: "not recorded" },
        reason: "malformed_params",
      }),
    );
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    const events = await s.events();
    expect(events[0]).toMatchObject({
      decision: "deny",
      ruleId: "__malformed__",
      // No hash came with the decision: the policy in force is recorded.
      policyHash: POLICY_HASH,
      tool: null,
      argsRedacted: null,
      argsTruncated: null,
      argsFingerprint: null,
      detail: { reason: "malformed_params" },
    });
    expect(events[1]).toMatchObject({
      decision: "deny",
      ruleId: "__malformed__",
      outcome: "not_forwarded",
      argsFingerprint: null,
      detail: null,
    });
    expect(JSON.stringify(events)).not.toContain("not recorded");
  });

  it("stays denied, and says nothing about the audit, when the decision cannot be recorded", async () => {
    const s = setup({}, () => new StoreError("unavailable"));
    const ticket = await s.auditor.decided(CONTEXT, denied());
    expect(ticket.proceed).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    expect(
      s.unrecorded.map(([event, problem]) => [event.eventType, event.decision, problem]),
    ).toEqual([
      ["call_decision", "deny", "unavailable"],
      ["call_completed", "deny", "unavailable"],
    ]);
    expect(s.unrecorded[1]?.[0].detail).toBeNull();
  });
});

describe("createAuditor, a decision that cannot be recorded", () => {
  it.each([
    ["unavailable", new StoreError("unavailable")],
    ["busy", new StoreError("busy")],
    ["timeout", new StoreError("timeout")],
    ["too_large", new StoreError("too_large")],
    ["failure", new Error("not a store error")],
    ["failure", "not an error at all"],
  ] as const)(
    "AU-11 stops an allowed call when the store answers %s, and hands the event over whole",
    async (problem, failure) => {
      const s = setup({}, () => failure);
      const ticket = await s.auditor.decided(CONTEXT, allowed());
      expect(ticket).toEqual({ proceed: false });
      await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });

      expect(await s.events()).toEqual([]);
      expect(s.recorded).toEqual([]);
      const [[decision, decisionProblem] = [], [completion, completionProblem] = []] = s.unrecorded;
      expect([decisionProblem, completionProblem]).toEqual([problem, problem]);
      // What was decided is what is handed over: the policy did allow the call.
      expect(decision).toMatchObject({
        eventType: "call_decision",
        decision: "allow",
        ruleId: "read-only",
        tool: "query",
        argsRedacted: { sql: "select 1" },
        argsFingerprint: fingerprintOf({ sql: "select 1" }),
      });
      expect(completion).toMatchObject({
        eventType: "call_completed",
        callId: decision?.callId,
        decision: "error",
        outcome: "not_forwarded",
        detail: { reason: "audit_unavailable" },
      });
    },
  );

  it("AU-12 lets the call through when told to, and still hands the event over", async () => {
    const s = setup({ onFailure: "allow" }, () => new StoreError("unavailable"));
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    expect(ticket).toEqual({ proceed: true });
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 10 });
    expect(
      s.unrecorded.map(([event, problem]) => [
        event.eventType,
        event.decision,
        event.outcome ?? null,
        problem,
      ]),
    ).toEqual([
      ["call_decision", "allow", null, "unavailable"],
      ["call_completed", "allow", "forwarded_ok", "unavailable"],
    ]);
  });

  it("never lets a denied call through, whatever it was told about failures", async () => {
    const s = setup({ onFailure: "allow" }, () => new StoreError("unavailable"));
    expect(await s.auditor.decided(CONTEXT, denied())).toEqual({ proceed: false });
  });

  it("AU-13 a completion that cannot be recorded is handed over and changes nothing else", async () => {
    const s = setup({}, (event) =>
      event.eventType === "call_completed" ? new StoreError("timeout") : undefined,
    );
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    expect(ticket.proceed).toBe(true);
    await expect(
      s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 10 }),
    ).resolves.toBeUndefined();
    expect((await s.events()).map((event) => event.eventType)).toEqual(["call_decision"]);
    expect(s.unrecorded).toHaveLength(1);
    expect(s.unrecorded[0]?.[0]).toMatchObject({ eventType: "call_completed", resultBytes: 10 });
    expect(s.unrecorded[0]?.[1]).toBe("timeout");
  });
});

describe("createAuditor, a call that cannot be put on record", () => {
  const circular: Record<string, unknown> = {};
  circular["self"] = circular;

  it.each([
    ["arguments that contain themselves", circular],
    ["arguments that are not an object", ["rm", "-rf"]],
    ["arguments that are not data", { when: new Date(0) }],
  ])("stops an allowed call with %s, even when failures are let through", async (_, args) => {
    const s = setup({ onFailure: "allow" });
    const ticket = await s.auditor.decided(CONTEXT, allowed(args));
    expect(ticket).toEqual({ proceed: false });
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    const [decision, completion] = await s.events();
    expect(decision).toMatchObject({
      eventType: "call_decision",
      decision: "error",
      ruleId: "read-only",
      tool: "query",
      argsRedacted: null,
      argsTruncated: null,
      argsFingerprint: null,
      detail: { arguments: "unrecordable" },
    });
    expect(completion).toMatchObject({
      decision: "error",
      outcome: "not_forwarded",
      detail: { reason: "unrecordable_arguments" },
    });
  });

  it("stops an evaluated call that names no tool", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, { ...allowed(), tool: undefined });
    expect(ticket.proceed).toBe(false);
    expect((await s.events())[0]).toMatchObject({ decision: "error", tool: null });
  });

  it("stops a call when the redactor throws", async () => {
    const s = setup({
      redactor: {
        redact: () => {
          throw new Error("a trap");
        },
      },
    });
    expect(await s.auditor.decided(CONTEXT, allowed())).toEqual({ proceed: false });
    expect((await s.events())[0]).toMatchObject({
      decision: "error",
      detail: { arguments: "unrecordable" },
    });
  });

  it("keeps a denied call denied, with its reason and without its arguments", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(
      CONTEXT,
      denied({ arguments: circular, reason: "evaluation" }),
    );
    expect(ticket.proceed).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    const [decision, completion] = await s.events();
    expect(decision).toMatchObject({
      decision: "deny",
      argsRedacted: null,
      detail: { reason: "evaluation", arguments: "unrecordable" },
    });
    expect(completion).toMatchObject({ decision: "deny", detail: null });
  });

  it.each([
    [
      "the clock",
      {
        now: () => {
          throw new Error("no time");
        },
      },
    ],
    [
      "the source of ids",
      {
        newId: () => {
          throw new Error("no ids");
        },
      },
    ],
    [
      "the policy in force",
      {
        policyHash: () => {
          throw new Error("no policy");
        },
      },
    ],
  ] as const)("stops the call, without rejecting, when %s throws", async (_, options) => {
    const s = setup(options);
    const ticket = await s.auditor.decided(CONTEXT, { ...allowed(), policyHash: undefined });
    expect(ticket).toEqual({ proceed: false });
    await expect(
      s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined }),
    ).resolves.toBeUndefined();
    expect(await s.events()).toEqual([]);
    expect(await s.auditor.gatewayStarted()).toBe(false);
    expect(await s.auditor.gatewayStopped()).toBe(false);
    expect(await s.events()).toEqual([]);
  });

  it("drops a change of policy it cannot even date, without throwing", async () => {
    const s = setup({
      now: () => {
        throw new Error("no time");
      },
    });
    s.auditor.policyChanged({
      outcome: "accepted",
      hash: "c".repeat(64),
      previousHash: POLICY_HASH,
    });
    await s.auditor.settled();
    expect(await s.events()).toEqual([]);
    expect(s.unrecorded).toEqual([]);
  });

  it("does not reject when the clock fails between the decision and the completion", async () => {
    let fail = false;
    const s = setup({
      now: () => {
        if (fail) {
          throw new Error("no time");
        }
        return new Date(START);
      },
    });
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    fail = true;
    await expect(
      s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 }),
    ).resolves.toBeUndefined();
    expect(await s.events()).toHaveLength(1);
  });
});

describe("createAuditor, observers", () => {
  it("is not disturbed by observers that throw", async () => {
    const s = setup(
      {
        onRecorded: () => {
          throw new Error("observer");
        },
        onUnrecorded: () => {
          throw new Error("observer");
        },
      },
      (event) => (event.eventType === "call_completed" ? new StoreError("busy") : undefined),
    );
    const ticket = await s.auditor.decided(CONTEXT, allowed());
    expect(ticket.proceed).toBe(true);
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    expect(await s.events()).toHaveLength(1);
  });

  it("works without observers, on the system clock and with random ids", async () => {
    const store = createMemoryStore();
    const auditor = createAuditor({
      store,
      redactor: redactorOf(),
      onFailure: "deny",
      gatewayInstance: INSTANCE,
      actor: "alice",
      osUser: undefined,
      upstream: "postgres",
      policyHash: () => POLICY_HASH,
    });
    vi.useFakeTimers({ toFake: ["Date"], now: START + 5 });
    const ticket = await auditor.decided(CONTEXT, allowed());
    await auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    const failing = createAuditor({
      store: { appendAudit: () => Promise.reject(new StoreError("closed")) },
      redactor: redactorOf(),
      onFailure: "deny",
      gatewayInstance: INSTANCE,
      actor: "alice",
      osUser: undefined,
      upstream: "postgres",
      policyHash: () => POLICY_HASH,
    });
    expect(await failing.decided(CONTEXT, allowed())).toEqual({ proceed: false });

    const [decision, completion] = await store.listAudit({});
    expect(decision?.ts).toEqual(new Date(START + 5));
    expect(decision?.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(new Set([decision?.id, completion?.id, decision?.callId]).size).toBe(3);
    expect(completion?.callId).toBe(decision?.callId);
  });
});

describe("createAuditor, the gateway and its policy", () => {
  it("AU-14 records the start and the stop of the gateway", async () => {
    const s = setup();
    expect(await s.auditor.gatewayStarted({ version: "1.0.0" })).toBe(true);
    s.advance(1000);
    expect(await s.auditor.gatewayStopped({ reason: "client_closed", exit_code: 0 })).toBe(true);
    const [start, stop] = await s.events();
    const common = {
      gatewayInstance: INSTANCE,
      actor: "alice",
      osUser: "svc-agent",
      upstream: "postgres",
      policyHash: POLICY_HASH,
      callId: null,
      tool: null,
      decision: null,
      outcome: null,
    };
    expect(start).toMatchObject({
      ...common,
      eventType: "gateway_start",
      ts: new Date(START),
      detail: { version: "1.0.0" },
    });
    expect(stop).toMatchObject({
      ...common,
      eventType: "gateway_stop",
      ts: new Date(START + 1000),
      detail: { reason: "client_closed", exit_code: 0 },
    });
  });

  it("records a start and a stop without detail", async () => {
    const s = setup();
    await s.auditor.gatewayStarted();
    await s.auditor.gatewayStopped();
    expect((await s.events()).map((event) => [event.eventType, event.detail])).toEqual([
      ["gateway_start", null],
      ["gateway_stop", null],
    ]);
  });

  it("says whether the start and the stop are in the trail", async () => {
    const s = setup({}, () => new StoreError("unavailable"));
    expect(await s.auditor.gatewayStarted()).toBe(false);
    expect(await s.auditor.gatewayStopped()).toBe(false);
    expect(s.unrecorded.map(([event, problem]) => [event.eventType, problem])).toEqual([
      ["gateway_start", "unavailable"],
      ["gateway_stop", "unavailable"],
    ]);
  });

  it("HR-04 records an accepted policy with the new hash and the one it replaced", async () => {
    const s = setup();
    s.auditor.policyChanged({
      outcome: "accepted",
      hash: "c".repeat(64),
      previousHash: POLICY_HASH,
    });
    await s.auditor.settled();
    expect(await s.events()).toMatchObject([
      {
        eventType: "policy_reload",
        outcome: "accepted",
        policyHash: "c".repeat(64),
        actor: "alice",
        upstream: "postgres",
        detail: { previous_policy_hash: POLICY_HASH },
      },
    ]);
  });

  it("HR-03 records a rejected policy with the hash that stays in force and what was wrong", async () => {
    const s = setup();
    const problems = ["policy.yaml:3:1: rules: must be a list"];
    s.auditor.policyChanged({
      outcome: "rejected",
      hash: POLICY_HASH,
      reason: "invalid",
      problems: Object.freeze(problems),
      problemCount: 4,
    });
    await s.auditor.settled();
    expect(await s.events()).toMatchObject([
      {
        eventType: "policy_reload",
        outcome: "rejected",
        policyHash: POLICY_HASH,
        detail: { reason: "invalid", problems, problem_count: 4 },
      },
    ]);
  });

  it("records changes of policy in the order they happened, and the stop after all of them", async () => {
    const releases: (() => void)[] = [];
    const memory = createMemoryStore();
    const s = setup({
      store: {
        appendAudit: async (event) => {
          await new Promise<void>((release) => releases.push(release));
          return memory.appendAudit(event);
        },
      },
    });
    for (const hash of ["1", "2", "3"]) {
      s.auditor.policyChanged({ outcome: "accepted", hash, previousHash: POLICY_HASH });
    }
    const stopped = s.auditor.gatewayStopped();
    let settled = false;
    void s.auditor.settled().then(() => (settled = true));
    // One append at a time: the second has not been asked for while the first is not done.
    await Promise.resolve();
    expect(releases).toHaveLength(1);
    expect(settled).toBe(false);
    for (let done = 0; done < 4; done += 1) {
      while (releases.length <= done) {
        await new Promise((resolve) => setImmediate(resolve));
      }
      releases[done]?.();
    }
    expect(await stopped).toBe(true);
    expect(settled).toBe(true);
    expect(
      (await memory.listAudit({})).map((event) => [event.eventType, event.policyHash]),
    ).toEqual([
      ["policy_reload", "1"],
      ["policy_reload", "2"],
      ["policy_reload", "3"],
      ["gateway_stop", POLICY_HASH],
    ]);
  });

  it("queues a bounded number of changes: one more is handed over instead", async () => {
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const memory = createMemoryStore();
    const s = setup({
      store: {
        appendAudit: async (event) => {
          await held;
          return memory.appendAudit(event);
        },
      },
    });
    for (let index = 0; index <= MAX_QUEUED_AUDIT_EVENTS; index += 1) {
      s.auditor.policyChanged({ outcome: "accepted", hash: String(index), previousHash: "p" });
    }
    expect(s.unrecorded.map(([event, problem]) => [event.policyHash, problem])).toEqual([
      [String(MAX_QUEUED_AUDIT_EVENTS), "busy"],
    ]);
    release();
    await s.auditor.settled();
    expect(await memory.listAudit({ limit: 1000 })).toHaveLength(MAX_QUEUED_AUDIT_EVENTS);
    // Room again once the queue has drained.
    s.auditor.policyChanged({ outcome: "accepted", hash: "after", previousHash: "p" });
    await s.auditor.settled();
    expect(s.unrecorded).toHaveLength(1);
    expect((await memory.listAudit({ limit: 1 }))[0]?.policyHash).toBe("after");
  });

  it("keeps hold of nothing once calls have ended", async () => {
    const s = setup();
    for (let index = 0; index < 50; index += 1) {
      const ticket = await s.auditor.decided({ ...CONTEXT, requestId: index }, allowed());
      await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: index });
    }
    expect(await s.store.listAudit({ limit: 1000 })).toHaveLength(100);
    expect(s.unrecorded).toEqual([]);
  });
});

const APPROVAL_ID = "00000000-0000-4000-8000-0000000000a1";

function reviewed(...given: [unknown] | []): CallDecision {
  return { ...allowed(...given), decision: "require_approval", ruleId: "reviewed" };
}

describe("createAuditor, a call that requires approval", () => {
  it("AW-25 AW-26 records that the call waits, that somebody was asked, the grant before anything is forwarded, and how the call ended", async () => {
    const s = setup();
    const args = { password: "hunter2", sql: "delete from t" };
    const ticket = await s.auditor.decided(CONTEXT, reviewed(args));
    expect(ticket).toEqual({ proceed: true });
    expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(true);
    s.advance(5000);
    expect(
      await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(true);
    // The grant is in the trail before anybody is told the call may proceed.
    expect(await s.events()).toHaveLength(3);
    s.advance(40);
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 10 });

    const events = await s.events();
    expect(
      events.map((event) => [event.eventType, event.decision, event.approvalId, event.outcome]),
    ).toEqual([
      ["call_decision", "approval_pending", null, null],
      ["approval_requested", "approval_pending", APPROVAL_ID, null],
      ["call_decision", "approval_granted", APPROVAL_ID, null],
      ["call_completed", "approval_granted", APPROVAL_ID, "forwarded_ok"],
    ]);
    // One call: the same call id, request, tool, rule and fingerprint throughout.
    for (const event of events) {
      expect(event).toMatchObject({
        callId: "00000000-0000-4000-8000-000000000011",
        requestId: "n:7",
        actor: "alice",
        upstream: "postgres",
        tool: "query",
        ruleId: "reviewed",
        policyHash: "b".repeat(64),
        argsFingerprint: fingerprintOf(args),
      });
    }
    // What a reviewer is shown and what is kept about the grant are the redacted arguments.
    for (const event of events.slice(0, 3)) {
      expect(event.argsRedacted).toEqual({ password: "[REDACTED]", sql: "delete from t" });
      expect(event.argsTruncated).toBe(false);
    }
    expect(events[3]).toMatchObject({ argsRedacted: null, durationMs: 5040, resultBytes: 10 });
    expect(events.map((event) => event.ts.getTime() - START)).toEqual([0, 0, 5000, 5040]);
    expect(JSON.stringify(events)).not.toContain("hunter2");
    expect(s.unrecorded).toEqual([]);
  });

  it.each([
    ["denied", "approval_denied"],
    ["pending", "approval_pending"],
    ["expired", "approval_expired"],
    ["cancelled", "approval_cancelled"],
  ] as const)(
    "AW-26 an approval that ended as %s never lets the call through and is recorded as %s",
    async (status, decision) => {
      const s = setup();
      const ticket = await s.auditor.decided(CONTEXT, reviewed());
      await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID });
      expect(await s.auditor.approvalSettled(ticket, { status, approvalId: APPROVAL_ID })).toBe(
        false,
      );
      // Nothing is written for it before the call ends.
      expect(await s.events()).toHaveLength(2);
      await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
      expect((await s.events())[2]).toMatchObject({
        eventType: "call_completed",
        decision,
        approvalId: APPROVAL_ID,
        outcome: "not_forwarded",
        detail: null,
      });
    },
  );

  it("a call withdrawn before anybody was asked is recorded as cancelled, without an approval", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    expect(
      await s.auditor.approvalSettled(ticket, { status: "cancelled", approvalId: undefined }),
    ).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    expect((await s.events())[1]).toMatchObject({
      decision: "approval_cancelled",
      approvalId: null,
    });
  });

  it.each([
    ["approval_limit", "deny"],
    ["approval_unavailable", "deny"],
    ["audit_unavailable", "error"],
  ] as const)(
    "a call nobody could be asked about (%s) is recorded as %s, with the reason",
    async (reason, decision) => {
      const s = setup();
      const ticket = await s.auditor.decided(CONTEXT, reviewed());
      expect(
        await s.auditor.approvalSettled(ticket, {
          status: "refused",
          reason,
          approvalId: undefined,
        }),
      ).toBe(false);
      await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
      expect((await s.events())[1]).toMatchObject({
        eventType: "call_completed",
        decision,
        ruleId: "reviewed",
        approvalId: null,
        outcome: "not_forwarded",
        detail: { reason },
      });
    },
  );

  it("AW-20 a call that was approved and that the policy denies by then is recorded as denied by the rule that denies it", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID });
    expect(
      await s.auditor.approvalSettled(ticket, {
        status: "refused",
        reason: "policy_denied",
        approvalId: APPROVAL_ID,
        ruleId: "no-writes",
        policyHash: "c".repeat(64),
      }),
    ).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    expect((await s.events())[2]).toMatchObject({
      eventType: "call_completed",
      decision: "deny",
      ruleId: "no-writes",
      policyHash: "c".repeat(64),
      approvalId: APPROVAL_ID,
      outcome: "not_forwarded",
      detail: { reason: "policy_denied" },
    });
  });

  it("a call whose waiting cannot be recorded does not go on to ask anybody", async () => {
    const s = setup({}, () => new StoreError("unavailable"));
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    expect(ticket).toEqual({ proceed: false });
    expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(false);
    expect(
      await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(false);
    await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    expect(
      s.unrecorded.map(([event, problem]) => [event.eventType, event.decision, problem]),
    ).toEqual([
      ["call_decision", "approval_pending", "unavailable"],
      ["call_completed", "error", "unavailable"],
    ]);
    expect(s.unrecorded[1]?.[0].detail).toEqual({ reason: "audit_unavailable" });
  });

  it("a call whose arguments cannot be recorded asks nobody, whatever the configuration", async () => {
    const s = setup({ onFailure: "allow" });
    const cycle: Record<string, unknown> = {};
    cycle["self"] = cycle;
    const ticket = await s.auditor.decided(CONTEXT, reviewed(cycle));
    expect(ticket).toEqual({ proceed: false });
    expect((await s.events())[0]).toMatchObject({
      decision: "error",
      detail: { arguments: "unrecordable" },
    });
  });

  it("a request for approval that cannot be recorded stops the wait, unless the gateway lets unrecorded calls through", async () => {
    const failing = (event: AuditEventInput): unknown =>
      event.eventType === "approval_requested" ? new StoreError("timeout") : undefined;
    const strict = setup({}, failing);
    const ticket = await strict.auditor.decided(CONTEXT, reviewed());
    expect(await strict.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(false);
    expect(strict.unrecorded.map(([event, problem]) => [event.eventType, problem])).toEqual([
      ["approval_requested", "timeout"],
    ]);

    const lenient = setup({ onFailure: "allow" }, failing);
    const other = await lenient.auditor.decided(CONTEXT, reviewed());
    expect(await lenient.auditor.approvalRequested(other, { id: APPROVAL_ID })).toBe(true);
    expect(lenient.unrecorded).toHaveLength(1);
  });

  it("a grant that cannot be recorded stops the call, unless the gateway lets unrecorded calls through", async () => {
    const failing = (event: AuditEventInput): unknown =>
      event.decision === "approval_granted" ? new StoreError("unavailable") : undefined;
    const strict = setup({}, failing);
    const ticket = await strict.auditor.decided(CONTEXT, reviewed());
    await strict.auditor.approvalRequested(ticket, { id: APPROVAL_ID });
    expect(
      await strict.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(false);
    await strict.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    expect(
      strict.unrecorded.map(([event, problem]) => [event.eventType, event.decision, problem]),
    ).toEqual([["call_decision", "approval_granted", "unavailable"]]);
    // How the call ended says why nothing was forwarded although somebody approved it.
    expect((await strict.events()).at(-1)).toMatchObject({
      eventType: "call_completed",
      decision: "error",
      approvalId: APPROVAL_ID,
      outcome: "not_forwarded",
      detail: { reason: "audit_unavailable" },
    });

    const lenient = setup({ onFailure: "allow" }, failing);
    const other = await lenient.auditor.decided(CONTEXT, reviewed());
    await lenient.auditor.approvalRequested(other, { id: APPROVAL_ID });
    expect(
      await lenient.auditor.approvalSettled(other, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(true);
  });

  it("AW-05 a grant of an approval the call did not ask for lets it through, on record with the id of that approval", async () => {
    const s = setup();
    const other = "00000000-0000-4000-8000-0000000000b2";
    // The call of the grant: an earlier, identical call asked, this one asks nobody.
    const unasked = await s.auditor.decided(CONTEXT, reviewed());
    expect(await s.auditor.approvalSettled(unasked, { status: "granted", approvalId: other })).toBe(
      true,
    );
    await s.auditor.completed(unasked, { end: "forwarded_ok", resultBytes: 1 });
    const events = await s.events();
    expect(events.map((event) => [event.eventType, event.decision, event.approvalId])).toEqual([
      ["call_decision", "approval_pending", null],
      ["call_decision", "approval_granted", other],
      ["call_completed", "approval_granted", other],
    ]);
    expect(new Set(events.map((event) => event.callId)).size).toBe(1);
  });

  it("AW-13 a call that asked for one approval and is let through by another records both", async () => {
    const s = setup();
    const other = "00000000-0000-4000-8000-0000000000b2";
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(true);
    // The first one went to an identical call: it asked again.
    expect(await s.auditor.approvalRequested(ticket, { id: other })).toBe(true);
    expect(await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: other })).toBe(
      true,
    );
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    expect(
      (await s.events()).map((event) => [event.eventType, event.decision, event.approvalId]),
    ).toEqual([
      ["call_decision", "approval_pending", null],
      ["approval_requested", "approval_pending", APPROVAL_ID],
      ["approval_requested", "approval_pending", other],
      ["call_decision", "approval_granted", other],
      ["call_completed", "approval_granted", other],
    ]);
  });

  it("a grant without the id of an approval lets nothing through", async () => {
    const s = setup();
    const nameless = await s.auditor.decided(CONTEXT, reviewed());
    await s.auditor.approvalRequested(nameless, { id: APPROVAL_ID });
    expect(
      await s.auditor.approvalSettled(nameless, { status: "granted", approvalId: undefined }),
    ).toBe(false);
    const junk = await s.auditor.decided(CONTEXT, reviewed());
    await s.auditor.approvalRequested(junk, { id: APPROVAL_ID });
    expect(
      await s.auditor.approvalSettled(junk, { status: "granted", approvalId: "'; drop table" }),
    ).toBe(false);
    for (const ticket of [nameless, junk]) {
      await s.auditor.completed(ticket, { end: "not_forwarded", resultBytes: undefined });
    }
    const completions = (await s.events()).filter((event) => event.eventType === "call_completed");
    expect(completions.map((event) => [event.decision, event.detail])).toEqual(
      Array.from({ length: 2 }, () => ["error", { reason: "approval_unavailable" }]),
    );
    expect((await s.events()).some((event) => event.decision === "approval_granted")).toBe(false);
  });

  it("an approval is asked for by its id, and the call is settled once", async () => {
    const s = setup();
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    expect(await s.auditor.approvalRequested(ticket, { id: "not-an-id" })).toBe(false);
    expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(true);
    expect(
      await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(true);
    // Settled: a second grant, or any other word about it, changes nothing.
    expect(
      await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
    ).toBe(false);
    expect(
      await s.auditor.approvalSettled(ticket, { status: "denied", approvalId: APPROVAL_ID }),
    ).toBe(false);
    expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(false);
    await s.auditor.completed(ticket, { end: "forwarded_ok", resultBytes: 1 });
    expect((await s.events()).map((event) => [event.eventType, event.decision])).toEqual([
      ["call_decision", "approval_pending"],
      ["approval_requested", "approval_pending"],
      ["call_decision", "approval_granted"],
      ["call_completed", "approval_granted"],
    ]);
  });

  it("a call that was allowed or denied has no approval to ask for or to settle", async () => {
    const s = setup();
    for (const decision of [allowed(), denied()]) {
      const ticket = await s.auditor.decided(CONTEXT, decision);
      expect(await s.auditor.approvalRequested(ticket, { id: APPROVAL_ID })).toBe(false);
      expect(
        await s.auditor.approvalSettled(ticket, { status: "granted", approvalId: APPROVAL_ID }),
      ).toBe(false);
    }
    expect(await s.auditor.approvalRequested({ proceed: true }, { id: APPROVAL_ID })).toBe(false);
    expect(
      await s.auditor.approvalSettled(
        { proceed: true },
        { status: "granted", approvalId: APPROVAL_ID },
      ),
    ).toBe(false);
    expect((await s.events()).map((event) => event.eventType)).toEqual([
      "call_decision",
      "call_decision",
    ]);
  });

  it("never rejects, whatever the store or the approval it is handed does", async () => {
    const s = setup({
      store: {
        appendAudit: () => {
          throw new Error("broken");
        },
      },
    });
    const ticket = await s.auditor.decided(CONTEXT, reviewed());
    expect(ticket).toEqual({ proceed: false });
    const lenient = setup({ onFailure: "allow" });
    const waiting = await lenient.auditor.decided(CONTEXT, reviewed());
    const hostile = {
      get id(): string {
        throw new Error("no id");
      },
    };
    expect(await lenient.auditor.approvalRequested(waiting, hostile)).toBe(false);
    const settlement = {
      get status(): "granted" {
        throw new Error("no status");
      },
      approvalId: APPROVAL_ID,
    };
    expect(await lenient.auditor.approvalSettled(waiting, settlement)).toBe(false);
  });
});
