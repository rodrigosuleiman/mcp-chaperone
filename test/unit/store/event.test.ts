import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  auditEventColumns,
  auditEventHash,
  jsonDepth,
  prepareAuditEvent,
  prepareAuditFilter,
  prepareFromSeq,
} from "../../../src/store/event.js";
import {
  DEFAULT_AUDIT_LIST_LIMIT,
  MAX_AUDIT_EVENT_LENGTH,
  StoreError,
} from "../../../src/store/index.js";
import type { AuditEventFields, AuditEventInput } from "../../../src/store/index.js";

const ID = "00000000-0000-4000-8000-000000000001";
const TS = new Date("2026-12-27T12:34:56.789Z");
const MINIMAL: AuditEventInput = { id: ID, ts: TS, eventType: "gateway_start" };

const EMPTY: AuditEventFields = {
  id: ID,
  ts: TS,
  eventType: "gateway_start",
  gatewayInstance: null,
  actor: null,
  osUser: null,
  clientName: null,
  clientVersion: null,
  protocolVersion: null,
  upstream: null,
  callId: null,
  requestId: null,
  tool: null,
  argsRedacted: null,
  argsTruncated: null,
  argsFingerprint: null,
  decision: null,
  ruleId: null,
  policyHash: null,
  approvalId: null,
  decidedBy: null,
  outcome: null,
  durationMs: null,
  resultBytes: null,
  traceId: null,
  detail: null,
};

/** The canonical text of EMPTY with no previous hash. */
const CANONICAL_EMPTY =
  '{"actor":null,"approval_id":null,"args_fingerprint":null,"args_redacted":null,' +
  '"args_truncated":null,"call_id":null,"client_name":null,"client_version":null,' +
  '"decided_by":null,"decision":null,"detail":null,"duration_ms":null,' +
  '"event_type":"gateway_start","gateway_instance":null,' +
  `"id":"${ID}","os_user":null,"outcome":null,"policy_hash":null,"prev_hash":null,` +
  '"protocol_version":null,"request_id":null,"result_bytes":null,"rule_id":null,"tool":null,' +
  '"trace_id":null,"ts":"2026-12-27T12:34:56.789Z","upstream":null}';

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

describe("preparing an audit event", () => {
  it("fills every field that has no value with null", () => {
    expect(prepareAuditEvent(MINIMAL)).toEqual({
      fields: EMPTY,
      argsRedactedText: null,
      detailText: null,
    });
  });

  it("copies the time and the JSON fields, in canonical form", () => {
    const args = { b: [1, { z: 1, a: 2 }], a: "x" };
    const prepared = prepareAuditEvent({ ...MINIMAL, argsRedacted: args, detail: [3, 2, 1] });
    expect(prepared.argsRedactedText).toBe('{"a":"x","b":[1,{"a":2,"z":1}]}');
    expect(prepared.detailText).toBe("[3,2,1]");
    expect(prepared.fields.argsRedacted).toEqual(args);
    expect(prepared.fields.argsRedacted).not.toBe(args);
    expect(prepared.fields.ts).toEqual(TS);
    expect(prepared.fields.ts).not.toBe(TS);
  });

  it("takes JSON values that are not objects, and treats a top-level null as absent", () => {
    expect(prepareAuditEvent({ ...MINIMAL, detail: "text" }).detailText).toBe('"text"');
    expect(prepareAuditEvent({ ...MINIMAL, detail: 0 }).detailText).toBe("0");
    expect(prepareAuditEvent({ ...MINIMAL, detail: false }).fields.detail).toBe(false);
    expect(prepareAuditEvent({ ...MINIMAL, detail: null }).detailText).toBeNull();
  });

  it("does not let an inherited property stand for a field", () => {
    const input = Object.create({ actor: 7, decision: "bogus" }) as Record<string, unknown>;
    Object.assign(input, MINIMAL);
    // What is read is read by name: the check sees the inherited value and refuses it.
    expect(() => prepareAuditEvent(input as never)).toThrow(StoreError);
  });
});

describe("the depth of a JSON text", () => {
  it.each([
    ["1", 0],
    ['"text"', 0],
    ["[]", 1],
    ["{}", 1],
    ['{"a":[1,[2]],"b":{}}', 3],
    ["[[[]],[[[]]],[]]", 4],
    ['"[[[[ not nesting ]]]]"', 0],
    ['["a \\" [[[", "]]]"]', 1],
    ['["\\\\", [[]]]', 3],
    ['{"[{":[{"}]":1}]}', 3],
  ])("of %s is %i", (text, depth) => {
    expect(jsonDepth(text)).toBe(depth);
    expect(() => JSON.parse(text) as unknown).not.toThrow();
  });
});

describe("the hash of an audit event", () => {
  it("is SHA-256 over the previous hash, a line feed and the canonical event with every field", () => {
    const canonical = CANONICAL_EMPTY;
    const first = auditEventHash(null, EMPTY);
    expect(first).toBe(sha256(`\n${canonical}`));

    const chained = canonical.replace('"prev_hash":null', `"prev_hash":"${first}"`);
    expect(auditEventHash(first, EMPTY)).toBe(sha256(`${first}\n${chained}`));
  });

  it("is the same for the same event, and for an absent field and a null one", () => {
    const withNulls = prepareAuditEvent({ ...MINIMAL, actor: null, detail: null }).fields;
    const without = prepareAuditEvent(MINIMAL).fields;
    expect(auditEventHash(null, withNulls)).toBe(auditEventHash(null, without));
    expect(auditEventHash("abc", without)).toBe(auditEventHash("abc", without));
  });

  it.each<[keyof AuditEventFields, unknown]>([
    ["id", "00000000-0000-4000-8000-000000000002"],
    ["ts", new Date(TS.getTime() + 1)],
    ["eventType", "gateway_stop"],
    ["gatewayInstance", ID],
    ["actor", "alice"],
    ["osUser", "alice"],
    ["clientName", "client"],
    ["clientVersion", "1"],
    ["protocolVersion", "2026-07-28"],
    ["upstream", "files"],
    ["callId", ID],
    ["requestId", "n:1"],
    ["tool", "read"],
    ["argsRedacted", {}],
    ["argsTruncated", false],
    ["argsFingerprint", "f"],
    ["decision", "allow"],
    ["ruleId", "r"],
    ["policyHash", "p"],
    ["approvalId", ID],
    ["decidedBy", "bob"],
    ["outcome", "accepted"],
    ["durationMs", 0],
    ["resultBytes", 0],
    ["traceId", "t"],
    ["detail", ""],
  ])("changes when %s changes", (field, value) => {
    const changed = { ...EMPTY, [field]: value };
    expect(auditEventHash(null, changed)).not.toBe(auditEventHash(null, EMPTY));
    expect(auditEventHash("p", changed)).not.toBe(auditEventHash("p", EMPTY));
  });

  it("tells apart the same text in two different fields, and an empty string from no value", () => {
    const hashes = new Set(
      (["actor", "osUser", "tool", "ruleId", "decidedBy", "traceId"] as const).flatMap((field) => [
        auditEventHash(null, { ...EMPTY, [field]: "x" }),
        auditEventHash(null, { ...EMPTY, [field]: "" }),
      ]),
    );
    hashes.add(auditEventHash(null, EMPTY));
    expect(hashes.size).toBe(13);
    expect(auditEventHash("", EMPTY)).not.toBe(auditEventHash(null, EMPTY));
  });

  it("refuses an event whose canonical text is longer than the limit, at the limit exactly", () => {
    // `tool` is `null`, four characters, in the text above; a string of n characters takes n + 2.
    const room = MAX_AUDIT_EVENT_LENGTH - CANONICAL_EMPTY.length;
    const fits = { ...EMPTY, tool: "x".repeat(room + 2) };
    expect(auditEventHash(null, fits)).toMatch(/^[0-9a-f]{64}$/);
    const over = { ...fits, tool: `${fits.tool}x` };
    expect(() => auditEventHash(null, over)).toThrow(
      "the audit event is larger than the store takes",
    );
    // The hash that precedes it is part of what is measured.
    expect(() => auditEventHash("h".repeat(64), fits)).toThrow(StoreError);
  });

  it("lets an error that is not about the event through", () => {
    const hostile = {
      ...EMPTY,
      get tool(): string {
        throw new RangeError("not the store's");
      },
    };
    expect(() => auditEventHash(null, hostile)).toThrow(RangeError);
    const proxy = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new TypeError("trap");
        },
      },
    );
    expect(() => prepareAuditEvent({ ...MINIMAL, detail: proxy })).toThrow(TypeError);
  });
});

describe("an audit event under its column names", () => {
  it("has every column, with null where the event has no value", () => {
    expect(auditEventColumns(MINIMAL)).toEqual({
      id: ID,
      ts: "2026-12-27T12:34:56.789Z",
      event_type: "gateway_start",
      gateway_instance: null,
      actor: null,
      os_user: null,
      client_name: null,
      client_version: null,
      protocol_version: null,
      upstream: null,
      call_id: null,
      request_id: null,
      tool: null,
      args_redacted: null,
      args_truncated: null,
      args_fingerprint: null,
      decision: null,
      rule_id: null,
      policy_hash: null,
      approval_id: null,
      decided_by: null,
      outcome: null,
      duration_ms: null,
      result_bytes: null,
      trace_id: null,
      detail: null,
    });
    expect(auditEventColumns(EMPTY)).toEqual(auditEventColumns(MINIMAL));
  });

  it("carries each value under the name of its column", () => {
    const call = "00000000-0000-4000-8000-000000000002";
    expect(
      auditEventColumns({
        id: ID,
        ts: TS,
        eventType: "call_completed",
        gatewayInstance: ID,
        actor: "alice",
        osUser: "svc",
        clientName: "c",
        clientVersion: "1",
        protocolVersion: "2025-11-25",
        upstream: "db",
        callId: call,
        requestId: "n:1",
        tool: "query",
        argsRedacted: { sql: "select 1" },
        argsTruncated: false,
        argsFingerprint: "f",
        decision: "allow",
        ruleId: "r",
        policyHash: "p",
        approvalId: call,
        decidedBy: "bob",
        outcome: "forwarded_ok",
        durationMs: 0,
        resultBytes: 12,
        traceId: "t",
        detail: { reason: "x" },
      }),
    ).toEqual({
      id: ID,
      ts: "2026-12-27T12:34:56.789Z",
      event_type: "call_completed",
      gateway_instance: ID,
      actor: "alice",
      os_user: "svc",
      client_name: "c",
      client_version: "1",
      protocol_version: "2025-11-25",
      upstream: "db",
      call_id: call,
      request_id: "n:1",
      tool: "query",
      args_redacted: { sql: "select 1" },
      args_truncated: false,
      args_fingerprint: "f",
      decision: "allow",
      rule_id: "r",
      policy_hash: "p",
      approval_id: call,
      decided_by: "bob",
      outcome: "forwarded_ok",
      duration_ms: 0,
      result_bytes: 12,
      trace_id: "t",
      detail: { reason: "x" },
    });
  });

  it("writes a time that is not one as null, so that any event can be written out", () => {
    expect(auditEventColumns({ ...MINIMAL, ts: new Date(Number.NaN) })).toMatchObject({
      id: ID,
      ts: null,
    });
  });
});

describe("preparing a filter", () => {
  it("fills in the default limit and passes the conditions on", () => {
    expect(prepareAuditFilter({})).toEqual({
      tool: undefined,
      actor: undefined,
      decision: undefined,
      since: undefined,
      until: undefined,
      limit: DEFAULT_AUDIT_LIST_LIMIT,
    });
    const since = new Date(1);
    const until = new Date(2);
    expect(
      prepareAuditFilter({ tool: "", actor: "a", decision: "deny", since, until, limit: 1 }),
    ).toEqual({ tool: "", actor: "a", decision: "deny", since, until, limit: 1 });
  });

  it("starts iterating at the first event unless told where", () => {
    expect(prepareFromSeq(undefined)).toBe(1);
    expect(prepareFromSeq(0)).toBe(0);
    expect(prepareFromSeq(Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
  });
});
