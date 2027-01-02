/**
 * The contract of a store. Every case runs against the memory driver and,
 * when a test database is named, against PostgreSQL: what one driver does,
 * the other does too.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { transition } from "../../../src/approval/index.js";
import type { ApprovalEvent } from "../../../src/approval/index.js";
import {
  auditEventHash,
  createMemoryStore,
  createPostgresStore,
  MAX_APPROVAL_LENGTH,
  MAX_APPROVERS,
  MAX_AUDIT_EVENT_LENGTH,
  MAX_AUDIT_INTEGER,
  MAX_AUDIT_LIST_LIMIT,
  StoreError,
} from "../../../src/store/index.js";
import type {
  Approval,
  ApprovalDecision,
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
  NewApproval,
  Store,
  StoreProblem,
} from "../../../src/store/index.js";
import { createTestSchema, testDatabaseUrl } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const NOW = new Date("2026-12-27T12:00:00.000Z");
/** What the stores under test take for the current time. Set back before every test. */
const clock = { now: NOW };

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function event(n: number, extra: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    id: uuid(n),
    ts: new Date(NOW.getTime() + n * 1000),
    eventType: "call_decision",
    ...extra,
  };
}

const FULL: AuditEventInput = {
  id: uuid(0xf011),
  ts: new Date("2026-12-27T12:34:56.789Z"),
  eventType: "call_completed",
  gatewayInstance: uuid(0xa),
  actor: "alice",
  osUser: "alice-os",
  clientName: "client",
  clientVersion: "1.2.3",
  protocolVersion: "2026-07-28",
  upstream: "files",
  callId: uuid(0xb),
  requestId: "n:7",
  tool: "write_file",
  argsRedacted: { path: "/tmp/x", nested: { list: [1, 2.5, true, null, "text"] } },
  argsTruncated: false,
  argsFingerprint: "f".repeat(64),
  decision: "allow",
  ruleId: "writes",
  policyHash: "a".repeat(64),
  approvalId: uuid(0xc),
  decidedBy: "bob",
  outcome: "forwarded_ok",
  durationMs: 12,
  resultBytes: 345,
  traceId: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
  detail: { note: "done" },
};

/** What `fields` should be recorded as: everything present, `null` where there is no value. */
function fieldsOf(input: AuditEventInput): AuditEventFields {
  return {
    id: input.id,
    ts: input.ts,
    eventType: input.eventType,
    gatewayInstance: input.gatewayInstance ?? null,
    actor: input.actor ?? null,
    osUser: input.osUser ?? null,
    clientName: input.clientName ?? null,
    clientVersion: input.clientVersion ?? null,
    protocolVersion: input.protocolVersion ?? null,
    upstream: input.upstream ?? null,
    callId: input.callId ?? null,
    requestId: input.requestId ?? null,
    tool: input.tool ?? null,
    argsRedacted: input.argsRedacted ?? null,
    argsTruncated: input.argsTruncated ?? null,
    argsFingerprint: input.argsFingerprint ?? null,
    decision: input.decision ?? null,
    ruleId: input.ruleId ?? null,
    policyHash: input.policyHash ?? null,
    approvalId: input.approvalId ?? null,
    decidedBy: input.decidedBy ?? null,
    outcome: input.outcome ?? null,
    durationMs: input.durationMs ?? null,
    resultBytes: input.resultBytes ?? null,
    traceId: input.traceId ?? null,
    detail: input.detail ?? null,
  };
}

async function problemOf(action: Promise<unknown>): Promise<StoreProblem | "resolved"> {
  try {
    await action;
    return "resolved";
  } catch (error) {
    if (error instanceof StoreError) {
      return error.problem;
    }
    throw error;
  }
}

async function fieldOf(action: Promise<unknown>): Promise<string | undefined> {
  try {
    await action;
    return "resolved";
  } catch (error) {
    if (error instanceof StoreError) {
      return `${error.problem}:${String(error.field)}`;
    }
    throw error;
  }
}

async function collect(events: AsyncIterable<AuditEventRecord>): Promise<AuditEventRecord[]> {
  const all: AuditEventRecord[] = [];
  for await (const record of events) {
    all.push(record);
  }
  return all;
}

interface Driver {
  readonly name: string;
  readonly available: boolean;
  /** A store over nothing: no events, no approvers. */
  fresh(): Promise<Store>;
  cleanup(): Promise<void>;
}

function memoryDriver(): Driver {
  return {
    name: "memory",
    available: true,
    fresh: () => {
      let id = 0x1000;
      return Promise.resolve(
        createMemoryStore({ now: () => clock.now, newId: () => uuid((id += 1)) }),
      );
    },
    cleanup: () => Promise.resolve(),
  };
}

function postgresDriver(): Driver {
  const schemas: TestSchema[] = [];
  const stores: Store[] = [];
  return {
    name: "postgres",
    available: DATABASE !== undefined,
    fresh: async () => {
      const schema = await createTestSchema(String(DATABASE));
      schemas.push(schema);
      let id = 0x1000;
      const store = createPostgresStore({
        url: schema.url,
        now: () => clock.now,
        newId: () => uuid((id += 1)),
      });
      stores.push(store);
      await store.migrate();
      return store;
    },
    cleanup: async () => {
      await Promise.all(stores.splice(0).map((store) => store.close()));
      await Promise.all(schemas.splice(0).map((schema) => schema.drop()));
    },
  };
}

describe.each([memoryDriver(), postgresDriver()])("store contract: $name", (driver) => {
  let store: Store;

  beforeEach(async (context) => {
    clock.now = NOW;
    if (!driver.available) {
      context.skip();
      return;
    }
    store = await driver.fresh();
  });

  // After every test, not once at the end: a database takes only so many connections.
  afterEach(async () => {
    await driver.cleanup();
  });

  describe("the audit trail", () => {
    it("ST-01 appendAudit returns the record, with a position that grows with every event", async () => {
      const first = await store.appendAudit(FULL);
      const second = await store.appendAudit(event(2));
      const third = await store.appendAudit(event(3));

      expect(first).toEqual({
        ...fieldsOf(FULL),
        seq: first.seq,
        prevHash: null,
        hash: auditEventHash(null, fieldsOf(FULL)),
      });
      expect(second.seq).toBeGreaterThan(first.seq);
      expect(third.seq).toBeGreaterThan(second.seq);
      expect(second).toEqual({
        ...fieldsOf(event(2)),
        seq: second.seq,
        prevHash: first.hash,
        hash: auditEventHash(first.hash, fieldsOf(event(2))),
      });
      expect(third.prevHash).toBe(second.hash);
      expect(third.hash).toBe(auditEventHash(second.hash, fieldsOf(event(3))));
    });

    it("records a field that is absent exactly like one that is null", async () => {
      const absent = await store.appendAudit(event(1));
      const explicit = await store.appendAudit({
        ...event(1),
        id: uuid(2),
        actor: null,
        argsRedacted: null,
        argsTruncated: null,
        decision: null,
        outcome: null,
        durationMs: null,
        detail: null,
      });
      expect({ ...explicit, id: absent.id, seq: 0, prevHash: null, hash: "" }).toEqual({
        ...absent,
        seq: 0,
        prevHash: null,
        hash: "",
      });
    });

    it("reads back what was recorded, not what the caller still holds", async () => {
      const args = { list: [1, 2], inner: { a: "b" } };
      const ts = new Date(NOW);
      const recorded = await store.appendAudit({ ...event(1), ts, argsRedacted: args });
      args.list.push(3);
      args.inner.a = "changed";
      ts.setTime(0);
      (recorded.argsRedacted as { list: number[] }).list.push(4);
      recorded.ts.setTime(0);

      const [read] = await store.listAudit({});
      expect(read?.argsRedacted).toEqual({ list: [1, 2], inner: { a: "b" } });
      expect(read?.ts).toEqual(NOW);
    });

    it("keeps numbers, key names and times as they were given", async () => {
      const args = {
        numbers: [0, -1, 1.5, 1e21, 5e-324, 1.7976931348623157e308, 2 ** 53],
        __proto__key: 1,
        constructor: "c",
        "": "empty key",
        deep: { a: [{ b: [{ c: {} }] }] },
      };
      const recorded = await store.appendAudit({
        ...event(1),
        ts: new Date("0001-01-01T00:00:00.000Z"),
        argsRedacted: JSON.parse(`{"__proto__":{"x":1},"args":${JSON.stringify(args)}}`) as never,
      });
      const last = await store.appendAudit({
        ...event(2),
        ts: new Date("9999-12-31T23:59:59.999Z"),
      });
      const [first, second] = await store.listAudit({});

      expect(first).toEqual(recorded);
      expect(JSON.stringify(first?.argsRedacted)).toContain('"__proto__":{"x":1}');
      expect((first?.argsRedacted as { args: unknown }).args).toEqual(args);
      expect(first?.ts.toISOString()).toBe("0001-01-01T00:00:00.000Z");
      expect(second).toEqual(last);
      expect(second?.ts.toISOString()).toBe("9999-12-31T23:59:59.999Z");
    });

    it("PG-17 keeps quotes, semicolons, comment marks, NUL, lone surrogates and any Unicode in every text field", async () => {
      const hostile = [
        "'; DROP TABLE audit_events; --",
        'double " quote and back\\slash',
        "nul \0 inside",
        "\0",
        "lone \ud800 high and \udc00 low",
        "[ESCAPED]looks like the store's own marker",
        '[ESCAPED]"quoted"',
        "日本語 🙂 \u202e right-to-left \u0007 bell \r\n line",
        "$1 $$ %s {0} \\u0000 \\N",
        "",
      ];
      const recorded: AuditEventRecord[] = [];
      for (const [index, text] of hostile.entries()) {
        recorded.push(
          await store.appendAudit({
            ...event(index),
            actor: text,
            osUser: text,
            clientName: text,
            clientVersion: text,
            protocolVersion: text,
            upstream: text,
            requestId: text,
            tool: text,
            argsRedacted: { [text]: text, list: [text, { [`k${text}`]: [text] }] },
            argsFingerprint: text,
            ruleId: text,
            policyHash: text,
            decidedBy: text,
            traceId: text,
            detail: [text],
          }),
        );
      }

      for (const [index, text] of hostile.entries()) {
        expect(recorded[index]).toEqual({
          ...fieldsOf(event(index)),
          seq: recorded[index]?.seq,
          prevHash: recorded[index - 1]?.hash ?? null,
          hash: recorded[index]?.hash,
          actor: text,
          osUser: text,
          clientName: text,
          clientVersion: text,
          protocolVersion: text,
          upstream: text,
          requestId: text,
          tool: text,
          argsRedacted: { [text]: text, list: [text, { [`k${text}`]: [text] }] },
          argsFingerprint: text,
          ruleId: text,
          policyHash: text,
          decidedBy: text,
          traceId: text,
          detail: [text],
        });
        // Found again by the same text, and only by it.
        expect(await store.listAudit({ tool: text, actor: text })).toEqual([recorded[index]]);
      }
      expect(await collect(store.iterateAudit())).toEqual(recorded);
      // The trail is whole: nothing in a value was taken for a statement.
      expect((await store.auditHead())?.seq).toBe(recorded.at(-1)?.seq);
    });

    it("ST-02 listAudit filters by tool, actor, decision, time range and limit", async () => {
      const recorded: AuditEventRecord[] = [];
      const shapes: Partial<AuditEventInput>[] = [
        { tool: "read", actor: "alice", decision: "allow" },
        { tool: "read", actor: "bob", decision: "deny" },
        { tool: "write", actor: "alice", decision: "deny" },
        { tool: "write", actor: "bob", decision: "allow" },
        { tool: "read", actor: "alice", decision: "deny" },
        {},
      ];
      for (const [index, shape] of shapes.entries()) {
        recorded.push(await store.appendAudit(event(index, shape)));
      }
      const at = (...indexes: number[]): (AuditEventRecord | undefined)[] =>
        indexes.map((index) => recorded[index]);

      expect(await store.listAudit({})).toEqual(recorded);
      expect(await store.listAudit({ tool: "read" })).toEqual(at(0, 1, 4));
      expect(await store.listAudit({ actor: "alice" })).toEqual(at(0, 2, 4));
      expect(await store.listAudit({ decision: "deny" })).toEqual(at(1, 2, 4));
      expect(await store.listAudit({ tool: "read", actor: "alice", decision: "deny" })).toEqual(
        at(4),
      );
      expect(await store.listAudit({ tool: "missing" })).toEqual([]);
      // `since` is inclusive and `until` is not.
      expect(await store.listAudit({ since: event(2).ts })).toEqual(at(2, 3, 4, 5));
      expect(await store.listAudit({ until: event(2).ts })).toEqual(at(0, 1));
      expect(await store.listAudit({ since: event(1).ts, until: event(4).ts })).toEqual(
        at(1, 2, 3),
      );
      expect(await store.listAudit({ since: event(3).ts, until: event(3).ts })).toEqual([]);
      // The limit keeps the most recent, still oldest first.
      expect(await store.listAudit({ limit: 2 })).toEqual(at(4, 5));
      expect(await store.listAudit({ tool: "read", limit: 2 })).toEqual(at(1, 4));
      expect(await store.listAudit({ limit: 1, until: event(3).ts })).toEqual(at(2));
      expect(await store.listAudit({ limit: MAX_AUDIT_LIST_LIMIT })).toEqual(recorded);
    });

    it("returns at most 100 events when the filter names no limit", async () => {
      for (let n = 0; n < 105; n += 1) {
        await store.appendAudit(event(n));
      }
      const listed = await store.listAudit({});
      expect(listed.map((record) => record.id)).toEqual(
        Array.from({ length: 100 }, (_, index) => uuid(index + 5)),
      );
    });

    it("ST-03 iterateAudit goes through the events in the order they were recorded, past a thousand", async () => {
      const count = 1203;
      const seqs: number[] = [];
      for (let n = 0; n < count; n += 1) {
        seqs.push((await store.appendAudit(event(n))).seq);
      }

      const all = await collect(store.iterateAudit());
      expect(all.map((record) => record.id)).toEqual(
        Array.from({ length: count }, (_, n) => uuid(n)),
      );
      expect(all.map((record) => record.seq)).toEqual(seqs);
      expect(seqs).toEqual([...seqs].sort((a, b) => a - b));
      all.forEach((record, index) => {
        expect(record.prevHash).toBe(index === 0 ? null : all[index - 1]?.hash);
      });

      const from = seqs[1000] ?? 0;
      expect((await collect(store.iterateAudit(from))).map((record) => record.seq)).toEqual(
        seqs.slice(1000),
      );
      expect(await collect(store.iterateAudit(0))).toEqual(all);
      expect(await collect(store.iterateAudit((seqs.at(-1) ?? 0) + 1))).toEqual([]);
      // More than a thousand appends, each several round trips to the database: next to the
      // other test files, on a slow machine, that has taken longer than the default of five
      // seconds. A guard against a test that never ends, never a measurement.
    }, 60_000);

    it("iterateAudit sees an event that was appended while it was going", async () => {
      await store.appendAudit(event(1));
      await store.appendAudit(event(2));
      const ids: string[] = [];
      for await (const record of store.iterateAudit()) {
        ids.push(record.id);
        if (ids.length === 1) {
          await store.appendAudit(event(3));
        }
      }
      // PostgreSQL reads a page at a time: it may or may not see the third.
      expect(ids.slice(0, 2)).toEqual([uuid(1), uuid(2)]);
      expect(ids.length).toBeLessThanOrEqual(3);
    });

    it("ST-04 auditHead is the position and hash of the last event, and null while there is none", async () => {
      expect(await store.auditHead()).toBeNull();
      expect(await store.listAudit({})).toEqual([]);
      expect(await collect(store.iterateAudit())).toEqual([]);

      const first = await store.appendAudit(event(1));
      expect(await store.auditHead()).toEqual({ seq: first.seq, hash: first.hash });
      let last = first;
      for (let n = 2; n <= 12; n += 1) {
        last = await store.appendAudit(event(n));
      }
      expect(await store.auditHead()).toEqual({ seq: last.seq, hash: last.hash });
      expect(last.hash).toMatch(/^[0-9a-f]{64}$/);
    });

    it("chains appends made at the same time, each to the one recorded before it", async () => {
      const appended = await Promise.all(
        Array.from({ length: 40 }, (_, n) => store.appendAudit(event(n))),
      );
      const all = await collect(store.iterateAudit());
      expect(all).toHaveLength(40);
      expect(new Set(appended.map((record) => record.seq)).size).toBe(40);
      all.forEach((record, index) => {
        const prevHash = index === 0 ? null : (all[index - 1]?.hash ?? "");
        expect(record.prevHash).toBe(prevHash);
        expect(record.hash).toBe(auditEventHash(prevHash, record));
      });
    });

    it("refuses an event with the id of one already recorded, and records nothing", async () => {
      const first = await store.appendAudit(event(1));
      expect(await fieldOf(store.appendAudit({ ...event(2), id: uuid(1) }))).toBe("duplicate:id");
      expect(await store.auditHead()).toEqual({ seq: first.seq, hash: first.hash });
      // The trail carries on from the event that was recorded.
      const next = await store.appendAudit(event(2));
      expect(next.prevHash).toBe(first.hash);
    });

    it.each<[string, Partial<Record<keyof AuditEventInput, unknown>>]>([
      ["id", { id: "not-a-uuid" }],
      ["id", { id: uuid(1).toUpperCase().replace("00000000", "ABCDEF00") }],
      ["id", { id: `{${uuid(1)}}` }],
      ["id", { id: `${uuid(1)}\n` }],
      ["ts", { ts: new Date(Number.NaN) }],
      ["ts", { ts: "2026-12-27T12:00:00.000Z" }],
      ["ts", { ts: new Date("0000-12-31T23:59:59.999Z") }],
      ["ts", { ts: new Date("+010000-01-01T00:00:00.000Z") }],
      ["eventType", { eventType: "call_decided" }],
      ["eventType", { eventType: undefined }],
      ["gatewayInstance", { gatewayInstance: "x" }],
      ["callId", { callId: 7 }],
      ["approvalId", { approvalId: "" }],
      ["actor", { actor: 7 }],
      ["tool", { tool: ["read"] }],
      ["requestId", { requestId: 7 }],
      ["argsTruncated", { argsTruncated: "yes" }],
      ["decision", { decision: "maybe" }],
      ["decision", { decision: "toString" }],
      ["outcome", { outcome: "ok" }],
      ["durationMs", { durationMs: -1 }],
      ["durationMs", { durationMs: 1.5 }],
      ["durationMs", { durationMs: "12" }],
      ["resultBytes", { resultBytes: MAX_AUDIT_INTEGER + 1 }],
      ["resultBytes", { resultBytes: Number.NaN }],
      ["argsRedacted", { argsRedacted: { when: new Date(0) } }],
      ["argsRedacted", { argsRedacted: { n: Number.POSITIVE_INFINITY } }],
      ["argsRedacted", { argsRedacted: { f: () => 1 } }],
      ["detail", { detail: { u: undefined } }],
    ])("refuses an event whose %s cannot be recorded, and records nothing", async (field, bad) => {
      const input = { ...FULL, ...bad } as AuditEventInput;
      expect(await fieldOf(store.appendAudit(input))).toBe(`invalid_input:${field}`);
      expect(await store.auditHead()).toBeNull();
    });

    it("refuses an event that contains itself or nests too deep", async () => {
      const cycle: Record<string, unknown> = {};
      cycle["self"] = cycle;
      expect(await fieldOf(store.appendAudit({ ...event(1), detail: cycle as never }))).toBe(
        "invalid_input:detail",
      );
      const nested = (levels: number): never =>
        JSON.parse("[".repeat(levels) + "]".repeat(levels)) as never;
      expect(await fieldOf(store.appendAudit({ ...event(1), argsRedacted: nested(257) }))).toBe(
        "invalid_input:argsRedacted",
      );
      const deepest = await store.appendAudit({ ...event(1), argsRedacted: nested(256) });
      expect((await store.listAudit({}))[0]).toEqual(deepest);
    });

    it("takes the largest values the integer fields hold", async () => {
      const recorded = await store.appendAudit({
        ...event(1),
        durationMs: MAX_AUDIT_INTEGER,
        resultBytes: 0,
        argsTruncated: true,
      });
      expect(recorded).toMatchObject({
        durationMs: MAX_AUDIT_INTEGER,
        resultBytes: 0,
        argsTruncated: true,
      });
      expect((await store.listAudit({}))[0]).toEqual(recorded);
    });

    it("PG-23 never records an event with a megabyte of text in its arguments", async () => {
      const megabyte = "x".repeat(1_048_576);
      expect(
        await fieldOf(store.appendAudit({ ...event(1), argsRedacted: { content: megabyte } })),
      ).toBe("too_large:argsRedacted");
      expect(await fieldOf(store.appendAudit({ ...event(1), detail: megabyte }))).toBe(
        "too_large:detail",
      );
      // Each part fits by itself; the whole does not.
      const half = "y".repeat(MAX_AUDIT_EVENT_LENGTH / 2);
      expect(
        await fieldOf(store.appendAudit({ ...event(1), argsRedacted: [half], detail: [half] })),
      ).toBe("too_large:undefined");
      expect(await fieldOf(store.appendAudit({ ...event(1), tool: megabyte }))).toBe(
        "too_large:undefined",
      );
      expect(await store.auditHead()).toBeNull();

      const fits = await store.appendAudit({ ...event(1), detail: "z".repeat(1_000_000) });
      expect((await store.listAudit({}))[0]).toEqual(fits);
    });

    it.each<[string, Record<string, unknown>]>([
      ["limit", { limit: 0 }],
      ["limit", { limit: MAX_AUDIT_LIST_LIMIT + 1 }],
      ["limit", { limit: 1.5 }],
      ["limit", { limit: "10" }],
      ["tool", { tool: 7 }],
      ["actor", { actor: null }],
      ["decision", { decision: "nope" }],
      ["since", { since: new Date(Number.NaN) }],
      ["until", { until: "2026-01-01" }],
    ])("refuses a filter whose %s is not usable", async (field, filter) => {
      expect(await fieldOf(store.listAudit(filter))).toBe(`invalid_input:${field}`);
    });

    it.each([-1, 1.5, Number.NaN, "1", 2 ** 53])(
      "refuses to iterate from %s, which is not a position",
      async (fromSeq) => {
        expect(await fieldOf(collect(store.iterateAudit(fromSeq as never)))).toBe(
          "invalid_input:fromSeq",
        );
      },
    );
  });

  describe("approvals", () => {
    const FINGERPRINT = "f".repeat(64);
    const INSTANCE = uuid(0xabc);
    /** A time `seconds` after the approvals of these tests are created. */
    const at = (seconds: number): Date => new Date(NOW.getTime() + seconds * 1000);
    /** Long enough that only what is being tested ends a wait. */
    const LONG_MS = 60_000;

    function approval(n: number, extra: Partial<NewApproval> = {}): NewApproval {
      return {
        id: uuid(n),
        createdAt: NOW,
        ttlSeconds: 600,
        actor: "alice",
        upstream: "files",
        tool: "write_file",
        fingerprint: FINGERPRINT,
        argsRedacted: { path: "/tmp/x" },
        ruleId: "writes",
        policyHash: "a".repeat(64),
        ...extra,
      };
    }

    function approve(approver = "bob", extra: Partial<ApprovalDecision> = {}): ApprovalDecision {
      return {
        action: "approve",
        approver,
        grantTtlSeconds: 300,
        forbidSelfApproval: true,
        ...extra,
      };
    }

    function deny(approver = "bob", note?: string): ApprovalDecision {
      return { action: "deny", approver, note };
    }

    /** What a new approval is recorded as. */
    function pendingOf(input: NewApproval): Approval {
      return {
        id: input.id,
        createdAt: input.createdAt,
        expiresAt: new Date(input.createdAt.getTime() + input.ttlSeconds * 1000),
        status: "pending",
        actor: input.actor,
        upstream: input.upstream,
        tool: input.tool,
        fingerprint: input.fingerprint,
        argsRedacted: input.argsRedacted,
        argsTruncated: input.argsTruncated ?? false,
        ruleId: input.ruleId,
        policyHash: input.policyHash,
        reason: input.reason ?? null,
        allowedApprovers: input.allowedApprovers ?? null,
        decidedBy: null,
        decidedAt: null,
        decisionNote: null,
        grantExpiresAt: null,
        consumedAt: null,
        consumedByInstance: null,
      };
    }

    async function approved(n: number, extra: Partial<NewApproval> = {}): Promise<Approval> {
      await store.createApproval(approval(n, extra));
      const decided = await store.decideApproval(uuid(n), approve(), at(10));
      if (!decided.ok) {
        throw new Error(`approval ${String(n)} was not approved: ${decided.reason}`);
      }
      return decided.approval;
    }

    it("ST-05 createApproval records a pending approval that getApproval gives back", async () => {
      const input = approval(1, {
        createdAt: new Date("2026-12-27T12:34:56.789Z"),
        ttlSeconds: 90,
        argsRedacted: { path: "/tmp/x", nested: { list: [1, 2.5, true, null, "text"] } },
        argsTruncated: true,
        reason: "writes outside the project need a second pair of eyes",
        allowedApprovers: ["bob", "carol"],
      });
      const created = await store.createApproval(input);
      expect(created).toEqual({
        ...pendingOf(input),
        expiresAt: new Date("2026-12-27T12:36:26.789Z"),
      });
      expect(await store.getApproval(uuid(1))).toEqual(created);
      expect(await store.getApproval(uuid(2))).toBeNull();

      // What is optional is recorded as absent, and an empty list stays a list.
      const plain = await store.createApproval(approval(2));
      expect(plain).toEqual(pendingOf(approval(2)));
      expect(plain).toMatchObject({ argsTruncated: false, reason: null, allowedApprovers: null });
      const nobody = await store.createApproval(approval(3, { allowedApprovers: [] }));
      expect(nobody.allowedApprovers).toEqual([]);
      expect((await store.getApproval(uuid(3)))?.allowedApprovers).toEqual([]);
    });

    it("gives back what was recorded, not what the caller still holds", async () => {
      const argsRedacted = { list: [1] };
      const allowedApprovers = ["bob"];
      const createdAt = new Date(NOW.getTime());
      const created = await store.createApproval(
        approval(1, { argsRedacted, allowedApprovers, createdAt }),
      );
      argsRedacted.list.push(2);
      allowedApprovers.push("mallory");
      createdAt.setTime(0);
      (created.argsRedacted as { list: number[] }).list.push(3);
      (created.allowedApprovers as string[]).push("eve");
      created.expiresAt.setTime(0);

      expect(await store.getApproval(uuid(1))).toEqual(
        pendingOf(approval(1, { argsRedacted: { list: [1] }, allowedApprovers: ["bob"] })),
      );
      expect((await store.decideApproval(uuid(1), approve("mallory"), at(1))).ok).toBe(false);
    });

    it("keeps quotes, semicolons, comment marks, NUL, lone surrogates and any Unicode in every text field of an approval", async () => {
      const hostile = [
        "'; DROP TABLE approvals; --",
        'double " quote and back\\slash',
        "nul \0 inside",
        "lone \ud800 high and \udc00 low",
        "[ESCAPED]looks like the store's own marker",
        '[ESCAPED]"quoted"',
        "日本語 🙂 \u202e right-to-left \u0007 bell \r\n line",
        '$1 $$ %s {0} \\u0000 \\N {a,b} "NULL"',
        "",
      ];
      for (const [index, text] of hostile.entries()) {
        const input = approval(index, {
          actor: text,
          upstream: text,
          tool: text,
          fingerprint: text,
          argsRedacted: { [text]: text, list: [text, { [`k${text}`]: [text] }] },
          ruleId: text,
          policyHash: text,
          reason: text,
          allowedApprovers: [text, "bob", `${text},${text}`],
        });
        expect(await store.createApproval(input)).toEqual(pendingOf(input));
        expect(await store.getApproval(uuid(index))).toEqual(pendingOf(input));
        // Found again by the same text, and only by it.
        expect(await store.findPending(text, text, at(1))).toEqual(pendingOf(input));
        expect(await store.countPending(text, at(1))).toBe(1);
        expect(await store.listApprovals({ actor: text })).toEqual([pendingOf(input)]);

        const note = `note ${text}`;
        const decided = await store.decideApproval(uuid(index), deny("bob", note), at(1));
        expect(decided).toEqual({
          ok: true,
          approval: {
            ...pendingOf(input),
            status: "denied",
            decidedBy: "bob",
            decidedAt: at(1),
            decisionNote: note,
          },
        });
      }
      // Nothing in a value was taken for a statement.
      expect(await store.listApprovals({})).toHaveLength(hostile.length);
    });

    it.each<[string, Partial<Record<keyof NewApproval, unknown>>]>([
      ["id", { id: "not-a-uuid" }],
      ["id", { id: uuid(0xabc).toUpperCase() }],
      ["id", { id: undefined }],
      ["createdAt", { createdAt: new Date(Number.NaN) }],
      ["createdAt", { createdAt: "2026-12-27T12:00:00.000Z" }],
      ["createdAt", { createdAt: new Date("+010000-01-01T00:00:00.000Z") }],
      ["ttlSeconds", { ttlSeconds: 0 }],
      ["ttlSeconds", { ttlSeconds: -1 }],
      ["ttlSeconds", { ttlSeconds: 1.5 }],
      ["ttlSeconds", { ttlSeconds: "600" }],
      ["ttlSeconds", { ttlSeconds: undefined }],
      // Past the year 9999.
      ["ttlSeconds", { ttlSeconds: Number.MAX_SAFE_INTEGER }],
      ["actor", { actor: undefined }],
      ["actor", { actor: null }],
      ["upstream", { upstream: 7 }],
      ["tool", { tool: ["write_file"] }],
      ["fingerprint", { fingerprint: undefined }],
      ["argsRedacted", { argsRedacted: undefined }],
      ["argsRedacted", { argsRedacted: null }],
      ["argsRedacted", { argsRedacted: { when: new Date(0) } }],
      ["argsRedacted", { argsRedacted: { big: 10n } }],
      ["argsTruncated", { argsTruncated: "no" }],
      ["argsTruncated", { argsTruncated: 0 }],
      ["ruleId", { ruleId: undefined }],
      ["policyHash", { policyHash: 1 }],
      ["reason", { reason: 7 }],
      ["allowedApprovers", { allowedApprovers: "bob" }],
      ["allowedApprovers", { allowedApprovers: ["bob", 7] }],
      ["allowedApprovers", { allowedApprovers: [null] }],
      ["allowedApprovers", { allowedApprovers: Array.from({ length: 1001 }, () => "bob") }],
    ])("refuses an approval whose %s is not usable, and records nothing", async (field, extra) => {
      expect(await fieldOf(store.createApproval(approval(1, extra as Partial<NewApproval>)))).toBe(
        `invalid_input:${field}`,
      );
      expect(await store.listApprovals({})).toEqual([]);
    });

    it("refuses an approval that contains itself, nests too deep or is larger than a megabyte", async () => {
      const cyclic: Record<string, unknown> = {};
      cyclic["self"] = cyclic;
      expect(
        await fieldOf(store.createApproval(approval(1, { argsRedacted: cyclic as never }))),
      ).toBe("invalid_input:argsRedacted");
      let deep: unknown = "bottom";
      for (let level = 0; level < 257; level += 1) {
        deep = [deep];
      }
      expect(
        await fieldOf(store.createApproval(approval(1, { argsRedacted: deep as never }))),
      ).toBe("invalid_input:argsRedacted");
      expect(
        await fieldOf(
          store.createApproval(approval(1, { argsRedacted: "x".repeat(MAX_APPROVAL_LENGTH) })),
        ),
      ).toBe("too_large:argsRedacted");
      // Each field fits; together they do not.
      const half = "x".repeat(MAX_APPROVAL_LENGTH / 2);
      expect(
        await fieldOf(store.createApproval(approval(1, { argsRedacted: half, reason: half }))),
      ).toBe("too_large:undefined");
      expect(await store.listApprovals({})).toEqual([]);

      // A thousand approvers and arguments nested as deep as they may be are taken.
      let deepest: unknown = "bottom";
      for (let level = 0; level < 256; level += 1) {
        deepest = [deepest];
      }
      const input = approval(1, {
        argsRedacted: deepest as never,
        allowedApprovers: Array.from({ length: 1000 }, (_, n) => `approver-${String(n)}`),
      });
      expect(await store.createApproval(input)).toEqual(pendingOf(input));
    });

    it("refuses an approval with the id of one already recorded, and leaves the first as it was", async () => {
      const first = await store.createApproval(approval(1));
      expect(await fieldOf(store.createApproval(approval(1, { actor: "mallory" })))).toBe(
        "duplicate:id",
      );
      expect(await store.listApprovals({})).toEqual([first]);
    });

    it("ST-06 findPending finds the pending approval by fingerprint and actor, the oldest when there are several", async () => {
      expect(await store.findPending(FINGERPRINT, "alice", at(1))).toBeNull();
      const later = await store.createApproval(approval(2, { createdAt: at(5) }));
      expect(await store.findPending(FINGERPRINT, "alice", at(6))).toEqual(later);
      const first = await store.createApproval(approval(3));
      expect(await store.findPending(FINGERPRINT, "alice", at(6))).toEqual(first);
      // Created at the same time: the one with the lower id.
      const twin = await store.createApproval(approval(1));
      expect(await store.findPending(FINGERPRINT, "alice", at(6))).toEqual(twin);

      // One that was decided or cancelled is not pending.
      await store.decideApproval(uuid(1), deny(), at(7));
      await store.cancelApproval(uuid(3), at(7));
      expect(await store.findPending(FINGERPRINT, "alice", at(8))).toEqual(later);
      await store.decideApproval(uuid(2), approve(), at(8));
      expect(await store.findPending(FINGERPRINT, "alice", at(9))).toBeNull();
    });

    it("ST-07 findPending ignores a pending approval from the millisecond it expires", async () => {
      const created = await store.createApproval(approval(1, { ttlSeconds: 60 }));
      expect(await store.findPending(FINGERPRINT, "alice", new Date(at(60).getTime() - 1))).toEqual(
        created,
      );
      expect(await store.findPending(FINGERPRINT, "alice", at(60))).toBeNull();
      expect(await store.findPending(FINGERPRINT, "alice", at(3600))).toBeNull();
      // Nobody recorded the expiry: it is read from the time.
      expect((await store.getApproval(uuid(1)))?.status).toBe("pending");
    });

    it("ST-08 findPending ignores another actor with the same fingerprint, and another fingerprint", async () => {
      const created = await store.createApproval(approval(1));
      expect(await store.findPending(FINGERPRINT, "bob", at(1))).toBeNull();
      expect(await store.findPending(FINGERPRINT, "Alice", at(1))).toBeNull();
      expect(await store.findPending(FINGERPRINT, "alice ", at(1))).toBeNull();
      expect(await store.findPending("e".repeat(64), "alice", at(1))).toBeNull();
      expect(await store.findPending(FINGERPRINT.toUpperCase(), "alice", at(1))).toBeNull();
      expect(await store.findPending(FINGERPRINT, "alice", at(1))).toEqual(created);
    });

    it("ST-09 findGrant finds an approved approval while its grant lasts, the one that runs out first when there are several", async () => {
      await store.createApproval(approval(1));
      expect(await store.findGrant(FINGERPRINT, "alice", at(1))).toBeNull();
      const decided = await store.decideApproval(uuid(1), approve(), at(10));
      const grant = await store.findGrant(FINGERPRINT, "alice", at(11));
      expect(grant).toEqual({
        ...pendingOf(approval(1)),
        status: "approved",
        decidedBy: "bob",
        decidedAt: at(10),
        grantExpiresAt: at(310),
      });
      expect(decided).toEqual({ ok: true, approval: grant });

      // Approved later, with a grant that ends sooner.
      await store.createApproval(approval(2));
      await store.decideApproval(uuid(2), approve("bob", { grantTtlSeconds: 100 }), at(20));
      expect((await store.findGrant(FINGERPRINT, "alice", at(21)))?.id).toBe(uuid(2));
      expect((await store.findGrant(FINGERPRINT, "alice", at(120)))?.id).toBe(uuid(1));
      // Ending at the same time: the one with the lower id.
      await store.createApproval(approval(0));
      await store.decideApproval(uuid(0), approve("bob", { grantTtlSeconds: 290 }), at(20));
      expect((await store.findGrant(FINGERPRINT, "alice", at(120)))?.id).toBe(uuid(0));
    });

    it("ST-10 findGrant ignores a grant from the millisecond it runs out", async () => {
      const grant = await approved(1);
      expect(grant.grantExpiresAt).toEqual(at(310));
      expect(await store.findGrant(FINGERPRINT, "alice", new Date(at(310).getTime() - 1))).toEqual(
        grant,
      );
      expect(await store.findGrant(FINGERPRINT, "alice", at(310))).toBeNull();
      expect(await store.findGrant(FINGERPRINT, "alice", at(9000))).toBeNull();
      expect((await store.getApproval(uuid(1)))?.status).toBe("approved");
    });

    it("ST-11 findGrant ignores another actor, another fingerprint, and approvals that are not approved", async () => {
      const grant = await approved(1);
      expect(await store.findGrant(FINGERPRINT, "bob", at(11))).toBeNull();
      expect(await store.findGrant(FINGERPRINT, "ALICE", at(11))).toBeNull();
      expect(await store.findGrant("e".repeat(64), "alice", at(11))).toBeNull();
      expect(await store.findGrant(FINGERPRINT, "alice", at(11))).toEqual(grant);

      await store.createApproval(approval(2, { actor: "dave" }));
      expect(await store.findGrant(FINGERPRINT, "dave", at(11))).toBeNull();
      await store.decideApproval(uuid(2), deny(), at(11));
      expect(await store.findGrant(FINGERPRINT, "dave", at(12))).toBeNull();
      await store.createApproval(approval(3, { actor: "erin" }));
      await store.cancelApproval(uuid(3), at(11));
      expect(await store.findGrant(FINGERPRINT, "erin", at(12))).toBeNull();
    });

    it("ST-12 consumeGrant answers true once and false ever after", async () => {
      const grant = await approved(1);
      expect(await store.consumeGrant(uuid(1), INSTANCE, at(20))).toBe(true);
      const consumed = {
        ...grant,
        status: "consumed",
        consumedAt: at(20),
        consumedByInstance: INSTANCE,
      };
      expect(await store.getApproval(uuid(1))).toEqual(consumed);
      expect(await store.findGrant(FINGERPRINT, "alice", at(21))).toBeNull();

      expect(await store.consumeGrant(uuid(1), INSTANCE, at(21))).toBe(false);
      expect(await store.consumeGrant(uuid(1), uuid(0xdef), at(22))).toBe(false);
      expect(await store.getApproval(uuid(1))).toEqual(consumed);
    });

    it("consumeGrant uses nothing but a grant that lasts", async () => {
      // Never heard of, pending, denied.
      expect(await store.consumeGrant(uuid(9), INSTANCE, at(20))).toBe(false);
      const pending = await store.createApproval(approval(1));
      expect(await store.consumeGrant(uuid(1), INSTANCE, at(20))).toBe(false);
      expect(await store.getApproval(uuid(1))).toEqual(pending);
      await store.createApproval(approval(2));
      await store.decideApproval(uuid(2), deny(), at(10));
      expect(await store.consumeGrant(uuid(2), INSTANCE, at(20))).toBe(false);

      // Approved: not from the millisecond the grant runs out, and still a millisecond before.
      const grant = await approved(3);
      expect(await store.consumeGrant(uuid(3), INSTANCE, at(310))).toBe(false);
      expect(await store.getApproval(uuid(3))).toEqual(grant);
      expect(await store.consumeGrant(uuid(3), INSTANCE, new Date(at(310).getTime() - 1))).toBe(
        true,
      );
    });

    it("consumeGrant lets exactly one of many callers at once use the grant", async () => {
      await approved(1);
      const answers = await Promise.all(
        Array.from({ length: 20 }, (_, n) => store.consumeGrant(uuid(1), uuid(0x100 + n), at(20))),
      );
      expect(answers.filter((answer) => answer)).toHaveLength(1);
      const winner = answers.indexOf(true);
      expect(await store.getApproval(uuid(1))).toMatchObject({
        status: "consumed",
        consumedByInstance: uuid(0x100 + winner),
      });
    });

    it("ST-13 decideApproval approves or denies a pending approval and records who, when and why", async () => {
      await store.createApproval(approval(1));
      const granted = await store.decideApproval(
        uuid(1),
        approve("bob", { note: "checked the path", grantTtlSeconds: 45 }),
        at(30),
      );
      expect(granted).toEqual({
        ok: true,
        approval: {
          ...pendingOf(approval(1)),
          status: "approved",
          decidedBy: "bob",
          decidedAt: at(30),
          decisionNote: "checked the path",
          grantExpiresAt: at(75),
        },
      });
      expect(await store.getApproval(uuid(1))).toEqual(granted.ok && granted.approval);

      await store.createApproval(approval(2));
      const refused = await store.decideApproval(uuid(2), deny("carol", "not on a Friday"), at(31));
      expect(refused).toEqual({
        ok: true,
        approval: {
          ...pendingOf(approval(2)),
          status: "denied",
          decidedBy: "carol",
          decidedAt: at(31),
          decisionNote: "not on a Friday",
        },
      });
      expect(await store.getApproval(uuid(2))).toEqual(refused.ok && refused.approval);

      // Without a note, and at the last millisecond before the expiry.
      await store.createApproval(approval(3));
      const late = await store.decideApproval(uuid(3), deny(), new Date(at(600).getTime() - 1));
      expect(late).toMatchObject({ ok: true, approval: { status: "denied", decisionNote: null } });
    });

    it("ST-14 decideApproval on an approval that was already decided answers conflict and changes nothing", async () => {
      await store.createApproval(approval(1));
      await store.decideApproval(uuid(1), approve("bob", { note: "first" }), at(10));
      const first = await store.getApproval(uuid(1));

      expect(await store.decideApproval(uuid(1), deny("carol", "second"), at(11))).toEqual({
        ok: false,
        reason: "conflict",
        status: "approved",
      });
      expect(await store.decideApproval(uuid(1), approve("carol"), at(12))).toEqual({
        ok: false,
        reason: "conflict",
        status: "approved",
      });
      expect(await store.getApproval(uuid(1))).toEqual(first);

      // Denied, cancelled and consumed ones are settled too.
      await store.createApproval(approval(2));
      await store.decideApproval(uuid(2), deny(), at(10));
      await store.createApproval(approval(3));
      await store.cancelApproval(uuid(3), at(10));
      await store.consumeGrant(uuid(1), INSTANCE, at(13));
      for (const [n, status] of [
        [1, "consumed"],
        [2, "denied"],
        [3, "cancelled"],
      ] as const) {
        const before = await store.getApproval(uuid(n));
        expect(await store.decideApproval(uuid(n), approve(), at(14))).toEqual({
          ok: false,
          reason: "conflict",
          status,
        });
        expect(await store.getApproval(uuid(n))).toEqual(before);
      }
    });

    it("ST-15 decideApproval on an approval that expired answers conflict, whether or not the expiry was recorded", async () => {
      const created = await store.createApproval(approval(1, { ttlSeconds: 60 }));
      for (const decision of [approve(), deny()]) {
        expect(await store.decideApproval(uuid(1), decision, at(60))).toEqual({
          ok: false,
          reason: "conflict",
          status: "expired",
        });
      }
      expect(await store.getApproval(uuid(1))).toEqual(created);

      expect(await store.expireDue(at(60))).toBe(1);
      expect(await store.decideApproval(uuid(1), approve(), at(61))).toEqual({
        ok: false,
        reason: "conflict",
        status: "expired",
      });
      // A decision dated before the expiry does not undo a recorded one.
      expect(await store.decideApproval(uuid(1), approve(), at(1))).toEqual({
        ok: false,
        reason: "conflict",
        status: "expired",
      });
      expect(await store.getApproval(uuid(1))).toEqual({ ...created, status: "expired" });
    });

    it("decideApproval lets only who may decide do so, and says why not", async () => {
      expect(await store.decideApproval(uuid(9), approve(), at(1))).toEqual({
        ok: false,
        reason: "not_found",
        status: null,
      });

      // The approver named like the actor cannot approve, and can deny.
      const own = await store.createApproval(approval(1, { actor: "bob" }));
      expect(await store.decideApproval(uuid(1), approve("bob"), at(1))).toEqual({
        ok: false,
        reason: "self_approval",
        status: "pending",
      });
      expect(await store.getApproval(uuid(1))).toEqual(own);
      expect(await store.decideApproval(uuid(1), deny("bob"), at(2))).toMatchObject({ ok: true });
      // Unless self-approval is allowed.
      await store.createApproval(approval(2, { actor: "bob" }));
      expect(
        await store.decideApproval(uuid(2), approve("bob", { forbidSelfApproval: false }), at(1)),
      ).toMatchObject({ ok: true, approval: { status: "approved", decidedBy: "bob" } });

      // A list of approvers is the only ones who decide, to approve and to deny.
      const listed = await store.createApproval(
        approval(3, { allowedApprovers: ["carol", "dan"] }),
      );
      for (const decision of [approve("bob"), deny("bob"), approve("caro"), deny("carol-2")]) {
        expect(await store.decideApproval(uuid(3), decision, at(1))).toEqual({
          ok: false,
          reason: "approver_not_allowed",
          status: "pending",
        });
      }
      expect(await store.getApproval(uuid(3))).toEqual(listed);
      expect(await store.decideApproval(uuid(3), approve("dan"), at(2))).toMatchObject({
        ok: true,
      });
      // Who may not decide is told so for a settled approval too.
      expect(await store.decideApproval(uuid(3), approve("bob"), at(3))).toEqual({
        ok: false,
        reason: "approver_not_allowed",
        status: "approved",
      });

      // An empty list: nobody. Listed and named like the actor: still no approving one's own call.
      await store.createApproval(approval(4, { allowedApprovers: [] }));
      expect(await store.decideApproval(uuid(4), deny("bob"), at(1))).toMatchObject({
        reason: "approver_not_allowed",
      });
      await store.createApproval(approval(5, { actor: "carol", allowedApprovers: ["carol"] }));
      expect(await store.decideApproval(uuid(5), approve("carol"), at(1))).toMatchObject({
        reason: "self_approval",
      });
      expect(await store.listApprovals({ status: "pending" })).toHaveLength(2);
    });

    it.each<[string, unknown, unknown, unknown]>([
      ["id", "not-a-uuid", approve(), at(1)],
      ["id", undefined, approve(), at(1)],
      ["now", uuid(1), approve(), new Date(Number.NaN)],
      ["now", uuid(1), deny(), "2026-12-27T12:00:00.000Z"],
      ["now", uuid(1), deny(), undefined],
      ["decision", uuid(1), undefined, at(1)],
      ["decision", uuid(1), null, at(1)],
      ["decision", uuid(1), "approve", at(1)],
      ["decision", uuid(1), {}, at(1)],
      ["decision", uuid(1), { action: "cancel" }, at(1)],
      ["decision", uuid(1), { action: "expire" }, at(1)],
      ["decision", uuid(1), { action: "consume", instance: uuid(2) }, at(1)],
      ["decision", uuid(1), { action: "deny" }, at(1)],
      ["decision", uuid(1), deny("Bob"), at(1)],
      ["decision", uuid(1), deny("bob smith"), at(1)],
      ["decision", uuid(1), deny(""), at(1)],
      ["decision", uuid(1), deny("b".repeat(65)), at(1)],
      ["decision", uuid(1), deny("bob", "n".repeat(1001)), at(1)],
      ["decision", uuid(1), { action: "deny", approver: "bob", note: 7 }, at(1)],
      ["decision", uuid(1), approve("bob", { grantTtlSeconds: 0 }), at(1)],
      ["decision", uuid(1), approve("bob", { grantTtlSeconds: 1.5 }), at(1)],
      ["decision", uuid(1), approve("bob", { grantTtlSeconds: Number.MAX_SAFE_INTEGER }), at(1)],
      [
        "decision",
        uuid(1),
        { action: "approve", approver: "bob", forbidSelfApproval: true },
        at(1),
      ],
      ["decision", uuid(1), { action: "approve", approver: "bob", grantTtlSeconds: 300 }, at(1)],
      [
        "decision",
        uuid(1),
        { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: "no" },
        at(1),
      ],
    ])(
      "refuses a decision whose %s is not usable, and decides nothing",
      async (field, id, decision, now) => {
        const created = await store.createApproval(approval(1));
        expect(
          await fieldOf(
            store.decideApproval(id as string, decision as ApprovalDecision, now as Date),
          ),
        ).toBe(`invalid_input:${field}`);
        expect(await store.getApproval(uuid(1))).toEqual(created);
      },
    );

    it("takes a note of a thousand characters, and keeps an empty one as it is", async () => {
      await store.createApproval(approval(1));
      const long = "n".repeat(1000);
      expect(await store.decideApproval(uuid(1), deny("bob", long), at(1))).toMatchObject({
        ok: true,
        approval: { decisionNote: long },
      });
      await store.createApproval(approval(2));
      expect(await store.decideApproval(uuid(2), deny("bob", ""), at(1))).toMatchObject({
        ok: true,
        approval: { decisionNote: "" },
      });
    });

    it("lets exactly one of many decisions at once win", async () => {
      const created = await store.createApproval(approval(1));
      const approvers = Array.from({ length: 20 }, (_, n) => `approver-${String(n)}`);
      const results = await Promise.all(
        approvers.map((approver, n) =>
          store.decideApproval(uuid(1), n % 2 === 0 ? approve(approver) : deny(approver), at(5)),
        ),
      );
      const won = results.filter((result) => result.ok);
      expect(won).toHaveLength(1);
      const recorded = await store.getApproval(uuid(1));
      expect(won[0]).toEqual({ ok: true, approval: recorded });
      const status = recorded?.status;
      expect(["approved", "denied"]).toContain(status);
      expect(recorded).toMatchObject({
        ...created,
        status,
        decidedBy: recorded?.decidedBy,
        decidedAt: at(5),
        grantExpiresAt: recorded?.grantExpiresAt,
      });
      for (const result of results.filter((other) => !other.ok)) {
        expect(result).toEqual({ ok: false, reason: "conflict", status });
      }
    });

    it("ST-16 cancelApproval cancels a pending approval, and nothing else", async () => {
      const created = await store.createApproval(approval(1));
      expect(await store.cancelApproval(uuid(1), at(5))).toBe(true);
      expect(await store.getApproval(uuid(1))).toEqual({ ...created, status: "cancelled" });
      expect(await store.cancelApproval(uuid(1), at(6))).toBe(false);
      expect(await store.findPending(FINGERPRINT, "alice", at(6))).toBeNull();
      expect(await store.decideApproval(uuid(1), approve(), at(6))).toEqual({
        ok: false,
        reason: "conflict",
        status: "cancelled",
      });

      // Never heard of, approved, denied, consumed, expired.
      expect(await store.cancelApproval(uuid(9), at(5))).toBe(false);
      const grant = await approved(2);
      expect(await store.cancelApproval(uuid(2), at(11))).toBe(false);
      expect(await store.getApproval(uuid(2))).toEqual(grant);
      await store.createApproval(approval(3));
      await store.decideApproval(uuid(3), deny(), at(10));
      expect(await store.cancelApproval(uuid(3), at(11))).toBe(false);
      await store.consumeGrant(uuid(2), INSTANCE, at(12));
      expect(await store.cancelApproval(uuid(2), at(13))).toBe(false);
      const short = await store.createApproval(approval(4, { ttlSeconds: 60 }));
      expect(await store.cancelApproval(uuid(4), at(60))).toBe(false);
      expect(await store.getApproval(uuid(4))).toEqual(short);
      expect(await store.cancelApproval(uuid(4), new Date(at(60).getTime() - 1))).toBe(true);
    });

    it("ST-17 expireDue records as expired the pending approvals and the grants that ran out, and counts them", async () => {
      await store.createApproval(approval(1, { ttlSeconds: 60 }));
      await store.createApproval(approval(2, { ttlSeconds: 61 }));
      await store.createApproval(approval(3, { ttlSeconds: 6000 }));
      await store.createApproval(approval(4, { ttlSeconds: 6000 }));
      await store.decideApproval(uuid(4), approve("bob", { grantTtlSeconds: 50 }), at(10));
      await store.createApproval(approval(5, { ttlSeconds: 6000 }));
      await store.decideApproval(uuid(5), approve("bob", { grantTtlSeconds: 51 }), at(10));
      await store.createApproval(approval(6, { ttlSeconds: 6000 }));
      await store.decideApproval(uuid(6), deny(), at(10));
      await store.createApproval(approval(7, { ttlSeconds: 6000 }));
      await store.cancelApproval(uuid(7), at(10));
      await store.createApproval(approval(8, { ttlSeconds: 6000 }));
      await store.decideApproval(uuid(8), approve(), at(10));
      await store.consumeGrant(uuid(8), INSTANCE, at(11));
      const statuses = async (): Promise<string[]> =>
        (await store.listApprovals({})).map((found) => found.status);
      const before = await store.listApprovals({});
      const order = before.map((found) => Number.parseInt(found.id.slice(-2), 16));

      // A millisecond early: nothing is due.
      expect(await store.expireDue(new Date(at(60).getTime() - 1))).toBe(0);
      expect(await store.listApprovals({})).toEqual(before);

      // 1 is due at 60 and 4 at 60 (decided at 10, granted for 50); 2 and 5 a second later.
      expect(await store.expireDue(at(60))).toBe(2);
      const expected = (expired: number[]): string[] =>
        order.map((n) =>
          expired.includes(n)
            ? "expired"
            : ([
                "",
                "pending",
                "pending",
                "pending",
                "approved",
                "approved",
                "denied",
                "cancelled",
                "consumed",
              ][n] ?? ""),
        );
      expect(await statuses()).toEqual(expected([1, 4]));
      expect(await store.expireDue(at(60))).toBe(0);
      expect(await store.expireDue(at(61))).toBe(2);
      expect(await statuses()).toEqual(expected([1, 2, 4, 5]));

      // Nothing but the status changes, and what is settled is left alone.
      expect(await store.getApproval(uuid(4))).toMatchObject({
        status: "expired",
        decidedBy: "bob",
        decidedAt: at(10),
        grantExpiresAt: at(60),
        consumedAt: null,
      });
      expect(await store.expireDue(at(999_999))).toBe(1);
      expect(await statuses()).toEqual(expected([1, 2, 3, 4, 5]));
      expect(await store.expireDue(at(999_999))).toBe(0);
      // An expired grant lets nothing through, and an expired approval is not decided.
      expect(await store.consumeGrant(uuid(4), INSTANCE, at(20))).toBe(false);
      expect(await store.decideApproval(uuid(3), approve(), at(20))).toMatchObject({
        reason: "conflict",
        status: "expired",
      });
    });

    it("ST-18 countPending counts only the actor's approvals that are pending and have not expired", async () => {
      expect(await store.countPending("alice", at(1))).toBe(0);
      await store.createApproval(approval(1, { ttlSeconds: 60 }));
      await store.createApproval(approval(2, { fingerprint: "other" }));
      await store.createApproval(approval(3));
      await store.createApproval(approval(4));
      await store.createApproval(approval(5));
      await store.createApproval(approval(6, { actor: "bob" }));
      await store.createApproval(approval(7, { actor: "alice2" }));
      expect(await store.countPending("alice", at(1))).toBe(5);
      expect(await store.countPending("bob", at(1))).toBe(1);
      expect(await store.countPending("Alice", at(1))).toBe(0);
      expect(await store.countPending("nobody", at(1))).toBe(0);

      await store.decideApproval(uuid(3), approve(), at(2));
      await store.decideApproval(uuid(4), deny(), at(2));
      await store.cancelApproval(uuid(5), at(2));
      expect(await store.countPending("alice", at(3))).toBe(2);
      // One of the two expires at 60, without anybody recording it.
      expect(await store.countPending("alice", new Date(at(60).getTime() - 1))).toBe(2);
      expect(await store.countPending("alice", at(60))).toBe(1);
      expect(await store.countPending("alice", at(600))).toBe(0);
    });

    it("openApproval records a pending approval when the call has none, exactly as createApproval does", async () => {
      const input = approval(1, { reason: "Writes are reviewed.", allowedApprovers: ["bob"] });
      const opened = await store.openApproval(input, 1);
      expect(opened).toEqual({ outcome: "created", approval: pendingOf(input) });
      expect(await store.getApproval(uuid(1))).toEqual(pendingOf(input));
      expect(await store.countPending("alice", at(1))).toBe(1);
    });

    it("openApproval answers with the approval that is pending for the same fingerprint and actor, and records nothing", async () => {
      const first = await store.createApproval(approval(1, { ruleId: "first" }));
      const opened = await store.openApproval(
        approval(2, { createdAt: at(5), ruleId: "second", argsRedacted: { other: true } }),
        1,
      );
      expect(opened).toEqual({ outcome: "existing", approval: first });
      expect(await store.getApproval(uuid(2))).toBeNull();
      expect(await store.listApprovals({})).toHaveLength(1);
      // The oldest when there are several, like findPending.
      await store.createApproval(approval(3, { createdAt: new Date(NOW.getTime() - 1000) }));
      const again = await store.openApproval(approval(4, { createdAt: at(6) }), 5);
      expect(again).toMatchObject({ outcome: "existing", approval: { id: uuid(3) } });
    });

    it("openApproval does not take for the call an approval of another actor or fingerprint, or one that is no longer pending", async () => {
      await store.createApproval(approval(1, { actor: "bob" }));
      await store.createApproval(approval(2, { fingerprint: "e".repeat(64) }));
      await store.createApproval(approval(3, { ttlSeconds: 60 }));
      await store.createApproval(approval(4));
      await store.createApproval(approval(5));
      await store.createApproval(approval(6));
      await store.decideApproval(uuid(4), approve(), at(1));
      await store.decideApproval(uuid(5), deny(), at(1));
      await store.cancelApproval(uuid(6), at(1));
      // The one that is left expires at 60, without anybody recording it.
      const before = await store.openApproval(
        approval(7, { createdAt: new Date(at(60).getTime() - 1) }),
        9,
      );
      expect(before).toMatchObject({ outcome: "existing", approval: { id: uuid(3) } });
      const after = await store.openApproval(approval(7, { createdAt: at(60) }), 9);
      expect(after).toMatchObject({ outcome: "created", approval: { id: uuid(7) } });
    });

    it("openApproval gives the limit to an actor with that many pending approvals, and records nothing", async () => {
      await store.createApproval(approval(1, { fingerprint: "one", ttlSeconds: 60 }));
      await store.createApproval(approval(2, { fingerprint: "two" }));
      await store.createApproval(approval(3, { fingerprint: "three", actor: "bob" }));
      const refused = await store.openApproval(approval(4, { fingerprint: "four" }), 2);
      expect(refused).toEqual({ outcome: "limit", approval: null });
      expect(await store.getApproval(uuid(4))).toBeNull();
      // A call whose approval is pending already is not one more.
      expect(await store.openApproval(approval(5, { fingerprint: "two" }), 2)).toMatchObject({
        outcome: "existing",
        approval: { id: uuid(2) },
      });
      // Another actor has a count of its own.
      expect(
        await store.openApproval(approval(6, { fingerprint: "four", actor: "bob" }), 2),
      ).toMatchObject({ outcome: "created" });
      // An approval that expired, recorded or not, makes room; so does one that was decided.
      expect(
        await store.openApproval(approval(7, { fingerprint: "four", createdAt: at(60) }), 2),
      ).toMatchObject({ outcome: "created" });
      expect(
        await store.openApproval(approval(8, { fingerprint: "five", createdAt: at(61) }), 2),
      ).toMatchObject({ outcome: "limit" });
      await store.decideApproval(uuid(2), deny(), at(62));
      expect(
        await store.openApproval(approval(8, { fingerprint: "five", createdAt: at(63) }), 2),
      ).toMatchObject({ outcome: "created" });
    });

    it("AW-12 of many identical calls that ask at once, one creates the approval and the others find it", async () => {
      const opened = await Promise.all(
        Array.from({ length: 20 }, (_, n) => store.openApproval(approval(0x200 + n), 3)),
      );
      expect(opened.filter((one) => one.outcome === "created")).toHaveLength(1);
      expect(opened.filter((one) => one.outcome === "existing")).toHaveLength(19);
      expect(new Set(opened.map((one) => one.approval?.id)).size).toBe(1);
      expect(await store.listApprovals({})).toHaveLength(1);
    });

    it("AW-16 of many different calls that ask at once, no more than the limit are recorded", async () => {
      const opened = await Promise.all(
        Array.from({ length: 20 }, (_, n) =>
          store.openApproval(approval(0x200 + n, { fingerprint: `call-${String(n)}` }), 3),
        ),
      );
      expect(opened.filter((one) => one.outcome === "created")).toHaveLength(3);
      expect(opened.filter((one) => one.outcome === "limit")).toHaveLength(17);
      expect(await store.countPending("alice", at(1))).toBe(3);
    });

    it("openApproval refuses what createApproval refuses, and a limit that is not a positive integer", async () => {
      expect(await fieldOf(store.openApproval(approval(1, { id: "1" }), 1))).toBe(
        "invalid_input:id",
      );
      expect(await fieldOf(store.openApproval(approval(1, { actor: 7 as never }), 1))).toBe(
        "invalid_input:actor",
      );
      for (const most of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, "3", undefined]) {
        expect(await fieldOf(store.openApproval(approval(1), most as never))).toBe(
          "invalid_input:maxPending",
        );
      }
      await store.createApproval(approval(1, { fingerprint: "taken" }));
      expect(await problemOf(store.openApproval(approval(1), 5))).toBe("duplicate");
      expect(await store.listApprovals({})).toHaveLength(1);
    });

    it("listApprovals filters by status, actor and limit, newest first", async () => {
      expect(await store.listApprovals({})).toEqual([]);
      const first = await store.createApproval(approval(1, { ttlSeconds: 60 }));
      const second = await store.createApproval(approval(2, { createdAt: at(1), actor: "bob" }));
      await store.createApproval(approval(4, { createdAt: at(2) }));
      await store.createApproval(approval(3, { createdAt: at(2) }));
      const third = await store.getApproval(uuid(3));
      const fourth = (await store.decideApproval(uuid(4), approve(), at(10))) as {
        approval: Approval;
      };

      // Newest first; created at the same time, by id.
      expect(await store.listApprovals({})).toEqual([third, fourth.approval, second, first]);
      expect(await store.listApprovals({ limit: 2 })).toEqual([third, fourth.approval]);
      expect(await store.listApprovals({ limit: 1000 })).toHaveLength(4);
      expect(await store.listApprovals({ actor: "bob" })).toEqual([second]);
      expect(await store.listApprovals({ actor: "nobody" })).toEqual([]);
      expect(await store.listApprovals({ status: "pending" })).toEqual([third, second, first]);
      expect(await store.listApprovals({ status: "pending", actor: "alice", limit: 1 })).toEqual([
        third,
      ]);
      expect(await store.listApprovals({ status: "approved" })).toEqual([fourth.approval]);
      expect(await store.listApprovals({ status: "expired" })).toEqual([]);

      // With a time, the status is the one each approval has at that time.
      expect(await store.listApprovals({ status: "pending", at: at(59) })).toEqual([
        third,
        second,
        first,
      ]);
      expect(await store.listApprovals({ status: "pending", at: at(60) })).toEqual([third, second]);
      expect(await store.listApprovals({ status: "expired", at: at(60) })).toEqual([first]);
      expect(await store.listApprovals({ status: "approved", at: at(309) })).toEqual([
        fourth.approval,
      ]);
      expect(await store.listApprovals({ status: "approved", at: at(310) })).toEqual([]);
      expect(await store.listApprovals({ status: "expired", at: at(310) })).toEqual([
        fourth.approval,
        first,
      ]);
      // The time alone filters nothing.
      expect(await store.listApprovals({ at: at(9999) })).toHaveLength(4);
      // What is listed is what is recorded.
      expect(await store.expireDue(at(60))).toBe(1);
      expect(await store.listApprovals({ status: "expired" })).toEqual([
        { ...first, status: "expired" },
      ]);
    });

    it("returns at most 100 approvals when the filter names no limit", async () => {
      for (let n = 0; n < 105; n += 1) {
        await store.createApproval(approval(n, { createdAt: at(n) }));
      }
      const listed = await store.listApprovals({});
      expect(listed.map((found) => found.id)).toEqual(
        Array.from({ length: 100 }, (_, index) => uuid(104 - index)),
      );
    });

    it.each<[string, Record<string, unknown>]>([
      ["limit", { limit: 0 }],
      ["limit", { limit: 1001 }],
      ["limit", { limit: 1.5 }],
      ["limit", { limit: "10" }],
      ["status", { status: "granted" }],
      ["status", { status: "PENDING" }],
      ["status", { status: 1 }],
      ["actor", { actor: 7 }],
      ["at", { at: new Date(Number.NaN) }],
      ["at", { at: "2026-12-27" }],
    ])("refuses a filter whose %s is not usable", async (field, filter) => {
      expect(await fieldOf(store.listApprovals(filter))).toBe(`invalid_input:${field}`);
    });

    it("refuses lookups and steps that name no approval, no call, no instance or no time", async () => {
      const bad = new Date(Number.NaN);
      expect(await fieldOf(store.getApproval("1"))).toBe("invalid_input:id");
      expect(await fieldOf(store.getApproval(undefined as never))).toBe("invalid_input:id");
      expect(await fieldOf(store.findPending(7 as never, "alice", NOW))).toBe(
        "invalid_input:fingerprint",
      );
      expect(await fieldOf(store.findPending(FINGERPRINT, null as never, NOW))).toBe(
        "invalid_input:actor",
      );
      expect(await fieldOf(store.findPending(FINGERPRINT, "alice", bad))).toBe("invalid_input:now");
      expect(await fieldOf(store.findGrant(undefined as never, "alice", NOW))).toBe(
        "invalid_input:fingerprint",
      );
      expect(await fieldOf(store.findGrant(FINGERPRINT, 1 as never, NOW))).toBe(
        "invalid_input:actor",
      );
      expect(await fieldOf(store.findGrant(FINGERPRINT, "alice", "now" as never))).toBe(
        "invalid_input:now",
      );
      expect(await fieldOf(store.countPending(undefined as never, NOW))).toBe(
        "invalid_input:actor",
      );
      expect(await fieldOf(store.countPending("alice", bad))).toBe("invalid_input:now");
      expect(await fieldOf(store.consumeGrant("x", INSTANCE, NOW))).toBe("invalid_input:id");
      expect(await fieldOf(store.consumeGrant(uuid(1), "gateway-1", NOW))).toBe(
        "invalid_input:instance",
      );
      expect(await fieldOf(store.consumeGrant(uuid(1), INSTANCE.toUpperCase(), NOW))).toBe(
        "invalid_input:instance",
      );
      expect(await fieldOf(store.consumeGrant(uuid(1), INSTANCE, bad))).toBe("invalid_input:now");
      expect(await fieldOf(store.cancelApproval("x", NOW))).toBe("invalid_input:id");
      expect(await fieldOf(store.cancelApproval(uuid(1), 0 as never))).toBe("invalid_input:now");
      expect(await fieldOf(store.expireDue(bad))).toBe("invalid_input:now");
      expect(await fieldOf(store.expireDue(new Date("+010000-01-01T00:00:00.000Z")))).toBe(
        "invalid_input:now",
      );
    });

    it("takes every step exactly as the state machine does, and no other", async () => {
      let next = 0;
      const fresh = async (extra: Partial<NewApproval> = {}): Promise<string> => {
        next += 1;
        await store.createApproval(approval(next, extra));
        return uuid(next);
      };
      /** Each brings a new approval to one state, by the store's own steps. */
      const states: Record<string, () => Promise<string>> = {
        pending: () => fresh(),
        "pending, bob listed": () => fresh({ allowedApprovers: ["bob"] }),
        "pending, nobody listed": () => fresh({ allowedApprovers: [] }),
        "pending, its own actor listed": () => fresh({ allowedApprovers: ["alice", "bob"] }),
        approved: async () => {
          const id = await fresh();
          await store.decideApproval(id, approve(), at(10));
          return id;
        },
        "approved, bob listed": async () => {
          const id = await fresh({ allowedApprovers: ["bob"] });
          await store.decideApproval(id, approve(), at(10));
          return id;
        },
        denied: async () => {
          const id = await fresh();
          await store.decideApproval(id, deny(), at(10));
          return id;
        },
        cancelled: async () => {
          const id = await fresh();
          await store.cancelApproval(id, at(10));
          return id;
        },
        consumed: async () => {
          const id = await fresh();
          await store.decideApproval(id, approve(), at(10));
          await store.consumeGrant(id, INSTANCE, at(11));
          return id;
        },
        "expired, as recorded": async () => {
          // The only approvals that are due this early.
          const id = await fresh({ ttlSeconds: 5 });
          await store.expireDue(at(5));
          return id;
        },
      };
      // Before and at each expiry: pending approvals at 600, grants at 310.
      const times = [at(30), new Date(at(310).getTime() - 1), at(310), at(600), at(86_400)];
      const steps: ((time: Date) => ApprovalEvent)[] = [
        ...["bob", "alice", "carol"].flatMap((approver) => [
          (time: Date): ApprovalEvent => ({
            type: "approve",
            at: time,
            approver,
            note: "ok",
            grantTtlSeconds: 300,
            forbidSelfApproval: true,
          }),
          (time: Date): ApprovalEvent => ({
            type: "approve",
            at: time,
            approver,
            grantTtlSeconds: 1,
            forbidSelfApproval: false,
          }),
          (time: Date): ApprovalEvent => ({ type: "deny", at: time, approver, note: "no" }),
        ]),
        (time) => ({ type: "consume", at: time, instance: INSTANCE }),
        (time) => ({ type: "cancel", at: time }),
      ];
      const refusals = {
        approver_not_allowed: "approver_not_allowed",
        self_approval: "self_approval",
        wrong_status: "conflict",
      } as const;

      for (const [state, make] of Object.entries(states)) {
        for (const time of times) {
          for (const step of steps) {
            const event = step(time);
            const label = `${state}: ${event.type} at ${time.toISOString()}`;
            const id = await make();
            const before = await store.getApproval(id);
            if (before === null) {
              throw new Error(label);
            }
            const expected = transition(before, event);

            let answer: unknown;
            if (event.type === "approve") {
              const { approver, note, grantTtlSeconds, forbidSelfApproval } = event;
              answer = await store.decideApproval(
                id,
                { action: "approve", approver, note, grantTtlSeconds, forbidSelfApproval },
                time,
              );
            } else if (event.type === "deny") {
              const { approver, note } = event;
              answer = await store.decideApproval(id, { action: "deny", approver, note }, time);
            } else if (event.type === "consume") {
              answer = await store.consumeGrant(id, event.instance, time);
            } else {
              answer = await store.cancelApproval(id, time);
            }
            const after = await store.getApproval(id);

            const decision = event.type === "approve" || event.type === "deny";
            if (expected.ok) {
              expect(after, label).toEqual(expected.approval);
              expect(answer, label).toEqual(decision ? { ok: true, approval: after } : true);
            } else {
              expect(after, label).toEqual(before);
              expect(answer, label).toEqual(
                decision
                  ? {
                      ok: false,
                      reason: refusals[expected.reason as keyof typeof refusals],
                      status: expected.status,
                    }
                  : false,
              );
            }
          }
        }
      }

      // And every approval left by the above expires when the state machine says so.
      for (const time of [new Date(at(310).getTime() - 1), at(310), at(600), at(86_401)]) {
        const before = await store.listApprovals({ limit: 1000 });
        expect(before).toHaveLength(next);
        const expected = before.map((found) => {
          const result = transition(found, { type: "expire", at: time });
          return result.ok ? result.approval : found;
        });
        const due = expected.filter((found, index) => found !== before[index]).length;
        expect(await store.expireDue(time)).toBe(due);
        expect(await store.listApprovals({ limit: 1000 })).toEqual(expected);
      }
      expect(await store.listApprovals({ status: "pending", limit: 1 })).toEqual([]);
      expect(await store.listApprovals({ status: "approved", limit: 1 })).toEqual([]);
    }, 120_000);

    it("ST-19 waitForChange resolves with the approval when it is decided, cancelled or recorded as expired", async () => {
      const changes: [string, (id: string) => Promise<unknown>][] = [
        ["approved", (id) => store.decideApproval(id, approve(), at(10))],
        ["denied", (id) => store.decideApproval(id, deny(), at(10))],
        ["cancelled", (id) => store.cancelApproval(id, at(10))],
        ["expired", () => store.expireDue(at(600))],
      ];
      for (const [index, [status, change]] of changes.entries()) {
        const id = uuid(index + 1);
        await store.createApproval(approval(index + 1));
        const signal = new AbortController().signal;
        const waiting = [
          store.waitForChange(id, LONG_MS, signal),
          store.waitForChange(id, LONG_MS, signal),
        ];
        // Steps that change nothing wake nobody.
        expect(await store.consumeGrant(id, INSTANCE, at(5))).toBe(false);
        expect(await store.decideApproval(id, approve("alice"), at(5))).toMatchObject({
          ok: false,
        });
        await change(id);

        const recorded = await store.getApproval(id);
        expect(recorded?.status).toBe(status);
        const [first, second] = await Promise.all(waiting);
        expect(first).toEqual(recorded);
        expect(second).toEqual(recorded);
        // Each caller gets a copy of its own.
        expect(first).not.toBe(second);
      }
    });

    it("waitForChange resolves at once for an approval that is no longer pending", async () => {
      const signal = new AbortController().signal;
      const grant = await approved(1);
      expect(await store.waitForChange(uuid(1), LONG_MS, signal)).toEqual(grant);
      expect(await store.waitForChange(uuid(1), 0, signal)).toEqual(grant);
      await store.consumeGrant(uuid(1), INSTANCE, at(20));
      expect(await store.waitForChange(uuid(1), LONG_MS, signal)).toMatchObject({
        status: "consumed",
      });
      // Nothing to wait for.
      expect(await store.waitForChange(uuid(9), LONG_MS, signal)).toBeNull();
      expect(await store.waitForChange(uuid(9), 0, signal)).toBeNull();
    });

    it("waitForChange is only woken by the approval it waits for", async () => {
      const signal = new AbortController().signal;
      await store.createApproval(approval(1));
      await store.createApproval(approval(2));
      let woken = false;
      const waiting = store.waitForChange(uuid(1), LONG_MS, signal).then((found) => {
        woken = true;
        return found;
      });
      await store.decideApproval(uuid(2), deny(), at(10));
      expect(await store.waitForChange(uuid(2), LONG_MS, signal)).toMatchObject({
        status: "denied",
      });
      expect(woken).toBe(false);
      await store.decideApproval(uuid(1), approve(), at(10));
      expect(await waiting).toMatchObject({ id: uuid(1), status: "approved" });
    });

    it("ST-20 waitForChange resolves with null at the time limit, and the approval stays pending", async () => {
      const signal = new AbortController().signal;
      const created = await store.createApproval(approval(1));
      expect(await store.waitForChange(uuid(1), 25, signal)).toBeNull();
      expect(await store.waitForChange(uuid(1), 0, signal)).toBeNull();
      expect(await store.getApproval(uuid(1))).toEqual(created);
      // Past its expiry and recorded by nobody: still nothing to report.
      clock.now = at(9999);
      expect(await store.waitForChange(uuid(1), 25, signal)).toBeNull();
      // It can still be waited for and decided afterwards.
      const waiting = store.waitForChange(uuid(1), LONG_MS, signal);
      await store.decideApproval(uuid(1), deny(), at(10));
      expect(await waiting).toMatchObject({ status: "denied" });
    });

    it("ST-21 waitForChange resolves with null when the signal aborts, before or during the wait", async () => {
      await store.createApproval(approval(1));
      const aborted = AbortSignal.abort();
      expect(await store.waitForChange(uuid(1), LONG_MS, aborted)).toBeNull();
      expect(await store.waitForChange(uuid(1), 0, aborted)).toBeNull();

      const controller = new AbortController();
      const other = new AbortController();
      const waiting = store.waitForChange(uuid(1), LONG_MS, controller.signal);
      const stays = store.waitForChange(uuid(1), LONG_MS, other.signal);
      controller.abort();
      expect(await waiting).toBeNull();
      // The other wait goes on, and aborting changes nothing in the approval.
      expect((await store.getApproval(uuid(1)))?.status).toBe("pending");
      await store.cancelApproval(uuid(1), at(10));
      expect(await stays).toMatchObject({ status: "cancelled" });
      // An aborted signal wins over an approval that is already settled.
      expect(await store.waitForChange(uuid(1), LONG_MS, aborted)).toBeNull();
    });

    it.each<[string, unknown, unknown, unknown]>([
      ["id", "nope", 10, new AbortController().signal],
      ["id", undefined, 10, new AbortController().signal],
      ["timeoutMs", uuid(1), -1, new AbortController().signal],
      ["timeoutMs", uuid(1), 1.5, new AbortController().signal],
      ["timeoutMs", uuid(1), 2_147_483_648, new AbortController().signal],
      ["timeoutMs", uuid(1), Number.POSITIVE_INFINITY, new AbortController().signal],
      ["timeoutMs", uuid(1), "10", new AbortController().signal],
      ["signal", uuid(1), 10, undefined],
      ["signal", uuid(1), 10, { aborted: false }],
    ])("refuses to wait with a %s that is not usable", async (field, id, timeoutMs, signal) => {
      expect(
        await fieldOf(
          store.waitForChange(id as string, timeoutMs as number, signal as AbortSignal),
        ),
      ).toBe(`invalid_input:${field}`);
    });

    it("ends every wait with an error when the store is closed", async () => {
      await store.createApproval(approval(1));
      const signal = new AbortController().signal;
      const waiting = [
        problemOf(store.waitForChange(uuid(1), LONG_MS, signal)),
        problemOf(store.waitForChange(uuid(2), LONG_MS, signal)),
      ];
      await store.close();
      expect(await Promise.all(waiting)).toEqual(
        // There is no approval 2: that wait may have ended before the store was closed.
        ["closed", expect.stringMatching(/^(closed|resolved)$/)],
      );
      expect(await problemOf(store.waitForChange(uuid(1), LONG_MS, signal))).toBe("closed");
      expect(await problemOf(store.waitForChange(uuid(1), 0, signal))).toBe("closed");
    });
  });

  describe("approvers", () => {
    const HASH_A = "a".repeat(64);
    const HASH_B = "b".repeat(64);

    it("addApprover registers an approver that findApproverByTokenHash and listApprovers return", async () => {
      const added = await store.addApprover("alice", HASH_A);
      expect(added).toEqual({
        id: uuid(0x1001),
        name: "alice",
        tokenHash: HASH_A,
        createdAt: NOW,
        disabledAt: null,
      });
      expect(await store.findApproverByTokenHash(HASH_A)).toEqual(added);
      expect(await store.findApproverByTokenHash(HASH_B)).toBeNull();
      expect(await store.listApprovers()).toEqual([added]);
    });

    it("lists approvers by name, in byte order", async () => {
      const names = ["bob", "a-b", "ab", "a", "0", "zed", "a0", "-"];
      for (const [index, name] of names.entries()) {
        await store.addApprover(name, `hash-${String(index)}`);
      }
      expect((await store.listApprovers()).map((approver) => approver.name)).toEqual(
        [...names].sort(),
      );
    });

    it("ST-22 addApprover fails for a name that is taken, and for a token that is taken", async () => {
      const first = await store.addApprover("alice", HASH_A);
      expect(await fieldOf(store.addApprover("alice", HASH_B))).toBe("duplicate:name");
      expect(await fieldOf(store.addApprover("bob", HASH_A))).toBe("duplicate:tokenHash");
      expect(await store.listApprovers()).toEqual([first]);
      // A disabled approver still holds its name.
      await store.disableApprover("alice");
      expect(await fieldOf(store.addApprover("alice", HASH_B))).toBe("duplicate:name");
    });

    it("ST-23 findApproverByTokenHash ignores an approver that was disabled", async () => {
      await store.addApprover("alice", HASH_A);
      const bob = await store.addApprover("bob", HASH_B);
      expect(await store.disableApprover("alice")).toBe(true);

      expect(await store.findApproverByTokenHash(HASH_A)).toBeNull();
      expect(await store.findApproverByTokenHash(HASH_B)).toEqual(bob);
      expect(await store.listApprovers()).toEqual([
        { id: uuid(0x1001), name: "alice", tokenHash: HASH_A, createdAt: NOW, disabledAt: NOW },
        bob,
      ]);
    });

    it("ST-24 disableApprover can be repeated without changing anything, and says when there is nobody by that name", async () => {
      await store.addApprover("alice", HASH_A);
      expect(await store.disableApprover("nobody")).toBe(false);
      const later = new Date(NOW.getTime() + 60_000);
      clock.now = later;
      expect(await store.disableApprover("alice")).toBe(true);
      const disabled = await store.listApprovers();
      expect(disabled[0]).toMatchObject({ createdAt: NOW, disabledAt: later });

      // Disabling again, later still, keeps the time of the first.
      clock.now = new Date(later.getTime() + 60_000);
      expect(await store.disableApprover("alice")).toBe(true);
      expect(await store.disableApprover("alice")).toBe(true);
      expect(await store.listApprovers()).toEqual(disabled);
      expect(await store.findApproverByTokenHash(HASH_A)).toBeNull();
    });

    it.each<[string, unknown, unknown]>([
      ["name", "", HASH_A],
      ["name", "Alice", HASH_A],
      ["name", "alice smith", HASH_A],
      ["name", "a".repeat(65), HASH_A],
      ["name", "alice\n", HASH_A],
      ["name", "alice'; --", HASH_A],
      ["name", 7, HASH_A],
      ["tokenHash", "alice", ""],
      ["tokenHash", "alice", "with space"],
      ["tokenHash", "alice", "nul\0"],
      ["tokenHash", "alice", "é"],
      ["tokenHash", "alice", "x".repeat(257)],
      ["tokenHash", "alice", undefined],
    ])("refuses an approver whose %s is not usable", async (field, name, tokenHash) => {
      expect(await fieldOf(store.addApprover(name as string, tokenHash as string))).toBe(
        `invalid_input:${field}`,
      );
      expect(await store.listApprovers()).toEqual([]);
    });

    it("refuses to look up or disable by something that cannot be a token hash or a name", async () => {
      expect(await fieldOf(store.findApproverByTokenHash(""))).toBe("invalid_input:tokenHash");
      expect(await fieldOf(store.findApproverByTokenHash(7 as never))).toBe(
        "invalid_input:tokenHash",
      );
      expect(await fieldOf(store.disableApprover("Not A Name"))).toBe("invalid_input:name");
      expect(await fieldOf(store.disableApprover(undefined as never))).toBe("invalid_input:name");
    });

    it("takes a thousand approvers and no more", async () => {
      for (let n = 0; n < MAX_APPROVERS; n += 1) {
        await store.addApprover(`approver-${String(n)}`, `hash-${String(n)}`);
      }
      expect(await fieldOf(store.addApprover("one-too-many", "hash-more"))).toBe("full:approvers");
      expect(await store.listApprovers()).toHaveLength(MAX_APPROVERS);
    }, 60_000);
  });

  describe("the schema and closing", () => {
    it("is at the version this gateway works with once migrated, and migrating again changes nothing", async () => {
      const before = await store.schemaVersion();
      expect(before).toBe(2);
      const recorded = await store.appendAudit(event(1));
      await store.migrate();
      await store.migrate();
      expect(await store.schemaVersion()).toBe(before);
      expect(await store.listAudit({})).toEqual([recorded]);
    });

    it("rejects every operation once closed, and can be closed twice", async () => {
      await store.appendAudit(event(1));
      await store.close();
      await store.close();

      expect(await problemOf(store.migrate())).toBe("closed");
      expect(await problemOf(store.schemaVersion())).toBe("closed");
      expect(await problemOf(store.appendAudit(event(2)))).toBe("closed");
      expect(await problemOf(store.listAudit({}))).toBe("closed");
      expect(await problemOf(collect(store.iterateAudit()))).toBe("closed");
      expect(await problemOf(store.auditHead())).toBe("closed");
      const signal = new AbortController().signal;
      const now = NOW;
      expect(await problemOf(store.findGrant("f", "alice", now))).toBe("closed");
      expect(await problemOf(store.consumeGrant(uuid(1), uuid(2), now))).toBe("closed");
      expect(await problemOf(store.findPending("f", "alice", now))).toBe("closed");
      expect(await problemOf(store.countPending("alice", now))).toBe("closed");
      expect(
        await problemOf(
          store.createApproval({
            id: uuid(1),
            createdAt: now,
            ttlSeconds: 60,
            actor: "alice",
            upstream: "files",
            tool: "write_file",
            fingerprint: "f",
            argsRedacted: {},
            ruleId: "writes",
            policyHash: "p",
          }),
        ),
      ).toBe("closed");
      expect(await problemOf(store.getApproval(uuid(1)))).toBe("closed");
      expect(await problemOf(store.listApprovals({}))).toBe("closed");
      expect(
        await problemOf(store.decideApproval(uuid(1), { action: "deny", approver: "bob" }, now)),
      ).toBe("closed");
      expect(await problemOf(store.cancelApproval(uuid(1), now))).toBe("closed");
      expect(await problemOf(store.expireDue(now))).toBe("closed");
      expect(await problemOf(store.waitForChange(uuid(1), 10, signal))).toBe("closed");
      expect(await problemOf(store.addApprover("alice", "hash"))).toBe("closed");
      expect(await problemOf(store.findApproverByTokenHash("hash"))).toBe("closed");
      expect(await problemOf(store.listApprovers())).toBe("closed");
      expect(await problemOf(store.disableApprover("alice"))).toBe("closed");
    });
  });
});

describe("the database tests", () => {
  it("are skipped without a test database, except in CI, where a missing one is an error", () => {
    const url = "postgres://localhost/test";
    expect(testDatabaseUrl({ CHAPERONE_TEST_DATABASE_URL: url, CI: "true" })).toBe(url);
    expect(testDatabaseUrl({})).toBeUndefined();
    expect(testDatabaseUrl({ CHAPERONE_TEST_DATABASE_URL: "", CI: "false" })).toBeUndefined();
    expect(testDatabaseUrl({ CI: "" })).toBeUndefined();
    expect(() => testDatabaseUrl({ CI: "true" })).toThrow("CHAPERONE_TEST_DATABASE_URL is not set");
    expect(() => testDatabaseUrl({ CI: "1", CHAPERONE_TEST_DATABASE_URL: "" })).toThrow();
  });
});
