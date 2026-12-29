/**
 * The contract of a store. Every case runs against the memory driver and,
 * when a test database is named, against PostgreSQL: what one driver does,
 * the other does too.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  auditEventHash,
  createMemoryStore,
  createPostgresStore,
  MAX_APPROVERS,
  MAX_AUDIT_EVENT_LENGTH,
  MAX_AUDIT_INTEGER,
  MAX_AUDIT_LIST_LIMIT,
  StoreError,
} from "../../../src/store/index.js";
import type {
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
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
    });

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
