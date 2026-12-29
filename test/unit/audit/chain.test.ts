import { describe, expect, it } from "vitest";

import { verifyChain } from "../../../src/audit/index.js";
import type { ChainVerification } from "../../../src/audit/index.js";
import {
  auditEventHash,
  createMemoryStore,
  MAX_AUDIT_EVENT_LENGTH,
} from "../../../src/store/index.js";
import type { AuditEventInput, AuditEventRecord } from "../../../src/store/index.js";

const START = Date.UTC(2026, 11, 28, 12, 0, 0);
const HEX_64 = /^[0-9a-f]{64}$/;

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

/** An event with every field set, so that every field can be changed to something else. */
function full(n: number): AuditEventInput {
  return {
    id: uuid(n),
    ts: new Date(START + n),
    eventType: "call_completed",
    gatewayInstance: uuid(1000),
    actor: "alice",
    osUser: "svc-agent",
    clientName: "client",
    clientVersion: "1.0.0",
    protocolVersion: "2026-07-28",
    upstream: "warehouse",
    callId: uuid(2000 + n),
    requestId: `n:${String(n)}`,
    tool: "query",
    argsRedacted: { sql: "select 1", n },
    argsTruncated: false,
    argsFingerprint: "f".repeat(64),
    decision: "allow",
    ruleId: "read-only",
    policyHash: "a".repeat(64),
    approvalId: uuid(3000),
    decidedBy: "bob",
    outcome: "forwarded_ok",
    durationMs: 12,
    resultBytes: 345,
    traceId: "0af7651916cd43dd8448eb211c80319c",
    detail: { note: "x" },
  };
}

/** A trail written by a store: `count` events, as a store hands them out. */
async function trail(
  count: number,
  make: (n: number) => AuditEventInput = full,
): Promise<AuditEventRecord[]> {
  const store = createMemoryStore({ maxAuditEvents: Math.max(count, 1) });
  for (let n = 1; n <= count; n += 1) {
    await store.appendAudit(make(n));
  }
  const records: AuditEventRecord[] = [];
  for await (const record of store.iterateAudit()) {
    records.push(record);
  }
  return records;
}

/** The record at a position that is known to exist. */
function at(records: readonly AuditEventRecord[], index: number): AuditEventRecord {
  const record = records[index];
  if (record === undefined) {
    throw new Error(`no record at index ${String(index)}`);
  }
  return record;
}

/** Chains `event` to `prevHash` the way a store would, at position `seq`. */
function forged(seq: number, prevHash: string | null, event: AuditEventRecord): AuditEventRecord {
  return { ...event, seq, prevHash, hash: auditEventHash(prevHash, event) };
}

/** Rewrites the previous hash and the hash of every event from `from` on, so that the chain fits again. */
function rechained(records: readonly AuditEventRecord[], from: number): AuditEventRecord[] {
  const result = records.slice(0, from);
  for (const record of records.slice(from)) {
    result.push(forged(record.seq, result.at(-1)?.hash ?? null, record));
  }
  return result;
}

const intact = (events: number, head: AuditEventRecord | undefined): ChainVerification => ({
  ok: true,
  events,
  head: head === undefined ? null : { seq: head.seq, hash: head.hash },
});

describe("the hash chain of the audit trail", () => {
  it("HC-01 the first event has no previous hash", async () => {
    const records = await trail(1);
    const first = at(records, 0);
    expect(first.prevHash).toBeNull();
    expect(first.hash).toMatch(HEX_64);
    expect(first.hash).toBe(auditEventHash(null, first));
    expect(await verifyChain(records)).toEqual(intact(1, first));
  });

  it("HC-02 the second event is chained to the first", async () => {
    const records = await trail(2);
    expect(at(records, 1).prevHash).toBe(at(records, 0).hash);
    expect(at(records, 1).hash).toBe(auditEventHash(at(records, 0).hash, at(records, 1)));
    expect(at(records, 1).hash).not.toBe(auditEventHash(null, at(records, 1)));
    expect(await verifyChain(records)).toEqual(intact(2, records[1]));
  });

  it("HC-03 the same events give the same hashes and the same verdict, every time", async () => {
    const once = await trail(5);
    const again = await trail(5);
    expect(again.map((record) => record.hash)).toEqual(once.map((record) => record.hash));
    expect(await verifyChain(once)).toEqual(await verifyChain(again));
    expect(await verifyChain(once)).toEqual(await verifyChain(once));
  });

  it.each<[keyof AuditEventInput, unknown]>([
    ["id", uuid(999)],
    ["ts", new Date(START + 2 + 1)],
    ["eventType", "call_decision"],
    ["gatewayInstance", uuid(1001)],
    ["actor", "mallory"],
    ["osUser", "root"],
    ["clientName", "other"],
    ["clientVersion", "1.0.1"],
    ["protocolVersion", "2025-11-25"],
    ["upstream", "files"],
    ["callId", uuid(2999)],
    ["requestId", "s:2"],
    ["tool", "write"],
    ["argsRedacted", { sql: "select 2", n: 2 }],
    ["argsTruncated", true],
    ["argsFingerprint", "e".repeat(64)],
    ["decision", "deny"],
    ["ruleId", "other-rule"],
    ["policyHash", "b".repeat(64)],
    ["approvalId", uuid(3001)],
    ["decidedBy", "carol"],
    ["outcome", "forwarded_tool_error"],
    ["durationMs", 13],
    ["resultBytes", 0],
    ["traceId", "1af7651916cd43dd8448eb211c80319c"],
    ["detail", { note: "y" }],
  ])("HC-04 changing %s changes the hash, and the verifier says where", async (field, value) => {
    const records = await trail(3);
    const original = at(records, 1);
    const changed = { ...original, [field]: value };
    expect(auditEventHash(original.prevHash, changed)).not.toBe(original.hash);
    // Also when the field is emptied instead of replaced.
    const emptied = { ...original, [field]: null };

    for (const altered of [changed, emptied]) {
      expect(await verifyChain([at(records, 0), altered, at(records, 2)])).toEqual({
        ok: false,
        events: 1,
        seq: 2,
        problem: "hash_mismatch",
      });
    }
  });

  it("HC-04 changing the recorded hash or the recorded previous hash is found at that event", async () => {
    const records = await trail(3);
    const other = "0".repeat(64);
    expect(
      await verifyChain([at(records, 0), { ...at(records, 1), hash: other }, at(records, 2)]),
    ).toEqual({ ok: false, events: 1, seq: 2, problem: "hash_mismatch" });
    for (const prevHash of [other, null]) {
      expect(
        await verifyChain([at(records, 0), { ...at(records, 1), prevHash }, at(records, 2)]),
      ).toEqual({ ok: false, events: 1, seq: 2, problem: "broken_link" });
    }
  });

  it("HC-05 a trail of 1,000 events as a store wrote them is intact", async () => {
    const records = await trail(1000, (n) => ({
      id: uuid(n),
      ts: new Date(START + n),
      eventType: n % 2 === 0 ? "call_completed" : "call_decision",
      tool: `tool-${String(n % 7)}`,
      argsRedacted: { n, text: "é\u0000\ud800" },
    }));
    expect(records).toHaveLength(1000);
    expect(await verifyChain(records)).toEqual(intact(1000, records[999]));
  });

  it("HC-06 names the position of an event that was changed, and of the one after it when its hash was redone", async () => {
    const records = await trail(10);
    const altered = { ...at(records, 6), decision: "deny" as const };

    const naive = records.with(6, altered);
    expect(await verifyChain(naive)).toEqual({
      ok: false,
      events: 6,
      seq: 7,
      problem: "hash_mismatch",
    });

    // The hash of the changed event was computed again: the next event no longer follows it.
    const careful = records.with(6, forged(7, altered.prevHash, altered));
    expect(await verifyChain(careful)).toEqual({
      ok: false,
      events: 7,
      seq: 8,
      problem: "broken_link",
    });
  });

  it("HC-07 finds an event removed from the middle, and one removed from the beginning", async () => {
    const records = await trail(10);
    expect(await verifyChain(records.toSpliced(4, 1))).toEqual({
      ok: false,
      events: 4,
      seq: 6,
      problem: "broken_link",
    });
    expect(await verifyChain(records.slice(1))).toEqual({
      ok: false,
      events: 0,
      seq: 2,
      problem: "broken_link",
    });
  });

  it("HC-08 finds two events that changed places, with or without their positions", async () => {
    const records = await trail(6);
    // The rows keep their positions and exchange everything else.
    const exchanged = records
      .with(2, { ...at(records, 3), seq: 3 })
      .with(3, { ...at(records, 2), seq: 4 });
    expect(await verifyChain(exchanged)).toEqual({
      ok: false,
      events: 2,
      seq: 3,
      problem: "broken_link",
    });
    // The rows are handed over in another order.
    const moved = records.with(2, at(records, 3)).with(3, at(records, 2));
    expect(await verifyChain(moved)).toEqual({
      ok: false,
      events: 2,
      seq: 4,
      problem: "broken_link",
    });
    // Two events far apart.
    const far = records
      .with(1, { ...at(records, 4), seq: 2 })
      .with(4, { ...at(records, 1), seq: 5 });
    expect(await verifyChain(far)).toMatchObject({ ok: false, seq: 2, problem: "broken_link" });
  });

  it("HC-08 refuses positions that do not grow, even when every hash fits", async () => {
    const records = await trail(3);
    const cases: [number[], number][] = [
      [[1, 5, 3], 3],
      [[1, 2, 2], 2],
      [[3, 2, 1], 2],
    ];
    for (const [positions, seq] of cases) {
      const renumbered = records.map((record, index) => ({
        ...record,
        seq: positions[index] ?? 0,
      }));
      expect(await verifyChain(renumbered)).toMatchObject({
        ok: false,
        seq,
        problem: "out_of_order",
      });
    }
    for (const seq of [1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, "2" as unknown as number]) {
      expect(await verifyChain([{ ...at(records, 0), seq }])).toEqual({
        ok: false,
        events: 0,
        seq,
        problem: "out_of_order",
      });
    }
    // Positions may skip numbers: a transaction that was rolled back leaves a hole.
    const sparse = records.map((record, index) => ({ ...record, seq: (index + 1) * 10 }));
    expect(await verifyChain(sparse)).toMatchObject({ ok: true, events: 3 });
  });

  it("HC-09 finds an event inserted in the middle", async () => {
    const records = (await trail(4)).map((record, index) => ({ ...record, seq: (index + 1) * 10 }));
    const extra = at(await trail(1, () => ({ ...full(77), decision: "deny" })), 0);

    // Chained to the event before it, with a hash of its own that fits.
    const inserted = forged(25, at(records, 1).hash, extra);
    expect(await verifyChain(records.toSpliced(2, 0, inserted))).toEqual({
      ok: false,
      events: 3,
      seq: 30,
      problem: "broken_link",
    });
    // Not chained to anything.
    const loose = { ...extra, seq: 25 };
    expect(await verifyChain(records.toSpliced(2, 0, loose))).toEqual({
      ok: false,
      events: 2,
      seq: 25,
      problem: "broken_link",
    });
  });

  it("HC-10 with the expected head, finds events removed from the end", async () => {
    const records = await trail(10);
    const head = at(records, 9).hash;

    expect(await verifyChain(records, { expectHead: head })).toEqual(intact(10, records[9]));
    expect(await verifyChain(records.slice(0, 7), { expectHead: head })).toEqual({
      ok: false,
      events: 7,
      seq: 7,
      problem: "head_mismatch",
    });
    expect(await verifyChain([], { expectHead: head })).toEqual({
      ok: false,
      events: 0,
      seq: null,
      problem: "head_mismatch",
    });
    // Events added since the head was noted are a mismatch too: the caller asked for that head.
    expect(await verifyChain(records, { expectHead: at(records, 6).hash })).toEqual({
      ok: false,
      events: 10,
      seq: 10,
      problem: "head_mismatch",
    });
    // The hash is compared as it is recorded: lower-case hex.
    expect(await verifyChain(records, { expectHead: head.toUpperCase() })).toMatchObject({
      ok: false,
      problem: "head_mismatch",
    });
    // A problem inside the trail is reported before the head is looked at.
    expect(await verifyChain(records.toSpliced(4, 1), { expectHead: head })).toMatchObject({
      seq: 6,
      problem: "broken_link",
    });
  });

  it("HC-11 without the expected head, does NOT find events removed from the end: a known limit", async () => {
    const records = await trail(10);
    const shortened = records.slice(0, 7);
    expect(await verifyChain(shortened)).toEqual(intact(7, shortened[6]));
  });

  it("HC-11 without the expected head, does NOT find a trail rewritten from some event on: the same limit", async () => {
    const records = await trail(10);
    const altered = records.with(4, { ...at(records, 4), decision: "deny" });
    // Whoever can rewrite every row after the one they changed leaves a chain that fits.
    const rewritten = rechained(altered, 4);
    expect(await verifyChain(rewritten)).toEqual(intact(10, rewritten[9]));
    // The hash the trail ended at, noted somewhere else, is what gives it away.
    expect(await verifyChain(rewritten, { expectHead: at(records, 9).hash })).toEqual({
      ok: false,
      events: 10,
      seq: 10,
      problem: "head_mismatch",
    });
  });

  it("HC-12 a trail without events is intact", async () => {
    expect(await verifyChain([])).toEqual(intact(0, undefined));
    expect(await verifyChain(createMemoryStore().iterateAudit())).toEqual(intact(0, undefined));
  });

  it("HC-13 a field that is null and a field that is absent give the same hash", async () => {
    const bare = at(
      await trail(1, (n) => ({ id: uuid(n), ts: new Date(START), eventType: "gateway_start" })),
      0,
    );
    const nulls = at(
      await trail(1, (n) => ({
        id: uuid(n),
        ts: new Date(START),
        eventType: "gateway_start",
        actor: null,
        argsRedacted: null,
        argsTruncated: null,
        durationMs: null,
        detail: null,
      })),
      0,
    );
    expect(nulls.hash).toBe(bare.hash);

    // A record that lost its empty fields on the way is still the same event.
    const { actor, detail, outcome, ...sparse } = bare;
    expect([actor, detail, outcome]).toEqual([null, null, null]);
    expect(await verifyChain([sparse as AuditEventRecord])).toEqual(intact(1, bare));
    // An empty string is a value, not an absence.
    expect(await verifyChain([{ ...bare, actor: "" }])).toMatchObject({
      ok: false,
      problem: "hash_mismatch",
    });
  });
});

describe("verifying a trail", () => {
  it("reads a trail from a store, one event at a time", async () => {
    const store = createMemoryStore();
    for (let n = 1; n <= 20; n += 1) {
      await store.appendAudit(full(n));
    }
    expect(await verifyChain(store.iterateAudit())).toEqual({
      ok: true,
      events: 20,
      head: await store.auditHead(),
    });
  });

  it("stops reading at the first event that does not fit, and closes what it was reading", async () => {
    const records = await trail(5);
    let handed = 0;
    let closed = false;
    async function* source(): AsyncGenerator<AuditEventRecord> {
      try {
        for (const record of records.toSpliced(1, 1)) {
          handed += 1;
          await Promise.resolve();
          yield record;
        }
      } finally {
        closed = true;
      }
    }
    expect(await verifyChain(source())).toMatchObject({ ok: false, seq: 3 });
    expect(handed).toBe(2);
    expect(closed).toBe(true);
  });

  it("does not call a trail verified when it could not be read to the end", async () => {
    const records = await trail(3);
    const failure = new Error("the database went away");
    async function* source(): AsyncGenerator<AuditEventRecord> {
      yield at(records, 0);
      await Promise.resolve();
      throw failure;
    }
    await expect(verifyChain(source())).rejects.toBe(failure);
  });

  it("reports an event whose hash cannot be computed as changed, instead of failing", async () => {
    const records = await trail(2);
    const huge = { ...at(records, 1), detail: "x".repeat(MAX_AUDIT_EVENT_LENGTH) };
    expect(await verifyChain([at(records, 0), huge])).toEqual({
      ok: false,
      events: 1,
      seq: 2,
      problem: "hash_mismatch",
    });
    const cyclic: Record<string, unknown> = {};
    cyclic["self"] = cyclic;
    const unwritable = { ...at(records, 1), detail: cyclic as never };
    expect(await verifyChain([at(records, 0), unwritable])).toMatchObject({
      ok: false,
      seq: 2,
      problem: "hash_mismatch",
    });
  });

  it("says a trail whose first events were forgotten does not begin at its beginning", async () => {
    const store = createMemoryStore({ maxAuditEvents: 3 });
    for (let n = 1; n <= 5; n += 1) {
      await store.appendAudit(full(n));
    }
    expect(await verifyChain(store.iterateAudit())).toEqual({
      ok: false,
      events: 0,
      seq: 3,
      problem: "broken_link",
    });
  });

  it("gives a verdict that cannot be changed afterwards", async () => {
    const records = await trail(2);
    const good = await verifyChain(records);
    const bad = await verifyChain(records.slice(1));
    expect(Object.isFrozen(good)).toBe(true);
    expect(good.ok && Object.isFrozen(good.head)).toBe(true);
    expect(Object.isFrozen(bad)).toBe(true);
  });
});
