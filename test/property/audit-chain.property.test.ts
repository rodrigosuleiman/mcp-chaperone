import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { verifyChain } from "../../src/audit/index.js";
import { canonicalize } from "../../src/canonical/index.js";
import { prepareAuditEvent } from "../../src/store/event.js";
import {
  AUDIT_DECISIONS,
  AUDIT_EVENT_TYPES,
  AUDIT_OUTCOMES,
  auditEventColumns,
  auditEventHash,
} from "../../src/store/index.js";
import type { AuditEventFields, AuditEventRecord, JsonValue } from "../../src/store/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

const text = fc.oneof(
  fc.string({ maxLength: 8 }),
  fc.constantFrom("", "null", "0", "\0", "\ud800", "[ESCAPED]", "é", "alice", "n:1", "s:1"),
);
const optionalText = fc.option(text, { nil: null });
const uuid = fc.uuid().map((value) => value.toLowerCase());
const optionalUuid = fc.option(uuid, { nil: null });
const count = fc.option(fc.integer({ min: 0, max: 2_147_483_647 }), { nil: null });
const json: fc.Arbitrary<JsonValue> = fc.oneof(
  fc.constantFrom<JsonValue>(null, true, false, 0, 1, -1, 1.5, "", {}, []),
  text,
  fc.dictionary(text, fc.oneof(text, fc.integer(), fc.boolean()), { maxKeys: 3 }),
  fc.array(fc.oneof(text, fc.integer()), { maxLength: 3 }),
);

/** One generator per field of an event, by the field's name. */
const FIELDS = {
  id: uuid,
  ts: fc.integer({ min: 0, max: 4_000_000_000_000 }).map((time) => new Date(time)),
  eventType: fc.constantFrom(...AUDIT_EVENT_TYPES),
  gatewayInstance: optionalUuid,
  actor: optionalText,
  osUser: optionalText,
  clientName: optionalText,
  clientVersion: optionalText,
  protocolVersion: optionalText,
  upstream: optionalText,
  callId: optionalUuid,
  requestId: optionalText,
  tool: optionalText,
  argsRedacted: json,
  argsTruncated: fc.option(fc.boolean(), { nil: null }),
  argsFingerprint: optionalText,
  decision: fc.option(fc.constantFrom(...AUDIT_DECISIONS), { nil: null }),
  ruleId: optionalText,
  policyHash: optionalText,
  approvalId: optionalUuid,
  decidedBy: optionalText,
  outcome: fc.option(fc.constantFrom(...AUDIT_OUTCOMES), { nil: null }),
  durationMs: count,
  resultBytes: count,
  traceId: optionalText,
  detail: json,
} satisfies { [Field in keyof AuditEventFields]: fc.Arbitrary<AuditEventFields[Field]> };

type Field = keyof typeof FIELDS;
const FIELD_NAMES = Object.keys(FIELDS) as Field[];

const eventFields: fc.Arbitrary<AuditEventFields> = fc
  .record(FIELDS)
  .map((input) => prepareAuditEvent(input).fields);

/** A change to one field: which field, and the value it gets. */
const change = fc
  .constantFrom(...FIELD_NAMES)
  .chain((field) =>
    (FIELDS[field] as fc.Arbitrary<unknown>).map((value) => ({ field, value }) as const),
  );

/** Chains events the way a store does, at positions 1, 2, 3... */
function chained(events: readonly AuditEventFields[]): AuditEventRecord[] {
  const records: AuditEventRecord[] = [];
  for (const [index, fields] of events.entries()) {
    const prevHash = records.at(-1)?.hash ?? null;
    records.push({ ...fields, seq: index + 1, prevHash, hash: auditEventHash(prevHash, fields) });
  }
  return records;
}

/** The record at a position the generator made sure exists. */
function at(records: readonly AuditEventRecord[], index: number): AuditEventRecord {
  const record = records[index];
  if (record === undefined) {
    throw new Error(`no record at index ${String(index)}`);
  }
  return record;
}

function written(fields: AuditEventFields): string {
  return canonicalize(auditEventColumns(fields));
}

const trail = fc
  .array(eventFields, { minLength: 1, maxLength: 6 })
  .chain((events) => fc.tuple(fc.constant(events), fc.nat({ max: events.length - 1 })));

describe("hash chain properties", () => {
  it(
    "a chain written by the rules is intact, whatever its events hold",
    async () => {
      await fc.assert(
        fc.property(fc.array(eventFields, { maxLength: 6 }), async (events) => {
          const records = chained(events);
          const last = records.at(-1);
          expect(await verifyChain(records)).toEqual({
            ok: true,
            events: records.length,
            head: last === undefined ? null : { seq: last.seq, hash: last.hash },
          });
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-20 a change to any single field of any event is found, at that event",
    async () => {
      await fc.assert(
        fc.property(trail, change, async ([events, index], { field, value }) => {
          const records = chained(events);
          const original = at(records, index);
          const altered: AuditEventRecord = { ...original, [field]: value };
          // The same value written another way (an absent field for a null one) is not a change.
          fc.pre(written(altered) !== written(original));

          expect(await verifyChain(records.with(index, altered))).toEqual({
            ok: false,
            events: index,
            seq: original.seq,
            problem: "hash_mismatch",
          });
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-20 a change to the recorded hash or previous hash of any event is found, at that event",
    async () => {
      const digest = fc.oneof(fc.stringMatching(/^[0-9a-f]{64}$/), fc.constantFrom("", "h"), text);
      await fc.assert(
        fc.property(
          trail,
          digest,
          fc.option(digest, { nil: null }),
          async ([events, index], hash, prevHash) => {
            const records = chained(events);
            const original = at(records, index);

            if (hash !== original.hash) {
              expect(await verifyChain(records.with(index, { ...original, hash }))).toEqual({
                ok: false,
                events: index,
                seq: original.seq,
                problem: "hash_mismatch",
              });
            }
            if (prevHash !== original.prevHash) {
              expect(await verifyChain(records.with(index, { ...original, prevHash }))).toEqual({
                ok: false,
                events: index,
                seq: original.seq,
                problem: "broken_link",
              });
            }
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-20 a change to the position of any event is found unless the order stays the same",
    async () => {
      await fc.assert(
        fc.property(trail, fc.integer({ min: -3, max: 12 }), async ([events, index], seq) => {
          // Positions 10, 20, 30...: there is room to move one without passing its neighbours.
          const records = chained(events).map((record) => ({ ...record, seq: record.seq * 10 }));
          const original = at(records, index);
          const moved = seq * 5;
          fc.pre(moved !== original.seq);
          const before = records[index - 1]?.seq ?? Number.NEGATIVE_INFINITY;
          const after = records[index + 1]?.seq ?? Number.POSITIVE_INFINITY;

          const verdict = await verifyChain(records.with(index, { ...original, seq: moved }));

          if (before < moved && moved < after) {
            // The position is not part of what the hash covers: the order of the events is what is protected.
            expect(verdict.ok).toBe(true);
          } else {
            expect(verdict).toMatchObject({ ok: false, problem: "out_of_order" });
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "removing, repeating or exchanging events is always found",
    async () => {
      const longTrail = fc
        .array(eventFields, { minLength: 2, maxLength: 6 })
        .chain((events) =>
          fc.tuple(
            fc.constant(events),
            fc.nat({ max: events.length - 1 }),
            fc.nat({ max: events.length - 1 }),
          ),
        );
      await fc.assert(
        fc.property(longTrail, async ([events, first, second]) => {
          const records = chained(events);
          const head = at(records, records.length - 1).hash;
          const a = at(records, first);
          const b = at(records, second);

          // Removed: found in the trail itself, or by the expected head when it was the last event.
          expect((await verifyChain(records.toSpliced(first, 1), { expectHead: head })).ok).toBe(
            false,
          );
          // Repeated.
          expect((await verifyChain(records.toSpliced(first, 0, a))).ok).toBe(false);
          // Exchanged, each keeping the other's position.
          if (first !== second) {
            const exchanged = records
              .with(first, { ...b, seq: a.seq })
              .with(second, { ...a, seq: b.seq });
            expect((await verifyChain(exchanged)).ok).toBe(false);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
