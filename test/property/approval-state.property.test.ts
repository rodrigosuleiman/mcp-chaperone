import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  APPROVAL_STATUSES,
  canTransition,
  isFinalStatus,
  statusAt,
  transition,
} from "../../src/approval/index.js";
import type { ApprovalEvent, ApprovalState } from "../../src/approval/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

const CREATED = Date.UTC(2026, 11, 28, 12, 0, 0);
const TTL_MS = 900_000;

/** Times around the life of an approval, its ends included, and a few that are not times. */
const time = fc.oneof(
  {
    weight: 8,
    arbitrary: fc.integer({ min: -1_000, max: 2 * TTL_MS }).map((ms) => new Date(CREATED + ms)),
  },
  {
    weight: 1,
    arbitrary: fc.constantFrom(new Date(CREATED + TTL_MS), new Date(CREATED + TTL_MS - 1)),
  },
  {
    weight: 1,
    arbitrary: fc.constantFrom(new Date(Number.NaN), new Date(8.64e15), new Date(-8.64e15)),
  },
);
const name = fc.constantFrom("alice", "bob", "maria", "Bob", "bob ", "", "b\u043eb");
const note = fc.option(fc.string({ maxLength: 4 }), { nil: undefined });
const instance = fc.oneof(
  fc.uuid().map((value) => value.toLowerCase()),
  fc.constantFrom("", "gateway"),
);

const event: fc.Arbitrary<ApprovalEvent> = fc.oneof(
  fc.record({
    type: fc.constant("approve" as const),
    at: time,
    approver: name,
    note,
    grantTtlSeconds: fc.oneof(
      fc.integer({ min: -1, max: 1_200 }),
      fc.constant(Number.MAX_SAFE_INTEGER),
    ),
    forbidSelfApproval: fc.boolean(),
  }),
  fc.record({ type: fc.constant("deny" as const), at: time, approver: name, note }),
  fc.record({ type: fc.constant("cancel" as const), at: time }),
  fc.record({ type: fc.constant("expire" as const), at: time }),
  fc.record({ type: fc.constant("consume" as const), at: time, instance }),
);

const pending: fc.Arbitrary<ApprovalState> = fc.record({
  status: fc.constant("pending" as const),
  actor: name,
  expiresAt: fc.constant(new Date(CREATED + TTL_MS)),
  allowedApprovers: fc.option(fc.array(name, { maxLength: 3 }), { nil: null }),
  decidedBy: fc.constant(null),
  decidedAt: fc.constant(null),
  decisionNote: fc.constant(null),
  grantExpiresAt: fc.constant(null),
  consumedAt: fc.constant(null),
  consumedByInstance: fc.constant(null),
});

/** Takes the steps one after the other and gives every approval on the way, the first included. */
function walk(start: ApprovalState, events: readonly ApprovalEvent[]): ApprovalState[] {
  const path = [start];
  let current = start;
  for (const next of events) {
    const result = transition(current, next);
    if (result.ok) {
      current = result.approval;
    }
    path.push(current);
  }
  return path;
}

describe("the approval state machine", () => {
  it(
    "PROP-18 no sequence of steps leaves a final status",
    async () => {
      await fc.assert(
        fc.property(pending, fc.array(event, { maxLength: 12 }), (start, events) => {
          let final: ApprovalState | undefined;
          for (const approval of walk(start, events)) {
            if (final !== undefined) {
              // Not just the status: the record is the very same one, untouched.
              expect(approval).toBe(final);
            } else if (isFinalStatus(approval.status)) {
              final = approval;
            }
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "every step that is taken follows an arrow of the diagram, from the status the approval has at that time",
    async () => {
      await fc.assert(
        fc.property(pending, fc.array(event, { maxLength: 12 }), (start, events) => {
          let current = start;
          for (const next of events) {
            const result = transition(current, next);
            if (result.ok) {
              const before = statusAt(current, next.at);
              expect(before).not.toBeNull();
              // Expiring is the one step taken from a status time has already ended.
              const from = next.type === "expire" || before === null ? current.status : before;
              expect(canTransition(from, result.approval.status)).toBe(true);
              expect(isFinalStatus(from)).toBe(false);
              current = result.approval;
            } else {
              expect(result.status === null || APPROVAL_STATUSES.includes(result.status)).toBe(
                true,
              );
            }
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "a call is approved only by an approver who may decide and is not the actor when that is forbidden, and consumed only inside its grant",
    async () => {
      await fc.assert(
        fc.property(pending, fc.array(event, { maxLength: 12 }), (start, events) => {
          let current = start;
          for (const next of events) {
            const result = transition(current, next);
            if (!result.ok) {
              continue;
            }
            const after = result.approval;
            if (next.type === "approve" || next.type === "deny") {
              expect(after.decidedBy).toBe(next.approver);
              expect(next.approver).toMatch(/^[a-z0-9-]{1,64}$/);
              expect(next.at.getTime()).toBeLessThan(start.expiresAt.getTime());
              if (start.allowedApprovers !== null) {
                expect(start.allowedApprovers).toContain(next.approver);
              }
            }
            if (next.type === "approve") {
              expect(next.forbidSelfApproval && next.approver === start.actor).toBe(false);
              expect(after.grantExpiresAt?.getTime()).toBe(
                next.at.getTime() + next.grantTtlSeconds * 1_000,
              );
            }
            if (next.type === "consume") {
              expect(current.status).toBe("approved");
              expect(next.at.getTime()).toBeLessThan(
                current.grantExpiresAt?.getTime() ?? Number.NaN,
              );
            }
            current = after;
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "never throws and never changes what it is given, whatever it is given",
    async () => {
      const junk = fc.oneof(fc.anything(), event, pending);
      await fc.assert(
        fc.property(junk, junk, (approval, step) => {
          const before = fc.stringify(approval);
          const result = transition(approval as ApprovalState, step as ApprovalEvent);

          expect(typeof result.ok).toBe("boolean");
          expect(Object.isFrozen(result)).toBe(true);
          expect(fc.stringify(approval)).toBe(before);
          expect(() => statusAt(approval as ApprovalState, new Date(CREATED))).not.toThrow();
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
