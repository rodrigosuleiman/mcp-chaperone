import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { createMemoryStore } from "../../src/store/index.js";
import type { Store } from "../../src/store/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

const NOW = new Date("2026-12-27T12:00:00.000Z");
const FINGERPRINT = "f".repeat(64);
const ID = "00000000-0000-4000-8000-000000000001";
/** The grant of these tests is given at 10 s and lasts 300 s. */
const GRANT_ENDS_MS = 310_000;

function instance(n: number): string {
  return `00000000-0000-4000-8000-${(0x1000 + n).toString(16).padStart(12, "0")}`;
}

async function withGrant(): Promise<Store> {
  const store = createMemoryStore();
  await store.createApproval({
    id: ID,
    createdAt: NOW,
    ttlSeconds: 600,
    actor: "alice",
    upstream: "files",
    tool: "write_file",
    fingerprint: FINGERPRINT,
    argsRedacted: {},
    ruleId: "writes",
    policyHash: "a".repeat(64),
  });
  await store.decideApproval(
    ID,
    { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
    new Date(NOW.getTime() + 10_000),
  );
  return store;
}

/** What one of the callers does: look for the grant first or go straight for it, at its own time. */
const consumer = fc.record({
  looksFirst: fc.boolean(),
  /** Milliseconds after the approval was created: before, at and after the end of the grant. */
  offsetMs: fc.oneof(
    fc.integer({ min: 10_000, max: GRANT_ENDS_MS - 1 }),
    fc.constantFrom(GRANT_ENDS_MS - 1, GRANT_ENDS_MS, GRANT_ENDS_MS + 1),
    fc.integer({ min: GRANT_ENDS_MS, max: 2 * GRANT_ENDS_MS }),
  ),
});

describe("approval store properties", () => {
  it(
    "PROP-19 a grant is used at most once, however the steps of any number of consumers interleave",
    async () => {
      await fc.assert(
        fc.property(
          fc.scheduler(),
          fc.array(consumer, { minLength: 1, maxLength: 12 }),
          fc.boolean(),
          async (scheduler, consumers, expires) => {
            const store = await withGrant();
            const won: number[] = [];

            /** One consumer, every step of it released by the scheduler in an order of its choosing. */
            const run = async (index: number): Promise<void> => {
              const { looksFirst, offsetMs } = consumers[index] ?? {
                looksFirst: false,
                offsetMs: 0,
              };
              const now = new Date(NOW.getTime() + offsetMs);
              await scheduler.schedule(Promise.resolve(), `consumer ${String(index)} starts`);
              if (looksFirst) {
                const grant = await store.findGrant(FINGERPRINT, "alice", now);
                await scheduler.schedule(Promise.resolve(), `consumer ${String(index)} found`);
                if (grant === null) {
                  return;
                }
              }
              if (await store.consumeGrant(ID, instance(index), now)) {
                won.push(index);
              }
            };
            const running = consumers.map((_, index) => run(index));
            // Somebody may record the expiry in the middle of it all.
            const expiring = expires
              ? scheduler
                  .schedule(Promise.resolve(), "expiry recorded")
                  .then(() => store.expireDue(new Date(NOW.getTime() + GRANT_ENDS_MS)))
              : Promise.resolve(0);

            await scheduler.waitFor(Promise.all([...running, expiring]));

            const recorded = await store.getApproval(ID);
            expect(won.length).toBeLessThanOrEqual(1);
            const [winner] = won;
            if (winner === undefined) {
              // Nobody used it: it is still a grant, or it expired, and it was never consumed.
              expect(["approved", "expired"]).toContain(recorded?.status);
              expect(recorded).toMatchObject({ consumedAt: null, consumedByInstance: null });
              // Whoever was in time and nothing stood in the way would have won.
              const inTime = consumers.some(({ offsetMs }) => offsetMs < GRANT_ENDS_MS);
              expect(inTime && recorded?.status === "approved").toBe(false);
            } else {
              const offsetMs = consumers[winner]?.offsetMs ?? Number.NaN;
              // The winner was in time, and it alone is on record.
              expect(offsetMs).toBeLessThan(GRANT_ENDS_MS);
              expect(recorded).toMatchObject({
                status: "consumed",
                consumedAt: new Date(NOW.getTime() + offsetMs),
                consumedByInstance: instance(winner),
              });
            }
            // Used or expired, it lets nobody else through; still a grant, exactly one more.
            const later = new Date(NOW.getTime() + 20_000);
            const still = recorded?.status === "approved";
            expect(await store.consumeGrant(ID, instance(98), later)).toBe(still);
            expect(await store.consumeGrant(ID, instance(99), later)).toBe(false);
            expect(await store.findGrant(FINGERPRINT, "alice", later)).toBeNull();
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
