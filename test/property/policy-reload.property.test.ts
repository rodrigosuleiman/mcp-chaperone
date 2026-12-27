import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { ConfigError } from "../../src/config/index.js";
import { createPolicyHolder, watchPolicyFile } from "../../src/policy/index.js";
import type { Policy, PolicyReload } from "../../src/policy/index.js";
import { policyOf } from "../fixtures/enforcement.js";

/** Four valid policies that differ in bytes, and so in hash. */
const POLICIES = (["a", "b", "c", "d"] as const).map((tool) =>
  policyOf(
    `version: 1\ndefault: deny\nrules:\n  - id: only\n    tool: ${tool}\n    action: allow\n`,
  ),
);

type Attempt =
  | { readonly kind: "valid"; readonly index: number }
  | { readonly kind: "invalid" }
  | { readonly kind: "failure" };

const attempt: fc.Arbitrary<Attempt> = fc.oneof(
  fc.record({ kind: fc.constant("valid" as const), index: fc.nat({ max: POLICIES.length - 1 }) }),
  fc.constant({ kind: "invalid" as const }),
  fc.constant({ kind: "failure" as const }),
);

function policyAt(index: number): Policy {
  const policy = POLICIES[index];
  if (policy === undefined) {
    throw new Error("no such policy");
  }
  return policy;
}

function loaderOf(step: Attempt): () => Policy {
  return () => {
    if (step.kind === "valid") {
      return policyAt(step.index);
    }
    if (step.kind === "invalid") {
      throw new ConfigError("policy.yaml", [{ message: "policy file is empty" }]);
    }
    throw new Error("unexpected");
  };
}

describe("policy reloading: properties", () => {
  it("the policy in force is always the last valid one that was offered, whatever came after it", async () => {
    await fc.assert(
      fc.property(fc.array(attempt, { maxLength: 40 }), (attempts) => {
        const initial = policyAt(0);
        const holder = createPolicyHolder(initial);
        let expected = initial;
        for (const step of attempts) {
          const before = holder.current();
          const reload = holder.reload(loaderOf(step));
          if (step.kind === "valid") {
            const offered = policyAt(step.index);
            expect(reload.outcome).toBe(offered.hash === before.hash ? "unchanged" : "accepted");
            expected = offered;
          } else {
            expect(reload).toMatchObject({ outcome: "rejected", hash: before.hash });
            // A rejected candidate leaves the very same object in force.
            expect(holder.current()).toBe(before);
          }
          expect(holder.current().hash).toBe(expected.hash);
          expect(reload.hash).toBe(expected.hash);
        }
      }),
      { numRuns: 1000 },
    );
  });

  it("however changes and timers interleave, the file is read at most once per timer that fires, and never more than two timers are due", async () => {
    type Step = "change" | "quiet" | "deadline";
    await fc.assert(
      fc.property(
        fc.array(fc.constantFrom<Step>("change", "change", "change", "quiet", "deadline"), {
          maxLength: 200,
        }),
        (steps) => {
          interface Timer {
            readonly callback: () => void;
            readonly delayMs: number;
            done: boolean;
          }
          const timers: Timer[] = [];
          let change: () => void = () => undefined;
          let checks = 0;
          const reported: PolicyReload[] = [];
          const watch = watchPolicyFile({
            path: "/etc/chaperone/policy.yaml",
            check: () => {
              checks += 1;
              return { outcome: "unchanged", hash: "0".repeat(64) };
            },
            onReload: (reload) => {
              reported.push(reload);
            },
            onWatchFailed: () => undefined,
            debounceMs: 1,
            maxDelayMs: 2,
            watchDirectory: (_directory, onChange) => {
              change = onChange;
              return { close: () => undefined };
            },
            timers: {
              set: (callback, delayMs) => {
                const timer: Timer = { callback, delayMs, done: false };
                timers.push(timer);
                return timer;
              },
              clear: (timer) => {
                if (timer !== undefined) {
                  (timer as Timer).done = true;
                }
              },
            },
          });
          const due = (): Timer[] => timers.filter((timer) => !timer.done);
          let fired = 0;
          let unread = true; // Watching starts with one read owed.
          for (const step of steps) {
            if (step === "change") {
              change();
              unread = true;
            } else {
              const timer = due().find(
                (candidate) => candidate.delayMs === (step === "quiet" ? 1 : 2),
              );
              if (timer !== undefined) {
                timer.done = true;
                timer.callback();
                fired += 1;
                unread = false;
              }
            }
            expect(due().length).toBeLessThanOrEqual(2);
            // A change that has not been read yet always has both timers running for it.
            expect(due().length).toBe(unread ? 2 : 0);
            expect(checks).toBe(fired);
          }
          expect(reported).toHaveLength(checks);
          watch.close();
          expect(due()).toEqual([]);
        },
      ),
      { numRuns: 1000 },
    );
  });
});
