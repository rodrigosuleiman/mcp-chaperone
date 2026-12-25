/**
 * Compares what a case expects with what the attack achieved.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import type { Observed } from "../scenarios/types.ts";
import type { AttackCase, Expectation } from "./cases.ts";

/** `error` means the case could not be run to a conclusion. It counts as a failure. */
export type Status = "pass" | "fail" | "error";

export interface CaseResult {
  readonly attack: AttackCase;
  readonly status: Status;
  /** What the attack achieved; `undefined` when the case could not be run. */
  readonly observed: Observed | undefined;
  /** What was checked, or why the case failed. */
  readonly detail: string;
  /** Measurements of this run, for the console only. */
  readonly measurements: string | undefined;
}

/** Whether `observed` is what a case with this expectation wants, and why not when it is not. */
export function judge(
  expected: Expectation,
  observed: Observed,
): { readonly status: "pass" | "fail"; readonly reason: string | undefined } {
  if (expected === "known_gap") {
    return observed === "allowed"
      ? { status: "pass", reason: undefined }
      : {
          status: "fail",
          reason: `the gap is closed (observed ${observed}): reclassify this case`,
        };
  }
  return observed === expected
    ? { status: "pass", reason: undefined }
    : { status: "fail", reason: `expected ${expected}, observed ${observed}` };
}
