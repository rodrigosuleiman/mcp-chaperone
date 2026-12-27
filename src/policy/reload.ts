import { ConfigError } from "../config/index.js";
import type { Policy } from "./schema.js";

/** Most problems of a rejected policy file that are kept, so that one bad file cannot flood the log. */
export const MAX_REPORTED_PROBLEMS = 20;

/**
 * Longest problem line that is kept, in UTF-16 code units. A line names the
 * key a problem is about, and a key can be as long as the file allows.
 */
export const MAX_PROBLEM_LENGTH = 1_000;

function shortened(line: string): string {
  if (line.length <= MAX_PROBLEM_LENGTH) {
    return line;
  }
  // Never half of a surrogate pair.
  const high = line.charCodeAt(MAX_PROBLEM_LENGTH - 1);
  const end = high >= 0xd800 && high <= 0xdbff ? MAX_PROBLEM_LENGTH - 1 : MAX_PROBLEM_LENGTH;
  return `${line.slice(0, end)}...`;
}

/** What became of one attempt to replace the policy in force. */
export type PolicyReload =
  | {
      /** The new policy is in force. */
      readonly outcome: "accepted";
      readonly previousHash: string;
      readonly hash: string;
    }
  | {
      /** The candidate has the bytes of the policy in force. Nothing changed. */
      readonly outcome: "unchanged";
      readonly hash: string;
    }
  | {
      /** The candidate could not be used. The policy in force stays in force. */
      readonly outcome: "rejected";
      /** Hash of the policy that stays in force. */
      readonly hash: string;
      /**
       * `invalid`: the file could not be read or is not a valid policy.
       * `failure`: loading it failed in a way nobody expected.
       */
      readonly reason: "invalid" | "failure";
      /**
       * The first {@link MAX_REPORTED_PROBLEMS} problems, one line each, as
       * the command line prints them, each cut to {@link MAX_PROBLEM_LENGTH}
       * code units. Empty for `failure`.
       */
      readonly problems: readonly string[];
      /** How many problems there are in all. */
      readonly problemCount: number;
    };

/** The policy in force, and the only way to replace it. */
export interface PolicyHolder {
  /**
   * The policy in force right now. Whoever decides something asks once and
   * decides with what it got: a decision is never made with parts of two
   * policies.
   */
  readonly current: () => Policy;
  /**
   * Replaces the policy in force with what `load` returns. The replacement
   * is all or nothing: when `load` throws, whatever it throws, the policy in
   * force stays exactly as it was.
   *
   * Never throws.
   */
  readonly reload: (load: () => Policy) => PolicyReload;
}

/**
 * Holds the policy in force. Pure: it reads no file and no clock; the
 * candidate comes from the function given to `reload`.
 */
export function createPolicyHolder(initial: Policy): PolicyHolder {
  let policy = initial;
  return {
    current: () => policy,
    reload: (load) => {
      let candidate: Policy;
      try {
        candidate = load();
      } catch (error) {
        if (error instanceof ConfigError) {
          const lines = error.lines();
          return Object.freeze({
            outcome: "rejected",
            hash: policy.hash,
            reason: "invalid",
            problems: Object.freeze(lines.slice(0, MAX_REPORTED_PROBLEMS).map(shortened)),
            problemCount: lines.length,
          });
        }
        return Object.freeze({
          outcome: "rejected",
          hash: policy.hash,
          reason: "failure",
          problems: Object.freeze([]),
          problemCount: 0,
        });
      }
      if (candidate.hash === policy.hash) {
        return Object.freeze({ outcome: "unchanged", hash: policy.hash });
      }
      const previousHash = policy.hash;
      policy = candidate;
      return Object.freeze({ outcome: "accepted", previousHash, hash: candidate.hash });
    },
  };
}
