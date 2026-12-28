import { createHash } from "node:crypto";

import { canonicalize, CanonicalizationError } from "./canonical.js";

/** What identifies a tool call: where it goes, which tool, and with what. */
export interface FingerprintInput {
  /** The configured name of the upstream the call is for. */
  readonly upstream: string;
  /** The tool name, exactly as the call gives it. */
  readonly tool: string;
  /**
   * The arguments as they were evaluated, never redacted or normalized.
   * Absent and `null` count as `{}`, which is how the policy reads them.
   */
  readonly arguments?: unknown;
}

/**
 * The fingerprint of a tool call: the SHA-256, in lower-case hexadecimal, of
 * the UTF-8 bytes of the canonical JSON of `{upstream, tool, arguments}`.
 *
 * Two calls have the same fingerprint when they name the same upstream and
 * the same tool and their arguments are the same data, however the client
 * wrote them (key order, escapes, number spelling). Anything else that
 * differs, down to the type of one value or one character of one string,
 * gives another fingerprint.
 *
 * Throws a {@link CanonicalizationError} when `upstream` or `tool` is not a
 * string, when the arguments are neither an object, `null` nor absent (such
 * a call is never evaluated, so it has no fingerprint), or when the
 * arguments have no canonical form.
 */
export function fingerprint(input: FingerprintInput): string {
  const { upstream, tool } = input;
  const evaluated = input.arguments ?? {};
  if (
    typeof upstream !== "string" ||
    typeof tool !== "string" ||
    typeof evaluated !== "object" ||
    Array.isArray(evaluated)
  ) {
    throw new CanonicalizationError("not_json");
  }
  const canonical = canonicalize({ upstream, tool, arguments: evaluated });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}
