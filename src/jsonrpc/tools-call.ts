/** The only method name that starts a tool. */
export const TOOLS_CALL = "tools/call";

/** How a method name relates to `tools/call`. */
export type ToolsCallMatch =
  /** Exactly `tools/call`, byte for byte. */
  | "exact"
  /** Not `tools/call`, but reads as it once case, width, spacing and invisible characters are ignored. */
  | "lookalike"
  /** Some other method. */
  | "none";

/**
 * Characters that change how a method name compares without changing how it
 * reads: whitespace, control characters, format characters (zero-width space
 * and joiners, bidirectional marks, soft hyphen, byte order mark) and the rest
 * of the default-ignorable set (variation selectors, fillers).
 */
const INVISIBLE = /[\p{White_Space}\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/**
 * Reduces a method name or a member name to the form used for comparison:
 * compatibility normalization (full-width and other styled letters become
 * plain ones), lower case, and no invisible characters anywhere in the name.
 */
function fold(name: string): string {
  // Lower-casing can produce characters that normalize further, hence the second pass.
  return name.normalize("NFKC").toLowerCase().normalize("NFKC").replace(INVISIBLE, "");
}

/**
 * Tells whether `key` reads as one of `names` without being exactly one of
 * them: `Name`, `NAME` or `name` with a zero-width space in it, for `name`.
 *
 * A server whose JSON parser matches member names loosely (Go's
 * `encoding/json` ignores case) would read such a member as the real one. The
 * names in `names` must be in the folded form: lower case, plain letters.
 */
export function isLookalikeKey(key: string, names: readonly string[]): boolean {
  return !names.includes(key) && names.includes(fold(key));
}

/**
 * Tells whether a method name is `tools/call`, a disguised spelling of it, or
 * something else.
 *
 * A server that trims, lower-cases or normalizes method names would run a tool
 * for `Tools/Call` or `tools/call\u200b`. Such names are never legitimate, so
 * the caller is expected to refuse them rather than pass them through.
 *
 * This is not a confusables check: letters from other scripts that merely look
 * like Latin ones are not folded, because no normalization a server could
 * reasonably apply turns them into `tools/call`.
 */
export function matchToolsCall(method: string): ToolsCallMatch {
  if (method === TOOLS_CALL) {
    return "exact";
  }
  return fold(method) === TOOLS_CALL ? "lookalike" : "none";
}
