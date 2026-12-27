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
 * Most combining marks in a row that a name is folded with. Unicode
 * normalization sorts every run of marks, in time that grows with the square
 * of the length of the run, and the names folded here are chosen by the
 * client. The policy's `nfkc` normalizer has the same bound, for the same
 * reason.
 */
export const MAX_FOLDED_COMBINING_SEQUENCE = 30;

/**
 * A run of more than {@link MAX_FOLDED_COMBINING_SEQUENCE} characters that
 * are, or decompose into, combining marks only: the marks themselves and the
 * two halfwidth katakana sound marks. One class repeated a fixed number of
 * times: there is nothing for the expression to backtrack into.
 */
const LONG_COMBINING_SEQUENCE = new RegExp(
  `[\\p{M}\\uFF9E\\uFF9F]{${String(MAX_FOLDED_COMBINING_SEQUENCE + 1)}}`,
  "u",
);

/**
 * Reduces a method name or a member name to the form used for comparison:
 * compatibility normalization (full-width and other styled letters become
 * plain ones), lower case, and no invisible characters anywhere in the name.
 *
 * Returns `undefined` for a name with more combining marks in a row than
 * {@link MAX_FOLDED_COMBINING_SEQUENCE}: it is not normalized at all, and
 * whoever asked must treat it as a name that cannot be trusted.
 */
function fold(name: string): string | undefined {
  if (LONG_COMBINING_SEQUENCE.test(name)) {
    return undefined;
  }
  // Lower-casing can produce characters that normalize further, hence the second pass.
  return name.normalize("NFKC").toLowerCase().normalize("NFKC").replace(INVISIBLE, "");
}

/**
 * Tells whether `key` reads as one of `names` without being exactly one of
 * them: `Name`, `NAME` or `name` with a zero-width space in it, for `name`.
 *
 * A server whose JSON parser matches member names loosely (Go's
 * `encoding/json` ignores case) would read such a member as the real one. The
 * names in `names` must be in the folded form: lower case, plain letters. A
 * key with more than {@link MAX_FOLDED_COMBINING_SEQUENCE} combining marks in
 * a row is flagged without being compared.
 */
export function isLookalikeKey(key: string, names: readonly string[]): boolean {
  if (names.includes(key)) {
    return false;
  }
  const folded = fold(key);
  // A key that cannot be folded safely is not compared: it is taken for a look-alike.
  return folded === undefined || names.includes(folded);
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
 *
 * A name with more than {@link MAX_FOLDED_COMBINING_SEQUENCE} combining marks
 * in a row is reported as a look-alike without being normalized: no method
 * has such a name, and normalizing one could take very long.
 */
export function matchToolsCall(method: string): ToolsCallMatch {
  if (method === TOOLS_CALL) {
    return "exact";
  }
  const folded = fold(method);
  // A name that cannot be folded safely is not compared: it is taken for a disguise.
  return folded === undefined || folded === TOOLS_CALL ? "lookalike" : "none";
}
