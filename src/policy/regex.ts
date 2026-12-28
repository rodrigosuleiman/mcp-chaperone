import { RE2JS, RE2JSSyntaxException } from "re2js";

/**
 * Most instructions a pattern may compile to. Matching costs at most the
 * length of the text times this number, so it bounds what the longest text
 * that is ever matched can cost. A pattern without counted repetition
 * (`{n}`, `{n,m}`) stays under it whatever it holds: it compiles to fewer
 * than two instructions per character.
 */
export const MAX_PATTERN_PROGRAM_SIZE = 2000;

/**
 * A pattern that was compiled once and can be matched any number of times.
 * Frozen, and it keeps no trace of the texts it was given: the same text
 * always gets the same answer.
 */
export interface CompiledPattern {
  /**
   * Whether the pattern matches somewhere in `text`. There is no implicit
   * anchor. The time taken is linear in the length of `text`: the engine
   * never backtracks.
   */
  readonly test: (text: string) => boolean;
}

export type PatternCompilation =
  | { readonly ok: true; readonly pattern: CompiledPattern }
  /** `message` is fixed wording: it never repeats any part of the pattern. */
  | { readonly ok: false; readonly message: string };

const FLAG_BITS: Readonly<Record<string, number>> = {
  i: RE2JS.CASE_INSENSITIVE,
  m: RE2JS.MULTILINE,
  s: RE2JS.DOTALL,
};

/**
 * Every way the engine describes a syntax error. Only these texts are passed
 * on, so that whatever else an error may carry never reaches a message.
 */
const SYNTAX_ERRORS: readonly string[] = [
  "invalid character class range",
  "invalid escape sequence",
  "invalid named capture",
  "invalid or unsupported Perl syntax",
  "invalid nested repetition operator",
  "invalid repeat count",
  "missing closing ]",
  "missing closing )",
  "missing argument to repetition operator",
  "trailing backslash at end of expression",
  "duplicate capture group name",
  "unexpected )",
  "expression nests too deeply",
  "expression too large",
];

const INVALID = "is not a valid regular expression";

/**
 * The constructs that only a backtracking engine has. They get a message of
 * their own, because they are what a pattern written for another engine is
 * most likely to hold. `fragment` is the part of the pattern the engine
 * stopped at.
 */
function unsupported(description: string, fragment: string): string | undefined {
  if (
    description === "invalid or unsupported Perl syntax" &&
    (fragment.startsWith("(?=") || fragment.startsWith("(?!"))
  ) {
    return "lookahead is not supported";
  }
  if (
    description === "invalid named capture" &&
    (fragment.startsWith("(?<=") || fragment.startsWith("(?<!"))
  ) {
    return "lookbehind is not supported";
  }
  if (description === "invalid escape sequence" && /^\\[1-9k]/.test(fragment)) {
    return "backreferences are not supported";
  }
  return undefined;
}

function problem(error: unknown): string {
  if (!(error instanceof RE2JSSyntaxException)) {
    return INVALID;
  }
  const description = error.getDescription();
  return (
    unsupported(description, error.input ?? "") ??
    (SYNTAX_ERRORS.includes(description) ? `${INVALID}: ${description}` : INVALID)
  );
}

/** A pattern compiled by the linear-time engine, or why it was refused. */
export type RegexCompilation =
  | { readonly ok: true; readonly regex: RE2JS }
  /** `message` is fixed wording: it never repeats any part of the pattern. */
  | { readonly ok: false; readonly message: string };

/**
 * Compiles a pattern and hands back the engine's own object, for a caller
 * that needs more than a yes or no (where a match starts and ends). The
 * rules are those of {@link compilePattern}.
 */
export function compileRegex(source: string, flags: string): RegexCompilation {
  let bits = 0;
  for (const flag of flags) {
    bits |= FLAG_BITS[flag] ?? 0;
  }
  let regex: RE2JS;
  try {
    regex = RE2JS.compile(source, bits);
  } catch (error) {
    return { ok: false, message: problem(error) };
  }
  if (regex.programSize() > MAX_PATTERN_PROGRAM_SIZE) {
    return {
      ok: false,
      message: `is too complex: it compiles to more than ${String(MAX_PATTERN_PROGRAM_SIZE)} instructions`,
    };
  }
  return { ok: true, regex };
}

/**
 * Compiles a pattern for an engine that matches in time linear in the
 * length of the text, without backtracking. The text a policy matches is
 * chosen by the model, so with a backtracking engine one crafted argument
 * could keep the gateway busy for as long as it liked.
 *
 * The syntax is that of RE2. It has no lookahead, no lookbehind and no
 * backreference: a pattern that uses one is refused, as is one that is
 * malformed or that compiles to more than {@link MAX_PATTERN_PROGRAM_SIZE}
 * instructions. What differs from a JavaScript `RegExp`:
 *
 * - `\s` is `[\t\n\f\r ]` only, `\d` and `\w` are ASCII only, and `\b` is an
 *   ASCII word boundary. A no-break space is not `\s`.
 * - A pattern matches whole code points and Unicode classes such as `\p{L}`
 *   work. With `i`, case is folded by the Unicode simple rules, so `é`
 *   matches `É` and `k` matches the Kelvin sign, but `ß` does not match `SS`.
 * - With `m`, `^` and `$` match at `\n` only, not at `\r`. Without `s`, `.`
 *   matches everything but `\n`.
 *
 * @param source The pattern, as written in the policy.
 * @param flags Any of `i` (ignore case), `m` (`^` and `$` match at every
 * line) and `s` (`.` matches a line feed). Any other letter is ignored.
 */
export function compilePattern(source: string, flags: string): PatternCompilation {
  const compiled = compileRegex(source, flags);
  if (!compiled.ok) {
    return compiled;
  }
  const { regex } = compiled;
  return { ok: true, pattern: Object.freeze({ test: (text: string) => regex.test(text) }) };
}
