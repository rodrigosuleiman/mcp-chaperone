import { RE2JS } from "re2js";

import { compileRegex } from "../policy/regex.js";

/** What is written in place of a value, or of a part of a string, that must not be recorded. */
export const REDACTED = "[REDACTED]";

/** Most patterns `redactKeys` may hold, and most `redactValues` may hold. */
export const MAX_REDACTION_PATTERNS = 100;

/** Longest pattern accepted, in UTF-16 code units. */
export const MAX_REDACTION_PATTERN_LENGTH = 1000;

/**
 * The key patterns that are always applied. Each is searched for anywhere in
 * the name of a key, ignoring case: `db_password` and `X-Api-Key` are
 * sensitive, and so are `passenger` and `max_tokens`. Recording too little
 * is the side to err on.
 */
export const BUILT_IN_KEY_PATTERNS: readonly string[] = Object.freeze([
  "pass(word|wd)?",
  "secret",
  "token",
  "api[_-]?key",
  "authorization",
  "cookie",
  "credential",
  "private[_-]?key",
  "session[_-]?id",
]);

/**
 * What is looked for inside every string when `redactValues` is `default`.
 * `group` says which part of a match is replaced: 0 is all of it.
 */
const BUILT_IN_VALUE_PATTERNS: readonly { readonly source: string; readonly group: number }[] = [
  // A private key in PEM form, from its header to its footer, or to the end
  // of the string when the footer is missing.
  {
    source:
      "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----" + "(?s:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)",
    group: 0,
  },
  // A JSON Web Token: three parts, or the five of an encrypted one. The
  // last part may be empty (an unsigned token).
  { source: "eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]*){1,3}", group: 0 },
  // `Bearer <token>`, with the word in any case.
  { source: "(?i:bearer\\s+)+[A-Za-z0-9._~+/=-]+", group: 0 },
  // An AWS access key id, long-term or temporary.
  { source: "(?:AKIA|ASIA)[A-Z0-9]{16}", group: 0 },
  // The password of a URL: `://user:password@`. Only the password goes.
  { source: "://[^\\s/:@]*:([^\\s/@]+)@", group: 1 },
];

/** A compiled pattern and the part of each match that it replaces. */
export interface ValueRule {
  readonly regex: RE2JS;
  readonly group: number;
}

/** One thing wrong with the options a redactor was asked for. */
export interface RedactorProblem {
  readonly option: "maxArgBytes" | "redactKeys" | "redactValues";
  /** Which pattern of the list, when the problem is in one. */
  readonly index?: number;
  /** Fixed wording: it never repeats any part of a pattern. */
  readonly message: string;
}

function compile(
  source: string,
  flags: string,
  option: "redactKeys" | "redactValues",
  index: number,
  problems: RedactorProblem[],
): RE2JS | undefined {
  if (source.length > MAX_REDACTION_PATTERN_LENGTH) {
    problems.push({
      option,
      index,
      message: `is longer than ${String(MAX_REDACTION_PATTERN_LENGTH)} characters`,
    });
    return undefined;
  }
  const compiled = compileRegex(source, flags);
  if (!compiled.ok) {
    problems.push({ option, index, message: compiled.message });
    return undefined;
  }
  if (compiled.regex.test("")) {
    // As a key pattern it would hide every value; as a value pattern it has
    // nothing to replace.
    problems.push({ option, index, message: "matches the empty text" });
    return undefined;
  }
  return compiled.regex;
}

/** A built-in pattern: a constant, so it is compiled without the checks made on a given one. */
function builtIn(source: string, flags = 0): RE2JS {
  return RE2JS.compile(source, flags);
}

function tooMany(
  option: "redactKeys" | "redactValues",
  patterns: readonly string[],
  problems: RedactorProblem[],
): boolean {
  if (patterns.length > MAX_REDACTION_PATTERNS) {
    problems.push({
      option,
      message: `has more than ${String(MAX_REDACTION_PATTERNS)} patterns`,
    });
    return true;
  }
  return false;
}

/** The built-in key patterns followed by the extra ones, all ignoring case. */
export function compileKeyPatterns(
  extra: readonly string[],
  problems: RedactorProblem[],
): readonly RE2JS[] {
  const compiled = [builtIn(`(?:${BUILT_IN_KEY_PATTERNS.join("|")})`, RE2JS.CASE_INSENSITIVE)];
  if (tooMany("redactKeys", extra, problems)) {
    return compiled;
  }
  extra.forEach((source, index) => {
    const regex = compile(source, "i", "redactKeys", index, problems);
    if (regex !== undefined) {
      compiled.push(regex);
    }
  });
  return compiled;
}

/**
 * The rules applied inside strings: the built-in ones for `default`, none
 * for `off`, and for a list its patterns only, each replacing all of what it
 * matches.
 */
export function compileValueRules(
  choice: "default" | "off" | readonly string[],
  problems: RedactorProblem[],
): readonly ValueRule[] {
  if (choice === "off") {
    return [];
  }
  if (choice === "default") {
    return BUILT_IN_VALUE_PATTERNS.map(({ source, group }) => ({
      regex: builtIn(source),
      group,
    }));
  }
  const rules: ValueRule[] = [];
  if (tooMany("redactValues", choice, problems)) {
    return rules;
  }
  choice.forEach((source, index) => {
    const regex = compile(source, "", "redactValues", index, problems);
    if (regex !== undefined) {
      rules.push({ regex, group: 0 });
    }
  });
  return rules;
}

/**
 * `text` with every match of the rule replaced by {@link REDACTED}, or
 * `text` itself when nothing matches.
 */
export function applyValueRule(text: string, rule: ValueRule): string {
  const matcher = rule.regex.matcher(text);
  let result = "";
  let copied = 0;
  while (matcher.find()) {
    const start = matcher.start(rule.group);
    const end = matcher.end(rule.group);
    if (end === start) {
      // Nothing to hide in an empty match (a custom pattern such as `\b`).
      continue;
    }
    result += text.slice(copied, start) + REDACTED;
    copied = end;
  }
  return result === "" ? text : result + text.slice(copied);
}
