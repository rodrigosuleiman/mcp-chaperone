import type { Condition, Leaf, Operator, Policy, Rule } from "./schema.js";

/**
 * What a warning is about.
 *
 * - `unreachable_rule`: earlier rules without `when` already decide every
 *   tool the rule names, so it never decides a call.
 * - `allow_without_condition`: an `allow` rule without `when` allows every
 *   call of its tools, whatever the arguments.
 * - `allow_any_tool`: an `allow` rule whose `tool` matches every name.
 * - `unanchored_match`: in an `allow` rule, a pattern that has to be found
 *   may be found anywhere in the text.
 * - `no_normalizer`: in an `allow` rule, a test looks into a string exactly
 *   as it was sent.
 * - `negated_without_exists`: a negated operator is false when the argument
 *   is missing, false is the side on which the rule lets the call go on, and
 *   nothing in the rule tests whether the argument is there.
 * - `url_decode_fails_open`: an invalid percent-encoding makes the test
 *   false, and false is the side on which the rule lets the call go on.
 *
 * "The side on which the rule lets the call go on": a false test keeps a
 * `deny` or `require_approval` rule from matching, so the call moves on to
 * the rules after it; under an odd number of `not`, a false test is what
 * makes an `allow` rule match. A false test in an `allow` rule that is not
 * under `not` only keeps the call from being allowed, and is not reported.
 * - `unreachable_check_skipped`: the policy names too many tool patterns for
 *   the first check to be made.
 */
export type LintCode =
  | "unreachable_rule"
  | "allow_without_condition"
  | "allow_any_tool"
  | "unanchored_match"
  | "no_normalizer"
  | "negated_without_exists"
  | "url_decode_fails_open"
  | "unreachable_check_skipped";

/** Something in a policy that is valid but probably not what was meant. Frozen. */
export interface LintWarning {
  readonly code: LintCode;
  /** The rule the warning is about. */
  readonly ruleId: string;
  /** 1-based line of that rule in the policy file. */
  readonly line: number;
  /** The path of the test the warning is about, as written in the policy, when it is about one. */
  readonly arg: string | undefined;
  /** Fixed wording, except for rule ids and line numbers. It never repeats `arg`. */
  readonly message: string;
}

/**
 * Most steps {@link lintPolicy} spends comparing tool patterns with each
 * other. Comparing a pattern with a glob takes up to the product of their
 * lengths (with a plain name, the length of the name), and a policy file may
 * hold very many very long ones.
 */
export const MAX_LINT_GLOB_STEPS = 50_000_000;

/** Most earlier rules a warning names. */
const MAX_NAMED_RULES = 3;

const NEGATED: readonly Operator[] = ["not_equals", "not_in", "not_matches", "not_contains"];

/** Whether a tool pattern has a wildcard, or is a plain name. */
function isGlob(pattern: string): boolean {
  return pattern.includes("*") || pattern.includes("?");
}

/** The parts of a glob, with every run of wildcards in one form: its `?` first, then one `*`. */
function tokens(glob: string): string[] {
  const result: string[] = [];
  let single = 0;
  let star = false;
  const flush = (): void => {
    for (; single > 0; single -= 1) {
      result.push("?");
    }
    if (star) {
      result.push("*");
      star = false;
    }
  };
  for (const character of Array.from(glob)) {
    if (character === "?") {
      single += 1;
    } else if (character === "*") {
      star = true;
    } else {
      flush();
      result.push(character);
    }
  }
  flush();
  return result;
}

/**
 * Whether every tool name that `narrow` matches is matched by `wide` too.
 *
 * `true` is always right. `false` may be wrong: the two globs are compared
 * part by part, a wildcard of the narrower one is only ever taken by a
 * wildcard of the wider one, and so `?*` is not seen to cover `*a*`. A missed
 * warning is the price; a wrong one is never given.
 *
 * Takes at most the product of the lengths of the two globs.
 */
export function globCovers(wide: string, narrow: string): boolean {
  if (!isGlob(wide)) {
    // A plain name covers itself and nothing else.
    return wide === narrow;
  }
  const pattern = tokens(wide);
  const text = tokens(narrow);
  let p = 0;
  let t = 0;
  let star = -1;
  let resume = 0;
  while (t < text.length) {
    const wanted = pattern[p];
    const found = text[t];
    if (wanted === "*") {
      star = p;
      resume = t;
      p += 1;
    } else if (wanted !== undefined && found !== "*" && (wanted === "?" || wanted === found)) {
      p += 1;
      t += 1;
    } else if (star >= 0) {
      // Let the last star of the wider glob take one more part and try again from there.
      resume += 1;
      p = star + 1;
      t = resume;
    } else {
      return false;
    }
  }
  while (pattern[p] === "*") {
    p += 1;
  }
  return p === pattern.length;
}

/** Whether a glob matches every tool name: it is made of `*` only. */
function matchesEveryName(glob: string): boolean {
  return /^\*+$/.test(glob);
}

/** One top-level alternative of a pattern, and what kind of thing it ends with. */
interface Alternative {
  readonly text: string;
  /** `escape`: a backslash and one character. `quote`: text between `\Q` and `\E`. */
  readonly last: "plain" | "escape" | "quote";
}

/** The alternatives of a pattern at its top level: outside every group and character class. */
function alternatives(pattern: string): Alternative[] {
  const result: Alternative[] = [];
  let start = 0;
  let depth = 0;
  let inClass = false;
  // What the alternative being read ends with so far. An empty one ends with nothing special.
  let last: Alternative["last"] = "plain";
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index];
    if (character === "\\") {
      // `\Q` quotes everything up to `\E`, or up to the end; any other escape is two characters.
      const quoted = pattern[index + 1] === "Q" && !inClass;
      const end = quoted ? pattern.indexOf("\\E", index + 2) : index;
      index = end === -1 ? pattern.length : end + 1;
      last = quoted ? "quote" : "escape";
    } else if (character === "|" && depth === 0 && !inClass) {
      result.push({ text: pattern.slice(start, index), last });
      start = index + 1;
      last = "plain";
    } else {
      last = "plain";
      if (inClass) {
        inClass = character !== "]";
      } else if (character === "[") {
        inClass = true;
        // A `]` right after `[` or `[^` is a member of the class, not its end.
        if (pattern[index + 1] === "^") {
          index += 1;
        }
        if (pattern[index + 1] === "]") {
          index += 1;
        }
      } else if (character === "(") {
        depth += 1;
      } else if (character === ")") {
        depth -= 1;
      }
    }
  }
  result.push({ text: pattern.slice(start), last });
  return result;
}

/**
 * Whether a pattern is tied to the start or to the end of the whole text:
 * each of its top-level alternatives begins with `^` or `\A`, or ends with
 * `$` or `\z`. With the `m` flag, `^` and `$` match at every line and tie the
 * pattern to nothing, so only `\A` and `\z` count.
 *
 * Reads the pattern as text, without compiling it: an anchor inside a group
 * (`(^a|^b)`) is not seen, and such a pattern is reported as unanchored.
 */
export function isAnchored(pattern: string, flags: string): boolean {
  const multiline = flags.includes("m");
  return alternatives(pattern).every(
    ({ text, last }) =>
      text.startsWith("\\A") ||
      (last === "escape" && text.endsWith("\\z")) ||
      (!multiline && (text.startsWith("^") || (last === "plain" && text.endsWith("$")))),
  );
}

/** A test of a rule, and whether it sits under an odd number of `not`. */
interface PlacedLeaf {
  readonly leaf: Leaf;
  readonly negated: boolean;
}

/** Every test of a condition, in file order. Uses no stack, however deep the condition is. */
function leavesOf(when: Condition | undefined): PlacedLeaf[] {
  const result: PlacedLeaf[] = [];
  const pending: { condition: Condition; negated: boolean }[] =
    when === undefined ? [] : [{ condition: when, negated: false }];
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { condition, negated } = next;
    if (condition.kind === "leaf") {
      result.push({ leaf: condition, negated });
    } else if (condition.kind === "not") {
      pending.push({ condition: condition.condition, negated: !negated });
    } else {
      // Pushed last first, so that they come off the stack in file order.
      for (const child of [...condition.conditions].reverse()) {
        pending.push({ condition: child, negated });
      }
    }
  }
  return result;
}

const STRING_OPERATORS: readonly Operator[] = [
  "matches",
  "not_matches",
  "starts_with",
  "ends_with",
];

/** Whether the test looks inside a string, where how the string is written matters. */
function looksIntoString(leaf: Leaf): boolean {
  const { test } = leaf;
  return (
    STRING_OPERATORS.includes(test.operator) ||
    ((test.operator === "contains" || test.operator === "not_contains") &&
      typeof test.value === "string")
  );
}

/** Whether, where the test sits, the pattern has to be found for the rule to match. */
function mustBeFound(placed: PlacedLeaf): boolean {
  const { operator } = placed.leaf.test;
  return (
    (operator === "matches" && !placed.negated) || (operator === "not_matches" && placed.negated)
  );
}

class Linter {
  readonly warnings: LintWarning[] = [];
  /** The tool patterns of the rules without `when` seen so far, each with its rule. */
  readonly #unconditional: { readonly glob: string; readonly rule: Rule }[] = [];
  #steps = 0;
  #skipped = false;
  /** What the rule being looked at was already warned about. */
  #given = new Set<string>();

  #warn(rule: Rule, code: LintCode, message: string, arg?: string): void {
    // A code never holds a space, so the key is unambiguous whatever the path is.
    const key = arg === undefined ? code : `${code} ${arg}`;
    if (!this.#given.has(key)) {
      this.#given.add(key);
      this.warnings.push(Object.freeze({ code, ruleId: rule.id, line: rule.line, arg, message }));
    }
  }

  /**
   * The earliest rule without `when` that covers `glob`, `undefined` when
   * there is none, or `"skipped"` when looking any further would cost too much.
   */
  #coveredBy(glob: string): Rule | "skipped" | undefined {
    for (const earlier of this.#unconditional) {
      this.#steps += (isGlob(earlier.glob) ? earlier.glob.length + 1 : 1) * (glob.length + 1);
      if (this.#steps > MAX_LINT_GLOB_STEPS) {
        return "skipped";
      }
      if (globCovers(earlier.glob, glob)) {
        return earlier.rule;
      }
    }
    return undefined;
  }

  #unreachable(rule: Rule): void {
    if (this.#skipped) {
      return;
    }
    const covering = new Set<Rule>();
    for (const glob of rule.tools) {
      const earlier = this.#coveredBy(glob);
      if (earlier === "skipped") {
        this.#skipped = true;
        this.#warn(
          rule,
          "unreachable_check_skipped",
          "the policy names too many tool patterns to compare: from this rule on, " +
            "rules that can never decide a call are not reported",
        );
        return;
      }
      if (earlier === undefined) {
        return;
      }
      covering.add(earlier);
    }
    const named = [...covering]
      .slice(0, MAX_NAMED_RULES)
      .map((earlier) => `${earlier.id} on line ${String(earlier.line)}`)
      .join(", ");
    const more = covering.size > MAX_NAMED_RULES ? " and others" : "";
    this.#warn(
      rule,
      "unreachable_rule",
      "never decides a call: every tool it names is already decided by " +
        `a rule without \`when\` that comes first (${named}${more})`,
    );
  }

  rule(rule: Rule): void {
    this.#given = new Set();
    this.#unreachable(rule);
    const allows = rule.action === "allow";
    if (allows && rule.when === undefined) {
      this.#warn(
        rule,
        "allow_without_condition",
        "allows every call of its tools, whatever the arguments: it has no `when`",
      );
    }
    if (allows && rule.tools.some(matchesEveryName)) {
      this.#warn(rule, "allow_any_tool", "allows calls of any tool: its `tool` matches every name");
    }

    const leaves = leavesOf(rule.when);
    const tested = new Set(
      leaves
        .filter(({ leaf }) => leaf.test.operator === "exists")
        .map(({ leaf }) => JSON.stringify(leaf.path)),
    );
    for (const placed of leaves) {
      const { leaf } = placed;
      const { test } = leaf;
      if (allows && mustBeFound(placed) && "flags" in test && !isAnchored(test.value, test.flags)) {
        this.#warn(
          rule,
          "unanchored_match",
          "the pattern of an `allow` rule is not anchored (`^`, `$`; `\\A`, `\\z` with the " +
            "`m` flag): it matches when the text merely contains it",
          leaf.arg,
        );
      }
      if (allows && looksIntoString(leaf) && leaf.normalize.length === 0) {
        this.#warn(
          rule,
          "no_normalizer",
          "an `allow` rule tests a string without `normalize`: " +
            "the text is compared exactly as it was sent",
          leaf.arg,
        );
      }
      // False is the side on which a call escapes a rule that restricts, and
      // under `not` the side on which it gets through a rule that allows.
      const falseLetsThrough = allows === placed.negated;
      const then = allows
        ? "under `not` that lets the rule allow the call"
        : "the call then goes on to the rules after this one";
      if (
        falseLetsThrough &&
        NEGATED.includes(test.operator) &&
        !tested.has(JSON.stringify(leaf.path))
      ) {
        this.#warn(
          rule,
          "negated_without_exists",
          `\`${test.operator}\` is false when the argument is missing or has another type, ` +
            `and ${then}: no \`exists\` test in the rule covers that case`,
          leaf.arg,
        );
      }
      if (falseLetsThrough && leaf.normalize.includes("url_decode")) {
        this.#warn(
          rule,
          "url_decode_fails_open",
          `\`url_decode\` makes the test false for an invalid percent-encoding, and ${then}`,
          leaf.arg,
        );
      }
    }

    if (rule.when === undefined) {
      for (const glob of rule.tools) {
        this.#unconditional.push({ glob, rule });
      }
    }
  }
}

/**
 * Looks for what a valid policy probably did not mean. See {@link LintCode}
 * for what is reported. Warnings never stop a policy from being loaded or
 * used, and a policy without warnings is not thereby a safe one.
 *
 * Pure: the same policy gives the same warnings, in file order, and the
 * policy is not changed. A rule gets each kind of warning at most once per
 * argument path.
 */
export function lintPolicy(policy: Policy): readonly LintWarning[] {
  const linter = new Linter();
  for (const rule of policy.rules) {
    linter.rule(rule);
  }
  return Object.freeze(linter.warnings);
}
