import { describe, expect, it } from "vitest";

import {
  evaluate,
  globCovers,
  isAnchored,
  lintPolicy,
  MAX_LINT_GLOB_STEPS,
  parsePolicy,
} from "../../../src/policy/index.js";
import type { Condition, LintCode, LintWarning, Policy } from "../../../src/policy/index.js";

const HEADER = ["version: 1", "default: deny"];

/** A policy whose rules are the given blocks of lines, each indented under `rules:`. */
function rules(...blocks: string[][]): Policy {
  const lines = blocks.flatMap((block) =>
    block.map((line, index) => (index === 0 ? `  - ${line}` : `    ${line}`)),
  );
  const text = [...HEADER, lines.length === 0 ? "rules: []" : "rules:", ...lines, ""].join("\n");
  return parsePolicy(new TextEncoder().encode(text), "/policy.yaml");
}

/** A policy with one rule `r` for the tool `t`, with the given action and `when`. */
function when(action: string, ...lines: string[]): Policy {
  return rules([
    "id: r",
    "tool: t",
    `action: ${action}`,
    "when:",
    ...lines.map((line) => `  ${line}`),
  ]);
}

/** The codes of the warnings about a policy, as `rule:code`, in order. */
function codes(policy: Policy): string[] {
  return lintPolicy(policy).map((warning) => `${warning.ruleId}:${warning.code}`);
}

/** The codes of the warnings about the rule `r` of a policy made with {@link when}. */
function about(policy: Policy): LintCode[] {
  return lintPolicy(policy).map((warning) => warning.code);
}

const DENY_T = ["id: deny-t", "tool: t", "action: deny"];
/** A narrow `allow` rule that draws no warning. */
const CLEAN_WHEN = ["when: {arg: sql, normalize: [trim], matches: '^select$'}"];

describe("lintPolicy: rules that never decide", () => {
  it("LN-01 reports a rule that comes after a rule without `when` for the same tool", () => {
    const policy = rules(DENY_T, ["id: late", "tool: t", "action: allow", ...CLEAN_WHEN]);
    expect(lintPolicy(policy)).toEqual([
      {
        code: "unreachable_rule",
        ruleId: "late",
        line: 7,
        arg: undefined,
        message:
          "never decides a call: every tool it names is already decided by " +
          "a rule without `when` that comes first (deny-t on line 4)",
      },
    ]);
    // What the warning says is what the evaluator does.
    expect(evaluate(policy, { tool: "t", arguments: { sql: "select" } }).ruleId).toBe("deny-t");
  });

  it.each([
    ["a glob that matches every name", '"*"', "anything"],
    ["a glob over a name", "read_*", "read_file"],
    ["a glob over a narrower glob", "read_*", "read_f*"],
    ["one of the names of a list", "[write_file, read_file]", "read_file"],
    ["a glob over every name of a list", "read_*", "[read_file, read_dir]"],
  ])("LN-01 reports a rule covered by %s", (_label, earlier, later) => {
    const policy = rules(
      ["id: first", `tool: ${earlier}`, "action: deny"],
      ["id: late", `tool: ${later}`, "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(codes(policy)).toEqual(["late:unreachable_rule"]);
  });

  it("LN-01 reports a rule whose tools are covered by several earlier rules, and names them", () => {
    const policy = rules(
      ["id: one", "tool: a", "action: deny"],
      ["id: two", "tool: b", "action: deny"],
      ["id: late", "tool: [a, b]", "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(lintPolicy(policy).map((warning) => warning.message)).toEqual([
      "never decides a call: every tool it names is already decided by " +
        "a rule without `when` that comes first (one on line 4, two on line 7)",
    ]);
  });

  it("names at most three earlier rules", () => {
    const names = ["a", "b", "c", "d"];
    const policy = rules(
      ...names.map((name) => [`id: only-${name}`, `tool: ${name}`, "action: deny"]),
      ["id: late", "tool: [a, b, c, d]", "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(lintPolicy(policy).at(-1)?.message).toContain(
      "(only-a on line 4, only-b on line 7, only-c on line 10 and others)",
    );
  });

  it("names three earlier rules in full", () => {
    const policy = rules(
      ...["a", "b", "c"].map((name) => [`id: only-${name}`, `tool: ${name}`, "action: deny"]),
      ["id: late", "tool: [a, b, c, a]", "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(lintPolicy(policy).at(-1)?.message).toContain(
      "(only-a on line 4, only-b on line 7, only-c on line 10)",
    );
  });

  it("names the earliest rule that covers a tool", () => {
    const policy = rules(
      ["id: one", "tool: t", "action: deny"],
      ["id: two", 'tool: "*"', "action: deny"],
      ["id: late", "tool: t", "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(codes(policy)).toEqual(["late:unreachable_rule"]);
    expect(lintPolicy(policy).at(-1)?.message).toContain("(one on line 4)");
  });

  it.each([
    ["the earlier rule has a `when`", ["id: first", "tool: t", "action: deny", ...CLEAN_WHEN], "t"],
    ["the earlier rule is about another tool", ["id: first", "tool: u", "action: deny"], "t"],
    ["only some of its tools are covered", ["id: first", "tool: t", "action: deny"], "[t, u]"],
    ["the earlier glob is narrower", ["id: first", "tool: read_f*", "action: deny"], "read_*"],
    ["tool names differ in case", ["id: first", "tool: T", "action: deny"], "t"],
    ["a `?` stands for one character", ["id: first", 'tool: "quer?"', "action: deny"], "que*"],
  ])("LN-01 does not report a rule when %s", (_label, earlier, later) => {
    const policy = rules(earlier, [
      "id: late",
      `tool: ${later}`,
      "action: deny",
      "when: {arg: a, exists: true}",
    ]);
    expect(codes(policy)).toEqual([]);
  });

  it("does not hold a rule without `when` against the rules before it", () => {
    const policy = rules(
      ["id: narrow", "tool: t", "action: allow", ...CLEAN_WHEN],
      ["id: rest", "tool: t", "action: deny"],
    );
    expect(codes(policy)).toEqual([]);
  });

  it("stops comparing tool patterns at the limit, and says from which rule on", () => {
    // Comparing a glob with a pattern counts as the product of their lengths plus one.
    const first = `*${"a".repeat(4998)}`;
    const within = "b".repeat(9999);
    const policy = (later: string): Policy =>
      rules(
        ["id: first", `tool: "${first}"`, "action: deny"],
        ["id: second", `tool: ${later}`, "action: deny"],
        ["id: dead", `tool: "${first}"`, "action: deny", "when: {arg: a, exists: true}"],
        ["id: dead-too", `tool: "${first}"`, "action: deny", "when: {arg: a, exists: true}"],
      );
    expect((first.length + 1) * (within.length + 1)).toBe(MAX_LINT_GLOB_STEPS);
    // Exactly at the limit `second` is still compared; `dead` then costs more.
    expect(codes(policy(within))).toEqual(["dead:unreachable_check_skipped"]);
    expect(codes(policy(`${within}b`))).toEqual(["second:unreachable_check_skipped"]);
    expect(codes(policy("b"))).toEqual([
      "dead:unreachable_rule",
      "dead-too:unreachable_check_skipped",
    ]);
    expect(lintPolicy(policy(within))[0]?.message).toBe(
      "the policy names too many tool patterns to compare: from this rule on, " +
        "rules that can never decide a call are not reported",
    );
  });

  it("compares plain tool names at the cost of their length, however many there are", () => {
    const name = (index: number): string => `tool_${String(index)}_${"x".repeat(1000)}`;
    const policy = rules(
      ...Array.from({ length: 250 }, (_, index) => [
        `id: deny-${String(index)}`,
        `tool: ${name(index)}`,
        "action: deny",
      ]),
      ["id: late", `tool: ${name(249)}`, "action: deny", "when: {arg: a, exists: true}"],
    );
    expect(codes(policy)).toEqual(["late:unreachable_rule"]);
  });

  it("still reports everything else after the comparison of tool patterns stopped", () => {
    const long = `*${"a".repeat(8000)}`;
    const policy = rules(
      ["id: first", `tool: "${long}"`, "action: deny"],
      ["id: second", `tool: "${long}"`, "action: allow"],
    );
    expect(codes(policy)).toEqual([
      "second:unreachable_check_skipped",
      "second:allow_without_condition",
    ]);
  });
});

describe("globCovers", () => {
  it.each([
    ["*", ""],
    ["*", "a"],
    ["*", "*"],
    ["*", "a?b*"],
    ["**", "*"],
    ["a", "a"],
    ["a*", "a"],
    ["a*", "ab"],
    ["a*", "a*"],
    ["a*", "ab*c"],
    ["a*", "a?"],
    ["*a", "ba"],
    ["*a*", "bab"],
    ["*a*", "*a*b*"],
    ["a?", "ab"],
    ["a?", "a?"],
    ["?", "\u{1F600}"],
    ["??*", "?a*"],
    ["?*", "*?"],
    ["*?", "a*"],
    ["a*b*c", "aXbYc"],
    ["a*b*c", "a?b?c"],
    ["*.*", "a.b.c"],
  ])("%j covers %j", (wide, narrow) => {
    expect(globCovers(wide, narrow)).toBe(true);
  });

  it.each([
    ["a", "b"],
    ["a", "A"],
    ["a", "*"],
    ["a", "a*"],
    ["a", "?"],
    ["a?", "a"],
    ["a?", "a*"],
    ["a?", "abc"],
    ["?", "*"],
    ["?", ""],
    ["??", "?"],
    ["a*", "*a"],
    ["a*", "?"],
    ["a*b", "a*"],
    ["*a", "*"],
    ["", "a"],
    ["", "*"],
    ["?", "ab"],
    ["a*b*c", "a*c"],
  ])("%j does not cover %j", (wide, narrow) => {
    expect(globCovers(wide, narrow)).toBe(false);
  });

  it("covers the empty glob with the empty glob and with stars only", () => {
    expect(globCovers("", "")).toBe(true);
    expect(globCovers("***", "")).toBe(true);
  });

  it("may miss a cover when the wildcards line up differently, and never invents one", () => {
    // Every name with an `a` has at least one character, but the comparison does not see it.
    expect(globCovers("?*", "*a*")).toBe(false);
  });

  it("finishes on globs built to make a naive comparison take forever", () => {
    expect(globCovers(`${"*a".repeat(400)}b`, "a".repeat(1000))).toBe(false);
    expect(globCovers("*a".repeat(400), "a".repeat(1000))).toBe(true);
  });
});

describe("lintPolicy: rules that allow too much", () => {
  it("LN-02 reports an `allow` rule without `when`", () => {
    const policy = rules(["id: open", "tool: t", "action: allow"]);
    expect(lintPolicy(policy)).toEqual([
      {
        code: "allow_without_condition",
        ruleId: "open",
        line: 4,
        arg: undefined,
        message: "allows every call of its tools, whatever the arguments: it has no `when`",
      },
    ]);
  });

  it.each(["deny", "require_approval"])(
    "LN-02 says nothing about a %s rule without `when`",
    (action) => {
      expect(codes(rules(["id: r", "tool: t", `action: ${action}`]))).toEqual([]);
    },
  );

  it.each(['"*"', '"**"', '[t, "*"]'])("LN-05 reports `tool: %s` with `allow`", (tool) => {
    const policy = rules(["id: wide", `tool: ${tool}`, "action: allow", ...CLEAN_WHEN]);
    expect(lintPolicy(policy)).toEqual([
      {
        code: "allow_any_tool",
        ruleId: "wide",
        line: 4,
        arg: undefined,
        message: "allows calls of any tool: its `tool` matches every name",
      },
    ]);
  });

  it('LN-02 LN-05 reports both for `tool: "*"` with `allow` and no `when`', () => {
    expect(codes(rules(["id: wide", 'tool: "*"', "action: allow"]))).toEqual([
      "wide:allow_without_condition",
      "wide:allow_any_tool",
    ]);
  });

  it.each(['"?*"', '"t*"', '"*t"', '"?"'])("LN-05 says nothing about `tool: %s`", (tool) => {
    expect(codes(rules(["id: r", `tool: ${tool}`, "action: allow", ...CLEAN_WHEN]))).toEqual([]);
  });

  it.each(["deny", "require_approval"])(
    'LN-05 says nothing about `tool: "*"` with %s',
    (action) => {
      expect(codes(rules(["id: r", 'tool: "*"', `action: ${action}`]))).toEqual([]);
    },
  );
});

describe("lintPolicy: patterns", () => {
  it("LN-03 reports `matches` without an anchor in an `allow` rule", () => {
    const policy = when("allow", "arg: sql", "normalize: [trim]", "matches: select");
    expect(lintPolicy(policy)).toEqual([
      {
        code: "unanchored_match",
        ruleId: "r",
        line: 4,
        arg: "sql",
        message:
          "the pattern of an `allow` rule is not anchored (`^`, `$`; `\\A`, `\\z` with the " +
          "`m` flag): it matches when the text merely contains it",
      },
    ]);
  });

  it.each(["'^select'", "'select$'", "'\\Aselect'", "'select\\z'", "'^a|^b|c$'", "'^(a|b)'"])(
    "LN-03 says nothing about the anchored pattern %s",
    (pattern) => {
      expect(about(when("allow", "arg: sql", "normalize: [trim]", `matches: ${pattern}`))).toEqual(
        [],
      );
    },
  );

  it.each(["'^a|b'", "'a|b$'", "'select\\$'", "'a\\\\\\$'", "'(^a|^b)'", "'[$]'", "'a^'"])(
    "LN-03 reports the pattern %s, which is not anchored in every alternative",
    (pattern) => {
      expect(about(when("allow", "arg: sql", "normalize: [trim]", `matches: ${pattern}`))).toEqual([
        "unanchored_match",
      ]);
    },
  );

  it("LN-03 does not take `^` and `$` for anchors with the `m` flag", () => {
    const leaf = (pattern: string): Policy =>
      when("allow", "arg: sql", "normalize: [trim]", `matches: ${pattern}`, "flags: m");
    expect(about(leaf("'^select$'"))).toEqual(["unanchored_match"]);
    expect(about(leaf("'\\Aselect'"))).toEqual([]);
    expect(about(leaf("'select\\z'"))).toEqual([]);
  });

  it.each(["deny", "require_approval"])("LN-03 says nothing about a %s rule", (action) => {
    expect(about(when(action, "arg: sql", "normalize: [trim]", "matches: drop"))).toEqual([]);
  });

  it("LN-03 looks at whether the pattern has to be found, not at the name of the operator", () => {
    const normalized = ["arg: sql", "normalize: [trim]"];
    // Under `not`, an unanchored pattern refuses more, not less.
    expect(
      about(when("allow", "not:", ...[...normalized, "matches: drop"].map((line) => `  ${line}`))),
    ).toEqual([]);
    // `not` over `not_matches` is true only when the pattern is found.
    expect(
      about(
        when(
          "allow",
          "all:",
          "  - {arg: sql, exists: true}",
          "  - not: {arg: sql, normalize: [trim], not_matches: select}",
        ),
      ),
    ).toEqual(["unanchored_match"]);
    expect(
      about(when("allow", "not:", "  not: {arg: sql, normalize: [trim], matches: select}")),
    ).toEqual(["unanchored_match"]);
  });
});

describe("lintPolicy: normalizers", () => {
  it("LN-04 reports an `allow` rule that tests a string without a normalizer", () => {
    const policy = when("allow", "arg: path", "starts_with: /srv/");
    expect(lintPolicy(policy)).toEqual([
      {
        code: "no_normalizer",
        ruleId: "r",
        line: 4,
        arg: "path",
        message:
          "an `allow` rule tests a string without `normalize`: " +
          "the text is compared exactly as it was sent",
      },
    ]);
  });

  it.each([
    "matches: '^a$'",
    "starts_with: a",
    "ends_with: a",
    "contains: a",
    "normalize: []\n    matches: '^a$'",
  ])("LN-04 reports `%s` without a normalizer", (operator) => {
    expect(about(when("allow", "arg: a", ...operator.split("\n    ")))).toEqual(["no_normalizer"]);
  });

  it("LN-04 reports the negated string operators too, wherever they sit", () => {
    expect(
      about(
        when(
          "allow",
          "all:",
          "  - {arg: a, exists: true}",
          "  - {arg: a, not_contains: x}",
          "  - {arg: b, exists: true}",
          "  - not: {arg: b, not_matches: '^x$'}",
        ),
      ),
    ).toEqual(["no_normalizer", "no_normalizer"]);
  });

  it.each([
    "equals: a",
    "in: [a, b]",
    "contains: 5",
    "not_contains: [a]",
    "max_length: 3",
    "type: string",
    "exists: true",
    "gt: 1",
  ])("LN-04 says nothing about `%s`, which does not look into a string", (operator) => {
    expect(about(when("allow", "arg: a", operator))).toEqual([]);
  });

  it.each(["deny", "require_approval"])("LN-04 says nothing about a %s rule", (action) => {
    expect(about(when(action, "arg: a", "contains: x"))).toEqual([]);
  });

  it("LN-04 says nothing once the test has any normalizer", () => {
    expect(about(when("allow", "arg: a", "normalize: [nfkc]", "contains: x"))).toEqual([]);
  });
});

describe("lintPolicy: tests that are false when the argument is missing", () => {
  it.each([
    ["not_equals", "not_equals: prod"],
    ["not_in", "not_in: [prod]"],
    ["not_matches", "not_matches: '^prod$'"],
    ["not_contains", "not_contains: prod"],
  ])("LN-06 reports `%s` without `exists` in a rule that restricts", (operator, line) => {
    expect(lintPolicy(when("deny", "arg: env", line))).toEqual([
      {
        code: "negated_without_exists",
        ruleId: "r",
        line: 4,
        arg: "env",
        message:
          `\`${operator}\` is false when the argument is missing or has another type, ` +
          "and the call then goes on to the rules after this one: " +
          "no `exists` test in the rule covers that case",
      },
    ]);
    expect(about(when("require_approval", "arg: env", line))).toEqual(["negated_without_exists"]);
  });

  it.each([true, false])(
    "LN-06 says nothing when the rule tests `exists: %s` on the same argument",
    (value) => {
      expect(
        about(
          when(
            "deny",
            "any:",
            `  - {arg: env, exists: ${String(value)}}`,
            "  - {arg: env, not_equals: prod}",
          ),
        ),
      ).toEqual([]);
    },
  );

  it("LN-06 compares argument paths, not how they are written", () => {
    const rule = (path: string): Policy =>
      when("deny", "any:", `  - {arg: '${path}', exists: false}`, "  - {arg: a.b, not_equals: 1}");
    expect(about(rule('a."b"'))).toEqual([]);
    expect(about(rule('"a".b'))).toEqual([]);
    expect(about(rule("a.c"))).toEqual(["negated_without_exists"]);
    expect(about(rule("a"))).toEqual(["negated_without_exists"]);
    expect(about(rule("a.b[0]"))).toEqual(["negated_without_exists"]);
  });

  it("LN-06 says nothing in an `allow` rule, where a false test only keeps the call out", () => {
    expect(about(when("allow", "arg: env", "not_equals: prod"))).toEqual([]);
  });

  it("LN-06 reports a negated operator under `not` in an `allow` rule", () => {
    const policy = when("allow", "not:", "  arg: env", "  not_equals: prod");
    expect(lintPolicy(policy)).toMatchObject([
      {
        code: "negated_without_exists",
        arg: "env",
        message:
          "`not_equals` is false when the argument is missing or has another type, " +
          "and under `not` that lets the rule allow the call: " +
          "no `exists` test in the rule covers that case",
      },
    ]);
    // What the warning says is what the evaluator does.
    expect(evaluate(policy, { tool: "t", arguments: {} }).action).toBe("allow");
  });

  it("LN-06 says nothing under `not` in a rule that restricts", () => {
    expect(about(when("deny", "not:", "  arg: env", "  not_equals: prod"))).toEqual([]);
    expect(about(when("deny", "not:", "  not:", "    arg: env", "    not_equals: prod"))).toEqual([
      "negated_without_exists",
    ]);
  });

  it("reports `url_decode` where an invalid encoding lets the call go on", () => {
    const leaf = ["arg: path", "normalize: [url_decode, path]", "contains: '..'"];
    const policy = when("deny", ...leaf);
    expect(lintPolicy(policy)).toEqual([
      {
        code: "url_decode_fails_open",
        ruleId: "r",
        line: 4,
        arg: "path",
        message:
          "`url_decode` makes the test false for an invalid percent-encoding, " +
          "and the call then goes on to the rules after this one",
      },
    ]);
    // What the warning says is what the evaluator does.
    expect(evaluate(policy, { tool: "t", arguments: { path: "%2e%2e" } }).ruleId).toBe("r");
    expect(evaluate(policy, { tool: "t", arguments: { path: "..%zz" } }).ruleId).toBe(
      "__default__",
    );

    expect(about(when("require_approval", ...leaf))).toEqual(["url_decode_fails_open"]);
    expect(about(when("allow", ...leaf))).toEqual([]);
    const under = ["not:", ...leaf.map((line) => `  ${line}`)];
    expect(about(when("deny", ...under))).toEqual([]);
    expect(lintPolicy(when("allow", ...under))).toMatchObject([
      {
        code: "url_decode_fails_open",
        message:
          "`url_decode` makes the test false for an invalid percent-encoding, " +
          "and under `not` that lets the rule allow the call",
      },
    ]);
  });
});

/** The example policy of the README. */
const EXAMPLE = [
  [
    "id: read-only-sql",
    "tool: query",
    "when:",
    "  all:",
    "    - arg: sql",
    "      normalize: [strip_sql_comments, collapse_whitespace, trim, lower]",
    "      matches: '^select\\s'",
    "    - arg: sql",
    "      normalize: [strip_sql_comments]",
    '      not_contains: ";"',
    "action: allow",
  ],
  [
    "id: writes-need-approval",
    "tool: query",
    "when:",
    "  arg: sql",
    "  normalize: [strip_sql_comments, collapse_whitespace, trim, lower]",
    "  matches: '^(insert|update|delete)\\s'",
    "action: require_approval",
    "approval:",
    "  reason: Data modification requires sign-off.",
  ],
  ["id: no-ddl", "tool: query", "action: deny", "message: Schema changes are not allowed."],
];

describe("lintPolicy: the whole policy", () => {
  it("LN-07 gives no warning for a clean policy", () => {
    expect(lintPolicy(rules(...EXAMPLE))).toEqual([]);
    expect(lintPolicy(rules())).toEqual([]);
  });

  it("LN-08 gives every warning the id and the line of its rule, in file order", () => {
    const policy = rules(
      ["id: open", "tool: a", "action: allow"],
      ["id: loose", "tool: b", "action: allow", "when: {arg: x, matches: y}"],
      ["id: gap", "tool: c", "action: deny", "when: {arg: x, not_equals: 1}"],
      ["id: late", "tool: a", "action: deny", "when: {arg: x, exists: true}"],
    );
    expect(
      lintPolicy(policy).map((warning) => [
        warning.ruleId,
        warning.line,
        warning.code,
        warning.arg,
      ]),
    ).toEqual([
      ["open", 4, "allow_without_condition", undefined],
      ["loose", 7, "unanchored_match", "x"],
      ["loose", 7, "no_normalizer", "x"],
      ["gap", 11, "negated_without_exists", "x"],
      ["late", 15, "unreachable_rule", undefined],
    ]);
    for (const warning of lintPolicy(policy)) {
      expect(policy.rules.find((rule) => rule.id === warning.ruleId)?.line).toBe(warning.line);
    }
  });

  it("LN-09 does not keep a policy with warnings from being loaded and used", () => {
    const policy = rules(
      ["id: open", 'tool: "*"', "action: allow"],
      ["id: late", "tool: t", "action: deny"],
    );
    expect(codes(policy)).toEqual([
      "open:allow_without_condition",
      "open:allow_any_tool",
      "late:unreachable_rule",
    ]);
    expect(evaluate(policy, { tool: "t", arguments: {} })).toMatchObject({
      action: "allow",
      ruleId: "open",
    });
  });

  it("keeps apart warnings whose argument paths differ only by a space", () => {
    const policy = when(
      "deny",
      "any:",
      "  - {arg: '\"a b\"', not_equals: 1}",
      "  - {arg: '\"a  b\"', not_equals: 1}",
    );
    expect(lintPolicy(policy).map((warning) => warning.arg)).toEqual(['"a b"', '"a  b"']);
  });

  it("warns two rules about the same thing, each on its own line", () => {
    const policy = rules(
      ["id: one", "tool: a", "action: allow"],
      ["id: two", "tool: b", "action: allow"],
    );
    expect(codes(policy)).toEqual(["one:allow_without_condition", "two:allow_without_condition"]);
  });

  it("gives a rule each kind of warning once per argument", () => {
    const policy = when(
      "allow",
      "any:",
      "  - {arg: a, matches: x}",
      "  - {arg: a, matches: y}",
      "  - {arg: b, matches: x}",
    );
    expect(lintPolicy(policy).map((warning) => [warning.code, warning.arg])).toEqual([
      ["unanchored_match", "a"],
      ["no_normalizer", "a"],
      ["unanchored_match", "b"],
      ["no_normalizer", "b"],
    ]);
  });

  it("never repeats an argument path in a message", () => {
    const policy = when("deny", "arg: zzmarkerzz", "normalize: [url_decode]", "not_matches: x");
    const warnings = lintPolicy(policy);
    expect(warnings.map((warning) => warning.arg)).toEqual(["zzmarkerzz", "zzmarkerzz"]);
    for (const warning of warnings) {
      expect(warning.message).not.toContain("zzmarkerzz");
    }
  });

  it("gives the same frozen warnings every time and leaves the policy alone", () => {
    const policy = rules(
      ["id: open", 'tool: "*"', "action: allow"],
      ["id: loose", "tool: b", "action: allow", "when: {arg: x, matches: y}"],
    );
    const before = JSON.stringify(policy);
    const first = lintPolicy(policy);
    expect(lintPolicy(policy)).toEqual(first);
    expect(JSON.stringify(policy)).toBe(before);
    expect(Object.isFrozen(first)).toBe(true);
    expect(first.every((warning: LintWarning) => Object.isFrozen(warning))).toBe(true);
  });

  it("reads conditions in file order whatever their nesting", () => {
    const policy = when(
      "deny",
      "all:",
      "  - {arg: a, not_equals: 1}",
      "  - any:",
      "      - {arg: b, not_equals: 1}",
      "      - not: {arg: c, not_equals: 1}",
      "      - not: {not: {arg: d, not_equals: 1}}",
      "  - {arg: e, not_equals: 1}",
    );
    expect(lintPolicy(policy).map((warning) => warning.arg)).toEqual(["a", "b", "d", "e"]);
  });

  it("does not overflow the stack on a condition deeper than any file can hold", () => {
    let condition: Condition = {
      kind: "leaf",
      arg: "a",
      path: [{ kind: "key", key: "a" }],
      normalize: [],
      test: { operator: "not_equals", value: 1 },
    };
    for (let depth = 0; depth < 200_001; depth += 1) {
      condition = { kind: "not", condition };
    }
    const [rule] = rules(["id: r", "tool: t", "action: allow", ...CLEAN_WHEN]).rules;
    if (rule === undefined) {
      throw new Error("expected a rule");
    }
    const policy: Policy = { ...rules(), rules: [{ ...rule, when: condition }] };
    // An odd number of `not` in an `allow` rule.
    expect(about(policy)).toEqual(["negated_without_exists"]);
  });
});

describe("isAnchored", () => {
  it.each([
    ["^a", ""],
    ["a$", ""],
    ["\\Aa", "m"],
    ["a\\z", "ims"],
    ["^a|b$", "i"],
    ["^[|]", ""],
    ["^[]|]", ""],
    ["^[^]|]", ""],
    ["^(a|b)c", ""],
    ["^a\\|b", ""],
    ["^", ""],
    ["a\\\\$", ""],
    ["^a\\Q|\\Eb", ""],
    ["^a\\Q|b", ""],
    ["^a\\Q\\E$", ""],
  ])("%j with flags %j is anchored", (pattern, flags) => {
    expect(isAnchored(pattern, flags)).toBe(true);
  });

  it.each([
    ["a", ""],
    ["", ""],
    ["a|^b", ""],
    ["^a|", ""],
    ["^a", "m"],
    ["a$", "sm"],
    ["a\\$", ""],
    ["a\\\\\\$", ""],
    ["a\\\\z", ""],
    ["(^a)", ""],
    ["^[a]|b", ""],
    ["^(a)|b", ""],
    ["\\^a", ""],
    ["^\\Q[\\E|b", ""],
    ["^\\Q(\\E|b", ""],
    ["a\\Q$", ""],
    ["a\\Q\\E\\$", ""],
    ["^[\\Q]|b", ""],
    ["a\\Q\\z", ""],
    ["a\\Q\\z\\E", ""],
    ["a|\\Q$\\E", ""],
    // Anchored for the engine; the text does not start with the anchor.
    ["\\Q\\E^a", ""],
  ])("%j with flags %j is not anchored", (pattern, flags) => {
    expect(isAnchored(pattern, flags)).toBe(false);
  });
});
