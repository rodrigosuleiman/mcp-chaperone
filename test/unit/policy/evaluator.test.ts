import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  DEFAULT_RULE_ID,
  ERROR_RULE_ID,
  evaluate,
  explain,
  matchesGlob,
  MAX_COMBINING_SEQUENCE,
  MAX_CONDITION_DEPTH,
  MAX_EVALUATED_TOOL_NAME_LENGTH,
  MAX_NORMALIZED_STRING_LENGTH,
  MAX_RULES,
  MAX_TESTED_STRING_LENGTH,
  MAX_WILDCARD_ELEMENTS,
  parsePolicy,
  RESERVED_RULE_IDS,
} from "../../../src/policy/index.js";
import type {
  Condition,
  ConditionExplanation,
  Decision,
  Explanation,
  JsonValue,
  Policy,
  Rule,
  ToolCall,
} from "../../../src/policy/index.js";

const HEADER = ["version: 1", "default: deny"];

/** The policy a file with these lines after the header describes. */
function policyOf(...lines: string[]): Policy {
  const text = [...HEADER, ...lines, ""].join("\n");
  return parsePolicy(new TextEncoder().encode(text), "/policy.yaml");
}

/** A policy whose rules are the given blocks of lines, each indented under `rules:`. */
function rules(...blocks: string[][]): Policy {
  return policyOf(
    "rules:",
    ...blocks.flatMap((block) =>
      block.map((line, index) => (index === 0 ? `  - ${line}` : `    ${line}`)),
    ),
  );
}

/** A policy with one `allow` rule for the tool `t` whose `when` is the given lines. */
function when(...lines: string[]): Policy {
  return rules(["id: r", "tool: t", "action: allow", "when:", ...lines.map((line) => `  ${line}`)]);
}

/** The first rule of a policy. */
function firstRule(policy: Policy): Rule {
  const [rule] = policy.rules;
  if (rule === undefined) {
    throw new Error("expected a policy with a rule");
  }
  return rule;
}

/** The condition of the first rule of a policy. */
function firstWhen(policy: Policy): Condition {
  const condition = firstRule(policy).when;
  if (condition === undefined) {
    throw new Error("expected a rule with a condition");
  }
  return condition;
}

function call(tool: string, args?: JsonValue): ToolCall {
  return { tool, arguments: args };
}

/** The decision for a call of the tool `t`, checked to be the one `explain` gives too. */
function decide(policy: Policy, args?: JsonValue, tool = "t"): Decision {
  const decision = evaluate(policy, call(tool, args));
  expect(explain(policy, call(tool, args)).decision).toEqual(decision);
  return decision;
}

/** Whether the only rule of a policy made with {@link when} decides a call with these arguments. */
function holds(policy: Policy, args?: JsonValue): boolean {
  const { ruleId } = decide(policy, args);
  expect(["r", DEFAULT_RULE_ID]).toContain(ruleId);
  return ruleId === "r";
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    Object.freeze(value);
    Object.values(value).forEach(deepFreeze);
  }
  return value;
}

/** A policy as text. A compiled pattern is replaced by what it says about a few texts. */
function comparable(policy: Policy): string {
  return JSON.stringify(policy, (_key, value: unknown) =>
    typeof value === "function"
      ? ["", "a", "select 1"].map((sample) => (value as (text: string) => boolean)(sample))
      : value,
  );
}

const ALLOW_T = ["id: allow-t", "tool: t", "action: allow"];
const LONG = "x".repeat(MAX_TESTED_STRING_LENGTH + 1);

describe("which rule decides", () => {
  it("EV-01 a policy without rules denies with __default__", () => {
    const policy = policyOf("rules: []");
    for (const tool of ["t", "query", "", "*"]) {
      expect(decide(policy, { a: 1 }, tool)).toEqual({
        action: "deny",
        ruleId: "__default__",
        message: undefined,
        approval: undefined,
        policyHash: policy.hash,
      });
    }
    expect(DEFAULT_RULE_ID).toBe("__default__");
    expect(ERROR_RULE_ID).toBe("__error__");
    // No rule can have the id of a decision that no rule made.
    expect(RESERVED_RULE_IDS).toContain(DEFAULT_RULE_ID);
    expect(RESERVED_RULE_IDS).toContain(ERROR_RULE_ID);
  });

  it("EV-02 a rule without when decides by the name alone", () => {
    const policy = rules(ALLOW_T);
    for (const args of [undefined, null, {}, { sql: "drop table t" }, { a: [1, { b: null }] }]) {
      expect(decide(policy, args)).toMatchObject({ action: "allow", ruleId: "allow-t" });
    }
  });

  it("EV-03 a rule about another tool does not decide", () => {
    const policy = rules(ALLOW_T);
    for (const tool of ["u", "tt", "t ", " t", "t\n", "", "query", "t\u0000"]) {
      expect(decide(policy, {}, tool)).toMatchObject({ action: "deny", ruleId: "__default__" });
    }
  });

  it("EV-04 names are compared exactly: case and Unicode form matter", () => {
    const policy = rules(
      ["id: lower", "tool: read_file", "action: allow"],
      ["id: composed", 'tool: "caf\\u00e9"', "action: allow"],
      ["id: glob", "tool: Get*", "action: allow"],
    );
    expect(decide(policy, {}, "read_file").ruleId).toBe("lower");
    expect(decide(policy, {}, "Read_File").ruleId).toBe("__default__");
    expect(decide(policy, {}, "READ_FILE").ruleId).toBe("__default__");
    expect(decide(policy, {}, "caf\u00e9").ruleId).toBe("composed");
    expect(decide(policy, {}, "cafe\u0301").ruleId).toBe("__default__");
    expect(decide(policy, {}, "ｒead_file").ruleId).toBe("__default__");
    expect(decide(policy, {}, "GetItem").ruleId).toBe("glob");
    expect(decide(policy, {}, "getItem").ruleId).toBe("__default__");
  });

  it("EV-05 the glob * stands for a prefix, a suffix, a middle and nothing at all", () => {
    const cases: [string, string[], string[]][] = [
      ["read_*", ["read_", "read_file", "read_a_b"], ["read", "xread_file", "Read_file"]],
      ["*_file", ["_file", "read_file", "a_b_file"], ["file", "read_file2", "read_files"]],
      ["get*item", ["getitem", "get_item", "get_all_the_item"], ["get_items", "xgetitem", "get"]],
      ["*", ["", "a", "anything at all", "*", "\n"], []],
      ["a*b*c", ["abc", "a1b2c", "abbc", "abcbc"], ["ab", "acb", "abcd", "xabc"]],
      ["**", ["", "a", "ab"], []],
      ["a**b", ["ab", "axb", "axyb"], ["a", "b", "abx"]],
      ["*a", ["a", "aa", "ba", "aba"], ["", "ab", "b"]],
      ["*aab", ["aab", "aaab", "aaaab", "xaaaab"], ["aa", "aaba", "ab"]],
    ];
    for (const [glob, yes, no] of cases) {
      const policy = rules(["id: r", `tool: "${glob}"`, "action: allow"]);
      for (const tool of yes) {
        expect(matchesGlob(glob, tool), `${glob} against ${tool}`).toBe(true);
        expect(decide(policy, {}, tool).ruleId).toBe("r");
      }
      for (const tool of no) {
        expect(matchesGlob(glob, tool), `${glob} against ${tool}`).toBe(false);
        expect(decide(policy, {}, tool).ruleId).toBe("__default__");
      }
    }
  });

  it("EV-06 the glob ? stands for exactly one character", () => {
    const cases: [string, string[], string[]][] = [
      ["get_?", ["get_a", "get_1", "get_?", "get_*", "get_\u00e9"], ["get_", "get_ab", "get"]],
      ["?", ["a", "?", "*", "\u{1f600}", "\ud83d", "\ude00"], ["", "ab", "a\u0301"]],
      ["??", ["ab", "\u{1f600}a", "\u{1f600}\u{1f600}", "a\u0301"], ["a", "\u{1f600}", "abc"]],
      ["a?c", ["abc", "a.c", "a\u{1f600}c"], ["ac", "abbc", "Abc"]],
      ["?*", ["a", "ab", "\u{1f600}"], [""]],
      ["*?", ["a", "ab"], [""]],
      ["?*?", ["ab", "abc"], ["", "a", "\u{1f600}"]],
      ["*??*", ["ab", "abc"], ["", "a", "\u{1f600}"]],
      ["a*?", ["ab", "abc"], ["a", "b"]],
    ];
    for (const [glob, yes, no] of cases) {
      const policy = rules(["id: r", `tool: "${glob}"`, "action: allow"]);
      for (const tool of yes) {
        expect(matchesGlob(glob, tool), `${glob} against ${tool}`).toBe(true);
        expect(decide(policy, {}, tool).ruleId).toBe("r");
      }
      for (const tool of no) {
        expect(matchesGlob(glob, tool), `${glob} against ${tool}`).toBe(false);
        expect(decide(policy, {}, tool).ruleId).toBe("__default__");
      }
    }
  });

  it("a glob written with a lone surrogate does not match half of a character", () => {
    expect(matchesGlob("\ud83d?", "\u{1f600}")).toBe(false);
    expect(matchesGlob("\ud83d?", "\ud83dx")).toBe(true);
    expect(matchesGlob("\ud83d*", "\u{1f600}")).toBe(false);
    expect(matchesGlob("\u{1f600}*", "\u{1f600}!")).toBe(true);
    expect(matchesGlob("\u{1f600}", "\u{1f600}")).toBe(true);
    expect(matchesGlob("\u{1f600}", "\ud83d")).toBe(false);
  });

  it("EV-07 the first rule that matches decides, even with a stricter rule after it", () => {
    const policy = rules(
      ["id: first", "tool: t", "action: allow"],
      ["id: second", "tool: t", "action: deny", "message: Never."],
      ["id: third", "tool: t", "action: require_approval"],
    );
    expect(decide(policy, {})).toMatchObject({ action: "allow", ruleId: "first" });

    const reversed = rules(
      ["id: second", "tool: t", "action: deny", "message: Never."],
      ["id: first", "tool: t", "action: allow"],
    );
    expect(decide(reversed, {})).toMatchObject({ action: "deny", ruleId: "second" });

    const narrowed = rules(
      [
        "id: approve-deletes",
        "tool: t",
        "action: require_approval",
        "when:",
        "  arg: sql",
        "  starts_with: delete",
      ],
      ["id: deny-all", "tool: '*'", "action: deny"],
      ["id: allow-t", "tool: t", "action: allow"],
    );
    expect(decide(narrowed, { sql: "delete from t" }).ruleId).toBe("approve-deletes");
    expect(decide(narrowed, { sql: "select 1" }).ruleId).toBe("deny-all");
  });

  it("EV-08 a rule whose when is false is passed over and the next one is tried", () => {
    const policy = rules(
      ["id: selects", "tool: t", "action: allow", "when:", "  arg: sql", "  starts_with: select"],
      [
        "id: writes",
        "tool: t",
        "action: require_approval",
        "when:",
        "  arg: sql",
        "  starts_with: insert",
      ],
      ["id: rest", "tool: t", "action: deny", "message: Not this."],
    );
    expect(decide(policy, { sql: "select 1" })).toMatchObject({
      action: "allow",
      ruleId: "selects",
    });
    expect(decide(policy, { sql: "insert into t" })).toMatchObject({
      action: "require_approval",
      ruleId: "writes",
    });
    expect(decide(policy, { sql: "drop table t" })).toMatchObject({
      action: "deny",
      ruleId: "rest",
      message: "Not this.",
    });
    expect(decide(policy, { sql: "select 1" }, "u").ruleId).toBe("__default__");
  });

  it("EV-17 a rule with a list of tools is about each of them", () => {
    const policy = rules(["id: r", "tool: [read_file, 'list_*', stat]", "action: allow"]);
    for (const tool of ["read_file", "list_", "list_files", "stat"]) {
      expect(decide(policy, {}, tool).ruleId).toBe("r");
    }
    for (const tool of ["write_file", "read_files", "stats", "list"]) {
      expect(decide(policy, {}, tool).ruleId).toBe("__default__");
    }
  });

  it("EV-22 characters that are special in a regular expression are plain in a tool name", () => {
    const literal = ["a.c", "a+", "[ab]", "(x)", "^q$", "\\d", "a|b", "x{2}", "a\\*"];
    for (const glob of literal) {
      const policy = rules(["id: r", `tool: '${glob}'`, "action: allow"]);
      expect(decide(policy, {}, glob.replace("*", "anything")).ruleId).toBe("r");
    }
    const never: [string, string][] = [
      ["a.c", "abc"],
      ["a+", "aa"],
      ["[ab]", "a"],
      ["(x)", "x"],
      ["^q$", "q"],
      ["\\d", "7"],
      ["a|b", "a"],
      ["x{2}", "xx"],
      ["a\\*", "a*"],
      ["a.*", "abc"],
    ];
    for (const [glob, tool] of never) {
      expect(matchesGlob(glob, tool), `${glob} against ${tool}`).toBe(false);
      const policy = rules(["id: r", `tool: '${glob}'`, "action: allow"]);
      expect(decide(policy, {}, tool).ruleId).toBe("__default__");
    }
    // The other way around: a name full of such characters is matched as text.
    const policy = rules(["id: r", "tool: 'get*'", "action: allow"]);
    expect(decide(policy, {}, "get.*+?^${}()|[]\\").ruleId).toBe("r");
    expect(decide(policy, {}, ".*").ruleId).toBe("__default__");
  });

  it("EV-23 a name of 256 characters is evaluated; shorter limits belong to the proxy", () => {
    const name = "n".repeat(256);
    const policy = rules(
      ["id: exact", `tool: ${name}`, "action: allow"],
      ["id: glob", "tool: 'n*'", "action: require_approval"],
    );
    expect(decide(policy, {}, name).ruleId).toBe("exact");
    expect(decide(policy, {}, `${name}n`).ruleId).toBe("glob");
    expect(decide(policy, {}, name.slice(1)).ruleId).toBe("glob");
  });

  it("a name is evaluated up to 1,024 UTF-16 code units and denied above", () => {
    expect(MAX_EVALUATED_TOOL_NAME_LENGTH).toBe(1024);
    const policy = rules(["id: any", "tool: '*'", "action: allow"]);
    const longest = "n".repeat(MAX_EVALUATED_TOOL_NAME_LENGTH);
    expect(decide(policy, {}, longest).ruleId).toBe("any");
    expect(decide(policy, {}, `${longest}n`)).toEqual({
      action: "deny",
      ruleId: "__error__",
      message: undefined,
      approval: undefined,
      policyHash: policy.hash,
    });
    // Code units, not characters: 512 characters outside the BMP are 1,024 units.
    expect(decide(policy, {}, "\u{1f600}".repeat(512)).ruleId).toBe("any");
    expect(decide(policy, {}, `${"\u{1f600}".repeat(512)}n`).ruleId).toBe("__error__");
    const explanation = explain(policy, call(`${longest}n`, {}));
    expect(explanation.error).toBe("tool_name");
    expect(explanation.rules).toEqual([]);
  });

  it("a glob built to make matching slow is still answered", () => {
    // Nothing is asserted about how long this takes: with a matcher that
    // retries every star, these would not finish at all.
    const name = "a".repeat(MAX_EVALUATED_TOOL_NAME_LENGTH);
    const stars = `${"*a".repeat(400)}*b`;
    expect(matchesGlob(stars, name)).toBe(false);
    expect(matchesGlob(`${"*a".repeat(400)}*`, name)).toBe(true);
    expect(matchesGlob(`${"a?".repeat(300)}*b`, name)).toBe(false);
    expect(matchesGlob("*".repeat(10_000), name)).toBe(true);
    expect(matchesGlob(`${"*".repeat(10_000)}b`, name)).toBe(false);
    const policy = rules(
      ...Array.from({ length: 50 }, (_unused, index) => [
        `id: slow-${String(index)}`,
        `tool: '${stars}'`,
        "action: allow",
      ]),
    );
    expect(decide(policy, {}, name).ruleId).toBe("__default__");
  });

  it("EV-25 of two identical rules the first one decides", () => {
    const policy = rules(
      ["id: twin-a", "tool: t", "action: allow", "when:", "  arg: n", "  gt: 1"],
      ["id: twin-b", "tool: t", "action: allow", "when:", "  arg: n", "  gt: 1"],
    );
    expect(decide(policy, { n: 2 }).ruleId).toBe("twin-a");
    const swapped = rules(
      ["id: twin-b", "tool: t", "action: allow", "when:", "  arg: n", "  gt: 1"],
      ["id: twin-a", "tool: t", "action: allow", "when:", "  arg: n", "  gt: 1"],
    );
    expect(decide(swapped, { n: 2 }).ruleId).toBe("twin-b");
  });
});

describe("conditions", () => {
  const yes = ["- arg: a", "  equals: 1"];
  const no = ["- arg: a", "  equals: 2"];
  const args = { a: 1 };

  it("EV-09 all with one false condition is false", () => {
    expect(holds(when("all:", ...yes, ...yes, ...yes), args)).toBe(true);
    expect(holds(when("all:", ...yes), args)).toBe(true);
    expect(holds(when("all:", ...no, ...yes, ...yes), args)).toBe(false);
    expect(holds(when("all:", ...yes, ...no, ...yes), args)).toBe(false);
    expect(holds(when("all:", ...yes, ...yes, ...no), args)).toBe(false);
    expect(holds(when("all:", ...no), args)).toBe(false);
  });

  it("EV-10 any with one true condition is true", () => {
    expect(holds(when("any:", ...no, ...no, ...no), args)).toBe(false);
    expect(holds(when("any:", ...no), args)).toBe(false);
    expect(holds(when("any:", ...yes, ...no, ...no), args)).toBe(true);
    expect(holds(when("any:", ...no, ...yes, ...no), args)).toBe(true);
    expect(holds(when("any:", ...no, ...no, ...yes), args)).toBe(true);
    expect(holds(when("any:", ...yes), args)).toBe(true);
  });

  it("EV-11 not inverts", () => {
    expect(holds(when("not:", "  arg: a", "  equals: 1"), args)).toBe(false);
    expect(holds(when("not:", "  arg: a", "  equals: 2"), args)).toBe(true);
    expect(holds(when("not:", "  not:", "    arg: a", "    equals: 1"), args)).toBe(true);
    expect(
      holds(when("not:", "  all:", ...yes.map((l) => `  ${l}`), ...no.map((l) => `  ${l}`)), args),
    ).toBe(true);
    expect(
      holds(when("not:", "  any:", ...yes.map((l) => `  ${l}`), ...no.map((l) => `  ${l}`)), args),
    ).toBe(false);
  });

  it("EV-12 not over a test on a missing path is true, because the test is false", () => {
    for (const test of [
      "equals: 1",
      "not_equals: 1",
      "contains: x",
      "not_contains: x",
      "exists: true",
    ]) {
      const policy = when("not:", "  arg: missing", `  ${test}`);
      expect(holds(policy, {}), test).toBe(true);
      expect(holds(policy, undefined), test).toBe(true);
      expect(holds(policy, { other: 1 }), test).toBe(true);
    }
    expect(holds(when("not:", "  arg: missing", "  exists: false"), {})).toBe(false);
    expect(holds(when("not:", "  arg: missing", "  not_equals: 1"), { missing: 1 })).toBe(true);
    expect(holds(when("not:", "  arg: missing", "  not_equals: 1"), { missing: 2 })).toBe(false);
  });

  it("EV-13 combinators nested eight levels deep", () => {
    expect(MAX_CONDITION_DEPTH).toBe(8);
    /** A leaf under `count` nested nots. */
    const under = (count: number, leaf: string[]): string[] => [
      ...Array.from({ length: count }, (_unused, depth) => `${"  ".repeat(depth)}not:`),
      ...leaf.map((line) => "  ".repeat(count) + line),
    ];
    // Eight nots: an even number, so the leaf's answer comes through.
    expect(holds(when(...under(8, ["arg: a", "equals: 1"])), args)).toBe(true);
    expect(holds(when(...under(8, ["arg: a", "equals: 2"])), args)).toBe(false);
    // Seven nots under one all: an odd number, so it is inverted.
    const lines = [
      "all:",
      "  - not:",
      "      not:",
      "        not:",
      "          not:",
      "            not:",
      "              not:",
      "                not:",
      "                  arg: a",
      "                  equals: 2",
    ];
    expect(holds(when(...lines), args)).toBe(true);
    expect(holds(when(...lines), { a: 2 })).toBe(false);
    // all > any > all > any > all > any > all > any, with the leaf at the bottom.
    const alternating: string[] = [];
    for (let depth = 0; depth < 8; depth += 1) {
      const pad = depth === 0 ? "" : `${"    ".repeat(depth - 1)}  - `;
      alternating.push(`${pad}${depth % 2 === 0 ? "all" : "any"}:`);
    }
    alternating.push(`${"    ".repeat(7)}  - arg: a`, `${"    ".repeat(7)}    equals: 1`);
    expect(holds(when(...alternating), args)).toBe(true);
    expect(holds(when(...alternating), { a: 3 })).toBe(false);
  });

  it("EV-18 with no arguments a rule whose when needs one is passed over", () => {
    const policy = rules(
      ["id: needs-sql", "tool: t", "action: allow", "when:", "  arg: sql", "  starts_with: select"],
      ["id: negated", "tool: t", "action: allow", "when:", "  arg: sql", "  not_contains: ;"],
      ["id: typed", "tool: t", "action: allow", "when:", "  arg: sql", "  type: string"],
      [
        "id: nested",
        "tool: t",
        "action: allow",
        "when:",
        "  arg: 'files[*].path'",
        "  not_equals: /etc",
      ],
    );
    for (const args of [{}, undefined, null, { other: "select 1" }, { SQL: "select 1" }]) {
      expect(decide(policy, args)).toMatchObject({ action: "deny", ruleId: "__default__" });
    }
    const explanation = explain(policy, call("t", {}));
    expect(explanation.rules.map((rule) => rule.outcome)).toEqual([
      "condition_false",
      "condition_false",
      "condition_false",
      "condition_false",
    ]);
    expect(explanation.rules.map((rule) => rule.when?.reason)).toEqual([
      "path_not_resolved",
      "path_not_resolved",
      "path_not_resolved",
      "path_not_resolved",
    ]);
    // The one test that is true of a missing argument.
    const missing = rules([
      "id: missing",
      "tool: t",
      "action: deny",
      "when:",
      "  arg: sql",
      "  exists: false",
    ]);
    for (const args of [{}, undefined, null]) {
      expect(decide(missing, args)).toMatchObject({ action: "deny", ruleId: "missing" });
    }
    expect(decide(missing, { sql: null }).ruleId).toBe("__default__");
  });

  it("absent and null arguments are evaluated like an empty object", () => {
    const policy = when("arg: a", "exists: false");
    expect(evaluate(policy, { tool: "t", arguments: undefined }).ruleId).toBe("r");
    expect(evaluate(policy, { tool: "t", arguments: null }).ruleId).toBe("r");
    expect(evaluate(policy, { tool: "t", arguments: {} }).ruleId).toBe("r");
    expect(evaluate(policy, { tool: "t" } as ToolCall).ruleId).toBe("r");
  });

  it("with a wildcard a test is true when some element satisfies it", () => {
    const some = when("arg: 'files[*].path'", "starts_with: /etc");
    expect(holds(some, { files: [{ path: "/tmp/a" }, { path: "/etc/passwd" }] })).toBe(true);
    expect(holds(some, { files: [{ path: "/tmp/a" }, { path: "/tmp/b" }] })).toBe(false);
    expect(holds(some, { files: [] })).toBe(false);
    const none = when("not:", "  arg: 'files[*].path'", "  starts_with: /etc");
    expect(holds(none, { files: [{ path: "/tmp/a" }, { path: "/etc/passwd" }] })).toBe(false);
    expect(holds(none, { files: [{ path: "/tmp/a" }, { path: "/tmp/b" }] })).toBe(true);
  });

  it("only the data of the call is read", () => {
    const policy = when("arg: constructor.name", "exists: true");
    expect(holds(policy, {})).toBe(false);
    expect(holds(policy, { constructor: { name: "x" } })).toBe(true);
    const proto = when("arg: __proto__.admin", "equals: true");
    expect(holds(proto, {})).toBe(false);
    expect(holds(proto, JSON.parse('{"__proto__":{"admin":true}}') as JsonValue)).toBe(true);
    let called = 0;
    const trapped = {};
    Object.defineProperty(trapped, "a", {
      enumerable: true,
      get() {
        called += 1;
        return 1;
      },
    });
    expect(holds(when("arg: a", "exists: true"), trapped)).toBe(false);
    expect(called).toBe(0);
  });
});

describe("normalizers in a test", () => {
  const select = when(
    "arg: sql",
    "normalize: [strip_sql_comments, collapse_whitespace, trim, lower]",
    "matches: '^select\\s'",
  );

  it("each value is normalized before the operator sees it", () => {
    expect(holds(select, { sql: "  SELECT\u00a01" })).toBe(true);
    expect(holds(select, { sql: "/* x */ Select\n\t1 -- drop" })).toBe(true);
    expect(holds(select, { sql: "SEL/**/ECT 1" })).toBe(true);
    expect(holds(select, { sql: "delete from t -- select 1" })).toBe(false);
    expect(holds(when("arg: sql", "matches: '^select\\s'"), { sql: "  SELECT 1" })).toBe(false);
    const paths = when("arg: 'files[*]'", "normalize: [url_decode, path]", "starts_with: /etc/");
    expect(holds(paths, { files: ["/srv/a", "/srv/%2e%2e/etc/passwd"] })).toBe(true);
    expect(holds(paths, { files: ["/srv/a", "/srv/%252e%252e/etc/passwd"] })).toBe(false);
  });

  it("the arguments themselves are not normalized", () => {
    const args = deepFreeze({ sql: "  SELECT /* x */ 1  " });
    expect(holds(select, args)).toBe(true);
    expect(args.sql).toBe("  SELECT /* x */ 1  ");
  });

  it("a value that cannot be normalized satisfies nothing, negated operators included", () => {
    const cases: [string, JsonValue][] = [
      ["equals: 7", 7],
      ["not_equals: x", 7],
      ["not_contains: ;", 7],
      ["not_matches: x", null],
      ["not_in: [x]", { a: 1 }],
      ["type: number", 7],
      ["max_length: 5", [1, 2]],
      ["not_contains: ;", true],
    ];
    for (const [test, value] of cases) {
      const policy = when("arg: a", "normalize: [trim]", test);
      expect(holds(policy, { a: value }), test).toBe(false);
      const explanation = explain(policy, call("t", { a: value }));
      expect(explanation.rules[0]?.when).toMatchObject({ reason: "no_usable_value", values: 1 });
    }
    // Without the normalizer the same tests judge the value itself.
    expect(holds(when("arg: a", "equals: 7"), { a: 7 })).toBe(true);
    expect(holds(when("arg: a", "not_equals: x"), { a: 7 })).toBe(true);
    // An invalid percent-encoding makes the test false, whatever the operator.
    const decoded = when("arg: a", "normalize: [url_decode]", "not_contains: ..");
    expect(holds(decoded, { a: "/srv/data" })).toBe(true);
    expect(holds(decoded, { a: "/srv/%zz" })).toBe(false);
    expect(holds(decoded, { a: "/srv/%c0%ae%c0%ae" })).toBe(false);
  });

  it("with a wildcard the values that cannot be normalized are left out", () => {
    const policy = when("arg: 'a[*]'", "normalize: [lower]", "equals: x");
    expect(holds(policy, { a: [1, null, "X"] })).toBe(true);
    expect(holds(policy, { a: [1, null, "Y"] })).toBe(false);
    expect(explain(policy, call("t", { a: [1, null, "Y"] })).rules[0]?.when).toMatchObject({
      reason: "unsatisfied",
      values: 3,
    });
    expect(explain(policy, call("t", { a: [1, null] })).rules[0]?.when).toMatchObject({
      reason: "no_usable_value",
      values: 2,
    });
  });

  it("exists is about the path, so it does not go through the normalizers", () => {
    const present = when("arg: a", "normalize: [trim, url_decode]", "exists: true");
    expect(holds(present, { a: 7 })).toBe(true);
    expect(holds(present, { a: null })).toBe(true);
    expect(holds(present, { a: "%zz" })).toBe(true);
    expect(holds(present, { a: LONG })).toBe(true);
    expect(holds(present, {})).toBe(false);
    const absent = when("arg: a", "normalize: [trim, url_decode]", "exists: false");
    expect(holds(absent, { a: 7 })).toBe(false);
    expect(holds(absent, { a: "%zz" })).toBe(false);
    expect(holds(absent, {})).toBe(true);
  });
});

describe("what cannot be evaluated is denied", () => {
  const ERROR = { action: "deny", ruleId: "__error__", message: undefined, approval: undefined };

  /** A policy whose first rule is the given one for `t`, followed by rules that would allow the call. */
  function before(...first: string[]): Policy {
    return rules(
      [
        "id: first",
        "tool: t",
        "action: deny",
        "message: Denied by the first rule.",
        "when:",
        ...first.map((l) => `  ${l}`),
      ],
      ["id: second", "tool: t", "action: allow"],
      ["id: third", "tool: '*'", "action: allow"],
    );
  }

  it("EV-14 an error in a test denies with __error__ and no later rule is tried", () => {
    const policy = before("arg: a.b", "equals: 1");
    expect(decide(policy, { a: { b: 2 } }).ruleId).toBe("second");

    // Arguments that throw when they are looked into.
    const hostile = new Proxy(
      {},
      {
        getOwnPropertyDescriptor() {
          throw new Error("boom");
        },
      },
    ) as JsonValue;
    expect(evaluate(policy, call("t", { a: hostile }))).toEqual({
      ...ERROR,
      policyHash: policy.hash,
    });
    const explanation = explain(policy, call("t", { a: hostile }));
    expect(explanation.decision).toEqual({ ...ERROR, policyHash: policy.hash });
    expect(explanation.error).toBe("exception");
    expect(explanation.rules.map((rule) => rule.ruleId)).not.toContain("second");
    expect(explanation.rules.map((rule) => rule.ruleId)).not.toContain("third");

    // A pattern whose match throws: the test is indeterminate.
    const loaded = before("arg: a", "matches: x");
    const first = firstRule(loaded);
    const leaf = first.when as Extract<Condition, { kind: "leaf" }>;
    const throwing: Policy = {
      ...loaded,
      rules: [
        {
          ...first,
          when: {
            ...leaf,
            test: {
              operator: "matches",
              value: "x",
              flags: "",
              pattern: {
                test: () => {
                  throw new Error("boom");
                },
              },
            },
          },
        },
        ...loaded.rules.slice(1),
      ],
    };
    expect(decide(loaded, { a: "y" }).ruleId).toBe("second");
    expect(evaluate(throwing, call("t", { a: "y" }))).toEqual({
      ...ERROR,
      policyHash: loaded.hash,
    });
    const account = explain(throwing, call("t", { a: "y" }));
    expect(account.error).toBe("condition");
    expect(account.rules).toHaveLength(1);
    expect(account.rules[0]).toMatchObject({ ruleId: "first", outcome: "indeterminate" });
    expect(account.rules[0]?.when).toMatchObject({ result: "indeterminate", reason: "test_limit" });
    // A value the pattern is not asked about is still judged: the path decides, not the pattern.
    expect(evaluate(throwing, call("t", { a: 7 })).ruleId).toBe("second");
  });

  it("an error that is not an Error is an error all the same", () => {
    const policy = before("arg: a.b", "equals: 1");
    for (const thrown of [undefined, null, "text", 0]) {
      const hostile = new Proxy(
        {},
        {
          getOwnPropertyDescriptor() {
            // eslint-disable-next-line @typescript-eslint/only-throw-error
            throw thrown;
          },
        },
      ) as JsonValue;
      expect(evaluate(policy, call("t", { a: hostile }))).toEqual({
        ...ERROR,
        policyHash: policy.hash,
      });
      expect(explain(policy, call("t", { a: hostile })).error).toBe("exception");
    }
  });

  it("EV-15 a test that exceeds a limit denies with __error__", () => {
    const marks = `a${"\u0301".repeat(MAX_COMBINING_SEQUENCE + 1)}`;
    const cases: [string[], JsonValue, string][] = [
      [["arg: a", "contains: x"], { a: LONG }, "test_limit"],
      [["arg: a", "not_contains: x"], { a: LONG }, "test_limit"],
      [["arg: a", "matches: x"], { a: LONG }, "test_limit"],
      [["arg: a", "not_matches: x"], { a: LONG }, "test_limit"],
      [["arg: 'a[*]'", "contains: x"], { a: ["x", LONG] }, "test_limit"],
      [
        ["arg: 'a[*]'", "equals: 1"],
        { a: new Array<number>(MAX_WILDCARD_ELEMENTS + 1).fill(1) },
        "path_limit",
      ],
      [
        ["arg: 'a[*]'", "exists: true"],
        { a: new Array<number>(MAX_WILDCARD_ELEMENTS + 1).fill(1) },
        "path_limit",
      ],
      [
        ["arg: a", "normalize: [trim]", "equals: x"],
        { a: "y".repeat(MAX_NORMALIZED_STRING_LENGTH + 1) },
        "normalizer_limit",
      ],
      [["arg: a", "normalize: [nfkc]", "equals: x"], { a: marks }, "normalizer_limit"],
      [["arg: 'a[*]'", "normalize: [nfkc]", "equals: x"], { a: ["x", marks] }, "normalizer_limit"],
      [["arg: a", "equals: 1"], { a: Number.NaN }, "test_limit"],
      [
        ["arg: a", "normalize: [lower]", "equals: x"],
        { a: Number.POSITIVE_INFINITY },
        "normalizer_limit",
      ],
    ];
    for (const [lines, args, reason] of cases) {
      const policy = before(...lines);
      const label = lines.join(" / ");
      expect(decide(policy, args), label).toEqual({ ...ERROR, policyHash: policy.hash });
      const explanation = explain(policy, call("t", args));
      expect(explanation.error, label).toBe("condition");
      expect(explanation.rules, label).toHaveLength(1);
      expect(explanation.rules[0], label).toMatchObject({
        ruleId: "first",
        outcome: "indeterminate",
      });
      expect(explanation.rules[0]?.when, label).toMatchObject({ result: "indeterminate", reason });
      // Under not, and under all and any, it is no different.
      for (const wrapped of [
        ["not:", ...lines.map((l) => `  ${l}`)],
        ["all:", `  - ${lines[0] ?? ""}`, ...lines.slice(1).map((l) => `    ${l}`)],
        ["any:", `  - ${lines[0] ?? ""}`, ...lines.slice(1).map((l) => `    ${l}`)],
        ["not:", "  not:", ...lines.map((l) => `    ${l}`)],
      ]) {
        expect(decide(before(...wrapped), args).ruleId, `${wrapped[0] ?? ""} ${label}`).toBe(
          "__error__",
        );
      }
    }
  });

  it("the limits are exact: at the bound the test is judged", () => {
    const atLimit = "x".repeat(MAX_TESTED_STRING_LENGTH);
    expect(decide(before("arg: a", "contains: x"), { a: atLimit }).ruleId).toBe("first");
    expect(
      decide(before("arg: a", "normalize: [trim]", "starts_with: x"), { a: atLimit }).ruleId,
    ).toBe("first");
    const full = new Array<number>(MAX_WILDCARD_ELEMENTS).fill(1);
    expect(decide(before("arg: 'a[*]'", "equals: 1"), { a: full }).ruleId).toBe("first");
    const marks = `a${"\u0301".repeat(MAX_COMBINING_SEQUENCE)}`;
    expect(
      decide(before("arg: a", "normalize: [nfkc]", "starts_with: x"), { a: marks }).ruleId,
    ).toBe("second");
    // Operators that do not look into the string have no limit of their own.
    expect(decide(before("arg: a", "starts_with: x"), { a: LONG }).ruleId).toBe("first");
    expect(decide(before("arg: a", "min_length: 5"), { a: LONG }).ruleId).toBe("first");
  });

  it("a rule that decided earlier is not affected by what a later rule could not evaluate", () => {
    const policy = rules(
      ["id: small", "tool: t", "action: allow", "when:", "  arg: n", "  lt: 10"],
      ["id: unsafe", "tool: t", "action: allow", "when:", "  arg: a", "  contains: x"],
    );
    expect(decide(policy, { n: 1, a: LONG }).ruleId).toBe("small");
    expect(decide(policy, { n: 100, a: LONG }).ruleId).toBe("__error__");
  });

  it("a rule about another tool is not evaluated, so it cannot make a call indeterminate", () => {
    const policy = rules(
      ["id: other", "tool: u", "action: deny", "when:", "  arg: a", "  contains: x"],
      ["id: mine", "tool: t", "action: allow"],
    );
    expect(decide(policy, { a: LONG }).ruleId).toBe("mine");
    expect(decide(policy, { a: LONG }, "u").ruleId).toBe("__error__");
    const explanation = explain(policy, call("t", { a: LONG }));
    expect(explanation.rules[0]).toEqual({
      ruleId: "other",
      line: 4,
      outcome: "tool_not_matched",
      when: undefined,
    });
  });

  it("all and any stop at the first condition that settles them", () => {
    const unsafe = ["- arg: a", "  contains: x"];
    const yes = ["- arg: n", "  equals: 1"];
    const no = ["- arg: n", "  equals: 2"];
    const args = { n: 1, a: LONG };
    // Settled before the unsafe test is reached.
    expect(decide(before("any:", ...yes, ...unsafe), args).ruleId).toBe("first");
    expect(decide(before("all:", ...no, ...unsafe), args).ruleId).toBe("second");
    // Not settled: the unsafe test is reached.
    expect(decide(before("any:", ...no, ...unsafe), args).ruleId).toBe("__error__");
    expect(decide(before("all:", ...yes, ...unsafe), args).ruleId).toBe("__error__");
    // The unsafe test comes first.
    expect(decide(before("any:", ...unsafe, ...yes), args).ruleId).toBe("__error__");
    expect(decide(before("all:", ...unsafe, ...no), args).ruleId).toBe("__error__");
  });

  it("removing the rule that could not be evaluated lets the next rule decide", () => {
    // Why an administrator must not read __error__ as "denied by a rule":
    // the call is denied because of where the evaluation stopped.
    const args = { a: LONG };
    const withRule = rules(
      ["id: unsafe", "tool: t", "action: allow", "when:", "  arg: a", "  contains: x"],
      ["id: open", "tool: t", "action: allow"],
    );
    expect(decide(withRule, args)).toMatchObject({ action: "deny", ruleId: "__error__" });
    expect(decide(rules(["id: open", "tool: t", "action: allow"]), args).action).toBe("allow");
  });

  it("arguments that are not an object are denied", () => {
    const policy = rules(["id: any", "tool: '*'", "action: allow"]);
    for (const args of [[], [1], "text", "", 0, 7, true, false]) {
      expect(decide(policy, args), JSON.stringify(args)).toEqual({
        ...ERROR,
        policyHash: policy.hash,
      });
      const explanation = explain(policy, call("t", args));
      expect(explanation.error).toBe("arguments");
      expect(explanation.rules).toEqual([]);
    }
    const notJson = [() => 1, Symbol("s"), 10n] as unknown as JsonValue[];
    for (const args of notJson) {
      expect(evaluate(policy, call("t", args)).ruleId).toBe("__error__");
    }
    expect(decide(policy, {}).ruleId).toBe("any");
  });

  it("a tool name that is not a string is denied", () => {
    const policy = rules(["id: any", "tool: '*'", "action: allow"]);
    const names = [undefined, null, 7, ["t"], { toString: () => "t" }, true] as unknown as string[];
    for (const tool of names) {
      expect(evaluate(policy, { tool, arguments: {} })).toEqual({
        ...ERROR,
        policyHash: policy.hash,
      });
      expect(explain(policy, { tool, arguments: {} }).error).toBe("tool_name");
    }
    for (const broken of [undefined, null, 7, "t"] as unknown as ToolCall[]) {
      expect(evaluate(policy, broken).ruleId).toBe("__error__");
    }
  });

  it("a policy larger than the loader accepts is not evaluated", () => {
    const loaded = rules(ALLOW_T);
    const rule = firstRule(loaded);
    const most: Policy = {
      ...loaded,
      rules: Array.from({ length: MAX_RULES }, () => ({ ...rule, tools: ["u"] })),
    };
    expect(evaluate({ ...most, rules: [...most.rules.slice(1), rule] }, call("t", {})).ruleId).toBe(
      "allow-t",
    );
    const tooMany: Policy = { ...most, rules: [...most.rules, rule] };
    expect(evaluate(tooMany, call("t", {}))).toEqual({ ...ERROR, policyHash: loaded.hash });
    expect(explain(tooMany, call("t", {})).error).toBe("policy_limit");

    const leaf = firstWhen(when("arg: a", "equals: 1"));
    const nested = (depth: number): Condition => {
      let condition = leaf;
      for (let level = 0; level < depth; level += 1) {
        condition = { kind: "not", condition };
      }
      return condition;
    };
    const deepest: Policy = { ...loaded, rules: [{ ...rule, when: nested(MAX_CONDITION_DEPTH) }] };
    expect(evaluate(deepest, call("t", { a: 1 })).ruleId).toBe("allow-t");
    const tooDeep: Policy = {
      ...loaded,
      rules: [{ ...rule, when: nested(MAX_CONDITION_DEPTH + 1) }],
    };
    expect(evaluate(tooDeep, call("t", { a: 1 }))).toEqual({ ...ERROR, policyHash: loaded.hash });
    expect(explain(tooDeep, call("t", { a: 1 })).error).toBe("policy_limit");
    const wide = (depth: number): Condition =>
      depth === 0 ? leaf : { kind: depth % 2 === 0 ? "all" : "any", conditions: [wide(depth - 1)] };
    expect(
      evaluate(
        { ...loaded, rules: [{ ...rule, when: wide(MAX_CONDITION_DEPTH) }] },
        call("t", { a: 1 }),
      ).ruleId,
    ).toBe("allow-t");
    expect(
      evaluate(
        { ...loaded, rules: [{ ...rule, when: wide(MAX_CONDITION_DEPTH + 1) }] },
        call("t", { a: 1 }),
      ).ruleId,
    ).toBe("__error__");
    // Far deeper than any stack: still an answer, not a crash.
    expect(
      evaluate({ ...loaded, rules: [{ ...rule, when: nested(200_000) }] }, call("t", { a: 1 }))
        .ruleId,
    ).toBe("__error__");
  });
});

describe("the decision", () => {
  it("EV-16 carries the rule id, the action, the message, the approval options and the policy hash", () => {
    const text = [
      ...HEADER,
      "rules:",
      "  - id: allowed",
      "    tool: read",
      "    action: allow",
      "  - id: denied",
      "    tool: drop",
      "    action: deny",
      "    message: Schema changes are not allowed through the agent.",
      "  - id: denied-quietly",
      "    tool: truncate",
      "    action: deny",
      "  - id: approved",
      "    tool: write",
      "    action: require_approval",
      "    approval:",
      "      reason: Data modification requires sign-off.",
      "      wait_seconds: 30",
      "      approvers: [maria, joao]",
      "  - id: approved-plainly",
      "    tool: update",
      "    action: require_approval",
      "",
    ].join("\n");
    const bytes = new TextEncoder().encode(text);
    const policy = parsePolicy(bytes, "/policy.yaml");
    const policyHash = createHash("sha256").update(bytes).digest("hex");
    expect(policy.hash).toBe(policyHash);

    expect(decide(policy, {}, "read")).toEqual({
      action: "allow",
      ruleId: "allowed",
      message: undefined,
      approval: undefined,
      policyHash,
    });
    expect(decide(policy, {}, "drop")).toEqual({
      action: "deny",
      ruleId: "denied",
      message: "Schema changes are not allowed through the agent.",
      approval: undefined,
      policyHash,
    });
    expect(decide(policy, {}, "truncate")).toEqual({
      action: "deny",
      ruleId: "denied-quietly",
      message: undefined,
      approval: undefined,
      policyHash,
    });
    expect(decide(policy, {}, "write")).toEqual({
      action: "require_approval",
      ruleId: "approved",
      message: undefined,
      approval: {
        reason: "Data modification requires sign-off.",
        waitSeconds: 30,
        approvers: ["maria", "joao"],
      },
      policyHash,
    });
    expect(decide(policy, {}, "update")).toEqual({
      action: "require_approval",
      ruleId: "approved-plainly",
      message: undefined,
      approval: { reason: undefined, waitSeconds: undefined, approvers: undefined },
      policyHash,
    });
    expect(decide(policy, {}, "other")).toEqual({
      action: "deny",
      ruleId: "__default__",
      message: undefined,
      approval: undefined,
      policyHash,
    });
    for (const tool of ["read", "drop", "write", "update", "other", "x".repeat(2000)]) {
      const decision = evaluate(policy, call(tool, {}));
      expect(Object.isFrozen(decision)).toBe(true);
      expect(decision.approval === undefined || Object.isFrozen(decision.approval)).toBe(true);
      expect(Object.keys(decision)).toEqual([
        "action",
        "ruleId",
        "message",
        "approval",
        "policyHash",
      ]);
    }
  });

  it("EV-24 the approval options of the rule replace the configured ones", () => {
    const policy = rules(
      ["id: own-wait", "tool: a", "action: require_approval", "approval:", "  wait_seconds: 30"],
      ["id: no-wait", "tool: b", "action: require_approval", "approval:", "  wait_seconds: 0"],
      ["id: configured", "tool: c", "action: require_approval", "approval:", "  reason: Because."],
      ["id: bare", "tool: d", "action: require_approval"],
      ["id: allowed", "tool: e", "action: allow"],
      ["id: denied", "tool: f", "action: deny"],
    );
    const configured = { approvalWaitSeconds: 45 };
    const wait = (tool: string, options?: { approvalWaitSeconds?: number }): number | undefined => {
      const decision = evaluate(policy, call(tool, {}), options);
      expect(explain(policy, call(tool, {}), options).decision).toEqual(decision);
      return decision.approval?.waitSeconds;
    };
    expect(wait("a", configured)).toBe(30);
    // Zero is a wait like any other, not "use the configured one".
    expect(wait("b", configured)).toBe(0);
    expect(wait("c", configured)).toBe(45);
    expect(wait("d", configured)).toBe(45);
    expect(wait("c", { approvalWaitSeconds: 0 })).toBe(0);
    expect(wait("a")).toBe(30);
    expect(wait("c")).toBeUndefined();
    expect(wait("c", {})).toBeUndefined();
    expect(evaluate(policy, call("c", {}), configured).approval).toEqual({
      reason: "Because.",
      waitSeconds: 45,
      approvers: undefined,
    });
    // The configured wait is about approvals only.
    expect(evaluate(policy, call("e", {}), configured).approval).toBeUndefined();
    expect(evaluate(policy, call("f", {}), configured).approval).toBeUndefined();
    expect(evaluate(policy, call("z", {}), configured).approval).toBeUndefined();
  });

  it("EV-19 the arguments are not changed: a frozen call is evaluated", () => {
    const policy = rules(
      [
        "id: a",
        "tool: t",
        "action: deny",
        "when:",
        "  arg: 'files[*].path'",
        "  normalize: [url_decode, path, lower]",
        "  starts_with: /etc",
      ],
      [
        "id: b",
        "tool: t",
        "action: deny",
        "when:",
        "  not:",
        "    arg: sql",
        "    normalize: [strip_sql_comments, collapse_whitespace, trim, lower, nfkc]",
        "    matches: '^select\\s'",
      ],
      [
        "id: c",
        "tool: t",
        "action: allow",
        "when:",
        "  all:",
        "    - arg: options",
        "      equals: { dry_run: true, tags: [a, b] }",
        "    - arg: n",
        "      in: [1, 2, 3]",
      ],
    );
    const args = {
      sql: "  SELECT /* x */ 1  ",
      files: [{ path: "/SRV/%2e%2e/a" }, { path: "\\tmp\\b" }],
      options: { tags: ["a", "b"], dry_run: true },
      n: 2,
    };
    const before = JSON.stringify(args);
    const frozen = deepFreeze(structuredClone(args));
    const toolCall = Object.freeze({ tool: "t", arguments: frozen });
    expect(evaluate(policy, toolCall).ruleId).toBe("c");
    expect(explain(policy, toolCall).decision.ruleId).toBe("c");
    expect(JSON.stringify(frozen)).toBe(before);
    expect(evaluate(policy, call("t", args)).ruleId).toBe("c");
    expect(JSON.stringify(args)).toBe(before);
    // Key order included.
    expect(Object.keys(args)).toEqual(["sql", "files", "options", "n"]);
  });

  it("EV-20 the policy is not changed", () => {
    const policy = rules(
      [
        "id: a",
        "tool: [t, 'u*']",
        "action: deny",
        "message: No.",
        "when:",
        "  any:",
        "    - arg: sql",
        "      normalize: [trim]",
        "      matches: '^drop'",
        "      flags: i",
        "    - not:",
        "        arg: n",
        "        gt: 1",
      ],
      ["id: b", "tool: t", "action: require_approval", "approval:", "  approvers: [maria]"],
    );
    const before = comparable(policy);
    const calls: ToolCall[] = [
      call("t", { sql: "DROP TABLE t" }),
      call("t", { n: 5 }),
      call("u1", { n: 0 }),
      call("v", {}),
      call("t", { sql: LONG, n: 5 }),
      call("t", []),
    ];
    for (const one of calls) {
      evaluate(policy, one, { approvalWaitSeconds: 9 });
      explain(policy, one, { approvalWaitSeconds: 9 });
    }
    expect(comparable(policy)).toBe(before);
    expect(Object.isFrozen(policy)).toBe(true);
    expect(Object.isFrozen(policy.rules)).toBe(true);
    // What the decision hands out is the policy's own frozen data.
    const decision = evaluate(policy, call("t", { n: 5 }));
    expect(decision.approval?.approvers).toBe(policy.rules[1]?.approval?.approvers);
    expect(Object.isFrozen(decision.approval?.approvers)).toBe(true);
  });

  it("the same policy and the same call give the same decision every time", () => {
    const policy = rules(
      [
        "id: a",
        "tool: t",
        "action: allow",
        "when:",
        "  arg: sql",
        "  matches: '^select'",
        "  flags: i",
      ],
      ["id: b", "tool: t", "action: deny"],
    );
    const args = { sql: "Select 1" };
    const first = evaluate(policy, call("t", args));
    for (let run = 0; run < 100; run += 1) {
      expect(evaluate(policy, call("t", args))).toEqual(first);
      // A different call in between changes nothing.
      evaluate(policy, call("t", { sql: "drop" }));
    }
    expect(first.ruleId).toBe("a");
  });
});

describe("EV-21 explain", () => {
  const policy = rules(
    ["id: other-tool", "tool: [write_file, 'delete_*']", "action: deny"],
    [
      "id: selects",
      "tool: query",
      "action: allow",
      "when:",
      "  all:",
      "    - arg: sql",
      "      normalize: [trim, lower]",
      "      starts_with: select",
      "    - arg: sql",
      "      not_contains: ;",
      "    - any:",
      "        - arg: limit",
      "          lte: 100",
      "        - arg: limit",
      "          exists: false",
    ],
    [
      "id: writes",
      "tool: query",
      "action: require_approval",
      "when:",
      "  not:",
      "    arg: sql",
      "    normalize: [trim, lower]",
      "    starts_with: drop",
    ],
    ["id: rest", "tool: query", "action: deny", "message: No."],
    ["id: never-reached", "tool: '*'", "action: allow"],
  );

  const leaf = (
    arg: string,
    operator: string,
    result: string,
    reason: string | undefined,
    values: number | undefined,
  ): ConditionExplanation =>
    ({
      kind: "leaf",
      result,
      arg,
      operator,
      reason,
      values,
      conditions: [],
    }) as ConditionExplanation;
  const group = (
    kind: string,
    result: string,
    conditions: ConditionExplanation[],
  ): ConditionExplanation =>
    ({
      kind,
      result,
      arg: undefined,
      operator: undefined,
      reason: undefined,
      values: undefined,
      conditions,
    }) as ConditionExplanation;

  it("lists every rule that was looked at, with the result of each test", () => {
    const explanation = explain(policy, call("query", { sql: " DELETE FROM t; " }));
    expect(explanation).toEqual<Explanation>({
      decision: {
        action: "require_approval",
        ruleId: "writes",
        message: undefined,
        approval: { reason: undefined, waitSeconds: undefined, approvers: undefined },
        policyHash: policy.hash,
      },
      error: undefined,
      rules: [
        { ruleId: "other-tool", line: 4, outcome: "tool_not_matched", when: undefined },
        {
          ruleId: "selects",
          line: 7,
          outcome: "condition_false",
          when: group("all", "false", [
            leaf("sql", "starts_with", "false", "unsatisfied", 1),
            leaf("sql", "not_contains", "not_evaluated", undefined, undefined),
            group("any", "not_evaluated", []),
          ]),
        },
        {
          ruleId: "writes",
          line: 22,
          outcome: "matched",
          when: group("not", "true", [leaf("sql", "starts_with", "false", "unsatisfied", 1)]),
        },
      ],
    });
  });

  it("shows which condition settled all and any, and which were not needed", () => {
    const allowed = explain(policy, call("query", { sql: "select 1", limit: 10 }));
    expect(allowed.decision).toMatchObject({ action: "allow", ruleId: "selects" });
    expect(allowed.rules).toHaveLength(2);
    expect(allowed.rules[1]).toEqual({
      ruleId: "selects",
      line: 7,
      outcome: "matched",
      when: group("all", "true", [
        leaf("sql", "starts_with", "true", "satisfied", 1),
        leaf("sql", "not_contains", "true", "satisfied", 1),
        group("any", "true", [
          leaf("limit", "lte", "true", "satisfied", 1),
          leaf("limit", "exists", "not_evaluated", undefined, undefined),
        ]),
      ]),
    });

    const withoutLimit = explain(policy, call("query", { sql: "select 1" }));
    expect(withoutLimit.rules[1]?.when?.conditions[2]).toEqual(
      group("any", "true", [
        leaf("limit", "lte", "false", "path_not_resolved", 0),
        leaf("limit", "exists", "true", "satisfied", 0),
      ]),
    );

    const tooMany = explain(policy, call("query", { sql: "select 1", limit: 1000 }));
    expect(tooMany.rules[1]?.outcome).toBe("condition_false");
    expect(tooMany.rules[1]?.when?.conditions[2]).toEqual(
      group("any", "false", [
        leaf("limit", "lte", "false", "unsatisfied", 1),
        leaf("limit", "exists", "false", "unsatisfied", 1),
      ]),
    );
    expect(tooMany.decision.ruleId).toBe("writes");
  });

  it("shows a rule without when, the default, and stops at the rule that decided", () => {
    const dropped = explain(policy, call("query", { sql: "drop table t" }));
    expect(dropped.decision).toMatchObject({ action: "deny", ruleId: "rest", message: "No." });
    expect(dropped.rules.map((rule) => [rule.ruleId, rule.outcome])).toEqual([
      ["other-tool", "tool_not_matched"],
      ["selects", "condition_false"],
      ["writes", "condition_false"],
      ["rest", "matched"],
    ]);
    expect(dropped.rules[3]?.when).toBeUndefined();

    const first = explain(policy, call("delete_all", {}));
    expect(first.rules).toEqual([
      { ruleId: "other-tool", line: 4, outcome: "matched", when: undefined },
    ]);

    const none = explain(rules(["id: only", "tool: a", "action: allow"]), call("b", {}));
    expect(none.decision.ruleId).toBe("__default__");
    expect(none.error).toBeUndefined();
    expect(none.rules).toEqual([
      { ruleId: "only", line: 4, outcome: "tool_not_matched", when: undefined },
    ]);
    expect(explain(policyOf("rules: []"), call("b", {}))).toEqual({
      decision: {
        action: "deny",
        ruleId: "__default__",
        message: undefined,
        approval: undefined,
        policyHash: policyOf("rules: []").hash,
      },
      rules: [],
      error: undefined,
    });
  });

  it("shows where an evaluation stopped and why", () => {
    const explanation = explain(policy, call("query", { sql: `select ${LONG}`, limit: 1 }));
    expect(explanation.decision.ruleId).toBe("__error__");
    expect(explanation.error).toBe("condition");
    expect(explanation.rules).toHaveLength(2);
    expect(explanation.rules[1]).toEqual({
      ruleId: "selects",
      line: 7,
      outcome: "indeterminate",
      when: group("all", "indeterminate", [
        leaf("sql", "starts_with", "indeterminate", "normalizer_limit", 1),
        leaf("sql", "not_contains", "not_evaluated", undefined, undefined),
        group("any", "not_evaluated", []),
      ]),
    });
    const middle = explain(
      when(
        "all:",
        "  - arg: n",
        "    equals: 1",
        "  - arg: a",
        "    contains: x",
        "  - arg: b",
        "    exists: true",
      ),
      call("t", { n: 1, a: LONG, b: 1 }),
    );
    expect(middle.rules).toEqual([
      {
        ruleId: "r",
        line: 4,
        outcome: "indeterminate",
        when: group("all", "indeterminate", [
          leaf("n", "equals", "true", "satisfied", 1),
          leaf("a", "contains", "indeterminate", "test_limit", 1),
          leaf("b", "exists", "not_evaluated", undefined, undefined),
        ]),
      },
    ]);
    const under = explain(
      when("not:", "  any:", "    - arg: 'a[*]'", "      equals: 1"),
      call("t", { a: new Array<number>(MAX_WILDCARD_ELEMENTS + 1).fill(0) }),
    );
    expect(under.rules[0]?.when).toEqual(
      group("not", "indeterminate", [
        group("any", "indeterminate", [
          leaf("a[*]", "equals", "indeterminate", "path_limit", undefined),
        ]),
      ]),
    );
  });

  it("never repeats the tool name or any part of the arguments", () => {
    const marker = "Zq9-secret-marker";
    const calls: ToolCall[] = [
      call("query", { sql: `select '${marker}'`, limit: 5, [marker]: marker }),
      call("query", { sql: `drop ${marker}` }),
      call("query", { sql: [marker], limit: marker }),
      call(`delete_${marker}`, { sql: marker }),
      call(marker, { [marker]: [marker] }),
      call("query", marker),
      call(marker.repeat(100), {}),
    ];
    for (const one of calls) {
      const text = JSON.stringify(explain(policy, one));
      expect(text).not.toContain(marker);
      expect(JSON.stringify(evaluate(policy, one))).not.toContain(marker);
    }
  });
});
