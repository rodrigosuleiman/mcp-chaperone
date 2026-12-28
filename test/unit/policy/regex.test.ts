import { RE2JS } from "re2js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ConfigError } from "../../../src/config/index.js";
import {
  compilePattern,
  compileRegex,
  MAX_PATTERN_LENGTH,
  MAX_PATTERN_PROGRAM_SIZE,
  MAX_TESTED_STRING_LENGTH,
  parsePolicy,
  resolvePath,
  testValues,
} from "../../../src/policy/index.js";
import type { JsonValue, Leaf, Policy, Verdict } from "../../../src/policy/index.js";

const YES: Verdict = "satisfied";
const NO: Verdict = "unsatisfied";
const UNKNOWN: Verdict = "indeterminate";

const FILE = "policy.yaml";

function parse(text: string): Policy {
  return parsePolicy(new TextEncoder().encode(text), FILE);
}

/** A policy file with one rule whose `when` is the given YAML lines. */
function fileWith(...lines: string[]): string {
  return [
    "version: 1",
    "default: deny",
    "rules:",
    "  - id: r",
    "    tool: t",
    "    action: allow",
    "    when:",
    ...lines.map((line) => `      ${line}`),
    "",
  ].join("\n");
}

/** A YAML double-quoted scalar that holds exactly `text`. */
function quoted(text: string): string {
  return JSON.stringify(text);
}

/** The test `arg: sql` with a pattern, read from a policy file. */
function leafOf(operator: "matches" | "not_matches", source: string, flags?: string): Leaf {
  const when = parse(
    fileWith(
      "arg: sql",
      `${operator}: ${quoted(source)}`,
      ...(flags === undefined ? [] : [`flags: ${quoted(flags)}`]),
    ),
  ).rules[0]?.when;
  if (when?.kind !== "leaf") {
    throw new Error("expected a single test");
  }
  return when;
}

/** The verdict of a leaf on the arguments of a call. */
function judge(leaf: Leaf, args: JsonValue): Verdict {
  const resolution = resolvePath(leaf.path, args);
  if (resolution.kind !== "values") {
    throw new Error("expected the path to be resolved");
  }
  return testValues(leaf.test, resolution.values);
}

/** The verdict of `matches` with a pattern, read from a policy file, on a string. */
function matches(source: string, text: string, flags?: string): Verdict {
  const verdict = judge(leafOf("matches", source, flags), { sql: text });
  // not_matches is the opposite on every string that can be judged.
  const opposite = judge(leafOf("not_matches", source, flags), { sql: text });
  expect([verdict, opposite].sort()).toEqual([YES, NO].sort());
  return verdict;
}

/** The lines reported for a policy whose only test is `matches` with a pattern. */
function rejection(source: string, operator = "matches"): string[] {
  try {
    parse(fileWith("arg: sql", `${operator}: ${quoted(source)}`));
  } catch (error) {
    if (error instanceof ConfigError) {
      return error.lines();
    }
    throw error;
  }
  throw new Error("expected the policy to be rejected");
}

/** The issue {@link rejection} gives: at the key of the pattern, on line 9, after six spaces. */
function at(message: string, operator = "matches"): string[] {
  return [`${FILE}:9:7: rules[0].when.${operator}: ${message} (rule r)`];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("matching", () => {
  it("RX-01 matches a simple pattern", () => {
    expect(matches("select", "select")).toBe(YES);
    expect(matches("select", "insert")).toBe(NO);
    expect(matches("^(insert|update|delete)\\s", "delete from t")).toBe(YES);
    expect(matches("^(insert|update|delete)\\s", "select 1")).toBe(NO);
    expect(matches("[0-9]{3}-[0-9]{4}", "call 555-0100")).toBe(YES);
    expect(matches("[0-9]{3}-[0-9]{4}", "call 55-0100")).toBe(NO);
    expect(matches("a.c", "abc")).toBe(YES);
    expect(matches("a\\.c", "abc")).toBe(NO);
    expect(matches("", "")).toBe(YES);
    expect(matches("", "anything")).toBe(YES);
    expect(matches("x", "")).toBe(NO);
  });

  it("RX-02 has no implicit anchor: a pattern matches in the middle of the string", () => {
    expect(matches("drop", "select 1; drop table t")).toBe(YES);
    expect(matches("drop", "xdropx")).toBe(YES);
    expect(matches("b", "abc")).toBe(YES);
    expect(matches("^b", "abc")).toBe(NO);
    expect(matches("b$", "abc")).toBe(NO);
    expect(matches("^abc$", "abc")).toBe(YES);
  });

  it("RX-03 ^ and $ anchor on the whole string without the m flag", () => {
    const text = "select 1\ndrop table t\nselect 2";
    expect(matches("^drop", text)).toBe(NO);
    expect(matches("t$", text)).toBe(NO);
    expect(matches("^select 1", text)).toBe(YES);
    expect(matches("select 2$", text)).toBe(YES);
    // $ is the very end: not before a final line feed, as it is in some engines.
    expect(matches("^select$", "select\n")).toBe(NO);
    expect(matches("^select\\n$", "select\n")).toBe(YES);
    expect(matches("^$", "")).toBe(YES);
    expect(matches("^$", "\n")).toBe(NO);
  });

  it("RX-04 the m flag makes ^ and $ match at every line", () => {
    const text = "select 1\ndrop table t\nselect 2";
    expect(matches("^drop", text, "m")).toBe(YES);
    expect(matches("table t$", text, "m")).toBe(YES);
    expect(matches("^drop table t$", text, "m")).toBe(YES);
    expect(matches("^table", text, "m")).toBe(NO);
    expect(matches("^$", "a\n\nb", "m")).toBe(YES);
    // A line ends at a line feed only: a carriage return is a character of the line.
    expect(matches("^drop", "select 1\rdrop", "m")).toBe(NO);
    expect(matches("t$", "drop table t\r\nselect 1", "m")).toBe(NO);
    expect(matches("t\\r$", "drop table t\r\nselect 1", "m")).toBe(YES);
  });

  it("RX-05 the i flag ignores case, outside ASCII too", () => {
    expect(matches("select", "SeLeCt")).toBe(NO);
    expect(matches("select", "SeLeCt", "i")).toBe(YES);
    expect(matches("SELECT", "select", "i")).toBe(YES);
    expect(matches("[a-c]+$", "ABC", "i")).toBe(YES);
    expect(matches("é", "É")).toBe(NO);
    expect(matches("é", "É", "i")).toBe(YES);
    expect(matches("ÀÉÎ", "àéî", "i")).toBe(YES);
    expect(matches("σ", "Σ", "i")).toBe(YES);
    expect(matches("σ", "ς", "i")).toBe(YES);
    expect(matches("ж", "Ж", "i")).toBe(YES);
    // Simple case folding: the Kelvin sign and the long s fold to k and s.
    expect(matches("k", "\u212a", "i")).toBe(YES);
    expect(matches("s", "\u017f", "i")).toBe(YES);
    expect(matches("k", "\u212a")).toBe(NO);
    // One character never folds to two, and the dotted capital I is not an i.
    expect(matches("straße", "STRASSE", "i")).toBe(NO);
    expect(matches("i", "\u0130", "i")).toBe(NO);
  });

  it("RX-06 the s flag makes . match a line feed", () => {
    expect(matches("a.b", "a\nb")).toBe(NO);
    expect(matches("a.b", "a\nb", "s")).toBe(YES);
    expect(matches("select.*from", "select 1\nfrom t")).toBe(NO);
    expect(matches("select.*from", "select 1\nfrom t", "s")).toBe(YES);
    // Only a line feed is left out without the flag.
    expect(matches("a.b", "a\rb")).toBe(YES);
    expect(matches("a.b", "a\u2028b")).toBe(YES);
  });

  it("combines flags, in any order", () => {
    for (const flags of ["ims", "smi", "mis"]) {
      expect(matches("^DROP.table$", "select 1\ndrop\ntable", flags)).toBe(YES);
    }
    expect(matches("^DROP.table$", "select 1\ndrop\ntable", "im")).toBe(NO);
    expect(matches("^DROP.table$", "select 1\ndrop\ntable", "is")).toBe(NO);
    expect(matches("^DROP.table$", "select 1\ndrop\ntable", "ms")).toBe(NO);
  });

  it("RX-07 not_matches on a missing path is unsatisfied", () => {
    const leaf = leafOf("not_matches", "drop");
    expect(judge(leaf, {})).toBe(NO);
    expect(judge(leaf, { other: "select 1" })).toBe(NO);
    expect(judge(leafOf("matches", "drop"), {})).toBe(NO);
    expect(judge(leaf, { sql: "select 1" })).toBe(YES);
  });

  it("RX-08 matches on a value that is not a string is unsatisfied, and so is not_matches", () => {
    const values: JsonValue[] = [7, true, null, ["select 1"], { text: "select 1" }];
    for (const value of values) {
      expect(judge(leafOf("matches", "."), { sql: value })).toBe(NO);
      expect(judge(leafOf("matches", ""), { sql: value })).toBe(NO);
      expect(judge(leafOf("not_matches", "drop"), { sql: value })).toBe(NO);
    }
    // Nothing is turned into text to be matched.
    expect(judge(leafOf("matches", "^7$"), { sql: 7 })).toBe(NO);
    expect(judge(leafOf("matches", "^7$"), { sql: "7" })).toBe(YES);
    expect(judge(leafOf("matches", "true"), { sql: true })).toBe(NO);
    expect(judge(leafOf("matches", "null"), { sql: null })).toBe(NO);
  });

  // A backtracking engine needs more steps than there are atoms in the
  // universe for these. Nothing is asserted about how long they take: with
  // such an engine the test would not finish at all.
  it("RX-09 the classic catastrophic pattern (a+)+$ against 50,000 a and a ! finishes", () => {
    const text = `${"a".repeat(50_000)}!`;
    expect(matches("(a+)+$", text)).toBe(NO);
    expect(matches("(a+)+$", text.slice(0, -1))).toBe(YES);
    expect(matches("^(a+)+$", text)).toBe(NO);
    expect(matches("(a*)*$", text)).toBe(YES);
    expect(matches("^(a*)*b", text)).toBe(NO);
  });

  it("RX-10 (a|aa)+$ and (.*a){20} against 50,000 a and a ! finish", () => {
    const text = `${"a".repeat(50_000)}!`;
    expect(matches("(a|aa)+$", text)).toBe(NO);
    expect(matches("(a|aa)+$", text.slice(0, -1))).toBe(YES);
    expect(matches("(.*a){20}", text)).toBe(YES);
    expect(matches("(.*a){20}$", text)).toBe(NO);
    expect(matches("(.*a){20}", `${"b".repeat(50_000)}${"a".repeat(19)}`)).toBe(NO);
    expect(matches("(.*a){20}", "ab".repeat(20))).toBe(YES);
    expect(matches("^(([a-z])+.)+[A-Z]([a-z])+$", text)).toBe(NO);
    expect(matches("(x+x+)+y", "x".repeat(50_000))).toBe(NO);
  });

  it("RX-11 a string above the size limit is indeterminate", () => {
    expect(MAX_TESTED_STRING_LENGTH).toBe(262_144);
    const atLimit = `${"a".repeat(MAX_TESTED_STRING_LENGTH - 1)}b`;
    const above = `${atLimit}c`;
    for (const operator of ["matches", "not_matches"] as const) {
      for (const [source, flags] of [["b$"], ["^a"], ["x"], ["B", "i"], ["^"]] as const) {
        const leaf = leafOf(operator, source, flags);
        expect(judge(leaf, { sql: atLimit })).not.toBe(UNKNOWN);
        expect(judge(leaf, { sql: above })).toBe(UNKNOWN);
      }
    }
    expect(matches("b$", atLimit)).toBe(YES);
    // The limit is in UTF-16 code units: a character outside the BMP counts as two.
    const pairs = "\u{1F600}".repeat(MAX_TESTED_STRING_LENGTH / 2);
    expect(matches("^.", pairs)).toBe(YES);
    expect(judge(leafOf("matches", "^."), { sql: `${pairs}a` })).toBe(UNKNOWN);
    // With a wildcard, one string above the limit leaves the whole test undecided.
    const wild = parse(fileWith("arg: q[*]", "matches: a")).rules[0]?.when as Leaf;
    expect(judge(wild, { q: ["a", above] })).toBe(UNKNOWN);
    expect(judge(wild, { q: [above, "a"] })).toBe(UNKNOWN);
    expect(judge(wild, { q: ["a", atLimit] })).toBe(YES);
  });

  it("RX-12 compiles each pattern once, when the policy is loaded", () => {
    const compile = vi.spyOn(RE2JS, "compile");
    const policy = parse(
      fileWith(
        "all:",
        "  - {arg: sql, matches: '^select\\s', flags: i}",
        "  - {arg: sql, not_matches: ';'}",
        "  - {arg: sql, contains: from}",
        "  - {any: [{arg: sql, matches: 'from\\s+t$'}, {not: {arg: n, matches: x}}]}",
      ),
    );
    expect(compile).toHaveBeenCalledTimes(4);
    expect(compile.mock.calls.map(([source]) => source)).toEqual([
      "^select\\s",
      ";",
      "from\\s+t$",
      "x",
    ]);

    const leaves: Leaf[] = [];
    const collect = (condition: NonNullable<Policy["rules"][number]["when"]>): void => {
      if (condition.kind === "leaf") {
        leaves.push(condition);
      } else if (condition.kind === "not") {
        collect(condition.condition);
      } else {
        condition.conditions.forEach(collect);
      }
    };
    collect(policy.rules[0]?.when as Leaf);
    expect(leaves).toHaveLength(5);

    compile.mockClear();
    for (let run = 0; run < 1000; run += 1) {
      const args = { sql: `SELECT ${String(run)} from t`, n: "x" };
      expect(leaves.map((leaf) => judge(leaf, args))).toEqual([YES, YES, YES, YES, YES]);
    }
    expect(compile).not.toHaveBeenCalled();
  });

  it("RX-13 Unicode classes work", () => {
    expect(matches("^\\p{L}+$", "héllo")).toBe(YES);
    expect(matches("^\\p{L}+$", "héllo1")).toBe(NO);
    expect(matches("^\\pL+$", "Ωμέγα")).toBe(YES);
    expect(matches("\\p{Lu}", "abc")).toBe(NO);
    expect(matches("\\p{Lu}", "abC")).toBe(YES);
    expect(matches("\\p{Greek}", "abcσ")).toBe(YES);
    expect(matches("\\p{Greek}", "abc")).toBe(NO);
    expect(matches("\\p{Cyrillic}", "pаypal")).toBe(YES);
    expect(matches("\\P{L}", "abc")).toBe(NO);
    expect(matches("^[^\\p{N}]+$", "abc٣")).toBe(NO);
    expect(matches("\\p{Nd}", "٣")).toBe(YES);
    // A character outside the BMP is one character, in a class and for the dot.
    expect(matches("^.$", "\u{1F600}")).toBe(YES);
    expect(matches("^[\\x{1F600}-\\x{1F64F}]$", "\u{1F600}")).toBe(YES);
    expect(matches("^\\p{So}$", "\u{1F600}")).toBe(YES);
    // A class that does not exist rejects the file: it never matches nothing in silence.
    expect(rejection("\\p{Nope}")).toEqual(
      at("is not a valid regular expression: invalid character class range"),
    );
  });

  it("RX-14 \\s is ASCII white space only; Unicode spaces need a class of their own", () => {
    for (const space of [" ", "\t", "\n", "\r", "\f"]) {
      expect(matches("^select\\s+1$", `select${space}1`)).toBe(YES);
    }
    // U+00A0 no-break space, U+2003 em space, U+3000 ideographic space, U+000B vertical tab.
    for (const space of ["\u00a0", "\u2003", "\u3000", "\u2028", "\v"]) {
      expect(matches("^select\\s+1$", `select${space}1`)).toBe(NO);
      expect(matches("\\s", space)).toBe(NO);
      expect(matches("\\S", space)).toBe(YES);
    }
    for (const space of ["\u00a0", "\u2003", "\u3000", "\u2028", " ", "\t"]) {
      expect(matches("^select[\\s\\p{Z}]+1$", `select${space}1`)).toBe(YES);
    }
    // The same goes for the other ASCII-only classes.
    expect(matches("\\d", "٣")).toBe(NO);
    expect(matches("\\w", "é")).toBe(NO);
    expect(matches("\\bdrop\\b", "édropé")).toBe(YES);
  });

  it("matches code points, lone surrogates included, and never fails on them", () => {
    expect(matches("^.$", "\ud83d")).toBe(YES);
    expect(matches("^..$", "\ud83d\ud83d")).toBe(YES);
    expect(matches("a", "\udc00a\ud800")).toBe(YES);
    expect(matches("^[^a]$", "\udc00")).toBe(YES);
    expect(matches("\\x00", "a\u0000b")).toBe(YES);
  });

  it("gives the same answer every time, whatever was matched in between", () => {
    const leaf = leafOf("matches", "(a|b)*a(a|b){12}$");
    const texts = Array.from({ length: 200 }, (_, index) =>
      index.toString(2).replaceAll("0", "a").replaceAll("1", "b").padStart(16, "b"),
    );
    const first = texts.map((text) => judge(leaf, { sql: text }));
    const again = [...texts].reverse().map((text) => judge(leaf, { sql: text }));
    expect(again.reverse()).toEqual(first);
    expect(first).toEqual(texts.map((text) => (text.at(-13) === "a" ? YES : NO)));
  });
});

describe("loading a pattern", () => {
  it("PL-16 rejects an invalid pattern, with the line and column of the pattern", () => {
    const invalid = "is not a valid regular expression";
    const cases: [string, string][] = [
      ["(abc", "missing closing )"],
      ["abc)", "unexpected )"],
      ["[abc", "missing closing ]"],
      ["a**", "invalid nested repetition operator"],
      ["a++", "invalid nested repetition operator"],
      ["*a", "missing argument to repetition operator"],
      ["a{2,1}", "invalid repeat count"],
      ["a{1001}", "invalid repeat count"],
      ["(a{1000}){1000}", "invalid repeat count"],
      ["[b-a]", "invalid character class range"],
      ["[[:nope:]]", "invalid character class range"],
      ["a\\", "trailing backslash at end of expression"],
      ["\\u0041", "invalid escape sequence"],
      ["\\Z", "invalid escape sequence"],
      ["\\cA", "invalid escape sequence"],
      ["(?<n>a)(?<n>b)", "duplicate capture group name"],
      ["(?>a)", "invalid or unsupported Perl syntax"],
      ["(?#note)a", "invalid or unsupported Perl syntax"],
      ["(?x)a", "invalid or unsupported Perl syntax"],
      ["(?<n", "invalid named capture"],
    ];
    for (const [source, reason] of cases) {
      expect(rejection(source)).toEqual(at(`${invalid}: ${reason}`));
      expect(rejection(source, "not_matches")).toEqual(at(`${invalid}: ${reason}`, "not_matches"));
    }
  });

  it("PL-17 rejects lookahead, lookbehind and backreferences, with the line and column", () => {
    const cases: [string, string][] = [
      ["select(?= )", "lookahead is not supported"],
      ["^(?!drop)", "lookahead is not supported"],
      ["a(?=b(?=c))", "lookahead is not supported"],
      ["(?<=drop )table", "lookbehind is not supported"],
      ["(?<!create )table", "lookbehind is not supported"],
      ["(a)\\1", "backreferences are not supported"],
      ["(a)(b)\\2", "backreferences are not supported"],
      ["(['\"]).*\\1", "backreferences are not supported"],
      ["(?<quote>')x\\k<quote>", "backreferences are not supported"],
      // The engine does not tell this spelling of a backreference from other unknown groups.
      [
        "(?P<quote>')x(?P=quote)",
        "is not a valid regular expression: invalid or unsupported Perl syntax",
      ],
    ];
    for (const [source, message] of cases) {
      expect(rejection(source)).toEqual(at(message));
      expect(rejection(source, "not_matches")).toEqual(at(message, "not_matches"));
    }
    // Escaped, the same characters are a literal and the pattern loads.
    expect(matches("\\(\\?=a\\)", "x(?=a)")).toBe(YES);
    expect(matches("\\\\1", "a\\1")).toBe(YES);
    expect(matches("[(?=]", "=")).toBe(YES);
  });

  it("rejects a pattern in any rule and at any depth, each with its own place", () => {
    const text = [
      "version: 1",
      "default: deny",
      "rules:",
      "  - id: first",
      "    tool: t",
      "    action: allow",
      "    when: {arg: a, matches: 'ok'}",
      "  - id: second",
      "    tool: t",
      "    action: deny",
      "    when:",
      "      any:",
      "        - {arg: a, matches: '(?=x)'}",
      "        - not: {arg: b, not_matches: '(x', flags: i}",
      "        - {arg: c, matches: '(', flags: g}",
      "",
    ].join("\n");
    let lines: string[] = [];
    try {
      parse(text);
    } catch (error) {
      lines = (error as ConfigError).lines();
    }
    expect(lines).toEqual([
      `${FILE}:13:20: rules[1].when.any[0].matches: lookahead is not supported (rule second)`,
      `${FILE}:14:25: rules[1].when.any[1].not.not_matches: is not a valid regular expression: missing closing ) (rule second)`,
      // A pattern is not compiled when its flags are wrong: one problem is reported, not two.
      `${FILE}:15:34: rules[1].when.any[2].flags: must hold only the letters i, m, s, each at most once (rule second)`,
    ]);
  });

  it("never repeats the pattern in an error", () => {
    const secret = "hunter2";
    const sources = [
      `${secret}(`,
      `(?=${secret})`,
      `(?<=${secret})`,
      `(${secret})\\1`,
      `(?<${secret}>a)(?<${secret}>b)`,
      `[${secret}`,
      `\\p{${secret}}`,
      `${secret}{2,1}`,
      `(${secret}){1000}`,
      `${secret}\\`,
    ];
    for (const source of sources) {
      const lines = rejection(source);
      expect(lines).toHaveLength(1);
      expect(lines.join("\n")).not.toContain(secret);
      const compilation = compilePattern(source, "");
      expect(compilation.ok).toBe(false);
      expect(JSON.stringify(compilation)).not.toContain(secret);
    }
  });

  it("rejects a pattern that compiles to too many instructions, and loads one at the limit", () => {
    expect(MAX_PATTERN_PROGRAM_SIZE).toBe(2000);
    const message = "is too complex: it compiles to more than 2000 instructions";
    expect(rejection("(\\w+\\s*){1,1000}")).toEqual(at(message));
    expect(rejection("(\\w+\\s*){1,1000}", "not_matches")).toEqual(at(message, "not_matches"));
    expect(rejection("((a{10}){10}){10}b{1000}")).toEqual(at(message));
    expect(rejection("[a-z]{1000}[0-9]{1000}")).toEqual(at(message));
    // A repetition of n is n instructions, plus one around the whole match and one to end.
    expect(RE2JS.compile("a{999}a{999}").programSize()).toBe(MAX_PATTERN_PROGRAM_SIZE);
    expect(matches("a{999}a{999}", "a".repeat(1998))).toBe(YES);
    expect(matches("a{999}a{999}", "a".repeat(1997))).toBe(NO);
    expect(RE2JS.compile("a{999}a{999}a").programSize()).toBe(MAX_PATTERN_PROGRAM_SIZE + 1);
    expect(rejection("a{999}a{999}a")).toEqual(at(message));
  });

  it("loads the longest pattern without counted repetition, whatever it is made of", () => {
    const fill = (unit: string): string =>
      unit.repeat(Math.floor(MAX_PATTERN_LENGTH / unit.length));
    const sources = [
      fill("a"),
      fill("a?"),
      fill("a*"),
      fill("()"),
      fill("(a)"),
      fill("(a|)"),
      fill(".*"),
      fill("a*?"),
      fill("[ab]"),
      fill("\\b"),
      fill("\\pL"),
      fill("(?i:k)"),
      `(?i)${fill("drop|")}x`,
    ];
    for (const source of sources) {
      expect(source.length).toBeGreaterThan(MAX_PATTERN_LENGTH - 8);
      const compilation = compilePattern(source, "ims");
      expect(compilation.ok).toBe(true);
      expect(RE2JS.compile(source).programSize()).toBeLessThanOrEqual(MAX_PATTERN_PROGRAM_SIZE);
    }
  });

  it("loads the syntax a policy is likely to use", () => {
    const sources = [
      "^select\\s",
      "^(insert|update|delete)\\s",
      "(?i)drop\\s+table",
      "(?P<verb>get|list)_(?P<noun>\\w+)",
      "(?<verb>get|list)",
      "(?:a|b)+?c",
      "^/srv/data/[^/]+\\.csv$",
      "\\bdrop\\b",
      "\\A\\d{1,3}(\\.\\d{1,3}){3}\\z",
      "[[:alpha:]][[:^digit:]]",
      "\\x41\\x{1F600}\\n\\t\\0",
      "\\Qa.b\\E",
      "(?s:.)(?m:^)(?U)a+",
    ];
    for (const source of sources) {
      expect(compilePattern(source, "").ok).toBe(true);
    }
  });

  it("keeps the compiled pattern frozen in a frozen policy, and usable", () => {
    const leaf = leafOf("matches", "^a", "i");
    expect(leaf.test).toMatchObject({ operator: "matches", value: "^a", flags: "i" });
    expect(Object.isFrozen(leaf.test)).toBe(true);
    if (leaf.test.operator !== "matches") {
      throw new Error("expected a pattern test");
    }
    expect(Object.isFrozen(leaf.test.pattern)).toBe(true);
    expect(Object.keys(leaf.test.pattern)).toEqual(["test"]);
    expect(leaf.test.pattern.test("Abc")).toBe(true);
    expect(leaf.test.pattern.test("bca")).toBe(false);
  });
});

describe("compilePattern", () => {
  it("ignores a flag it does not know, which the loader never passes on", () => {
    const compilation = compilePattern("^A.b$", "gixy");
    if (!compilation.ok) {
      throw new Error("expected a valid pattern");
    }
    expect(compilation.pattern.test("a\tB")).toBe(true);
    expect(compilation.pattern.test("a\nB")).toBe(false);
  });

  it("reports an engine failure that is not a syntax error with fixed wording", () => {
    vi.spyOn(RE2JS, "compile").mockImplementation(() => {
      throw new Error("internal: hunter2");
    });
    expect(compilePattern("a", "")).toEqual({
      ok: false,
      message: "is not a valid regular expression",
    });
  });

  it("does not pass on a description of a syntax error that it does not know", async () => {
    const { RE2JSSyntaxException } = await import("re2js");
    vi.spyOn(RE2JS, "compile").mockImplementation(() => {
      throw new RE2JSSyntaxException("something about hunter2", "hunter2");
    });
    expect(compilePattern("a", "")).toEqual({
      ok: false,
      message: "is not a valid regular expression",
    });
    vi.spyOn(RE2JS, "compile").mockImplementation(() => {
      throw new RE2JSSyntaxException("invalid escape sequence");
    });
    expect(compilePattern("a", "")).toEqual({
      ok: false,
      message: "is not a valid regular expression: invalid escape sequence",
    });
  });
});

describe("regex: the engine's own object", () => {
  it("is what compilePattern matches with, and says where a match is", () => {
    const compiled = compileRegex("b+", "i");
    expect(compiled.ok).toBe(true);
    if (compiled.ok) {
      const matcher = compiled.regex.matcher("aBb");
      expect(matcher.find()).toBe(true);
      expect([matcher.start(), matcher.end()]).toEqual([1, 3]);
    }
  });

  it("refuses what compilePattern refuses, with the same words", () => {
    for (const source of ["(", "a(?=b)", "(a)\\1", "[a-z]{1000}[0-9]{1000}"]) {
      const compiled = compileRegex(source, "");
      expect(compiled.ok).toBe(false);
      expect(compiled).toEqual(compilePattern(source, ""));
    }
  });
});
