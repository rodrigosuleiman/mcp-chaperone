import { describe, expect, it } from "vitest";

import {
  MAX_COMBINING_SEQUENCE,
  MAX_NORMALIZED_STRING_LENGTH,
  MAX_TESTED_STRING_LENGTH,
  normalizeValue,
  NORMALIZERS,
  parsePolicy,
  testValue,
} from "../../../src/policy/index.js";
import type { JsonValue, Leaf, Normalization, Normalizer } from "../../../src/policy/index.js";

const UNUSABLE: Normalization = { outcome: "unusable" };
const INDETERMINATE: Normalization = { outcome: "indeterminate" };

/** The only test of a policy file whose `when` is the given YAML lines. */
function leafOf(...lines: string[]): Leaf {
  const text = [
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
  const when = parsePolicy(new TextEncoder().encode(text), "policy.yaml").rules[0]?.when;
  if (when?.kind !== "leaf") {
    throw new Error("expected a single test");
  }
  return when;
}

const lists = new Map<string, readonly Normalizer[]>();

/** The normalizers of a test, as the loader reads them from a policy file. */
function listed(...names: Normalizer[]): readonly Normalizer[] {
  const key = names.join(", ");
  let list = lists.get(key);
  if (list === undefined) {
    list = leafOf("arg: sql", `normalize: [${key}]`, "exists: true").normalize;
    lists.set(key, list);
  }
  return list;
}

/** What the normalizers make of a string, which must be a string. */
function normalized(names: Normalizer | readonly Normalizer[], text: string): string {
  const result = normalizeValue(listed(...(typeof names === "string" ? [names] : names)), text);
  if (result.outcome !== "value" || typeof result.value !== "string") {
    throw new Error(`expected a string, got ${result.outcome}`);
  }
  return result.value;
}

function outcome(names: Normalizer | readonly Normalizer[], value: JsonValue): Normalization {
  return normalizeValue(listed(...(typeof names === "string" ? [names] : names)), value);
}

/** Every character that counts as white space, by code point. */
const SPACES = [
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
  0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
].map((code) => String.fromCharCode(code));

const NBSP = "\u00a0";
const EM_SPACE = "\u2003";
const BOM = "\ufeff";
const ZERO_WIDTH_SPACE = "\u200b";

describe("trim", () => {
  it("NM-01 removes space, tab, line feed, no-break space, em space and U+FEFF at both ends", () => {
    for (const space of [" ", "\t", "\n", NBSP, EM_SPACE, BOM]) {
      expect(normalized("trim", `${space}select 1${space}`)).toBe("select 1");
    }
    expect(
      normalized("trim", ` \t\n${NBSP}${EM_SPACE}${BOM}select 1${BOM}${EM_SPACE}${NBSP}\n\t `),
    ).toBe("select 1");
  });

  it("removes every Unicode white space character, and leaves the ones inside alone", () => {
    for (const space of SPACES) {
      expect(normalized("trim", `${space}a${space}b${space}`)).toBe(`a${space}b`);
    }
    expect(normalized("trim", SPACES.join(""))).toBe("");
    expect(normalized("trim", "")).toBe("");
    expect(normalized("trim", "a")).toBe("a");
  });

  it("does not take a zero-width character for white space", () => {
    for (const character of [
      ZERO_WIDTH_SPACE,
      "\u200c",
      "\u200d",
      "\u2060",
      "\u180e",
      "\u001f",
      "\0",
    ]) {
      expect(normalized("trim", `${character}a${character}`)).toBe(`${character}a${character}`);
      expect(normalized("collapse_whitespace", `a${character}${character}b`)).toBe(
        `a${character}${character}b`,
      );
    }
  });

  it("counts as white space exactly what Unicode does, plus U+FEFF", () => {
    const unicode = /^[\p{White_Space}\uFEFF]$/u;
    const mine: string[] = [];
    for (let code = 0; code <= 0xffff; code += 1) {
      const character = String.fromCharCode(code);
      const removed = normalized("trim", character) === "";
      expect(removed, `U+${code.toString(16)}`).toBe(unicode.test(character));
      expect(normalized("collapse_whitespace", character)).toBe(removed ? " " : character);
      if (removed) {
        mine.push(character);
      }
    }
    expect(mine).toEqual(SPACES);
    // No white space lives outside the Basic Multilingual Plane.
    expect(normalized("trim", "\u{1f600}a\u{e0020}")).toBe("\u{1f600}a\u{e0020}");
  });
});

describe("lower", () => {
  it("NM-02 lowers ASCII and other scripts, with a fixed result for İ and ß", () => {
    expect(normalized("lower", "SELECT * FROM Users")).toBe("select * from users");
    expect(normalized("lower", "ÉCOLE ÀÇÑ")).toBe("école àçñ");
    expect(normalized("lower", "ΑΒΓ ДЖЯ")).toBe("αβγ джя");
    // U+0130 becomes an i and a combining dot above: two characters, not one.
    expect(normalized("lower", "İ")).toBe("i\u0307");
    expect(normalized("lower", "ß")).toBe("ß");
    expect(normalized("lower", "\u1e9e")).toBe("ß");
    expect(normalized("lower", "select 1")).toBe("select 1");
  });

  it("does not depend on the locale: I is always i", () => {
    // In a Turkish locale `I` would become a dotless ı.
    expect(normalized("lower", "TITLE I")).toBe("title i");
    expect(normalized("lower", "ı")).toBe("ı");
  });

  it("leaves a lone surrogate where it is", () => {
    expect(normalized("lower", "A\ud800B")).toBe("a\ud800b");
  });
});

describe("collapse_whitespace", () => {
  it("NM-03 turns a mixed run of white space into one space", () => {
    expect(normalized("collapse_whitespace", `select \t\n${NBSP}${EM_SPACE}  1`)).toBe("select 1");
    expect(normalized("collapse_whitespace", "a  b\t\tc\r\nd")).toBe("a b c d");
    expect(normalized("collapse_whitespace", SPACES.join(""))).toBe(" ");
  });

  it("turns a single white space character into a space too", () => {
    for (const space of SPACES) {
      expect(normalized("collapse_whitespace", `a${space}b`)).toBe("a b");
    }
  });

  it("keeps one space at each end: trimming is another normalizer", () => {
    expect(normalized("collapse_whitespace", "  a  ")).toBe(" a ");
    expect(normalized(["collapse_whitespace", "trim"], "\n\t a \u3000 b \n")).toBe("a b");
    expect(normalized("collapse_whitespace", "")).toBe("");
    expect(normalized("collapse_whitespace", "ab")).toBe("ab");
    expect(normalized("collapse_whitespace", "a b")).toBe("a b");
  });

  it("makes every Unicode space into what \\s matches in a pattern", () => {
    const leaf = leafOf(
      "arg: sql",
      "normalize: [collapse_whitespace, trim]",
      "matches: '^select\\sfoo$'",
    );
    for (const space of SPACES) {
      const text = `${space}select${space}foo${space}`;
      const result = normalizeValue(leaf.normalize, text);
      expect(result).toEqual({ outcome: "value", value: "select foo" });
      expect(testValue(leaf.test, (result as { value: JsonValue }).value)).toBe("satisfied");
      // The pattern alone only knows the ASCII ones, and not even all of them.
      const alone = testValue(leaf.test, `select${space}foo`);
      expect(alone).toBe(" \t\n\f\r".includes(space) ? "satisfied" : "unsatisfied");
    }
  });
});

describe("nfkc", () => {
  it("NM-04 turns fullwidth letters into ASCII", () => {
    expect(normalized("nfkc", "ｓｅｌｅｃｔ")).toBe("select");
    expect(normalized("nfkc", "ＤＲＯＰ　ＴＡＢＬＥ；")).toBe("DROP TABLE;");
    expect(normalized("nfkc", "ﬁle ①")).toBe("file 1");
    expect(normalized("nfkc", "/workspace/．．/etc")).toBe("/workspace/../etc");
  });

  it("NM-05 composes a letter and its combining mark", () => {
    expect(normalized("nfkc", "e\u0301")).toBe("\u00e9");
    expect(normalized("nfkc", "A\u030a")).toBe("\u00c5");
    expect(normalized("nfkc", "\u00e9")).toBe("\u00e9");
  });

  it("NM-06 does not turn Cyrillic or Greek look-alikes into Latin letters", () => {
    // U+0455, U+0435 and U+0441 look like s, e and c.
    const disguised = "\u0455\u0435l\u0435\u0441t";
    expect(normalized("nfkc", disguised)).toBe(disguised);
    expect(normalized("nfkc", disguised)).not.toBe("select");
    expect(normalized("nfkc", "\u039f")).toBe("\u039f");
  });

  it("turns Unicode spaces into ordinary ones", () => {
    expect(normalized("nfkc", `a${NBSP}b${EM_SPACE}c\u3000d`)).toBe("a b c d");
  });

  it("leaves a lone surrogate where it is", () => {
    expect(normalized("nfkc", "ａ\udc00ｂ")).toBe("a\udc00b");
  });

  it("puts a bounded run of combining marks in order, and refuses a longer one", () => {
    const acute = "\u0301";
    const below = "\u0316";
    expect(normalized("nfkc", `a${acute}${below}`)).toBe(`\u00e1${below}`);
    const most = `a${below.repeat(MAX_COMBINING_SEQUENCE)}`;
    expect(normalized("nfkc", most)).toBe(most);
    expect(outcome("nfkc", `a${below.repeat(MAX_COMBINING_SEQUENCE + 1)}`)).toEqual(INDETERMINATE);
    expect(outcome("nfkc", acute.repeat(MAX_COMBINING_SEQUENCE + 1))).toEqual(INDETERMINATE);
    // Marks outside the Basic Multilingual Plane are one character each.
    expect(normalized("nfkc", `a${"\u{1d165}".repeat(MAX_COMBINING_SEQUENCE)}`)).toHaveLength(
      1 + 2 * MAX_COMBINING_SEQUENCE,
    );
    expect(outcome("nfkc", "\u{1d165}".repeat(MAX_COMBINING_SEQUENCE + 1))).toEqual(INDETERMINATE);
    // Only nfkc sorts marks: the others take the same text.
    expect(normalized("lower", acute.repeat(MAX_COMBINING_SEQUENCE + 1))).toHaveLength(
      MAX_COMBINING_SEQUENCE + 1,
    );
  });

  it("refuses the text that would keep normalization busy, and finishes on the longest it takes", () => {
    // Sorting one run of marks takes time quadratic in its length. With runs
    // of this size the first two would take tens of seconds; nothing is
    // asserted about how long the last one takes.
    const acute = "\u0301";
    const below = "\u0316";
    const half = MAX_NORMALIZED_STRING_LENGTH / 2;
    expect(outcome("nfkc", `a${acute.repeat(half)}${below.repeat(half - 1)}`)).toEqual(
      INDETERMINATE,
    );
    // Halfwidth sound marks are letters that become combining marks.
    const mixed = `${acute.repeat(15)}\uff9e${below.repeat(15)}`;
    expect(outcome("nfkc", mixed.repeat(8000))).toEqual(INDETERMINATE);

    const run = `a${acute.repeat(MAX_COMBINING_SEQUENCE / 2)}${below.repeat(MAX_COMBINING_SEQUENCE / 2)}`;
    const longest = run.repeat(Math.floor(MAX_NORMALIZED_STRING_LENGTH / run.length));
    expect(normalized("nfkc", longest).length).toBeLessThanOrEqual(longest.length);
  });

  it(
    "counts toward the run every character that becomes combining marks only",
    { timeout: 120_000 },
    () => {
      // A character has a non-zero combining class exactly when normalization
      // moves it across one of these two marks, whose classes are the lowest
      // and one of the highest.
      const reorders = (mark: string): boolean =>
        `a${mark}\u0334`.normalize("NFD") !== `a${mark}\u0334` ||
        `a\u0301${mark}`.normalize("NFD") !== `a\u0301${mark}`;
      let found = 0;
      for (let code = 0; code <= 0x10ffff; code += 1) {
        if (code >= 0xd800 && code <= 0xdfff) {
          continue;
        }
        const character = String.fromCodePoint(code);
        if (code < 0x300 || !Array.from(character.normalize("NFKD")).every(reorders)) {
          continue;
        }
        found += 1;
        expect(
          outcome("nfkc", `a${character.repeat(MAX_COMBINING_SEQUENCE + 1)}`),
          `U+${code.toString(16)}`,
        ).toEqual(INDETERMINATE);
      }
      // Several hundred, whatever the version of Unicode: the check did look.
      expect(found).toBeGreaterThan(800);
    },
  );
});

describe("the order of normalizers", () => {
  it("NM-07 lower and trim commute; nfkc before lower is not lower alone", () => {
    const text = `  ${NBSP}SeLeCt 1\t`;
    expect(normalized(["lower", "trim"], text)).toBe("select 1");
    expect(normalized(["trim", "lower"], text)).toBe("select 1");

    const fullwidth = "ＳＥＬＥＣＴ";
    expect(normalized(["nfkc", "lower"], fullwidth)).toBe("select");
    expect(normalized("lower", fullwidth)).toBe("ｓｅｌｅｃｔ");
    expect(normalized(["lower", "nfkc"], fullwidth)).toBe("select");
  });

  it("applies them in the order written", () => {
    // Decoding first exposes the dots; normalizing the path first does not.
    expect(normalized(["url_decode", "path"], "/workspace/%2e%2e/etc")).toBe("/etc");
    expect(normalized(["path", "url_decode"], "/workspace/%2e%2e/etc")).toBe("/workspace/../etc");
    // A comment is only a comment before its dashes are something else.
    expect(
      normalized(["strip_sql_comments", "collapse_whitespace", "trim", "lower"], "SELECT 1 -- x\n"),
    ).toBe("select 1");
    expect(normalized(["nfkc", "strip_sql_comments"], "select 1 －－ x")).toBe("select 1 ");
    expect(normalized(["strip_sql_comments", "nfkc"], "select 1 －－ x")).toBe("select 1 -- x");
  });

  it("applies a normalizer as many times as it is listed", () => {
    expect(normalized(["url_decode", "url_decode"], "%252e")).toBe(".");
    expect(normalized(["trim", "trim"], " a ")).toBe("a");
  });
});

describe("values that are not strings", () => {
  const others: JsonValue[] = [null, true, false, 0, 1.5, [], ["a"], {}, { a: "b" }];

  it("NM-08 a normalizer on a value that is not a string makes it unusable", () => {
    for (const name of NORMALIZERS) {
      for (const value of others) {
        expect(outcome(name, value)).toEqual(UNUSABLE);
      }
    }
    expect(outcome(["trim", "lower"], 5)).toEqual(UNUSABLE);
  });

  it("gives back any value untouched when there is no normalizer", () => {
    for (const value of [...others, "", " A "]) {
      const result = normalizeValue([], value);
      expect(result.outcome).toBe("value");
      expect((result as { value: JsonValue }).value).toBe(value);
    }
    const long = "a".repeat(MAX_NORMALIZED_STRING_LENGTH + 1);
    expect(normalizeValue([], long)).toEqual({ outcome: "value", value: long });
  });

  it("concludes nothing from a value that is not JSON", () => {
    for (const value of [undefined, Number.NaN, Number.POSITIVE_INFINITY, 1n, () => "a"]) {
      expect(outcome("trim", value as unknown as JsonValue)).toEqual(INDETERMINATE);
    }
  });

  it("never calls anything a value holds", () => {
    const trap = {
      toString: () => {
        throw new Error("called");
      },
      get length(): number {
        throw new Error("read");
      },
    };
    for (const name of NORMALIZERS) {
      expect(outcome(name, trap as unknown as JsonValue)).toEqual(UNUSABLE);
    }
  });
});

describe("strip_sql_comments", () => {
  const strip = (text: string): string => normalized("strip_sql_comments", text);

  it("NM-09 removes a line comment up to the end of the line", () => {
    expect(strip("select 1 -- x")).toBe("select 1 ");
    expect(strip("select 1 -- x\nfrom t")).toBe("select 1 \nfrom t");
    expect(strip("-- x\nDROP TABLE users")).toBe("\nDROP TABLE users");
    expect(strip("--")).toBe("");
    expect(strip("a--b--c\nd")).toBe("a\nd");
    expect(strip("a - b")).toBe("a - b");
  });

  it("NM-10 removes a block comment", () => {
    expect(strip("select /* x */ 1")).toBe("select  1");
    expect(strip("/* x */ DROP TABLE users")).toBe(" DROP TABLE users");
    expect(strip("select 1 /* ; DROP TABLE x */")).toBe("select 1 ");
    expect(strip("a /* one\ntwo\r\nthree */ b")).toBe("a  b");
    expect(strip("/**/")).toBe("");
    expect(strip("a / b * c")).toBe("a / b * c");
  });

  it("NM-11 removes a nested block comment whole", () => {
    expect(strip("/* a /* b */ c */x")).toBe("x");
    expect(strip("x/* a /* b /* c */ d */ e */ y")).toBe("x y");
    expect(strip("/*/**/*/x")).toBe("x");
    // The first closer ends the inner comment only.
    expect(strip("/* /* */ DROP TABLE x; -- */ SELECT 1")).toBe(" SELECT 1");
  });

  it("NM-12 does not remove -- inside single quotes", () => {
    expect(strip("select '--' -- c")).toBe("select '--' ");
    expect(strip("select 'a -- b' from t")).toBe("select 'a -- b' from t");
    expect(strip("select 'a /* b */ c'")).toBe("select 'a /* b */ c'");
  });

  it("NM-13 does not remove /* inside double quotes", () => {
    expect(strip('select "a /* b */ c" from t')).toBe('select "a /* b */ c" from t');
    expect(strip('select "--" -- c')).toBe('select "--" ');
    expect(strip('select "a""-- b" -- c')).toBe('select "a""-- b" ');
    // A backslash means nothing in a quoted identifier.
    expect(strip('select "a\\" -- c')).toBe('select "a\\" ');
  });

  it("NM-14 takes '' for a quote inside the string", () => {
    expect(strip("select 'it''s -- here' -- c")).toBe("select 'it''s -- here' ");
    expect(strip("select '''' -- c")).toBe("select '''' ");
    expect(strip("select '' -- c")).toBe("select '' ");
    expect(strip("select ''' -- c")).toBe("select ''' -- c");
  });

  it("NM-15 leaves dollar-quoted strings alone, with and without a tag", () => {
    expect(strip("select $$ -- x $$ -- y")).toBe("select $$ -- x $$ ");
    expect(strip("select $tag$ /* a */ -- b $tag$/* c */")).toBe("select $tag$ /* a */ -- b $tag$");
    expect(strip("do $$ begin delete from t; end $$")).toBe("do $$ begin delete from t; end $$");
    // Only the same delimiter closes the string.
    expect(strip("select $a$ $$ $b$ -- x $a$ -- y")).toBe("select $a$ $$ $b$ -- x $a$ ");
    expect(strip("select $a$ $A$ -- x $a$ -- y")).toBe("select $a$ $A$ -- x $a$ ");
    expect(strip("select $a$ $ab$ -- x $a$ -- y")).toBe("select $a$ $ab$ -- x $a$ ");
    expect(strip("select $ab$ $a$ -- x $ab$ -- y")).toBe("select $ab$ $a$ -- x $ab$ ");
    // The string ends at the first closing delimiter, whatever follows it.
    expect(strip("select $a$ -- x $a$a$ -- y")).toBe("select $a$ -- x $a$a$ ");
    expect(strip("select $_t1$ -- x $_t1$ -- y")).toBe("select $_t1$ -- x $_t1$ ");
    expect(strip("select $é$ -- x $é$ -- y")).toBe("select $é$ -- x $é$ ");
    expect(strip("select ($$--$$) -- y")).toBe("select ($$--$$) ");
    expect(strip("select '$$' -- $$")).toBe("select '$$' ");
  });

  it("does not take a parameter or a lone dollar sign for a delimiter", () => {
    expect(strip("select $1 -- x")).toBe("select $1 ");
    expect(strip("select $1, $2 /* x */ from t")).toBe("select $1, $2  from t");
    expect(strip("select $ -- x")).toBe("select $ ");
    expect(strip("select $a -- x $a$")).toBe("select $a ");
    // A tag cannot start with a digit.
    expect(strip("select $1$ -- x $1$")).toBe("select $1$ ");
    expect(strip("$")).toBe("$");
  });

  it("NM-16 removes an unterminated block comment up to the end", () => {
    expect(strip("select 1 /* DROP")).toBe("select 1 ");
    expect(strip("select 1 /* a /* b */ DROP")).toBe("select 1 ");
    expect(strip("select 1 /*")).toBe("select 1 ");
    expect(strip("select 1 /*/")).toBe("select 1 ");
    expect(strip("select 1 /* x *")).toBe("select 1 ");
  });

  it("NM-17 keeps the rest as part of an unterminated string", () => {
    expect(strip("select 'never -- x")).toBe("select 'never -- x");
    expect(strip('select "never /* x */')).toBe('select "never /* x */');
    expect(strip("select $$ never -- x")).toBe("select $$ never -- x");
    expect(strip("select $t$ never -- x $$")).toBe("select $t$ never -- x $$");
    expect(strip("'")).toBe("'");
  });

  it("NM-18 DE/**/LETE becomes DELETE", () => {
    expect(strip("DE/**/LETE FROM users")).toBe("DELETE FROM users");
    expect(strip("DE/* a *//* b */LETE")).toBe("DELETE");
    expect(strip("D/**/E/**/L/**/E/**/T/**/E")).toBe("DELETE");
  });

  it("NM-19 a comment is replaced by nothing, not by a space", () => {
    expect(strip("SELECT/**/1")).toBe("SELECT1");
    expect(strip("SELECT/* x */*/* y */FROM/**/t")).toBe("SELECT*FROMt");
    expect(strip("a/**/;/**/b")).toBe("a;b");
    expect(strip("x/**/'a'/**/y")).toBe("x'a'y");
    // Quotes that meet read the same to the scan as quotes apart.
    expect(strip("'a -- b'/**/'c -- d' -- e")).toBe("'a -- b''c -- d' ");
    expect(strip('"a"/**/"b"/**/\'c\'')).toBe('"a""b"\'c\'');
  });

  it("NM-20 a line comment followed by CR LF ends at the CR", () => {
    expect(strip("a -- x\r\nb")).toBe("a \r\nb");
    expect(strip("a -- x\rb -- y\nc")).toBe("a \rb \nc");
    // Other line separators do not end a comment.
    expect(strip("a -- x\u2028b\u0085c\u000bd")).toBe("a ");
  });

  it("leaves a space where two characters would join into something else", () => {
    // Otherwise the result would hold a comment that was not in the text.
    expect(strip("1 -/**/- 1; delete from t")).toBe("1 - - 1; delete from t");
    expect(strip("1 //**/* 2 */ 3; delete from t")).toBe("1 / * 2 */ 3; delete from t");
    expect(strip("-/**//**/-")).toBe("- -");
    expect(strip("-/**/--x")).toBe("-");
    expect(strip("$a/**/b/**/c")).toBe("$a bc");
    // `$a b$` opens nothing. The `$ab$` after it opens a string, which never ends.
    expect(strip("$a/**/b$ /* x */ $ab$ /* y */ c")).toBe("$a b$  $ab$ /* y */ c");
    expect(strip("$a/**/b$ /* x */ c")).toBe("$a b$  c");
    // The parts of a dollar-quote delimiter stay apart.
    expect(strip("$/**/$ -- x")).toBe("$ $ ");
    expect(strip("$ta/**/g$ -- x $tag$ /* y */")).toBe("$ta g$ ");
    expect(strip("$tag/**/$ -- x")).toBe("$tag $ ");
    expect(strip("$/**/tag$ -- x")).toBe("$ tag$ ");
    expect(strip("$a/**/1")).toBe("$a 1");
    expect(strip("$a /**/b")).toBe("$a b");
    expect(strip("$a'x'/**/b")).toBe("$a'x'b");
    // A string that starts after a comment starts after a space.
    expect(strip("a/**/$$ -- x $$ -- y")).toBe("a $$ -- x $$ ");
  });

  it("takes a backslash for an ordinary character in a plain string", () => {
    // The string is '\' and the rest is code: a comment in it is removed,
    // so a rule that looks for the word sees it whole.
    expect(strip("SELECT '\\'; DE/**/LETE FROM users")).toBe("SELECT '\\'; DELETE FROM users");
    expect(strip("select '\\'; delete /* x */ from users -- y")).toBe(
      "select '\\'; delete  from users ",
    );
    expect(strip("select 1 /* a */, 'c:\\dir' -- b")).toBe("select 1 , 'c:\\dir' ");
    expect(strip("/* a */ select '\\\\' /* b */")).toBe(" select '\\\\' ");
    expect(strip("select 'a\\''b' -- x")).toBe("select 'a\\''b' ");
    // The quote after the backslash ends the string, so this one opens a comment.
    expect(strip("select '\\'--'; delete from t")).toBe("select '\\'");
    // Other prefixes do not make a backslash an escape.
    for (const prefix of ["N", "n", "B", "X", "U&", "u&", "_", "x"]) {
      expect(strip(`select ${prefix}'\\' /* c */, 1`)).toBe(`select ${prefix}'\\' , 1`);
    }
    // A backslash anywhere else is a character like any other.
    expect(strip("select \\ -- x")).toBe("select \\ ");
    expect(strip("select \\' -- x' -- y")).toBe("select \\' -- x' ");
    expect(strip("select $$ \\ $$ -- x")).toBe("select $$ \\ $$ ");
  });

  it("takes a backslash for an escape in an E'...' string", () => {
    // E'\'' is a whole string: the backslash takes the quote after it.
    expect(strip("SELECT E'\\''; DE/**/LETE FROM users")).toBe("SELECT E'\\''; DELETE FROM users");
    expect(strip("select e'\\'' /* a */, 1 -- b")).toBe("select e'\\'' , 1 ");
    // E'\' is not: everything after it is inside the string, comments included.
    const open = "SELECT E'\\'; DE/**/LETE FROM users";
    expect(strip(open)).toBe(open);
    // The string is '-- and the statement after it runs: it has to stay.
    expect(strip("select E'\\'--'; delete from t -- x")).toBe("select E'\\'--'; delete from t ");
    expect(strip("select e'\\'--'; delete from t /* x */")).toBe("select e'\\'--'; delete from t ");
    // An escaped backslash does not take the quote.
    expect(strip("select E'\\\\' /* a */ -- b")).toBe("select E'\\\\'  ");
    expect(strip("select E'\\\\\\'' /* a */")).toBe("select E'\\\\\\'' ");
    expect(strip("select E'a\\nb -- c' -- d")).toBe("select E'a\\nb -- c' ");
    // A doubled quote stays inside the same escape string.
    expect(strip("select E'a''\\'b' -- x")).toBe("select E'a''\\'b' ");
    expect(strip("select E'''' -- x")).toBe("select E'''' ");
    expect(strip("select E'' -- x")).toBe("select E'' ");
    // Never closed: kept up to the end.
    expect(strip("select E'a\\' -- x")).toBe("select E'a\\' -- x");
    expect(strip("select E'a\\")).toBe("select E'a\\");
    expect(strip("select E'a''")).toBe("select E'a''");
    // The E is the prefix wherever it is a word of its own.
    for (const before of ["", "(", ",", "=", "'a'", '"a"', "$$a$$", "1 ", "\n", "||", "é ", ";"]) {
      expect(strip(`${before}E'\\'--'; delete from t -- x`), before).toBe(
        `${before}E'\\'--'; delete from t `,
      );
    }
  });

  it("does not take an E inside a name for the prefix of an escape string", () => {
    // `xE` and `name` are identifiers, and the string after them is a plain one.
    expect(strip("select xE'\\' /* a */, 1")).toBe("select xE'\\' , 1");
    expect(strip("select name'\\' -- a")).toBe("select name'\\' ");
    expect(strip("select _e'\\' -- a")).toBe("select _e'\\' ");
    expect(strip("select ée'\\' -- a")).toBe("select ée'\\' ");
    expect(strip("select a1e'\\' -- a")).toBe("select a1e'\\' ");
    expect(strip("select a$e'\\' -- a")).toBe("select a$e'\\' ");
    expect(strip("select ee'\\' -- a")).toBe("select ee'\\' ");
    // An E that is not right before the quote is not a prefix at all.
    expect(strip("select e '\\' -- a")).toBe("select e '\\' ");
    expect(strip("select 1e '\\' /* a */")).toBe("select 1e '\\' ");
    expect(strip("select 1e,'\\' /* a */")).toBe("select 1e,'\\' ");
    // A word starts again after a string.
    expect(strip("select e'a'e'\\'--'; delete from t -- x")).toBe(
      "select e'a'e'\\'--'; delete from t ",
    );
    expect(strip("select \"a\"e'\\'--'; delete from t -- x")).toBe(
      "select \"a\"e'\\'--'; delete from t ",
    );
    expect(strip("select x'a'e'\\'--'; delete from t -- x")).toBe(
      "select x'a'e'\\'--'; delete from t ",
    );
  });

  it("keeps an E apart from what a removed comment separated it from", () => {
    // The server reads `x`, a comment, and an escape string. Without the
    // space the result would read `xE` and a plain string, and the statement
    // after it would be taken for a comment.
    expect(strip("select x/**/E'\\'--'; delete from t -- y")).toBe(
      "select x E'\\'--'; delete from t ",
    );
    expect(strip("select x--\nE'\\'--'; delete from t")).toBe("select x\nE'\\'--'; delete from t");
    expect(strip("select a/**/b/**/e'\\'--'; delete from t")).toBe(
      "select ab e'\\'--'; delete from t",
    );
    expect(strip("select 1/**/e'\\'' -- y")).toBe("select 1 e'\\'' ");
    // Only what follows the last comment decides.
    expect(strip("select a/**/be'\\' -- y")).toBe("select a be'\\' ");
    expect(strip("select 1/**/be'\\' -- y")).toBe("select 1 be'\\' ");
    // No space where nothing is joined.
    expect(strip("select (/**/E'\\'' -- y")).toBe("select (E'\\'' ");
    expect(strip("/**/E'\\'' -- y")).toBe("E'\\'' ");
    expect(strip("DE/**/LETE 'x'")).toBe("DELETE 'x'");
    // And the other way around: an E and a quote that a comment kept apart stay apart.
    expect(strip("select E/**/'\\' -- y")).toBe("select E '\\' ");
    expect(strip("select e--\n'\\' -- y")).toBe("select e\n'\\' ");
    expect(strip("select E /**/'\\' -- y")).toBe("select E '\\' ");
    for (const text of [
      "select x/**/E'\\'--'; delete from t -- y",
      "select E/**/'\\'--'; delete from t -- y",
      "select 1/**/e'\\'--'; delete from t -- y",
      "select a/**/1e'\\'--'; delete from t -- y",
    ]) {
      expect(strip(strip(text)), text).toBe(strip(text));
    }
  });

  it("stops at a backslash in a string after an E glued to a number or a dollar sign", () => {
    // Older servers read `1e'...'` as a number and an escape string; newer
    // ones reject it. Nothing after the backslash is taken out.
    for (const glued of ["1e", "1E", "12e", "$1e", "$e", "1_e", "1ae"]) {
      const text = `select ${glued}'\\'--'; delete from t -- x`;
      expect(strip(text), glued).toBe(text);
      const after = `/* a */ select ${glued}'\\' /* b */`;
      expect(strip(after), glued).toBe(` select ${glued}'\\' /* b */`);
    }
    expect(strip("select a/**/1e'\\'--'; delete from t -- y")).toBe(
      "select a 1e'\\'--'; delete from t -- y",
    );
    // Without a backslash there is nothing to disagree about.
    expect(strip("select 1e'a' -- x")).toBe("select 1e'a' ");
    expect(strip("select $1e'a''b' /* x */")).toBe("select $1e'a''b' ");
  });

  it("stops at a dollar-quote delimiter glued to an identifier or a number", () => {
    // `a$$` is one identifier, so the string in single quotes is real and
    // the statement after it runs.
    const identifier = "select a$$ ' $$ -- ' ; delete from t -- x";
    expect(strip(identifier)).toBe(identifier);
    // `1$$` starts a string on some versions of the server and not on others.
    const number = "select 1$$--$$; delete from t -- x";
    expect(strip(number)).toBe(number);
    for (const before of ["a", "Z", "9", "_", "$1", "é", "\u00a0"]) {
      const text = `select ${before}$t$ -- x`;
      expect(strip(text)).toBe(text);
    }
    expect(strip("/* a */ select x$$ -- b")).toBe(" select x$$ -- b");
    for (const before of [" ", "(", "'a'", ",", "=", "\n"]) {
      expect(strip(`select ${before}$t$ -- x $t$ -- y`)).toBe(`select ${before}$t$ -- x $t$ `);
    }
  });

  it("never hides what follows a comment that only looks closed or opened", () => {
    expect(strip("select 1 */ ; delete from t")).toBe("select 1 */ ; delete from t");
    expect(strip("select '/*' ; delete from t -- */")).toBe("select '/*' ; delete from t ");
    expect(strip('select "--" ; delete from t')).toBe('select "--" ; delete from t');
    expect(strip("select $$ /* $$ ; delete from t /* */")).toBe("select $$ /* $$ ; delete from t ");
  });

  it("leaves text without comments exactly as it is", () => {
    for (const text of [
      "",
      "select id, name from users where id = 1",
      "select 'a' || \"b\" || $$c$$ || $x$d$x$",
      "a - b / c * d",
      "é\u{1f600}\ud800",
    ]) {
      expect(strip(text)).toBe(text);
    }
  });
});

describe("path", () => {
  const path = (text: string): string => normalized("path", text);

  it("NM-21 a/./b becomes a/b", () => {
    expect(path("a/./b")).toBe("a/b");
    expect(path("./a/././b")).toBe("a/b");
    expect(path("/a/./b")).toBe("/a/b");
  });

  it("NM-22 a/b/../c becomes a/c", () => {
    expect(path("a/b/../c")).toBe("a/c");
    expect(path("/workspace/a/../../etc/passwd")).toBe("/etc/passwd");
    expect(path("/workspace/../workspace/file")).toBe("/workspace/file");
    expect(path("a/b/c/../../d")).toBe("a/d");
  });

  it("NM-23 /a/../../etc becomes /../etc: a .. beyond the root stays", () => {
    expect(path("/a/../../etc")).toBe("/../etc");
    expect(path("/..")).toBe("/..");
    expect(path("/../..")).toBe("/../..");
    expect(path("a/../../b")).toBe("../b");
    expect(path("../a")).toBe("../a");
    expect(path("../../a/../b")).toBe("../../b");
    expect(path("..")).toBe("..");
  });

  it("NM-24 a//b becomes a/b", () => {
    expect(path("a//b")).toBe("a/b");
    expect(path("a////b///c")).toBe("a/b/c");
    expect(path("//a")).toBe("/a");
    expect(path("/workspace//../etc/passwd")).toBe("/etc/passwd");
  });

  it("NM-25 a\\b\\..\\c becomes a/c", () => {
    expect(path("a\\b\\..\\c")).toBe("a/c");
    expect(path("\\workspace\\..\\etc\\passwd")).toBe("/etc/passwd");
    expect(path("/workspace/..\\..\\etc\\passwd")).toBe("/../etc/passwd");
    expect(path("a\\\\b/\\c")).toBe("a/b/c");
  });

  it("NM-26 keeps a final slash exactly when there was one", () => {
    expect(path("a/b/")).toBe("a/b/");
    expect(path("a/b")).toBe("a/b");
    expect(path("a/b//")).toBe("a/b/");
    expect(path("a/b\\")).toBe("a/b/");
    expect(path("a/b/c/../")).toBe("a/b/");
    expect(path("a/b/.")).toBe("a/b");
    expect(path("a/b/c/..")).toBe("a/b");
    expect(path("/workspace")).toBe("/workspace");
    expect(path("/workspace/")).toBe("/workspace/");
    expect(path("../")).toBe("../");
  });

  it("NM-27 the empty string stays empty", () => {
    expect(path("")).toBe("");
  });

  it("NM-28 C:\\Users\\x becomes C:/Users/x", () => {
    expect(path("C:\\Users\\x")).toBe("C:/Users/x");
    expect(path("C:\\Users\\..\\x")).toBe("C:/x");
  });

  it("gives the root, or a dot, when nothing is left", () => {
    expect(path("/")).toBe("/");
    expect(path("//")).toBe("/");
    expect(path("\\")).toBe("/");
    expect(path("/.")).toBe("/");
    expect(path("/a/..")).toBe("/");
    expect(path("/a/../")).toBe("/");
    expect(path(".")).toBe(".");
    expect(path("./")).toBe("./");
    expect(path("a/..")).toBe(".");
    expect(path("a/../")).toBe("./");
    expect(path("./.")).toBe(".");
  });

  it("takes only . and .. for what they are; anything else is a name", () => {
    expect(path("/workspace/.../x")).toBe("/workspace/.../x");
    expect(path("/workspace/. /x")).toBe("/workspace/. /x");
    expect(path("/workspace/..a/x")).toBe("/workspace/..a/x");
    expect(path("/workspace/\u2025/etc")).toBe("/workspace/\u2025/etc");
    expect(path("/workspace/．．/etc")).toBe("/workspace/．．/etc");
    expect(path("/workspace/%2e%2e/etc")).toBe("/workspace/%2e%2e/etc");
    expect(path("/workspace/\0/../../etc/passwd")).toBe("/etc/passwd");
    expect(path("~/secrets")).toBe("~/secrets");
    expect(path("file:///etc/passwd")).toBe("file:/etc/passwd");
  });

  it("resolves thousands of segments", () => {
    expect(path(`/workspace/${"../".repeat(5000)}etc/passwd`)).toBe(
      `/${"../".repeat(4999)}etc/passwd`,
    );
    expect(path(`${"a/".repeat(5000)}${"../".repeat(5000)}b`)).toBe("b");
  });
});

describe("url_decode", () => {
  const decode = (text: string): string => normalized("url_decode", text);

  it("NM-29 %2e%2e%2f becomes ../", () => {
    expect(decode("%2e%2e%2f")).toBe("../");
    expect(decode("%2E%2E%2F")).toBe("../");
    expect(decode("/workspace/..%2fetc/passwd")).toBe("/workspace/../etc/passwd");
    expect(decode("a%20b")).toBe("a b");
    expect(decode("%00")).toBe("\0");
  });

  it("NM-30 decodes once: %252e becomes %2e", () => {
    expect(decode("%252e")).toBe("%2e");
    expect(decode("%25")).toBe("%");
    expect(decode("%2525")).toBe("%25");
  });

  it("NM-31 %zz makes the value unusable", () => {
    for (const text of ["%zz", "%", "a%", "%2", "%2g", "%g2", "100%", "% 20", "%%20", "%u0041"]) {
      expect(outcome("url_decode", text), text).toEqual(UNUSABLE);
    }
  });

  it("NM-32 + does not become a space", () => {
    expect(decode("a+b")).toBe("a+b");
    expect(decode("a%2Bb+c")).toBe("a+b+c");
  });

  it("decodes UTF-8, and takes nothing that is not well-formed UTF-8", () => {
    expect(decode("%C3%A9")).toBe("é");
    expect(decode("%e2%82%ac")).toBe("€");
    expect(decode("%F0%9F%98%80")).toBe("\u{1f600}");
    for (const text of [
      "%FF",
      "%C3",
      "%A9",
      "%C3%28",
      // Overlong encodings of `.` and `/`.
      "%C0%AE",
      "%C0%AF",
      "%E0%80%AE",
      // A surrogate, and a value above the last code point.
      "%ED%A0%80",
      "%F4%90%80%80",
    ]) {
      expect(outcome("url_decode", text), text).toEqual(UNUSABLE);
    }
  });

  it("leaves text without a percent sign as it is, lone surrogates included", () => {
    for (const text of ["", "/workspace/src/index.ts", "é\u{1f600}", "a\ud800b"]) {
      expect(decode(text)).toBe(text);
    }
  });
});

describe("limits", () => {
  const most = MAX_NORMALIZED_STRING_LENGTH;

  it("takes a string up to the limit, and concludes nothing from a longer one", () => {
    expect(most).toBe(MAX_TESTED_STRING_LENGTH);
    for (const name of NORMALIZERS) {
      const result = outcome(name, "a".repeat(most));
      expect(result.outcome, name).toBe("value");
      expect(outcome(name, "a".repeat(most + 1)), name).toEqual(INDETERMINATE);
    }
    // The limit is in UTF-16 code units.
    expect(outcome("trim", "\u{1f600}".repeat(most / 2)).outcome).toBe("value");
    expect(outcome("trim", `a${"\u{1f600}".repeat(most / 2)}`)).toEqual(INDETERMINATE);
  });

  it("concludes nothing when a normalizer makes the string longer than the limit", () => {
    // U+FDFA becomes eighteen characters, and İ becomes two.
    expect(normalized("nfkc", "\ufdfa".repeat(Math.floor(most / 18)))).toHaveLength(
      Math.floor(most / 18) * 18,
    );
    expect(outcome("nfkc", "\ufdfa".repeat(Math.floor(most / 18) + 1))).toEqual(INDETERMINATE);
    expect(normalized("lower", "İ".repeat(most / 2))).toHaveLength(most);
    expect(outcome("lower", "İ".repeat(most / 2 + 1))).toEqual(INDETERMINATE);
    expect(outcome("nfkc", "\ufdfa".repeat(most))).toEqual(INDETERMINATE);
  });

  it("checks the length between normalizers, not only at the ends", () => {
    const padded = `${" ".repeat(most)}a`;
    // Shorter after trimming, but too long when it comes in.
    expect(outcome("trim", padded)).toEqual(INDETERMINATE);
    // Too long in the middle, even though the last normalizer would shorten it.
    const grows = `${"İ".repeat(most / 2)} `;
    expect(grows).toHaveLength(most / 2 + 1);
    expect(outcome(["lower", "trim"], grows)).toEqual(INDETERMINATE);
    expect(normalized(["trim", "lower"], grows)).toHaveLength(most);
  });

  it("finishes on text built to make each normalizer work the hardest", () => {
    // Nothing is asserted about how long these take: a scan that looked at
    // the same text again for every quote, dollar sign or comment would not
    // finish in the time a test is given.
    const half = most / 2;
    const quarter = most / 4;
    expect(normalized("strip_sql_comments", "'".repeat(most))).toHaveLength(most);
    expect(normalized("strip_sql_comments", "$".repeat(most))).toHaveLength(most);
    expect(normalized("strip_sql_comments", "$a".repeat(half))).toHaveLength(most);
    expect(normalized("strip_sql_comments", "/*".repeat(half))).toBe("");
    expect(normalized("strip_sql_comments", "/**/".repeat(quarter))).toBe("");
    expect(normalized("strip_sql_comments", "-/**/".repeat(most / 8)).length).toBeLessThan(most);
    expect(
      normalized("strip_sql_comments", `$${"a".repeat(half)}$${"$a".repeat(quarter - 1)}`),
    ).toHaveLength(most);
    expect(normalized("strip_sql_comments", "$$ $tt$ ".repeat(most / 8))).toHaveLength(most);
    expect(normalized("strip_sql_comments", "$tt$ $$ ".repeat(most / 8))).toHaveLength(most);
    expect(normalized("collapse_whitespace", " a".repeat(half))).toHaveLength(most);
    expect(normalized("collapse_whitespace", " ".repeat(most))).toBe(" ");
    expect(normalized("trim", " ".repeat(most))).toBe("");
    expect(normalized("path", "/".repeat(most))).toBe("/");
    expect(normalized("path", "../".repeat(Math.floor(most / 3)))).toHaveLength(
      Math.floor(most / 3) * 3,
    );
    expect(normalized("url_decode", "%41".repeat(Math.floor(most / 3)))).toHaveLength(
      Math.floor(most / 3),
    );
  });
});

describe("purity", () => {
  it("NM-33 never changes the value it is given", () => {
    const text = "  ＳＥＬＥＣＴ 1 -- x\r\n /* y */ FROM 'a\\b' %2e%2e/./t  ";
    const args = { sql: text, list: [text, 1], nested: { path: "a\\b/../c" } };
    const copy = structuredClone(args);
    const frozen = Object.freeze({ sql: text });
    for (const name of NORMALIZERS) {
      const result = outcome(name, args.sql);
      expect(result.outcome).toBe("value");
      outcome(name, args.list);
      outcome(name, args.nested);
      outcome(name, args.nested.path);
      outcome(name, frozen.sql);
    }
    outcome([...NORMALIZERS], args.sql);
    // By reference: the same string object is still there. By copy: nothing in it moved.
    expect(args.sql).toBe(text);
    expect(frozen.sql).toBe(text);
    expect(args).toEqual(copy);
  });

  it("gives the same answer every time, and answers that cannot be changed", () => {
    const names = listed("nfkc", "strip_sql_comments", "collapse_whitespace", "trim", "lower");
    const text = "ＳＥＬＥＣＴ/**/ 1  -- x";
    expect(normalizeValue(names, text)).toEqual({ outcome: "value", value: "select 1" });
    expect(normalizeValue(names, text)).toEqual(normalizeValue(names, text));

    const unusable = outcome("trim", 1);
    const indeterminate = outcome("trim", "a".repeat(MAX_NORMALIZED_STRING_LENGTH + 1));
    expect(Object.isFrozen(unusable)).toBe(true);
    expect(Object.isFrozen(indeterminate)).toBe(true);
    expect(() => {
      (unusable as { outcome: string }).outcome = "value";
    }).toThrow(TypeError);
    expect(outcome("trim", 1)).toEqual(UNUSABLE);
  });

  it("knows every normalizer a policy file may name", () => {
    expect([...NORMALIZERS].sort()).toEqual(
      [
        "collapse_whitespace",
        "lower",
        "nfkc",
        "path",
        "strip_sql_comments",
        "trim",
        "url_decode",
      ].sort(),
    );
    for (const name of NORMALIZERS) {
      expect(normalized(name, "a")).toBe("a");
    }
  });
});
