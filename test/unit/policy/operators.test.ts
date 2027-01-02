import { describe, expect, it } from "vitest";

import {
  compilePattern,
  jsonEquals,
  jsonTypeOf,
  JSON_TYPES,
  MAX_TESTED_STRING_LENGTH,
  MAX_WILDCARD_ELEMENTS,
  OPERATORS,
  parsePath,
  parsePolicy,
  resolvePath,
  testValue,
  testValues,
} from "../../../src/policy/index.js";
import type { JsonType, JsonValue, Leaf, Test, Verdict } from "../../../src/policy/index.js";

const YES: Verdict = "satisfied";
const NO: Verdict = "unsatisfied";
const UNKNOWN: Verdict = "indeterminate";

/** One value of each JSON type. */
const SAMPLES: Record<JsonType, JsonValue> = {
  string: "text",
  number: 7,
  boolean: true,
  object: { a: 1 },
  array: [1, 2],
  null: null,
};

/** A test of every operator but the pattern ones, with an operand that suits it. */
const ONE_OF_EACH: readonly Test[] = [
  { operator: "equals", value: "x" },
  { operator: "not_equals", value: "x" },
  { operator: "in", value: ["x", 1] },
  { operator: "not_in", value: ["x", 1] },
  { operator: "contains", value: "x" },
  { operator: "not_contains", value: "x" },
  { operator: "starts_with", value: "x" },
  { operator: "ends_with", value: "x" },
  { operator: "gt", value: 1 },
  { operator: "gte", value: 1 },
  { operator: "lt", value: 1 },
  { operator: "lte", value: 1 },
  { operator: "type", value: "string" },
  { operator: "max_length", value: 1 },
  { operator: "min_length", value: 1 },
];

/** A pattern test, compiled as the loader compiles it. */
function pattern(operator: "matches" | "not_matches", source: string, flags = ""): Test {
  const compilation = compilePattern(source, flags);
  if (!compilation.ok) {
    throw new Error(`expected a valid pattern: ${compilation.message}`);
  }
  return { operator, value: source, flags, pattern: compilation.pattern };
}

/** What a path leads to in the arguments of a call. Fails when a limit was exceeded. */
function reach(path: string, args: JsonValue): readonly JsonValue[] {
  const parsed = parsePath(path);
  if (!parsed.ok) {
    throw new Error(`expected a valid path: ${parsed.message}`);
  }
  const resolution = resolvePath(parsed.segments, args);
  if (resolution.kind !== "values") {
    throw new Error("expected the path to be resolved");
  }
  return resolution.values;
}

/** The verdict of a test on the argument at `path`. */
function check(test: Test, path: string, args: JsonValue): Verdict {
  return testValues(test, reach(path, args));
}

/** The leaf of the only rule of a policy file whose `when` is the given YAML lines. */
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
  const when = parsePolicy(new TextEncoder().encode(text), "/policy.yaml").rules[0]?.when;
  if (when?.kind !== "leaf") {
    throw new Error("expected a single test");
  }
  return when;
}

/** The verdict of a leaf read from a policy file on the arguments of a call. */
function judge(leaf: Leaf, args: JsonValue): Verdict {
  const resolution = resolvePath(leaf.path, args);
  if (resolution.kind !== "values") {
    throw new Error("expected the path to be resolved");
  }
  return testValues(leaf.test, resolution.values);
}

describe("equals and not_equals", () => {
  it("OP-01 equals with a string, a number, a boolean and null", () => {
    const cases: [JsonValue, JsonValue, JsonValue][] = [
      ["select", "select", "Select"],
      [42, 42, 43],
      [1.5, 1.5, 1.25],
      [true, true, false],
      [false, false, true],
      [null, null, 0],
      ["", "", " "],
    ];
    for (const [operand, same, other] of cases) {
      const test: Test = { operator: "equals", value: operand };
      expect(testValue(test, same)).toBe(YES);
      expect(testValue(test, other)).toBe(NO);
      expect(check(test, "a", { a: same })).toBe(YES);
      expect(check(test, "a", { a: other })).toBe(NO);
      expect(check(test, "a", { b: same })).toBe(NO);
      expect(check(test, "a", {})).toBe(NO);
    }
  });

  it("OP-02 equals with an object is deep and ignores the order of keys", () => {
    const test: Test = {
      operator: "equals",
      value: { host: "db", port: 5432, tags: ["a", { b: null }], nested: { x: 1, y: 2 } },
    };
    expect(
      testValue(test, {
        nested: { y: 2, x: 1 },
        tags: ["a", { b: null }],
        port: 5432,
        host: "db",
      }),
    ).toBe(YES);
    // A different value, a missing key, an extra key, a different key.
    expect(testValue(test, { host: "db", port: 5433, tags: ["a", { b: null }], nested: {} })).toBe(
      NO,
    );
    expect(
      testValue(test, { host: "db", port: 5432, tags: ["a", { b: null }], nested: { x: 1 } }),
    ).toBe(NO);
    expect(
      testValue(test, {
        host: "db",
        port: 5432,
        tags: ["a", { b: null }],
        nested: { x: 1, y: 2, z: 3 },
      }),
    ).toBe(NO);
    expect(
      testValue(test, {
        host: "db",
        port: 5432,
        tags: ["a", { b: null }],
        nested: { x: 1, z: 2 },
      }),
    ).toBe(NO);
    expect(testValue({ operator: "equals", value: {} }, {})).toBe(YES);
    expect(testValue({ operator: "equals", value: {} }, [])).toBe(NO);
    expect(testValue({ operator: "equals", value: {} }, null)).toBe(NO);
    expect(testValue({ operator: "equals", value: { a: null } }, {})).toBe(NO);
    expect(testValue({ operator: "equals", value: { a: null } }, { b: null })).toBe(NO);
  });

  it("OP-02 equals with an object written in a policy file", () => {
    const leaf = leafOf("arg: target", "equals:", "  host: db", "  ports: [1, 2]");
    expect(judge(leaf, { target: { ports: [1, 2], host: "db" } })).toBe(YES);
    expect(judge(leaf, { target: { ports: [2, 1], host: "db" } })).toBe(NO);
    expect(judge(leaf, { target: { host: "db" } })).toBe(NO);
    expect(judge(leaf, {})).toBe(NO);
  });

  it("OP-03 equals with an array: the order of items matters", () => {
    const test: Test = { operator: "equals", value: [1, "two", [3], { four: 4 }] };
    expect(testValue(test, [1, "two", [3], { four: 4 }])).toBe(YES);
    expect(testValue(test, ["two", 1, [3], { four: 4 }])).toBe(NO);
    expect(testValue(test, [1, "two", [3]])).toBe(NO);
    expect(testValue(test, [1, "two", [3], { four: 4 }, 5])).toBe(NO);
    expect(testValue(test, [1, "two", [4], { four: 4 }])).toBe(NO);
    expect(testValue(test, { 0: 1, 1: "two", 2: [3], 3: { four: 4 } })).toBe(NO);
    expect(testValue({ operator: "equals", value: [] }, [])).toBe(YES);
    expect(testValue({ operator: "equals", value: [] }, {})).toBe(NO);
    expect(testValue({ operator: "equals", value: [[1, 2]] }, [[2, 1]])).toBe(NO);
  });

  it("OP-04 equals never coerces", () => {
    const pairs: [JsonValue, JsonValue][] = [
      [1, "1"],
      [0, false],
      [1, true],
      ["", null],
      ["", 0],
      ["", false],
      [null, false],
      [null, 0],
      ["true", true],
      ["null", null],
      [[], ""],
      [[], 0],
      [{}, "[object Object]"],
      [[1], 1],
      [[1], "1"],
      [{}, []],
    ];
    for (const [left, right] of pairs) {
      expect(testValue({ operator: "equals", value: left }, right)).toBe(NO);
      expect(testValue({ operator: "equals", value: right }, left)).toBe(NO);
      expect(testValue({ operator: "not_equals", value: left }, right)).toBe(YES);
      expect(testValue({ operator: "in", value: [left] }, right)).toBe(NO);
      expect(testValue({ operator: "contains", value: left }, [right])).toBe(NO);
    }
  });

  it("OP-05 not_equals on a missing path is unsatisfied", () => {
    const test: Test = { operator: "not_equals", value: "drop" };
    expect(check(test, "sql", {})).toBe(NO);
    expect(check(test, "sql", { other: "select" })).toBe(NO);
    expect(check(test, "a.b", { a: null })).toBe(NO);
    expect(check(test, "list[*]", { list: [] })).toBe(NO);
    expect(testValues(test, [])).toBe(NO);
    // Present and different, present and equal.
    expect(check(test, "sql", { sql: "select" })).toBe(YES);
    expect(check(test, "sql", { sql: null })).toBe(YES);
    expect(check(test, "sql", { sql: "drop" })).toBe(NO);
  });

  it("treats zero and negative zero as the same number", () => {
    expect(testValue({ operator: "equals", value: 0 }, JSON.parse("-0") as JsonValue)).toBe(YES);
  });
});

describe("in and not_in", () => {
  it("OP-06 in is satisfied by a value equal to an item of the list, and only then", () => {
    const test: Test = { operator: "in", value: ["read", 2, null, [1], { a: 1 }] };
    for (const value of ["read", 2, null, [1], { a: 1 }] as JsonValue[]) {
      expect(testValue(test, value)).toBe(YES);
      expect(testValue({ operator: "not_in", value: test.value }, value)).toBe(NO);
    }
    for (const value of ["write", "Read", 3, "2", false, [1, 1], [], { a: 2 }, {}] as JsonValue[]) {
      expect(testValue(test, value)).toBe(NO);
      expect(testValue({ operator: "not_in", value: test.value }, value)).toBe(YES);
    }
    expect(check(test, "mode", { mode: "read" })).toBe(YES);
    expect(check(test, "mode", { mode: "write" })).toBe(NO);
    expect(check(test, "mode", {})).toBe(NO);
  });

  it("an empty list holds nothing", () => {
    for (const value of Object.values(SAMPLES)) {
      expect(testValue({ operator: "in", value: [] }, value)).toBe(NO);
      expect(testValue({ operator: "not_in", value: [] }, value)).toBe(YES);
    }
  });

  it("OP-07 not_in on a missing path is unsatisfied", () => {
    const test: Test = { operator: "not_in", value: ["drop", "truncate"] };
    expect(check(test, "verb", {})).toBe(NO);
    expect(check(test, "verb.x", { verb: "select" })).toBe(NO);
    expect(testValues(test, [])).toBe(NO);
    expect(check(test, "verb", { verb: "select" })).toBe(YES);
    expect(check(test, "verb", { verb: "drop" })).toBe(NO);
  });
});

describe("contains and not_contains", () => {
  it("OP-08 contains on a string looks for a substring", () => {
    const test: Test = { operator: "contains", value: ";" };
    expect(testValue(test, "select 1; drop table t")).toBe(YES);
    expect(testValue(test, ";")).toBe(YES);
    expect(testValue(test, "select 1")).toBe(NO);
    expect(testValue(test, "")).toBe(NO);
    expect(testValue({ operator: "contains", value: "Drop" }, "drop")).toBe(NO);
    expect(testValue({ operator: "contains", value: "" }, "anything")).toBe(YES);
    expect(testValue({ operator: "contains", value: "" }, "")).toBe(YES);
    expect(testValue({ operator: "not_contains", value: ";" }, "select 1")).toBe(YES);
    expect(testValue({ operator: "not_contains", value: ";" }, "a;b")).toBe(NO);
    expect(check(test, "sql", { sql: "a;b" })).toBe(YES);
    expect(check(test, "sql", {})).toBe(NO);
  });

  it("OP-08 contains on a string with an operand that is not a string is unsatisfied", () => {
    for (const operand of [1, true, null, ["1"], { a: 1 }] as JsonValue[]) {
      expect(testValue({ operator: "contains", value: operand }, "1 true null a")).toBe(NO);
      expect(testValue({ operator: "not_contains", value: operand }, "1 true null a")).toBe(NO);
    }
  });

  it("OP-09 contains on an array looks for an item that is deeply equal", () => {
    const list: JsonValue = ["admin", 3, null, { role: "owner", ids: [1, 2] }, ["x"]];
    for (const item of ["admin", 3, null, { ids: [1, 2], role: "owner" }, ["x"]] as JsonValue[]) {
      expect(testValue({ operator: "contains", value: item }, list)).toBe(YES);
      expect(testValue({ operator: "not_contains", value: item }, list)).toBe(NO);
    }
    for (const item of ["adm", "3", 0, { role: "owner" }, "x", [], false] as JsonValue[]) {
      expect(testValue({ operator: "contains", value: item }, list)).toBe(NO);
      expect(testValue({ operator: "not_contains", value: item }, list)).toBe(YES);
    }
    expect(testValue({ operator: "contains", value: "a" }, [])).toBe(NO);
    expect(testValue({ operator: "not_contains", value: "a" }, [])).toBe(YES);
    // An item is compared whole: a string in a list is not searched for a substring.
    expect(testValue({ operator: "contains", value: "min" }, ["admin"])).toBe(NO);
  });

  it("OP-10 contains on a number is unsatisfied", () => {
    expect(testValue({ operator: "contains", value: 1 }, 1)).toBe(NO);
    expect(testValue({ operator: "contains", value: "1" }, 1)).toBe(NO);
    expect(testValue({ operator: "contains", value: "1" }, 10)).toBe(NO);
    expect(check({ operator: "contains", value: "1" }, "n", { n: 1 })).toBe(NO);
  });

  it("OP-11 not_contains on a missing path is unsatisfied", () => {
    const test: Test = { operator: "not_contains", value: ";" };
    expect(check(test, "sql", {})).toBe(NO);
    expect(check(test, "sql", { SQL: "select 1" })).toBe(NO);
    expect(testValues(test, [])).toBe(NO);
  });

  it("OP-12 not_contains on a value of the wrong type is unsatisfied", () => {
    for (const value of [1, true, null, { ";": ";" }] as JsonValue[]) {
      expect(testValue({ operator: "not_contains", value: ";" }, value)).toBe(NO);
      expect(testValue({ operator: "contains", value: ";" }, value)).toBe(NO);
      expect(check({ operator: "not_contains", value: ";" }, "sql", { sql: value })).toBe(NO);
    }
  });

  it("OP-24 contains on a string above the size limit is indeterminate", () => {
    const atLimit = `;${"a".repeat(MAX_TESTED_STRING_LENGTH - 1)}`;
    const aboveLimit = `;${"a".repeat(MAX_TESTED_STRING_LENGTH)}`;
    expect(MAX_TESTED_STRING_LENGTH).toBe(262_144);
    expect(atLimit).toHaveLength(MAX_TESTED_STRING_LENGTH);
    expect(testValue({ operator: "contains", value: ";" }, atLimit)).toBe(YES);
    expect(testValue({ operator: "not_contains", value: ";" }, atLimit)).toBe(NO);
    expect(testValue({ operator: "contains", value: ";" }, aboveLimit)).toBe(UNKNOWN);
    expect(testValue({ operator: "not_contains", value: ";" }, aboveLimit)).toBe(UNKNOWN);
    expect(testValue({ operator: "not_contains", value: "zz" }, aboveLimit)).toBe(UNKNOWN);
    // Whatever the operand: nothing is concluded from a string that was not searched.
    expect(testValue({ operator: "contains", value: 1 }, aboveLimit)).toBe(UNKNOWN);
    expect(check({ operator: "contains", value: ";" }, "sql", { sql: aboveLimit })).toBe(UNKNOWN);
  });

  it("the size limit is in UTF-16 code units", () => {
    const astral = "\u{1F600}".repeat(MAX_TESTED_STRING_LENGTH / 2);
    expect(testValue({ operator: "contains", value: "x" }, astral)).toBe(NO);
    expect(testValue({ operator: "contains", value: "x" }, `${astral}x`)).toBe(UNKNOWN);
  });

  it("one oversized element makes the whole test indeterminate, wherever it is", () => {
    const huge = "a".repeat(MAX_TESTED_STRING_LENGTH + 1);
    const test: Test = { operator: "contains", value: ";" };
    expect(testValues(test, ["a;b", huge])).toBe(UNKNOWN);
    expect(testValues(test, [huge, "a;b"])).toBe(UNKNOWN);
    expect(testValues(test, ["a", huge, "b"])).toBe(UNKNOWN);
    expect(check(test, "q[*]", { q: ["a;b", huge] })).toBe(UNKNOWN);
    // A long string as an item of an array is compared, not searched.
    expect(testValue(test, [huge])).toBe(NO);
  });
});

describe("starts_with and ends_with", () => {
  it("OP-13 starts_with and ends_with, satisfied and not", () => {
    expect(testValue({ operator: "starts_with", value: "/srv/" }, "/srv/data")).toBe(YES);
    expect(testValue({ operator: "starts_with", value: "/srv/" }, "/srv")).toBe(NO);
    expect(testValue({ operator: "starts_with", value: "/srv/" }, "x/srv/")).toBe(NO);
    expect(testValue({ operator: "starts_with", value: "/srv/" }, "/SRV/data")).toBe(NO);
    expect(testValue({ operator: "starts_with", value: "abc" }, "abc")).toBe(YES);
    expect(testValue({ operator: "ends_with", value: ".txt" }, "notes.txt")).toBe(YES);
    expect(testValue({ operator: "ends_with", value: ".txt" }, "notes.txt.exe")).toBe(NO);
    expect(testValue({ operator: "ends_with", value: ".txt" }, "txt")).toBe(NO);
    expect(testValue({ operator: "ends_with", value: ".txt" }, "notes.TXT")).toBe(NO);
    expect(testValue({ operator: "ends_with", value: "abc" }, "abc")).toBe(YES);
    expect(check({ operator: "starts_with", value: "/srv/" }, "path", { path: "/srv/a" })).toBe(
      YES,
    );
    expect(check({ operator: "starts_with", value: "/srv/" }, "path", {})).toBe(NO);
    expect(check({ operator: "ends_with", value: ".txt" }, "path", {})).toBe(NO);
  });

  it("OP-13 starts_with and ends_with on a value that is not a string are unsatisfied", () => {
    for (const value of [1, true, null, ["/srv/", ".txt"], { "/srv/": ".txt" }] as JsonValue[]) {
      expect(testValue({ operator: "starts_with", value: "/srv/" }, value)).toBe(NO);
      expect(testValue({ operator: "ends_with", value: ".txt" }, value)).toBe(NO);
      expect(testValue({ operator: "starts_with", value: "" }, value)).toBe(NO);
      expect(testValue({ operator: "ends_with", value: "" }, value)).toBe(NO);
    }
  });

  it("OP-14 starts_with an empty string is satisfied by any string", () => {
    for (const value of ["", "a", " ", "\u0000", "\u{1F600}", "x".repeat(1000)]) {
      expect(testValue({ operator: "starts_with", value: "" }, value)).toBe(YES);
      expect(testValue({ operator: "ends_with", value: "" }, value)).toBe(YES);
    }
  });
});

describe("gt, gte, lt and lte", () => {
  it("OP-15 gt, gte, lt and lte at the boundary", () => {
    const table: [Test["operator"], Verdict, Verdict, Verdict][] = [
      // operator, below, at, above
      ["gt", NO, NO, YES],
      ["gte", NO, YES, YES],
      ["lt", YES, NO, NO],
      ["lte", YES, YES, NO],
    ];
    for (const bound of [10, 0, -3, 0.5]) {
      for (const [operator, below, at, above] of table) {
        const test = { operator, value: bound } as Test;
        expect(testValue(test, bound - 1)).toBe(below);
        expect(testValue(test, bound - 0.001)).toBe(below);
        expect(testValue(test, bound)).toBe(at);
        expect(testValue(test, bound + 0.001)).toBe(above);
        expect(testValue(test, bound + 1)).toBe(above);
        expect(check(test, "n", { n: bound })).toBe(at);
        expect(check(test, "n", {})).toBe(NO);
      }
    }
  });

  it("OP-16 a numeric comparison with a numeric string is unsatisfied", () => {
    for (const operator of ["gt", "gte", "lt", "lte"] as const) {
      for (const value of ["5", "0", "-5", "1e3", "", true, false, null, [5], { n: 5 }]) {
        expect(testValue({ operator, value: 5 }, value)).toBe(NO);
        expect(testValue({ operator, value: 0 }, value)).toBe(NO);
        expect(testValue({ operator, value: -100 }, value)).toBe(NO);
      }
    }
  });

  it("OP-17 very large numbers compare correctly", () => {
    const parse = (text: string): JsonValue => JSON.parse(text) as JsonValue;
    expect(testValue({ operator: "gt", value: 1e307 }, parse("1e308"))).toBe(YES);
    expect(testValue({ operator: "lt", value: 1e308 }, parse("1e307"))).toBe(YES);
    expect(testValue({ operator: "lt", value: -1e307 }, parse("-1e308"))).toBe(YES);
    expect(testValue({ operator: "gt", value: 1e308 }, parse("1e307"))).toBe(NO);
    expect(testValue({ operator: "gt", value: 2 ** 53 }, parse("9007199254740994"))).toBe(YES);
    expect(testValue({ operator: "lte", value: 1000 }, parse("1e21"))).toBe(NO);
    expect(testValue({ operator: "gte", value: 5e-324 }, parse("5e-324"))).toBe(YES);
    expect(testValue({ operator: "gt", value: 0 }, parse("5e-324"))).toBe(YES);
    expect(testValue({ operator: "equals", value: 2 ** 64 }, parse("18446744073709551616"))).toBe(
      YES,
    );
  });

  it("OP-17 NaN and the infinities, which JSON cannot express, are never compared", () => {
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      for (const operator of ["gt", "gte", "lt", "lte"] as const) {
        expect(testValue({ operator, value: 0 }, value)).toBe(UNKNOWN);
      }
    }
    // A number too large for a double does not parse into one of them unnoticed.
    expect(testValue({ operator: "gt", value: 0 }, JSON.parse("1e999") as JsonValue)).toBe(UNKNOWN);
    expect(testValue({ operator: "lt", value: 0 }, JSON.parse("-1e999") as JsonValue)).toBe(
      UNKNOWN,
    );
  });
});

describe("exists and type", () => {
  it("OP-18 exists: true on a null value is satisfied", () => {
    expect(check({ operator: "exists", value: true }, "a", { a: null })).toBe(YES);
    expect(check({ operator: "exists", value: false }, "a", { a: null })).toBe(NO);
    for (const value of [...Object.values(SAMPLES), "", 0, false, [], {}]) {
      expect(check({ operator: "exists", value: true }, "a", { a: value })).toBe(YES);
      expect(check({ operator: "exists", value: false }, "a", { a: value })).toBe(NO);
      expect(testValue({ operator: "exists", value: true }, value)).toBe(YES);
      expect(testValue({ operator: "exists", value: false }, value)).toBe(NO);
    }
  });

  it("OP-19 exists: false on a missing path is satisfied", () => {
    expect(check({ operator: "exists", value: false }, "a", {})).toBe(YES);
    expect(check({ operator: "exists", value: false }, "a.b", { a: null })).toBe(YES);
    expect(check({ operator: "exists", value: false }, "a[0]", { a: [] })).toBe(YES);
    expect(check({ operator: "exists", value: false }, "a[*]", { a: [] })).toBe(YES);
    expect(check({ operator: "exists", value: false }, "toString", {})).toBe(YES);
    expect(check({ operator: "exists", value: true }, "a", {})).toBe(NO);
    expect(check({ operator: "exists", value: true }, "a[*]", { a: [] })).toBe(NO);
    expect(check({ operator: "exists", value: true }, "a[*]", { a: [null] })).toBe(YES);
    expect(check({ operator: "exists", value: true }, "a[*].b", { a: [{}, { b: 0 }] })).toBe(YES);
    expect(check({ operator: "exists", value: false }, "a[*].b", { a: [{}, { b: 0 }] })).toBe(NO);
  });

  it("OP-20 type for each of the six types", () => {
    for (const wanted of JSON_TYPES) {
      for (const [actual, value] of Object.entries(SAMPLES)) {
        const expected = actual === wanted ? YES : NO;
        expect(testValue({ operator: "type", value: wanted }, value)).toBe(expected);
        expect(check({ operator: "type", value: wanted }, "a", { a: value })).toBe(expected);
      }
      expect(check({ operator: "type", value: wanted }, "a", {})).toBe(NO);
    }
    expect(testValue({ operator: "type", value: "object" }, [])).toBe(NO);
    expect(testValue({ operator: "type", value: "object" }, null)).toBe(NO);
    expect(testValue({ operator: "type", value: "array" }, {})).toBe(NO);
    expect(testValue({ operator: "type", value: "number" }, 0)).toBe(YES);
    expect(testValue({ operator: "type", value: "number" }, -1.5e-7)).toBe(YES);
    expect(testValue({ operator: "type", value: "string" }, "")).toBe(YES);
    expect(testValue({ operator: "type", value: "boolean" }, false)).toBe(YES);
  });

  it("OP-21 type: number is unsatisfied by a numeric string", () => {
    for (const value of ["1", "0", "1.5", "-2", "1e3", "NaN", "Infinity"]) {
      expect(testValue({ operator: "type", value: "number" }, value)).toBe(NO);
      expect(testValue({ operator: "type", value: "string" }, value)).toBe(YES);
    }
    expect(testValue({ operator: "type", value: "boolean" }, "true")).toBe(NO);
    expect(testValue({ operator: "type", value: "null" }, "null")).toBe(NO);
    expect(testValue({ operator: "type", value: "boolean" }, 0)).toBe(NO);
  });

  it("names the JSON type of a value, and of nothing else", () => {
    for (const [type, value] of Object.entries(SAMPLES)) {
      expect(jsonTypeOf(value)).toBe(type);
    }
    for (const value of [
      undefined,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      10n,
      Symbol("s"),
      (): void => undefined,
    ]) {
      expect(jsonTypeOf(value)).toBeUndefined();
    }
  });
});

describe("max_length and min_length", () => {
  it("OP-22 max_length and min_length on a string count code points, not UTF-16 units", () => {
    const emoji = "\u{1F600}\u{1F601}\u{1F602}";
    expect(emoji).toHaveLength(6);
    expect(testValue({ operator: "max_length", value: 3 }, emoji)).toBe(YES);
    expect(testValue({ operator: "max_length", value: 2 }, emoji)).toBe(NO);
    expect(testValue({ operator: "min_length", value: 3 }, emoji)).toBe(YES);
    expect(testValue({ operator: "min_length", value: 4 }, emoji)).toBe(NO);
    expect(testValue({ operator: "min_length", value: 6 }, emoji)).toBe(NO);
    // Mixed, and surrogates that pair with nothing: each counts as one.
    expect(testValue({ operator: "max_length", value: 3 }, "a\u{1F600}b")).toBe(YES);
    expect(testValue({ operator: "min_length", value: 4 }, "a\u{1F600}b")).toBe(NO);
    for (const lone of [
      "\uD83D",
      "\uDE00",
      "\uDE00\uD83D",
      "\uD83D\uD83D",
      "\uD83Dx",
      // A second half after something that is not a first half, and a first half before
      // something that is past the second halves: two each, never one.
      "x\uDE00",
      "\uE000\uDE00",
      "\uD83D\uE000",
    ]) {
      const units = lone.length;
      expect(testValue({ operator: "max_length", value: units }, lone)).toBe(YES);
      expect(testValue({ operator: "min_length", value: units }, lone)).toBe(YES);
      expect(testValue({ operator: "max_length", value: units - 1 }, lone)).toBe(NO);
      expect(testValue({ operator: "min_length", value: units + 1 }, lone)).toBe(NO);
    }
    // Code points, not what a reader sees: a combining mark is one more.
    expect(testValue({ operator: "max_length", value: 1 }, "e\u0301")).toBe(NO);
    expect(testValue({ operator: "max_length", value: 2 }, "e\u0301")).toBe(YES);
  });

  it("OP-22 max_length and min_length at the boundary, on a missing path and on other types", () => {
    expect(testValue({ operator: "max_length", value: 0 }, "")).toBe(YES);
    expect(testValue({ operator: "max_length", value: 0 }, "a")).toBe(NO);
    expect(testValue({ operator: "min_length", value: 0 }, "")).toBe(YES);
    expect(testValue({ operator: "min_length", value: 1 }, "")).toBe(NO);
    expect(testValue({ operator: "max_length", value: 5 }, "abcde")).toBe(YES);
    expect(testValue({ operator: "max_length", value: 5 }, "abcdef")).toBe(NO);
    expect(testValue({ operator: "min_length", value: 5 }, "abcde")).toBe(YES);
    expect(testValue({ operator: "min_length", value: 5 }, "abcd")).toBe(NO);
    expect(check({ operator: "max_length", value: 5 }, "name", {})).toBe(NO);
    expect(check({ operator: "min_length", value: 0 }, "name", {})).toBe(NO);
    for (const value of [3, 0, true, null, { length: 2 }, { a: 1, b: 2 }] as JsonValue[]) {
      expect(testValue({ operator: "max_length", value: 100 }, value)).toBe(NO);
      expect(testValue({ operator: "min_length", value: 0 }, value)).toBe(NO);
    }
  });

  it("OP-23 max_length on an array counts items", () => {
    expect(testValue({ operator: "max_length", value: 2 }, ["long item", "another"])).toBe(YES);
    expect(testValue({ operator: "max_length", value: 2 }, [1, 2, 3])).toBe(NO);
    expect(testValue({ operator: "max_length", value: 0 }, [])).toBe(YES);
    expect(testValue({ operator: "max_length", value: 1 }, [[1, 2, 3]])).toBe(YES);
    expect(testValue({ operator: "min_length", value: 3 }, [1, 2, 3])).toBe(YES);
    expect(testValue({ operator: "min_length", value: 4 }, [1, 2, 3])).toBe(NO);
    expect(testValue({ operator: "min_length", value: 1 }, [])).toBe(NO);
    expect(check({ operator: "max_length", value: 2 }, "ids", { ids: [1, 2] })).toBe(YES);
    expect(check({ operator: "max_length", value: 2 }, "ids", { ids: [1, 2, 3] })).toBe(NO);
  });
});

describe("matches and not_matches", () => {
  it("a pattern is searched for in a string, and not_matches is the opposite", () => {
    const matches = pattern("matches", "^select");
    const notMatches = pattern("not_matches", "^select");
    expect(testValue(matches, "select 1")).toBe(YES);
    expect(testValue(matches, "drop table t")).toBe(NO);
    expect(testValue(matches, "")).toBe(NO);
    expect(testValue(notMatches, "select 1")).toBe(NO);
    expect(testValue(notMatches, "drop table t")).toBe(YES);
    expect(testValue(notMatches, "")).toBe(YES);
    expect(check(matches, "sql", { sql: "select 1" })).toBe(YES);
    expect(check(notMatches, "sql", { sql: "select 1" })).toBe(NO);
  });

  it("with a wildcard, some element has to match, or some element not to match", () => {
    const matches = pattern("matches", "^select");
    const notMatches = pattern("not_matches", "^select");
    expect(check(matches, "q[*]", { q: [1, "drop", "select 1"] })).toBe(YES);
    expect(check(matches, "q[*]", { q: [1, "drop"] })).toBe(NO);
    expect(check(notMatches, "q[*]", { q: ["select 1", "drop"] })).toBe(YES);
    expect(check(notMatches, "q[*]", { q: ["select 1", "select 2"] })).toBe(NO);
    // A number is not a string that does not match.
    expect(check(notMatches, "q[*]", { q: ["select 1", 7] })).toBe(NO);
  });

  it("a pattern on a missing path or on a value that is not a string is unsatisfied", () => {
    for (const operator of ["matches", "not_matches"] as const) {
      const test = pattern(operator, ".*", "i");
      for (const value of [1, true, null, ["select"], { sql: "select" }] as JsonValue[]) {
        expect(testValue(test, value)).toBe(NO);
      }
      expect(check(test, "sql", {})).toBe(NO);
      expect(testValues(test, [])).toBe(NO);
    }
  });

  it("a string above the size limit is indeterminate, whatever the pattern", () => {
    const atLimit = "a".repeat(MAX_TESTED_STRING_LENGTH);
    const above = `${atLimit}a`;
    for (const operator of ["matches", "not_matches"] as const) {
      for (const source of ["a", "b", "^", "^$"]) {
        const test = pattern(operator, source);
        expect(testValue(test, atLimit)).not.toBe(UNKNOWN);
        expect(testValue(test, above)).toBe(UNKNOWN);
        expect(testValues(test, ["a", above])).toBe(UNKNOWN);
        expect(testValues(test, [above, "a"])).toBe(UNKNOWN);
      }
    }
  });

  it("a pattern that fails while matching is indeterminate, never satisfied", () => {
    const failing = {
      test: (): boolean => {
        throw new Error("engine failure");
      },
    };
    for (const operator of ["matches", "not_matches"] as const) {
      const test: Test = { operator, value: "x", flags: "", pattern: failing };
      expect(testValue(test, "x")).toBe(UNKNOWN);
      expect(testValues(test, ["x"])).toBe(UNKNOWN);
      // What is not a string is settled before the pattern is tried.
      expect(testValue(test, 1)).toBe(NO);
    }
  });
});

describe("every operator", () => {
  it("is unsatisfied on a missing path, negated operators included; only exists: false is not", () => {
    for (const test of ONE_OF_EACH) {
      expect(testValues(test, [])).toBe(NO);
      expect(check(test, "missing", {})).toBe(NO);
      expect(check(test, "a.b.c", { a: { b: 1 } })).toBe(NO);
    }
    expect(testValues({ operator: "exists", value: true }, [])).toBe(NO);
    expect(testValues({ operator: "exists", value: false }, [])).toBe(YES);
    expect(ONE_OF_EACH.map((test) => test.operator).sort()).toEqual(
      OPERATORS.filter(
        (operator) => !["matches", "not_matches", "exists"].includes(operator),
      ).sort(),
    );
  });

  it("is unsatisfied on a value of a type it does not take", () => {
    const takes: Partial<Record<Test["operator"], readonly JsonType[]>> = {
      contains: ["string", "array"],
      not_contains: ["string", "array"],
      starts_with: ["string"],
      ends_with: ["string"],
      gt: ["number"],
      gte: ["number"],
      lt: ["number"],
      lte: ["number"],
      max_length: ["string", "array"],
      min_length: ["string", "array"],
    };
    for (const test of ONE_OF_EACH) {
      const accepted = takes[test.operator];
      if (accepted === undefined) {
        continue;
      }
      for (const type of JSON_TYPES) {
        if (!accepted.includes(type)) {
          expect(testValue(test, SAMPLES[type])).toBe(NO);
          expect(check(test, "a", { a: SAMPLES[type] })).toBe(NO);
        }
      }
    }
  });

  it("gives indeterminate for a value that is not JSON", () => {
    const strays = [
      undefined,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      10n,
      Symbol("s"),
      (): void => undefined,
    ] as unknown as JsonValue[];
    for (const stray of strays) {
      for (const test of ONE_OF_EACH) {
        expect(testValue(test, stray)).toBe(UNKNOWN);
        expect(testValues(test, ["x", stray])).toBe(UNKNOWN);
      }
      expect(testValue(pattern("matches", "x"), stray)).toBe(UNKNOWN);
      expect(testValue({ operator: "exists", value: true }, stray)).toBe(UNKNOWN);
    }
  });

  it("never changes the value or the test", () => {
    const value = { list: [1, { a: "x" }], text: "x;y", n: 1 };
    const frozen = structuredClone(value);
    Object.freeze(frozen);
    Object.freeze(frozen.list);
    const operand: JsonValue = { list: [1, { a: "x" }], text: "x;y", n: 1 };
    const before = JSON.stringify(operand);
    expect(testValue({ operator: "equals", value: operand }, frozen)).toBe(YES);
    expect(testValue({ operator: "in", value: [operand] }, frozen)).toBe(YES);
    expect(testValue({ operator: "contains", value: operand }, [frozen])).toBe(YES);
    expect(JSON.stringify(operand)).toBe(before);
    expect(frozen).toEqual(value);
  });

  it("never calls an accessor and never reads a prototype", () => {
    let calls = 0;
    const trapped = {} as Record<string, JsonValue>;
    Object.defineProperty(trapped, "a", {
      enumerable: true,
      get: (): JsonValue => {
        calls += 1;
        return 1;
      },
    });
    expect(testValue({ operator: "equals", value: { a: 1 } }, trapped)).toBe(NO);
    expect(testValue({ operator: "equals", value: trapped }, { a: 1 })).toBe(NO);
    expect(calls).toBe(0);

    const inherited = Object.create({ a: 1 }) as Record<string, JsonValue>;
    expect(testValue({ operator: "equals", value: { a: 1 } }, inherited)).toBe(NO);
    expect(testValue({ operator: "equals", value: {} }, inherited)).toBe(YES);

    // Same number of keys, one of them only on the prototype of the other side.
    const shadow = Object.create({ a: 1 }) as Record<string, JsonValue>;
    shadow["b"] = 1;
    expect(testValue({ operator: "equals", value: { a: 1 } }, shadow)).toBe(NO);

    const proto = JSON.parse('{"__proto__": {"admin": true}}') as JsonValue;
    expect(testValue({ operator: "equals", value: {} }, proto)).toBe(NO);
    expect(testValue({ operator: "equals", value: proto }, proto)).toBe(YES);
    expect(
      testValue(
        { operator: "equals", value: JSON.parse('{"__proto__": {"admin": true}}') as JsonValue },
        proto,
      ),
    ).toBe(YES);
    expect(
      testValue(
        { operator: "equals", value: JSON.parse('{"__proto__": {"admin": false}}') as JsonValue },
        proto,
      ),
    ).toBe(NO);
    expect(testValue({ operator: "equals", value: { constructor: 1 } }, {})).toBe(NO);
    expect(testValue({ operator: "equals", value: { toString: 1 } }, { valueOf: 1 })).toBe(NO);
  });

  it("an array with a hole is equal to nothing, itself aside", () => {
    // eslint-disable-next-line no-sparse-arrays -- the hole is the point
    const holed = [1, , 3] as JsonValue[];
    expect(jsonEquals(holed, [1, null, 3])).toBe(false);
    expect(jsonEquals([1, null, 3], holed)).toBe(false);
    expect(jsonEquals(holed, structuredClone(holed))).toBe(false);
    expect(jsonEquals(holed, holed)).toBe(true);
  });

  it("compares values nested far deeper than the stack would allow", () => {
    const nest = (depth: number, core: JsonValue): JsonValue => {
      let value = core;
      for (let level = 0; level < depth; level += 1) {
        value = level % 2 === 0 ? [value] : { k: value };
      }
      return value;
    };
    const depth = 200_000;
    expect(testValue({ operator: "equals", value: nest(depth, 1) }, nest(depth, 1))).toBe(YES);
    expect(testValue({ operator: "equals", value: nest(depth, 1) }, nest(depth, 2))).toBe(NO);
    expect(testValue({ operator: "not_equals", value: nest(depth, 1) }, nest(depth, 2))).toBe(YES);
    expect(testValue({ operator: "contains", value: nest(depth, 1) }, [nest(depth, 1)])).toBe(YES);
  });
});

describe("a path with a wildcard", () => {
  it("OP-25 the test is satisfied when some element satisfies it", () => {
    const args: JsonValue = {
      files: [{ path: "/srv/a.txt" }, { path: "/etc/passwd" }, { name: "no path" }, null, 7],
    };
    expect(check({ operator: "starts_with", value: "/etc/" }, "files[*].path", args)).toBe(YES);
    expect(check({ operator: "starts_with", value: "/srv/" }, "files[*].path", args)).toBe(YES);
    expect(check({ operator: "starts_with", value: "/root/" }, "files[*].path", args)).toBe(NO);
    expect(check({ operator: "equals", value: "/etc/passwd" }, "files[*].path", args)).toBe(YES);
    expect(check({ operator: "in", value: ["/x", "/etc/passwd"] }, "files[*].path", args)).toBe(
      YES,
    );
    expect(check({ operator: "contains", value: "passwd" }, "files[*].path", args)).toBe(YES);
    expect(check({ operator: "type", value: "null" }, "files[*]", args)).toBe(YES);
    expect(check({ operator: "type", value: "boolean" }, "files[*]", args)).toBe(NO);
    expect(check({ operator: "gt", value: 6 }, "files[*]", args)).toBe(YES);
    expect(check({ operator: "gt", value: 7 }, "files[*]", args)).toBe(NO);
    // Only the last element satisfies; only the first; none; nothing to go through.
    expect(testValues({ operator: "equals", value: 3 }, [1, 2, 3])).toBe(YES);
    expect(testValues({ operator: "equals", value: 1 }, [1, 2, 3])).toBe(YES);
    expect(testValues({ operator: "equals", value: 4 }, [1, 2, 3])).toBe(NO);
    expect(check({ operator: "equals", value: 4 }, "files[*]", { files: [] })).toBe(NO);
    expect(check({ operator: "equals", value: 4 }, "files[*]", { files: "4" })).toBe(NO);
  });

  it("OP-25 through a policy file, with nested wildcards", () => {
    const leaf = leafOf('arg: "batches[*].rows[*].op"', "equals: delete");
    expect(
      judge(leaf, {
        batches: [{ rows: [{ op: "insert" }] }, { rows: [{ op: "update" }, { op: "delete" }] }],
      }),
    ).toBe(YES);
    expect(
      judge(leaf, { batches: [{ rows: [{ op: "insert" }] }, { rows: [{ op: "update" }] }] }),
    ).toBe(NO);
    expect(judge(leaf, { batches: [] })).toBe(NO);
  });

  it("OP-26 a negated operator is satisfied when some element satisfies the negation", () => {
    const mixed: JsonValue = { tags: ["safe", "danger"] };
    const allSafe: JsonValue = { tags: ["safe", "safe"] };
    const empty: JsonValue = { tags: [] };

    const notEquals: Test = { operator: "not_equals", value: "safe" };
    expect(check(notEquals, "tags[*]", mixed)).toBe(YES);
    expect(check(notEquals, "tags[*]", allSafe)).toBe(NO);
    expect(check(notEquals, "tags[*]", empty)).toBe(NO);
    // "Some element is not danger" holds although one element is danger.
    expect(check({ operator: "not_equals", value: "danger" }, "tags[*]", mixed)).toBe(YES);

    const notIn: Test = { operator: "not_in", value: ["safe", "ok"] };
    expect(check(notIn, "tags[*]", mixed)).toBe(YES);
    expect(check(notIn, "tags[*]", allSafe)).toBe(NO);
    expect(check(notIn, "tags[*]", empty)).toBe(NO);

    const notContains: Test = { operator: "not_contains", value: "afe" };
    expect(check(notContains, "tags[*]", mixed)).toBe(YES);
    expect(check(notContains, "tags[*]", allSafe)).toBe(NO);
    expect(check(notContains, "tags[*]", empty)).toBe(NO);
    // Elements of the wrong type satisfy neither the operator nor its negation.
    expect(check(notContains, "tags[*]", { tags: [1, null, true] })).toBe(NO);
    expect(check(notContains, "tags[*]", { tags: [1, "danger"] })).toBe(YES);
  });

  it("exists is about the path, not about each element", () => {
    const args: JsonValue = { files: [{ path: "a" }, {}] };
    expect(check({ operator: "exists", value: true }, "files[*].path", args)).toBe(YES);
    expect(check({ operator: "exists", value: false }, "files[*].path", args)).toBe(NO);
    expect(check({ operator: "exists", value: false }, "files[*].owner", args)).toBe(YES);
    expect(check({ operator: "exists", value: true }, "files[*].owner", args)).toBe(NO);
  });

  it("is indeterminate above the element limit, whatever the test", () => {
    const atLimit = Array.from({ length: MAX_WILDCARD_ELEMENTS }, () => 0);
    const aboveLimit = [...atLimit, 0];
    expect(testValues({ operator: "equals", value: 0 }, atLimit)).toBe(YES);
    expect(testValues({ operator: "equals", value: 1 }, atLimit)).toBe(NO);
    expect(testValues({ operator: "exists", value: true }, atLimit)).toBe(YES);
    for (const test of [...ONE_OF_EACH, { operator: "exists", value: true } as Test]) {
      expect(testValues(test, aboveLimit)).toBe(UNKNOWN);
    }
    expect(testValues({ operator: "exists", value: false }, aboveLimit)).toBe(UNKNOWN);
  });
});
