import { describe, expect, it } from "vitest";

import {
  MAX_PATH_SEGMENTS,
  MAX_WILDCARD_ELEMENTS,
  parsePath,
  resolvePath,
} from "../../../src/policy/index.js";
import type { JsonValue, Segment } from "../../../src/policy/index.js";

function key(name: string): Segment {
  return { kind: "key", key: name };
}

function index(position: number): Segment {
  return { kind: "index", index: position };
}

const WILDCARD: Segment = { kind: "wildcard" };

function segmentsOf(text: string): readonly Segment[] {
  const parsed = parsePath(text);
  if (!parsed.ok) {
    throw new Error(`expected a valid path: ${parsed.message}`);
  }
  return parsed.segments;
}

/** What is wrong with a path that must be rejected. */
function problemOf(text: string): string {
  const parsed = parsePath(text);
  if (parsed.ok) {
    throw new Error("expected an invalid path");
  }
  return parsed.message;
}

/** The values `text` leads to in `root`. Fails when a limit was exceeded. */
function valuesOf(text: string, root: JsonValue | undefined): readonly JsonValue[] {
  const resolution = resolvePath(segmentsOf(text), root);
  if (resolution.kind !== "values") {
    throw new Error("expected the path to be resolved within the limits");
  }
  return resolution.values;
}

/** JSON text as the gateway gets it: parsed, so that `__proto__` is an own key. */
function json(text: string): JsonValue {
  return JSON.parse(text) as JsonValue;
}

describe("parsePath", () => {
  it("reads keys separated by dots", () => {
    expect(segmentsOf("sql")).toEqual([key("sql")]);
    expect(segmentsOf("options.dry_run")).toEqual([key("options"), key("dry_run")]);
    expect(segmentsOf("a.b.c")).toEqual([key("a"), key("b"), key("c")]);
  });

  it("reads indexes and wildcards after a key, any number of them", () => {
    expect(segmentsOf("files[0].path")).toEqual([key("files"), index(0), key("path")]);
    expect(segmentsOf("files[*].path")).toEqual([key("files"), WILDCARD, key("path")]);
    expect(segmentsOf("m[12][*][0]")).toEqual([key("m"), index(12), WILDCARD, index(0)]);
    expect(segmentsOf("a[*].b[*].c")).toEqual([key("a"), WILDCARD, key("b"), WILDCARD, key("c")]);
    expect(segmentsOf("a[9007199254740991]")).toEqual([key("a"), index(Number.MAX_SAFE_INTEGER)]);
  });

  it("reads quoted keys: dots, brackets, spaces, escapes and the empty key", () => {
    expect(segmentsOf('headers."x.custom"')).toEqual([key("headers"), key("x.custom")]);
    expect(segmentsOf('"a[0]".b')).toEqual([key("a[0]"), key("b")]);
    expect(segmentsOf('""')).toEqual([key("")]);
    expect(segmentsOf('a."".b')).toEqual([key("a"), key(""), key("b")]);
    expect(segmentsOf('" a b\t"')).toEqual([key(" a b\t")]);
    expect(segmentsOf('"say \\"hi\\""')).toEqual([key('say "hi"')]);
    expect(segmentsOf('"back\\\\slash"')).toEqual([key("back\\slash")]);
    expect(segmentsOf('"q"[1]."r"[*]')).toEqual([key("q"), index(1), key("r"), WILDCARD]);
  });

  it("takes an unquoted key as written: case, digits, signs and Unicode", () => {
    expect(segmentsOf("SQL.Sql")).toEqual([key("SQL"), key("Sql")]);
    expect(segmentsOf("0.-1.*")).toEqual([key("0"), key("-1"), key("*")]);
    expect(segmentsOf("ação.🚀.日本")).toEqual([key("ação"), key("🚀"), key("日本")]);
    expect(segmentsOf("__proto__.constructor.prototype")).toEqual([
      key("__proto__"),
      key("constructor"),
      key("prototype"),
    ]);
    expect(segmentsOf("a-b_c$d:e/f")).toEqual([key("a-b_c$d:e/f")]);
  });

  it("gives frozen segments", () => {
    const segments = segmentsOf('a."b"[0][*]');
    expect(Object.isFrozen(segments)).toBe(true);
    expect(segments.every((segment) => Object.isFrozen(segment))).toBe(true);
  });

  it("rejects an empty path and one that starts with a bracket", () => {
    expect(problemOf("")).toBe("must not be empty");
    expect(problemOf("[0]")).toBe("must start with a key");
    expect(problemOf("[*].a")).toBe("must start with a key");
  });

  it("rejects an empty key between dots, at the start, at the end and before a bracket", () => {
    expect(problemOf("a..b")).toBe('has an empty key, which is written as "" at character 3');
    expect(problemOf(".a")).toBe('has an empty key, which is written as "" at character 1');
    expect(problemOf("a.")).toBe('has an empty key, which is written as "" at character 3');
    expect(problemOf(".")).toBe('has an empty key, which is written as "" at character 1');
    expect(problemOf("a.[0]")).toBe('has an empty key, which is written as "" at character 3');
    expect(problemOf("a[0]..b")).toBe('has an empty key, which is written as "" at character 6');
  });

  it("rejects brackets that are not closed or hold something else than an index or *", () => {
    expect(problemOf("a[")).toBe("has a bracket that is not closed at character 2");
    expect(problemOf("a[0")).toBe("has a bracket that is not closed at character 2");
    expect(problemOf("a.b[*")).toBe("has a bracket that is not closed at character 4");
    const notAnIndex = "has brackets around something that is not an index or * at character 2";
    for (const path of [
      "a[x]",
      "a[]",
      "a[ 0]",
      "a[0 ]",
      "a[01]",
      "a[00]",
      "a[+1]",
      "a[1.0]",
      "a[1e3]",
      "a[**]",
      "a[-]",
      "a[--1]",
      "a[-x]",
      'a["b"]',
      "a[[0]]",
      "a[٣]",
      "a[0x1]",
    ]) {
      expect(problemOf(path), path).toBe(notAnIndex);
    }
  });

  it("PT-05 rejects a negative index", () => {
    expect(problemOf("a[-1]")).toBe("has a negative index at character 2");
    expect(problemOf("a.b[-0]")).toBe("has a negative index at character 4");
    expect(problemOf("a[-12].c")).toBe("has a negative index at character 2");
  });

  it("rejects an index that is not a safe integer", () => {
    expect(problemOf("a[9007199254740992]")).toBe("has an index that is too large at character 2");
    expect(problemOf(`a.b[${"9".repeat(400)}]`)).toBe(
      "has an index that is too large at character 4",
    );
  });

  it("rejects anything but a dot or a bracket after a bracket or a quoted key", () => {
    expect(problemOf("a[0]b")).toBe("needs a dot or a bracket at character 5");
    expect(problemOf('"a"b')).toBe("needs a dot or a bracket at character 4");
    expect(problemOf('"a""b"')).toBe("needs a dot or a bracket at character 4");
    expect(problemOf("a[0]]")).toBe("needs a dot or a bracket at character 5");
    expect(problemOf("a[*] ")).toBe("needs a dot or a bracket at character 5");
  });

  it("rejects an unquoted key with a quote, a backslash, a closing bracket, a space or a control character", () => {
    const message = "has a character that is only allowed in a quoted key at character";
    expect(problemOf('a"b"')).toBe(`${message} 2`);
    expect(problemOf("a\\b")).toBe(`${message} 2`);
    expect(problemOf("a]")).toBe(`${message} 2`);
    expect(problemOf("]")).toBe(`${message} 1`);
    expect(problemOf("\\")).toBe(`${message} 1`);
    expect(problemOf("a.b c")).toBe(`${message} 4`);
    expect(problemOf(" sql")).toBe(`${message} 1`);
    expect(problemOf("sql ")).toBe(`${message} 4`);
    expect(problemOf("a.\tb")).toBe(`${message} 3`);
    expect(problemOf("a\nb")).toBe(`${message} 2`);
    expect(problemOf("a\u0000")).toBe(`${message} 2`);
    expect(problemOf("a\u00a0b")).toBe(`${message} 2`);
    expect(problemOf("a\u2028b")).toBe(`${message} 2`);
    expect(problemOf("a\u0085")).toBe(`${message} 2`);
  });

  it("rejects a quoted key that is not closed, and a backslash before anything but a quote or a backslash", () => {
    expect(problemOf('"')).toBe("has a quoted key that is not closed at character 1");
    expect(problemOf('a."b')).toBe("has a quoted key that is not closed at character 3");
    expect(problemOf('"a\\"')).toBe("has a quoted key that is not closed at character 1");
    const backslash = 'has a backslash that is not part of \\" or \\\\ at character';
    expect(problemOf('"a\\nb"')).toBe(`${backslash} 3`);
    expect(problemOf('"\\u0041"')).toBe(`${backslash} 2`);
    expect(problemOf('"a\\')).toBe(`${backslash} 3`);
  });

  it("takes 16 segments and rejects 17, whatever the segments are", () => {
    expect(MAX_PATH_SEGMENTS).toBe(16);
    const keys = (count: number): string => Array.from({ length: count }, () => "k").join(".");
    expect(segmentsOf(keys(16))).toHaveLength(16);
    expect(problemOf(keys(17))).toBe("must have at most 16 segments");
    expect(problemOf(keys(400))).toBe("must have at most 16 segments");

    expect(segmentsOf(`a${"[0]".repeat(15)}`)).toHaveLength(16);
    expect(problemOf(`a${"[0]".repeat(16)}`)).toBe("must have at most 16 segments");
    expect(segmentsOf(`a${"[*]".repeat(15)}`)).toHaveLength(16);
    expect(problemOf(`a${"[*]".repeat(16)}`)).toBe("must have at most 16 segments");
    expect(segmentsOf(`a[0].b[*]${'."q"'.repeat(12)}`)).toHaveLength(16);
    expect(problemOf(`a[0].b[*]${'."q"'.repeat(13)}`)).toBe("must have at most 16 segments");
  });

  it("reports a malformed segment before the length, when it comes first", () => {
    expect(problemOf(`a..${"b.".repeat(30)}c`)).toBe(
      'has an empty key, which is written as "" at character 3',
    );
  });

  it("never repeats any part of the path in a message", () => {
    const marker = "S3CR3T";
    for (const path of [
      `${marker}..b`,
      `${marker}[`,
      `${marker}[${marker}]`,
      `${marker}[-1]`,
      `"${marker}`,
      `"${marker}\\x"`,
      `${marker} ${marker}`,
      `"${marker}"${marker}`,
      `${marker}[99999999999999999999]`,
      Array.from({ length: 17 }, () => marker).join("."),
    ]) {
      expect(problemOf(path)).not.toContain(marker);
    }
  });
});

describe("resolvePath", () => {
  it("PT-01 resolves a simple key", () => {
    expect(valuesOf("sql", { sql: "select 1" })).toEqual(["select 1"]);
    expect(valuesOf("sql", { other: 1 })).toEqual([]);
  });

  it("PT-02 resolves a nested path", () => {
    expect(valuesOf("options.dry_run", { options: { dry_run: false } })).toEqual([false]);
    expect(valuesOf("a.b.c.d", { a: { b: { c: { d: [1, { e: 2 }] } } } })).toEqual([[1, { e: 2 }]]);
    expect(valuesOf("a.b.c", { a: { b: {} } })).toEqual([]);
    expect(valuesOf("a.b.c", { a: { b: "c" } })).toEqual([]);
    expect(valuesOf("a.b", { a: 7 })).toEqual([]);
    expect(valuesOf("a.b", { a: true })).toEqual([]);
  });

  it("PT-03 resolves an array index", () => {
    const root = { files: [{ path: "/a" }, { path: "/b" }], m: [[1, 2], [3]] };
    expect(valuesOf("files[0].path", root)).toEqual(["/a"]);
    expect(valuesOf("files[1].path", root)).toEqual(["/b"]);
    expect(valuesOf("files[1]", root)).toEqual([{ path: "/b" }]);
    expect(valuesOf("m[0][1]", root)).toEqual([2]);
    expect(valuesOf("m[1][0]", root)).toEqual([3]);
  });

  it("PT-04 does not resolve an index outside the array", () => {
    const root = { a: [1, 2], empty: [] };
    expect(valuesOf("a[2]", root)).toEqual([]);
    expect(valuesOf("a[100]", root)).toEqual([]);
    expect(valuesOf("a[9007199254740991]", root)).toEqual([]);
    expect(valuesOf("empty[0]", root)).toEqual([]);
    expect(valuesOf("a[2].b", root)).toEqual([]);
  });

  it("PT-06 gives every element for a wildcard, in order", () => {
    expect(valuesOf("a[*]", { a: [3, "x", null, [4], { b: 5 }] })).toEqual([
      3,
      "x",
      null,
      [4],
      { b: 5 },
    ]);
    const root = { files: [{ path: "/a" }, { name: "no path" }, { path: "/c" }, 7, null] };
    expect(valuesOf("files[*].path", root)).toEqual(["/a", "/c"]);
  });

  it("PT-07 gives nothing for a wildcard on an empty array", () => {
    expect(valuesOf("a[*]", { a: [] })).toEqual([]);
    expect(valuesOf("a[*].b", { a: [] })).toEqual([]);
    expect(valuesOf("a[*][*]", { a: [[], []] })).toEqual([]);
  });

  it("PT-08 does not resolve a wildcard on a value that is not an array", () => {
    for (const value of [{ 0: "x", length: 1 }, "text", 5, true, null] as JsonValue[]) {
      expect(valuesOf("a[*]", { a: value })).toEqual([]);
    }
    expect(valuesOf("a[*]", {})).toEqual([]);
  });

  it("PT-09 gives the product for nested wildcards", () => {
    const root = {
      a: [
        { b: [{ c: 1 }, { c: 2 }] },
        { b: [] },
        { b: [{ c: 3 }, { d: 0 }, { c: 4 }] },
        { b: "not a list" },
        {},
      ],
    };
    expect(valuesOf("a[*].b[*].c", root)).toEqual([1, 2, 3, 4]);
    expect(
      valuesOf("m[*][*]", {
        m: [
          [1, 2],
          [3, 4],
        ],
      }),
    ).toEqual([1, 2, 3, 4]);
    expect(valuesOf("a[*].b[0].c", root)).toEqual([1, 3]);
  });

  it("PT-10 resolves a quoted key with a dot", () => {
    const root = { headers: { "x.custom": "v", x: { custom: "nested" } } };
    expect(valuesOf('headers."x.custom"', root)).toEqual(["v"]);
    expect(valuesOf("headers.x.custom", root)).toEqual(["nested"]);
  });

  it("PT-11 resolves a quoted key with brackets", () => {
    const root = { "a[0]": "key", a: ["element"], "b[*]": 1, "c]": 2 };
    expect(valuesOf('"a[0]"', root)).toEqual(["key"]);
    expect(valuesOf("a[0]", root)).toEqual(["element"]);
    expect(valuesOf('"b[*]"', root)).toEqual([1]);
    expect(valuesOf('"c]"', root)).toEqual([2]);
  });

  it("PT-12 resolves an empty quoted key", () => {
    expect(valuesOf('""', { "": "empty" })).toEqual(["empty"]);
    expect(valuesOf('a."".b', { a: { "": { b: 1 } } })).toEqual([1]);
    expect(valuesOf('""', { a: 1 })).toEqual([]);
  });

  it("resolves quoted keys with quotes, backslashes and spaces", () => {
    const root = { 'say "hi"': 1, "back\\slash": 2, " padded ": 3 };
    expect(valuesOf('"say \\"hi\\""', root)).toEqual([1]);
    expect(valuesOf('"back\\\\slash"', root)).toEqual([2]);
    expect(valuesOf('" padded "', root)).toEqual([3]);
    expect(valuesOf("padded", root)).toEqual([]);
  });

  it("PT-13 does not resolve through null in the middle of the path", () => {
    expect(valuesOf("a.b", { a: null })).toEqual([]);
    expect(valuesOf("a[0]", { a: null })).toEqual([]);
    expect(valuesOf("a[*]", { a: null })).toEqual([]);
    expect(valuesOf("a[0].b", { a: [null] })).toEqual([]);
    expect(valuesOf("a[*].b", { a: [null, { b: 1 }] })).toEqual([1]);
  });

  it("PT-14 resolves null at the end of the path, as a value", () => {
    expect(valuesOf("a", { a: null })).toEqual([null]);
    expect(valuesOf("a.b", { a: { b: null } })).toEqual([null]);
    expect(valuesOf("a[1]", { a: [0, null] })).toEqual([null]);
    expect(valuesOf("a[*]", { a: [null, null] })).toEqual([null, null]);
  });

  it("PT-15 reads __proto__ as a key of the data, never as the prototype", () => {
    const root = json('{"__proto__": {"admin": true}, "a": {"__proto__": "data"}, "b": {}}');
    expect(valuesOf("__proto__", root)).toEqual([{ admin: true }]);
    expect(valuesOf("__proto__.admin", root)).toEqual([true]);
    expect(valuesOf("a.__proto__", root)).toEqual(["data"]);
    // The key did not become the prototype of the object that holds it.
    expect(valuesOf("admin", root)).toEqual([]);
    // Where the data has no such key, the real prototype is not reached.
    expect(valuesOf("b.__proto__", root)).toEqual([]);
    expect(valuesOf("__proto__", {})).toEqual([]);
    expect(valuesOf("a.__proto__", { a: [] })).toEqual([]);
    expect(valuesOf("b.__proto__.constructor", root)).toEqual([]);
    expect(Object.hasOwn(Object.prototype, "admin")).toBe(false);
  });

  it("PT-16 reads constructor and prototype as keys of the data", () => {
    const root = json('{"constructor": {"prototype": {"x": 1}}, "prototype": 2, "a": {}}');
    expect(valuesOf("constructor", root)).toEqual([{ prototype: { x: 1 } }]);
    expect(valuesOf("constructor.prototype.x", root)).toEqual([1]);
    expect(valuesOf("prototype", root)).toEqual([2]);
    expect(valuesOf("a.constructor", root)).toEqual([]);
    expect(valuesOf("a.constructor.prototype", root)).toEqual([]);
    expect(valuesOf("a.prototype", root)).toEqual([]);
    expect(valuesOf("constructor.name", {})).toEqual([]);
  });

  it("PT-17 does not resolve an inherited property", () => {
    const root = { a: {}, list: [1, 2], text: "abc" };
    for (const name of ["toString", "hasOwnProperty", "valueOf", "isPrototypeOf"]) {
      expect(valuesOf(name, root), name).toEqual([]);
      expect(valuesOf(`a.${name}`, root), name).toEqual([]);
    }
    // Own properties that are not part of the JSON value are not reached either.
    expect(valuesOf("list.length", root)).toEqual([]);
    expect(valuesOf("list.map", root)).toEqual([]);
    expect(valuesOf("text.length", root)).toEqual([]);
    expect(valuesOf("text[0]", root)).toEqual([]);
    expect(valuesOf("text[*]", root)).toEqual([]);

    const inherited = Object.create({ secret: "inherited" }) as Record<string, JsonValue>;
    inherited["own"] = "own";
    expect(valuesOf("a.secret", { a: inherited })).toEqual([]);
    expect(valuesOf("a.own", { a: inherited })).toEqual(["own"]);
  });

  it("PT-18 does not resolve a numeric index on an object", () => {
    expect(valuesOf("a[0]", { a: { 0: "zero" } })).toEqual([]);
    expect(valuesOf("a[0]", { a: { "[0]": "zero", length: 1 } })).toEqual([]);
  });

  it('PT-19 resolves a numeric key of an object, written as a."0" or a.0', () => {
    expect(valuesOf('a."0"', { a: { 0: "zero" } })).toEqual(["zero"]);
    expect(valuesOf("a.0", { a: { 0: "zero" } })).toEqual(["zero"]);
    // A key never reaches into an array, not even one that looks like an index.
    expect(valuesOf('a."0"', { a: ["element"] })).toEqual([]);
    expect(valuesOf("a.0", { a: ["element"] })).toEqual([]);
  });

  it("PT-20 is indeterminate above 10,000 elements gone through by wildcards", () => {
    expect(MAX_WILDCARD_ELEMENTS).toBe(10_000);
    const atLimit = { a: Array.from({ length: 10_000 }, (_, position) => position) };
    expect(valuesOf("a[*]", atLimit)).toHaveLength(10_000);
    const above = { a: Array.from({ length: 10_001 }, () => 0) };
    expect(resolvePath(segmentsOf("a[*]"), above)).toEqual({ kind: "indeterminate" });
    // An index or a key on the same array is not a wildcard and is not counted.
    expect(valuesOf("a[10000]", above)).toEqual([0]);
  });

  it("counts the elements of every wildcard of the path together", () => {
    const rows = (count: number, width: number): JsonValue => ({
      a: Array.from({ length: count }, () => ({ b: Array.from({ length: width }, () => 1) })),
    });
    // 100 elements of `a` and 99 times 100 of `b`: 10,000 in all.
    const exact = rows(100, 100) as { a: { b: number[] }[] };
    exact.a[0] = { b: [] };
    expect(valuesOf("a[*].b[*]", exact)).toHaveLength(9900);
    // 100 elements of `a` and 100 times 100 of `b`: 10,100 in all.
    expect(resolvePath(segmentsOf("a[*].b[*]"), rows(100, 100))).toEqual({
      kind: "indeterminate",
    });
    // The elements count even when what follows leads nowhere.
    expect(resolvePath(segmentsOf("a[*].b[*].missing"), rows(100, 100))).toEqual({
      kind: "indeterminate",
    });
    expect(
      resolvePath(segmentsOf("a[*][*]"), { a: [[], Array.from({ length: 10_000 }, () => 0)] }),
    ).toEqual({ kind: "indeterminate" });
    expect(valuesOf("a[*][*]", { a: [Array.from({ length: 9_999 }, () => 0)] })).toHaveLength(
      9_999,
    );
  });

  it("PT-21 resolves Unicode keys, without normalizing them", () => {
    const root = { ação: 1, "🚀": { 日本: 2 }, "e\u0301": "decomposed", "\u00e9": "composed" };
    expect(valuesOf("ação", root)).toEqual([1]);
    expect(valuesOf("🚀.日本", root)).toEqual([2]);
    expect(valuesOf('"🚀"."日本"', root)).toEqual([2]);
    expect(valuesOf("e\u0301", root)).toEqual(["decomposed"]);
    expect(valuesOf("\u00e9", root)).toEqual(["composed"]);
  });

  it("PT-22 is case-sensitive", () => {
    const root = { sql: "lower", SQL: "upper", Options: { DryRun: true } };
    expect(valuesOf("sql", root)).toEqual(["lower"]);
    expect(valuesOf("SQL", root)).toEqual(["upper"]);
    expect(valuesOf("Sql", root)).toEqual([]);
    expect(valuesOf("Options.DryRun", root)).toEqual([true]);
    expect(valuesOf("options.DryRun", root)).toEqual([]);
    expect(valuesOf("Options.dryrun", root)).toEqual([]);
  });

  it("resolves nothing when there are no arguments, or when they are not an object", () => {
    expect(valuesOf("a", undefined)).toEqual([]);
    for (const root of [null, "a", 1, false, ["a"], [{ a: 1 }]] as JsonValue[]) {
      expect(valuesOf("a", root)).toEqual([]);
    }
  });

  it("never calls an accessor, and skips what is not a JSON value", () => {
    let called = 0;
    const trap: Record<string, JsonValue> = { plain: 1 };
    Object.defineProperty(trap, "getter", {
      enumerable: true,
      get() {
        called += 1;
        return "computed";
      },
    });
    expect(valuesOf("a.getter", { a: trap })).toEqual([]);
    expect(valuesOf("a.plain", { a: trap })).toEqual([1]);
    expect(called).toBe(0);

    const holes = [1, undefined, 3] as JsonValue[];
    // eslint-disable-next-line @typescript-eslint/no-array-delete -- a hole is the point
    delete holes[0];
    expect(valuesOf("a[0]", { a: holes })).toEqual([]);
    expect(valuesOf("a[1]", { a: holes })).toEqual([]);
    expect(valuesOf("a[*]", { a: holes })).toEqual([3]);
    expect(valuesOf("a.b", { a: { b: undefined } } as unknown as JsonValue)).toEqual([]);
  });

  it("does not change the arguments, and gives the values themselves", () => {
    const inner = { c: [1, 2] };
    const root = { a: [{ b: inner }], d: null };
    const before = JSON.stringify(root);
    const frozen = Object.freeze(root);
    Object.freeze(root.a);
    expect(valuesOf("a[*].b", frozen)[0]).toBe(inner);
    expect(valuesOf("a[0].b.c[*]", frozen)).toEqual([1, 2]);
    expect(JSON.stringify(root)).toBe(before);
  });

  it("gives the root itself for a path without segments", () => {
    const root = { a: 1 };
    expect(resolvePath([], root)).toEqual({ kind: "values", values: [root] });
    expect(resolvePath([], undefined)).toEqual({ kind: "values", values: [] });
  });

  it("is indeterminate for more segments than a parsed path can have", () => {
    const deep = (levels: number): JsonValue => {
      let value: JsonValue = "leaf";
      for (let level = 0; level < levels; level += 1) {
        value = { k: value };
      }
      return value;
    };
    const keys = (count: number): Segment[] => Array.from({ length: count }, () => key("k"));
    expect(resolvePath(keys(16), deep(16))).toEqual({ kind: "values", values: ["leaf"] });
    expect(resolvePath(keys(17), deep(17))).toEqual({ kind: "indeterminate" });
  });
});
