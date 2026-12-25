import { describe, expect, it } from "vitest";

import type { YamlOutcome } from "../../../src/config/index.js";
import { MAX_YAML_DEPTH, MAX_YAML_VALUES, parseYaml } from "../../../src/config/index.js";

function value(text: string): unknown {
  const outcome = parseYaml(text);
  if (!outcome.ok) {
    throw new Error(`unexpected issues: ${JSON.stringify(outcome.issues)}`);
  }
  return outcome.document.value;
}

function issues(outcome: YamlOutcome): unknown {
  return outcome.ok ? "no issues" : outcome.issues;
}

describe("parseYaml", () => {
  it("reads mappings, lists and plain scalars", () => {
    expect(value('a: text\nb: 3\nc: 1.5\nd: true\ne: null\nf: [x, "y"]\ng: {h: i}\n')).toEqual({
      a: "text",
      b: 3,
      c: 1.5,
      d: true,
      e: null,
      f: ["x", "y"],
      g: { h: "i" },
    });
  });

  it("reads an empty file as null", () => {
    expect(value("")).toBeNull();
    expect(value("# only a comment\n")).toBeNull();
  });

  it("CF-23 expands anchors and aliases", () => {
    expect(value("base: &b [1, 2]\ncopy: *b\nmap: &m {k: v}\nagain: *m\n")).toEqual({
      base: [1, 2],
      copy: [1, 2],
      map: { k: "v" },
      again: { k: "v" },
    });
  });

  it.each([
    ["a sequence that contains itself", "a: &a [*a]\n", 1, 8],
    ["a mapping that contains itself", "a: &x {b: *x}\n", 1, 11],
    ["a cycle through two anchors", "a: &a\n  b: &b\n    c: *a\n", 3, 8],
  ])("CF-23 rejects a recursive alias: %s", (_label, text, line, column) => {
    expect(issues(parseYaml(text))).toEqual([
      { message: "alias refers to a collection that contains it", line, column },
    ]);
  });

  it("rejects an alias to an anchor that does not exist", () => {
    const outcome = parseYaml("a: *nowhere\n");
    expect(outcome.ok).toBe(false);
    expect(issues(outcome)).toMatchObject([{ line: 1, column: 4 }]);
  });

  it("bounds what a chain of aliases can expand to", () => {
    const lines = ["l0: &l0 [x, x, x, x, x, x, x, x, x, x]"];
    for (let level = 1; level <= 6; level += 1) {
      const previous = `*l${String(level - 1)}`;
      lines.push(`l${String(level)}: &l${String(level)} [${Array(10).fill(previous).join(", ")}]`);
    }
    const outcome = parseYaml(`${lines.join("\n")}\n`);
    expect(issues(outcome)).toMatchObject([
      { message: `the file expands to more than ${String(MAX_YAML_VALUES)} values` },
    ]);
  });

  it("bounds how deep collections may nest", () => {
    const nested = (depth: number): string => `${"[".repeat(depth)}1${"]".repeat(depth)}\n`;
    expect(parseYaml(nested(MAX_YAML_DEPTH)).ok).toBe(true);
    expect(issues(parseYaml(nested(MAX_YAML_DEPTH + 1)))).toMatchObject([
      { message: `collections are nested more than ${String(MAX_YAML_DEPTH)} levels deep` },
    ]);
  });

  it.each([
    ["a custom tag on a scalar", "a: !secret value\n", 1, 4],
    ["a custom tag on a mapping", "a: !thing\n  b: 1\n", 1, 4],
    ["a standard tag that builds something other than data", "a: !!binary aGk=\n", 1, 13],
    ["a standard tag on a list", "a: !!set [x]\n", 1, 4],
    ["a tag on a key", "!!str a: 1\n", 1, 7],
  ])("CF-24 rejects %s", (_label, text, line, column) => {
    const outcome = parseYaml(text);
    expect(outcome.ok).toBe(false);
    expect(issues(outcome)).toMatchObject([{ line, column }]);
    expect(JSON.stringify(issues(outcome))).toMatch(/tag/i);
  });

  it.each([
    ["a number", "1: a\n"],
    ["a boolean", "true: a\n"],
    ["null", "~: a\n"],
    ["a collection", "? [a, b]\n: c\n"],
    ["missing", ": a\n"],
  ])("rejects a mapping key that is %s", (_label, text) => {
    expect(issues(parseYaml(text))).toEqual([
      {
        message: "mapping keys must be plain strings",
        line: 1,
        column: expect.any(Number) as number,
      },
    ]);
  });

  it.each([".inf", "-.inf", ".nan"])("rejects the non-finite number %s", (text) => {
    expect(issues(parseYaml(`a: ${text}\n`))).toEqual([
      {
        message: "only strings, finite numbers, booleans and null are supported",
        line: 1,
        column: 4,
      },
    ]);
  });

  it("CF-16 reports a syntax error with its line and column", () => {
    expect(issues(parseYaml("a: 1\nb: [1, 2\nc: 3\n"))).toEqual([
      { message: expect.stringMatching(/^invalid YAML: /) as string, line: 3, column: 1 },
    ]);
  });

  it("rejects a duplicate key, with its position", () => {
    expect(issues(parseYaml("a: 1\nb: 2\na: 3\n"))).toEqual([
      { message: "invalid YAML: Map keys must be unique", line: 3, column: 1 },
    ]);
  });

  it("rejects more than one document", () => {
    expect(parseYaml("a: 1\n---\nb: 2\n").ok).toBe(false);
  });

  it("keeps a key named __proto__ as ordinary data", () => {
    const parsed = value("__proto__:\n  polluted: true\nconstructor: x\n") as Record<
      string,
      unknown
    >;
    expect(Object.keys(parsed)).toEqual(["__proto__", "constructor"]);
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  describe("locate", () => {
    const text = [
      "top:",
      "  inner: 1",
      "  list:",
      "    - a",
      "    - key: v",
      "shared: &s",
      "  deep: 2",
      "alias: *s",
      "",
    ].join("\n");

    function locate(path: readonly PropertyKey[]): unknown {
      const outcome = parseYaml(text);
      if (!outcome.ok) {
        throw new Error("the document should parse");
      }
      return outcome.document.locate(path);
    }

    it("points at the key of a mapping entry", () => {
      expect(locate(["top"])).toEqual({ line: 1, column: 1 });
      expect(locate(["top", "inner"])).toEqual({ line: 2, column: 3 });
    });

    it("points at the item of a list", () => {
      expect(locate(["top", "list", 0])).toEqual({ line: 4, column: 7 });
      expect(locate(["top", "list", 1, "key"])).toEqual({ line: 5, column: 7 });
    });

    it("follows an alias", () => {
      expect(locate(["alias", "deep"])).toEqual({ line: 7, column: 3 });
    });

    it("points at the deepest part of the path that exists", () => {
      expect(locate(["top", "missing"])).toEqual({ line: 1, column: 1 });
      expect(locate(["top", "inner", "below"])).toEqual({ line: 2, column: 3 });
      expect(locate(["top", "list", 7])).toEqual({ line: 3, column: 3 });
      expect(locate(["top", "list", "name"])).toEqual({ line: 3, column: 3 });
    });

    it("points at the start of the file for the root or an unknown top-level key", () => {
      expect(locate([])).toEqual({ line: 1, column: 1 });
      expect(locate(["nope"])).toEqual({ line: 1, column: 1 });
    });

    it("points at the start of an empty file", () => {
      const outcome = parseYaml("");
      expect(outcome.ok && outcome.document.locate(["a"])).toEqual({ line: 1, column: 1 });
    });
  });
});
