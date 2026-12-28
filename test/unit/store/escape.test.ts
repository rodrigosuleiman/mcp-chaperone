import { describe, expect, it } from "vitest";

import {
  ESCAPED_MARKER,
  escapeJsonText,
  escapeText,
  mayNeedEscaping,
  unescapeJsonText,
  unescapeText,
} from "../../../src/store/escape.js";
import { StoreError } from "../../../src/store/index.js";

function problemOf(action: () => unknown): string {
  try {
    action();
    return "returned";
  } catch (error) {
    if (error instanceof StoreError) {
      return error.problem;
    }
    throw error;
  }
}

describe("escaping text for PostgreSQL", () => {
  it("leaves alone every string the database can hold", () => {
    for (const text of [
      "",
      "plain",
      "quote ' double \" back\\slash",
      "C:\\Users\\x",
      "\\u0000 written out",
      "日本語 🙂",
      "\u0001\u001f\u007f",
      "ends with [ESCAPED]",
      " [ESCAPED] after a space",
      "[escaped] in lower case",
    ]) {
      expect(escapeText(text)).toBe(text);
      expect(unescapeText(text)).toBe(text);
    }
  });

  it("writes a string with a NUL or a lone surrogate as the marker and its JSON text", () => {
    expect(escapeText("a\0b")).toBe('[ESCAPED]"a\\u0000b"');
    expect(escapeText("\0")).toBe('[ESCAPED]"\\u0000"');
    expect(escapeText("x\ud800")).toBe('[ESCAPED]"x\\ud800"');
    expect(escapeText("\udc00x")).toBe('[ESCAPED]"\\udc00x"');
    expect(escapeText('say "hi"\0')).toBe('[ESCAPED]"say \\"hi\\"\\u0000"');
    // A pair is a character like any other.
    expect(escapeText("\ud83d\ude42")).toBe("🙂");
  });

  it("escapes a string that starts with the marker, so that reading is never ambiguous", () => {
    expect(ESCAPED_MARKER).toBe("[ESCAPED]");
    expect(escapeText("[ESCAPED]")).toBe('[ESCAPED]"[ESCAPED]"');
    expect(escapeText('[ESCAPED]"a"')).toBe('[ESCAPED]"[ESCAPED]\\"a\\""');
    expect(unescapeText(escapeText('[ESCAPED]"a\\u0000"'))).toBe('[ESCAPED]"a\\u0000"');
  });

  it("gives back exactly what was written, and what it writes the database can hold", () => {
    for (const text of [
      "a\0b",
      "\ud800",
      "\udfff\0[ESCAPED]",
      "[ESCAPED]\0",
      "[ESCAPED][ESCAPED]",
    ]) {
      const stored = escapeText(text);
      expect(stored.includes("\0")).toBe(false);
      expect(stored.isWellFormed()).toBe(true);
      expect(unescapeText(stored)).toBe(text);
    }
  });

  it("calls corrupt a marker that is not followed by one JSON string", () => {
    for (const stored of [
      "[ESCAPED]",
      "[ESCAPED]plain",
      '[ESCAPED]"unterminated',
      '[ESCAPED]"a" trailing',
      "[ESCAPED]123",
      "[ESCAPED]null",
      '[ESCAPED]["a"]',
      '[ESCAPED]{"a":"b"}',
    ]) {
      expect(problemOf(() => unescapeText(stored))).toBe("corrupt");
    }
  });
});

describe("escaping JSON for PostgreSQL", () => {
  it("hands over the same text when nothing in it needs escaping", () => {
    for (const text of [
      "{}",
      '{"a":[1,2.5,true,null,"x"],"b":{"c":"C:\\\\dir"}}',
      '"plain"',
      '"\\u0001 control and é and 🙂"',
    ]) {
      expect(mayNeedEscaping(text)).toBe(false);
      expect(escapeJsonText(text)).toBe(text);
    }
  });

  it("escapes strings and keys, at any depth, and nothing else", () => {
    const text = JSON.stringify({
      "k\0": ["\ud800", { "[ESCAPED]": "[ESCAPED]x", plain: "p", n: 1 }],
      plain: "p\\q",
    });
    const stored = escapeJsonText(text);
    expect(JSON.parse(stored)).toEqual({
      '[ESCAPED]"k\\u0000"': [
        '[ESCAPED]"\\ud800"',
        { '[ESCAPED]"[ESCAPED]"': '[ESCAPED]"[ESCAPED]x"', plain: "p", n: 1 },
      ],
      plain: "p\\q",
    });
    // No NUL and no lone surrogate is left in any string or key.
    expect(stored).not.toMatch(/(?<!\\)(\\\\)*\\u(0000|d800)/);
    expect(unescapeJsonText(stored)).toEqual(JSON.parse(text));
  });

  it("walks a text that only looks as if it needed escaping, and changes nothing in it", () => {
    const value = { a: "the six characters \\u0000", b: "not at the start: [ESCAPED]" };
    const text = JSON.stringify(value);
    expect(mayNeedEscaping(text)).toBe(true);
    expect(JSON.parse(escapeJsonText(text))).toEqual(value);
    expect(unescapeJsonText(text)).toEqual(value);
  });

  it("keeps a key named __proto__ a key, in both directions", () => {
    const text = '{"__proto__":{"x":"\\u0000"},"constructor":"[ESCAPED]"}';
    const stored = escapeJsonText(text);
    expect(stored).toBe(
      '{"__proto__":{"x":"[ESCAPED]\\"\\\\u0000\\""},"constructor":"[ESCAPED]\\"[ESCAPED]\\""}',
    );
    const read = unescapeJsonText(stored) as Record<string, unknown>;
    expect(Object.keys(read)).toEqual(["__proto__", "constructor"]);
    expect(Object.getPrototypeOf(read)).toBe(Object.prototype);
    expect(JSON.stringify(read)).toBe(text);
    expect(({} as Record<string, unknown>)["x"]).toBeUndefined();
  });

  it("reads scalars and text without a marker as they are", () => {
    expect(unescapeJsonText("null")).toBeNull();
    expect(unescapeJsonText("12.5")).toBe(12.5);
    expect(unescapeJsonText('{"a": [1, "b"]}')).toEqual({ a: [1, "b"] });
    expect(unescapeJsonText('"[ESCAPED]\\"x\\\\u0000\\""')).toBe("x\0");
  });

  it("calls corrupt what is not JSON, a marker it did not write, and nesting it never writes", () => {
    expect(problemOf(() => unescapeJsonText("{not json"))).toBe("corrupt");
    expect(problemOf(() => unescapeJsonText(""))).toBe("corrupt");
    expect(problemOf(() => unescapeJsonText('{"a":"[ESCAPED]oops"}'))).toBe("corrupt");
    expect(problemOf(() => unescapeJsonText('{"[ESCAPED]7":1}'))).toBe("corrupt");
    const nested = (levels: number): string =>
      `${"[".repeat(levels)}"[ESCAPED]\\"x\\""${"]".repeat(levels)}`;
    expect(problemOf(() => unescapeJsonText(nested(257)))).toBe("corrupt");
    let innermost = unescapeJsonText(nested(256));
    while (Array.isArray(innermost)) {
      innermost = innermost[0] as never;
    }
    expect(innermost).toBe("x");
  });
});
