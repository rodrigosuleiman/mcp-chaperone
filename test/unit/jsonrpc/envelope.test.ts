import { describe, expect, it } from "vitest";

import {
  ENVELOPE_KEYS,
  envelopeProblem,
  repeatsTopLevelKey,
  UNREPEATABLE_ENVELOPE_KEYS,
} from "../../../src/jsonrpc/index.js";
import type { JsonObject } from "../../../src/jsonrpc/index.js";

const encoder = new TextEncoder();

function repeats(line: string, names: readonly string[] = UNREPEATABLE_ENVELOPE_KEYS): boolean {
  // The function is only ever given a line that parsed.
  JSON.parse(line);
  return repeatsTopLevelKey(encoder.encode(line), names);
}

function problemOf(line: string): string | undefined {
  return envelopeProblem(encoder.encode(line), JSON.parse(line) as JsonObject);
}

describe("the envelope keys", () => {
  it("are the four that say what a message is and asks for; three of them may not be repeated", () => {
    expect(ENVELOPE_KEYS).toEqual(["jsonrpc", "id", "method", "params"]);
    expect(UNREPEATABLE_ENVELOPE_KEYS).toEqual(["jsonrpc", "id", "method"]);
  });
});

describe("repeatsTopLevelKey", () => {
  it.each([
    ["method twice", '{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}'],
    ["method twice with the same value", '{"method":"a","method":"a"}'],
    ["id twice", '{"id":1,"jsonrpc":"2.0","id":2,"method":"a"}'],
    ["jsonrpc twice", '{"jsonrpc":"2.0","jsonrpc":"2.0"}'],
    ["a key first and last", '{"method":"a","params":{"x":[1,{"y":"}"}]},"id":1,"method":"b"}'],
    ["a key written with an escape", '{"method":"a","\\u006dethod":"b"}'],
    [
      "a key written with escapes only",
      '{"\\u006d\\u0065\\u0074\\u0068\\u006f\\u0064":"a","method":"b"}',
    ],
    [
      "jsonrpc written with escapes only, twice",
      `{"${"jsonrpc".replace(/./g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`)}":"2.0","${"jsonrpc".replace(/./g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`)}":"2.0"}`,
    ],
    ["spaces and line breaks around the keys", '{ "id" : 1 ,\r\n\t"id"\t: 2 }'],
    ["three times", '{"id":1,"id":2,"id":3}'],
  ])("finds %s", (_, line) => {
    expect(repeats(line)).toBe(true);
  });

  it.each([
    ["each key once", '{"jsonrpc":"2.0","id":1,"method":"a","params":{}}'],
    ["an empty object", "{}"],
    ["a repeated key that is not one of the names", '{"params":1,"params":2,"other":1,"other":2}'],
    [
      "the names repeated inside params",
      '{"method":"a","params":{"method":"b","method":"c","id":1,"id":2}}',
    ],
    ["the names repeated inside an array", '{"method":"a","params":[{"id":1},{"id":2},"id","id"]}'],
    ["the names as values", '{"jsonrpc":"method","id":"method","method":"id"}'],
    ["a key hidden in a string value", '{"method":"a","params":"\\",\\"method\\":\\"b"}'],
    ["a string value that ends in a backslash", '{"method":"a\\\\","params":"method\\\\"}'],
    ["keys in another case", '{"method":"a","Method":"b","METHOD":"c"}'],
    ["a key with a NUL before the name", '{"method":"a","\\u0000method":"b"}'],
    ["a key too long to be one of the names", `{"method":"a","${"method".repeat(20)}":"b"}`],
    ["braces and commas inside strings", '{"method":"{,","x":"},{","id":"[,]"}'],
    ["deep nesting after a key", `{"method":"a","params":${"[".repeat(500)}${"]".repeat(500)}}`],
  ])("does not flag %s", (_, line) => {
    expect(repeats(line)).toBe(false);
  });

  it("only looks at the keys of an object at the top", () => {
    expect(repeats('[{"id":1,"id":2},"id","id"]')).toBe(false);
    expect(repeats('"id"')).toBe(false);
  });

  it("looks for the names it is given, and for none when given none", () => {
    expect(repeats('{"a":1,"a":2}', ["a"])).toBe(true);
    expect(repeats('{"a":1,"a":2}', ["b"])).toBe(false);
    expect(repeats('{"a":1,"a":2}', [])).toBe(false);
  });

  it("does not take a member of a prototype for a name that was seen", () => {
    expect(repeats('{"toString":1,"constructor":2}', ["toString", "constructor"])).toBe(false);
    expect(repeats('{"toString":1,"toString":2}', ["toString"])).toBe(true);
  });

  it("reads multi-byte characters without mistaking any of their bytes for a quote", () => {
    expect(repeats('{"é𝄞":"“”","method":"ま","id":"\u2028"}')).toBe(false);
    expect(repeats('{"é𝄞":"“”","method":"ま","method":"𝄞"}')).toBe(true);
  });

  it("distrusts a line it cannot read, which a line that parsed never is", () => {
    // A key that is not valid JSON text: only possible if the line did not parse.
    expect(repeatsTopLevelKey(encoder.encode('{"\\x":1}'), ["x"])).toBe(true);
    // Cut in the middle of a key or of a value: the scan ends without reading past the line.
    expect(repeatsTopLevelKey(encoder.encode('{"method":"a","meth'), ["method"])).toBe(true);
    expect(repeatsTopLevelKey(encoder.encode('{"method":"a","x":"meth'), ["method"])).toBe(false);
    expect(repeatsTopLevelKey(encoder.encode('{"method":"a\\'), ["method"])).toBe(false);
    expect(repeatsTopLevelKey(new Uint8Array(0), ["method"])).toBe(false);
  });

  it("takes one pass, whatever the line holds", () => {
    // 100,000 keys and 100,000 nested values are scanned in one go; nothing here measures time.
    const many = `{${Array.from({ length: 100_000 }, (_, index) => `"k${String(index)}":[{}]`).join(",")},"id":1}`;
    expect(repeats(many)).toBe(false);
    expect(repeats(`${many.slice(0, -1)},"id":2}`)).toBe(true);
  });
});

describe("envelopeProblem", () => {
  it("finds nothing wrong with ordinary messages", () => {
    expect(
      problemOf('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}'),
    ).toBeUndefined();
    expect(problemOf('{"jsonrpc":"2.0","method":"notifications/initialized"}')).toBeUndefined();
    expect(
      problemOf('{"jsonrpc":"2.0","id":1,"result":{"Method":"x","method":"y"}}'),
    ).toBeUndefined();
    expect(
      problemOf('{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m"},"extra":true}'),
    ).toBeUndefined();
  });

  it.each([
    ['{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}', "repeated_key"],
    ['{"jsonrpc":"2.0","id":1,"id":1,"result":{}}', "repeated_key"],
    ['{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}', "lookalike_key"],
    ['{"jsonrpc":"2.0","id":1,"method":"ping","PARAMS":{}}', "lookalike_key"],
    ['{"jsonrpc":"2.0","id":1,"result":{},"Id":2}', "lookalike_key"],
    ['{"jsonrpc":"2.0","id":1,"method":"ping","jsonrpc\\u200b":"1.0"}', "lookalike_key"],
  ])("%s has a %s", (line, problem) => {
    expect(problemOf(line)).toBe(problem);
  });

  it("names the look-alike when a message has both problems", () => {
    expect(problemOf('{"jsonrpc":"2.0","id":1,"method":"a","method":"b","Method":"c"}')).toBe(
      "lookalike_key",
    );
  });

  it("a repeated params is not a problem: of a tool call only the last is evaluated and forwarded", () => {
    expect(
      problemOf(
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}',
      ),
    ).toBeUndefined();
  });
});
