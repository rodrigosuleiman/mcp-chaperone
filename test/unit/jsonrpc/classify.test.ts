import { describe, expect, it } from "vitest";

import { classify, requestIdKey } from "../../../src/jsonrpc/index.js";
import type { Classification, RequestId } from "../../../src/jsonrpc/index.js";

/** Classifies a line the way the gateway will: parse first, then classify. */
function classifyLine(line: string): Classification {
  return classify(JSON.parse(line));
}

function idOf(line: string): RequestId {
  const result = classifyLine(line);
  if (result.kind !== "request") {
    throw new Error(`expected a request, got ${result.kind}`);
  }
  return result.id;
}

describe("classify", () => {
  it("JR-01 an object with method and id is a request", () => {
    const message = { jsonrpc: "2.0", id: 7, method: "tools/list", params: {} };

    const result = classify(message);

    expect(result).toEqual({
      kind: "request",
      id: 7,
      method: "tools/list",
      toolsCall: "none",
      message,
    });
    expect(classify({ jsonrpc: "2.0", id: "abc", method: "ping" })).toMatchObject({
      kind: "request",
      id: "abc",
      method: "ping",
    });
  });

  it("JR-02 an object with method and no id is a notification", () => {
    const message = { jsonrpc: "2.0", method: "notifications/initialized" };

    expect(classify(message)).toEqual({
      kind: "notification",
      method: "notifications/initialized",
      toolsCall: "none",
      message,
    });
  });

  it("JR-03 an object with result and id is a response", () => {
    const message = { jsonrpc: "2.0", id: 7, result: { tools: [] } };

    expect(classify(message)).toEqual({ kind: "response", id: 7, outcome: "result", message });
    expect(classify({ jsonrpc: "2.0", id: "r-1", result: {} })).toMatchObject({
      kind: "response",
      id: "r-1",
      outcome: "result",
    });
  });

  it("JR-04 an object with error and id is an error response", () => {
    const message = { jsonrpc: "2.0", id: 7, error: { code: -32601, message: "Method not found" } };

    expect(classify(message)).toEqual({ kind: "response", id: 7, outcome: "error", message });
  });

  it("JR-05 a numeric id and a string id with the same text are distinct keys", () => {
    const numeric = idOf('{"jsonrpc":"2.0","id":1,"method":"a"}');
    const text = idOf('{"jsonrpc":"2.0","id":"1","method":"a"}');

    expect(numeric).toBe(1);
    expect(text).toBe("1");
    expect(requestIdKey(numeric)).not.toBe(requestIdKey(text));

    const pending = new Map<string, string>();
    pending.set(requestIdKey(numeric), "numeric");
    pending.set(requestIdKey(text), "text");
    expect(pending.size).toBe(2);
    expect(pending.get(requestIdKey(1))).toBe("numeric");
    expect(pending.get(requestIdKey("1"))).toBe("text");
  });

  it("JR-06 a request with a null id is invalid", () => {
    expect(classifyLine('{"jsonrpc":"2.0","id":null,"method":"tools/call"}')).toEqual({
      kind: "invalid",
      reason: "invalid_id",
    });
  });

  it.each([
    ["true", true],
    ["false", false],
    ["an object", {}],
    ["an object with content", { value: 1 }],
    ["an array", []],
    ["an array holding an id", [1]],
  ])("JR-07 an id that is %s is invalid", (_label, id) => {
    const expected = { kind: "invalid", reason: "invalid_id" };

    expect(classify({ jsonrpc: "2.0", id, method: "tools/list" })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id, result: {} })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id, error: { code: 1, message: "x" } })).toEqual(expected);
  });

  it.each(["1.5", "-0.1", "1e-1", "0.30000000000000004"])(
    "JR-08 the fractional id %s is invalid",
    (id) => {
      const expected = { kind: "invalid", reason: "invalid_id" };

      expect(classifyLine(`{"jsonrpc":"2.0","id":${id},"method":"tools/list"}`)).toEqual(expected);
      expect(classifyLine(`{"jsonrpc":"2.0","id":${id},"result":{}}`)).toEqual(expected);
    },
  );

  it("JR-09 an array at the root is a batch and is not unpacked", () => {
    const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo" } };

    expect(classify([call, call])).toEqual({ kind: "batch", length: 2 });
    expect(classify([call])).toEqual({ kind: "batch", length: 1 });
    expect(classify([])).toEqual({ kind: "batch", length: 0 });
    expect(classify([1, "two", null])).toEqual({ kind: "batch", length: 3 });
  });

  it.each(["null", "true", "false", "0", "42", "-1.5", '""', '"tools/call"'])(
    "JR-10 the primitive %s at the root is invalid",
    (line) => {
      expect(classifyLine(line)).toEqual({ kind: "invalid", reason: "not_an_object" });
    },
  );

  it("JR-11 an object with method and result at the same time is invalid", () => {
    const expected = { kind: "invalid", reason: "ambiguous" };

    expect(classify({ jsonrpc: "2.0", id: 1, method: "tools/call", result: {} })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", method: "tools/call", result: {} })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: 1, method: "a", error: { code: 1 } })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: 1, result: {}, error: { code: 1 } })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: 1, method: "a", result: null, error: null })).toEqual(
      expected,
    );
  });

  it.each([
    ["a number", 1],
    ["null", null],
    ["true", true],
    ["an array", ["tools/call"]],
    ["an object", { name: "tools/call" }],
  ])("JR-12 a method that is %s is invalid", (_label, method) => {
    const expected = { kind: "invalid", reason: "invalid_method" };

    expect(classify({ jsonrpc: "2.0", id: 1, method })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", method })).toEqual(expected);
  });

  it.each([
    ["missing", undefined],
    ['"1.0"', "1.0"],
    ['"2"', "2"],
    ['"2.00"', "2.00"],
    ['" 2.0"', " 2.0"],
    ["the number 2", 2],
    ["the number 2.0", 2.0],
    ["null", null],
    ['an array holding "2.0"', ["2.0"]],
  ])("JR-13 a jsonrpc member that is %s is invalid", (_label, version) => {
    const expected = { kind: "invalid", reason: "invalid_version" };
    const tag = version === undefined ? {} : { jsonrpc: version };

    expect(classify({ ...tag, id: 1, method: "tools/list" })).toEqual(expected);
    expect(classify({ ...tag, method: "notifications/initialized" })).toEqual(expected);
    expect(classify({ ...tag, id: 1, result: {} })).toEqual(expected);
    expect(classify({ ...tag, id: 1, error: { code: 1, message: "x" } })).toEqual(expected);
  });

  it.each([
    ["Tools/Call", "Tools/Call"],
    ["a leading space", " tools/call"],
    ["a trailing zero-width space", "tools/call\u200b"],
    ["a full-width letter", "\uff54ools/call"],
  ])("JR-14 the tools/call variant with %s is flagged", (_label, method) => {
    expect(classify({ jsonrpc: "2.0", id: 1, method })).toMatchObject({
      kind: "request",
      method,
      toolsCall: "lookalike",
    });
    expect(classify({ jsonrpc: "2.0", method })).toMatchObject({
      kind: "notification",
      method,
      toolsCall: "lookalike",
    });
  });

  it.each(["tools/callback", "tools/list", "xtools/call"])("JR-15 %s is not flagged", (method) => {
    expect(classify({ jsonrpc: "2.0", id: 1, method })).toMatchObject({
      kind: "request",
      toolsCall: "none",
    });
    expect(classify({ jsonrpc: "2.0", method })).toMatchObject({
      kind: "notification",
      toolsCall: "none",
    });
  });

  it("marks the exact tools/call method on requests and on notifications", () => {
    expect(classify({ jsonrpc: "2.0", id: 1, method: "tools/call" })).toMatchObject({
      kind: "request",
      toolsCall: "exact",
    });
    expect(classify({ jsonrpc: "2.0", method: "tools/call" })).toMatchObject({
      kind: "notification",
      toolsCall: "exact",
    });
  });

  it("classifies an error without an id, or with a null id, as an unmatched error response", () => {
    const withNull = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } };
    const without = { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" } };

    expect(classify(withNull)).toEqual({
      kind: "response",
      id: null,
      outcome: "error",
      message: withNull,
    });
    expect(classify(without)).toEqual({
      kind: "response",
      id: null,
      outcome: "error",
      message: without,
    });
  });

  it("rejects a result without an id or with a null id", () => {
    const expected = { kind: "invalid", reason: "invalid_id" };

    expect(classify({ jsonrpc: "2.0", result: {} })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: null, result: {} })).toEqual(expected);
  });

  it.each([
    ["null", null],
    ["a string", "boom"],
    ["a number", -32600],
    ["an array", [{ code: 1, message: "x" }]],
  ])("rejects an error member that is %s", (_label, error) => {
    expect(classify({ jsonrpc: "2.0", id: 1, error })).toEqual({
      kind: "invalid",
      reason: "invalid_error",
    });
  });

  it("accepts any JSON value as a result", () => {
    for (const result of [null, 0, "", false, [], {}]) {
      expect(classify({ jsonrpc: "2.0", id: 1, result })).toMatchObject({
        kind: "response",
        outcome: "result",
      });
    }
  });

  it("rejects an object with none of method, result and error", () => {
    const expected = { kind: "invalid", reason: "no_method_or_outcome" };

    expect(classify({ jsonrpc: "2.0" })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: 1 })).toEqual(expected);
    expect(classify({ jsonrpc: "2.0", id: 1, params: { name: "echo" } })).toEqual(expected);
  });

  it("checks the version before anything else, so an empty object is a version error", () => {
    expect(classify({})).toEqual({ kind: "invalid", reason: "invalid_version" });
    expect(classify({ id: 1, method: 5, result: {} })).toEqual({
      kind: "invalid",
      reason: "invalid_version",
    });
  });

  it("accepts integer ids in every spelling JSON allows, and the empty string", () => {
    expect(idOf('{"jsonrpc":"2.0","id":0,"method":"a"}')).toBe(0);
    expect(idOf('{"jsonrpc":"2.0","id":-7,"method":"a"}')).toBe(-7);
    expect(idOf('{"jsonrpc":"2.0","id":1.0,"method":"a"}')).toBe(1);
    expect(idOf('{"jsonrpc":"2.0","id":1e2,"method":"a"}')).toBe(100);
    expect(idOf('{"jsonrpc":"2.0","id":9007199254740991,"method":"a"}')).toBe(
      Number.MAX_SAFE_INTEGER,
    );
    expect(idOf('{"jsonrpc":"2.0","id":"","method":"a"}')).toBe("");
  });

  it.each(["9007199254740992", "9007199254740993", "-9007199254740992", "1e21", "1e400"])(
    "rejects the id %s, which a double cannot hold exactly",
    (id) => {
      expect(classifyLine(`{"jsonrpc":"2.0","id":${id},"method":"a"}`)).toEqual({
        kind: "invalid",
        reason: "invalid_id",
      });
    },
  );

  it("does not validate params", () => {
    for (const params of [null, 1, "x", [], [1, 2], {}]) {
      expect(classify({ jsonrpc: "2.0", id: 1, method: "tools/call", params })).toMatchObject({
        kind: "request",
        toolsCall: "exact",
      });
    }
  });

  it("uses the last value of a duplicated key, which is the one the parser kept", () => {
    expect(
      classifyLine('{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}'),
    ).toMatchObject({ kind: "request", method: "tools/call", toolsCall: "exact" });
    expect(
      classifyLine('{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}'),
    ).toMatchObject({ kind: "request", method: "tools/list", toolsCall: "none" });
  });

  it("treats a __proto__ key as data and ignores inherited members", () => {
    const smuggled = classifyLine(
      '{"jsonrpc":"2.0","id":1,"__proto__":{"method":"tools/call","result":{}}}',
    );
    expect(smuggled).toEqual({ kind: "invalid", reason: "no_method_or_outcome" });
    expect(Object.hasOwn(Object.prototype, "method")).toBe(false);

    const inherited: unknown = Object.create({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(classify(inherited)).toEqual({ kind: "invalid", reason: "invalid_version" });

    const inheritedId: unknown = Object.assign(Object.create({ id: 1 }) as object, {
      jsonrpc: "2.0",
      method: "tools/list",
    });
    expect(classify(inheritedId)).toMatchObject({ kind: "notification" });
  });

  it("returns the value it was given, unmodified and uncopied", () => {
    const message = Object.freeze({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: Object.freeze({ name: "echo", arguments: Object.freeze({ text: "hi" }) }),
    });
    const before = JSON.stringify(message);

    const result = classify(message);

    expect(result.kind).toBe("request");
    expect(result.kind === "request" && result.message).toBe(message);
    expect(JSON.stringify(message)).toBe(before);
  });

  it("never reports message content in an invalid classification", () => {
    const secret = "s3cr3t-value";
    const inputs: unknown[] = [
      secret,
      { jsonrpc: secret },
      { jsonrpc: "2.0", id: { secret }, method: "a" },
      { jsonrpc: "2.0", id: 1, method: { secret } },
      { jsonrpc: "2.0", id: 1, error: secret },
      { jsonrpc: "2.0", id: 1, [secret]: secret },
      { jsonrpc: "2.0", id: 1, method: secret, result: secret },
    ];

    for (const input of inputs) {
      const result = classify(input);
      expect(result.kind).toBe("invalid");
      expect(JSON.stringify(result)).not.toContain(secret);
    }
  });
});
