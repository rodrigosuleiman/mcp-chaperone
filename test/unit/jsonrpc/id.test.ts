import { describe, expect, it } from "vitest";

import { isRequestId, requestIdKey } from "../../../src/jsonrpc/index.js";

describe("isRequestId", () => {
  it.each([0, 1, -1, 42, Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER, -0, "", "1", "a b"])(
    "accepts %j",
    (value) => {
      expect(isRequestId(value)).toBe(true);
    },
  );

  it.each([
    1.5,
    Number.MAX_SAFE_INTEGER + 1,
    Number.MIN_SAFE_INTEGER - 1,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    Number.NaN,
    null,
    undefined,
    true,
    false,
    {},
    [],
    [1],
    1n,
    Symbol("id"),
  ])("rejects %o", (value) => {
    expect(isRequestId(value)).toBe(false);
  });
});

describe("requestIdKey", () => {
  it("keeps numbers and strings apart", () => {
    expect(requestIdKey(1)).toBe("n:1");
    expect(requestIdKey("1")).toBe("s:1");
    expect(requestIdKey(-12)).toBe("n:-12");
    expect(requestIdKey("")).toBe("s:");
  });

  it("cannot be forged by a string that spells another id's key", () => {
    expect(requestIdKey("n:1")).toBe("s:n:1");
    expect(requestIdKey("n:1")).not.toBe(requestIdKey(1));
    expect(requestIdKey("s:1")).not.toBe(requestIdKey("1"));
  });

  it("is sensitive to case, spacing and normalization form of string ids", () => {
    const ids = ["a", "A", " a", "a ", "\u00e9", "e\u0301", "1", "01", "1.0"];
    const keys = new Set(ids.map(requestIdKey));

    expect(keys.size).toBe(ids.length);
  });

  it("gives negative zero the key of zero, since both are written as 0", () => {
    expect(JSON.stringify(-0)).toBe("0");
    expect(requestIdKey(-0)).toBe("n:0");
    expect(requestIdKey(-0)).toBe(requestIdKey(0));
  });

  it("writes large integers in full, not in exponent form", () => {
    expect(requestIdKey(Number.MAX_SAFE_INTEGER)).toBe("n:9007199254740991");
    expect(requestIdKey(Number.MIN_SAFE_INTEGER)).toBe("n:-9007199254740991");
  });
});
