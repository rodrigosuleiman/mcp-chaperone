import { describe, expect, it } from "vitest";

import {
  DEFAULT_MAX_PENDING_REQUESTS,
  DEFAULT_MAX_REQUEST_ID_LENGTH,
  PendingRequests,
} from "../../../src/proxy/index.js";

function table(maxPendingRequests = 10, maxRequestIdLength = 8): PendingRequests {
  return new PendingRequests({ maxPendingRequests, maxRequestIdLength });
}

describe("PendingRequests", () => {
  it("has documented defaults", () => {
    expect(DEFAULT_MAX_PENDING_REQUESTS).toBe(10_000);
    expect(DEFAULT_MAX_REQUEST_ID_LENGTH).toBe(1024);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects maxPendingRequests %s",
    (maxPendingRequests) => {
      expect(() => new PendingRequests({ maxPendingRequests, maxRequestIdLength: 8 })).toThrow(
        new RangeError("maxPendingRequests must be a positive integer"),
      );
    },
  );

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects maxRequestIdLength %s",
    (maxRequestIdLength) => {
      expect(() => new PendingRequests({ maxPendingRequests: 8, maxRequestIdLength })).toThrow(
        new RangeError("maxRequestIdLength must be a positive integer"),
      );
    },
  );

  it("tracks a request until it is settled", () => {
    const pending = table();
    expect(pending.size).toBe(0);
    expect(pending.track(7, "tools_call")).toBe("tracked");
    expect(pending.size).toBe(1);
    expect(pending.settle(7)).toEqual({ id: 7, kind: "tools_call" });
    expect(pending.size).toBe(0);
    expect(pending.settle(7)).toBeUndefined();
  });

  it("refuses an id that is still pending and accepts it again once settled", () => {
    const pending = table();
    expect(pending.track("a", "other")).toBe("tracked");
    expect(pending.track("a", "tools_call")).toBe("duplicate");
    expect(pending.size).toBe(1);
    expect(pending.settle("a")).toEqual({ id: "a", kind: "other" });
    expect(pending.track("a", "tools_call")).toBe("tracked");
  });

  it("keeps the number 1 and the string 1 apart", () => {
    const pending = table();
    expect(pending.track(1, "other")).toBe("tracked");
    expect(pending.track("1", "tools_call")).toBe("tracked");
    expect(pending.size).toBe(2);
    expect(pending.settle("1")).toEqual({ id: "1", kind: "tools_call" });
    expect(pending.settle(1)).toEqual({ id: 1, kind: "other" });
  });

  it("treats 0 and -0 as the same id", () => {
    const pending = table();
    expect(pending.track(0, "other")).toBe("tracked");
    expect(pending.track(-0, "other")).toBe("duplicate");
  });

  it("does not confuse ids with inherited property names", () => {
    const pending = table(10, 32);
    expect(pending.settle("__proto__")).toBeUndefined();
    expect(pending.settle("constructor")).toBeUndefined();
    expect(pending.track("__proto__", "other")).toBe("tracked");
    expect(pending.settle("__proto__")).toEqual({ id: "__proto__", kind: "other" });
  });

  it("refuses requests beyond the entry limit and accepts again once there is room", () => {
    const pending = table(2);
    expect(pending.track(1, "other")).toBe("tracked");
    expect(pending.track(2, "other")).toBe("tracked");
    expect(pending.track(3, "other")).toBe("full");
    expect(pending.size).toBe(2);
    // A duplicate is reported as such even when the table is full.
    expect(pending.track(2, "other")).toBe("duplicate");
    pending.settle(1);
    expect(pending.track(3, "other")).toBe("tracked");
  });

  it("refuses a string id longer than the limit, and only then", () => {
    const pending = table(10, 4);
    expect(pending.track("abcd", "other")).toBe("tracked");
    expect(pending.track("abcde", "other")).toBe("id_too_long");
    expect(pending.size).toBe(1);
    // Numbers have no length to speak of.
    expect(pending.track(Number.MAX_SAFE_INTEGER, "other")).toBe("tracked");
  });

  it("drains every entry, oldest first", () => {
    const pending = table();
    pending.track("b", "tools_call");
    pending.track(1, "other");
    pending.track("a", "tools_call");
    pending.settle(1);
    pending.track(1, "tools_call");
    expect(pending.drain()).toEqual([
      { id: "b", kind: "tools_call" },
      { id: "a", kind: "tools_call" },
      { id: 1, kind: "tools_call" },
    ]);
    expect(pending.size).toBe(0);
    expect(pending.drain()).toEqual([]);
  });
  it("a held request takes its id, and only what the upstream was handed can be answered", () => {
    const pending = new PendingRequests<string>({ maxPendingRequests: 10, maxRequestIdLength: 8 });
    expect(pending.track(1, "tools_call", true)).toBe("tracked");
    expect(pending.size).toBe(1);
    expect(pending.track(1, "tools_call", true)).toBe("duplicate");
    // The upstream has not seen it: nothing it says answers it, and it stays where it is.
    expect(pending.answer(1)).toBeUndefined();
    expect(pending.size).toBe(1);

    expect(pending.release(1, "ticket")).toBe(true);
    expect(pending.answer(1)).toEqual({ id: 1, kind: "tools_call", attachment: "ticket" });
    expect(pending.size).toBe(0);
    expect(pending.answer(1)).toBeUndefined();
  });

  it("answers a request that was never held, and one released without anything attached", () => {
    const pending = new PendingRequests<string>({ maxPendingRequests: 10, maxRequestIdLength: 8 });
    expect(pending.track("a", "other")).toBe("tracked");
    expect(pending.answer("a")).toEqual({ id: "a", kind: "other", attachment: undefined });
    expect(pending.track("b", "tools_call", true)).toBe("tracked");
    expect(pending.release("b")).toBe(true);
    expect(pending.answer("b")).toEqual({ id: "b", kind: "tools_call", attachment: undefined });
  });

  it("releases nothing that is not tracked", () => {
    const pending = new PendingRequests<string>({ maxPendingRequests: 10, maxRequestIdLength: 8 });
    expect(pending.release(1, "ticket")).toBe(false);
    expect(pending.size).toBe(0);
    expect(pending.answer(1)).toBeUndefined();
  });

  it("settles and drains held requests like any other, with what was attached", () => {
    const pending = new PendingRequests<string>({ maxPendingRequests: 10, maxRequestIdLength: 8 });
    pending.track(1, "tools_call", true);
    pending.track(2, "tools_call", true);
    pending.track(3, "tools_call", true);
    pending.release(2, "two");
    expect(pending.settle(1)).toEqual({ id: 1, kind: "tools_call", attachment: undefined });
    expect(pending.drain()).toEqual([
      { id: 2, kind: "tools_call", attachment: "two" },
      { id: 3, kind: "tools_call", attachment: undefined },
    ]);
    expect(pending.size).toBe(0);
  });
});
