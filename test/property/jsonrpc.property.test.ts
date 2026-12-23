import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { classify, isRequestId, matchToolsCall, requestIdKey } from "../../src/jsonrpc/index.js";
import type { RequestId } from "../../src/jsonrpc/index.js";

const RUNS = 1_000;

/** Characters that do not change how a method name reads. */
const invisible = fc.constantFrom(
  " ",
  "\t",
  "\n",
  "\r",
  "\u0000",
  "\u00a0",
  "\u00ad",
  "\u200b",
  "\u200c",
  "\u200d",
  "\u200e",
  "\u2028",
  "\u2060",
  "\u3000",
  "\ufe0f",
  "\ufeff",
);

const NAME = Array.from("tools/call");

function fullWidth(letter: string): string {
  return String.fromCodePoint(letter.charCodeAt(0) + 0xfee0);
}

const styledLetter = (letter: string): fc.Arbitrary<string> =>
  fc
    .tuple(
      fc.constantFrom(
        letter,
        letter.toUpperCase(),
        fullWidth(letter),
        fullWidth(letter.toUpperCase()),
      ),
      fc.array(invisible, { maxLength: 2 }),
    )
    .map(([styled, padding]) => styled + padding.join(""));

/** `tools/call` with every character independently kept, upper-cased or widened, and padded. */
const disguised: fc.Arbitrary<string> = fc
  .tuple(fc.array(invisible, { maxLength: 2 }), fc.tuple(...NAME.map(styledLetter)))
  .map(([lead, letters]) => lead.join("") + letters.join(""));

const requestId: fc.Arbitrary<RequestId> = fc.oneof(
  fc.string(),
  fc.string({ unit: "grapheme" }),
  fc.maxSafeInteger(),
  fc.integer({ min: -1000, max: 1000 }),
  fc.integer({ min: -1000, max: 1000 }).map(String),
  fc.integer({ min: -1000, max: 1000 }).map((n) => `n:${String(n)}`),
);

/** Envelope members drawn so that every class of message, valid or not, comes up often. */
const envelope = fc.record(
  {
    jsonrpc: fc.oneof(fc.constant("2.0"), fc.jsonValue({ maxDepth: 1 })),
    id: fc.oneof(requestId, fc.jsonValue({ maxDepth: 1 })),
    method: fc.oneof(
      fc.string(),
      disguised,
      fc.constant("tools/call"),
      fc.jsonValue({ maxDepth: 1 }),
    ),
    params: fc.jsonValue({ maxDepth: 2 }),
    result: fc.jsonValue({ maxDepth: 2 }),
    error: fc.oneof(
      fc.record({ code: fc.integer(), message: fc.string() }),
      fc.jsonValue({ maxDepth: 1 }),
    ),
  },
  { requiredKeys: [] },
);

describe("classify properties", () => {
  it("never throws and never changes its input, for any JSON value", async () => {
    await fc.assert(
      fc.property(fc.oneof(fc.jsonValue(), envelope), (value) => {
        const before = JSON.stringify(value);
        const result = classify(value);
        expect(["request", "notification", "response", "batch", "invalid"]).toContain(result.kind);
        expect(JSON.stringify(value)).toBe(before);
      }),
      { numRuns: RUNS },
    );
  });

  it("gives the same answer after a round trip through the wire format", async () => {
    await fc.assert(
      fc.property(envelope, (value) => {
        const reparsed: unknown = JSON.parse(JSON.stringify(value));
        expect(JSON.stringify(classify(reparsed))).toBe(JSON.stringify(classify(value)));
      }),
      { numRuns: RUNS },
    );
  });

  it("classifies by the envelope alone", async () => {
    await fc.assert(
      fc.property(envelope, (value) => {
        const result = classify(value);
        const has = (key: string): boolean => Object.hasOwn(value, key);

        switch (result.kind) {
          case "request":
            expect(value.jsonrpc).toBe("2.0");
            expect(has("method") && has("id") && !has("result") && !has("error")).toBe(true);
            expect(result.method).toBe(value.method);
            expect(result.id).toBe(value.id);
            expect(isRequestId(value.id)).toBe(true);
            expect(result.toolsCall).toBe(matchToolsCall(result.method));
            expect(result.message).toBe(value);
            break;
          case "notification":
            expect(value.jsonrpc).toBe("2.0");
            expect(has("method") && !has("id") && !has("result") && !has("error")).toBe(true);
            expect(result.method).toBe(value.method);
            expect(result.toolsCall).toBe(matchToolsCall(result.method));
            expect(result.message).toBe(value);
            break;
          case "response":
            expect(value.jsonrpc).toBe("2.0");
            expect(has("method")).toBe(false);
            expect(has("result")).not.toBe(has("error"));
            expect(result.outcome).toBe(has("result") ? "result" : "error");
            if (result.id === null) {
              expect(result.outcome).toBe("error");
              expect(value.id ?? null).toBeNull();
            } else {
              expect(result.id).toBe(value.id);
              expect(isRequestId(value.id)).toBe(true);
            }
            expect(result.message).toBe(value);
            break;
          case "invalid":
            expect(Object.keys(result)).toEqual(["kind", "reason"]);
            break;
          case "batch":
            throw new Error("an object must not be classified as a batch");
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("classifies every array as a batch, whatever it holds", async () => {
    await fc.assert(
      fc.property(fc.array(fc.oneof(fc.jsonValue({ maxDepth: 1 }), envelope)), (items) => {
        expect(classify(items)).toEqual({ kind: "batch", length: items.length });
      }),
      { numRuns: RUNS },
    );
  });
});

describe("requestIdKey properties", () => {
  it("two ids share a key only when they are the same id on the wire", async () => {
    await fc.assert(
      fc.property(requestId, requestId, (a, b) => {
        const sameOnWire = JSON.stringify(a) === JSON.stringify(b);
        expect(requestIdKey(a) === requestIdKey(b)).toBe(sameOnWire);
      }),
      { numRuns: 5_000 },
    );
  });

  it("a number and a string never share a key", async () => {
    await fc.assert(
      fc.property(fc.maxSafeInteger(), fc.string(), (n, s) => {
        expect(requestIdKey(n)).not.toBe(requestIdKey(s));
        expect(requestIdKey(n)).not.toBe(requestIdKey(String(n)));
      }),
      { numRuns: RUNS },
    );
  });
});

describe("matchToolsCall properties", () => {
  it("flags every disguised spelling of tools/call", async () => {
    await fc.assert(
      fc.property(disguised, (method) => {
        expect(matchToolsCall(method)).toBe(method === "tools/call" ? "exact" : "lookalike");
      }),
      { numRuns: 2_000 },
    );
  });

  it("is exact for one string only and never throws", async () => {
    await fc.assert(
      fc.property(fc.oneof(fc.string(), fc.string({ unit: "binary" }), disguised), (method) => {
        const match = matchToolsCall(method);
        expect(match === "exact").toBe(method === "tools/call");
      }),
      { numRuns: 2_000 },
    );
  });

  it("does not flag a name whose visible letters differ from tools/call", async () => {
    const letters = fc.string({
      unit: fc.constantFrom(...Array.from("abcdefghijklmnopqrstuvwxyz/_")),
      maxLength: 14,
    });
    await fc.assert(
      fc.property(letters, (method) => {
        fc.pre(method !== "tools/call");
        expect(matchToolsCall(method)).toBe("none");
      }),
      { numRuns: 2_000 },
    );
  });
});
