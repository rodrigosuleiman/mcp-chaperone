import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  CLIENT_INFO_META_KEY,
  EraTracker,
  MAX_METADATA_LENGTH,
  parseTraceparent,
  PROTOCOL_VERSION_META_KEY,
  readRequestMetadata,
  toolErrorResponse,
} from "../../src/era/index.js";
import type { ClientInfo, RequestContext } from "../../src/era/index.js";

const RUNS = 500;
const TRACE_ID = /^[0-9a-f]{32}$/;

const hex = (length: number): fc.Arbitrary<string> =>
  fc
    .array(fc.constantFrom(...Array.from("0123456789abcdef")), {
      minLength: length,
      maxLength: length,
    })
    .map((digits) => digits.join(""));

/** Anything JSON can hold, with the keys the tracker looks for turning up often. */
const json = fc.letrec<{ value: unknown }>((tie) => ({
  value: fc.oneof(
    { depthSize: "small" },
    fc.constant(null),
    fc.boolean(),
    fc.integer(),
    fc.string({ unit: "binary" }),
    fc.string({ unit: "binary", minLength: 250, maxLength: 600 }),
    fc.array(tie("value"), { maxLength: 4 }),
    fc.dictionary(
      fc.oneof(
        fc.constantFrom(
          "params",
          "_meta",
          "clientInfo",
          "name",
          "version",
          "result",
          "protocolVersion",
          "traceparent",
          "__proto__",
          "constructor",
          PROTOCOL_VERSION_META_KEY,
          CLIENT_INFO_META_KEY,
        ),
        fc.string(),
      ),
      tie("value"),
      { maxKeys: 5 },
    ),
  ),
})).value;

/** What a client could send as a parsed message: an object, through a real JSON round trip. */
const message = fc
  .dictionary(fc.constantFrom("params", "result", "id", "method", "_meta"), json, { maxKeys: 5 })
  .map((value) => JSON.parse(JSON.stringify(value)) as Record<string, unknown>);

const method = fc.oneof(
  fc.constantFrom("initialize", "tools/call", "tools/list", "server/discover"),
  fc.string(),
);

function expectBounded(text: string | undefined): void {
  if (text !== undefined) {
    expect(text.length).toBeGreaterThan(0);
    expect(text.length).toBeLessThanOrEqual(MAX_METADATA_LENGTH);
    expect(text.isWellFormed()).toBe(true);
  }
}

function expectClientInfoBounded(info: ClientInfo | undefined): void {
  if (info !== undefined) {
    expect(Object.keys(info).every((key) => key === "name" || key === "version")).toBe(true);
    expect(Object.keys(info).length).toBeGreaterThan(0);
    expectBounded(info.name);
    expectBounded(info.version);
  }
}

function expectContextBounded(context: RequestContext): void {
  expect(["legacy", "modern"]).toContain(context.era);
  expectBounded(context.protocolVersion);
  expectClientInfoBounded(context.clientInfo);
  if (context.traceId !== undefined) {
    expect(context.traceId).toMatch(TRACE_ID);
  }
}

describe("era properties", () => {
  it("no sequence of messages makes the tracker throw, and what it keeps is always bounded and well formed", async () => {
    await fc.assert(
      fc.property(
        fc.array(
          fc.oneof(
            fc.record({ kind: fc.constant("request" as const), method, message }),
            fc.record({ kind: fc.constant("response" as const), message }),
          ),
          { maxLength: 12 },
        ),
        (steps) => {
          const tracker = new EraTracker();
          let handshake = false;
          for (const step of steps) {
            if (step.kind === "response") {
              tracker.observeInitializeResponse(step.message);
            } else {
              const context = tracker.observeRequest(step.method, step.message);
              expectContextBounded(context);
              handshake ||= step.method === "initialize";
              // Modern exactly when the request names a protocol version and is not a handshake.
              const named = readRequestMetadata(step.message).protocolVersion !== undefined;
              expect(context.era).toBe(named && step.method !== "initialize" ? "modern" : "legacy");
              // An assumption exactly when nothing said which era it is.
              expect(context.assumed).toBe(context.era === "legacy" && !handshake);
            }
            const { era, protocolVersion, clientInfo } = tracker.connection;
            expect(["unknown", "legacy", "modern"]).toContain(era);
            expectBounded(protocolVersion);
            expectClientInfoBounded(clientInfo);
          }
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("the era of a request does not depend on what came before it on the connection", async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.record({ method, message }), { maxLength: 8 }),
        fc.record({ method, message }),
        (history, last) => {
          const used = new EraTracker();
          for (const step of history) {
            used.observeRequest(step.method, step.message);
          }
          const fresh = new EraTracker();
          const after = used.observeRequest(last.method, last.message);
          const alone = fresh.observeRequest(last.method, last.message);
          expect(after.era).toBe(alone.era);
          expect(after.traceId).toBe(alone.traceId);
          if (after.era === "modern") {
            expect(after).toEqual(alone);
          }
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("every well-formed traceparent yields its trace id, whatever the version and flags", async () => {
    await fc.assert(
      fc.property(
        hex(2).filter((version) => version !== "ff"),
        hex(32).filter((id) => !/^0+$/.test(id)),
        hex(16).filter((id) => !/^0+$/.test(id)),
        hex(2),
        (version, traceId, parentId, flags) => {
          expect(parseTraceparent(`${version}-${traceId}-${parentId}-${flags}`)).toBe(traceId);
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("no string yields anything but a trace id of 32 lower-case hexadecimal digits found in it", async () => {
    await fc.assert(
      fc.property(
        fc.oneof(
          fc.string({ unit: "binary", maxLength: 80 }),
          // Near misses: a valid value with one character changed, removed or added.
          fc
            .tuple(hex(2), hex(32), hex(16), hex(2), fc.nat(60), fc.string({ maxLength: 2 }))
            .map(([version, traceId, parentId, flags, at, replacement]) => {
              const value = `${version}-${traceId}-${parentId}-${flags}`;
              return value.slice(0, at) + replacement + value.slice(at + 1);
            }),
        ),
        (value) => {
          const traceId = parseTraceparent(value);
          if (traceId !== undefined) {
            expect(traceId).toMatch(TRACE_ID);
            expect(traceId).not.toMatch(/^0+$/);
            expect(value.slice(3, 35)).toBe(traceId);
            expect(value).toMatch(/^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}(-|$)/);
          }
        },
      ),
      { numRuns: RUNS * 4 },
    );
  });

  it("a built response has resultType exactly when the request was modern, and is one line of JSON for any text", async () => {
    await fc.assert(
      fc.property(
        fc.oneof(fc.integer(), fc.string()),
        fc.constantFrom("legacy" as const, "modern" as const),
        fc.string({ unit: "binary" }),
        (id, era, text) => {
          const response = toolErrorResponse(id, era, text);
          const line = JSON.stringify(response);
          expect(line).not.toMatch(/[\r\n]/);
          const parsed = JSON.parse(line) as {
            jsonrpc: string;
            id: unknown;
            result: Record<string, unknown>;
          };
          expect(Object.keys(parsed).sort()).toEqual(["id", "jsonrpc", "result"]);
          expect(parsed.id).toBe(id);
          expect(Object.hasOwn(parsed.result, "resultType")).toBe(era === "modern");
          expect(Object.keys(parsed.result).sort()).toEqual(
            era === "modern" ? ["content", "isError", "resultType"] : ["content", "isError"],
          );
          expect(parsed.result["isError"]).toBe(true);
          expect(parsed.result["content"]).toEqual([{ type: "text", text: text.toWellFormed() }]);
        },
      ),
      { numRuns: RUNS },
    );
  });
});
