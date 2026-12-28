import { PassThrough } from "node:stream";

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { classify } from "../../src/jsonrpc/index.js";
import type { ProxyUpstream } from "../../src/proxy/index.js";
import { StdioProxy } from "../../src/proxy/index.js";
import type { UpstreamExit } from "../../src/upstream/index.js";
import { forwardEverything } from "../fixtures/enforcement.js";
import { unaudited } from "../fixtures/audit.js";

const RUNS = 300;
const MAX_MESSAGE_BYTES = 512;
const decoder = new TextDecoder();

interface Outcome {
  /** Lines handed to the upstream, exactly. */
  readonly forwarded: string[];
  /** Everything written to the client, exactly. */
  readonly written: string;
}

/** Feeds `chunks` to a proxy as client input, closes the input, and reports what came out of it. */
async function relay(chunks: readonly Uint8Array[]): Promise<Outcome> {
  const input = new PassThrough();
  const output = new PassThrough();
  let written = "";
  output.on("data", (chunk: Buffer) => {
    written += chunk.toString("utf8");
  });
  const forwarded: string[] = [];
  let ended: (exit: UpstreamExit) => void = () => undefined;
  const upstream: ProxyUpstream = {
    exited: new Promise((resolve) => {
      ended = resolve;
    }),
    sendRaw: (line) => {
      forwarded.push(decoder.decode(line));
      return Promise.resolve();
    },
    stop() {
      ended({
        code: 0,
        signal: null,
        stopRequested: true,
        escalation: "none",
        producedOutput: true,
        failure: undefined,
        abandoned: false,
      });
      return this.exited;
    },
  };
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: MAX_MESSAGE_BYTES,
    enforce: forwardEverything,
    audit: unaudited,
  });
  const done = proxy.run(upstream);
  for (const chunk of chunks) {
    input.write(chunk);
  }
  input.end();
  await done;
  return { forwarded, written };
}

/** Cuts `bytes` at the given positions. */
function split(bytes: Uint8Array, cuts: readonly number[]): Uint8Array[] {
  const positions = [...new Set(cuts.map((cut) => cut % (bytes.length + 1)))].sort((a, b) => a - b);
  const chunks: Uint8Array[] = [];
  let start = 0;
  for (const position of [...positions, bytes.length]) {
    chunks.push(bytes.subarray(start, position));
    start = position;
  }
  return chunks;
}

const method = fc.oneof(
  fc.constantFrom(
    "tools/call",
    "Tools/Call",
    "tools/call ",
    "tools/call\u200b",
    "ｔｏｏｌｓ／ｃａｌｌ",
    "tools/list",
    "initialize",
    "notifications/cancelled",
    "ping",
  ),
  fc.string({ maxLength: 12 }),
);
const id = fc.oneof(fc.integer({ min: -5, max: 5 }), fc.string({ maxLength: 3 }));
const params = fc.oneof(
  fc.constant({}),
  fc.record({ requestId: id }),
  fc.record({
    name: fc.string({ maxLength: 8 }),
    arguments: fc.dictionary(fc.string(), fc.jsonValue()),
  }),
);

/** One line of client input: mostly JSON-RPC, sometimes almost, sometimes not JSON at all. */
const line = fc.oneof(
  {
    weight: 4,
    arbitrary: fc
      .record({ jsonrpc: fc.constant("2.0"), id, method, params })
      .map((value) => JSON.stringify(value)),
  },
  {
    weight: 3,
    arbitrary: fc
      .record({ jsonrpc: fc.constant("2.0"), method, params })
      .map((value) => JSON.stringify(value)),
  },
  {
    weight: 1,
    arbitrary: fc
      .record({ jsonrpc: fc.constant("2.0"), id, result: fc.jsonValue() })
      .map((value) => JSON.stringify(value)),
  },
  {
    weight: 1,
    arbitrary: fc.array(fc.jsonValue(), { maxLength: 3 }).map((value) => JSON.stringify(value)),
  },
  { weight: 1, arbitrary: fc.jsonValue().map((value) => JSON.stringify(value)) },
  { weight: 1, arbitrary: fc.string({ maxLength: 40 }).map((text) => text.replaceAll("\n", " ")) },
  {
    weight: 1,
    arbitrary: fc.constant(
      `{"jsonrpc":"2.0","method":"tools/call","params":"${"x".repeat(MAX_MESSAGE_BYTES)}"}`,
    ),
  },
);
const terminator = fc.constantFrom("\n", "\r\n", " \n", "\r\r\n", "\t\r\n");
const session = fc.array(fc.tuple(line, terminator), { maxLength: 30 });
const cuts = fc.array(fc.nat(), { maxLength: 20 });

function bytesOf(lines: readonly (readonly [string, string])[]): Uint8Array {
  return new TextEncoder().encode(lines.map(([text, end]) => `${text}${end}`).join(""));
}

describe("StdioProxy properties", () => {
  it("forwards only lines the client sent, in order, and never a call it must block", async () => {
    await fc.assert(
      fc.property(session, cuts, async (lines, positions) => {
        const { forwarded } = await relay(split(bytesOf(lines), positions));
        const sent = lines.map(([text]) => text.replace(/[ \t\r]+$/u, ""));
        let from = 0;
        for (const text of forwarded) {
          // Byte for byte one of the client's lines, later in the input than the previous one.
          const index = sent.indexOf(text, from);
          expect(index).toBeGreaterThanOrEqual(from);
          from = index + 1;

          expect(Buffer.byteLength(text)).toBeLessThanOrEqual(MAX_MESSAGE_BYTES);
          const kind = classify(JSON.parse(text) as unknown);
          expect(["request", "notification", "response"]).toContain(kind.kind);
          if (kind.kind === "request") {
            expect(kind.toolsCall).not.toBe("lookalike");
          }
          if (kind.kind === "notification") {
            expect(kind.toolsCall).toBe("none");
          }
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("writes only complete error responses with fixed text to the client", async () => {
    const allowed = new Set([
      '{"code":-32700,"message":"Parse error"}',
      '{"code":-32600,"message":"Invalid Request"}',
      '{"code":-32601,"message":"Method not found"}',
      // For a tools/call still unanswered when the session ends.
      '{"code":-32603,"message":"upstream exited"}',
    ]);
    await fc.assert(
      fc.property(session, cuts, async (lines, positions) => {
        const { written } = await relay(split(bytesOf(lines), positions));
        expect(written === "" || written.endsWith("\n")).toBe(true);
        for (const text of written.split("\n").slice(0, -1)) {
          expect(text).not.toContain("\r");
          const reply = JSON.parse(text) as Record<string, unknown>;
          expect(Object.keys(reply)).toEqual(["jsonrpc", "id", "error"]);
          expect(allowed.has(JSON.stringify(reply["error"]))).toBe(true);
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("does the same whatever way the input is cut into chunks", async () => {
    await fc.assert(
      fc.property(session, cuts, async (lines, positions) => {
        const bytes = bytesOf(lines);
        const whole = await relay([bytes]);
        const pieces = await relay(split(bytes, positions));
        expect(pieces).toEqual(whole);
      }),
      { numRuns: RUNS },
    );
  });
});
