import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { FrameReader } from "../../src/framing/index.js";
import type { FrameEvent } from "../../src/framing/index.js";

const LIMIT = 48;
const encoder = new TextEncoder();

function readAll(chunks: readonly Uint8Array[]): unknown[] {
  const events: FrameEvent[] = [];
  const reader = new FrameReader({
    maxMessageBytes: LIMIT,
    onEvent: (event) => events.push(event),
  });
  let peak = 0;
  for (const chunk of chunks) {
    reader.push(chunk);
    peak = Math.max(peak, reader.bufferedBytes);
  }
  reader.end();
  expect(peak).toBeLessThanOrEqual(LIMIT);
  return events.map((event) =>
    event.type === "message" ? { ...event, raw: Array.from(event.raw) } : event,
  );
}

/** One line of input, without its terminator: valid, blank, malformed, oversized or arbitrary bytes. */
const line: fc.Arbitrary<Uint8Array> = fc.oneof(
  fc.jsonValue({ maxDepth: 2 }).map((value) => encoder.encode(JSON.stringify(value))),
  fc
    .string({ unit: "grapheme", maxLength: 12 })
    .map((text) => encoder.encode(JSON.stringify(text))),
  fc
    .constantFrom("", " ", "\t ", "\r", "{", '{"a":1}}', "\uFEFF{}", '{"a":"\r"}')
    .map((text) => encoder.encode(text)),
  fc
    .integer({ min: LIMIT - 2, max: LIMIT + 3 })
    .map((size) => encoder.encode(`"${"a".repeat(size - 2)}"`)),
  fc
    .integer({ min: LIMIT - 2, max: LIMIT + 3 })
    .map((size) => encoder.encode(`[${"\r".repeat(size - 2)}]`)),
  fc.uint8Array({ maxLength: 80 }).map((data) => data.filter((byte) => byte !== 0x0a)),
);

const terminator = fc.constantFrom("\n", "\r\n").map((text) => encoder.encode(text));

const stream: fc.Arbitrary<Uint8Array> = fc
  .tuple(
    fc.boolean(),
    fc.array(fc.tuple(line, terminator), { maxLength: 12 }),
    fc.option(line, { nil: undefined }),
  )
  .map(([withBom, lines, partial]) => {
    const parts: Uint8Array[] = withBom ? [Uint8Array.of(0xef, 0xbb, 0xbf)] : [];
    for (const [body, end] of lines) {
      parts.push(body, end);
    }
    if (partial !== undefined) {
      parts.push(partial);
    }
    return Uint8Array.from(parts.flatMap((part) => Array.from(part)));
  });

describe("FrameReader (properties)", () => {
  it("PROP-14 produces the same events for every way of splitting the stream into chunks", async () => {
    await fc.assert(
      fc.property(
        stream,
        fc.array(fc.nat(), { maxLength: 40 }),
        fc.boolean(),
        (bytes, cuts, byteByByte) => {
          const expected = readAll([bytes]);

          const offsets = byteByByte
            ? Array.from({ length: bytes.length }, (_, index) => index)
            : [...new Set(cuts.map((cut) => cut % (bytes.length + 1)))].sort((a, b) => a - b);
          const chunks: Uint8Array[] = [];
          let start = 0;
          for (const offset of [...offsets, bytes.length]) {
            chunks.push(bytes.subarray(start, offset));
            start = offset;
          }

          expect(readAll(chunks)).toEqual(expected);
        },
      ),
      { numRuns: 2000 },
    );
  });

  it("PROP-14 never throws and reports every terminated line at most once, for arbitrary bytes", async () => {
    await fc.assert(
      fc.property(fc.array(fc.uint8Array({ maxLength: 120 }), { maxLength: 8 }), (chunks) => {
        const events = readAll(chunks) as FrameEvent[];
        const lineFeeds = chunks.reduce(
          (count, chunk) => count + chunk.filter((byte) => byte === 0x0a).length,
          0,
        );
        expect(events.at(-1)?.type).toBe("end");
        expect(events.length - 1).toBeLessThanOrEqual(lineFeeds);
      }),
      { numRuns: 1000 },
    );
  });
});
