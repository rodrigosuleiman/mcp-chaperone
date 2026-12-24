import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  buildUpstreamEnv,
  MAX_STDERR_LINE_LENGTH,
  StderrRelay,
  UPSTREAM_STDERR_PREFIX,
} from "../../src/upstream/index.js";

const RUNS = 1_000;

function relay(chunks: readonly Uint8Array[]): string[] {
  const lines: string[] = [];
  const subject = new StderrRelay((line) => lines.push(line));
  for (const chunk of chunks) {
    subject.push(chunk);
  }
  subject.end();
  return lines;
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

/** Bytes that lean toward what matters here: line endings, controls, escapes and broken UTF-8. */
const hostileBytes = fc
  .array(
    fc.oneof(
      fc.constantFrom(0x0a, 0x0d, 0x1b, 0x00, 0x08, 0x09, 0x7f, 0xc2, 0x85, 0xe2, 0x80, 0xa8, 0xff),
      fc.integer({ min: 0, max: 255 }),
    ),
    { maxLength: 400 },
  )
  .map((values) => Uint8Array.from(values));

const envName = fc.oneof(
  fc.string({ maxLength: 20 }),
  fc
    .tuple(fc.constantFrom("CHAPERONE_", "chaperone_", "Chaperone_", "cHAPERONE_"), fc.string())
    .map(([prefix, rest]) => `${prefix}${rest}`),
  fc.constantFrom("__proto__", "constructor", "PATH", "CHAPERONE", "XCHAPERONE_Y"),
);

const env = fc.dictionary(envName, fc.string(), { maxKeys: 20 });

describe("StderrRelay properties", () => {
  it("emits only prefixed, single-line, control-free lines for any bytes", async () => {
    await fc.assert(
      fc.property(hostileBytes, fc.array(fc.nat(), { maxLength: 8 }), (bytes, cuts) => {
        for (const line of relay(split(bytes, cuts))) {
          expect(line.startsWith(UPSTREAM_STDERR_PREFIX)).toBe(true);
          expect(line.endsWith("\n")).toBe(true);
          const body = line.slice(UPSTREAM_STDERR_PREFIX.length, -1);
          expect(body).not.toMatch(/(?!\t)[\p{Cc}\u2028\u2029]/u);
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("emits the same lines however the bytes are split into chunks", async () => {
    await fc.assert(
      fc.property(hostileBytes, fc.array(fc.nat(), { maxLength: 8 }), (bytes, cuts) => {
        expect(relay(split(bytes, cuts))).toEqual(relay([bytes]));
      }),
      { numRuns: RUNS },
    );
  });

  it("never emits a piece longer than the limit before escaping, for long lines split anywhere", async () => {
    await fc.assert(
      fc.property(
        fc.integer({ min: 0, max: MAX_STDERR_LINE_LENGTH * 3 }),
        fc.array(fc.nat(), { maxLength: 4 }),
        (length, cuts) => {
          const lines = relay(split(new TextEncoder().encode("a".repeat(length)), cuts));

          expect(lines.join("").replaceAll(UPSTREAM_STDERR_PREFIX, "").replaceAll("\n", "")).toBe(
            "a".repeat(length),
          );
          for (const line of lines) {
            expect(line.length).toBeLessThanOrEqual(
              UPSTREAM_STDERR_PREFIX.length + MAX_STDERR_LINE_LENGTH + 1,
            );
          }
        },
      ),
      { numRuns: 200 },
    );
  });
});

describe("buildUpstreamEnv properties", () => {
  it("lets no reserved name through from the parent, whatever else is in it", async () => {
    await fc.assert(
      fc.property(env, (parent) => {
        const result = buildUpstreamEnv(parent);

        for (const name of Object.keys(result)) {
          expect(name.toUpperCase().startsWith("CHAPERONE_")).toBe(false);
          expect(Object.hasOwn(parent, name)).toBe(true);
          expect(result[name]).toBe(parent[name]);
        }
        for (const name of Object.keys(parent)) {
          if (!name.toUpperCase().startsWith("CHAPERONE_")) {
            expect(Object.hasOwn(result, name)).toBe(true);
          }
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("gives every configured variable its configured value", async () => {
    await fc.assert(
      fc.property(env, env, (parent, configured) => {
        const result = buildUpstreamEnv(parent, configured);

        for (const [name, value] of Object.entries(configured)) {
          expect(Object.hasOwn(result, name)).toBe(true);
          expect(result[name]).toBe(value);
        }
        expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
      }),
      { numRuns: RUNS },
    );
  });
});
