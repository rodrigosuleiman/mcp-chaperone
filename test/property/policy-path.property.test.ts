import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  MAX_PATH_SEGMENTS,
  MAX_WILDCARD_ELEMENTS,
  parsePath,
  resolvePath,
} from "../../src/policy/index.js";
import type { JsonValue, Segment } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** Whether a key can be written without quotes. */
const PLAIN_KEY = /^[^.[\]"\\\p{White_Space}\p{Cc}]+$/u;

/** A segment as it is written in a path. `quote` asks for quotes where they are optional. */
function write(segment: Segment, quote: boolean): string {
  switch (segment.kind) {
    case "index":
      return `[${String(segment.index)}]`;
    case "wildcard":
      return "[*]";
    case "key":
      return quote || !PLAIN_KEY.test(segment.key)
        ? `"${segment.key.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`
        : segment.key;
  }
}

/** The text of a path: keys are separated by dots, brackets follow what they apply to. */
function format(segments: readonly Segment[], quote: boolean): string {
  return segments
    .map((segment, position) => {
      const text = write(segment, quote);
      return segment.kind === "key" && position > 0 ? `.${text}` : text;
    })
    .join("");
}

const keyName = fc.oneof(
  fc.constantFrom("sql", "a", "b", "0", "", "a.b", "a[0]", "__proto__", "constructor", "toString"),
  fc.string({ maxLength: 6 }),
  fc.string({ unit: "grapheme", maxLength: 4 }),
);
const keySegment = keyName.map((key): Segment => ({ kind: "key", key }));
const anySegment = fc.oneof(
  keySegment,
  fc.nat({ max: 4 }).map((index): Segment => ({ kind: "index", index })),
  fc.constant<Segment>({ kind: "wildcard" }),
);

/** The segments of a valid path: a key first, at most {@link MAX_PATH_SEGMENTS} in all. */
const validSegments = fc
  .tuple(keySegment, fc.array(anySegment, { maxLength: MAX_PATH_SEGMENTS - 1 }))
  .map(([first, rest]) => [first, ...rest]);

/** A JSON value whose keys are often the ones the paths above ask for. */
const { value: jsonTree } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 5, depthSize: "small" },
    fc.constantFrom<JsonValue>(null, true, 0, "text"),
    fc.string({ maxLength: 4 }),
    fc.array(tie("value"), { maxLength: 4 }),
    fc
      .array(fc.tuple(keyName, tie("value")), { maxLength: 4 })
      .map((entries) => JSON.parse(JSON.stringify(Object.fromEntries(entries))) as JsonValue),
  ),
}));

/**
 * What a path leads to, written the plain way: depth first, one segment at
 * a time, with `Object.hasOwn`. Used to check the resolver on values small
 * enough to stay below every limit.
 */
function reference(segments: readonly Segment[], value: JsonValue): JsonValue[] {
  const [segment, ...rest] = segments;
  if (segment === undefined) {
    return [value];
  }
  if (typeof value !== "object" || value === null) {
    return [];
  }
  if (Array.isArray(value)) {
    if (segment.kind === "key") {
      return [];
    }
    const elements =
      segment.kind === "wildcard" ? value : value.slice(segment.index, segment.index + 1);
    return elements.flatMap((element) => reference(rest, element));
  }
  if (segment.kind !== "key" || !Object.hasOwn(value, segment.key)) {
    return [];
  }
  return reference(rest, value[segment.key] as JsonValue);
}

describe("argument path properties", () => {
  it(
    "PROP-21 resolving never throws, for any JSON value and any valid path",
    async () => {
      await fc.assert(
        fc.property(
          validSegments,
          fc.boolean(),
          fc.oneof(jsonTree, fc.jsonValue() as fc.Arbitrary<JsonValue>),
          (segments, quote, root) => {
            const parsed = parsePath(format(segments, quote));
            if (!parsed.ok) {
              throw new Error(parsed.message);
            }
            const before = JSON.stringify(root);
            const resolution = resolvePath(parsed.segments, root);
            expect(resolution.kind).toBe("values");
            if (resolution.kind === "values") {
              expect(resolution.values.length).toBeLessThanOrEqual(MAX_WILDCARD_ELEMENTS);
              for (const value of resolution.values) {
                expect(value).not.toBeUndefined();
              }
              // The same path and the same arguments give the same answer.
              expect(resolvePath(parsed.segments, root)).toEqual(resolution);
            }
            expect(JSON.stringify(root)).toBe(before);
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "resolves to what a plain depth-first walk with own properties finds",
    async () => {
      await fc.assert(
        fc.property(validSegments, jsonTree, (segments, root) => {
          expect(resolvePath(segments, root)).toEqual({
            kind: "values",
            values: reference(segments, root),
          });
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "finds every value by the path of keys and indexes that leads to it",
    async () => {
      await fc.assert(
        fc.property(
          jsonTree,
          fc.array(fc.nat(), { maxLength: MAX_PATH_SEGMENTS - 1 }),
          (tree, choices) => {
            // Walk down from a root that is an object, taking the turns `choices` gives.
            const root: JsonValue = { root: tree };
            const segments: Segment[] = [{ kind: "key", key: "root" }];
            let value = tree;
            for (const choice of choices) {
              if (typeof value !== "object" || value === null) {
                break;
              }
              if (Array.isArray(value)) {
                if (value.length === 0) {
                  break;
                }
                const index = choice % value.length;
                segments.push({ kind: "index", index });
                value = value[index] as JsonValue;
              } else {
                const keys = Object.keys(value);
                const key = keys[choice % keys.length];
                if (key === undefined) {
                  break;
                }
                segments.push({ kind: "key", key });
                value = Object.getOwnPropertyDescriptor(value, key)?.value as JsonValue;
              }
            }
            const resolution = resolvePath(segments, root);
            if (resolution.kind !== "values") {
              throw new Error("expected values");
            }
            expect(resolution.values).toHaveLength(1);
            expect(resolution.values[0]).toBe(value);

            // With every index turned into a wildcard, the value is still among those found.
            const widened = segments.map((segment): Segment =>
              segment.kind === "index" ? { kind: "wildcard" } : segment,
            );
            const wide = resolvePath(widened, root);
            expect(wide.kind === "values" && wide.values.includes(value)).toBe(true);
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "reads back every valid path as the segments it was written from",
    async () => {
      await fc.assert(
        fc.property(validSegments, fc.boolean(), (segments, quote) => {
          expect(parsePath(format(segments, quote))).toEqual({ ok: true, segments });
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "rejects a path with more segments than the limit, whatever they are",
    async () => {
      await fc.assert(
        fc.property(
          validSegments,
          fc.array(anySegment, { minLength: MAX_PATH_SEGMENTS, maxLength: MAX_PATH_SEGMENTS * 2 }),
          fc.boolean(),
          (segments, more, quote) => {
            expect(parsePath(format([...segments, ...more], quote))).toEqual({
              ok: false,
              message: `must have at most ${String(MAX_PATH_SEGMENTS)} segments`,
            });
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "never throws on arbitrary text, and accepts only what it can write back",
    async () => {
      const fragment = fc.oneof(
        fc.constantFrom(".", "[", "]", '"', "\\", "*", "-", "0", "1", "a", "b", " ", "[0]", "[*]"),
        fc.string({ maxLength: 3 }),
      );
      const text = fc.oneof(
        fc.string(),
        fc.string({ unit: "binary" }),
        fc.array(fragment, { maxLength: 24 }).map((parts) => parts.join("")),
      );
      await fc.assert(
        fc.property(text, (input) => {
          const parsed = parsePath(input);
          if (!parsed.ok) {
            expect(parsed.message).not.toBe("");
            return;
          }
          expect(parsed.segments.length).toBeGreaterThanOrEqual(1);
          expect(parsed.segments.length).toBeLessThanOrEqual(MAX_PATH_SEGMENTS);
          expect(parsed.segments[0]?.kind).toBe("key");
          // Writing the segments back, with or without optional quotes, gives the same path.
          expect(parsePath(format(parsed.segments, false))).toEqual(parsed);
          expect(parsePath(format(parsed.segments, true))).toEqual(parsed);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
