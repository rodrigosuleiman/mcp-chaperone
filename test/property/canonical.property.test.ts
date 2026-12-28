import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { canonicalize, fingerprint } from "../../src/canonical/index.js";
import { jsonEquals } from "../../src/policy/index.js";
import type { JsonValue } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

const key = fc.oneof(
  fc.constantFrom("a", "b", "sql", "", "0", "10", "__proto__", "constructor", "toJSON", "é", "😀"),
  fc.string({ maxLength: 4 }),
  fc.string({ unit: "binary", maxLength: 3 }),
);

const scalar: fc.Arbitrary<JsonValue> = fc.oneof(
  fc.constantFrom<JsonValue>(null, true, false, 0, -0, 1, "1", "", "\ud800", 1e21, 5e-324),
  fc.integer(),
  fc.double({ noNaN: true, noDefaultInfinity: true }),
  fc.string({ maxLength: 8 }),
  fc.string({ unit: "binary", maxLength: 4 }),
);

/** An object with these members, each an own data property, `__proto__` included. */
function objectOf(members: readonly (readonly [string, JsonValue])[]): JsonValue {
  return Object.fromEntries(members);
}

/** JSON data, with every kind of value at every depth. */
const { value: json } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4 },
    scalar,
    fc.array(tie("value"), { maxLength: 4 }),
    fc.array(fc.tuple(key, tie("value")), { maxLength: 4 }).map(objectOf),
  ),
}));

const call = fc.record({
  upstream: fc.oneof(fc.constantFrom("postgres", "files"), fc.string({ maxLength: 6 })),
  tool: fc.oneof(fc.constantFrom("query", "write_file"), fc.string({ maxLength: 6 })),
  arguments: fc.array(fc.tuple(key, json), { maxLength: 4 }).map(objectOf),
});

/** The same data with the members of every object put in another order. */
function reordered(value: JsonValue, order: (keys: string[]) => string[]): JsonValue {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item: JsonValue) => reordered(item, order));
  }
  const record = value as Readonly<Record<string, JsonValue>>;
  return objectOf(
    order(Object.keys(record)).map((name) => [name, reordered(record[name] as JsonValue, order)]),
  );
}

/** A way of reordering keys that depends on nothing but the seed. */
function shuffler(seed: number): (keys: string[]) => string[] {
  let state = seed >>> 0;
  const next = (): number => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state;
  };
  return (keys) => {
    const left = [...keys];
    const result: string[] = [];
    while (left.length > 0) {
      result.push(...left.splice(next() % left.length, 1));
    }
    return result;
  };
}

describe("canonical JSON properties", () => {
  it(
    "PROP-07 the canonical form is the same for any order of the keys",
    async () => {
      await fc.assert(
        fc.property(json, fc.integer(), (value, seed) => {
          const expected = canonicalize(value);
          expect(canonicalize(reordered(value, shuffler(seed)))).toBe(expected);
          expect(canonicalize(reordered(value, (keys) => keys.reverse()))).toBe(expected);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-08 parsing the canonical form gives the value back",
    async () => {
      await fc.assert(
        fc.property(json, (value) => {
          const parsed = JSON.parse(canonicalize(value)) as JsonValue;
          // jsonEquals reads -0 and 0 as the same number, which is what the canonical form does.
          expect(jsonEquals(parsed, value)).toBe(true);
          expect(jsonEquals(value, parsed)).toBe(true);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-09 the canonical form of the parsed canonical form is the canonical form",
    async () => {
      await fc.assert(
        fc.property(json, (value) => {
          const once = canonicalize(value);
          expect(canonicalize(JSON.parse(once))).toBe(once);
          // And it is itself a way of writing the value that JSON.parse accepts as it is.
          expect(once).not.toMatch(/[\n\r]/);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-10 two calls have the same fingerprint exactly when they are the same call",
    async () => {
      await fc.assert(
        fc.property(call, call, (one, other) => {
          const same = jsonEquals(one, other);
          expect(fingerprint(one) === fingerprint(other)).toBe(same);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-10 one change anywhere in a call changes its fingerprint",
    async () => {
      const change = fc.oneof(
        fc.record({ kind: fc.constant("upstream" as const), suffix: fc.string({ minLength: 1 }) }),
        fc.record({ kind: fc.constant("tool" as const), suffix: fc.string({ minLength: 1 }) }),
        fc.record({ kind: fc.constant("argument" as const), name: key, value: json }),
      );
      await fc.assert(
        fc.property(call, change, (original, edit) => {
          const before = fingerprint(original);
          switch (edit.kind) {
            case "upstream":
              expect(
                fingerprint({ ...original, upstream: original.upstream + edit.suffix }),
              ).not.toBe(before);
              return;
            case "tool":
              expect(fingerprint({ ...original, tool: original.tool + edit.suffix })).not.toBe(
                before,
              );
              return;
            case "argument": {
              const members = original.arguments as Readonly<Record<string, JsonValue>>;
              const current = Object.hasOwn(members, edit.name) ? members[edit.name] : undefined;
              fc.pre(current === undefined || !jsonEquals(current, edit.value));
              const changed = objectOf([...Object.entries(members), [edit.name, edit.value]]);
              expect(fingerprint({ ...original, arguments: changed })).not.toBe(before);
              // The same edit made again gives the same fingerprint again.
              expect(fingerprint({ ...original, arguments: changed })).toBe(
                fingerprint({
                  ...original,
                  arguments: reordered(changed, (keys) => keys.reverse()),
                }),
              );
              return;
            }
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
