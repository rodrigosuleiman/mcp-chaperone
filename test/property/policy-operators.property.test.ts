import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import {
  compilePattern,
  jsonEquals,
  JSON_TYPES,
  testValue,
  testValues,
} from "../../src/policy/index.js";
import type { JsonValue, Test, Verdict } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

const VERDICTS: readonly Verdict[] = ["satisfied", "unsatisfied", "indeterminate"];

const json = fc.jsonValue() as fc.Arbitrary<JsonValue>;
/** Any string, lone surrogates included. */
const text = fc.string({ unit: "binary" });
const count = fc.nat({ max: 40 });
const finite = fc.double({ noNaN: true, noDefaultInfinity: true });

/** A test of any operator, with an operand of the kind the operator takes. */
const anyTest: fc.Arbitrary<Test> = fc.oneof(
  fc.record({
    operator: fc.constantFrom("equals", "not_equals", "contains", "not_contains"),
    value: json,
  }),
  fc.record({ operator: fc.constantFrom("in", "not_in"), value: fc.array(json) }),
  fc
    .record({
      operator: fc.constantFrom("matches", "not_matches"),
      value: fc.constantFrom("", "a", "^[a-z]+$", "\\d", ".", "(a|b)*c", "\\p{L}", "\\x00"),
      flags: fc.constantFrom("", "i", "ms"),
    })
    .map((test) => {
      const compilation = compilePattern(test.value, test.flags);
      if (!compilation.ok) {
        throw new Error("expected a valid pattern");
      }
      return { ...test, pattern: compilation.pattern };
    }),
  fc.record({ operator: fc.constantFrom("starts_with", "ends_with"), value: text }),
  fc.record({ operator: fc.constantFrom("gt", "gte", "lt", "lte"), value: finite }),
  fc.record({ operator: fc.constant("exists"), value: fc.boolean() }),
  fc.record({ operator: fc.constant("type"), value: fc.constantFrom(...JSON_TYPES) }),
  fc.record({ operator: fc.constantFrom("max_length", "min_length"), value: count }),
);

/** The own enumerable keys of an object and their values, read without calling anything. */
function entries(value: object): [string, JsonValue][] {
  return Object.keys(value).map((key) => [
    key,
    Object.getOwnPropertyDescriptor(value, key)?.value as JsonValue,
  ]);
}

/** A reference for equality: a text that is the same for equal values and for no others. */
function canonical(value: JsonValue): string {
  if (typeof value !== "object" || value === null) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  const members = entries(value)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`);
  return `{${members.join(",")}}`;
}

/** The same value, rebuilt, with the keys of every object in reverse order. */
function reversed(value: JsonValue): JsonValue {
  if (typeof value !== "object" || value === null) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(reversed);
  }
  const copy: Record<string, JsonValue> = {};
  for (const [key, item] of entries(value).reverse()) {
    Object.defineProperty(copy, key, {
      value: reversed(item),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

function opposite(verdict: Verdict): Verdict {
  return verdict === "satisfied" ? "unsatisfied" : "satisfied";
}

describe("policy operators", () => {
  it(
    "a test never throws, always gives a verdict, twice the same, and changes nothing",
    async () => {
      await fc.assert(
        fc.property(anyTest, fc.array(json, { maxLength: 5 }), (test, values) => {
          const testBefore = JSON.stringify(test);
          const valuesBefore = JSON.stringify(values);
          const first = testValues(test, values);
          expect(VERDICTS).toContain(first);
          expect(testValues(test, values)).toBe(first);
          for (const value of values) {
            const one = testValue(test, value);
            expect(VERDICTS).toContain(one);
            expect(testValue(test, value)).toBe(one);
          }
          expect(JSON.stringify(test)).toBe(testBefore);
          expect(JSON.stringify(values)).toBe(valuesBefore);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "equality agrees with a reference, in both directions",
    async () => {
      await fc.assert(
        fc.property(json, json, (left, right) => {
          const expected = canonical(left) === canonical(right);
          expect(jsonEquals(left, right)).toBe(expected);
          expect(jsonEquals(right, left)).toBe(expected);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "a value equals its copy whatever the order of keys, and nothing it is wrapped in",
    async () => {
      await fc.assert(
        fc.property(json, (value) => {
          const copy = reversed(value);
          expect(jsonEquals(value, copy)).toBe(true);
          expect(jsonEquals(copy, value)).toBe(true);
          expect(jsonEquals(value, [value])).toBe(false);
          expect(jsonEquals({ k: value }, value)).toBe(false);
          expect(testValue({ operator: "equals", value: copy }, value)).toBe("satisfied");
          expect(testValue({ operator: "not_equals", value: copy }, value)).toBe("unsatisfied");
          expect(testValue({ operator: "in", value: [[value], copy] }, value)).toBe("satisfied");
          expect(testValue({ operator: "contains", value: copy }, [null, value])).toBe("satisfied");
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "an operator and its negation never agree on a value both can judge",
    async () => {
      await fc.assert(
        fc.property(json, json, fc.array(json), (value, operand, list) => {
          expect(testValue({ operator: "not_equals", value: operand }, value)).toBe(
            opposite(testValue({ operator: "equals", value: operand }, value)),
          );
          expect(testValue({ operator: "not_in", value: list }, value)).toBe(
            opposite(testValue({ operator: "in", value: list }, value)),
          );
          const positive = testValue({ operator: "contains", value: operand }, value);
          const negative = testValue({ operator: "not_contains", value: operand }, value);
          const judged =
            Array.isArray(value) || (typeof value === "string" && typeof operand === "string");
          expect(negative).toBe(judged ? opposite(positive) : "unsatisfied");
          if (!judged) {
            expect(positive).toBe("unsatisfied");
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "substring, prefix and suffix tests find what a string was built from",
    async () => {
      await fc.assert(
        fc.property(text, text, text, (before, middle, after) => {
          const whole = before + middle + after;
          expect(testValue({ operator: "contains", value: middle }, whole)).toBe("satisfied");
          expect(testValue({ operator: "not_contains", value: middle }, whole)).toBe("unsatisfied");
          expect(testValue({ operator: "starts_with", value: before }, whole)).toBe("satisfied");
          expect(testValue({ operator: "ends_with", value: after }, whole)).toBe("satisfied");
          expect(testValue({ operator: "starts_with", value: `${whole}x` }, whole)).toBe(
            "unsatisfied",
          );
          expect(testValue({ operator: "ends_with", value: `x${whole}` }, whole)).toBe(
            "unsatisfied",
          );
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "numeric comparisons agree with the order of numbers and split every pair one way",
    async () => {
      await fc.assert(
        fc.property(finite, finite, (value, bound) => {
          const verdict = (operator: "gt" | "gte" | "lt" | "lte"): Verdict =>
            testValue({ operator, value: bound }, value);
          expect(verdict("gt")).toBe(value > bound ? "satisfied" : "unsatisfied");
          expect(verdict("lt")).toBe(value < bound ? "satisfied" : "unsatisfied");
          expect(verdict("lte")).toBe(opposite(verdict("gt")));
          expect(verdict("gte")).toBe(opposite(verdict("lt")));
          expect(testValue({ operator: "gte", value }, value)).toBe("satisfied");
          expect(testValue({ operator: "gt", value }, value)).toBe("unsatisfied");
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "length tests count code points in a string and items in an array",
    async () => {
      await fc.assert(
        fc.property(fc.oneof(text, fc.array(json)), count, (value, bound) => {
          const length = typeof value === "string" ? Array.from(value).length : value.length;
          expect(testValue({ operator: "max_length", value: bound }, value)).toBe(
            length <= bound ? "satisfied" : "unsatisfied",
          );
          expect(testValue({ operator: "min_length", value: bound }, value)).toBe(
            length >= bound ? "satisfied" : "unsatisfied",
          );
          expect(testValue({ operator: "max_length", value: length }, value)).toBe("satisfied");
          expect(testValue({ operator: "min_length", value: length + 1 }, value)).toBe(
            "unsatisfied",
          );
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "over several values a test is satisfied exactly when one of them satisfies it, in any order",
    async () => {
      await fc.assert(
        fc.property(anyTest, fc.array(json, { maxLength: 6 }), (test, values) => {
          const expected: Verdict =
            test.operator === "exists"
              ? values.length > 0 === test.value
                ? "satisfied"
                : "unsatisfied"
              : values.some((value) => testValue(test, value) === "satisfied")
                ? "satisfied"
                : "unsatisfied";
          expect(testValues(test, values)).toBe(expected);
          expect(testValues(test, [...values].reverse())).toBe(expected);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
