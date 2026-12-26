import { MAX_WILDCARD_ELEMENTS } from "./path.js";
import type { CompiledPattern } from "./regex.js";
import type { JsonType, JsonValue, Test } from "./schema.js";

/**
 * Longest string that `contains`, `not_contains`, `matches` and
 * `not_matches` look into, in UTF-16 code units. A longer one makes the
 * test indeterminate.
 */
export const MAX_TESTED_STRING_LENGTH = 262_144;

/**
 * What a test says about the arguments of a call. `indeterminate` means
 * that nothing may be concluded: a limit was exceeded, or the value is not
 * something the test can judge. It is never to be read as either of the
 * other two, and whoever gets it must deny the call.
 */
export type Verdict = "satisfied" | "unsatisfied" | "indeterminate";

function verdict(holds: boolean): Verdict {
  return holds ? "satisfied" : "unsatisfied";
}

/**
 * The JSON type of a value, or `undefined` when it is not a JSON value at
 * all (`undefined`, a function, a symbol, a bigint, `NaN` or an infinity),
 * which parsing JSON never produces.
 */
export function jsonTypeOf(value: unknown): JsonType | undefined {
  if (value === null) {
    return "null";
  }
  if (typeof value === "string") {
    return "string";
  }
  if (typeof value === "boolean") {
    return "boolean";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? "number" : undefined;
  }
  if (typeof value === "object") {
    return Array.isArray(value) ? "array" : "object";
  }
  return undefined;
}

/** The value of an own data property. An accessor is never called and gives `undefined`. */
function ownValue(holder: object, key: string): JsonValue | undefined {
  return Object.getOwnPropertyDescriptor(holder, key)?.value as JsonValue | undefined;
}

/**
 * Whether two JSON values are the same: same type and same content, with no
 * coercion of any kind (`1` is not `"1"`, `0` is not `false`, `""` is not
 * `null`). Objects are the same when they have the same keys with the same
 * values, in any order; arrays when they have the same items in the same
 * order. Only own data properties count.
 *
 * Does not recurse, so depth costs no stack, and stops at the first
 * difference: the work is bounded by the smaller of the two values.
 */
export function jsonEquals(left: JsonValue, right: JsonValue): boolean {
  const pending: [JsonValue | undefined, JsonValue | undefined][] = [[left, right]];
  for (let pair = pending.pop(); pair !== undefined; pair = pending.pop()) {
    const [a, b] = pair;
    if (a === undefined || b === undefined) {
      // A hole or an accessor: not data, so not equal to anything.
      return false;
    }
    if (a === b) {
      continue;
    }
    if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) {
      return false;
    }
    if (Array.isArray(a) || Array.isArray(b)) {
      if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
        return false;
      }
      for (let index = 0; index < a.length; index += 1) {
        pending.push([ownValue(a, String(index)), ownValue(b, String(index))]);
      }
      continue;
    }
    const keys = Object.keys(a);
    if (keys.length !== Object.keys(b).length) {
      return false;
    }
    for (const key of keys) {
      pending.push([ownValue(a, key), ownValue(b, key)]);
    }
  }
  return true;
}

/** How many Unicode code points a string has. A lone surrogate counts as one. */
function codePointLength(text: string): number {
  let count = 0;
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        index += 1;
      }
    }
    count += 1;
  }
  return count;
}

/** The length `max_length` and `min_length` compare, or `undefined` for a value that has none. */
function lengthOf(value: JsonValue): number | undefined {
  if (typeof value === "string") {
    return codePointLength(value);
  }
  return Array.isArray(value) ? value.length : undefined;
}

/**
 * Whether `value` holds `wanted`: as a substring when both are strings, as
 * an item when `value` is an array. `undefined` when `value` cannot hold
 * `wanted` at all, which is neither yes nor no.
 */
function holds(value: JsonValue, wanted: JsonValue): boolean | "indeterminate" | undefined {
  if (typeof value === "string") {
    if (value.length > MAX_TESTED_STRING_LENGTH) {
      return "indeterminate";
    }
    return typeof wanted === "string" ? value.includes(wanted) : undefined;
  }
  if (Array.isArray(value)) {
    return value.some((item) => jsonEquals(item, wanted));
  }
  return undefined;
}

/**
 * Whether a pattern matches somewhere in `value`. `undefined` when `value`
 * is not a string, which is neither yes nor no. `indeterminate` when the
 * string is too long to be looked into, and when the engine fails, which it
 * is not known to do: nothing is concluded from a match that did not finish.
 */
function matched(
  pattern: CompiledPattern,
  value: JsonValue,
): boolean | "indeterminate" | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  if (value.length > MAX_TESTED_STRING_LENGTH) {
    return "indeterminate";
  }
  try {
    return pattern.test(value);
  } catch {
    return "indeterminate";
  }
}

/**
 * Applies one test to one value that a path led to.
 *
 * A test is unsatisfied when the value has a type its operator does not
 * take, and that holds for the negated operators too: `not_contains` on a
 * number is unsatisfied, like `contains`. Nothing is ever coerced.
 *
 * - `equals`, `not_equals`, `in`, `not_in`: any value, compared with {@link jsonEquals}.
 * - `contains`, `not_contains`: a string (substring, when the operand is a
 *   string too) or an array (an item equal to the operand).
 * - `starts_with`, `ends_with`: a string.
 * - `gt`, `gte`, `lt`, `lte`: a number.
 * - `max_length`, `min_length`: a string, counted in Unicode code points, or
 *   an array, counted in items.
 * - `type`: any value.
 * - `exists`: a value that was reached exists.
 * - `matches`, `not_matches`: a string, in which the pattern compiled when
 *   the policy was loaded is searched for. There is no implicit anchor.
 *
 * `indeterminate` comes from a string longer than
 * {@link MAX_TESTED_STRING_LENGTH} given to `contains`, `not_contains`,
 * `matches` or `not_matches`, and from a value that is not JSON.
 *
 * Pure: never throws, never changes its arguments, and never runs code held
 * by them.
 */
export function testValue(test: Test, value: JsonValue): Verdict {
  const type = jsonTypeOf(value);
  if (type === undefined) {
    return "indeterminate";
  }
  switch (test.operator) {
    case "equals":
      return verdict(jsonEquals(value, test.value));
    case "not_equals":
      return verdict(!jsonEquals(value, test.value));
    case "in":
      return verdict(test.value.some((item) => jsonEquals(value, item)));
    case "not_in":
      return verdict(!test.value.some((item) => jsonEquals(value, item)));
    case "matches":
    case "not_matches": {
      const found = matched(test.pattern, value);
      if (found === undefined) {
        return "unsatisfied";
      }
      if (found === "indeterminate") {
        return "indeterminate";
      }
      return verdict(found === (test.operator === "matches"));
    }
    case "contains":
    case "not_contains": {
      const found = holds(value, test.value);
      if (found === undefined) {
        return "unsatisfied";
      }
      if (found === "indeterminate") {
        return "indeterminate";
      }
      return verdict(found === (test.operator === "contains"));
    }
    case "starts_with":
      return verdict(typeof value === "string" && value.startsWith(test.value));
    case "ends_with":
      return verdict(typeof value === "string" && value.endsWith(test.value));
    case "gt":
      return verdict(typeof value === "number" && value > test.value);
    case "gte":
      return verdict(typeof value === "number" && value >= test.value);
    case "lt":
      return verdict(typeof value === "number" && value < test.value);
    case "lte":
      return verdict(typeof value === "number" && value <= test.value);
    case "exists":
      return verdict(test.value);
    case "type":
      return verdict(type === test.value);
    case "max_length": {
      const length = lengthOf(value);
      return verdict(length !== undefined && length <= test.value);
    }
    case "min_length": {
      const length = lengthOf(value);
      return verdict(length !== undefined && length >= test.value);
    }
  }
}

/**
 * Applies one test to everything a path led to: no value when the path does
 * not resolve, one for a path without a wildcard, one per element reached
 * when it has wildcards.
 *
 * The test is satisfied when some value satisfies it. So a path that does
 * not resolve satisfies nothing, negated operators included, and with a
 * wildcard a negated operator is satisfied as soon as one element satisfies
 * the negation: `files[*].path` with `not_equals: "/tmp"` holds when some
 * path is not `/tmp`, not when none is. To say "none is", wrap the positive
 * test in `not`.
 *
 * The one exception is `exists`, which is about the path and not about the
 * values: `exists: true` is satisfied when there is a value, whatever it is
 * (`null` included), and `exists: false` when there is none.
 *
 * `indeterminate` when any value gives `indeterminate`, even if another one
 * satisfies the test, and when there are more than
 * {@link MAX_WILDCARD_ELEMENTS} values.
 */
export function testValues(test: Test, values: readonly JsonValue[]): Verdict {
  if (values.length > MAX_WILDCARD_ELEMENTS) {
    return "indeterminate";
  }
  if (test.operator === "exists") {
    return verdict(values.length > 0 === test.value);
  }
  let satisfied = false;
  for (const value of values) {
    const one = testValue(test, value);
    if (one === "indeterminate") {
      return "indeterminate";
    }
    satisfied ||= one === "satisfied";
  }
  return verdict(satisfied);
}
