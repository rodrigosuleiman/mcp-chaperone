/**
 * The longest canonical text {@link canonicalize} produces, in UTF-16 code
 * units, unless the caller asks for less. It is eight times the default
 * limit on a protocol message, so nothing the gateway reads with its default
 * configuration comes near it.
 */
export const MAX_CANONICAL_LENGTH = 33_554_432;

/** Why a value has no canonical form. */
export type CanonicalizationProblem =
  /** Something JSON cannot hold: `undefined`, a non-finite number, a function, a class instance. */
  | "not_json"
  /** An object or array that contains itself. */
  | "cycle"
  /** The canonical text would be longer than the limit. */
  | "too_long";

const MESSAGES: Readonly<Record<CanonicalizationProblem, string>> = {
  not_json: "the value is not JSON data",
  cycle: "the value contains itself",
  too_long: "the canonical form is longer than the limit",
};

/**
 * Thrown for a value that has no canonical form. The message is fixed text:
 * it never repeats any part of the value.
 */
export class CanonicalizationError extends Error {
  readonly problem: CanonicalizationProblem;

  constructor(problem: CanonicalizationProblem) {
    super(MESSAGES[problem]);
    this.name = "CanonicalizationError";
    this.problem = problem;
  }
}

export interface CanonicalizeOptions {
  /**
   * The longest text to produce, in UTF-16 code units. Defaults to
   * {@link MAX_CANONICAL_LENGTH} and cannot be raised above it.
   */
  readonly maxLength?: number;
}

type Frame =
  | { readonly kind: "array"; readonly value: readonly unknown[]; next: number }
  | {
      readonly kind: "object";
      readonly value: object;
      readonly keys: readonly string[];
      next: number;
    };

function limitOf(options: CanonicalizeOptions): number {
  const asked = options.maxLength;
  if (asked === undefined) {
    return MAX_CANONICAL_LENGTH;
  }
  if (!Number.isSafeInteger(asked) || asked < 0) {
    throw new RangeError("maxLength must be a non-negative integer");
  }
  return Math.min(asked, MAX_CANONICAL_LENGTH);
}

/** Whether this is an object as `JSON.parse` makes them, or one without a prototype. */
function isPlainObject(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * The canonical JSON text of a value: one text for every way of writing the
 * same data, and different texts for different data. It follows RFC 8785
 * (JSON Canonicalization Scheme):
 *
 * - object members are sorted by key, comparing UTF-16 code units, at every
 *   depth; arrays keep their order;
 * - no white space;
 * - a number is written as ECMAScript writes it, which is the shortest text
 *   that reads back as the same double (`1.0` and `1e0` are `1`, `1e2` is
 *   `100`, `-0` is `0`);
 * - a string is written with the fewest escapes JSON allows: `\"`, `\\`,
 *   `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` in lower case for the other
 *   control characters. Everything else is written as it is.
 *
 * One difference from the RFC, which refuses a string with a surrogate that
 * has no pair: here it is written as a `\udxxx` escape, so that every value
 * `JSON.parse` can produce has a canonical form and two strings that differ
 * only in such a code unit keep different forms.
 *
 * Only data is accepted: `null`, booleans, finite numbers, strings, arrays
 * and plain objects, read through own enumerable data properties. Keys such
 * as `__proto__`, `constructor` and `toJSON` are members like any other; no
 * accessor and no `toJSON` method is ever called. Anything else throws a
 * {@link CanonicalizationError}, and so does a value that contains itself or
 * whose text would be longer than the limit. The value is never modified.
 *
 * Nesting is not bounded: the value is walked without recursion, so data as
 * deep as a parser can produce does not exhaust the stack.
 */
export function canonicalize(value: unknown, options: CanonicalizeOptions = {}): string {
  const maxLength = limitOf(options);
  /** The pieces of the text, in order, and how long they are together. */
  const pieces: string[] = [];
  let length = 0;
  const emit = (piece: string): void => {
    if (piece.length > maxLength - length) {
      throw new CanonicalizationError("too_long");
    }
    length += piece.length;
    pieces.push(piece);
  };
  const emitString = (raw: string): void => {
    // Written with quotes it is at least two code units longer: checked
    // first, so that a text that cannot fit is never built.
    if (raw.length > maxLength - length) {
      throw new CanonicalizationError("too_long");
    }
    emit(JSON.stringify(raw));
  };

  const stack: Frame[] = [];
  /** The containers being written, to tell one that contains itself. */
  const open = new Set<object>();

  const enter = (item: unknown): void => {
    if (item === null) {
      emit("null");
      return;
    }
    switch (typeof item) {
      case "boolean":
        emit(item ? "true" : "false");
        return;
      case "number":
        if (!Number.isFinite(item)) {
          throw new CanonicalizationError("not_json");
        }
        // The negative zero is written as "0" by String, as the RFC asks.
        emit(String(item));
        return;
      case "string":
        emitString(item);
        return;
      case "object":
        break;
      case "undefined":
      case "bigint":
      case "function":
      case "symbol":
        throw new CanonicalizationError("not_json");
    }
    if (open.has(item)) {
      throw new CanonicalizationError("cycle");
    }
    if (Array.isArray(item)) {
      emit("[");
      stack.push({ kind: "array", value: item as readonly unknown[], next: 0 });
    } else if (isPlainObject(item)) {
      emit("{");
      // Without a comparator, sort compares UTF-16 code units.
      stack.push({ kind: "object", value: item, keys: Object.keys(item).sort(), next: 0 });
    } else {
      throw new CanonicalizationError("not_json");
    }
    open.add(item);
  };

  const close = (frame: Frame): void => {
    emit(frame.kind === "array" ? "]" : "}");
    open.delete(frame.value);
    stack.pop();
  };

  enter(value);
  for (let frame = stack.at(-1); frame !== undefined; frame = stack.at(-1)) {
    const position = frame.next;
    let key: string;
    if (frame.kind === "array") {
      if (position === frame.value.length) {
        close(frame);
        continue;
      }
      key = String(position);
    } else {
      const name = frame.keys[position];
      if (name === undefined) {
        close(frame);
        continue;
      }
      key = name;
    }
    frame.next = position + 1;
    if (position > 0) {
      emit(",");
    }
    if (frame.kind === "object") {
      emitString(key);
      emit(":");
    }
    // A hole in an array and an accessor have no value here, and that is not data.
    enter(Object.getOwnPropertyDescriptor(frame.value, key)?.value);
  }
  return pieces.join("");
}
