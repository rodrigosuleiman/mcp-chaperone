import type { RE2JS } from "re2js";

import type { JsonValue } from "../policy/schema.js";

import { applyValueRule, compileKeyPatterns, compileValueRules, REDACTED } from "./patterns.js";
import type { RedactorProblem, ValueRule } from "./patterns.js";

/** What is recorded when nothing of the arguments can be kept within the limit. */
const NOTHING_KEPT = '{"_truncated":true}';

/**
 * The smallest `maxArgBytes` a redactor takes: the size of
 * `{"_truncated":true}`, which is what is recorded when nothing else fits.
 */
export const MIN_MAX_ARG_BYTES = NOTHING_KEPT.length;

/**
 * How deep the recorded arguments may nest. An array or object below this
 * depth is replaced by {@link DEPTH_MARKER}, so that what comes out can
 * always be written and shown by code that recurses.
 */
export const MAX_REDACTED_DEPTH = 128;

/** What is written in place of an array or object nested too deep to record. */
export const DEPTH_MARKER = "[TRUNCATED]";

/**
 * Longest key whose name is matched against the key patterns, in UTF-16
 * code units. The value under a longer key is redacted without looking.
 */
export const MAX_MATCHED_KEY_LENGTH = 1024;

/**
 * Most combining marks in a row that a key is normalized with. Unicode
 * normalization reorders such a run in time that grows with the square of
 * its length, and keys are chosen by the model. The value under a key with
 * a longer run is redacted without looking.
 */
export const MAX_KEY_COMBINING_SEQUENCE = 30;

const LONG_COMBINING_SEQUENCE = new RegExp(
  `[\\p{M}\\uFF9E\\uFF9F]{${String(MAX_KEY_COMBINING_SEQUENCE + 1)}}`,
  "u",
);

/** Characters that do not show: zero-width spaces and joiners, soft hyphens, direction marks. */
const INVISIBLE = /\p{Cf}/gu;

export interface RedactorOptions {
  /**
   * The most bytes the redacted arguments may take as JSON text in UTF-8.
   * At least {@link MIN_MAX_ARG_BYTES}.
   */
  readonly maxArgBytes: number;
  /**
   * Patterns for the names of keys whose values must not be recorded, on
   * top of the built-in ones. Each is searched for anywhere in the name,
   * ignoring case.
   */
  readonly redactKeys?: readonly string[];
  /**
   * What is looked for inside strings: `default` for the built-in patterns
   * (JSON Web Tokens, `Bearer` tokens, AWS access key ids, PEM private keys,
   * passwords in URLs), `off` for nothing, or a list of patterns that
   * replaces the built-in ones.
   */
  readonly redactValues?: "default" | "off" | readonly string[];
}

/** Arguments made safe to record, to store and to show. */
export interface Redaction {
  /** JSON data that shares nothing with what was given. Frozen at every depth. */
  readonly value: JsonValue;
  /** Whether something was left out to keep `value` within the limits. */
  readonly truncated: boolean;
}

export interface Redactor {
  /**
   * A copy of `value` with what must not be recorded taken out:
   *
   * 1. Under a key whose name matches a key pattern, at any depth, the whole
   *    value becomes `"[REDACTED]"`, whatever it is.
   * 2. Inside every other string, each part that matches a value pattern
   *    becomes `[REDACTED]`.
   * 3. When the result is longer than `maxArgBytes` as JSON text in UTF-8,
   *    its longest strings become `"[TRUNCATED n bytes]"`, one at a time,
   *    until it fits. When that is not enough, the result is
   *    `{"_truncated": true}`.
   *
   * It never modifies `value`. Anything that is not JSON data (`undefined`,
   * a non-finite number, a class instance, an accessor, a value that
   * contains itself) is recorded as `"[REDACTED]"`. It never throws for
   * anything a JSON parser produces; the one thing it lets through is what
   * a trap of the value itself throws (a proxy), and whoever calls it must
   * then record nothing and refuse the call.
   */
  readonly redact: (value: unknown) => Redaction;
}

export type RedactorCreation =
  | { readonly ok: true; readonly redactor: Redactor }
  | { readonly ok: false; readonly problems: readonly RedactorProblem[] };

/** Where a recorded string is, and how many bytes it takes as JSON text. */
interface Slot {
  readonly holder: JsonValue[] | Record<string, JsonValue>;
  readonly key: number | string;
  readonly encoded: number;
}

interface Frame {
  readonly source: object;
  readonly target: JsonValue[] | Record<string, JsonValue>;
  /** The keys of an object, in its own order; `undefined` for an array. */
  readonly keys: readonly string[] | undefined;
  next: number;
}

/** Thrown inside one call when what cannot be shortened is already over the limit. */
const OVER_LIMIT = Symbol("over the limit");

function utf8Length(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

/** How many bytes a string takes as JSON text: quotes and escapes included. */
function encodedLength(text: string): number {
  return utf8Length(JSON.stringify(text));
}

function truncationMarker(text: string): string {
  return `[TRUNCATED ${String(utf8Length(text))} bytes]`;
}

/** The fewest bytes a string can take once it is recorded: those of the shortest marker. */
const SHORTEST_MARKER_ENCODED = '"[TRUNCATED 0 bytes]"'.length;

function put(
  holder: JsonValue[] | Record<string, JsonValue>,
  key: number | string,
  value: JsonValue,
): void {
  // Defined, never assigned: a key named `__proto__` is a member like any other.
  Object.defineProperty(holder, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function isPlainObject(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function deepFreeze(root: JsonValue): void {
  const pending: JsonValue[] = [root];
  for (let item = pending.pop(); item !== undefined; item = pending.pop()) {
    if (typeof item === "object" && item !== null) {
      Object.freeze(item);
      // One at a time: a long list spread into one call would exhaust the stack.
      for (const member of Object.values<JsonValue>(item)) {
        pending.push(member);
      }
    }
  }
}

class PatternRedactor implements Redactor {
  readonly #maxArgBytes: number;
  readonly #keyPatterns: readonly RE2JS[];
  readonly #valueRules: readonly ValueRule[];

  constructor(
    maxArgBytes: number,
    keyPatterns: readonly RE2JS[],
    valueRules: readonly ValueRule[],
  ) {
    this.#maxArgBytes = maxArgBytes;
    this.#keyPatterns = keyPatterns;
    this.#valueRules = valueRules;
  }

  readonly redact = (value: unknown): Redaction => {
    let result: Redaction;
    try {
      result = this.#redact(value);
    } catch (error) {
      if (error !== OVER_LIMIT) {
        // Only a value with traps of its own (a proxy) can get here.
        throw error;
      }
      result = { value: { _truncated: true }, truncated: true };
    }
    deepFreeze(result.value);
    return Object.freeze(result);
  };

  #isSensitive(key: string): boolean {
    if (key.length > MAX_MATCHED_KEY_LENGTH || LONG_COMBINING_SEQUENCE.test(key)) {
      return true;
    }
    // As a reader sees it: `ｐassword` and `pass<zero-width space>word` are `password`.
    const folded = key.normalize("NFKC").replace(INVISIBLE, "");
    return this.#keyPatterns.some(
      (pattern) => pattern.test(key) || (folded !== key && pattern.test(folded)),
    );
  }

  #redact(value: unknown): Redaction {
    const limit = this.#maxArgBytes;
    /** The result is the only element of this list. */
    const top: JsonValue[] = [];
    const stack: Frame[] = [];
    /** The containers being copied, to tell one that contains itself. */
    const open = new Set<object>();
    const slots: Slot[] = [];
    let truncated = false;
    /** Bytes of the result as JSON text. */
    let size = 0;
    /** Bytes that no truncation can take away. */
    let fixed = 0;

    const count = (bytes: number, shortenable = bytes): void => {
      size += bytes;
      fixed += shortenable;
      if (fixed > limit) {
        // Whatever comes next, nothing of this can be kept.
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw OVER_LIMIT;
      }
    };

    const putString = (
      holder: JsonValue[] | Record<string, JsonValue>,
      key: number | string,
      text: string,
    ): void => {
      const encoded = encodedLength(text);
      count(encoded, Math.min(encoded, SHORTEST_MARKER_ENCODED));
      put(holder, key, text);
      if (encoded > SHORTEST_MARKER_ENCODED) {
        slots.push({ holder, key, encoded });
      }
    };

    const redactString = (text: string): string => {
      if (text.length > limit) {
        // It cannot be kept whatever is found in it, so it is not searched.
        truncated = true;
        return truncationMarker(text);
      }
      let result = text;
      for (const rule of this.#valueRules) {
        result = applyValueRule(result, rule);
      }
      return result;
    };

    const enter = (
      holder: JsonValue[] | Record<string, JsonValue>,
      key: number | string,
      item: unknown,
    ): void => {
      if (typeof item === "string") {
        putString(holder, key, redactString(item));
        return;
      }
      if (item === null || typeof item === "boolean") {
        count(String(item).length);
        put(holder, key, item);
        return;
      }
      if (typeof item === "number" && Number.isFinite(item)) {
        count(JSON.stringify(item).length);
        // JSON text has no negative zero: what is recorded is what would be read back.
        put(holder, key, item === 0 ? 0 : item);
        return;
      }
      if (typeof item !== "object" || open.has(item)) {
        putString(holder, key, REDACTED);
        return;
      }
      const isArray = Array.isArray(item);
      if (!isArray && !isPlainObject(item)) {
        putString(holder, key, REDACTED);
        return;
      }
      if (stack.length >= MAX_REDACTED_DEPTH) {
        truncated = true;
        putString(holder, key, DEPTH_MARKER);
        return;
      }
      count(2);
      const target: JsonValue[] | Record<string, JsonValue> = isArray ? [] : {};
      put(holder, key, target);
      open.add(item);
      stack.push({ source: item, target, keys: isArray ? undefined : Object.keys(item), next: 0 });
    };

    enter(top, 0, value);
    for (let frame = stack.at(-1); frame !== undefined; frame = stack.at(-1)) {
      const position = frame.next;
      let key: number | string | undefined;
      if (frame.keys === undefined) {
        key = position < (frame.source as unknown[]).length ? position : undefined;
      } else {
        key = frame.keys[position];
      }
      if (key === undefined) {
        open.delete(frame.source);
        stack.pop();
        continue;
      }
      frame.next = position + 1;
      if (position > 0) {
        count(1);
      }
      if (typeof key === "string") {
        count(encodedLength(key) + 1);
        if (this.#isSensitive(key)) {
          putString(frame.target, key, REDACTED);
          continue;
        }
      }
      // A hole in an array and an accessor have no value here, and that is not data.
      enter(frame.target, key, Object.getOwnPropertyDescriptor(frame.source, key)?.value);
    }

    if (size > limit) {
      truncated = true;
      // The longest first; among equals, the first one met.
      slots.sort((a, b) => b.encoded - a.encoded);
      for (const slot of slots) {
        const marker = truncationMarker(
          (slot.holder as Record<number | string, JsonValue>)[slot.key] as string,
        );
        const gain = slot.encoded - encodedLength(marker);
        if (gain <= 0) {
          continue;
        }
        put(slot.holder, slot.key, marker);
        size -= gain;
        if (size <= limit) {
          break;
        }
      }
      if (size > limit) {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw OVER_LIMIT;
      }
    }
    return { value: top[0] as JsonValue, truncated };
  }
}

/**
 * Makes a redactor. The patterns are compiled once, here, for an engine
 * that matches in time linear in the length of the text: the keys and the
 * strings they are matched against are chosen by the model.
 *
 * Fails, saying what is wrong with which option, when `maxArgBytes` is not
 * an integer of at least {@link MIN_MAX_ARG_BYTES}, when a list has too many
 * patterns, or when a pattern is too long, is not valid, uses lookaround or
 * a backreference, is too complex, or matches the empty text.
 */
export function createRedactor(options: RedactorOptions): RedactorCreation {
  const problems: RedactorProblem[] = [];
  if (!Number.isSafeInteger(options.maxArgBytes) || options.maxArgBytes < MIN_MAX_ARG_BYTES) {
    problems.push({
      option: "maxArgBytes",
      message: `must be an integer of at least ${String(MIN_MAX_ARG_BYTES)}`,
    });
  }
  const keyPatterns = compileKeyPatterns(options.redactKeys ?? [], problems);
  const valueRules = compileValueRules(options.redactValues ?? "default", problems);
  if (problems.length > 0) {
    return {
      ok: false,
      problems: Object.freeze(problems.map((problem) => Object.freeze(problem))),
    };
  }
  return {
    ok: true,
    redactor: Object.freeze(new PatternRedactor(options.maxArgBytes, keyPatterns, valueRules)),
  };
}
