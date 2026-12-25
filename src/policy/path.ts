import type { JsonValue } from "./schema.js";

/** Most segments a path may have. A key, an index and a wildcard each count as one. */
export const MAX_PATH_SEGMENTS = 16;
/** Most array elements the wildcards of one path may go through in one resolution. */
export const MAX_WILDCARD_ELEMENTS = 10_000;

/** One step of a path. */
export type Segment =
  | { readonly kind: "key"; readonly key: string }
  | { readonly kind: "index"; readonly index: number }
  | { readonly kind: "wildcard" };

/** The outcome of {@link parsePath}. The message never repeats any part of the path. */
export type ParsedPath =
  | { readonly ok: true; readonly segments: readonly Segment[] }
  | { readonly ok: false; readonly message: string };

/**
 * What a path leads to in the arguments of one call.
 *
 * `values` has one entry per place the path leads to: none when it does not
 * resolve, one for a path without a wildcard, and one per element reached
 * when it has wildcards. `indeterminate` means that a limit was exceeded and
 * that nothing may be concluded from the arguments.
 */
export type Resolution =
  | { readonly kind: "values"; readonly values: readonly JsonValue[] }
  | { readonly kind: "indeterminate" };

const INDETERMINATE: Resolution = Object.freeze({ kind: "indeterminate" });

/** Characters that end an unquoted key or may not be part of one. */
const SPECIAL = new Set([".", "[", "]", '"', "\\"]);
/** Characters an unquoted key may not hold, besides the special ones. */
const NEEDS_QUOTES = /[\p{White_Space}\p{Cc}]/u;
const INDEX = /^(?:0|[1-9][0-9]*)$/;
const NEGATIVE_INDEX = /^-[0-9]+$/;

/** A problem at `offset`, a 0-based index into the path, reported as a 1-based character. */
function problem(what: string, offset: number): ParsedPath {
  return { ok: false, message: `${what} at character ${String(offset + 1)}` };
}

/**
 * Reads the segments of a path such as `sql`, `options.dry_run`,
 * `files[0].path`, `files[*].path` or `headers."x.custom"`.
 *
 * A path is one or more keys separated by dots. Each key may be followed by
 * any number of `[n]` (the element at index `n`, written without sign or
 * leading zeros) and `[*]` (every element). A key that holds a dot, a
 * bracket, a double quote, a backslash, white space or a control character,
 * or that is empty, is written between double quotes, where `\"` stands for
 * a double quote and `\\` for a backslash. Keys are otherwise taken as
 * written: nothing is trimmed, and case and Unicode form are kept.
 *
 * Strict: whatever does not follow this grammar is an error, as is a path
 * with more than {@link MAX_PATH_SEGMENTS} segments. Never throws.
 */
export function parsePath(text: string): ParsedPath {
  if (text === "") {
    return { ok: false, message: "must not be empty" };
  }
  if (text.startsWith("[")) {
    return { ok: false, message: "must start with a key" };
  }
  const segments: Segment[] = [];
  let offset = 0;
  let expectKey = true;
  while (expectKey || offset < text.length) {
    let segment: Segment;
    if (expectKey) {
      const key = text[offset] === '"' ? quotedKey(text, offset) : plainKey(text, offset);
      if (!("key" in key)) {
        return key;
      }
      segment = Object.freeze({ kind: "key", key: key.key });
      offset = key.end;
      expectKey = false;
    } else if (text[offset] === ".") {
      offset += 1;
      expectKey = true;
      continue;
    } else if (text[offset] === "[") {
      const bracket = brackets(text, offset);
      if (!("segment" in bracket)) {
        return bracket;
      }
      segment = bracket.segment;
      offset = bracket.end;
    } else {
      return problem("needs a dot or a bracket", offset);
    }
    if (segments.length === MAX_PATH_SEGMENTS) {
      return { ok: false, message: `must have at most ${String(MAX_PATH_SEGMENTS)} segments` };
    }
    segments.push(segment);
  }
  return { ok: true, segments: Object.freeze(segments) };
}

type Key = { readonly key: string; readonly end: number } | ParsedPath;

/** An unquoted key that starts at `start`. It ends before a dot, a bracket or the end. */
function plainKey(text: string, start: number): Key {
  let end = start;
  while (end < text.length && !SPECIAL.has(text.charAt(end))) {
    end += 1;
  }
  const stop = text[end];
  if (stop === "]" || stop === '"' || stop === "\\") {
    return problem("has a character that is only allowed in a quoted key", end);
  }
  if (end === start) {
    return problem('has an empty key, which is written as ""', start);
  }
  const key = text.slice(start, end);
  const unquotable = NEEDS_QUOTES.exec(key);
  if (unquotable !== null) {
    return problem(
      "has a character that is only allowed in a quoted key",
      start + unquotable.index,
    );
  }
  return { key, end };
}

/** A quoted key whose opening quote is at `start`. */
function quotedKey(text: string, start: number): Key {
  let key = "";
  let offset = start + 1;
  while (offset < text.length) {
    const character = text.charAt(offset);
    if (character === '"') {
      return { key, end: offset + 1 };
    }
    if (character === "\\") {
      const escaped = text[offset + 1];
      if (escaped !== '"' && escaped !== "\\") {
        return problem('has a backslash that is not part of \\" or \\\\', offset);
      }
      key += escaped;
      offset += 2;
    } else {
      key += character;
      offset += 1;
    }
  }
  return problem("has a quoted key that is not closed", start);
}

type Bracket = { readonly segment: Segment; readonly end: number } | ParsedPath;

const WILDCARD: Segment = Object.freeze({ kind: "wildcard" });

/** An index or a wildcard whose opening bracket is at `start`. */
function brackets(text: string, start: number): Bracket {
  const close = text.indexOf("]", start);
  if (close === -1) {
    return problem("has a bracket that is not closed", start);
  }
  const inside = text.slice(start + 1, close);
  const end = close + 1;
  if (inside === "*") {
    return { segment: WILDCARD, end };
  }
  if (NEGATIVE_INDEX.test(inside)) {
    return problem("has a negative index", start);
  }
  if (!INDEX.test(inside)) {
    return problem("has brackets around something that is not an index or *", start);
  }
  const index = Number(inside);
  if (!Number.isSafeInteger(index)) {
    return problem("has an index that is too large", start);
  }
  return { segment: Object.freeze({ kind: "index", index }), end };
}

/**
 * The value of an own data property, or `undefined` when there is none.
 * Nothing is read from a prototype and no accessor is ever called, so
 * `__proto__`, `constructor` and `toString` are keys like any other.
 */
function ownValue(holder: object, key: string): JsonValue | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(holder, key);
  return descriptor === undefined ? undefined : (descriptor.value as JsonValue | undefined);
}

/**
 * Follows a parsed path through the arguments of a call.
 *
 * A key leads on only from an object that is not an array and has that key
 * as an own property; an index only from an array that has that element; a
 * wildcard only from an array, to each of its elements. Anything else, such
 * as `null` in the middle of the path, leads nowhere, and so does a root
 * that is `undefined` (a call without arguments). A `null` at the end of
 * the path is a value like any other.
 *
 * The result is {@link Resolution | indeterminate} when the wildcards of
 * the path would go through more than {@link MAX_WILDCARD_ELEMENTS}
 * elements in all, or when the path has more than {@link MAX_PATH_SEGMENTS}
 * segments (which {@link parsePath} never produces).
 *
 * Pure: never throws, never changes `root`, and never runs code held by it.
 */
export function resolvePath(segments: readonly Segment[], root: JsonValue | undefined): Resolution {
  if (segments.length > MAX_PATH_SEGMENTS) {
    return INDETERMINATE;
  }
  let reached: JsonValue[] = root === undefined ? [] : [root];
  let visited = 0;
  for (const segment of segments) {
    const next: JsonValue[] = [];
    for (const value of reached) {
      if (typeof value !== "object" || value === null) {
        continue;
      }
      if (segment.kind === "key") {
        if (!Array.isArray(value)) {
          const found = ownValue(value, segment.key);
          if (found !== undefined) {
            next.push(found);
          }
        }
        continue;
      }
      if (!Array.isArray(value)) {
        continue;
      }
      if (segment.kind === "index") {
        const found = ownValue(value, String(segment.index));
        if (found !== undefined) {
          next.push(found);
        }
        continue;
      }
      if (value.length > MAX_WILDCARD_ELEMENTS - visited) {
        return INDETERMINATE;
      }
      visited += value.length;
      for (let index = 0; index < value.length; index += 1) {
        const found = ownValue(value, String(index));
        if (found !== undefined) {
          next.push(found);
        }
      }
    }
    reached = next;
  }
  return { kind: "values", values: reached };
}
