import { MAX_AUDIT_JSON_DEPTH, StoreError } from "./types.js";
import type { JsonValue } from "./types.js";

/**
 * PostgreSQL cannot hold every string a client can send: `text` and `jsonb`
 * refuse the NUL character, and a UTF-16 surrogate without its pair has no
 * UTF-8 encoding. A string with either is written as this marker followed by
 * the string as JSON text, in which both are `\u` escapes, and is turned back
 * when it is read. So is a string that happens to start with the marker, so
 * that what is read back is always what was written. Every other string is
 * stored as it is.
 */
export const ESCAPED_MARKER = "[ESCAPED]";

function needsEscaping(text: string): boolean {
  return text.includes("\0") || !text.isWellFormed() || text.startsWith(ESCAPED_MARKER);
}

/** The form of a string that PostgreSQL can hold. */
export function escapeText(text: string): string {
  return needsEscaping(text) ? ESCAPED_MARKER + JSON.stringify(text) : text;
}

/**
 * The string that {@link escapeText} was given. Throws a {@link StoreError}
 * (`corrupt`) for a marker that is not followed by one JSON string, which
 * this store never writes.
 */
export function unescapeText(stored: string): string {
  if (!stored.startsWith(ESCAPED_MARKER)) {
    return stored;
  }
  let value: unknown;
  try {
    value = JSON.parse(stored.slice(ESCAPED_MARKER.length));
  } catch {
    throw new StoreError("corrupt");
  }
  if (typeof value !== "string") {
    throw new StoreError("corrupt");
  }
  return value;
}

/**
 * Whether a JSON text may hold a string or a key that has to be escaped. It
 * errs on the side of yes: the text is then walked, which changes nothing
 * that does not need it.
 */
export function mayNeedEscaping(jsonText: string): boolean {
  return /\\u0000|\\u[dD][89a-fA-F]|\[ESCAPED\]/.test(jsonText);
}

function mapStrings(value: JsonValue, map: (text: string) => string, depth: number): JsonValue {
  if (typeof value === "string") {
    return map(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (depth >= MAX_AUDIT_JSON_DEPTH) {
    // Nothing this store writes nests deeper.
    throw new StoreError("corrupt");
  }
  if (Array.isArray(value)) {
    return (value as readonly JsonValue[]).map((item) => mapStrings(item, map, depth + 1));
  }
  // `fromEntries` defines own properties: a key named `__proto__` is a key like any other.
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [map(key), mapStrings(item, map, depth + 1)]),
  );
}

/** The JSON text to hand to PostgreSQL for a canonical JSON text. */
export function escapeJsonText(jsonText: string): string {
  if (!mayNeedEscaping(jsonText)) {
    return jsonText;
  }
  return JSON.stringify(mapStrings(JSON.parse(jsonText) as JsonValue, escapeText, 0));
}

/**
 * The JSON value that was written, from the text PostgreSQL gives back.
 * Throws a {@link StoreError} (`corrupt`) for text that is not JSON or holds
 * a marker this store did not write.
 */
export function unescapeJsonText(stored: string): JsonValue {
  let value: JsonValue;
  try {
    value = JSON.parse(stored) as JsonValue;
  } catch {
    throw new StoreError("corrupt");
  }
  return stored.includes(ESCAPED_MARKER) ? mapStrings(value, unescapeText, 0) : value;
}
