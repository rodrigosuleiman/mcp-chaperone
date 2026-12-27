import type { JsonObject } from "./classify.js";
import { isLookalikeKey } from "./tools-call.js";

/** The members that decide what a JSON-RPC message is and what it asks for. */
export const ENVELOPE_KEYS: readonly string[] = ["jsonrpc", "id", "method", "params"];

/** The members of which a message may hold only one: those that decide what the message is. */
export const UNREPEATABLE_ENVELOPE_KEYS: readonly string[] = ["jsonrpc", "id", "method"];

/**
 * Why two readers could take a message for two different things.
 *
 * - `repeated_key`: `jsonrpc`, `id` or `method` is written more than once at
 *   the top of the message. One JSON parser keeps the first value, another
 *   the last.
 * - `lookalike_key`: a member at the top of the message reads like `jsonrpc`,
 *   `id`, `method` or `params` without being it (`Method`, `PARAMS`, `id`
 *   with a zero-width space). A parser that matches names loosely reads it as
 *   the real one.
 */
export type EnvelopeProblem = "repeated_key" | "lookalike_key";

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const COMMA = 0x2c;
const OPEN_BRACE = 0x7b;
const CLOSE_BRACE = 0x7d;
const OPEN_BRACKET = 0x5b;
const CLOSE_BRACKET = 0x5d;

/**
 * Longest key that is decoded, in bytes with its quotes. The longest
 * spelling of an envelope key writes each of the seven letters of `jsonrpc`
 * as a six-byte escape; a longer key cannot be one, and is skipped unread.
 */
const MAX_DECODED_KEY_BYTES = 2 + 6 * 7;

/**
 * Tells whether the line writes one of `names` more than once as a key of
 * its top-level object. `JSON.parse` keeps the last value of a repeated key
 * and says nothing, so this reads the bytes.
 *
 * `raw` must be a line that parsed as JSON; only an object at the top has keys
 * to look at. One pass over the bytes, nothing kept but the names seen. A key
 * is compared after decoding, so `"\u006dethod"` counts as `method`.
 */
export function repeatsTopLevelKey(raw: Uint8Array, names: readonly string[]): boolean {
  const seen = new Set<string>();
  let depth = 0;
  let topIsObject = false;
  let keyExpected = false;
  let index = 0;
  while (index < raw.length) {
    const byte = raw[index];
    if (byte === QUOTE) {
      let end = index + 1;
      // No byte of a multi-byte character is a quote or a backslash.
      while (end < raw.length && raw[end] !== QUOTE) {
        end += raw[end] === BACKSLASH ? 2 : 1;
      }
      if (depth === 1 && keyExpected) {
        keyExpected = false;
        if (end - index + 1 <= MAX_DECODED_KEY_BYTES) {
          const key = decodeKey(raw.subarray(index, end + 1));
          if (key === undefined) {
            // Cannot happen in a line that parsed. Whatever it is, it is not trusted.
            return true;
          }
          if (names.includes(key)) {
            if (seen.has(key)) {
              return true;
            }
            seen.add(key);
          }
        }
      }
      index = end + 1;
      continue;
    }
    if (byte === OPEN_BRACE || byte === OPEN_BRACKET) {
      depth += 1;
      if (depth === 1) {
        topIsObject = byte === OPEN_BRACE;
        keyExpected = topIsObject;
      }
    } else if (byte === CLOSE_BRACE || byte === CLOSE_BRACKET) {
      depth -= 1;
    } else if (byte === COMMA && depth === 1) {
      keyExpected = topIsObject;
    }
    index += 1;
  }
  return false;
}

function decodeKey(quoted: Uint8Array): string | undefined {
  try {
    // The bytes run from one quote to the next: they are a JSON string or they are not JSON.
    return JSON.parse(Buffer.from(quoted).toString("utf8")) as string;
  } catch {
    return undefined;
  }
}

/**
 * What is wrong with the envelope of a message, if anything: see
 * {@link EnvelopeProblem}. `raw` is the line `message` was parsed from.
 *
 * A message with such an envelope must not be relayed: the gateway decides
 * what a message is from the last value of an exact key, and a server that
 * reads the line differently could take a message the gateway relayed as
 * harmless for a `tools/call`.
 */
export function envelopeProblem(raw: Uint8Array, message: JsonObject): EnvelopeProblem | undefined {
  if (Object.keys(message).some((key) => isLookalikeKey(key, ENVELOPE_KEYS))) {
    return "lookalike_key";
  }
  return repeatsTopLevelKey(raw, UNREPEATABLE_ENVELOPE_KEYS) ? "repeated_key" : undefined;
}
