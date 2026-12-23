/** A JSON-RPC request id: a string or an integer. */
export type RequestId = string | number;

/**
 * A request id in a form that can key a `Map` without mixing types: the
 * number `1` and the string `"1"` are different ids and get different keys.
 */
export type RequestIdKey = `n:${string}` | `s:${string}`;

/**
 * Whether a parsed JSON value is usable as a request id.
 *
 * Strings of any content are accepted, including the empty string. Numbers
 * must be integers that a double holds exactly: a fraction is not an id, and
 * beyond the safe range two different ids on the wire would parse to the same
 * number and could no longer be told apart.
 */
export function isRequestId(value: unknown): value is RequestId {
  return typeof value === "string" || (typeof value === "number" && Number.isSafeInteger(value));
}

/** The map key for a request id. Distinct ids always get distinct keys. */
export function requestIdKey(id: RequestId): RequestIdKey {
  // `-0` is written as `0` on the wire, so both name the same id.
  return typeof id === "number" ? `n:${String(id === 0 ? 0 : id)}` : `s:${id}`;
}
