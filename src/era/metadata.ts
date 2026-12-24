import type { JsonObject } from "../jsonrpc/index.js";

/** Key in a request's `params._meta` that carries the protocol revision of a modern request. */
export const PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion";
/** Key in a request's `params._meta` that carries the client's name and version in a modern request. */
export const CLIENT_INFO_META_KEY = "io.modelcontextprotocol/clientInfo";
/** Key in a request's `params._meta` that carries the W3C trace context of the caller. */
export const TRACEPARENT_META_KEY = "traceparent";

/**
 * Longest client name, client version or protocol version that is kept, in
 * UTF-16 code units. Longer values are cut, so that what a client or a server
 * says about itself cannot make the gateway's state or its records grow.
 */
export const MAX_METADATA_LENGTH = 256;

/**
 * What a client says about itself. Both fields are self-declared and
 * unauthenticated: they describe the client, they do not identify it.
 */
export interface ClientInfo {
  readonly name?: string;
  readonly version?: string;
}

/** What one request says about its sender, as far as it could be read. */
export interface RequestMetadata {
  /** The protocol revision named in the request's metadata. Its presence makes the request a modern one. */
  readonly protocolVersion: string | undefined;
  /** The client description found in the request's metadata. */
  readonly clientInfo: ClientInfo | undefined;
  /** The trace id of a well-formed `traceparent`: 32 lower-case hexadecimal digits. */
  readonly traceId: string | undefined;
}

const NO_METADATA: RequestMetadata = {
  protocolVersion: undefined,
  clientInfo: undefined,
  traceId: undefined,
};

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The value of an own property, or `undefined`. Inherited properties never count. */
function own(object: JsonObject, key: string): unknown {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

/**
 * A non-empty string cut to {@link MAX_METADATA_LENGTH}, or `undefined` for
 * anything else. A surrogate left without its pair, in the input or by the
 * cut, becomes U+FFFD, so that the result is always valid Unicode text.
 */
export function boundedText(value: unknown): string | undefined {
  if (typeof value !== "string" || value === "") {
    return undefined;
  }
  return value.slice(0, MAX_METADATA_LENGTH).toWellFormed();
}

/**
 * Reads a `clientInfo` object. A field that is not a non-empty string is
 * ignored, and so is everything that is not `name` or `version`. Returns
 * `undefined` when nothing usable is left.
 */
export function readClientInfo(value: unknown): ClientInfo | undefined {
  if (!isObject(value)) {
    return undefined;
  }
  const name = boundedText(own(value, "name"));
  const version = boundedText(own(value, "version"));
  if (name === undefined && version === undefined) {
    return undefined;
  }
  return {
    ...(name === undefined ? {} : { name }),
    ...(version === undefined ? {} : { version }),
  };
}

const HEX = /^[0-9a-f]+$/;
const ALL_ZEROS = /^0+$/;
/** Length of `version-traceid-parentid-flags`: 2 + 1 + 32 + 1 + 16 + 1 + 2. */
const TRACEPARENT_LENGTH = 55;
/** A header longer than this is not looked at. Future versions may append fields, but not without end. */
const MAX_TRACEPARENT_LENGTH = 512;

/**
 * The trace id of a W3C `traceparent` value, or `undefined` when the value is
 * not well formed.
 *
 * Accepted: `version-traceid-parentid-flags`, all lower-case hexadecimal, with
 * a version other than `ff` and with a trace id and a parent id that are not
 * all zeros. Version `00` has exactly these four fields; a later version may
 * be followed by `-` and further fields, which are ignored.
 */
export function parseTraceparent(value: unknown): string | undefined {
  if (
    typeof value !== "string" ||
    value.length < TRACEPARENT_LENGTH ||
    value.length > MAX_TRACEPARENT_LENGTH
  ) {
    return undefined;
  }
  const version = value.slice(0, 2);
  const traceId = value.slice(3, 35);
  const parentId = value.slice(36, 52);
  const flags = value.slice(53, 55);
  if (value[2] !== "-" || value[35] !== "-" || value[52] !== "-") {
    return undefined;
  }
  if (!HEX.test(version) || !HEX.test(traceId) || !HEX.test(parentId) || !HEX.test(flags)) {
    return undefined;
  }
  if (version === "ff" || ALL_ZEROS.test(traceId) || ALL_ZEROS.test(parentId)) {
    return undefined;
  }
  if (
    value.length > TRACEPARENT_LENGTH &&
    (version === "00" || value[TRACEPARENT_LENGTH] !== "-")
  ) {
    return undefined;
  }
  return traceId;
}

/**
 * Reads what a request says about its sender from `params._meta`.
 *
 * It never throws and never fails: `params` or `_meta` that is missing or is
 * not an object, and any field of the wrong type, simply yields nothing for
 * that field. Only own properties are read.
 */
export function readRequestMetadata(message: JsonObject): RequestMetadata {
  const params = own(message, "params");
  if (!isObject(params)) {
    return NO_METADATA;
  }
  const meta = own(params, "_meta");
  if (!isObject(meta)) {
    return NO_METADATA;
  }
  return {
    protocolVersion: boundedText(own(meta, PROTOCOL_VERSION_META_KEY)),
    clientInfo: readClientInfo(own(meta, CLIENT_INFO_META_KEY)),
    traceId: parseTraceparent(own(meta, TRACEPARENT_META_KEY)),
  };
}

/** The `clientInfo` of an `initialize` request, read from `params.clientInfo`. */
export function readInitializeClientInfo(message: JsonObject): ClientInfo | undefined {
  const params = own(message, "params");
  return isObject(params) ? readClientInfo(own(params, "clientInfo")) : undefined;
}

/** The protocol revision a server chose, read from the `result` of its answer to `initialize`. */
export function readNegotiatedVersion(response: JsonObject): string | undefined {
  const result = own(response, "result");
  return isObject(result) ? boundedText(own(result, "protocolVersion")) : undefined;
}
