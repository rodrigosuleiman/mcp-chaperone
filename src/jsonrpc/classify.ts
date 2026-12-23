import { isRequestId } from "./id.js";
import type { RequestId } from "./id.js";
import { matchToolsCall } from "./tools-call.js";
import type { ToolsCallMatch } from "./tools-call.js";

/** A parsed JSON object. Property values are not validated. */
export type JsonObject = Readonly<Record<string, unknown>>;

/** Why a value is not a JSON-RPC message. Reasons never carry message content, so they are safe to log. */
export type InvalidReason =
  /** The root is a string, number, boolean or `null`. */
  | "not_an_object"
  /** `jsonrpc` is missing or is not the string `"2.0"`. */
  | "invalid_version"
  /** More than one of `method`, `result` and `error` is present. */
  | "ambiguous"
  /** None of `method`, `result` and `error` is present. */
  | "no_method_or_outcome"
  /** `method` is not a string. */
  | "invalid_method"
  /** `id` is present but is not a string or an integer, or is required and missing. */
  | "invalid_id"
  /** `error` is not an object. */
  | "invalid_error";

/** The class of a parsed line. */
export type Classification =
  /** `method` and `id`: the sender expects a response. */
  | {
      readonly kind: "request";
      readonly id: RequestId;
      readonly method: string;
      readonly toolsCall: ToolsCallMatch;
      readonly message: JsonObject;
    }
  /** `method` without `id`: no response is expected. */
  | {
      readonly kind: "notification";
      readonly method: string;
      readonly toolsCall: ToolsCallMatch;
      readonly message: JsonObject;
    }
  /**
   * `result` or `error`. A result always has an id. An error has `id: null`
   * here when the message has no id or a `null` one, which is how a peer
   * reports a failure it could not tie to a request; such a response cannot
   * be matched to anything.
   */
  | {
      readonly kind: "response";
      readonly id: RequestId | null;
      readonly outcome: "result" | "error";
      readonly message: JsonObject;
    }
  /** An array at the root. Batches are not part of the protocol and are never unpacked. */
  | { readonly kind: "batch"; readonly length: number }
  | { readonly kind: "invalid"; readonly reason: InvalidReason };

function invalid(reason: InvalidReason): Classification {
  return { kind: "invalid", reason };
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Classifies a parsed JSON value as a JSON-RPC request, notification,
 * response, batch or invalid message.
 *
 * Only the envelope is checked: `jsonrpc`, `id`, `method` and which of
 * `result` and `error` is present. `params` and the content of `result` are
 * left to the layer that interprets the method. Only own properties count, so
 * a key such as `__proto__` in the input is plain data.
 *
 * The function is pure, never throws, and does not modify or copy its input:
 * `message` in the result is the value that was passed in.
 */
export function classify(value: unknown): Classification {
  if (Array.isArray(value)) {
    return { kind: "batch", length: value.length };
  }
  if (!isObject(value)) {
    return invalid("not_an_object");
  }
  if (!Object.hasOwn(value, "jsonrpc") || value["jsonrpc"] !== "2.0") {
    return invalid("invalid_version");
  }

  const hasMethod = Object.hasOwn(value, "method");
  const hasResult = Object.hasOwn(value, "result");
  const hasError = Object.hasOwn(value, "error");
  const present = Number(hasMethod) + Number(hasResult) + Number(hasError);
  if (present > 1) {
    return invalid("ambiguous");
  }
  if (present === 0) {
    return invalid("no_method_or_outcome");
  }

  const hasId = Object.hasOwn(value, "id");
  const id: unknown = hasId ? value["id"] : undefined;

  if (hasMethod) {
    const method = value["method"];
    if (typeof method !== "string") {
      return invalid("invalid_method");
    }
    const toolsCall = matchToolsCall(method);
    if (!hasId) {
      return { kind: "notification", method, toolsCall, message: value };
    }
    if (!isRequestId(id)) {
      return invalid("invalid_id");
    }
    return { kind: "request", id, method, toolsCall, message: value };
  }

  if (hasResult) {
    if (!isRequestId(id)) {
      return invalid("invalid_id");
    }
    return { kind: "response", id, outcome: "result", message: value };
  }

  if (!isObject(value["error"])) {
    return invalid("invalid_error");
  }
  if (!hasId || id === null) {
    return { kind: "response", id: null, outcome: "error", message: value };
  }
  if (!isRequestId(id)) {
    return invalid("invalid_id");
  }
  return { kind: "response", id, outcome: "error", message: value };
}
