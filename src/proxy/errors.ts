import type { RequestId } from "../jsonrpc/index.js";

/**
 * A JSON-RPC error the gateway itself answers with. Both the code and the
 * text are fixed: nothing received from the client or from the upstream is
 * ever copied into an error, and there is never a `data` member.
 */
export interface GatewayError {
  readonly code: number;
  readonly message: string;
}

/** A line from the client was not valid UTF-8 or not valid JSON. */
export const PARSE_ERROR: GatewayError = { code: -32700, message: "Parse error" };
/** A message from the client was not a JSON-RPC message, was a batch, or reused a pending id. */
export const INVALID_REQUEST: GatewayError = { code: -32600, message: "Invalid Request" };
/** The method name is a disguised spelling of `tools/call`. */
export const METHOD_NOT_FOUND: GatewayError = { code: -32601, message: "Method not found" };
/** The parameters of a `tools/call` request are not those of a tool call. */
export const INVALID_PARAMS: GatewayError = { code: -32602, message: "Invalid params" };
/** A forwarded `tools/call` was still unanswered when the upstream ended. */
export const UPSTREAM_EXITED: GatewayError = { code: -32603, message: "upstream exited" };
/** Too many requests are already waiting for the upstream. */
export const TOO_MANY_PENDING: GatewayError = {
  code: -32603,
  message: "too many pending requests",
};
/** The request could not be handed to the upstream. */
export const NOT_FORWARDED: GatewayError = {
  code: -32603,
  message: "request could not be forwarded",
};

/** The error response for `id`, or for no request in particular when `id` is `null`. */
export function errorResponse(
  id: RequestId | null,
  error: GatewayError,
): { jsonrpc: "2.0"; id: RequestId | null; error: GatewayError } {
  return { jsonrpc: "2.0", id, error: { code: error.code, message: error.message } };
}
