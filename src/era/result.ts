import type { RequestId } from "../jsonrpc/index.js";
import type { Era } from "./tracker.js";

/** A text content block of a tool result. */
export interface TextContent {
  readonly type: "text";
  readonly text: string;
}

/**
 * A tool result that reports a failure, in the shape of the request's era.
 * Legacy results have no `resultType`; modern ones must have it.
 */
export interface ToolErrorResult {
  readonly content: readonly [TextContent];
  readonly isError: true;
  readonly resultType?: "complete";
}

/** A JSON-RPC response carrying a {@link ToolErrorResult}. */
export interface ToolErrorResponse {
  readonly jsonrpc: "2.0";
  readonly id: RequestId;
  readonly result: ToolErrorResult;
}

/**
 * Builds the result of a tool call that the gateway answers itself: one text
 * block and `isError: true`, so that the model reads the explanation as the
 * outcome of the call. For a modern request the result also says
 * `resultType: "complete"`; for a legacy one the field is left out, because
 * it does not exist in that era.
 *
 * `text` is used as given. The caller is responsible for passing fixed
 * wording, never anything received from the client or from the upstream.
 */
export function toolErrorResult(era: Era, text: string): ToolErrorResult {
  const content: readonly [TextContent] = [{ type: "text", text }];
  return era === "modern"
    ? { content, isError: true, resultType: "complete" }
    : { content, isError: true };
}

/** The complete response to request `id` carrying {@link toolErrorResult}. */
export function toolErrorResponse(id: RequestId, era: Era, text: string): ToolErrorResponse {
  return { jsonrpc: "2.0", id, result: toolErrorResult(era, text) };
}
