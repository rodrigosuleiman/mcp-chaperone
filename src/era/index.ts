export {
  boundedText,
  CLIENT_INFO_META_KEY,
  MAX_METADATA_LENGTH,
  parseTraceparent,
  PROTOCOL_VERSION_META_KEY,
  readClientInfo,
  readInitializeClientInfo,
  readNegotiatedVersion,
  readRequestMetadata,
  TRACEPARENT_META_KEY,
} from "./metadata.js";
export type { ClientInfo, RequestMetadata } from "./metadata.js";
export { toolErrorResponse, toolErrorResult } from "./result.js";
export type { TextContent, ToolErrorResponse, ToolErrorResult } from "./result.js";
export { EraTracker, INITIALIZE_METHOD } from "./tracker.js";
export type { ConnectionEra, Era, RequestContext } from "./tracker.js";
