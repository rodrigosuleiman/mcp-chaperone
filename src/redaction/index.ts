export {
  BUILT_IN_KEY_PATTERNS,
  MAX_REDACTION_PATTERN_LENGTH,
  MAX_REDACTION_PATTERNS,
  REDACTED,
} from "./patterns.js";
export type { RedactorProblem } from "./patterns.js";
export {
  createRedactor,
  DEPTH_MARKER,
  MAX_KEY_COMBINING_SEQUENCE,
  MAX_MATCHED_KEY_LENGTH,
  MAX_REDACTED_DEPTH,
  MIN_MAX_ARG_BYTES,
} from "./redact.js";
export type { Redaction, Redactor, RedactorCreation, RedactorOptions } from "./redact.js";
