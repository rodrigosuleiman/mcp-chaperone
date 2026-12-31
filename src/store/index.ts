import { createMemoryStore } from "./memory.js";
import { createPostgresStore } from "./postgres.js";
import type { Store } from "./types.js";

export { ESCAPED_MARKER } from "./escape.js";
export { auditEventColumns, auditEventHash, auditRecordColumns } from "./event.js";
export {
  createMemoryStore,
  DEFAULT_MEMORY_APPROVALS,
  DEFAULT_MEMORY_AUDIT_EVENTS,
  MAX_APPROVERS,
} from "./memory.js";
export type { MemoryStoreOptions } from "./memory.js";
export { bundledMigrations, latestSchemaVersion, loadMigrations } from "./migrations.js";
export type { Migration } from "./migrations.js";
export {
  APPROVALS_CHANNEL,
  createPostgresStore,
  DEFAULT_APPROVAL_POLL_INTERVAL_MS,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_MAX_PENDING_OPERATIONS,
  DEFAULT_MIGRATION_TIMEOUT_MS,
  DEFAULT_STATEMENT_TIMEOUT_MS,
  MAX_POOL_CONNECTIONS,
} from "./postgres.js";
export type { PostgresStoreOptions } from "./postgres.js";
export {
  AUDIT_DECISIONS,
  AUDIT_EVENT_TYPES,
  AUDIT_OUTCOMES,
  DEFAULT_APPROVAL_LIST_LIMIT,
  DEFAULT_AUDIT_LIST_LIMIT,
  DEFAULT_MAX_APPROVAL_WAITERS,
  MAX_APPROVAL_LENGTH,
  MAX_APPROVAL_LIST_LIMIT,
  MAX_AUDIT_EVENT_LENGTH,
  MAX_AUDIT_INTEGER,
  MAX_AUDIT_JSON_DEPTH,
  MAX_AUDIT_LIST_LIMIT,
  StoreError,
} from "./types.js";
export type {
  Approval,
  ApprovalDecision,
  ApprovalFilter,
  Approver,
  AuditDecision,
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
  AuditEventType,
  AuditFilter,
  AuditOutcome,
  DecideRefusal,
  DecideResult,
  JsonValue,
  NewApproval,
  OpenedApproval,
  Store,
  StoreProblem,
} from "./types.js";

/** Which store to open: the `store` section of the configuration. */
export type StoreSelection =
  { readonly driver: "postgres"; readonly url: string } | { readonly driver: "memory" };

/**
 * Opens the store the configuration names. Connects to nothing yet. Throws a
 * `StoreError` (`invalid_url`) for a URL that is not a PostgreSQL URL.
 */
export function openStore(selection: StoreSelection): Store {
  return selection.driver === "memory"
    ? createMemoryStore()
    : createPostgresStore({ url: selection.url });
}
