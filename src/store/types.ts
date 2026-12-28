/** What the audit trail records. */
export const AUDIT_EVENT_TYPES = [
  "gateway_start",
  "gateway_stop",
  "call_decision",
  "call_completed",
  "approval_requested",
  "approval_decision",
  "policy_reload",
] as const;
export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

export const AUDIT_DECISIONS = [
  "allow",
  "deny",
  "approval_granted",
  "approval_denied",
  "approval_pending",
  "approval_expired",
  "approval_cancelled",
  "error",
] as const;
export type AuditDecision = (typeof AUDIT_DECISIONS)[number];

export const AUDIT_OUTCOMES = [
  "forwarded_ok",
  "forwarded_tool_error",
  "forwarded_rpc_error",
  "not_forwarded",
  "upstream_unavailable",
  "accepted",
  "rejected",
] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

/** JSON data, as `JSON.parse` produces it. */
export type JsonValue =
  null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/**
 * The longest audit event a store takes, measured as the canonical JSON text
 * of the whole event in UTF-16 code units. Arguments are redacted and cut to
 * `audit.max_arg_bytes` long before they get here; this is the store's own
 * bound, so that nothing larger is ever kept in memory or sent to a database.
 */
export const MAX_AUDIT_EVENT_LENGTH = 1_048_576;

/** How deep `argsRedacted` and `detail` may nest. The redactor stops at half of this. */
export const MAX_AUDIT_JSON_DEPTH = 256;

/** The largest value the `INTEGER` columns take. */
export const MAX_AUDIT_INTEGER = 2_147_483_647;

/** How many events `listAudit` returns when the filter names no limit. */
export const DEFAULT_AUDIT_LIST_LIMIT = 100;
/** The largest `limit` `listAudit` takes. `iterateAudit` reads a trail of any length. */
export const MAX_AUDIT_LIST_LIMIT = 10_000;

/**
 * An event to append. `id` and `ts` are set by the caller: they are part of
 * what the hash covers. Everything else is optional, and a field that is
 * absent is recorded exactly like one that is `null`.
 *
 * - `ts` is a time in the years 1 to 9999.
 * - `id`, `gatewayInstance`, `callId` and `approvalId` are UUIDs in the
 *   lower-case form with hyphens.
 * - `argsRedacted` and `detail` are JSON data. A top-level `null` means the
 *   field is absent.
 * - `durationMs` and `resultBytes` are integers from 0 to {@link MAX_AUDIT_INTEGER}.
 */
export interface AuditEventInput {
  readonly id: string;
  readonly ts: Date;
  readonly eventType: AuditEventType;
  readonly gatewayInstance?: string | null;
  readonly actor?: string | null;
  readonly osUser?: string | null;
  readonly clientName?: string | null;
  readonly clientVersion?: string | null;
  readonly protocolVersion?: string | null;
  readonly upstream?: string | null;
  readonly callId?: string | null;
  readonly requestId?: string | null;
  readonly tool?: string | null;
  readonly argsRedacted?: JsonValue;
  readonly argsTruncated?: boolean | null;
  readonly argsFingerprint?: string | null;
  readonly decision?: AuditDecision | null;
  readonly ruleId?: string | null;
  readonly policyHash?: string | null;
  readonly approvalId?: string | null;
  readonly decidedBy?: string | null;
  readonly outcome?: AuditOutcome | null;
  readonly durationMs?: number | null;
  readonly resultBytes?: number | null;
  readonly traceId?: string | null;
  readonly detail?: JsonValue;
}

/** The fields of an event as they are recorded: every one present, `null` when it has no value. */
export interface AuditEventFields {
  readonly id: string;
  readonly ts: Date;
  readonly eventType: AuditEventType;
  readonly gatewayInstance: string | null;
  readonly actor: string | null;
  readonly osUser: string | null;
  readonly clientName: string | null;
  readonly clientVersion: string | null;
  readonly protocolVersion: string | null;
  readonly upstream: string | null;
  readonly callId: string | null;
  readonly requestId: string | null;
  readonly tool: string | null;
  readonly argsRedacted: JsonValue;
  readonly argsTruncated: boolean | null;
  readonly argsFingerprint: string | null;
  readonly decision: AuditDecision | null;
  readonly ruleId: string | null;
  readonly policyHash: string | null;
  readonly approvalId: string | null;
  readonly decidedBy: string | null;
  readonly outcome: AuditOutcome | null;
  readonly durationMs: number | null;
  readonly resultBytes: number | null;
  readonly traceId: string | null;
  readonly detail: JsonValue;
}

/** An event as it was recorded. */
export interface AuditEventRecord extends AuditEventFields {
  /** Position in the trail. Grows with every event; numbers may be skipped. */
  readonly seq: number;
  /** `hash` of the event recorded just before this one; `null` for the first. */
  readonly prevHash: string | null;
  /** SHA-256 over `prevHash` and this event, as 64 lower-case hex digits. */
  readonly hash: string;
}

/** Which events `listAudit` returns. Every condition given must hold. */
export interface AuditFilter {
  readonly tool?: string;
  readonly actor?: string;
  readonly decision?: AuditDecision;
  /** Events at or after this time. */
  readonly since?: Date;
  /** Events before this time. */
  readonly until?: Date;
  /**
   * At most this many events, the most recent ones. From 1 to
   * {@link MAX_AUDIT_LIST_LIMIT}; default {@link DEFAULT_AUDIT_LIST_LIMIT}.
   */
  readonly limit?: number;
}

/** Someone who may decide approvals. The token itself is never stored. */
export interface Approver {
  readonly id: string;
  /** 1 to 64 characters from `a-z`, `0-9` and `-`. */
  readonly name: string;
  readonly tokenHash: string;
  readonly createdAt: Date;
  /** When the approver was disabled; `null` while it may decide. */
  readonly disabledAt: Date | null;
}

/** Why a store operation failed. */
export type StoreProblem =
  /** The event, the filter or the approver handed to the store is not usable. */
  | "invalid_input"
  /** The event is longer than {@link MAX_AUDIT_EVENT_LENGTH}. */
  | "too_large"
  /** Something that must be unique already exists: an event id, an approver name or token. */
  | "duplicate"
  /** The store holds as many of these as it takes. */
  | "full"
  /** The connection URL cannot be used. */
  | "invalid_url"
  /** The database cannot be reached, or the connection to it was lost. */
  | "unavailable"
  /** The database did not answer within the time limit. */
  | "timeout"
  /** The database has no schema, or not the one this version works with. */
  | "schema"
  /** The migration files cannot be used. */
  | "invalid_migrations"
  /** A migration failed. It was rolled back and is not recorded as applied. */
  | "migration_failed"
  /** The database holds something this store did not write. */
  | "corrupt"
  /** More operations are waiting for the database than the store lets wait. */
  | "busy"
  /** The store was closed. */
  | "closed"
  /** Anything else the database refused. */
  | "failed";

const MESSAGES: Readonly<Record<StoreProblem, string>> = {
  invalid_input: "the store was given a value it cannot record",
  too_large: "the audit event is larger than the store takes",
  duplicate: "the store already holds a record with this identity",
  full: "the store holds as many records of this kind as it takes",
  invalid_url: "store.url is not a PostgreSQL connection URL",
  unavailable: "the database cannot be reached",
  timeout: "the database did not answer in time",
  schema: "the database schema is not the one this version works with",
  invalid_migrations: "the migration files cannot be used",
  migration_failed: "a migration failed and was rolled back",
  corrupt: "the database holds a record that cannot be read",
  busy: "too many operations are waiting for the database",
  closed: "the store is closed",
  failed: "the database refused the operation",
};

/**
 * Thrown by every store operation that fails. The message is fixed text: it
 * never repeats a value, a statement or any part of the connection URL.
 */
export class StoreError extends Error {
  readonly problem: StoreProblem;
  /** The field or option the problem is about, when it is about one. Fixed names only. */
  readonly field: string | undefined;
  /** The five-character SQLSTATE the database answered with, when it answered. */
  readonly sqlState: string | undefined;

  constructor(
    problem: StoreProblem,
    details: { field?: string | undefined; sqlState?: string | undefined } = {},
  ) {
    super(MESSAGES[problem]);
    this.name = "StoreError";
    this.problem = problem;
    this.field = details.field;
    this.sqlState = details.sqlState;
  }
}

/**
 * Where the gateway keeps what has to outlive a tool call: the audit trail
 * and the approvers. Two drivers implement it, one in memory and one on
 * PostgreSQL, and both pass the same contract tests.
 *
 * Every method rejects with a {@link StoreError} and nothing else.
 */
export interface Store {
  /** Brings the schema to the version this store works with. Safe to run twice, or twice at once. */
  migrate(): Promise<void>;
  /** The version the schema is at: the number of the last migration applied, 0 when there is none. */
  schemaVersion(): Promise<number>;
  /** Releases every connection. Operations started afterwards are rejected. Safe to call twice. */
  close(): Promise<void>;

  /**
   * Appends one event and resolves once it is durable. The event is chained
   * to the one before it: appends never interleave, whichever process they
   * come from.
   */
  appendAudit(event: AuditEventInput): Promise<AuditEventRecord>;
  /** The most recent events that match the filter, oldest first. */
  listAudit(filter: AuditFilter): Promise<AuditEventRecord[]>;
  /** Every event from `fromSeq` on (default: from the first), in the order they were recorded. */
  iterateAudit(fromSeq?: number): AsyncIterable<AuditEventRecord>;
  /** Position and hash of the last event; `null` while there is none. */
  auditHead(): Promise<{ seq: number; hash: string } | null>;

  /** Registers an approver. Rejects with `duplicate` when the name or the token hash is taken. */
  addApprover(name: string, tokenHash: string): Promise<Approver>;
  /** The approver that holds this token, unless it was disabled. */
  findApproverByTokenHash(hash: string): Promise<Approver | null>;
  /** Every approver, disabled ones included, by name. */
  listApprovers(): Promise<Approver[]>;
  /**
   * Disables an approver. Resolves with whether an approver of that name
   * exists; disabling one that is already disabled changes nothing.
   */
  disableApprover(name: string): Promise<boolean>;
}
