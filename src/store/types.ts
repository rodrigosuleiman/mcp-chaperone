import type { ApprovalState, ApprovalStatus } from "../approval/index.js";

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

/**
 * The longest approval a store takes, measured as the canonical JSON text of
 * everything it is created with, in UTF-16 code units.
 */
export const MAX_APPROVAL_LENGTH = 1_048_576;

/** How many approvals `listApprovals` returns when the filter names no limit. */
export const DEFAULT_APPROVAL_LIST_LIMIT = 100;
/** The largest `limit` `listApprovals` takes. */
export const MAX_APPROVAL_LIST_LIMIT = 1_000;

/** How many calls of `waitForChange` one store lets wait at once, unless told otherwise. */
export const DEFAULT_MAX_APPROVAL_WAITERS = 1_000;

/**
 * A tool call that waits for, or was settled by, a human decision.
 *
 * `status` is what is recorded. Expiry needs nobody to record it, so the
 * status an approval has at a given time is `statusAt(approval, time)`: a
 * pending approval is expired from `expiresAt` on and an approved one from
 * `grantExpiresAt` on, whatever is recorded.
 */
export interface Approval extends ApprovalState {
  readonly id: string;
  readonly createdAt: Date;
  /** The configured name of the upstream the call is for. */
  readonly upstream: string;
  readonly tool: string;
  /** What identifies the call: upstream, tool and the arguments as they were evaluated. */
  readonly fingerprint: string;
  /** The arguments after redaction. The store keeps what it is given: nothing is redacted here. */
  readonly argsRedacted: JsonValue;
  /** Whether the redacted arguments were cut. */
  readonly argsTruncated: boolean;
  /** The rule that required the approval. */
  readonly ruleId: string;
  /** Hash of the policy the rule belongs to. */
  readonly policyHash: string;
  /** Why the rule asks for an approval, in the words of the policy. */
  readonly reason: string | null;
}

/**
 * An approval to create. It starts as `pending` and stops being decidable
 * `ttlSeconds` after `createdAt`.
 *
 * - `id` is a UUID in the lower-case form with hyphens.
 * - `createdAt` is a time in the years 1 to 9999, and so is the expiry.
 * - `ttlSeconds` is a whole number of at least 1.
 * - `argsRedacted` is JSON data and is not `null`.
 * - `allowedApprovers`, when given, lists at most 1,000 names; `null` or
 *   absent: any approver may decide. An empty list: nobody may.
 */
export interface NewApproval {
  readonly id: string;
  readonly createdAt: Date;
  readonly ttlSeconds: number;
  readonly actor: string;
  readonly upstream: string;
  readonly tool: string;
  readonly fingerprint: string;
  readonly argsRedacted: JsonValue;
  readonly argsTruncated?: boolean | undefined;
  readonly ruleId: string;
  readonly policyHash: string;
  readonly reason?: string | null | undefined;
  readonly allowedApprovers?: readonly string[] | null | undefined;
}

/** Which approvals `listApprovals` returns. Every condition given must hold. */
export interface ApprovalFilter {
  /**
   * Approvals with this status. With `at`, the status they have at that
   * time; without it, the status that is recorded.
   */
  readonly status?: ApprovalStatus | undefined;
  readonly actor?: string | undefined;
  /** The time `status` is read at. */
  readonly at?: Date | undefined;
  /**
   * At most this many approvals, the most recently created ones. From 1 to
   * {@link MAX_APPROVAL_LIST_LIMIT}; default {@link DEFAULT_APPROVAL_LIST_LIMIT}.
   */
  readonly limit?: number | undefined;
}

/** What an approver decides about a pending approval. */
export type ApprovalDecision =
  | {
      readonly action: "approve";
      /** The registered name of the approver who decides. */
      readonly approver: string;
      /** At most 1,000 characters. */
      readonly note?: string | null | undefined;
      /** How long the call may be forwarded after this decision: a whole number of at least 1. */
      readonly grantTtlSeconds: number;
      /** Whether the approver named like the actor is refused. */
      readonly forbidSelfApproval: boolean;
    }
  | {
      readonly action: "deny";
      readonly approver: string;
      readonly note?: string | null | undefined;
    };

/**
 * Why a decision was not recorded.
 *
 * - `not_found`: there is no approval with this id.
 * - `approver_not_allowed`: the approval names who may decide, and this
 *   approver is not among them.
 * - `self_approval`: the approver has the actor's name and that is forbidden.
 * - `conflict`: the approval is not pending at that time. It was decided,
 *   cancelled or consumed already, or it expired.
 */
export type DecideRefusal = "not_found" | "approver_not_allowed" | "self_approval" | "conflict";

export type DecideResult =
  | {
      readonly ok: true;
      /** The approval as it is recorded after the decision. */
      readonly approval: Approval;
    }
  | {
      readonly ok: false;
      readonly reason: DecideRefusal;
      /** The status the approval has at the time of the decision; `null` when there is none. */
      readonly status: ApprovalStatus | null;
    };

/**
 * What became of a call that asks for an approval.
 *
 * - `existing`: an approval for the same call and actor was pending already.
 *   It is the one to wait for; nothing was created.
 * - `created`: there was none, and the actor had room for one more.
 * - `limit`: there was none, and the actor already has as many pending
 *   approvals as it may. Nothing was created.
 */
export type OpenedApproval =
  | { readonly outcome: "existing"; readonly approval: Approval }
  | { readonly outcome: "created"; readonly approval: Approval }
  | { readonly outcome: "limit"; readonly approval: null };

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
  /** The event, the filter, the approval, the decision or the approver handed to the store is not usable. */
  | "invalid_input"
  /** The event is longer than {@link MAX_AUDIT_EVENT_LENGTH}, or the approval than {@link MAX_APPROVAL_LENGTH}. */
  | "too_large"
  /** Something that must be unique already exists: an event id, an approval id, an approver name or token. */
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
  /** More operations are waiting for the database, or for an approval to change, than the store lets wait. */
  | "busy"
  /** The store was closed. */
  | "closed"
  /** Anything else the database refused. */
  | "failed";

const MESSAGES: Readonly<Record<StoreProblem, string>> = {
  invalid_input: "the store was given a value it cannot record",
  too_large: "the record is larger than the store takes",
  duplicate: "the store already holds a record with this identity",
  full: "the store holds as many records of this kind as it takes",
  invalid_url: "store.url is not a PostgreSQL connection URL",
  unavailable: "the database cannot be reached",
  timeout: "the database did not answer in time",
  schema: "the database schema is not the one this version works with",
  invalid_migrations: "the migration files cannot be used",
  migration_failed: "a migration failed and was rolled back",
  corrupt: "the database holds a record that cannot be read",
  busy: "too many operations are waiting for the store",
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
 * Where the gateway keeps what has to outlive a tool call: the audit trail,
 * the approvals and the approvers. Two drivers implement it, one in memory and one on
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

  /**
   * The approval that lets this call through: approved, for the same
   * fingerprint and actor, with a grant that has not run out at `now`. When
   * there are several, the one whose grant runs out first.
   */
  findGrant(fingerprint: string, actor: string, now: Date): Promise<Approval | null>;
  /**
   * Uses a grant: `approved` becomes `consumed`, once. Resolves with whether
   * this call was the one that used it. `false` for every other caller, for
   * a grant that ran out, and for an approval that is not approved or does
   * not exist; nothing changes then.
   */
  consumeGrant(id: string, instance: string, now: Date): Promise<boolean>;
  /**
   * The pending approval for the same fingerprint and actor that has not
   * expired at `now`. When there are several, the oldest.
   */
  findPending(fingerprint: string, actor: string, now: Date): Promise<Approval | null>;
  /** How many approvals of this actor are pending and have not expired at `now`. */
  countPending(actor: string, now: Date): Promise<number>;
  /** Records a pending approval. Rejects with `duplicate` when the id is taken. */
  createApproval(input: NewApproval): Promise<Approval>;
  /**
   * Finds the pending approval of a call or records one, as one step: of the
   * calls that ask at the same time for the same fingerprint and actor,
   * from whichever process, one creates the approval and the others find it.
   * Looked up as of `input.createdAt`, like `findPending`; the approval that
   * was pending already is answered as it is recorded, and `input` is not
   * used then. An actor that has `maxPending` approvals pending at that time
   * gets `limit`, and the count cannot be passed by asking at the same time
   * either. Rejects like `createApproval`, and with `invalid_input` when
   * `maxPending` is not a positive integer.
   */
  openApproval(input: NewApproval, maxPending: number): Promise<OpenedApproval>;
  /** The approval as it is recorded; `null` when there is none with this id. */
  getApproval(id: string): Promise<Approval | null>;
  /** The most recently created approvals that match the filter, newest first. */
  listApprovals(filter: ApprovalFilter): Promise<Approval[]>;
  /**
   * Records a decision on a pending approval that has not expired at `now`.
   * One decision wins: every other one, and every decision that is not
   * allowed, resolves with the reason and changes nothing.
   */
  decideApproval(id: string, decision: ApprovalDecision, now: Date): Promise<DecideResult>;
  /**
   * Cancels a pending approval that has not expired at `now`. Resolves with
   * whether it was cancelled; nothing else can be.
   */
  cancelApproval(id: string, now: Date): Promise<boolean>;
  /**
   * Records as `expired` every pending approval that expired by `now` and
   * every approved one whose grant ran out by `now`. Resolves with how many.
   */
  expireDue(now: Date): Promise<number>;
  /**
   * Waits until the approval is recorded with a status other than `pending`
   * and resolves with it; at once when it already is. Resolves with `null`
   * when `timeoutMs` pass first, when `signal` aborts, and when there is no
   * approval with this id. An approval that expires is only seen once
   * something records it (`expireDue`): whoever waits bounds the wait.
   */
  waitForChange(id: string, timeoutMs: number, signal: AbortSignal): Promise<Approval | null>;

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
