import { randomUUID } from "node:crypto";

import { Client, DatabaseError, Pool } from "pg";
import type { ClientConfig, PoolClient } from "pg";

import { grantExpiresAt, statusAt } from "../approval/index.js";

import {
  checkActor,
  checkApprovalId,
  checkInstance,
  checkLookup,
  checkMaxPending,
  checkMaxWaiters,
  checkNow,
  checkWait,
  createWaiters,
  decisionRefusal,
  MAX_WAIT_MS,
  prepareApproval,
  prepareApprovalFilter,
  prepareDecision,
} from "./approval.js";
import { escapeJsonText, escapeText, unescapeJsonText, unescapeText } from "./escape.js";
import {
  auditEventHash,
  checkApprover,
  checkApproverName,
  checkTokenHash,
  prepareAuditEvent,
  prepareAuditFilter,
  prepareFromSeq,
} from "./event.js";
import { MAX_APPROVERS } from "./memory.js";
import { bundledMigrations, checkMigrations } from "./migrations.js";
import type { Migration } from "./migrations.js";
import { DEFAULT_MAX_APPROVAL_WAITERS, StoreError } from "./types.js";
import type {
  Approval,
  ApprovalDecision,
  ApprovalFilter,
  Approver,
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
  AuditFilter,
  DecideResult,
  NewApproval,
  OpenedApproval,
  Store,
  StoreProblem,
} from "./types.js";

/** The most connections one process ever holds open. */
export const MAX_POOL_CONNECTIONS = 5;
export const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
export const DEFAULT_STATEMENT_TIMEOUT_MS = 10_000;
export const DEFAULT_MIGRATION_TIMEOUT_MS = 60_000;
/** Longest delay a timer takes, in milliseconds. */
const MAX_TIMEOUT_MS = MAX_WAIT_MS;
/**
 * How often the approvals something waits for are read again: the safety net
 * under the notifications, which are lost while the connection that listens
 * for them is down.
 */
export const DEFAULT_APPROVAL_POLL_INTERVAL_MS = 2000;
/** The channel every change of an approval is announced on, with the id of the approval. */
export const APPROVALS_CHANNEL = "chaperone_approvals";
/**
 * How long after the server should have cancelled a statement the client
 * stops waiting for it: what bounds a query on a connection that went silent.
 */
const CLIENT_TIMEOUT_MARGIN_MS = 2000;
/**
 * How many operations may be running or waiting for a connection at once.
 * One more is refused at once, so that a database that stopped answering
 * cannot make the gateway hold an unbounded number of them.
 */
export const DEFAULT_MAX_PENDING_OPERATIONS = 1000;
/** How many events one query of `iterateAudit` reads. */
const ITERATE_PAGE_SIZE = 500;

/**
 * First key of the advisory locks. The second key is derived from the schema
 * the connection works in, so that two schemas of one database, each with a
 * trail of its own, do not wait for each other.
 */
const APPEND_LOCK = 0x6d63_7001;
const MIGRATION_LOCK = 0x6d63_7002;
/**
 * First key of the lock that calls asking for an approval take. The second
 * key is derived from the schema and the actor: calls of different actors
 * do not wait for each other.
 */
const OPEN_APPROVAL_LOCK = 0x6d63_7003;

export interface PostgresStoreOptions {
  /** `postgres://` or `postgresql://` connection URL. Never logged and never part of an error. */
  readonly url: string;
  /** Connections kept open at most, from 1 to {@link MAX_POOL_CONNECTIONS}. Default: the maximum. */
  readonly maxConnections?: number;
  /** How long opening a connection may take. Default: {@link DEFAULT_CONNECT_TIMEOUT_MS}. */
  readonly connectTimeoutMs?: number;
  /** How long one statement may take. Default: {@link DEFAULT_STATEMENT_TIMEOUT_MS}. */
  readonly statementTimeoutMs?: number;
  /** How long one statement of a migration may take. Default: {@link DEFAULT_MIGRATION_TIMEOUT_MS}. */
  readonly migrationTimeoutMs?: number;
  /**
   * Operations running or waiting for a connection at most, 1 or more.
   * Default: {@link DEFAULT_MAX_PENDING_OPERATIONS}.
   */
  readonly maxPendingOperations?: number;
  /**
   * How many calls of `waitForChange` may wait at once; one more is refused
   * as `busy`. Default: {@link DEFAULT_MAX_APPROVAL_WAITERS}.
   */
  readonly maxWaiters?: number;
  /**
   * How often the approvals something waits for are read again.
   * Default: {@link DEFAULT_APPROVAL_POLL_INTERVAL_MS}.
   */
  readonly approvalPollIntervalMs?: number;
  /** Replaces the migrations that ship with this version. For tests. */
  readonly migrations?: readonly Migration[];
  /** The time, for what the store itself dates. Default: the system clock. */
  readonly now?: () => Date;
  /** Ids for what the store itself creates. Default: random UUIDs. */
  readonly newId?: () => string;
}

type Row = Record<string, unknown>;

const CONNECTION_STATES = new Set(["57P01", "57P02", "57P03", "53300", "3D000"]);
const SCHEMA_STATES = new Set(["42P01", "42703", "3F000"]);
const TIMEOUT_STATES = new Set(["57014", "25P03"]);

/** A map, not an object: the name of a constraint is never looked up among inherited properties. */
const DUPLICATE_FIELDS: ReadonlyMap<string | undefined, string> = new Map([
  ["audit_events_id_key", "id"],
  ["approvals_pkey", "id"],
  ["approvers_name_key", "name"],
  ["approvers_token_hash_key", "tokenHash"],
]);

function problemOf(sqlState: string): StoreProblem {
  if (TIMEOUT_STATES.has(sqlState)) {
    return "timeout";
  }
  if (sqlState === "23505") {
    return "duplicate";
  }
  if (SCHEMA_STATES.has(sqlState)) {
    return "schema";
  }
  // Class 08 is a connection failure and class 28 a refused login.
  if (sqlState.startsWith("08") || sqlState.startsWith("28") || CONNECTION_STATES.has(sqlState)) {
    return "unavailable";
  }
  return "failed";
}

/**
 * Turns whatever the driver threw into a {@link StoreError}. Nothing of the
 * driver's own message is kept: it can quote a statement or a value.
 */
function translate(error: unknown): StoreError {
  if (error instanceof StoreError) {
    return error;
  }
  if (error instanceof DatabaseError && error.code !== undefined) {
    const problem = problemOf(error.code);
    return new StoreError(problem, {
      sqlState: error.code,
      // A uniqueness the gateway does not know by name is reported without a field.
      field: problem === "duplicate" ? DUPLICATE_FIELDS.get(error.constraint) : undefined,
    });
  }
  if (error instanceof Error && error.message === "Query read timeout") {
    return new StoreError("timeout");
  }
  // Everything else the driver throws is about the connection.
  return new StoreError("unavailable");
}

function timeoutOption(value: number | undefined, fallback: number, field: string): number {
  const timeout = value ?? fallback;
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT_MS) {
    throw new StoreError("invalid_input", { field });
  }
  return timeout;
}

function checkUrl(url: unknown): string {
  if (typeof url !== "string") {
    throw new StoreError("invalid_url");
  }
  let protocol: string;
  try {
    protocol = new URL(url).protocol;
  } catch {
    throw new StoreError("invalid_url");
  }
  if (protocol !== "postgres:" && protocol !== "postgresql:") {
    throw new StoreError("invalid_url");
  }
  return url;
}

function corrupt(): StoreError {
  return new StoreError("corrupt");
}

function textOf(row: Row, column: string): string {
  const value = row[column];
  if (typeof value !== "string") {
    throw corrupt();
  }
  return value;
}

function optionalTextOf(row: Row, column: string): string | null {
  return row[column] === null ? null : textOf(row, column);
}

/** A text column that holds what a client or a file supplied. */
function unescaped(row: Row, column: string): string | null {
  const value = optionalTextOf(row, column);
  return value === null ? null : unescapeText(value);
}

function timeOf(row: Row, column: string): Date {
  const time = new Date(textOf(row, column));
  if (Number.isNaN(time.getTime())) {
    throw corrupt();
  }
  return time;
}

function optionalTimeOf(row: Row, column: string): Date | null {
  return row[column] === null ? null : timeOf(row, column);
}

function integerOf(row: Row, column: string): number {
  const value = row[column];
  const number = typeof value === "string" ? Number(value) : value;
  if (typeof number !== "number" || !Number.isSafeInteger(number)) {
    throw corrupt();
  }
  return number;
}

function optionalIntegerOf(row: Row, column: string): number | null {
  return row[column] === null ? null : integerOf(row, column);
}

function optionalBooleanOf(row: Row, column: string): boolean | null {
  const value = row[column];
  if (value !== null && typeof value !== "boolean") {
    throw corrupt();
  }
  return value;
}

/*
 * The position is read as text (a 64-bit integer has no other exact form in
 * the driver) under the name of the column, so every `ORDER BY` names the
 * table: a bare `seq` there would be the text, and "99" sorts after "201".
 */

/** Times are read as UTC text, whatever time zone the session is in. */
function utc(column: string): string {
  return `to_char(${column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS ${column}`;
}

const AUDIT_COLUMNS = `seq::text AS seq, id::text AS id, ${utc("ts")}, event_type,
  gateway_instance::text AS gateway_instance, actor, os_user, client_name, client_version,
  protocol_version, upstream, call_id::text AS call_id, request_id, tool,
  args_redacted::text AS args_redacted, args_truncated, args_fingerprint, decision, rule_id,
  policy_hash, approval_id::text AS approval_id, decided_by, outcome, duration_ms, result_bytes,
  trace_id, detail::text AS detail, prev_hash, hash`;

const APPROVER_COLUMNS = `id::text AS id, name, token_hash, ${utc("created_at")}, ${utc("disabled_at")}`;

function auditRecordOf(row: Row): AuditEventRecord {
  const argsRedacted = optionalTextOf(row, "args_redacted");
  const detail = optionalTextOf(row, "detail");
  return {
    seq: integerOf(row, "seq"),
    id: textOf(row, "id"),
    ts: timeOf(row, "ts"),
    // What is recorded is reported as it is, also when no version of the gateway writes it.
    eventType: textOf(row, "event_type") as AuditEventRecord["eventType"],
    gatewayInstance: optionalTextOf(row, "gateway_instance"),
    actor: unescaped(row, "actor"),
    osUser: unescaped(row, "os_user"),
    clientName: unescaped(row, "client_name"),
    clientVersion: unescaped(row, "client_version"),
    protocolVersion: unescaped(row, "protocol_version"),
    upstream: unescaped(row, "upstream"),
    callId: optionalTextOf(row, "call_id"),
    requestId: unescaped(row, "request_id"),
    tool: unescaped(row, "tool"),
    argsRedacted: argsRedacted === null ? null : unescapeJsonText(argsRedacted),
    argsTruncated: optionalBooleanOf(row, "args_truncated"),
    argsFingerprint: unescaped(row, "args_fingerprint"),
    decision: optionalTextOf(row, "decision") as AuditEventRecord["decision"],
    ruleId: unescaped(row, "rule_id"),
    policyHash: unescaped(row, "policy_hash"),
    approvalId: optionalTextOf(row, "approval_id"),
    decidedBy: unescaped(row, "decided_by"),
    outcome: optionalTextOf(row, "outcome") as AuditEventRecord["outcome"],
    durationMs: optionalIntegerOf(row, "duration_ms"),
    resultBytes: optionalIntegerOf(row, "result_bytes"),
    traceId: unescaped(row, "trace_id"),
    detail: detail === null ? null : unescapeJsonText(detail),
    prevHash: optionalTextOf(row, "prev_hash"),
    hash: textOf(row, "hash"),
  };
}

const APPROVAL_COLUMNS = `id::text AS id, ${utc("created_at")}, ${utc("expires_at")}, status, actor,
  upstream, tool, fingerprint, args_redacted::text AS args_redacted, args_truncated, rule_id,
  policy_hash, reason, allowed_approvers, decided_by, ${utc("decided_at")}, decision_note,
  ${utc("grant_expires_at")}, ${utc("consumed_at")}, consumed_by_instance::text AS consumed_by_instance`;

function approvalOf(row: Row): Approval {
  const listed = row["allowed_approvers"];
  if (
    listed !== null &&
    !(Array.isArray(listed) && listed.every((name) => typeof name === "string"))
  ) {
    throw corrupt();
  }
  const approval: Approval = {
    id: textOf(row, "id"),
    createdAt: timeOf(row, "created_at"),
    expiresAt: timeOf(row, "expires_at"),
    // Checked below: the state machine reads no status but its own.
    status: textOf(row, "status") as Approval["status"],
    actor: unescapeText(textOf(row, "actor")),
    upstream: unescapeText(textOf(row, "upstream")),
    tool: unescapeText(textOf(row, "tool")),
    fingerprint: unescapeText(textOf(row, "fingerprint")),
    argsRedacted: unescapeJsonText(textOf(row, "args_redacted")),
    argsTruncated: optionalBooleanOf(row, "args_truncated") === true,
    ruleId: unescapeText(textOf(row, "rule_id")),
    policyHash: unescapeText(textOf(row, "policy_hash")),
    reason: unescaped(row, "reason"),
    allowedApprovers: listed === null ? null : listed.map(unescapeText),
    decidedBy: unescaped(row, "decided_by"),
    decidedAt: optionalTimeOf(row, "decided_at"),
    decisionNote: unescaped(row, "decision_note"),
    grantExpiresAt: optionalTimeOf(row, "grant_expires_at"),
    consumedAt: optionalTimeOf(row, "consumed_at"),
    consumedByInstance: optionalTextOf(row, "consumed_by_instance"),
  };
  // A row the state machine cannot read is not an approval: nothing is decided about it.
  if (statusAt(approval, approval.createdAt) === null) {
    throw corrupt();
  }
  return approval;
}

/** The first row as an approval, or `null` when there is none. */
function firstApproval(found: readonly Row[]): Approval | null {
  const [row] = found;
  return row === undefined ? null : approvalOf(row);
}

const INSERT_APPROVAL = `INSERT INTO approvals (
  id, created_at, expires_at, status, actor, upstream, tool, fingerprint, args_redacted,
  args_truncated, rule_id, policy_hash, reason, allowed_approvers
) VALUES (
  $1::uuid, $2::timestamptz, $3::timestamptz, 'pending', $4, $5, $6, $7, $8::jsonb, $9::boolean,
  $10, $11, $12, $13::text[]
) RETURNING ${APPROVAL_COLUMNS}`;

/*
 * Every step in the life of an approval is one statement that names the
 * status it starts from: it changes the row or it changes nothing, and of
 * the statements that race for a row exactly one finds it as it expects.
 * The same statement announces the change; the announcement is delivered
 * when the change is committed. The conditions are those of the state
 * machine in `src/approval/state.ts`: an approval is pending while
 * `expires_at > now`, and a grant is usable while `grant_expires_at > now`.
 */

const FIND_GRANT = `SELECT ${APPROVAL_COLUMNS} FROM approvals
  WHERE fingerprint = $1 AND actor = $2 AND status = 'approved'
    AND grant_expires_at > $3::timestamptz
  ORDER BY approvals.grant_expires_at, approvals.id LIMIT 1`;

const FIND_PENDING = `SELECT ${APPROVAL_COLUMNS} FROM approvals
  WHERE fingerprint = $1 AND actor = $2 AND status = 'pending' AND expires_at > $3::timestamptz
  ORDER BY approvals.created_at, approvals.id LIMIT 1`;

const COUNT_PENDING = `SELECT count(*)::text AS count FROM approvals
  WHERE actor = $1 AND status = 'pending' AND expires_at > $2::timestamptz`;

const CONSUME_GRANT = `WITH changed AS (
    UPDATE approvals
      SET status = 'consumed', consumed_at = $3::timestamptz, consumed_by_instance = $2::uuid
      WHERE id = $1::uuid AND status = 'approved' AND grant_expires_at > $3::timestamptz
      RETURNING id
  ) SELECT pg_notify($4, id::text) FROM changed`;

const DECIDE = `WITH changed AS (
    UPDATE approvals
      SET status = $2, decided_by = $3::text, decided_at = $4::timestamptz, decision_note = $5,
          grant_expires_at = $6::timestamptz
      WHERE id = $1::uuid AND status = 'pending' AND expires_at > $4::timestamptz
        AND (allowed_approvers IS NULL OR $3::text = ANY (allowed_approvers))
        AND NOT ($7::boolean AND actor = $3::text)
      RETURNING *
  ) SELECT ${APPROVAL_COLUMNS}, pg_notify($8, id::text) FROM changed`;

const CANCEL = `WITH changed AS (
    UPDATE approvals SET status = 'cancelled'
      WHERE id = $1::uuid AND status = 'pending' AND expires_at > $2::timestamptz
      RETURNING id
  ) SELECT pg_notify($3, id::text) FROM changed`;

const EXPIRE_DUE = `WITH changed AS (
    UPDATE approvals SET status = 'expired'
      WHERE (status = 'pending' AND expires_at <= $1::timestamptz)
         OR (status = 'approved' AND grant_expires_at <= $1::timestamptz)
      RETURNING id
  ) SELECT count(pg_notify($2, id::text))::text AS count FROM changed`;

const LIST_APPROVALS = `SELECT ${APPROVAL_COLUMNS} FROM approvals
  WHERE ($1::text IS NULL OR actor = $1)
    AND ($2::text IS NULL OR $2 = CASE
          WHEN $3::timestamptz IS NULL THEN status
          WHEN status = 'pending' AND expires_at <= $3 THEN 'expired'
          WHEN status = 'approved' AND grant_expires_at <= $3 THEN 'expired'
          ELSE status
        END)
  ORDER BY approvals.created_at DESC, approvals.id LIMIT $4::integer`;

/** With `$2`, the approvals of the list whatever their status; without, those that are no longer pending. */
const WAITED_FOR = `SELECT ${APPROVAL_COLUMNS} FROM approvals
  WHERE id = ANY ($1::uuid[]) AND ($2::boolean OR status <> 'pending')`;

function approverOf(row: Row): Approver {
  return {
    id: textOf(row, "id"),
    name: textOf(row, "name"),
    tokenHash: textOf(row, "token_hash"),
    createdAt: timeOf(row, "created_at"),
    disabledAt: optionalTimeOf(row, "disabled_at"),
  };
}

function escapedOrNull(value: string | null): string | null {
  return value === null ? null : escapeText(value);
}

/** The values of an insert into `approvals`, in the order of {@link INSERT_APPROVAL}. */
function approvalValues(approval: Approval, argsRedactedText: string): unknown[] {
  return [
    approval.id,
    approval.createdAt.toISOString(),
    approval.expiresAt.toISOString(),
    escapeText(approval.actor),
    escapeText(approval.upstream),
    escapeText(approval.tool),
    escapeText(approval.fingerprint),
    escapeJsonText(argsRedactedText),
    approval.argsTruncated,
    escapeText(approval.ruleId),
    escapeText(approval.policyHash),
    escapedOrNull(approval.reason),
    approval.allowedApprovers === null ? null : approval.allowedApprovers.map(escapeText),
  ];
}

/** The values of an insert into `audit_events`, in the order of {@link INSERT_AUDIT}. */
function auditValues(
  fields: AuditEventFields,
  argsRedactedText: string | null,
  detailText: string | null,
  prevHash: string | null,
  hash: string,
): unknown[] {
  return [
    fields.id,
    fields.ts.toISOString(),
    fields.eventType,
    fields.gatewayInstance,
    escapedOrNull(fields.actor),
    escapedOrNull(fields.osUser),
    escapedOrNull(fields.clientName),
    escapedOrNull(fields.clientVersion),
    escapedOrNull(fields.protocolVersion),
    escapedOrNull(fields.upstream),
    fields.callId,
    escapedOrNull(fields.requestId),
    escapedOrNull(fields.tool),
    argsRedactedText === null ? null : escapeJsonText(argsRedactedText),
    fields.argsTruncated,
    escapedOrNull(fields.argsFingerprint),
    fields.decision,
    escapedOrNull(fields.ruleId),
    escapedOrNull(fields.policyHash),
    fields.approvalId,
    escapedOrNull(fields.decidedBy),
    fields.outcome,
    fields.durationMs,
    fields.resultBytes,
    escapedOrNull(fields.traceId),
    detailText === null ? null : escapeJsonText(detailText),
    prevHash,
    hash,
  ];
}

const INSERT_AUDIT = `INSERT INTO audit_events (
  id, ts, event_type, gateway_instance, actor, os_user, client_name, client_version,
  protocol_version, upstream, call_id, request_id, tool, args_redacted, args_truncated,
  args_fingerprint, decision, rule_id, policy_hash, approval_id, decided_by, outcome,
  duration_ms, result_bytes, trace_id, detail, prev_hash, hash
) VALUES (
  $1::uuid, $2::timestamptz, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11::uuid, $12, $13,
  $14::jsonb, $15::boolean, $16, $17, $18, $19, $20::uuid, $21, $22, $23::integer, $24::integer,
  $25, $26::jsonb, $27, $28
) RETURNING seq::text AS seq`;

const LIST_AUDIT = `SELECT ${AUDIT_COLUMNS} FROM audit_events
  WHERE ($1::text IS NULL OR tool = $1)
    AND ($2::text IS NULL OR actor = $2)
    AND ($3::text IS NULL OR decision = $3)
    AND ($4::timestamptz IS NULL OR ts >= $4)
    AND ($5::timestamptz IS NULL OR ts < $5)
  ORDER BY audit_events.seq DESC LIMIT $6::integer`;

const CREATE_MIGRATIONS_TABLE = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL
)`;

/**
 * The store on PostgreSQL.
 *
 * - Every statement takes its values as parameters. No value is ever made
 *   part of the text of a statement.
 * - At most {@link MAX_POOL_CONNECTIONS} connections are open, each with a
 *   time limit to connect and a time limit per statement, so that a database
 *   that is down or slow makes an operation fail instead of wait.
 * - An append takes a lock that is held to the end of its transaction, reads
 *   the hash of the last event and inserts the new one chained to it: appends
 *   are serialized across every process that uses the database.
 * - No more than a fixed number of operations run or wait at once: one more
 *   is refused as `busy`.
 * - Strings PostgreSQL cannot hold (a NUL character, a surrogate without its
 *   pair) are escaped when written and restored when read.
 * - Nothing is created or changed in the database except by `migrate()`.
 *
 * Creating the store connects to nothing. Throws a {@link StoreError} for a
 * URL that is not a PostgreSQL URL or an option out of range.
 */
export function createPostgresStore(options: PostgresStoreOptions): Store {
  const url = checkUrl(options.url);
  const maxConnections = options.maxConnections ?? MAX_POOL_CONNECTIONS;
  if (
    !Number.isSafeInteger(maxConnections) ||
    maxConnections < 1 ||
    maxConnections > MAX_POOL_CONNECTIONS
  ) {
    throw new StoreError("invalid_input", { field: "maxConnections" });
  }
  const connectTimeoutMs = timeoutOption(
    options.connectTimeoutMs,
    DEFAULT_CONNECT_TIMEOUT_MS,
    "connectTimeoutMs",
  );
  const statementTimeoutMs = timeoutOption(
    options.statementTimeoutMs,
    DEFAULT_STATEMENT_TIMEOUT_MS,
    "statementTimeoutMs",
  );
  const migrationTimeoutMs = timeoutOption(
    options.migrationTimeoutMs,
    DEFAULT_MIGRATION_TIMEOUT_MS,
    "migrationTimeoutMs",
  );
  const maxPendingOperations = options.maxPendingOperations ?? DEFAULT_MAX_PENDING_OPERATIONS;
  if (!Number.isSafeInteger(maxPendingOperations) || maxPendingOperations < 1) {
    throw new StoreError("invalid_input", { field: "maxPendingOperations" });
  }
  let poll: NodeJS.Timeout | undefined;
  const waiters = createWaiters(
    checkMaxWaiters(options.maxWaiters ?? DEFAULT_MAX_APPROVAL_WAITERS),
    // Nobody waits any more: nothing is read again until somebody does.
    () => {
      clearInterval(poll);
      poll = undefined;
    },
  );
  const approvalPollIntervalMs = timeoutOption(
    options.approvalPollIntervalMs,
    DEFAULT_APPROVAL_POLL_INTERVAL_MS,
    "approvalPollIntervalMs",
  );
  const migrations =
    options.migrations === undefined ? undefined : checkMigrations(options.migrations);
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;

  function connection(timeoutMs: number): ClientConfig {
    return {
      connectionString: url,
      application_name: "mcp-chaperone",
      connectionTimeoutMillis: connectTimeoutMs,
      statement_timeout: timeoutMs,
      // A transaction left open would hold the lock every append waits for.
      idle_in_transaction_session_timeout: timeoutMs,
      query_timeout: Math.min(timeoutMs + CLIENT_TIMEOUT_MARGIN_MS, MAX_TIMEOUT_MS),
    };
  }

  const ignore = (): void => undefined;
  const pool = new Pool({
    ...connection(statementTimeoutMs),
    max: maxConnections,
    idleTimeoutMillis: 30_000,
  });
  // A connection that breaks while nobody is using it is dropped by the pool;
  // the next operation opens another or fails. Without these listeners the
  // error would end the process.
  pool.on("error", ignore);
  pool.on("connect", (client) => {
    client.on("error", ignore);
  });

  let closing: Promise<void> | undefined;
  const isClosing = (): boolean => closing !== undefined;
  /** Operations that were started and have not ended. */
  let active = 0;
  let drained: (() => void) | undefined;

  /**
   * Runs one operation. None starts on a closed store, and closing waits for
   * those that had started: the pool would otherwise leave them waiting for a
   * connection that never comes.
   */
  async function operation<T>(action: () => Promise<T>): Promise<T> {
    if (closing !== undefined) {
      throw new StoreError("closed");
    }
    if (active >= maxPendingOperations) {
      throw new StoreError("busy");
    }
    active += 1;
    try {
      return await action();
    } catch (error) {
      throw translate(error);
    } finally {
      active -= 1;
      if (active === 0) {
        drained?.();
      }
    }
  }

  /** Runs `action` on a connection of the pool. A connection on which anything failed is discarded. */
  function withClient<T>(action: (client: PoolClient) => Promise<T>): Promise<T> {
    return operation(async () => {
      const client = await pool.connect();
      try {
        const result = await action(client);
        client.release();
        return result;
      } catch (error) {
        // Closing the connection also ends whatever transaction was open on it.
        client.release(true);
        throw error;
      }
    });
  }

  async function rows(
    client: PoolClient | Client,
    text: string,
    values?: unknown[],
  ): Promise<Row[]> {
    const result = await client.query<Row>(text, values);
    return result.rows;
  }

  async function currentVersion(client: PoolClient | Client): Promise<number> {
    const [table] = await rows(
      client,
      "SELECT to_regclass('schema_migrations') IS NOT NULL AS present",
    );
    if (table?.["present"] !== true) {
      return 0;
    }
    const [last] = await rows(
      client,
      "SELECT COALESCE(max(version), 0)::text AS version FROM schema_migrations",
    );
    // An aggregate always answers with one row.
    return integerOf({ ...last }, "version");
  }

  async function applyMigrations(client: Client): Promise<void> {
    const wanted = migrations ?? bundledMigrations();
    // Held by the session, so that it spans the transactions below; ending the session releases it.
    await rows(client, "SELECT pg_advisory_lock($1, COALESCE(hashtext(current_schema()), 0))", [
      MIGRATION_LOCK,
    ]);
    await rows(client, CREATE_MIGRATIONS_TABLE);
    const applied = await rows(
      client,
      "SELECT version, name FROM schema_migrations ORDER BY version",
    );
    applied.forEach((row, index) => {
      const known = wanted[index];
      // A database that is ahead of this version, or that was migrated by something else.
      if (known?.version !== row["version"] || known?.name !== row["name"]) {
        throw new StoreError("schema");
      }
    });
    for (const migration of wanted.slice(applied.length)) {
      try {
        await rows(client, "BEGIN");
        await rows(client, migration.sql);
        await rows(
          client,
          "INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, $3::timestamptz)",
          [migration.version, migration.name, now().toISOString()],
        );
        await rows(client, "COMMIT");
      } catch (error) {
        await rows(client, "ROLLBACK").catch(ignore);
        const cause = translate(error);
        // A database that is down or slow is reported as that; anything else is the migration's doing.
        const outside = cause.problem === "unavailable" || cause.problem === "timeout";
        throw new StoreError(outside ? cause.problem : "migration_failed", {
          field: migration.name,
          sqlState: cause.sqlState,
        });
      }
    }
  }

  /** The one connection that listens for changes of approvals, while it is up. */
  let listener: Client | undefined;
  let connecting: Promise<void> | undefined;

  /**
   * Reads the approvals something waits for and ends the waits for those
   * that are no longer pending. The first reading of a wait also ends it
   * when there is no such approval. A database that cannot be reached right now
   * is waited out: the next reading may find it. Anything else it answers
   * ends the waits with that error.
   */
  async function look(ids: readonly string[], first = false): Promise<void> {
    if (ids.length === 0 || closing !== undefined) {
      return;
    }
    try {
      const found = await withClient((client) => rows(client, WAITED_FOR, [ids, first]));
      for (const approval of found.map(approvalOf)) {
        if (approval.status !== "pending") {
          waiters.settle(approval);
        }
      }
      // The first reading of a wait is for one id: without a row, there is nothing to wait for.
      if (first && found.length === 0) {
        ids.forEach((id) => {
          waiters.giveUp(id);
        });
      }
    } catch (error) {
      const problem = translate(error);
      if (!["unavailable", "timeout", "busy", "closed"].includes(problem.problem)) {
        waiters.fail(ids, problem);
      }
    }
  }

  /**
   * Opens the listening connection unless it is open or being opened. Never
   * rejects: without it, the periodic reading still finds every change.
   */
  function listen(): Promise<void> {
    if (listener !== undefined || closing !== undefined) {
      return Promise.resolve();
    }
    connecting ??= (async () => {
      const client = new Client(connection(statementTimeoutMs));
      const lost = (): void => {
        if (listener === client) {
          listener = undefined;
          // Once more at once; after that, the periodic reading tries again.
          void listen().then(() => look(waiters.ids()));
        }
        client.end().catch(ignore);
      };
      client.on("error", lost);
      client.on("end", lost);
      client.on("notification", (message) => {
        const id = message.payload;
        // The channel is shared by every schema of the database: only an id something waits for is read.
        if (message.channel === APPROVALS_CHANNEL && id !== undefined && waiters.has(id)) {
          void look([id]);
        }
      });
      try {
        await client.connect();
        await client.query(`LISTEN ${APPROVALS_CHANNEL}`);
        // The store may have been closed while the connection was being opened.
        if (isClosing()) {
          await client.end();
        } else {
          listener = client;
        }
      } catch {
        client.end().catch(ignore);
      }
    })().finally(() => {
      connecting = undefined;
    });
    return connecting;
  }

  /** Reads again, every so often, while something waits. */
  function keepLooking(): void {
    poll ??= setInterval(() => {
      // Also opens the listening connection again when it is down.
      void listen().then(() => look(waiters.ids()));
    }, approvalPollIntervalMs);
  }

  /** Runs a step that changes at most one approval and says whether it did. */
  function step(text: string, values: unknown[]): Promise<boolean> {
    return withClient(async (client) => (await rows(client, text, values)).length > 0);
  }

  return {
    migrate: () =>
      operation(async () => {
        // A connection of its own: migrations get more time than ordinary statements.
        const client = new Client(connection(migrationTimeoutMs));
        client.on("error", ignore);
        try {
          await client.connect();
          await applyMigrations(client);
        } finally {
          await client.end().catch(ignore);
        }
      }),

    schemaVersion: () => withClient((client) => currentVersion(client)),

    close: () => {
      if (closing === undefined) {
        closing = new Promise<void>((resolve) => {
          if (active === 0) {
            resolve();
          } else {
            drained = resolve;
          }
        })
          .then(() => connecting)
          .then(() => Promise.all([pool.end(), listener?.end()]))
          .then(ignore, ignore);
        waiters.close();
      }
      return closing;
    },

    appendAudit: async (event: AuditEventInput) => {
      const { fields, argsRedactedText, detailText } = prepareAuditEvent(event);
      // Refused here, before anything is sent, when the event is too large whatever precedes it.
      auditEventHash(null, fields);
      return withClient(async (client) => {
        await rows(client, "BEGIN");
        await rows(
          client,
          "SELECT pg_advisory_xact_lock($1, COALESCE(hashtext(current_schema()), 0))",
          [APPEND_LOCK],
        );
        // A statement of its own: it must see what was committed while the lock was awaited.
        const [last] = await rows(
          client,
          "SELECT hash FROM audit_events ORDER BY audit_events.seq DESC LIMIT 1",
        );
        const prevHash = last === undefined ? null : textOf(last, "hash");
        const hash = auditEventHash(prevHash, fields);
        const [inserted] = await rows(
          client,
          INSERT_AUDIT,
          auditValues(fields, argsRedactedText, detailText, prevHash, hash),
        );
        await rows(client, "COMMIT");
        return { ...fields, seq: integerOf({ ...inserted }, "seq"), prevHash, hash };
      });
    },

    listAudit: async (filter: AuditFilter) => {
      const wanted = prepareAuditFilter(filter);
      const found = await withClient((client) =>
        rows(client, LIST_AUDIT, [
          wanted.tool === undefined ? null : escapeText(wanted.tool),
          wanted.actor === undefined ? null : escapeText(wanted.actor),
          wanted.decision ?? null,
          wanted.since === undefined ? null : wanted.since.toISOString(),
          wanted.until === undefined ? null : wanted.until.toISOString(),
          wanted.limit,
        ]),
      );
      return found.map(auditRecordOf).reverse();
    },

    iterateAudit: (fromSeq?: number) => {
      async function* iterate(): AsyncGenerator<AuditEventRecord> {
        let next = prepareFromSeq(fromSeq);
        for (;;) {
          // One query per page, on a connection that goes back to the pool in between.
          const page = await withClient((client) =>
            rows(
              client,
              `SELECT ${AUDIT_COLUMNS} FROM audit_events WHERE audit_events.seq >= $1::bigint ORDER BY audit_events.seq LIMIT $2::integer`,
              [String(next), ITERATE_PAGE_SIZE],
            ),
          );
          for (const row of page) {
            const record = auditRecordOf(row);
            next = record.seq + 1;
            yield record;
          }
          if (page.length < ITERATE_PAGE_SIZE) {
            return;
          }
        }
      }
      return iterate();
    },

    auditHead: () =>
      withClient(async (client) => {
        const [last] = await rows(
          client,
          "SELECT seq::text AS seq, hash FROM audit_events ORDER BY audit_events.seq DESC LIMIT 1",
        );
        return last === undefined
          ? null
          : { seq: integerOf(last, "seq"), hash: textOf(last, "hash") };
      }),

    findGrant: async (fingerprint: string, actor: string, now: Date) => {
      checkLookup(fingerprint, actor);
      const at = checkNow(now).toISOString();
      return withClient(async (client) =>
        firstApproval(
          await rows(client, FIND_GRANT, [escapeText(fingerprint), escapeText(actor), at]),
        ),
      );
    },

    consumeGrant: async (id: string, instance: string, now: Date) => {
      checkApprovalId(id);
      checkInstance(instance);
      return step(CONSUME_GRANT, [id, instance, checkNow(now).toISOString(), APPROVALS_CHANNEL]);
    },

    findPending: async (fingerprint: string, actor: string, now: Date) => {
      checkLookup(fingerprint, actor);
      const at = checkNow(now).toISOString();
      return withClient(async (client) =>
        firstApproval(
          await rows(client, FIND_PENDING, [escapeText(fingerprint), escapeText(actor), at]),
        ),
      );
    },

    countPending: async (actor: string, now: Date) => {
      checkActor(actor);
      const at = checkNow(now).toISOString();
      return withClient(async (client) => {
        const [counted] = await rows(client, COUNT_PENDING, [escapeText(actor), at]);
        // An aggregate always answers with one row.
        return integerOf({ ...counted }, "count");
      });
    },

    createApproval: async (input: NewApproval) => {
      const { approval, argsRedactedText } = prepareApproval(input);
      return withClient(async (client) => {
        const [inserted] = await rows(
          client,
          INSERT_APPROVAL,
          approvalValues(approval, argsRedactedText),
        );
        // An insert that did not fail answers with the row.
        return approvalOf({ ...inserted });
      });
    },

    openApproval: async (input: NewApproval, maxPending: number) => {
      const { approval, argsRedactedText } = prepareApproval(input);
      const most = checkMaxPending(maxPending);
      const actor = escapeText(approval.actor);
      const at = approval.createdAt.toISOString();
      return withClient(async (client): Promise<OpenedApproval> => {
        await rows(client, "BEGIN");
        // One actor's calls take turns, whichever process they come from: what the lookup and
        // the count see cannot change before the insert is committed.
        await rows(
          client,
          "SELECT pg_advisory_xact_lock($1, COALESCE(hashtext(current_schema() || chr(10) || $2::text), 0))",
          [OPEN_APPROVAL_LOCK, actor],
        );
        // Statements of their own: they must see what was committed while the lock was awaited.
        const existing = firstApproval(
          await rows(client, FIND_PENDING, [escapeText(approval.fingerprint), actor, at]),
        );
        if (existing !== null) {
          await rows(client, "COMMIT");
          return { outcome: "existing", approval: existing };
        }
        const [counted] = await rows(client, COUNT_PENDING, [actor, at]);
        // An aggregate always answers with one row.
        if (integerOf({ ...counted }, "count") >= most) {
          await rows(client, "COMMIT");
          return { outcome: "limit", approval: null };
        }
        const [inserted] = await rows(
          client,
          INSERT_APPROVAL,
          approvalValues(approval, argsRedactedText),
        );
        await rows(client, "COMMIT");
        // An insert that did not fail answers with the row.
        return { outcome: "created", approval: approvalOf({ ...inserted }) };
      });
    },

    getApproval: async (id: string) => {
      checkApprovalId(id);
      return withClient(async (client) =>
        firstApproval(
          await rows(client, `SELECT ${APPROVAL_COLUMNS} FROM approvals WHERE id = $1::uuid`, [id]),
        ),
      );
    },

    listApprovals: async (filter: ApprovalFilter) => {
      const wanted = prepareApprovalFilter(filter);
      const found = await withClient((client) =>
        rows(client, LIST_APPROVALS, [
          wanted.actor === undefined ? null : escapeText(wanted.actor),
          wanted.status ?? null,
          wanted.at === undefined ? null : wanted.at.toISOString(),
          wanted.limit,
        ]),
      );
      return found.map(approvalOf);
    },

    decideApproval: async (id: string, decision: ApprovalDecision, now: Date) => {
      checkApprovalId(id);
      const event = prepareDecision(decision, now);
      const approve = event.type === "approve";
      return withClient(async (client): Promise<DecideResult> => {
        // In a transaction, so that a row that cannot be read back is left as it was: a
        // connection on which anything fails is closed, and what was open on it is undone.
        await rows(client, "BEGIN");
        const decided = firstApproval(
          await rows(client, DECIDE, [
            id,
            approve ? "approved" : "denied",
            event.approver,
            event.at.toISOString(),
            escapedOrNull(event.note ?? null),
            // The decision was checked: the end of its grant is a time.
            approve
              ? new Date(Number(grantExpiresAt(event.at, event.grantTtlSeconds))).toISOString()
              : null,
            approve && event.forbidSelfApproval,
            APPROVALS_CHANNEL,
          ]),
        );
        await rows(client, "COMMIT");
        if (decided !== null) {
          return { ok: true, approval: decided };
        }
        // Nothing changed. A statement of its own says why, from what is recorded now.
        const current = firstApproval(
          await rows(client, `SELECT ${APPROVAL_COLUMNS} FROM approvals WHERE id = $1::uuid`, [id]),
        );
        return current === null
          ? { ok: false, reason: "not_found", status: null }
          : decisionRefusal(current, event);
      });
    },

    cancelApproval: async (id: string, now: Date) => {
      checkApprovalId(id);
      return step(CANCEL, [id, checkNow(now).toISOString(), APPROVALS_CHANNEL]);
    },

    expireDue: async (now: Date) => {
      const at = checkNow(now).toISOString();
      return withClient(async (client) => {
        const [counted] = await rows(client, EXPIRE_DUE, [at, APPROVALS_CHANNEL]);
        // An aggregate always answers with one row.
        return integerOf({ ...counted }, "count");
      });
    },

    waitForChange: async (id: string, timeoutMs: number, signal: AbortSignal) => {
      checkWait(id, timeoutMs, signal);
      if (closing !== undefined) {
        throw new StoreError("closed");
      }
      if (signal.aborted) {
        return null;
      }
      if (timeoutMs === 0) {
        return withClient(async (client) =>
          firstApproval(await rows(client, WAITED_FOR, [[id], false])),
        );
      }
      // Registered first, then listened for, then read: a change made in between is not missed.
      const waiting = waiters.wait(id, timeoutMs, signal);
      if (waiters.has(id)) {
        keepLooking();
        void listen().then(() => look([id], true));
      }
      return waiting;
    },

    addApprover: async (name: string, tokenHash: string) => {
      checkApprover(name, tokenHash);
      return withClient(async (client) => {
        const [inserted] = await rows(
          client,
          `INSERT INTO approvers (id, name, token_hash, created_at)
             SELECT $1::uuid, $2, $3, $4::timestamptz
             WHERE (SELECT count(*) FROM approvers) < $5::integer
           RETURNING ${APPROVER_COLUMNS}`,
          [newId(), name, tokenHash, now().toISOString(), MAX_APPROVERS],
        );
        if (inserted === undefined) {
          throw new StoreError("full", { field: "approvers" });
        }
        return approverOf(inserted);
      });
    },

    findApproverByTokenHash: async (hash: string) => {
      checkTokenHash(hash);
      return withClient(async (client) => {
        const [found] = await rows(
          client,
          `SELECT ${APPROVER_COLUMNS} FROM approvers WHERE token_hash = $1 AND disabled_at IS NULL`,
          [hash],
        );
        return found === undefined ? null : approverOf(found);
      });
    },

    listApprovers: () =>
      withClient(async (client) => {
        const found = await rows(
          client,
          `SELECT ${APPROVER_COLUMNS} FROM approvers ORDER BY name COLLATE "C" LIMIT $1::integer`,
          [MAX_APPROVERS],
        );
        return found.map(approverOf);
      }),

    disableApprover: async (name: string) => {
      checkApproverName(name);
      return withClient(async (client) => {
        const changed = await rows(
          client,
          `UPDATE approvers SET disabled_at = COALESCE(disabled_at, $2::timestamptz)
             WHERE name = $1 RETURNING name`,
          [name, now().toISOString()],
        );
        return changed.length > 0;
      });
    },
  };
}
