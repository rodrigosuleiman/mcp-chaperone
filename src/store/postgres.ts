import { randomUUID } from "node:crypto";

import { Client, DatabaseError, Pool } from "pg";
import type { ClientConfig, PoolClient } from "pg";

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
import { StoreError } from "./types.js";
import type {
  Approver,
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
  AuditFilter,
  Store,
  StoreProblem,
} from "./types.js";

/** The most connections one process ever holds open. */
export const MAX_POOL_CONNECTIONS = 5;
export const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
export const DEFAULT_STATEMENT_TIMEOUT_MS = 10_000;
export const DEFAULT_MIGRATION_TIMEOUT_MS = 60_000;
/** Longest delay a timer takes, in milliseconds. */
const MAX_TIMEOUT_MS = 2_147_483_647;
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
      closing ??= new Promise<void>((resolve) => {
        if (active === 0) {
          resolve();
        } else {
          drained = resolve;
        }
      }).then(() => pool.end().catch(ignore));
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
