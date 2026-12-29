import { createHash } from "node:crypto";

import { canonicalize, CanonicalizationError } from "../canonical/index.js";

import {
  AUDIT_DECISIONS,
  AUDIT_EVENT_TYPES,
  AUDIT_OUTCOMES,
  DEFAULT_AUDIT_LIST_LIMIT,
  MAX_AUDIT_EVENT_LENGTH,
  MAX_AUDIT_INTEGER,
  MAX_AUDIT_JSON_DEPTH,
  MAX_AUDIT_LIST_LIMIT,
  StoreError,
} from "./types.js";
import type {
  AuditDecision,
  AuditEventFields,
  AuditEventInput,
  AuditEventRecord,
  AuditFilter,
  JsonValue,
} from "./types.js";

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const APPROVER_NAME = /^[a-z0-9-]{1,64}$/;
/** Printable ASCII without spaces: what a digest in hex or base64 is made of. */
const TOKEN_HASH = /^[\x21-\x7e]{1,256}$/;

type TextField =
  | "actor"
  | "osUser"
  | "clientName"
  | "clientVersion"
  | "protocolVersion"
  | "upstream"
  | "requestId"
  | "tool"
  | "argsFingerprint"
  | "ruleId"
  | "policyHash"
  | "decidedBy"
  | "traceId";
type UuidField = "gatewayInstance" | "callId" | "approvalId";
type IntegerField = "durationMs" | "resultBytes";

export function invalid(field: string): StoreError {
  return new StoreError("invalid_input", { field });
}

/** Times outside the years 1 to 9999 have no four-digit ISO 8601 form. */
const EARLIEST = new Date("0001-01-01T00:00:00.000Z").getTime();
const LATEST = new Date("9999-12-31T23:59:59.999Z").getTime();

export function isValidDate(value: unknown): value is Date {
  if (!(value instanceof Date)) {
    return false;
  }
  const time = value.getTime();
  // NaN fails both comparisons.
  return time >= EARLIEST && time <= LATEST;
}

function optionalText(input: AuditEventInput, field: TextField): string | null {
  const value: unknown = input[field];
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== "string") {
    throw invalid(field);
  }
  return value;
}

function optionalUuid(input: AuditEventInput, field: UuidField): string | null {
  const value: unknown = input[field];
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== "string" || !UUID.test(value)) {
    throw invalid(field);
  }
  return value;
}

function optionalInteger(input: AuditEventInput, field: IntegerField): number | null {
  const value: unknown = input[field];
  if (value === undefined || value === null) {
    return null;
  }
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > MAX_AUDIT_INTEGER
  ) {
    throw invalid(field);
  }
  return value;
}

function optionalMember<T extends string>(
  value: unknown,
  allowed: readonly T[],
  field: string,
): T | null {
  if (value === undefined || value === null) {
    return null;
  }
  const found = allowed.find((candidate) => candidate === value);
  if (found === undefined) {
    throw invalid(field);
  }
  return found;
}

/** How deep the arrays and objects of a JSON text nest. The text is known to be valid JSON. */
export function jsonDepth(text: string): number {
  let depth = 0;
  let deepest = 0;
  let inString = false;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (inString) {
      if (code === 0x5c) {
        // The character after a backslash is never the end of the string.
        index += 1;
      } else if (code === 0x22) {
        inString = false;
      }
    } else if (code === 0x22) {
      inString = true;
    } else if (code === 0x5b || code === 0x7b) {
      depth += 1;
      deepest = Math.max(deepest, depth);
    } else if (code === 0x5d || code === 0x7d) {
      depth -= 1;
    }
  }
  return deepest;
}

/**
 * The canonical text of a JSON field, or `null` when the field is absent.
 * Whatever is recorded is read back from this text, so the caller's value is
 * never kept and is never recorded in any other spelling.
 */
export function jsonText(value: unknown, field: string): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  let text: string;
  try {
    text = canonicalize(value, { maxLength: MAX_AUDIT_EVENT_LENGTH });
  } catch (error) {
    if (error instanceof CanonicalizationError) {
      throw error.problem === "too_long" ? new StoreError("too_large", { field }) : invalid(field);
    }
    throw error;
  }
  if (jsonDepth(text) > MAX_AUDIT_JSON_DEPTH) {
    throw invalid(field);
  }
  return text;
}

/** An event that was checked and is ready to be recorded. */
export interface PreparedEvent {
  /** Every field, with `null` for those that have no value. The JSON fields are copies. */
  readonly fields: AuditEventFields;
  /** Canonical text of `argsRedacted`, `null` when absent. */
  readonly argsRedactedText: string | null;
  /** Canonical text of `detail`, `null` when absent. */
  readonly detailText: string | null;
}

/**
 * Checks an event and puts it in the one form both drivers record. Throws a
 * {@link StoreError} (`invalid_input` with the field's name, or `too_large`)
 * for an event that cannot be recorded as it is: nothing is ever cut,
 * converted or guessed here.
 */
export function prepareAuditEvent(input: AuditEventInput): PreparedEvent {
  if (typeof input.id !== "string" || !UUID.test(input.id)) {
    throw invalid("id");
  }
  if (!isValidDate(input.ts)) {
    throw invalid("ts");
  }
  const eventType = optionalMember(input.eventType, AUDIT_EVENT_TYPES, "eventType");
  if (eventType === null) {
    throw invalid("eventType");
  }
  const argsTruncated: unknown = input.argsTruncated;
  if (argsTruncated !== undefined && argsTruncated !== null && typeof argsTruncated !== "boolean") {
    throw invalid("argsTruncated");
  }
  const argsRedactedText = jsonText(input.argsRedacted, "argsRedacted");
  const detailText = jsonText(input.detail, "detail");
  const fields: AuditEventFields = {
    id: input.id,
    ts: new Date(input.ts.getTime()),
    eventType,
    gatewayInstance: optionalUuid(input, "gatewayInstance"),
    actor: optionalText(input, "actor"),
    osUser: optionalText(input, "osUser"),
    clientName: optionalText(input, "clientName"),
    clientVersion: optionalText(input, "clientVersion"),
    protocolVersion: optionalText(input, "protocolVersion"),
    upstream: optionalText(input, "upstream"),
    callId: optionalUuid(input, "callId"),
    requestId: optionalText(input, "requestId"),
    tool: optionalText(input, "tool"),
    argsRedacted: argsRedactedText === null ? null : (JSON.parse(argsRedactedText) as JsonValue),
    argsTruncated: argsTruncated ?? null,
    argsFingerprint: optionalText(input, "argsFingerprint"),
    decision: optionalMember(input.decision, AUDIT_DECISIONS, "decision"),
    ruleId: optionalText(input, "ruleId"),
    policyHash: optionalText(input, "policyHash"),
    approvalId: optionalUuid(input, "approvalId"),
    decidedBy: optionalText(input, "decidedBy"),
    outcome: optionalMember(input.outcome, AUDIT_OUTCOMES, "outcome"),
    durationMs: optionalInteger(input, "durationMs"),
    resultBytes: optionalInteger(input, "resultBytes"),
    traceId: optionalText(input, "traceId"),
    detail: detailText === null ? null : (JSON.parse(detailText) as JsonValue),
  };
  return { fields, argsRedactedText, detailText };
}

/**
 * An event under the column names of the audit table: every field present
 * (`null` when it has no value) and `ts` as an ISO 8601 string in UTC with
 * milliseconds. This is the form the hash covers and the form an event has
 * wherever it is written as JSON. Nothing is checked: a field holds whatever
 * the event holds, and a time that is not one is written as `null`.
 */
export function auditEventColumns(event: AuditEventInput): Record<string, JsonValue> {
  return {
    id: event.id,
    ts: Number.isNaN(event.ts.getTime()) ? null : event.ts.toISOString(),
    event_type: event.eventType,
    gateway_instance: event.gatewayInstance ?? null,
    actor: event.actor ?? null,
    os_user: event.osUser ?? null,
    client_name: event.clientName ?? null,
    client_version: event.clientVersion ?? null,
    protocol_version: event.protocolVersion ?? null,
    upstream: event.upstream ?? null,
    call_id: event.callId ?? null,
    request_id: event.requestId ?? null,
    tool: event.tool ?? null,
    args_redacted: event.argsRedacted ?? null,
    args_truncated: event.argsTruncated ?? null,
    args_fingerprint: event.argsFingerprint ?? null,
    decision: event.decision ?? null,
    rule_id: event.ruleId ?? null,
    policy_hash: event.policyHash ?? null,
    approval_id: event.approvalId ?? null,
    decided_by: event.decidedBy ?? null,
    outcome: event.outcome ?? null,
    duration_ms: event.durationMs ?? null,
    result_bytes: event.resultBytes ?? null,
    trace_id: event.traceId ?? null,
    detail: event.detail ?? null,
  };
}

/**
 * A recorded event as it is written wherever the trail leaves the store as
 * JSON: its position first, then the event under the column names of the
 * audit table, then the previous hash and its own.
 */
export function auditRecordColumns(record: AuditEventRecord): Record<string, JsonValue> {
  return {
    seq: record.seq,
    ...auditEventColumns(record),
    prev_hash: record.prevHash,
    hash: record.hash,
  };
}

/**
 * The hash that chains an event to the one before it: SHA-256, in lower-case
 * hex, over the previous event's hash (nothing for the first event), a line
 * feed, and the canonical JSON of the event. The event is written with the
 * column names of the audit table, every field present (`null` when it has
 * no value), `ts` as an ISO 8601 string in UTC with milliseconds, and
 * `prev_hash` as recorded. The position and the hash itself are not part of it.
 *
 * Throws a {@link StoreError} (`too_large`) for an event whose canonical text
 * is longer than {@link MAX_AUDIT_EVENT_LENGTH}.
 */
export function auditEventHash(prevHash: string | null, fields: AuditEventFields): string {
  let text: string;
  try {
    text = canonicalize(
      { ...auditEventColumns(fields), prev_hash: prevHash },
      { maxLength: MAX_AUDIT_EVENT_LENGTH },
    );
  } catch (error) {
    // The fields were checked one by one: only the length of the whole can be wrong.
    if (error instanceof CanonicalizationError) {
      throw new StoreError("too_large");
    }
    throw error;
  }
  return createHash("sha256")
    .update(`${prevHash ?? ""}\n${text}`, "utf8")
    .digest("hex");
}

/** A filter that was checked, with the limit filled in. */
export interface PreparedFilter {
  readonly tool: string | undefined;
  readonly actor: string | undefined;
  readonly decision: AuditDecision | undefined;
  readonly since: Date | undefined;
  readonly until: Date | undefined;
  readonly limit: number;
}

function filterText(value: unknown, field: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw invalid(field);
  }
  return value;
}

function filterDate(value: unknown, field: string): Date | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!isValidDate(value)) {
    throw invalid(field);
  }
  return value;
}

/** Checks a filter. Throws a {@link StoreError} (`invalid_input`) naming the condition that is wrong. */
export function prepareAuditFilter(filter: AuditFilter): PreparedFilter {
  const limit: unknown = filter.limit ?? DEFAULT_AUDIT_LIST_LIMIT;
  if (
    typeof limit !== "number" ||
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > MAX_AUDIT_LIST_LIMIT
  ) {
    throw invalid("limit");
  }
  return {
    tool: filterText(filter.tool, "tool"),
    actor: filterText(filter.actor, "actor"),
    decision: optionalMember(filter.decision, AUDIT_DECISIONS, "decision") ?? undefined,
    since: filterDate(filter.since, "since"),
    until: filterDate(filter.until, "until"),
    limit,
  };
}

/** The first position `iterateAudit` reads from. Throws a {@link StoreError} for anything but a position. */
export function prepareFromSeq(fromSeq: number | undefined): number {
  const value: unknown = fromSeq ?? 1;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw invalid("fromSeq");
  }
  return value;
}

/** Checks what `addApprover` was given. Throws a {@link StoreError} (`invalid_input`). */
export function checkApprover(name: unknown, tokenHash: unknown): void {
  if (typeof name !== "string" || !APPROVER_NAME.test(name)) {
    throw invalid("name");
  }
  checkTokenHash(tokenHash);
}

/** Checks a token hash. Throws a {@link StoreError} (`invalid_input`). */
export function checkTokenHash(tokenHash: unknown): void {
  if (typeof tokenHash !== "string" || !TOKEN_HASH.test(tokenHash)) {
    throw invalid("tokenHash");
  }
}

/** Checks an approver name used to look one up. Throws a {@link StoreError} (`invalid_input`). */
export function checkApproverName(name: unknown): void {
  if (typeof name !== "string" || !APPROVER_NAME.test(name)) {
    throw invalid("name");
  }
}
