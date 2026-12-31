import {
  APPROVAL_STATUSES,
  MAX_ALLOWED_APPROVERS,
  pendingExpiresAt,
  statusAt,
  transition,
} from "../approval/index.js";
import type { ApprovalEvent, ApprovalState, ApprovalStatus } from "../approval/index.js";
import { canonicalize } from "../canonical/index.js";

import { invalid, isValidDate, jsonText, UUID } from "./event.js";
import {
  DEFAULT_APPROVAL_LIST_LIMIT,
  MAX_APPROVAL_LENGTH,
  MAX_APPROVAL_LIST_LIMIT,
  StoreError,
} from "./types.js";
import type {
  Approval,
  ApprovalDecision,
  ApprovalFilter,
  DecideResult,
  JsonValue,
  NewApproval,
} from "./types.js";

/** Longest delay a timer takes, in milliseconds. */
export const MAX_WAIT_MS = 2_147_483_647;

type TextField = "actor" | "upstream" | "tool" | "fingerprint" | "ruleId" | "policyHash";

function requiredText(input: NewApproval, field: TextField): string {
  const value: unknown = input[field];
  if (typeof value !== "string") {
    throw invalid(field);
  }
  return value;
}

/** A copy the caller may change without changing what the store holds. */
export function copyApproval(approval: Approval): Approval {
  const copy = (time: Date | null): Date | null =>
    time === null ? null : new Date(time.getTime());
  return {
    id: approval.id,
    createdAt: new Date(approval.createdAt.getTime()),
    expiresAt: new Date(approval.expiresAt.getTime()),
    status: approval.status,
    actor: approval.actor,
    upstream: approval.upstream,
    tool: approval.tool,
    fingerprint: approval.fingerprint,
    argsRedacted: structuredClone(approval.argsRedacted),
    argsTruncated: approval.argsTruncated,
    ruleId: approval.ruleId,
    policyHash: approval.policyHash,
    reason: approval.reason,
    allowedApprovers: approval.allowedApprovers === null ? null : [...approval.allowedApprovers],
    decidedBy: approval.decidedBy,
    decidedAt: copy(approval.decidedAt),
    decisionNote: approval.decisionNote,
    grantExpiresAt: copy(approval.grantExpiresAt),
    consumedAt: copy(approval.consumedAt),
    consumedByInstance: approval.consumedByInstance,
  };
}

/** An approval that was checked and is ready to be recorded as pending. */
export interface PreparedApproval {
  readonly approval: Approval;
  /** Canonical text of `argsRedacted`. */
  readonly argsRedactedText: string;
}

/**
 * Checks an approval to create and puts it in the one form both drivers
 * record. Throws a {@link StoreError} (`invalid_input` with the field's
 * name, or `too_large`) for one that cannot be recorded as it is: nothing is
 * cut, converted or guessed here.
 */
export function prepareApproval(input: NewApproval): PreparedApproval {
  if (typeof input.id !== "string" || !UUID.test(input.id)) {
    throw invalid("id");
  }
  if (!isValidDate(input.createdAt)) {
    throw invalid("createdAt");
  }
  const createdAt = new Date(input.createdAt.getTime());
  const expiresAt = pendingExpiresAt(createdAt, input.ttlSeconds);
  if (expiresAt === null) {
    throw invalid("ttlSeconds");
  }
  const argsRedactedText = jsonText(input.argsRedacted, "argsRedacted");
  if (argsRedactedText === null) {
    throw invalid("argsRedacted");
  }
  const argsTruncated: unknown = input.argsTruncated ?? false;
  if (typeof argsTruncated !== "boolean") {
    throw invalid("argsTruncated");
  }
  const reason: unknown = input.reason ?? null;
  if (reason !== null && typeof reason !== "string") {
    throw invalid("reason");
  }
  const listed: unknown = input.allowedApprovers ?? null;
  if (
    listed !== null &&
    (!Array.isArray(listed) ||
      listed.length > MAX_ALLOWED_APPROVERS ||
      !listed.every((name) => typeof name === "string"))
  ) {
    throw invalid("allowedApprovers");
  }
  const approval: Approval = {
    id: input.id,
    createdAt,
    expiresAt,
    status: "pending",
    actor: requiredText(input, "actor"),
    upstream: requiredText(input, "upstream"),
    tool: requiredText(input, "tool"),
    fingerprint: requiredText(input, "fingerprint"),
    argsRedacted: JSON.parse(argsRedactedText) as JsonValue,
    argsTruncated,
    ruleId: requiredText(input, "ruleId"),
    policyHash: requiredText(input, "policyHash"),
    reason,
    allowedApprovers: listed === null ? null : [...listed],
    decidedBy: null,
    decidedAt: null,
    decisionNote: null,
    grantExpiresAt: null,
    consumedAt: null,
    consumedByInstance: null,
  };
  try {
    canonicalize(
      [
        approval.actor,
        approval.upstream,
        approval.tool,
        approval.fingerprint,
        approval.argsRedacted,
        approval.ruleId,
        approval.policyHash,
        approval.reason,
        approval.allowedApprovers,
      ],
      { maxLength: MAX_APPROVAL_LENGTH },
    );
  } catch {
    // The fields were checked one by one: only the length of the whole can be wrong.
    throw new StoreError("too_large");
  }
  return { approval, argsRedactedText };
}

/** Checks the id of an approval. Throws a {@link StoreError} (`invalid_input`). */
export function checkApprovalId(id: unknown): void {
  if (typeof id !== "string" || !UUID.test(id)) {
    throw invalid("id");
  }
}

/** A copy of the time an operation is asked to happen at. Throws a {@link StoreError} (`invalid_input`). */
export function checkNow(now: unknown): Date {
  if (!isValidDate(now)) {
    throw invalid("now");
  }
  return new Date(now.getTime());
}

/** Checks what a lookup by call is given. Throws a {@link StoreError} (`invalid_input`). */
export function checkLookup(fingerprint: unknown, actor: unknown): void {
  if (typeof fingerprint !== "string") {
    throw invalid("fingerprint");
  }
  checkActor(actor);
}

/** Checks an actor to look approvals up by. Throws a {@link StoreError} (`invalid_input`). */
export function checkActor(actor: unknown): void {
  if (typeof actor !== "string") {
    throw invalid("actor");
  }
}

/** Checks the most approvals an actor may have pending. Throws a {@link StoreError} (`invalid_input`). */
export function checkMaxPending(maxPending: unknown): number {
  if (typeof maxPending !== "number" || !Number.isSafeInteger(maxPending) || maxPending < 1) {
    throw invalid("maxPending");
  }
  return maxPending;
}

/** Checks the gateway instance that uses a grant. Throws a {@link StoreError} (`invalid_input`). */
export function checkInstance(instance: unknown): void {
  if (typeof instance !== "string" || !UUID.test(instance)) {
    throw invalid("instance");
  }
}

/** A decision as a step of the state machine. */
export type DecisionEvent = Extract<ApprovalEvent, { type: "approve" | "deny" }>;

/** An approval that anybody may decide at any time: what is left to refuse is the decision itself. */
const DECIDABLE: ApprovalState = Object.freeze({
  status: "pending",
  actor: "",
  expiresAt: new Date("9999-12-31T23:59:59.999Z"),
  allowedApprovers: null,
  decidedBy: null,
  decidedAt: null,
  decisionNote: null,
  grantExpiresAt: null,
  consumedAt: null,
  consumedByInstance: null,
});

/**
 * Checks a decision and the time it is taken at, and gives the step of the
 * state machine it is. What the state machine cannot read, the store does
 * not take: throws a {@link StoreError} (`invalid_input`, field `now` or
 * `decision`).
 */
export function prepareDecision(decision: ApprovalDecision, now: Date): DecisionEvent {
  const at = checkNow(now);
  const given: unknown = decision;
  if (typeof given !== "object" || given === null) {
    throw invalid("decision");
  }
  let event: DecisionEvent;
  if (decision.action === "approve") {
    event = {
      type: "approve",
      at,
      approver: decision.approver,
      note: decision.note ?? null,
      grantTtlSeconds: decision.grantTtlSeconds,
      forbidSelfApproval: decision.forbidSelfApproval,
    };
  } else if ((decision.action as unknown) === "deny") {
    event = { type: "deny", at, approver: decision.approver, note: decision.note ?? null };
  } else {
    throw invalid("decision");
  }
  const probe = transition(DECIDABLE, event);
  if (!probe.ok && probe.reason === "invalid_input") {
    throw invalid("decision");
  }
  return event;
}

/**
 * Why a decision that was not recorded was refused, in the order the state
 * machine gives its reasons: who may decide comes before what there is to
 * decide.
 */
export function decisionRefusal(approval: Approval, event: DecisionEvent): DecideResult {
  const status = statusAt(approval, event.at);
  if (approval.allowedApprovers !== null && !approval.allowedApprovers.includes(event.approver)) {
    return { ok: false, reason: "approver_not_allowed", status };
  }
  if (event.type === "approve" && event.forbidSelfApproval && event.approver === approval.actor) {
    return { ok: false, reason: "self_approval", status };
  }
  return { ok: false, reason: "conflict", status };
}

/** A filter that was checked, with the limit filled in. */
export interface PreparedApprovalFilter {
  readonly status: ApprovalStatus | undefined;
  readonly actor: string | undefined;
  readonly at: Date | undefined;
  readonly limit: number;
}

/** Checks a filter. Throws a {@link StoreError} (`invalid_input`) naming the condition that is wrong. */
export function prepareApprovalFilter(filter: ApprovalFilter): PreparedApprovalFilter {
  const limit: unknown = filter.limit ?? DEFAULT_APPROVAL_LIST_LIMIT;
  if (
    typeof limit !== "number" ||
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > MAX_APPROVAL_LIST_LIMIT
  ) {
    throw invalid("limit");
  }
  const status: unknown = filter.status;
  if (status !== undefined && !APPROVAL_STATUSES.some((known) => known === status)) {
    throw invalid("status");
  }
  const actor: unknown = filter.actor;
  if (actor !== undefined && typeof actor !== "string") {
    throw invalid("actor");
  }
  const at: unknown = filter.at;
  if (at !== undefined && !isValidDate(at)) {
    throw invalid("at");
  }
  return {
    status: status as ApprovalStatus | undefined,
    actor,
    at: at === undefined ? undefined : new Date(at.getTime()),
    limit,
  };
}

/** Checks what `waitForChange` is given. Throws a {@link StoreError} (`invalid_input`). */
export function checkWait(id: unknown, timeoutMs: unknown, signal: unknown): void {
  checkApprovalId(id);
  if (
    typeof timeoutMs !== "number" ||
    !Number.isInteger(timeoutMs) ||
    timeoutMs < 0 ||
    timeoutMs > MAX_WAIT_MS
  ) {
    throw invalid("timeoutMs");
  }
  if (!(signal instanceof AbortSignal)) {
    throw invalid("signal");
  }
}

/** Checks how many calls a store lets wait. Throws a {@link StoreError} (`invalid_input`). */
export function checkMaxWaiters(maxWaiters: number): number {
  if (!Number.isSafeInteger(maxWaiters) || maxWaiters < 1) {
    throw invalid("maxWaiters");
  }
  return maxWaiters;
}

/** The calls of `waitForChange` that have not ended, by the approval they wait for. */
export interface Waiters {
  /** How many calls are waiting. */
  readonly size: number;
  /**
   * Waits for {@link Waiters.settle} on this id. Resolves with `null` after
   * `timeoutMs`, or when `signal` aborts or is aborted already. Rejects with
   * `busy` when as many calls as the store lets wait are waiting, and with
   * `closed` once closed.
   */
  wait(id: string, timeoutMs: number, signal: AbortSignal): Promise<Approval | null>;
  /** Ends every wait for this approval with a copy of it. */
  settle(approval: Approval): void;
  /** Ends every wait for this id with `null`: there is nothing to wait for. */
  giveUp(id: string): void;
  /** Ends every wait for these approvals with an error. */
  fail(ids: readonly string[], error: StoreError): void;
  /** Whether anything waits for this approval. */
  has(id: string): boolean;
  /** The approvals something waits for. At most as many as calls may wait. */
  ids(): string[];
  /** Ends every wait with `closed`, and every later one too. */
  close(): void;
}

interface Waiter {
  readonly end: (result: Approval | null | StoreError) => void;
}

/**
 * `idle` is called every time the last wait ends: whatever was kept running
 * for those who waited can stop.
 */
export function createWaiters(maxWaiters: number, idle: () => void = () => undefined): Waiters {
  const waiting = new Map<string, Set<Waiter>>();
  let size = 0;
  let closed = false;

  function endAll(id: string, result: () => Approval | null | StoreError): void {
    // Copied first: ending a wait removes it from the set.
    for (const waiter of [...(waiting.get(id) ?? [])]) {
      waiter.end(result());
    }
  }

  return {
    get size() {
      return size;
    },

    wait: (id, timeoutMs, signal) => {
      if (closed) {
        return Promise.reject(new StoreError("closed"));
      }
      if (signal.aborted) {
        return Promise.resolve(null);
      }
      if (size >= maxWaiters) {
        return Promise.reject(new StoreError("busy"));
      }
      return new Promise<Approval | null>((resolve, reject) => {
        const waiters = waiting.get(id) ?? new Set<Waiter>();
        waiting.set(id, waiters);
        const onAbort = (): void => {
          waiter.end(null);
        };
        const timer = setTimeout(onAbort, timeoutMs);
        const waiter: Waiter = {
          end: (result) => {
            clearTimeout(timer);
            signal.removeEventListener("abort", onAbort);
            waiters.delete(waiter);
            if (waiters.size === 0) {
              waiting.delete(id);
            }
            size -= 1;
            if (size === 0) {
              idle();
            }
            if (result instanceof StoreError) {
              reject(result);
            } else {
              resolve(result);
            }
          },
        };
        waiters.add(waiter);
        size += 1;
        signal.addEventListener("abort", onAbort, { once: true });
      });
    },

    settle: (approval) => {
      endAll(approval.id, () => copyApproval(approval));
    },

    giveUp: (id) => {
      endAll(id, () => null);
    },

    fail: (ids, error) => {
      for (const id of ids) {
        endAll(id, () => error);
      }
    },

    has: (id) => waiting.has(id),
    ids: () => [...waiting.keys()],

    close: () => {
      closed = true;
      for (const id of [...waiting.keys()]) {
        endAll(id, () => new StoreError("closed"));
      }
    },
  };
}
