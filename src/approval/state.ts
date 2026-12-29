/**
 * The life of an approval, as a pure state machine: no I/O and no clock. The
 * time of every step is handed in by the caller.
 *
 * ```
 *                 +----------> denied
 *                 |
 * pending --------+----------> approved ------> consumed
 *                 |                 |
 *                 +----------> expired <-------+ (the grant ran out unused)
 *                 |
 *                 +----------> cancelled
 * ```
 *
 * `denied`, `expired`, `cancelled` and `consumed` are final: nothing leaves
 * them.
 */

export const APPROVAL_STATUSES = [
  "pending",
  "approved",
  "denied",
  "expired",
  "cancelled",
  "consumed",
] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];

const TRANSITIONS: Readonly<Record<ApprovalStatus, readonly ApprovalStatus[]>> = Object.freeze({
  pending: Object.freeze(["approved", "denied", "expired", "cancelled"] as const),
  approved: Object.freeze(["consumed", "expired"] as const),
  denied: Object.freeze([]),
  expired: Object.freeze([]),
  cancelled: Object.freeze([]),
  consumed: Object.freeze([]),
});

/** Longest note a decision carries, in UTF-16 code units. */
export const MAX_DECISION_NOTE_LENGTH = 1_000;

/**
 * Most approvers an approval may list. Every decision looks the approver up
 * in the list, so the list has an end here, whoever wrote it.
 */
export const MAX_ALLOWED_APPROVERS = 1_000;

/** The names approvers are registered under. */
const APPROVER_NAME = /^[a-z0-9-]{1,64}$/;
/** An identifier of a gateway instance: a UUID in the lower-case form with hyphens. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Times outside the years 1 to 9999 have no four-digit ISO 8601 form, and no store keeps them. */
const EARLIEST = new Date("0001-01-01T00:00:00.000Z").getTime();
const LATEST = Date.UTC(9999, 11, 31, 23, 59, 59, 999);

function isStatus(value: unknown): value is ApprovalStatus {
  return typeof value === "string" && Object.hasOwn(TRANSITIONS, value);
}

function isTime(value: unknown): value is Date {
  if (!(value instanceof Date)) {
    return false;
  }
  const time = value.getTime();
  return time >= EARLIEST && time <= LATEST;
}

/** Whether nothing leaves this status. Anything that is not a status counts as final. */
export function isFinalStatus(status: ApprovalStatus): boolean {
  return !isStatus(status) || TRANSITIONS[status].length === 0;
}

/** Whether the diagram has an arrow from `from` to `to`. */
export function canTransition(from: ApprovalStatus, to: ApprovalStatus): boolean {
  return isStatus(from) && TRANSITIONS[from].includes(to);
}

function after(start: Date, seconds: number): Date | null {
  if (!isTime(start) || !Number.isSafeInteger(seconds) || seconds < 1) {
    return null;
  }
  const time = start.getTime();
  // Compared before multiplying: a large number of seconds leaves the safe integers as milliseconds.
  if (seconds > (LATEST - time) / 1_000) {
    return null;
  }
  return new Date(time + seconds * 1_000);
}

/**
 * When a pending approval stops being decidable: `ttlSeconds` after it was
 * created. `null` when the time is not usable, `ttlSeconds` is not a whole
 * number of at least 1, or the result is past the year 9999.
 */
export function pendingExpiresAt(createdAt: Date, ttlSeconds: number): Date | null {
  return after(createdAt, ttlSeconds);
}

/**
 * When a grant stops being usable: `grantTtlSeconds` after the approval was
 * decided. `null` under the conditions of {@link pendingExpiresAt}.
 */
export function grantExpiresAt(decidedAt: Date, grantTtlSeconds: number): Date | null {
  return after(decidedAt, grantTtlSeconds);
}

/** What the state machine reads and writes of an approval. A record may carry more. */
export interface ApprovalState {
  readonly status: ApprovalStatus;
  /** On whose behalf the call was made. */
  readonly actor: string;
  /** From this time on a pending approval can no longer be decided. */
  readonly expiresAt: Date;
  /**
   * The only approvers who may decide; `null`: any approver. An empty list:
   * nobody. At most {@link MAX_ALLOWED_APPROVERS} names.
   */
  readonly allowedApprovers: readonly string[] | null;
  readonly decidedBy: string | null;
  readonly decidedAt: Date | null;
  readonly decisionNote: string | null;
  /** From this time on an approved call can no longer be forwarded. Set by the approval. */
  readonly grantExpiresAt: Date | null;
  readonly consumedAt: Date | null;
  /** The gateway instance that forwarded the call. */
  readonly consumedByInstance: string | null;
}

/** One step in the life of an approval. `at` is the time the step is taken. */
export type ApprovalEvent =
  | {
      readonly type: "approve";
      readonly at: Date;
      /** The registered name of the approver who decides. */
      readonly approver: string;
      readonly note?: string | null | undefined;
      /** How long the call may be forwarded after this decision. */
      readonly grantTtlSeconds: number;
      /** Whether the approver named like the actor is refused. */
      readonly forbidSelfApproval: boolean;
    }
  | {
      readonly type: "deny";
      readonly at: Date;
      readonly approver: string;
      readonly note?: string | null | undefined;
    }
  | { readonly type: "cancel"; readonly at: Date }
  | { readonly type: "expire"; readonly at: Date }
  | {
      readonly type: "consume";
      readonly at: Date;
      /** The gateway instance that is about to forward the call. */
      readonly instance: string;
    };

/**
 * Why a step was refused.
 *
 * - `invalid_state`: the approval itself cannot be read (a status that does
 *   not exist, a time that is not one, an approved one without the end of its
 *   grant, more than {@link MAX_ALLOWED_APPROVERS} approvers listed). Nothing
 *   is decided about it.
 * - `invalid_input`: the step cannot be read (its time, the approver's name,
 *   the note, the grant's duration, the instance).
 * - `approver_not_allowed`: the approval names who may decide, and this
 *   approver is not among them.
 * - `self_approval`: the approver has the actor's name and that is forbidden.
 * - `wrong_status`: the diagram has no such arrow from the status the
 *   approval has at that time. A pending approval past its expiry, and an
 *   approved one past the end of its grant, have the status `expired`.
 * - `not_due`: it was asked to expire before its time.
 */
export type TransitionRefusal =
  | "invalid_state"
  | "invalid_input"
  | "approver_not_allowed"
  | "self_approval"
  | "wrong_status"
  | "not_due";

export type TransitionResult<A extends ApprovalState> =
  | {
      readonly ok: true;
      /** The approval after the step: a frozen copy. The one given is left as it was. */
      readonly approval: A;
    }
  | {
      readonly ok: false;
      readonly reason: TransitionRefusal;
      /** The status the approval has at the time of the step; `null` when that cannot be told. */
      readonly status: ApprovalStatus | null;
    };

function readable(approval: ApprovalState): boolean {
  const allowed: unknown = approval.allowedApprovers;
  return (
    isStatus(approval.status) &&
    typeof approval.actor === "string" &&
    isTime(approval.expiresAt) &&
    (allowed === null ||
      (Array.isArray(allowed) &&
        allowed.length <= MAX_ALLOWED_APPROVERS &&
        allowed.every((name) => typeof name === "string"))) &&
    (approval.status !== "approved" || isTime(approval.grantExpiresAt))
  );
}

function statusOf(approval: ApprovalState, now: Date): ApprovalStatus {
  let end: Date | null = null;
  if (approval.status === "pending") {
    end = approval.expiresAt;
  } else if (approval.status === "approved") {
    end = approval.grantExpiresAt;
  }
  return end !== null && now.getTime() >= end.getTime() ? "expired" : approval.status;
}

/**
 * The status an approval has at a given time. Expiry needs nobody to record
 * it: a pending approval is `expired` from `expiresAt` on, and an approved
 * one from `grantExpiresAt` on, whatever status is stored.
 *
 * `null` when the approval or the time cannot be read. Never throws.
 */
export function statusAt(approval: ApprovalState, now: Date): ApprovalStatus | null {
  try {
    return readable(approval) && isTime(now) ? statusOf(approval, now) : null;
  } catch {
    return null;
  }
}

function isNote(note: unknown): note is string | null | undefined {
  return (
    note === undefined ||
    note === null ||
    (typeof note === "string" && note.length <= MAX_DECISION_NOTE_LENGTH)
  );
}

function refused(
  reason: TransitionRefusal,
  status: ApprovalStatus | null,
): TransitionResult<never> {
  return Object.freeze({ ok: false, reason, status });
}

function done<A extends ApprovalState>(
  approval: A,
  changes: Partial<ApprovalState>,
): TransitionResult<A> {
  return Object.freeze({ ok: true, approval: Object.freeze({ ...approval, ...changes }) });
}

const TARGETS = Object.freeze({
  approve: "approved",
  deny: "denied",
  cancel: "cancelled",
  expire: "expired",
  consume: "consumed",
} as const);

function step<A extends ApprovalState>(approval: A, event: ApprovalEvent): TransitionResult<A> {
  if (!readable(approval)) {
    return refused("invalid_state", null);
  }
  if (!isTime(event.at) || !Object.hasOwn(TARGETS, event.type)) {
    return refused("invalid_input", null);
  }
  const status = statusOf(approval, event.at);
  const at = new Date(event.at.getTime());

  if (event.type === "approve" || event.type === "deny") {
    if (typeof event.approver !== "string" || !APPROVER_NAME.test(event.approver)) {
      return refused("invalid_input", status);
    }
    if (!isNote(event.note)) {
      return refused("invalid_input", status);
    }
    let grantEnd: Date | null = null;
    if (event.type === "approve") {
      grantEnd = grantExpiresAt(at, event.grantTtlSeconds);
      if (grantEnd === null || typeof event.forbidSelfApproval !== "boolean") {
        return refused("invalid_input", status);
      }
    }
    // Who may decide comes before what there is to decide: an approver who
    // may not decide is told so whatever the status.
    if (approval.allowedApprovers !== null && !approval.allowedApprovers.includes(event.approver)) {
      return refused("approver_not_allowed", status);
    }
    // The names are compared as they are, character for character.
    if (event.type === "approve" && event.forbidSelfApproval && event.approver === approval.actor) {
      return refused("self_approval", status);
    }
    if (!canTransition(status, TARGETS[event.type])) {
      return refused("wrong_status", status);
    }
    return done(approval, {
      status: TARGETS[event.type],
      decidedBy: event.approver,
      decidedAt: at,
      decisionNote: event.note ?? null,
      grantExpiresAt: grantEnd,
    });
  }

  if (event.type === "consume") {
    if (typeof event.instance !== "string" || !UUID.test(event.instance)) {
      return refused("invalid_input", status);
    }
    if (!canTransition(status, "consumed")) {
      return refused("wrong_status", status);
    }
    return done(approval, {
      status: "consumed",
      consumedAt: at,
      consumedByInstance: event.instance,
    });
  }

  if (event.type === "cancel") {
    return canTransition(status, "cancelled")
      ? done(approval, { status: "cancelled" })
      : refused("wrong_status", status);
  }

  // What is left is "expire". The stored status decides whether there is
  // anything to expire, the status at that time whether it is due.
  if (!canTransition(approval.status, "expired")) {
    return refused("wrong_status", status);
  }
  return status === "expired" ? done(approval, { status: "expired" }) : refused("not_due", status);
}

/**
 * Takes one step in the life of an approval and gives the approval after it,
 * or the reason the step is refused. A refused step changes nothing.
 *
 * - Only a pending approval that has not expired can be approved, denied or
 *   cancelled, and only an approved one whose grant has not run out can be
 *   consumed. Nothing leaves a final status.
 * - An approval that lists its approvers is decided by one of them only,
 *   whether the decision is to approve or to deny.
 * - With `forbidSelfApproval`, the approver whose name is the actor's cannot
 *   approve. Denying is not approving: that approver can always deny, when
 *   the list of approvers lets it decide at all.
 * - Names are compared exactly. `Maria` and `maria`, or two names that only
 *   look alike, are different names.
 *
 * Pure: the approval and the event are not changed, and no clock is read.
 * Never throws: an approval or an event that cannot be read is a refusal.
 */
export function transition<A extends ApprovalState>(
  approval: A,
  event: ApprovalEvent,
): TransitionResult<A> {
  try {
    return step(approval, event);
  } catch {
    // Only something that is not plain data throws here (a getter, a proxy).
    return refused("invalid_state", null);
  }
}
