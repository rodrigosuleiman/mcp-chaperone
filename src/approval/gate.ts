import { randomUUID } from "node:crypto";

import { fingerprint } from "../canonical/index.js";
import type { Redactor } from "../redaction/index.js";
import type { Approval, Store } from "../store/index.js";
import { statusAt } from "./state.js";

/** Longest time one call may be held waiting, in seconds: one day. */
export const MAX_GATE_WAIT_SECONDS = 86_400;

/** Answer to a call whose approval a reviewer denied. The id is the gateway's own. */
export function approvalDeniedText(approvalId: string): string {
  return `A human reviewer denied this action (approval: ${approvalId}).`;
}

/** Answer to a call whose approval nobody has decided yet. The id is the gateway's own. */
export function approvalPendingText(approvalId: string): string {
  return (
    `This action requires human approval and is still pending (approval: ${approvalId}). ` +
    "Do not change the arguments. Retry the exact same call after it has been approved."
  );
}

/** Answer to a call whose approval ended without a decision. The id is the gateway's own. */
export function approvalClosedText(approvalId: string): string {
  return (
    `The approval request for this action ended without a decision (approval: ${approvalId}). ` +
    "Retry the exact same call to ask again."
  );
}

/** Answer to a call that would be one pending approval too many for its actor. */
export const APPROVAL_LIMIT_TEXT =
  "Too many actions are already waiting for approval. Try again later.";

/** Answer to a call that requires approval while approvals cannot be kept or read. */
export const APPROVAL_STORE_UNAVAILABLE_TEXT =
  "Blocked: this action requires human approval and the approval store is unavailable.";

/** The call a human is asked about, and what the rule that requires the approval says. */
export interface ApprovalAsk {
  readonly tool: string;
  /** The arguments exactly as they were evaluated: an object, `null` or `undefined`. */
  readonly arguments: unknown;
  /** The rule that requires the approval. */
  readonly ruleId: string;
  /** Hash of the policy the rule belongs to. */
  readonly policyHash: string;
  /** Why the rule asks, in the words of the policy file. */
  readonly reason: string | undefined;
  /** How long to wait for a decision, in seconds. `0`: ask and do not wait. */
  readonly waitSeconds: number;
  /** Who may decide. `undefined`: any approver. */
  readonly approvers: readonly string[] | undefined;
}

export interface ApprovalAskOptions {
  /** Aborted when the call is withdrawn: the wait ends and the approval is cancelled. */
  readonly signal: AbortSignal;
  /**
   * Called once, right after the approval was created and before anything
   * waits for it. Resolving with `false`, or rejecting, withdraws the
   * approval: it is cancelled and the answer is `unavailable`.
   */
  readonly onRequested: (approval: Approval) => Promise<boolean>;
}

/**
 * How asking ended.
 *
 * - `granted`: an approver approved the call and this gateway used the
 *   grant. Only this answer lets the call through.
 * - `denied`: an approver denied the call.
 * - `pending`: nobody decided within the wait. The approval stays open.
 * - `closed`: the approval expired, or was cancelled by somebody else, or its
 *   grant was no longer there to be used.
 * - `cancelled`: the call was withdrawn (`signal` aborted).
 * - `limit`: the actor already has as many pending approvals as it may.
 *   Nothing was created.
 * - `unavailable`: the approval could not be created, recorded or followed.
 */
export type ApprovalAnswer =
  | { readonly outcome: "granted"; readonly approvalId: string }
  | { readonly outcome: "denied"; readonly approvalId: string }
  | { readonly outcome: "pending"; readonly approvalId: string }
  | { readonly outcome: "closed"; readonly approvalId: string }
  | { readonly outcome: "cancelled"; readonly approvalId: string | undefined }
  | { readonly outcome: "limit"; readonly approvalId: undefined }
  | { readonly outcome: "unavailable"; readonly approvalId: string | undefined };

/** Asks a human about one tool call. Never rejects. */
export interface ApprovalGate {
  ask(ask: ApprovalAsk, options: ApprovalAskOptions): Promise<ApprovalAnswer>;
}

export interface ApprovalGateOptions {
  /** Where approvals are kept. */
  readonly store: Pick<
    Store,
    | "countPending"
    | "createApproval"
    | "getApproval"
    | "waitForChange"
    | "consumeGrant"
    | "cancelApproval"
    | "expireDue"
  >;
  /** Takes what must not be kept out of the arguments. */
  readonly redactor: Redactor;
  /** On whose behalf the gateway runs, as configured. */
  readonly actor: string;
  /** The configured name of the upstream. */
  readonly upstream: string;
  /** Identifies this gateway process: a UUID in lower case. Recorded on the grants it uses. */
  readonly instance: string;
  /** How long an approval may be decided after it was asked for, in seconds. At least 1. */
  readonly ttlSeconds: number;
  /** Most approvals of the actor that may be pending at once. At least 1. */
  readonly maxPending: number;
  /** The time. Default: the system clock. */
  readonly now?: () => Date;
  /** Ids for approvals: UUIDs in lower case. Default: random ones. */
  readonly newId?: () => string;
}

function requirePositiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer`);
  }
}

/** Asked every time: a signal aborts while something else is being waited for. */
function withdrawn(signal: AbortSignal): boolean {
  return signal.aborted;
}

function frozen(answer: ApprovalAnswer): ApprovalAnswer {
  return Object.freeze(answer);
}

/**
 * Builds what asks a human about a tool call and waits for the decision.
 *
 * One call of `ask` is one approval:
 *
 * 1. An actor with `maxPending` approvals pending gets `limit`, and nothing
 *    is created.
 * 2. The approval is created as `pending`, with the fingerprint of the call
 *    as it was evaluated and its arguments as they were redacted. The
 *    arguments themselves are never kept.
 * 3. `onRequested` is told. When it says no, the approval is cancelled.
 * 4. The gate waits for a decision for `waitSeconds`, and never past the
 *    time the approval expires. With a wait of zero it does not wait.
 * 5. Approved: the grant is used, once (`approved` becomes `consumed`), and
 *    the answer is `granted`. A grant that is gone gives `closed`.
 *    Denied: `denied`. Expired or cancelled elsewhere: `closed`. Still
 *    pending when the wait is over: `pending`, and the approval stays open
 *    until it expires.
 * 6. When `signal` aborts, the wait ends at once, the approval is cancelled
 *    if it is still pending, and the answer is `cancelled`. A call withdrawn
 *    after the grant was used stays `granted`: the caller decides what to do
 *    with it.
 *
 * Whatever the store refuses or fails at gives `unavailable`: a call is
 * never let through because approvals could not be read. An approval that
 * could not be cancelled stays pending until it expires.
 *
 * The status of an approval is always read as of the gate's clock, because
 * nothing records an expiry by itself; an expiry the gate sees is recorded
 * then, on a best effort.
 *
 * Nothing is kept between calls, and one call holds one approval: what the
 * gate uses grows only with the calls that are waiting, which the caller
 * bounds.
 *
 * @throws RangeError when `ttlSeconds` or `maxPending` is not a positive integer.
 */
export function createApprovalGate(options: ApprovalGateOptions): ApprovalGate {
  const { store, redactor, actor, upstream, instance, ttlSeconds, maxPending } = options;
  requirePositiveInteger(ttlSeconds, "ttlSeconds");
  requirePositiveInteger(maxPending, "maxPending");
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;

  /** Cancels on a best effort: an approval that cannot be cancelled expires by itself. */
  async function cancel(id: string): Promise<void> {
    try {
      await store.cancelApproval(id, now());
    } catch {
      // Nothing waits for it any more, and nobody can use it without asking again.
    }
  }

  /** Records what expired by now, on a best effort: every read goes by the clock anyway. */
  async function recordExpiry(): Promise<void> {
    try {
      await store.expireDue(now());
    } catch {
      // The approval is expired whether or not that is recorded.
    }
  }

  /** What an approval that is no longer simply pending means for the call. */
  async function settled(approval: Approval, signal: AbortSignal): Promise<ApprovalAnswer> {
    const approvalId = approval.id;
    const at = now();
    switch (statusAt(approval, at)) {
      case "pending":
        return frozen({ outcome: "pending", approvalId });
      case "approved":
        if (withdrawn(signal)) {
          // Withdrawn before the grant was used: it is left to run out.
          return frozen({ outcome: "cancelled", approvalId });
        }
        return (await store.consumeGrant(approvalId, instance, at))
          ? frozen({ outcome: "granted", approvalId })
          : frozen({ outcome: "closed", approvalId });
      case "denied":
        return frozen({ outcome: "denied", approvalId });
      case "expired":
        await recordExpiry();
        return frozen({ outcome: "closed", approvalId });
      case "cancelled":
      case "consumed":
      case null:
        // Cancelled by somebody else, used by somebody else, or not readable.
        return frozen({ outcome: "closed", approvalId });
    }
  }

  async function ask(
    request: ApprovalAsk,
    askOptions: ApprovalAskOptions,
  ): Promise<ApprovalAnswer> {
    const { signal } = askOptions;
    const { waitSeconds } = request;
    if (
      !Number.isSafeInteger(waitSeconds) ||
      waitSeconds < 0 ||
      waitSeconds > MAX_GATE_WAIT_SECONDS
    ) {
      return frozen({ outcome: "unavailable", approvalId: undefined });
    }
    if (signal.aborted) {
      return frozen({ outcome: "cancelled", approvalId: undefined });
    }

    const createdAt = now();
    if ((await store.countPending(actor, createdAt)) >= maxPending) {
      return frozen({ outcome: "limit", approvalId: undefined });
    }
    // The fingerprint is of the arguments as they were evaluated; what is kept is redacted.
    const redaction = redactor.redact(request.arguments ?? {});
    const approval = await store.createApproval({
      id: newId(),
      createdAt,
      ttlSeconds,
      actor,
      upstream,
      tool: request.tool,
      fingerprint: fingerprint({ upstream, tool: request.tool, arguments: request.arguments }),
      argsRedacted: redaction.value,
      argsTruncated: redaction.truncated,
      ruleId: request.ruleId,
      policyHash: request.policyHash,
      reason: request.reason ?? null,
      allowedApprovers: request.approvers ?? null,
    });
    const approvalId = approval.id;

    try {
      let requested = false;
      try {
        requested = await askOptions.onRequested(approval);
      } catch {
        // Withdrawn below, like a plain no.
      }
      if (!requested) {
        await cancel(approvalId);
        return frozen({ outcome: "unavailable", approvalId });
      }
      if (withdrawn(signal)) {
        await cancel(approvalId);
        return frozen({ outcome: "cancelled", approvalId });
      }

      // Never past the expiry: nothing would end the wait when the approval expires.
      const untilExpiry = approval.expiresAt.getTime() - now().getTime();
      const waitMs = Math.max(0, Math.min(waitSeconds * 1000, untilExpiry));
      const changed = waitMs === 0 ? null : await store.waitForChange(approvalId, waitMs, signal);
      // The wait may have ended for the time or the signal: what is recorded now decides.
      const current = changed ?? (await store.getApproval(approvalId));
      if (current === null) {
        return frozen({ outcome: "unavailable", approvalId });
      }
      if (withdrawn(signal) && statusAt(current, now()) === "pending") {
        await cancel(approvalId);
        return frozen({ outcome: "cancelled", approvalId });
      }
      return await settled(current, signal);
    } catch {
      // The approval may still be decided by somebody: it is not this call's any more.
      return frozen({ outcome: "unavailable", approvalId });
    }
  }

  return {
    ask: async (request, askOptions) => {
      try {
        return await ask(request, askOptions);
      } catch {
        // Whatever went wrong, nobody approved the call.
        return frozen({ outcome: "unavailable", approvalId: undefined });
      }
    },
  };
}
