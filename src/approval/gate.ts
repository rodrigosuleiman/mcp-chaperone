import { randomUUID } from "node:crypto";

import { fingerprint } from "../canonical/index.js";
import type { Redactor } from "../redaction/index.js";
import type { Approval, Store } from "../store/index.js";
import { statusAt } from "./state.js";

/** Longest time one call may be held waiting, in seconds: one day. */
export const MAX_GATE_WAIT_SECONDS = 86_400;

/**
 * How many approvals one call may wait for, one after the other. A call
 * moves on to another approval only when the one it waited for was approved
 * and an identical call used the grant first.
 */
export const MAX_APPROVALS_PER_ASK = 8;

/**
 * How many approvals a gate remembers having created, to cancel them when
 * the last call that waits for one is withdrawn. Past that the oldest is
 * forgotten: it is no longer cancelled, and expires by itself.
 */
export const MAX_REMEMBERED_APPROVALS = 1000;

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
  /**
   * Aborted when the call is withdrawn: the wait ends, and the approval is
   * cancelled unless another call depends on it.
   */
  readonly signal: AbortSignal;
  /**
   * Called right after an approval was created for this call and before
   * anything waits for it. Resolving with `false`, or rejecting, withdraws
   * the approval: it is cancelled and the answer is `unavailable`. Not
   * called for a call that uses a grant or waits for an approval that was
   * pending already; called again for a call that has to ask a second time.
   */
  readonly onRequested: (approval: Approval) => Promise<boolean>;
}

/**
 * How asking ended.
 *
 * - `granted`: an approver approved the call and this gateway used the
 *   grant. Only this answer lets the call through. The approval may be one
 *   that an earlier, identical call asked for.
 * - `denied`: an approver denied the call.
 * - `pending`: nobody decided within the wait. The approval stays open.
 * - `closed`: the approval expired, or was cancelled by somebody else, or
 *   the call lost its grant to another call more often than it may ask again.
 * - `cancelled`: the call was withdrawn (`signal` aborted). The id is of the
 *   approval it was waiting for, if any, cancelled or not.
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
    | "findGrant"
    | "consumeGrant"
    | "openApproval"
    | "getApproval"
    | "waitForChange"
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
  /**
   * Told about each approval this gate created, once `onRequested` has said
   * yes to it and before anything waits for it: the place to let approvers
   * know. Not told about a grant that is used or an approval that was
   * pending already. It must return at once; nothing waits for what it
   * starts, and what it throws is ignored.
   */
  readonly onCreated?: (approval: Approval) => void;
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

/** The approval a call waited for was approved, and an identical call used the grant first. */
const ASK_AGAIN = Symbol("ask again");

/**
 * Builds what asks a human about a tool call and waits for the decision.
 *
 * A call is identified by its fingerprint (upstream, tool and arguments as
 * they were evaluated) and the actor. For one call of `ask`:
 *
 * 1. A grant for the same call and actor that has not run out is used, once
 *    (`approved` becomes `consumed`), and the answer is `granted`: nobody is
 *    asked again about what was approved. Of the calls that find the same
 *    grant one uses it; the others go on as if there were none.
 * 2. An approval for the same call and actor that is pending already is the
 *    one this call waits for. Nothing is created and `onRequested` is not
 *    told.
 * 3. Otherwise an actor with `maxPending` approvals pending gets `limit`,
 *    and nothing is created. Steps 2 and 3 are one step of the store:
 *    identical calls that ask at the same time share one approval, and the
 *    limit cannot be passed by asking at the same time.
 * 4. Otherwise the approval is created as `pending`, with the fingerprint of
 *    the call and its arguments as they were redacted. The arguments
 *    themselves are never kept. `onRequested` is told; when it says no, the
 *    approval is cancelled. When it says yes, `onCreated` is told, and the
 *    gate goes on without waiting for it.
 * 5. The gate waits for a decision until `waitSeconds` have passed since the
 *    call asked, and never past the time the approval expires. With a wait
 *    of zero it does not wait.
 * 6. Approved: the grant is used, once, and the answer is `granted`. A call
 *    that finds the grant used by an identical call starts again at step 2,
 *    within the same wait, at most {@link MAX_APPROVALS_PER_ASK} times.
 *    Denied: `denied`. Expired or cancelled elsewhere: `closed`. Still
 *    pending when the wait is over: `pending`, and the approval stays open
 *    until it expires.
 * 7. When `signal` aborts, the wait ends at once and the answer is
 *    `cancelled`. The approval is cancelled when this gate created it and no
 *    identical call is with this gate; otherwise it is left as it is. A
 *    call withdrawn after the grant was used stays `granted`: the caller
 *    decides what to do with it.
 *
 * Whatever the store refuses or fails at gives `unavailable`: a call is
 * never let through because approvals could not be read. An approval that
 * could not be cancelled stays pending until it expires.
 *
 * The status of an approval is always read as of the gate's clock, because
 * nothing records an expiry by itself; an expiry the gate sees is recorded
 * then, on a best effort.
 *
 * What the gate keeps: for each call it is asked about, how many identical
 * ones are with it, which the caller bounds with the calls it lets wait; and the ids
 * of the approvals it created that may still be pending, at most
 * {@link MAX_REMEMBERED_APPROVALS}.
 *
 * @throws RangeError when `ttlSeconds` or `maxPending` is not a positive integer.
 */
export function createApprovalGate(options: ApprovalGateOptions): ApprovalGate {
  const { store, redactor, actor, upstream, instance, ttlSeconds, maxPending } = options;
  requirePositiveInteger(ttlSeconds, "ttlSeconds");
  requirePositiveInteger(maxPending, "maxPending");
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;

  /** How many calls of this gate are asking about each call, by its fingerprint. */
  const asking = new Map<string, number>();
  /** When each approval this gate created expires, oldest first. */
  const created = new Map<string, number>();

  function remember(approval: Approval): void {
    const at = now().getTime();
    for (const [id, expiresAt] of created) {
      // Created in this order with one time to live: the first that has not expired ends the search.
      if (expiresAt > at && created.size < MAX_REMEMBERED_APPROVALS) {
        break;
      }
      created.delete(id);
    }
    created.set(approval.id, approval.expiresAt.getTime());
  }

  function join(print: string): void {
    asking.set(print, (asking.get(print) ?? 0) + 1);
  }

  function leave(print: string): void {
    // Joined before it leaves: there is a count, of at least one.
    const others = Number(asking.get(print)) - 1;
    if (others > 0) {
      asking.set(print, others);
    } else {
      asking.delete(print);
    }
  }

  /** Cancels on a best effort: an approval that cannot be cancelled expires by itself. */
  async function cancel(id: string): Promise<void> {
    created.delete(id);
    try {
      await store.cancelApproval(id, now());
    } catch {
      // Nobody of this gate waits for it any more.
    }
  }

  /**
   * The call that waits for this approval was withdrawn. The approval goes
   * with it only when this gate asked for it and no identical call is with
   * this gate, waiting for it or about to: one that somebody else asked for
   * is theirs to cancel.
   */
  async function withdraw(approval: Approval): Promise<ApprovalAnswer> {
    const approvalId = approval.id;
    if (created.has(approvalId) && asking.get(approval.fingerprint) === 1) {
      await cancel(approvalId);
    }
    return frozen({ outcome: "cancelled", approvalId });
  }

  /** Records what expired by now, on a best effort: every read goes by the clock anyway. */
  async function recordExpiry(): Promise<void> {
    try {
      await store.expireDue(now());
    } catch {
      // The approval is expired whether or not that is recorded.
    }
  }

  /** What an approval means for the call once the wait for it is over. */
  async function settled(
    approval: Approval,
    signal: AbortSignal,
  ): Promise<ApprovalAnswer | typeof ASK_AGAIN> {
    const approvalId = approval.id;
    const at = now();
    const status = statusAt(approval, at);
    if (status === "pending") {
      return withdrawn(signal)
        ? await withdraw(approval)
        : frozen({ outcome: "pending", approvalId });
    }
    // Decided, expired or cancelled: there is nothing left to cancel.
    created.delete(approvalId);
    switch (status) {
      case "approved":
        if (withdrawn(signal)) {
          // Withdrawn before the grant was used: it is left for an identical call, or to run out.
          return frozen({ outcome: "cancelled", approvalId });
        }
        return (await store.consumeGrant(approvalId, instance, at))
          ? frozen({ outcome: "granted", approvalId })
          : ASK_AGAIN;
      case "consumed":
        return ASK_AGAIN;
      case "denied":
        return frozen({ outcome: "denied", approvalId });
      case "expired":
        await recordExpiry();
        return frozen({ outcome: "closed", approvalId });
      case "cancelled":
      case null:
        // Cancelled by somebody else, or not readable.
        return frozen({ outcome: "closed", approvalId });
    }
  }

  /** Waits for one approval until `deadline`. */
  async function follow(
    approval: Approval,
    isNew: boolean,
    deadline: number,
    askOptions: ApprovalAskOptions,
  ): Promise<ApprovalAnswer | typeof ASK_AGAIN> {
    const { signal } = askOptions;
    const approvalId = approval.id;
    try {
      if (isNew) {
        let requested = false;
        try {
          requested = await askOptions.onRequested(approval);
        } catch {
          // Withdrawn below, like a plain no.
        }
        if (!requested) {
          // Nothing says it was asked for: it goes, whoever else found it meanwhile.
          await cancel(approvalId);
          return frozen({ outcome: "unavailable", approvalId });
        }
        try {
          options.onCreated?.(approval);
        } catch {
          // Telling approvers is a courtesy: the approval is there whether or not they hear of it.
        }
      }
      if (withdrawn(signal)) {
        return await withdraw(approval);
      }
      // Never past the expiry: nothing would end the wait when the approval expires.
      const at = now().getTime();
      const waitMs = Math.max(0, Math.min(deadline - at, approval.expiresAt.getTime() - at));
      const changed = waitMs === 0 ? null : await store.waitForChange(approvalId, waitMs, signal);
      // The wait may have ended for the time or the signal: what is recorded now decides.
      const current = changed ?? (await store.getApproval(approvalId));
      if (current === null) {
        return frozen({ outcome: "unavailable", approvalId });
      }
      return await settled(current, signal);
    } catch {
      // The approval may still be decided by somebody: it is not this call's any more.
      return frozen({ outcome: "unavailable", approvalId });
    }
  }

  /** Finds a grant for the call or has it wait for an approval, its own or a shared one. */
  async function seek(
    request: ApprovalAsk,
    askOptions: ApprovalAskOptions,
    print: string,
    askedAt: Date,
  ): Promise<ApprovalAnswer> {
    const { signal } = askOptions;
    const deadline = askedAt.getTime() + request.waitSeconds * 1000;
    const grant = await store.findGrant(print, actor, askedAt);
    if (grant !== null) {
      if (withdrawn(signal)) {
        return frozen({ outcome: "cancelled", approvalId: undefined });
      }
      if (await store.consumeGrant(grant.id, instance, now())) {
        return frozen({ outcome: "granted", approvalId: grant.id });
      }
      // An identical call used it first: this one asks like any other.
    }

    const redaction = redactor.redact(request.arguments ?? {});
    let approvalId: string | undefined;
    for (let asked = 1; ; asked += 1) {
      if (withdrawn(signal)) {
        return frozen({ outcome: "cancelled", approvalId });
      }
      const opened = await store.openApproval(
        {
          id: newId(),
          createdAt: now(),
          ttlSeconds,
          actor,
          upstream,
          tool: request.tool,
          fingerprint: print,
          argsRedacted: redaction.value,
          argsTruncated: redaction.truncated,
          ruleId: request.ruleId,
          policyHash: request.policyHash,
          reason: request.reason ?? null,
          allowedApprovers: request.approvers ?? null,
        },
        maxPending,
      );
      if (opened.outcome === "limit") {
        return frozen({ outcome: "limit", approvalId: undefined });
      }
      const isNew = opened.outcome === "created";
      if (isNew) {
        remember(opened.approval);
      }
      approvalId = opened.approval.id;
      const answer = await follow(opened.approval, isNew, deadline, askOptions);
      if (answer !== ASK_AGAIN) {
        return answer;
      }
      if (asked === MAX_APPROVALS_PER_ASK) {
        // Every approval it waited for went to an identical call.
        return frozen({ outcome: "closed", approvalId });
      }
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

    const askedAt = now();
    // The fingerprint is of the arguments as they were evaluated; what is kept is redacted.
    const print = fingerprint({ upstream, tool: request.tool, arguments: request.arguments });

    // Counted from here on: an identical call that is withdrawn meanwhile leaves the approval be.
    join(print);
    try {
      return await seek(request, askOptions, print, askedAt);
    } finally {
      leave(print);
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
