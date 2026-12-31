import { randomUUID } from "node:crypto";

import { fingerprint } from "../canonical/index.js";
import type { Redactor } from "../redaction/index.js";
import { MAX_AUDIT_INTEGER, StoreError } from "../store/index.js";
import type {
  AuditDecision,
  AuditEventInput,
  AuditEventRecord,
  AuditEventType,
  AuditOutcome,
  JsonValue,
  Store,
  StoreProblem,
} from "../store/index.js";

/**
 * The longest string id of a request that is recorded, in UTF-16 code units.
 * A longer one is left out of the event, which says so in its detail.
 */
export const MAX_AUDITED_REQUEST_ID_LENGTH = 1024;

/**
 * Most events that may be waiting to be recorded without anybody waiting for
 * them (reloads of the policy). One more is reported as not recorded instead
 * of being queued.
 */
export const MAX_QUEUED_AUDIT_EVENTS = 100;

/** What the request that carried a tool call says about where it came from. */
export interface CallContext {
  /** The JSON-RPC id of the request. `undefined` for a notification. */
  readonly requestId: string | number | undefined;
  /** What the client calls itself. Self-declared, never verified. */
  readonly clientName: string | undefined;
  readonly clientVersion: string | undefined;
  readonly protocolVersion: string | undefined;
  /** Trace id of the caller's trace context, when the request carried a well-formed one. */
  readonly traceId: string | undefined;
}

/** What was decided about one tool call. */
export interface CallDecision {
  /** `require_approval`: the call waits for a human, and is recorded as pending. */
  readonly decision: "allow" | "deny" | "require_approval";
  /** The rule that decided, or one of the reserved ids. */
  readonly ruleId: string;
  /** Hash of the policy that decided. `undefined`: the policy in force is recorded. */
  readonly policyHash: string | undefined;
  /** The tool name, when the request has one that can be recorded. */
  readonly tool: string | undefined;
  /**
   * Whether the policy evaluated the call. Only an evaluated call has
   * arguments to record and a fingerprint.
   */
  readonly evaluated: boolean;
  /** The arguments exactly as they were evaluated: never redacted, never replaced. */
  readonly arguments: unknown;
  /** Why, in a fixed word, when the decision did not come from a rule. Recorded in the detail. */
  readonly reason: string | undefined;
}

/**
 * How a decided call ended. The first five are recorded as the outcome.
 * `cancelled`: the client withdrew a call that had been forwarded; whether
 * the upstream ran it is not known, so the event has no outcome and says
 * `cancelled` in its detail.
 */
export type CallEnd =
  | "forwarded_ok"
  | "forwarded_tool_error"
  | "forwarded_rpc_error"
  | "not_forwarded"
  | "upstream_unavailable"
  | "cancelled";

export interface CallCompletion {
  readonly end: CallEnd;
  /** Size in bytes of the upstream's answer, when there was one. Its content is never recorded. */
  readonly resultBytes: number | undefined;
}

/** A decided call, to be handed back when the call ends. */
export interface CallTicket {
  /**
   * Whether the decision may be carried out. `false` for a call that was
   * allowed and must not be forwarded all the same, because the decision
   * could not be put on record.
   */
  readonly proceed: boolean;
}

/** The approval a call waits for, as far as the trail records it. */
export interface RequestedApproval {
  /** A UUID in lower case. */
  readonly id: string;
}

/**
 * How asking for an approval ended for one call.
 *
 * - `granted`, `denied`, `pending`, `expired`, `cancelled`: what became of
 *   the approval, or of the call that waited for it.
 * - `refused`: nobody was asked, or the answer could not be had; `reason`
 *   says why in a fixed word.
 */
export type ApprovalSettlement =
  | {
      readonly status: "granted" | "denied" | "pending" | "expired" | "cancelled";
      /** `undefined` only for a call withdrawn before anybody was asked. */
      readonly approvalId: string | undefined;
    }
  | {
      readonly status: "refused";
      /**
       * `approval_limit`: the actor has too many approvals pending.
       * `approval_unavailable`: approvals could not be kept or read.
       * `audit_unavailable`: asking could not be put on record.
       * `policy_denied`: the call was approved, and the policy in force by
       * then denies it.
       */
      readonly reason:
        "approval_limit" | "approval_unavailable" | "audit_unavailable" | "policy_denied";
      readonly approvalId: string | undefined;
      /** With `policy_denied`: the rule that denies the call now, and the policy it belongs to. */
      readonly ruleId?: string | undefined;
      readonly policyHash?: string | undefined;
    };

/** What the proxy needs of the audit trail. No method rejects. */
export interface CallAuditor {
  /**
   * Records the decision about a tool call and resolves once it is durable,
   * or once it is known that it cannot be recorded. Nothing may be forwarded
   * before it resolves, and nothing at all when the ticket says not to proceed.
   */
  decided(context: CallContext, decision: CallDecision): Promise<CallTicket>;
  /** Records how the call ended. A ticket counts once; an unknown one is ignored. */
  completed(ticket: CallTicket, completion: CallCompletion): Promise<void>;
  /**
   * Records that an approval was asked for on behalf of a call that requires
   * one. Resolves with whether the call may go on waiting for it: `false`
   * when that could not be recorded and the gateway stops what it cannot
   * record, and for a ticket that does not wait for an approval. A call that
   * uses a grant, or waits for an approval an identical call asked for,
   * records none; one that has to ask again records each approval.
   */
  approvalRequested(ticket: CallTicket, approval: RequestedApproval): Promise<boolean>;
  /**
   * Records what became of the approval a call waited for, whichever call
   * asked for it. Only `granted` can let the call through, and it resolves
   * with whether it does: the grant is
   * recorded as a second decision of the call, before anything is forwarded,
   * and a grant that cannot be recorded stops the call like any decision
   * that cannot. Every other settlement resolves with `false` and is
   * recorded when the call is completed.
   */
  approvalSettled(ticket: CallTicket, settlement: ApprovalSettlement): Promise<boolean>;
}

/** A change of the policy in force that was attempted while the gateway ran. */
export type PolicyChange =
  | { readonly outcome: "accepted"; readonly hash: string; readonly previousHash: string }
  | {
      readonly outcome: "rejected";
      /** Hash of the policy that stays in force. */
      readonly hash: string;
      readonly reason: string;
      readonly problems: readonly string[];
      readonly problemCount: number;
    };

/** Why an event is not in the trail: what the store said, or `failure` for anything else. */
export type UnrecordedProblem = StoreProblem | "failure";

export interface AuditorOptions {
  /** Where events are recorded. */
  readonly store: Pick<Store, "appendAudit">;
  /** Takes what must not be recorded out of the arguments. */
  readonly redactor: Redactor;
  /**
   * What happens to an allowed call whose decision cannot be recorded:
   * `deny` stops it, `allow` lets it through.
   */
  readonly onFailure: "deny" | "allow";
  /** Identifies this gateway process: a UUID in lower case. */
  readonly gatewayInstance: string;
  /** On whose behalf the gateway runs, as configured. */
  readonly actor: string;
  /** The operating system user the gateway runs as, when it is known. */
  readonly osUser: string | undefined;
  /** The configured name of the upstream. */
  readonly upstream: string;
  /** Hash of the policy in force right now. */
  readonly policyHash: () => string;
  /** The time. Default: the system clock. */
  readonly now?: () => Date;
  /** Ids for events and calls: UUIDs in lower case. Default: random ones. */
  readonly newId?: () => string;
  /** Told about every event once it is in the trail. An observer that throws is ignored. */
  readonly onRecorded?: (record: AuditEventRecord) => void;
  /**
   * Told about every event that could not be recorded, with the event
   * itself: it is the only place that event will ever be. An observer that
   * throws is ignored.
   */
  readonly onUnrecorded?: (event: AuditEventInput, problem: UnrecordedProblem) => void;
}

/** Records what the gateway does in the audit trail. No method rejects or throws. */
export interface Auditor extends CallAuditor {
  /** Records that the gateway started. Resolves with whether the event is in the trail. */
  gatewayStarted(detail?: JsonValue): Promise<boolean>;
  /**
   * Records that the gateway stopped, after everything handed over before.
   * Resolves with whether the event is in the trail.
   */
  gatewayStopped(detail?: JsonValue): Promise<boolean>;
  /** Records a change of policy, accepted or rejected, without making anybody wait for it. */
  policyChanged(change: PolicyChange): void;
  /** Resolves once everything handed over so far has been recorded, or reported as not recorded. */
  settled(): Promise<void>;
}

/** What is kept about a decided call until it ends. */
interface CallState {
  readonly startedAt: Date;
  readonly identity: { -readonly [K in keyof AuditEventInput]?: AuditEventInput[K] };
  decision: AuditDecision;
  /** Why the call was not carried out although the policy did not deny it. */
  stopped:
    | "audit_unavailable"
    | "unrecordable_arguments"
    | "approval_limit"
    | "approval_unavailable"
    | "policy_denied"
    | undefined;
  /**
   * Set while the call waits for a human: what the events about the
   * approval repeat of the call. Dropped once the approval is settled.
   */
  approval: { readonly args: Partial<AuditEventInput> } | undefined;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const CLOSED_TICKET: CallTicket = Object.freeze({ proceed: false });

function requestIdText(id: string | number | undefined): string | null {
  if (typeof id === "number") {
    // `-0` is written as `0` on the wire: both name the same request.
    return `n:${String(id === 0 ? 0 : id)}`;
  }
  if (typeof id === "string" && id.length <= MAX_AUDITED_REQUEST_ID_LENGTH) {
    return `s:${id}`;
  }
  return null;
}

/** An integer the store takes, whatever the clocks or the sizes were. */
function bounded(value: number): number {
  if (!(value > 0)) {
    return 0;
  }
  return Math.min(Math.trunc(value), MAX_AUDIT_INTEGER);
}

function detailOf(entries: Readonly<Record<string, string | undefined>>): JsonValue {
  const detail: Record<string, string> = {};
  let empty = true;
  for (const [key, value] of Object.entries(entries)) {
    if (value !== undefined) {
      detail[key] = value;
      empty = false;
    }
  }
  return empty ? null : detail;
}

/**
 * Builds what writes the audit trail of one gateway process.
 *
 * **A tool call is recorded before it is forwarded.** `decided` appends a
 * `call_decision` event and only resolves once the store has confirmed it;
 * `completed` appends the `call_completed` event with the same call id. A
 * decision without its completion is what a gateway that died in between
 * leaves behind: evidence that the call may have run.
 *
 * - The arguments are recorded redacted and cut to the configured size. The
 *   fingerprint is taken from the arguments as they were evaluated, never
 *   from the redacted ones.
 * - **A decision that cannot be recorded stops the call.** When the store
 *   refuses or cannot be reached, an allowed call does not proceed, unless
 *   the gateway was configured with `onFailure: "allow"`. When the call
 *   itself cannot be recorded (its arguments have no canonical form), it
 *   never proceeds, whatever the configuration, and the event says `error`.
 *   A denied call stays denied either way.
 * - A completion that cannot be recorded changes nothing for the client.
 * - Every event that did not get into the trail is handed to
 *   `onUnrecorded`, whole.
 * - The result of a tool is never looked at: only its size and how the call
 *   ended are recorded.
 *
 * The store is handed one event at a time, in the order the events were
 * handed to the auditor. Calls are held only between their decision and
 * their completion, through the ticket: nothing grows with the number of
 * calls made. Events nobody waits for are queued up to
 * {@link MAX_QUEUED_AUDIT_EVENTS}.
 */
export function createAuditor(options: AuditorOptions): Auditor {
  const { store, redactor, onFailure, gatewayInstance, actor, upstream } = options;
  const osUser = options.osUser ?? null;
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;
  const calls = new WeakMap<CallTicket, CallState>();
  let queued = 0;
  let tail: Promise<void> = Promise.resolve();

  function notify(tell: () => void): void {
    try {
      tell();
    } catch {
      // An observer must not be able to change what happens to a call.
    }
  }

  function unrecorded(event: AuditEventInput, problem: UnrecordedProblem): void {
    notify(() => options.onUnrecorded?.(event, problem));
  }

  /** Hands one event to the store. Resolves with whether it is in the trail; never rejects. */
  async function write(event: AuditEventInput): Promise<boolean> {
    let record: AuditEventRecord;
    try {
      record = await store.appendAudit(event);
    } catch (error) {
      unrecorded(event, error instanceof StoreError ? error.problem : "failure");
      return false;
    }
    notify(() => options.onRecorded?.(record));
    return true;
  }

  /**
   * Appends one event after every event handed over before it, so that the
   * trail has the events of this gateway in the order they happened.
   * Resolves with whether it is in the trail; never rejects.
   */
  function append(event: AuditEventInput): Promise<boolean> {
    const written = tail.then(() => write(event));
    tail = written.then(() => undefined);
    return written;
  }

  function lifecycle(
    eventType: AuditEventType,
    fields: {
      readonly policyHash?: string;
      readonly outcome?: AuditOutcome;
      readonly detail?: JsonValue;
    },
  ): AuditEventInput {
    return {
      id: newId(),
      ts: now(),
      eventType,
      gatewayInstance,
      actor,
      osUser,
      upstream,
      policyHash: fields.policyHash ?? options.policyHash(),
      outcome: fields.outcome ?? null,
      detail: fields.detail ?? null,
    };
  }

  async function decide(context: CallContext, decision: CallDecision): Promise<CallTicket> {
    const startedAt = now();
    const requestId = requestIdText(context.requestId);
    const identity: { -readonly [K in keyof AuditEventInput]?: AuditEventInput[K] } = {
      gatewayInstance,
      actor,
      osUser,
      upstream,
      callId: newId(),
      requestId,
      clientName: context.clientName ?? null,
      clientVersion: context.clientVersion ?? null,
      protocolVersion: context.protocolVersion ?? null,
      traceId: context.traceId ?? null,
      tool: decision.tool ?? null,
      ruleId: decision.ruleId,
      policyHash: decision.policyHash ?? options.policyHash(),
    };

    let recordable = true;
    let args: Partial<AuditEventInput> = {};
    if (decision.evaluated) {
      try {
        if (decision.tool === undefined) {
          throw new TypeError("an evaluated call has a tool name");
        }
        const argsFingerprint = fingerprint({
          upstream,
          tool: decision.tool,
          arguments: decision.arguments,
        });
        const redaction = redactor.redact(decision.arguments ?? {});
        args = {
          argsRedacted: redaction.value,
          argsTruncated: redaction.truncated,
          argsFingerprint,
        };
      } catch {
        // A call that cannot be put on record is not carried out.
        recordable = false;
      }
    }

    const allowed = decision.decision !== "deny";
    const asks = decision.decision === "require_approval";
    const wanted: AuditDecision = asks ? "approval_pending" : allowed ? "allow" : "deny";
    const recorded = await append({
      id: newId(),
      ts: startedAt,
      eventType: "call_decision",
      ...identity,
      ...args,
      decision: allowed && !recordable ? "error" : wanted,
      detail: detailOf({
        reason: decision.reason,
        arguments: recordable ? undefined : "unrecordable",
        request_id: context.requestId !== undefined && requestId === null ? "too_long" : undefined,
      }),
    });

    const proceed = allowed && recordable && (recorded || onFailure === "allow");
    let stopped: CallState["stopped"];
    if (allowed && !proceed) {
      stopped = recordable ? "audit_unavailable" : "unrecordable_arguments";
    }
    const ticket: CallTicket = Object.freeze({ proceed });
    calls.set(ticket, {
      startedAt,
      identity: { ...identity, argsFingerprint: args.argsFingerprint ?? null },
      decision: stopped === undefined ? wanted : "error",
      stopped,
      approval: asks && proceed ? { args } : undefined,
    });
    return ticket;
  }

  async function requested(ticket: CallTicket, approval: RequestedApproval): Promise<boolean> {
    const call = calls.get(ticket);
    if (call?.approval === undefined || !UUID.test(approval.id)) {
      return false;
    }
    const recorded = await append({
      id: newId(),
      ts: now(),
      eventType: "approval_requested",
      ...call.identity,
      ...call.approval.args,
      approvalId: approval.id,
      decision: "approval_pending",
    });
    return recorded || onFailure === "allow";
  }

  async function settle(ticket: CallTicket, settlement: ApprovalSettlement): Promise<boolean> {
    const call = calls.get(ticket);
    const waiting = call?.approval;
    if (call === undefined || waiting === undefined) {
      return false;
    }
    call.approval = undefined;
    const approvalId =
      settlement.approvalId !== undefined && UUID.test(settlement.approvalId)
        ? settlement.approvalId
        : null;
    call.identity.approvalId = approvalId;
    if (settlement.status === "refused") {
      call.decision = settlement.reason === "audit_unavailable" ? "error" : "deny";
      call.stopped = settlement.reason;
      if (settlement.ruleId !== undefined) {
        call.identity.ruleId = settlement.ruleId;
      }
      if (settlement.policyHash !== undefined) {
        call.identity.policyHash = settlement.policyHash;
      }
      return false;
    }
    call.decision = `approval_${settlement.status}`;
    // The grant may be of an approval an identical call asked for: its id is what ties them.
    if (settlement.status !== "granted" || approvalId === null) {
      if (settlement.status === "granted") {
        call.decision = "error";
        call.stopped = "approval_unavailable";
      }
      return false;
    }
    const recorded = await append({
      id: newId(),
      ts: now(),
      eventType: "call_decision",
      ...call.identity,
      ...waiting.args,
      decision: "approval_granted",
    });
    if (recorded || onFailure === "allow") {
      return true;
    }
    call.decision = "error";
    call.stopped = "audit_unavailable";
    return false;
  }

  async function complete(ticket: CallTicket, completion: CallCompletion): Promise<void> {
    const call = calls.get(ticket);
    if (call === undefined) {
      return;
    }
    calls.delete(ticket);
    const ts = now();
    const cancelled = completion.end === "cancelled";
    await append({
      id: newId(),
      ts,
      eventType: "call_completed",
      ...call.identity,
      decision: call.decision,
      outcome: completion.end === "cancelled" ? null : completion.end,
      durationMs: bounded(ts.getTime() - call.startedAt.getTime()),
      resultBytes: completion.resultBytes === undefined ? null : bounded(completion.resultBytes),
      detail: detailOf({ reason: call.stopped, ended: cancelled ? "cancelled" : undefined }),
    });
  }

  function enqueue(build: () => AuditEventInput): void {
    let event: AuditEventInput;
    try {
      event = build();
    } catch {
      return;
    }
    if (queued >= MAX_QUEUED_AUDIT_EVENTS) {
      unrecorded(event, "busy");
      return;
    }
    queued += 1;
    void append(event).then(() => {
      queued -= 1;
    });
  }

  async function record(build: () => AuditEventInput): Promise<boolean> {
    try {
      return await append(build());
    } catch {
      return false;
    }
  }

  return {
    decided: async (context, decision) => {
      try {
        return await decide(context, decision);
      } catch {
        // Whatever went wrong, nothing was put on record: the call does not proceed.
        return CLOSED_TICKET;
      }
    },
    completed: async (ticket, completion) => {
      try {
        await complete(ticket, completion);
      } catch {
        // How a call ended never changes what the client gets.
      }
    },
    approvalRequested: async (ticket, approval) => {
      try {
        return await requested(ticket, approval);
      } catch {
        // Nothing was put on record: the call does not go on.
        return false;
      }
    },
    approvalSettled: async (ticket, settlement) => {
      try {
        return await settle(ticket, settlement);
      } catch {
        // Nothing was put on record: the call does not proceed.
        return false;
      }
    },
    gatewayStarted: (detail) =>
      record(() => lifecycle("gateway_start", { detail: detail ?? null })),
    gatewayStopped: (detail) => record(() => lifecycle("gateway_stop", { detail: detail ?? null })),
    policyChanged: (change) => {
      enqueue(() =>
        change.outcome === "accepted"
          ? lifecycle("policy_reload", {
              policyHash: change.hash,
              outcome: "accepted",
              detail: { previous_policy_hash: change.previousHash },
            })
          : lifecycle("policy_reload", {
              policyHash: change.hash,
              outcome: "rejected",
              detail: {
                reason: change.reason,
                problems: [...change.problems],
                problem_count: change.problemCount,
              },
            }),
      );
    },
    settled: () => tail,
  };
}
