import type { Approval, AuditEventInput } from "../store/index.js";

/** Where an approver decides: the command line or the web interface. */
export type DecisionSource = "cli" | "ui";

export interface ApprovalDecisionRecord {
  /** Id of the event: a UUID in lower case. */
  readonly id: string;
  /** When the event is written. */
  readonly ts: Date;
  /** The approval as the store recorded it after the decision. */
  readonly approval: Approval;
  /** Where the approver decided. */
  readonly source: DecisionSource;
  /** The operating system user the deciding process runs as, when it is known. */
  readonly osUser?: string | undefined;
}

/** A time as ISO 8601 text; `null` for none and for a time that is not one. */
function instant(time: Date | null): string | null {
  return time instanceof Date && !Number.isNaN(time.getTime()) ? time.toISOString() : null;
}

/**
 * The `approval_decision` event of a decision an approver made: who decided,
 * what, about which call, and the note that came with it.
 *
 * The event is built from the approval as it is recorded, so it says what the
 * database says: the approver's registered name, the redacted arguments and
 * the fingerprint the approval was asked with. It belongs to no gateway
 * process (a decision is made by another program) and to no single call (the
 * approval may let through a call that is yet to arrive), so it carries
 * neither; the approval's id is what ties it to the calls.
 *
 * It is written right after the decision, from what the store answered. Throws
 * a `TypeError` for an approval that is not `approved` or `denied`, or names
 * nobody who decided: nothing is ever written about a decision that was not
 * made.
 */
export function approvalDecisionEvent(record: ApprovalDecisionRecord): AuditEventInput {
  const { approval } = record;
  const decided =
    typeof approval.decidedBy === "string" &&
    (approval.status === "approved" || approval.status === "denied");
  if (!decided) {
    throw new TypeError("the approval is not approved or denied by somebody");
  }
  return {
    id: record.id,
    ts: record.ts,
    eventType: "approval_decision",
    actor: approval.actor,
    osUser: record.osUser ?? null,
    upstream: approval.upstream,
    tool: approval.tool,
    argsRedacted: approval.argsRedacted,
    argsTruncated: approval.argsTruncated,
    argsFingerprint: approval.fingerprint,
    decision: approval.status === "approved" ? "approval_granted" : "approval_denied",
    ruleId: approval.ruleId,
    policyHash: approval.policyHash,
    approvalId: approval.id,
    decidedBy: approval.decidedBy,
    detail: {
      source: record.source,
      note: approval.decisionNote,
      decided_at: instant(approval.decidedAt),
      grant_expires_at: instant(approval.grantExpiresAt),
    },
  };
}
