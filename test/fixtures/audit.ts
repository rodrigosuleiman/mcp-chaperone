import type {
  ApprovalSettlement,
  CallAuditor,
  CallCompletion,
  CallContext,
  CallDecision,
  CallTicket,
  RequestedApproval,
} from "../../src/audit/index.js";

/**
 * Stands in for the audit trail in tests that are about something else:
 * every decision may be carried out and nothing is kept.
 */
export const unaudited: CallAuditor = {
  decided: () => Promise.resolve({ proceed: true }),
  completed: () => Promise.resolve(),
  approvalRequested: () => Promise.resolve(true),
  approvalSettled: (_ticket, settlement) => Promise.resolve(settlement.status === "granted"),
};

/** What an auditor was told, in the order it was told. */
export type AuditStep =
  | {
      readonly step: "decided";
      readonly ticket: CallTicket;
      readonly context: CallContext;
      readonly decision: CallDecision;
    }
  | {
      readonly step: "completed";
      readonly ticket: CallTicket;
      readonly completion: CallCompletion;
    }
  | {
      readonly step: "approval_requested";
      readonly ticket: CallTicket;
      readonly approval: RequestedApproval;
    }
  | {
      readonly step: "approval_settled";
      readonly ticket: CallTicket;
      readonly settlement: ApprovalSettlement;
    };

export interface AuditRecorder extends CallAuditor {
  readonly steps: AuditStep[];
  /** The decisions, in order. */
  decisions(): CallDecision[];
  /** How the calls ended, in order. */
  completions(): CallCompletion[];
  /** What became of the approvals that were asked for, in order. */
  settlements(): ApprovalSettlement[];
}

export interface AuditRecorderOptions {
  /** Whether asking for an approval could be recorded. Default: yes. */
  readonly requested?: () => boolean | Promise<boolean>;
  /** Whether a grant could be recorded. Default: yes. */
  readonly granted?: () => boolean | Promise<boolean>;
}

/**
 * An auditor that keeps what it is told. `decide` says whether a decision
 * may be carried out (default: every call that is not denied may) and can
 * take its time.
 */
export function auditRecorder(
  decide: (decision: CallDecision, context: CallContext) => boolean | Promise<boolean> = (
    decision,
  ) => decision.decision !== "deny",
  options: AuditRecorderOptions = {},
): AuditRecorder {
  const steps: AuditStep[] = [];
  return {
    steps,
    decisions: () => steps.flatMap((step) => (step.step === "decided" ? [step.decision] : [])),
    completions: () =>
      steps.flatMap((step) => (step.step === "completed" ? [step.completion] : [])),
    decided: async (context, decision) => {
      const ticket: CallTicket = { proceed: await decide(decision, context) };
      steps.push({ step: "decided", ticket, context, decision });
      return ticket;
    },
    settlements: () =>
      steps.flatMap((step) => (step.step === "approval_settled" ? [step.settlement] : [])),
    completed: (ticket, completion) => {
      steps.push({ step: "completed", ticket, completion });
      return Promise.resolve();
    },
    approvalRequested: async (ticket, approval) => {
      steps.push({ step: "approval_requested", ticket, approval: { id: approval.id } });
      return (await options.requested?.()) ?? true;
    },
    approvalSettled: async (ticket, settlement) => {
      steps.push({ step: "approval_settled", ticket, settlement });
      return settlement.status === "granted" && ((await options.granted?.()) ?? true);
    },
  };
}
