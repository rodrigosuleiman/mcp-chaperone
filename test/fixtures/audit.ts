import type {
  CallAuditor,
  CallCompletion,
  CallContext,
  CallDecision,
  CallTicket,
} from "../../src/audit/index.js";

/**
 * Stands in for the audit trail in tests that are about something else:
 * every decision may be carried out and nothing is kept.
 */
export const unaudited: CallAuditor = {
  decided: () => Promise.resolve({ proceed: true }),
  completed: () => Promise.resolve(),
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
    };

export interface AuditRecorder extends CallAuditor {
  readonly steps: AuditStep[];
  /** The decisions, in order. */
  decisions(): CallDecision[];
  /** How the calls ended, in order. */
  completions(): CallCompletion[];
}

/**
 * An auditor that keeps what it is told. `decide` says whether a decision
 * may be carried out (default: an allowed call may) and can take its time.
 */
export function auditRecorder(
  decide: (decision: CallDecision, context: CallContext) => boolean | Promise<boolean> = (
    decision,
  ) => decision.decision === "allow",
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
    completed: (ticket, completion) => {
      steps.push({ step: "completed", ticket, completion });
      return Promise.resolve();
    },
  };
}
