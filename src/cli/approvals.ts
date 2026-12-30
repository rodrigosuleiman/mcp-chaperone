import { randomUUID } from "node:crypto";

import {
  approverTokenHash,
  isApproverToken,
  MAX_DECISION_NOTE_LENGTH,
  statusAt,
} from "../approval/index.js";
import type { ApprovalStatus } from "../approval/index.js";
import { approvalDecisionEvent } from "../audit/index.js";
import { canonicalize } from "../canonical/index.js";
import { auditEventColumns, MAX_APPROVAL_LIST_LIMIT } from "../store/index.js";
import type { Approval, AuditEventInput, DecideRefusal, JsonValue } from "../store/index.js";
import { printableJson, shown } from "./audit.js";
import { withCurrentDatabase } from "./db.js";
import type { DbDeps } from "./db.js";
import { EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { osUserOf } from "./run.js";

export interface ApprovalsDeps extends DbDeps {
  /** Replaces the clock: milliseconds since the epoch. For tests. */
  readonly now?: () => number;
  /** Replaces the random id of the audit event a decision writes. For tests. */
  readonly newAuditId?: () => string;
  /** Replaces the lookup of the operating system user the command runs as. For tests. */
  readonly osUser?: () => string;
}

/** Name of the environment variable an approver's token is read from. */
export const APPROVER_TOKEN_ENV = "CHAPERONE_APPROVER_TOKEN";

/** An approval id: a UUID in the lower-case form with hyphens. */
const APPROVAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const APPROVAL_ID_TEXT =
  "chaperone: an approval id is a UUID in lower case, as 'chaperone approvals list' prints it.\n";
export const NOTE_TEXT = `chaperone: --note takes at most ${String(MAX_DECISION_NOTE_LENGTH)} characters.\n`;
export const NO_TOKEN_TEXT =
  `chaperone: ${APPROVER_TOKEN_ENV} is not set. A decision is made with the token of an ` +
  "approver, and the token is read from that environment variable only: it is never taken " +
  "from the command line, where the list of processes would show it.\n";
export const TOKEN_REFUSED_TEXT =
  `chaperone: ${APPROVER_TOKEN_ENV} is not the token of an approver who may decide. A token ` +
  "is the 43 characters 'chaperone approver add' printed, with nothing before or after " +
  "them, and the token of a disabled approver is the token of nobody. Nothing was changed.\n";
export const NO_APPROVALS_TEXT = "chaperone: there are no approvals.\n";
export const NO_APPROVALS_WITH_STATUS_TEXT =
  "chaperone: there are no approvals with this status.\n";
export const LIST_CUT_NOTE = `note: only the ${String(MAX_APPROVAL_LIST_LIMIT)} most recently created approvals are listed.\n`;
export const APPROVAL_UNKNOWN_TEXT = "chaperone: there is no approval with this id.\n";
export const APPROVER_NOT_ALLOWED_TEXT =
  "chaperone: the rule that holds this call back names who may decide it, and this approver " +
  "is not among them. Nothing was changed.\n";
export const SELF_APPROVAL_TEXT =
  "chaperone: this call was made on behalf of an actor with this approver's name, and an " +
  "approver may not approve its own calls (approval.forbid_self_approval). It may deny " +
  "them. Nothing was changed.\n";
export const DECISION_NOT_AUDITED_TEXT =
  "chaperone: the decision was recorded in the approval, and the audit event that says who " +
  "made it could NOT be written. The decision stands. This is the event that is missing " +
  "from the audit trail:\n";

/** What a decision that found the approval no longer pending is told. `status` is one of six fixed words. */
export function notPendingText(status: ApprovalStatus | null): string {
  const state = status === null ? "" : `: it is ${status}`;
  return `chaperone: this approval can no longer be decided${state}. Nothing was changed.\n`;
}

const REFUSAL_TEXT: Readonly<Record<Exclude<DecideRefusal, "conflict">, string>> = {
  not_found: APPROVAL_UNKNOWN_TEXT,
  approver_not_allowed: APPROVER_NOT_ALLOWED_TEXT,
  self_approval: SELF_APPROVAL_TEXT,
};

function clock(deps: ApprovalsDeps): Date {
  return new Date((deps.now ?? Date.now)());
}

function instant(date: Date | null): string | null {
  return date === null || Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/**
 * The status an approval has at `now`, which is what every command shows: a
 * pending approval past its expiry and an approved one past the end of its
 * grant are `expired`, whatever the table still says. `unknown` for a row
 * that cannot be read.
 */
function statusText(approval: Approval, now: Date): string {
  return statusAt(approval, now) ?? "unknown";
}

/**
 * An approval as JSON under the column names of the table, with `status` as
 * it is at `now`. The arguments are the redacted ones: nothing else is kept.
 */
export function approvalColumns(approval: Approval, now: Date): Record<string, JsonValue> {
  return {
    id: approval.id,
    created_at: instant(approval.createdAt),
    expires_at: instant(approval.expiresAt),
    status: statusText(approval, now),
    actor: approval.actor,
    upstream: approval.upstream,
    tool: approval.tool,
    fingerprint: approval.fingerprint,
    args_redacted: approval.argsRedacted,
    args_truncated: approval.argsTruncated,
    rule_id: approval.ruleId,
    policy_hash: approval.policyHash,
    reason: approval.reason,
    allowed_approvers: approval.allowedApprovers === null ? null : [...approval.allowedApprovers],
    decided_by: approval.decidedBy,
    decided_at: instant(approval.decidedAt),
    decision_note: approval.decisionNote,
    grant_expires_at: instant(approval.grantExpiresAt),
    consumed_at: instant(approval.consumedAt),
    consumed_by_instance: approval.consumedByInstance,
  };
}

/** One approval as one line for a person: id, status, then the fields that say what it is about. */
function listLine(approval: Approval, now: Date): string {
  const status = statusText(approval, now);
  const parts = [
    shown(approval.id),
    status,
    `created=${instant(approval.createdAt) ?? "-"}`,
    `actor=${shown(approval.actor)}`,
    `upstream=${shown(approval.upstream)}`,
    `tool=${shown(approval.tool)}`,
    `rule=${shown(approval.ruleId)}`,
  ];
  if (status === "pending") {
    parts.push(`expires=${instant(approval.expiresAt) ?? "-"}`);
  }
  if (approval.decidedBy !== null) {
    parts.push(`by=${shown(approval.decidedBy)}`);
  }
  if (status === "approved") {
    parts.push(`grant_expires=${instant(approval.grantExpiresAt) ?? "-"}`);
  }
  return `${parts.join(" ")}\n`;
}

export interface ApprovalsListOptions {
  readonly config: string | undefined;
  /** Value of `--status`, when given. */
  readonly status: ApprovalStatus | undefined;
  readonly json: boolean;
}

/**
 * `chaperone approvals list`: prints the most recently created approvals,
 * newest first, one per line; with `--json`, as one JSON object per line.
 * `--status` keeps the approvals that have that status now. Changes nothing.
 */
export function approvalsListCommand(
  options: ApprovalsListOptions,
  deps: ApprovalsDeps,
): Promise<number> {
  return withCurrentDatabase(options.config, deps, async (store) => {
    const now = clock(deps);
    const approvals = await store.listApprovals({
      ...(options.status === undefined ? {} : { status: options.status }),
      at: now,
      limit: MAX_APPROVAL_LIST_LIMIT,
    });
    if (approvals.length === 0 && !options.json) {
      deps.stdout.write(
        options.status === undefined ? NO_APPROVALS_TEXT : NO_APPROVALS_WITH_STATUS_TEXT,
      );
      return EXIT_OK;
    }
    const line = options.json
      ? (approval: Approval): string => `${printableJson(approvalColumns(approval, now))}\n`
      : (approval: Approval): string => listLine(approval, now);
    deps.stdout.write(approvals.map(line).join(""));
    if (approvals.length >= MAX_APPROVAL_LIST_LIMIT) {
      deps.stderr.write(LIST_CUT_NOTE);
    }
    return EXIT_OK;
  });
}

const PLAIN_TEXT = /^[A-Za-z0-9_.:/@-]+$/;

/**
 * A recorded value on a line of its own, whole. Plain characters are printed
 * as they are; anything else in double quotes with JSON escapes, so that what
 * a model put in a tool name or what a policy says in a reason cannot start a
 * new line or move the cursor.
 */
function whole(value: string): string {
  return PLAIN_TEXT.test(value) ? value : printableJson(value);
}

function approversText(allowed: readonly string[] | null): string {
  if (allowed === null) {
    return "any approver";
  }
  return allowed.length === 0 ? "nobody" : allowed.map(whole).join(", ");
}

/**
 * The value with the keys of every object in one fixed order, so that the
 * same arguments read the same whichever store kept them. A value that has no
 * canonical form is shown as it is.
 */
function sorted(value: JsonValue): JsonValue {
  try {
    return JSON.parse(canonicalize(value)) as JsonValue;
  } catch {
    return value;
  }
}

/** Everything about one approval, one field per line, the redacted arguments last. */
function detailText(approval: Approval, now: Date): string {
  const lines = [
    `approval: ${whole(approval.id)}`,
    `status: ${statusText(approval, now)}`,
    `created: ${instant(approval.createdAt) ?? "-"}`,
    `expires: ${instant(approval.expiresAt) ?? "-"}`,
    `actor: ${whole(approval.actor)}`,
    `upstream: ${whole(approval.upstream)}`,
    `tool: ${whole(approval.tool)}`,
    `rule: ${whole(approval.ruleId)}`,
    `reason: ${approval.reason === null ? "-" : whole(approval.reason)}`,
    `may decide: ${approversText(approval.allowedApprovers)}`,
    `fingerprint: ${whole(approval.fingerprint)}`,
    `policy: ${whole(approval.policyHash)}`,
  ];
  if (approval.decidedBy !== null) {
    lines.push(
      `decided by: ${whole(approval.decidedBy)}`,
      `decided at: ${instant(approval.decidedAt) ?? "-"}`,
      `note: ${approval.decisionNote === null ? "-" : whole(approval.decisionNote)}`,
    );
  }
  if (approval.grantExpiresAt !== null) {
    lines.push(`grant expires: ${instant(approval.grantExpiresAt) ?? "-"}`);
  }
  if (approval.consumedAt !== null) {
    lines.push(
      `used at: ${instant(approval.consumedAt) ?? "-"}`,
      `used by gateway: ${approval.consumedByInstance === null ? "-" : whole(approval.consumedByInstance)}`,
    );
  }
  // Every line of the arguments is indented, so none of them reads as a field of the approval.
  const args = printableJson(sorted(approval.argsRedacted), 2)
    .split("\n")
    .map((line) => `  ${line}`)
    .join("\n");
  lines.push(
    approval.argsTruncated
      ? "arguments (secrets redacted, long values cut):"
      : "arguments (secrets redacted):",
    args,
  );
  return `${lines.join("\n")}\n`;
}

export interface ApprovalsShowOptions {
  readonly config: string | undefined;
  readonly json: boolean;
}

/**
 * `chaperone approvals show <id>`: prints one approval, one field per line
 * and the redacted arguments last; with `--json`, as one JSON object on one
 * line. Exit code 1 when there is no approval with this id. Changes nothing.
 */
export function approvalsShowCommand(
  id: string,
  options: ApprovalsShowOptions,
  deps: ApprovalsDeps,
): Promise<number> {
  if (!APPROVAL_ID.test(id)) {
    deps.stderr.write(APPROVAL_ID_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  return withCurrentDatabase(options.config, deps, async (store) => {
    const approval = await store.getApproval(id);
    if (approval === null) {
      deps.stderr.write(APPROVAL_UNKNOWN_TEXT);
      return EXIT_ERROR;
    }
    const now = clock(deps);
    deps.stdout.write(
      options.json
        ? `${printableJson(approvalColumns(approval, now))}\n`
        : detailText(approval, now),
    );
    return EXIT_OK;
  });
}

export interface ApprovalsDecideOptions {
  readonly config: string | undefined;
  /** Value of `--note`, when given. */
  readonly note: string | undefined;
}

function decidedText(approval: Approval): string {
  const by = approval.decidedBy === null ? "" : ` by ${approval.decidedBy}`;
  if (approval.status !== "approved") {
    return `chaperone: approval ${approval.id} was denied${by}.\n`;
  }
  return (
    `chaperone: approval ${approval.id} was approved${by}. The call it covers is forwarded ` +
    `once: now if it is still waiting, otherwise when it is repeated before ` +
    `${instant(approval.grantExpiresAt) ?? "the grant runs out"}.\n`
  );
}

/**
 * `chaperone approvals approve <id>` and `chaperone approvals deny <id>`:
 * records the decision of the approver whose token is in
 * `CHAPERONE_APPROVER_TOKEN`, and writes the `approval_decision` event.
 *
 * The exit code is 0 only when the decision was recorded and audited. A
 * decision that was not recorded changes nothing and says why: no token, a
 * token that is nobody's, an approver the rule does not list, an approver
 * approving its own call, an approval that is no longer pending. The token is
 * never printed and never part of an error.
 */
export function approvalsDecideCommand(
  action: "approve" | "deny",
  id: string,
  options: ApprovalsDecideOptions,
  deps: ApprovalsDeps,
): Promise<number> {
  // The exit code says whether the decision was made: a reader that went away changes nothing about it.
  const ignore = (): void => undefined;
  deps.stdout.on("error", ignore);
  deps.stderr.on("error", ignore);
  if (!APPROVAL_ID.test(id)) {
    deps.stderr.write(APPROVAL_ID_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  const note = options.note ?? null;
  if (note !== null && note.length > MAX_DECISION_NOTE_LENGTH) {
    deps.stderr.write(NOTE_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  const token = Object.hasOwn(deps.env, APPROVER_TOKEN_ENV) ? deps.env[APPROVER_TOKEN_ENV] : "";
  if (token === undefined || token === "") {
    deps.stderr.write(NO_TOKEN_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  if (!isApproverToken(token)) {
    deps.stderr.write(TOKEN_REFUSED_TEXT);
    return Promise.resolve(EXIT_ERROR);
  }
  return withCurrentDatabase(options.config, deps, async (store, config) => {
    // Looked up by the hash alone: an unknown token and a disabled approver's are told the same.
    const approver = await store.findApproverByTokenHash(approverTokenHash(token));
    if (approver === null) {
      deps.stderr.write(TOKEN_REFUSED_TEXT);
      return EXIT_ERROR;
    }
    const result = await store.decideApproval(
      id,
      action === "approve"
        ? {
            action,
            approver: approver.name,
            note,
            grantTtlSeconds: config.approval.grantTtlSeconds,
            forbidSelfApproval: config.approval.forbidSelfApproval,
          }
        : { action, approver: approver.name, note },
      clock(deps),
    );
    if (!result.ok) {
      deps.stderr.write(
        result.reason === "conflict" ? notPendingText(result.status) : REFUSAL_TEXT[result.reason],
      );
      return EXIT_ERROR;
    }
    deps.stdout.write(decidedText(result.approval));
    let event: AuditEventInput | undefined;
    try {
      event = approvalDecisionEvent({
        id: (deps.newAuditId ?? randomUUID)(),
        ts: clock(deps),
        approval: result.approval,
        source: "cli",
        osUser: osUserOf(deps),
      });
      await store.appendAudit(event);
    } catch {
      // The decision is in the approval and cannot be taken back; what is missing is said in full.
      deps.stderr.write(
        DECISION_NOT_AUDITED_TEXT +
          (event === undefined ? "" : `${printableJson(auditEventColumns(event))}\n`),
      );
      return EXIT_ERROR;
    }
    return EXIT_OK;
  });
}
