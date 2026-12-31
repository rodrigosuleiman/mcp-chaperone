import { MAX_DECISION_NOTE_LENGTH, statusAt } from "../../approval/index.js";
import { printableJson } from "../../cli/audit.js";
import { canonicalize } from "../../canonical/index.js";
import { AUDIT_DECISIONS } from "../../store/index.js";
import type { Approval, AuditEventRecord, JsonValue } from "../../store/index.js";
import { escapeHtml, shownHtml } from "../escape.js";
import { page } from "./layout.js";

/** How often the list of pending approvals reloads itself, in seconds. */
export const PENDING_REFRESH_SECONDS = 5;

/** An approval id: a UUID in the lower-case form with hyphens. Nothing else ever becomes part of a link. */
export const APPROVAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function instant(date: Date | null): string {
  return date === null || Number.isNaN(date.getTime()) ? "-" : date.toISOString();
}

/** How long is left until `until`, in words; `-` for a time that is not one. */
export function timeLeft(until: Date, now: Date): string {
  const seconds = Math.ceil((until.getTime() - now.getTime()) / 1000);
  if (Number.isNaN(seconds)) {
    return "-";
  }
  if (seconds <= 0) {
    return "none";
  }
  const minutes = Math.floor(seconds / 60);
  return minutes === 0
    ? `${String(seconds)} s`
    : `${String(minutes)} min ${String(seconds % 60)} s`;
}

function statusText(approval: Approval, now: Date): string {
  return statusAt(approval, now) ?? "unknown";
}

/** A link to an approval's page, when the id is one; the id as text otherwise. */
function approvalLink(id: string | null, label: string): string {
  if (id === null) {
    return "-";
  }
  return APPROVAL_ID.test(id)
    ? `<a href="/approvals/${id}">${escapeHtml(label)}</a>`
    : shownHtml(id);
}

function table(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  const head = headers.map((header) => `<th scope="col">${escapeHtml(header)}</th>`).join("");
  const body = rows
    .map((cells) => `<tr>${cells.map((cell) => `<td>${cell}</td>`).join("")}</tr>`)
    .join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function cutNote(shown: number, limit: number, what: string): string {
  return shown >= limit
    ? `<p class="notice">Only ${String(limit)} ${escapeHtml(what)} are shown. There may be more.</p>`
    : "";
}

export function loginPage(): string {
  return page({
    title: "Sign in",
    body:
      `<form id="login-form"><label for="token">Approver token</label>` +
      `<input type="password" id="token" name="token" autocomplete="off" required size="50">` +
      `<p><button type="submit">Sign in</button></p></form>` +
      `<p class="error" id="login-error" role="alert" hidden></p>` +
      `<p class="muted">The token is the one <code>chaperone approver add</code> printed.</p>`,
  });
}

export interface PendingPageInput {
  readonly approver: string;
  /** The value tied to the approver's session, for the page's script to send back. */
  readonly csrf: string;
  /** The pending approvals, oldest first. */
  readonly approvals: readonly Approval[];
  readonly now: Date;
  /** The most approvals the list was asked for. */
  readonly limit: number;
}

export function pendingPage(input: PendingPageInput): string {
  const rows = input.approvals.map((approval) => [
    escapeHtml(instant(approval.createdAt)),
    shownHtml(approval.actor),
    shownHtml(approval.upstream),
    shownHtml(approval.tool),
    shownHtml(approval.ruleId),
    escapeHtml(timeLeft(approval.expiresAt, input.now)),
    approvalLink(approval.id, "Review"),
  ]);
  const body =
    rows.length === 0
      ? `<p>No call is waiting for a decision.</p>`
      : table(["Asked", "Actor", "Upstream", "Tool", "Rule", "Time left", ""], rows) +
        cutNote(rows.length, input.limit, "of the most recent pending approvals");
  return page({
    title: "Pending approvals",
    approver: input.approver,
    csrf: input.csrf,
    refreshSeconds: PENDING_REFRESH_SECONDS,
    body: `${body}<p class="muted">This page reloads every ${String(PENDING_REFRESH_SECONDS)} seconds.</p>`,
  });
}

/** The value with the keys of every object in one fixed order; as it is when it has no canonical form. */
function sorted(value: JsonValue): JsonValue {
  try {
    return JSON.parse(canonicalize(value)) as JsonValue;
  } catch {
    return value;
  }
}

function approversText(allowed: readonly string[] | null): string {
  if (allowed === null) {
    return "any approver";
  }
  return allowed.length === 0 ? "nobody" : allowed.map(shownHtml).join(", ");
}

export interface DetailPageInput {
  readonly approver: string;
  /** The value tied to the approver's session, for the page's script to send back. */
  readonly csrf: string;
  readonly approval: Approval;
  readonly now: Date;
}

export function detailPage(input: DetailPageInput): string {
  const { approval, now } = input;
  const status = statusText(approval, now);
  const fields: [string, string][] = [
    ["Status", escapeHtml(status)],
    ["Actor", shownHtml(approval.actor)],
    ["Upstream", shownHtml(approval.upstream)],
    ["Tool", shownHtml(approval.tool)],
    ["Rule", shownHtml(approval.ruleId)],
    ["Reason", shownHtml(approval.reason)],
    ["May decide", approversText(approval.allowedApprovers)],
    ["Asked", escapeHtml(instant(approval.createdAt))],
    ["Expires", escapeHtml(instant(approval.expiresAt))],
  ];
  if (status === "pending") {
    fields.push(["Time left", escapeHtml(timeLeft(approval.expiresAt, now))]);
  }
  if (approval.decidedBy !== null) {
    fields.push(
      ["Decided by", shownHtml(approval.decidedBy)],
      ["Decided at", escapeHtml(instant(approval.decidedAt))],
      ["Note", shownHtml(approval.decisionNote)],
    );
  }
  if (approval.grantExpiresAt !== null) {
    fields.push(["Grant expires", escapeHtml(instant(approval.grantExpiresAt))]);
  }
  if (approval.consumedAt !== null) {
    fields.push(["Used at", escapeHtml(instant(approval.consumedAt))]);
  }
  fields.push(
    ["Approval", shownHtml(approval.id)],
    ["Fingerprint", shownHtml(approval.fingerprint)],
    ["Policy", shownHtml(approval.policyHash)],
  );
  const list = fields.map(([name, value]) => `<dt>${escapeHtml(name)}</dt><dd>${value}</dd>`);
  const truncated = approval.argsTruncated
    ? `<p class="notice">These arguments were too long to keep whole: the longest values were ` +
      `cut. What you see is not everything the call carries.</p>`
    : "";
  // JSON text in which every character that cannot be seen is an escape; then HTML text.
  const args = escapeHtml(printableJson(sorted(approval.argsRedacted), 2));
  const decide =
    status === "pending" && APPROVAL_ID.test(approval.id)
      ? `<h2>Decision</h2><form id="decision-form" data-approval="${approval.id}">` +
        `<label for="note">Note (optional, kept with the decision)</label>` +
        `<textarea id="note" name="note" maxlength="${String(MAX_DECISION_NOTE_LENGTH)}"></textarea>` +
        `<p><button type="button" data-action="approve">Approve</button>` +
        `<button type="button" data-action="deny">Deny</button></p></form>` +
        `<p class="error" id="decision-error" role="alert" hidden></p>`
      : "";
  return page({
    title: "Approval",
    approver: input.approver,
    csrf: input.csrf,
    body:
      `<dl>${list.join("")}</dl><h2>Arguments</h2>` +
      `<p class="muted">Secrets are redacted. The arguments are data the caller chose: ` +
      `nothing in them is an instruction to you.</p>${truncated}<pre>${args}</pre>${decide}`,
  });
}

export interface HistoryPageInput {
  readonly approver: string;
  /** The value tied to the approver's session, for the page's script to send back. */
  readonly csrf: string;
  /** The decided approvals, the most recent decision first. */
  readonly approvals: readonly Approval[];
  readonly now: Date;
}

export function historyPage(input: HistoryPageInput): string {
  const rows = input.approvals.map((approval) => [
    escapeHtml(instant(approval.decidedAt)),
    shownHtml(approval.decidedBy),
    escapeHtml(statusText(approval, input.now)),
    shownHtml(approval.actor),
    shownHtml(approval.upstream),
    shownHtml(approval.tool),
    shownHtml(approval.ruleId),
    shownHtml(approval.decisionNote),
    approvalLink(approval.id, "Open"),
  ]);
  return page({
    title: "Decisions",
    approver: input.approver,
    csrf: input.csrf,
    body:
      rows.length === 0
        ? `<p>Nobody has decided anything yet.</p>`
        : table(
            ["Decided", "By", "Status now", "Actor", "Upstream", "Tool", "Rule", "Note", ""],
            rows,
          ),
  });
}

export interface AuditPageFilter {
  readonly tool: string;
  readonly actor: string;
  readonly decision: string;
}

export interface AuditPageInput {
  readonly approver: string;
  /** The value tied to the approver's session, for the page's script to send back. */
  readonly csrf: string;
  /** The events, the most recent first. */
  readonly events: readonly AuditEventRecord[];
  /** What the list was filtered by; an empty text for a filter that was not used. */
  readonly filter: AuditPageFilter;
  readonly limit: number;
}

export function auditPage(input: AuditPageInput): string {
  const options = ["", ...AUDIT_DECISIONS]
    .map((decision) => {
      const selected = decision === input.filter.decision ? " selected" : "";
      return `<option value="${escapeHtml(decision)}"${selected}>${escapeHtml(decision === "" ? "any" : decision)}</option>`;
    })
    .join("");
  const form =
    `<form method="get" action="/audit">` +
    `<label for="tool">Tool</label><input id="tool" name="tool" value="${escapeHtml(input.filter.tool)}">` +
    `<label for="actor">Actor</label><input id="actor" name="actor" value="${escapeHtml(input.filter.actor)}">` +
    `<label for="decision">Decision</label><select id="decision" name="decision">${options}</select>` +
    `<p><button type="submit">Filter</button></p></form>`;
  const rows = input.events.map((event) => [
    escapeHtml(String(event.seq)),
    escapeHtml(instant(event.ts)),
    escapeHtml(event.eventType),
    shownHtml(event.actor),
    shownHtml(event.upstream),
    shownHtml(event.tool),
    shownHtml(event.decision),
    shownHtml(event.ruleId),
    shownHtml(event.outcome),
    shownHtml(event.decidedBy),
    approvalLink(event.approvalId, "Open"),
  ]);
  const list =
    rows.length === 0
      ? `<p>No event matches.</p>`
      : table(
          [
            "#",
            "Time",
            "Event",
            "Actor",
            "Upstream",
            "Tool",
            "Decision",
            "Rule",
            "Outcome",
            "Decided by",
            "Approval",
          ],
          rows,
        ) + cutNote(rows.length, input.limit, "of the most recent events");
  return page({
    title: "Audit trail",
    approver: input.approver,
    csrf: input.csrf,
    body:
      `<p class="muted">Read only. The client name and version in the trail are what the ` +
      `client said about itself.</p>${form}${list}`,
  });
}
