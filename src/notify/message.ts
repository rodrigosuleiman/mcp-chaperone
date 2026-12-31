import type { Approval, JsonValue } from "../store/index.js";

/** The two shapes a notification can take. */
export type NotificationFormat = "slack" | "json";

export interface NotificationOptions {
  /** `slack`: one text for a Slack incoming webhook. `json`: the fields, for a program. */
  readonly format: NotificationFormat;
  /** Where approvers open the web interface. The link is this address plus `/approvals/<id>`. */
  readonly uiBaseUrl: string;
  /** Whether the arguments of the call go into the notification, as they were redacted. */
  readonly includeArgs: boolean;
}

/** Most UTF-16 code units of one value (a tool name, an actor) that the Slack text shows. */
export const MAX_NOTIFIED_VALUE_LENGTH = 256;

/** Most UTF-16 code units of the arguments, as JSON text, that the Slack text shows. */
export const MAX_NOTIFIED_ARGS_LENGTH = 3000;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Whether `text` is an address a notification can be sent to or a link can
 * be built on: an absolute `http` or `https` address. With `plain`, it must
 * also have no query and no fragment, because a path is added to it.
 */
export function isWebAddress(text: string, plain = false): boolean {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return false;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return false;
  }
  return !plain || (url.search === "" && url.hash === "" && !/[?#]/.test(text));
}

/**
 * The address of the page of one approval: the base address, without the
 * slashes it ends in, then `/approvals/` and the id.
 *
 * @throws TypeError when the base is not a plain `http` or `https` address
 *   or the id is not a UUID in lower case. The message repeats neither.
 */
export function approvalUrl(uiBaseUrl: string, id: string): string {
  if (typeof uiBaseUrl !== "string" || !isWebAddress(uiBaseUrl, true)) {
    throw new TypeError("the base address of the web interface is not an http or https address");
  }
  if (typeof id !== "string" || !UUID.test(id)) {
    throw new TypeError("the id of the approval is not a UUID");
  }
  let end = uiBaseUrl.length;
  while (uiBaseUrl.charCodeAt(end - 1) === 0x2f) {
    end -= 1;
  }
  return `${uiBaseUrl.slice(0, end)}/approvals/${id}`;
}

function unicodeEscapes(text: string): string {
  let escaped = "";
  for (let index = 0; index < text.length; index += 1) {
    escaped += `\\u${text.charCodeAt(index).toString(16).padStart(4, "0")}`;
  }
  return escaped;
}

// A backslash and a backtick; then everything that cannot be seen, moves the
// cursor, changes the direction of text or ends a line (control and format
// characters, separators, private-use and unassigned code points, halves of
// surrogate pairs), and every space that is not the plain one.
const CODE_UNSAFE = /[\\`\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Co}\p{Cn}\p{Cs}]/gu;

// The three characters Slack reads as the start of an entity, a mention, a
// link or a quotation. As entities they are shown and mean nothing.
const SLACK_CONTROL = /[&<>]/g;
const SLACK_ENTITIES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
};

function slackEntities(text: string): string {
  return text.replace(SLACK_CONTROL, (character) => String(SLACK_ENTITIES[character]));
}

/**
 * A value as Slack shows it without reading anything into it: inside a code
 * span, where `*`, `_` and `~` format nothing and nothing is turned into a
 * link.
 *
 * - `&`, `<` and `>` are written as entities, so that `<!channel>`, `<@U123>`
 *   and `<https://...|text>` are text, not a mention or a link.
 * - A backtick, which would end the span, is written as `\u0060`, and a
 *   backslash as `\\`, so that an escape in the result is always one this
 *   function wrote.
 * - A character that cannot be seen, that breaks the line or that changes
 *   the direction of text is written as a `\uXXXX` escape, and so is every
 *   space other than a single plain one between two other characters: a tool
 *   name cannot start a line of its own, hide part of itself or keep the
 *   span from being one.
 * - A value longer than {@link MAX_NOTIFIED_VALUE_LENGTH} code units is cut,
 *   and the text says by how much.
 * - The empty value is `(empty)`.
 */
export function slackCode(value: string): string {
  if (value === "") {
    return "(empty)";
  }
  const kept = value.slice(0, MAX_NOTIFIED_VALUE_LENGTH);
  const escaped = kept.replace(CODE_UNSAFE, (character, offset: number) => {
    if (character === "\\") {
      return "\\\\";
    }
    if (character !== " ") {
      return unicodeEscapes(character);
    }
    const alone =
      offset > 0 &&
      offset < kept.length - 1 &&
      kept[offset - 1] !== " " &&
      kept[offset + 1] !== " ";
    return alone ? " " : unicodeEscapes(character);
  });
  const span = `\`${slackEntities(escaped)}\``;
  return kept.length === value.length
    ? span
    : `${span} (cut: ${String(value.length - kept.length)} more characters)`;
}

// What `JSON.stringify` leaves in a string that a reader of the text cannot see.
const JSON_HIDDEN = /[`\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu;

/**
 * The redacted arguments as a code block for Slack: JSON text in which a
 * backtick and every character that cannot be seen are written as `\uXXXX`
 * escapes (the same characters to a JSON parser), and `&`, `<` and `>` as
 * entities. Text longer than {@link MAX_NOTIFIED_ARGS_LENGTH} code units is
 * cut, and the block is followed by a line that says so.
 */
function slackArguments(args: JsonValue, truncated: boolean): string {
  const json = JSON.stringify(args).replace(JSON_HIDDEN, unicodeEscapes);
  // A cut may leave half of an escape behind: it is text in a block either way.
  const kept = json.slice(0, MAX_NOTIFIED_ARGS_LENGTH);
  const notes: string[] = [];
  if (kept.length < json.length) {
    notes.push(
      `(cut: ${String(json.length - kept.length)} more characters; the approval page shows what was kept)`,
    );
  }
  if (truncated) {
    notes.push("(the arguments were too long to be kept whole)");
  }
  return [
    "Arguments, as they were redacted:",
    `\`\`\`\n${slackEntities(kept)}\n\`\`\``,
    ...notes,
  ].join("\n");
}

/** What is sent to a Slack incoming webhook. */
export interface SlackNotification {
  readonly text: string;
}

/** What is sent to a webhook that takes the fields as they are. */
export interface JsonNotification {
  readonly id: string;
  readonly actor: string;
  readonly upstream: string;
  readonly tool: string;
  readonly rule_id: string;
  readonly reason: string | null;
  /** When the approval stops being decidable, as an ISO 8601 time in UTC. */
  readonly expires_at: string;
  /** The page of the approval in the web interface. */
  readonly url: string;
  /** Only with `includeArgs`: the arguments as they were redacted. */
  readonly args?: JsonValue;
  /** Only with `includeArgs`: whether the redacted arguments were cut to be kept. */
  readonly args_truncated?: boolean;
}

export type Notification = SlackNotification | JsonNotification;

/**
 * Builds the notification that says an approval was asked for.
 *
 * - `slack`: `{ text }`, where the text is
 *   `` Approval needed: `<tool>` on `<upstream>` requested by `<actor>` (rule `<rule id>`). <url> ``.
 *   Each value is written as {@link slackCode} writes it: a tool name is
 *   chosen by a model, and nothing in it formats the text, mentions anybody,
 *   becomes a link or starts a line.
 * - `json`: the fields as they are kept, for a program to read: `id`,
 *   `actor`, `upstream`, `tool`, `rule_id`, `reason`, `expires_at`, `url`.
 *   Nothing in them is escaped; the receiver decides how to show them.
 * - The arguments of the call are in neither unless `includeArgs` is set,
 *   and then only as they were redacted to be kept, never as they were sent.
 *   The Slack text shows at most {@link MAX_NOTIFIED_ARGS_LENGTH} code units
 *   of them.
 *
 * @throws TypeError when the link cannot be built (see {@link approvalUrl}).
 */
export function buildNotification(approval: Approval, options: NotificationOptions): Notification {
  const url = approvalUrl(options.uiBaseUrl, approval.id);
  if (options.format === "json") {
    return {
      id: approval.id,
      actor: approval.actor,
      upstream: approval.upstream,
      tool: approval.tool,
      rule_id: approval.ruleId,
      reason: approval.reason,
      expires_at: approval.expiresAt.toISOString(),
      url,
      ...(options.includeArgs
        ? { args: approval.argsRedacted, args_truncated: approval.argsTruncated }
        : {}),
    };
  }
  const line =
    `Approval needed: ${slackCode(approval.tool)} on ${slackCode(approval.upstream)} ` +
    `requested by ${slackCode(approval.actor)} (rule ${slackCode(approval.ruleId)}). ` +
    slackEntities(url);
  return {
    text: options.includeArgs
      ? `${line}\n${slackArguments(approval.argsRedacted, approval.argsTruncated)}`
      : line,
  };
}
