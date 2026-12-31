import { printableJson } from "../cli/audit.js";

/**
 * `text` as HTML text that is safe between tags and inside a quoted
 * attribute value: the characters that open or close a tag, an entity or an
 * attribute are written as entities. Everything a page shows goes through
 * this, whoever it came from.
 */
export function escapeHtml(text: string): string {
  // The ampersand first: the entities written after it hold one each.
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("`", "&#96;")
    .replaceAll("=", "&#61;");
}

// Control and format characters (the ones that move the cursor, change the
// direction of text or cannot be seen), line and paragraph separators,
// private-use and unassigned code points, and halves of surrogate pairs.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}]/u;

/**
 * A recorded value as an approver should read it. Text made of characters
 * that can be seen is shown as it is. Text that holds a character that
 * cannot be seen, or that changes how the text around it is laid out (a
 * control character, a direction mark, a line separator), is shown as a JSON
 * string, in quotes, with those characters written as escapes: what a model
 * put in a tool name cannot hide part of itself or reorder what stands next
 * to it. The result is not HTML yet: it still goes through {@link escapeHtml}.
 */
export function visibleText(value: string): string {
  return HIDDEN.test(value) ? printableJson(value) : value;
}

/** A recorded value as HTML text: {@link visibleText}, then {@link escapeHtml}. */
export function shownHtml(value: string | null): string {
  return value === null ? "-" : escapeHtml(visibleText(value));
}
