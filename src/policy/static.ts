import { matchesGlob, MAX_EVALUATED_TOOL_NAME_LENGTH } from "./evaluator.js";
import type { Policy } from "./schema.js";

/**
 * Whether the policy denies every call of the tool with this name, whatever
 * its arguments are, as far as the name alone tells:
 *
 * - no rule is about the name, so the default applies; or
 * - the first rule that is about the name is a `deny` rule without `when`; or
 * - the name is longer than {@link MAX_EVALUATED_TOOL_NAME_LENGTH}, which no
 *   rule is ever asked about.
 *
 * Only the first rule about the name is looked at. A tool whose first rule
 * is a `deny` with a condition is not statically denied, even when a later
 * rule denies everything the condition lets through: telling that would mean
 * reasoning about conditions.
 *
 * `true` implies that `evaluate` denies the tool for any arguments. `false`
 * implies nothing: the call is still evaluated when it is made.
 */
export function isStaticallyDenied(policy: Policy, tool: string): boolean {
  if (tool.length > MAX_EVALUATED_TOOL_NAME_LENGTH) {
    return true;
  }
  for (const rule of policy.rules) {
    if (rule.tools.some((glob) => matchesGlob(glob, tool))) {
      return rule.action === "deny" && rule.when === undefined;
    }
  }
  return true;
}
