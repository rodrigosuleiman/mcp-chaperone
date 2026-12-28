import { createEnforcer } from "../../src/enforcement/index.js";
import type { EnforcementOptions, ToolCallEnforcer } from "../../src/enforcement/index.js";
import { parsePolicy } from "../../src/policy/index.js";
import type { Policy } from "../../src/policy/index.js";

/** A policy from its text, as if read from `policy.yaml`. */
export function policyOf(text: string): Policy {
  return parsePolicy(new TextEncoder().encode(text), "policy.yaml");
}

/** A policy whose only rule allows every call. */
export const ALLOW_ALL_POLICY = `version: 1
default: deny
rules:
  - id: everything
    tool: "*"
    action: allow
`;

/** The real enforcer over a policy given as text, with the default limits unless overridden. */
export function enforcerFor(
  policy: string,
  options: Partial<Omit<EnforcementOptions, "policy">> = {},
): ToolCallEnforcer {
  const loaded = policyOf(policy);
  return createEnforcer({
    policy: () => loaded,
    maxToolNameLength: 256,
    maxMessageBytes: 4 * 1024 * 1024,
    store: "memory",
    ...options,
  });
}

/** What {@link forwardEverything} says every call is: its tests are not about the call. */
export const FORWARDED_CALL = Object.freeze({ tool: "anything", arguments: undefined });

/**
 * Stands in for the enforcer in tests that are about relaying, not about
 * policy: every `tools/call` is forwarded, written back from what was parsed,
 * whatever its parameters are.
 */
export const forwardEverything: ToolCallEnforcer = (message) => ({
  outcome: "forward",
  line: new TextEncoder().encode(JSON.stringify(message)),
  ruleId: "everything",
  policyHash: "0".repeat(64),
  call: FORWARDED_CALL,
});
