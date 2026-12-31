import { MAX_APPROVAL_WAIT_SECONDS } from "../config/index.js";
import { ENVELOPE_KEYS, isLookalikeKey } from "../jsonrpc/index.js";
import { DEFAULT_RULE_ID, ERROR_RULE_ID, evaluate } from "../policy/index.js";
import type { Decision, JsonValue, Policy } from "../policy/index.js";

export { ERROR_RULE_ID };

/** The rule id recorded for a `tools/call` that is not shaped like one. */
export const MALFORMED_RULE_ID = "__malformed__";

/** Answer to a call that no rule allows. */
export const DEFAULT_DENIAL_TEXT = "Blocked by policy: no rule allows this tool call.";
/** Answer to a call that could not be evaluated, or could not be forwarded as it was evaluated. */
export const ERROR_DENIAL_TEXT = "Blocked by policy: the call could not be evaluated safely.";
/** Answer to a call that requires approval when the store is `memory`, which holds no approvals. */
export const MEMORY_STORE_APPROVAL_TEXT = "approvals require the postgres store";
/** Answer to a call the policy allows whose decision could not be put on record. */
export const AUDIT_UNAVAILABLE_TEXT = "Blocked: the audit log is unavailable.";

/**
 * Why a call was denied.
 *
 * - `rule`: a `deny` rule matched.
 * - `default`: no rule matched.
 * - `evaluation`: the policy could not be evaluated for this call.
 * - `approval_unavailable`: a `require_approval` rule matched and the store keeps no approvals.
 * - `not_serializable`: the request could not be written back as JSON.
 * - `too_large`: written back as JSON, the request is longer than a message may be.
 * - `failure`: something threw.
 * - `audit_unavailable`: the policy allowed the call, and the decision could
 *   not be recorded. Never an answer of the enforcer: whoever records the
 *   decision denies with it.
 */
export type DenialCause =
  | "rule"
  | "default"
  | "evaluation"
  | "approval_unavailable"
  | "not_serializable"
  | "too_large"
  | "failure"
  | "audit_unavailable";

/**
 * What is wrong with a `tools/call` request that is not shaped like one.
 *
 * - `params`: `params` is missing or is not an object.
 * - `name`: `params.name` is missing, is not a string or is empty.
 * - `name_too_long`: `params.name` is longer than the configured limit.
 * - `arguments`: `params.arguments` is present and is neither an object nor `null`.
 * - `lookalike_key`: the request or its `params` has a member whose name reads
 *   like one the gateway interprets without being it, such as `Params` or `NAME`.
 */
export type MalformedProblem = "params" | "name" | "name_too_long" | "arguments" | "lookalike_key";

/** The members of `params` that decide the call. */
const CALL_KEYS: readonly string[] = ["name", "arguments"];

/** The call a request asks for, as the policy evaluated it. */
export interface EvaluatedCall {
  readonly tool: string;
  /** As the request has them: an object, `null`, or `undefined` when the request has none. */
  readonly arguments: JsonValue | undefined;
}

/** Default for {@link EnforcementOptions.approvalWaitSeconds}: what the configuration defaults to. */
export const DEFAULT_APPROVAL_WAIT_SECONDS = 45;

/** What a `require_approval` rule asks for, with the configured wait where the rule sets none. */
export interface RequiredApproval {
  /** Why the rule asks, in the words of the policy file. */
  readonly reason: string | undefined;
  /** How long the call may be held waiting for a decision, in seconds. `0`: not at all. */
  readonly waitSeconds: number;
  /** Who may decide. `undefined`: any approver. */
  readonly approvers: readonly string[] | undefined;
}

/** What to do with one `tools/call` request. Frozen. */
export type Enforcement =
  /** Send `line` to the upstream: the request exactly as it was evaluated. */
  | {
      readonly outcome: "forward";
      /** The request written back as JSON, in UTF-8, without a line feed. */
      readonly line: Uint8Array;
      readonly ruleId: string;
      readonly policyHash: string;
      /** What was evaluated. For the audit trail only: it is never shown to the client. */
      readonly call: EvaluatedCall;
    }
  /**
   * Ask a human. `line` may be sent to the upstream only once somebody
   * approved this very call; until then nothing is.
   */
  | {
      readonly outcome: "approval";
      /** The request written back as JSON, in UTF-8, without a line feed. */
      readonly line: Uint8Array;
      readonly ruleId: string;
      readonly policyHash: string;
      /** What was evaluated. For the approval and the audit trail only: it is never shown to the client. */
      readonly call: EvaluatedCall;
      readonly approval: RequiredApproval;
    }
  /** Answer the client with a tool result that reports an error and says `text`. Nothing is sent to the upstream. */
  | {
      readonly outcome: "deny";
      /** Fixed wording, a rule id and the message of a rule: nothing that came with the request. */
      readonly text: string;
      readonly ruleId: string;
      readonly cause: DenialCause;
      /** `undefined` when the policy could not even be obtained. */
      readonly policyHash: string | undefined;
      /** What was evaluated, or `undefined` when the request never got that far. For the audit trail only. */
      readonly call: EvaluatedCall | undefined;
    }
  /** Answer the client with the JSON-RPC error for invalid parameters. Nothing is sent to the upstream. */
  | {
      readonly outcome: "malformed";
      readonly ruleId: typeof MALFORMED_RULE_ID;
      readonly problem: MalformedProblem;
      /** The tool the request names, when the name itself is in order. For the audit trail only. */
      readonly tool: string | undefined;
      /** Hash of the policy in force when the request was refused. */
      readonly policyHash: string;
    };

/** Decides what to do with a parsed `tools/call` request. Never throws. */
export type ToolCallEnforcer = (message: unknown) => Enforcement;

export interface EnforcementOptions {
  /**
   * The policy in force. Asked once per call, so that a call is decided by
   * one version of the policy from beginning to end.
   */
  readonly policy: () => Policy;
  /** Longest tool name accepted, in UTF-16 code units. */
  readonly maxToolNameLength: number;
  /**
   * Longest request that may be sent to the upstream, in bytes. Writing a
   * request back can make it longer than the line it came in (`1e20` becomes
   * 21 digits), and the limit of what the gateway reads is also the limit of
   * what it writes.
   */
  readonly maxMessageBytes: number;
  /**
   * Where approvals would be kept. `memory` keeps none, so a call that
   * requires approval is denied and told so.
   */
  readonly store: "memory" | "postgres";
  /**
   * How long a call that requires approval is held waiting for a decision,
   * in seconds, when the rule that matched does not say. From 0 to
   * {@link MAX_APPROVAL_WAIT_SECONDS}; default {@link DEFAULT_APPROVAL_WAIT_SECONDS}.
   */
  readonly approvalWaitSeconds?: number;
}

function requirePositiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer`);
  }
}

function isObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The value of an own property, or `undefined`: nothing is ever read from a prototype. */
function own(object: Readonly<Record<string, unknown>>, key: string): unknown {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

function hasLookalikeKey(
  object: Readonly<Record<string, unknown>>,
  names: readonly string[],
): boolean {
  return Object.keys(object).some((key) => isLookalikeKey(key, names));
}

function malformed(problem: MalformedProblem, policyHash: string, tool?: string): Enforcement {
  return Object.freeze({
    outcome: "malformed",
    ruleId: MALFORMED_RULE_ID,
    problem,
    tool,
    policyHash,
  });
}

function denied(
  cause: DenialCause,
  ruleId: string,
  text: string,
  policyHash: string | undefined,
  call?: EvaluatedCall,
): Enforcement {
  return Object.freeze({ outcome: "deny", text, ruleId, cause, policyHash, call });
}

/**
 * The answer to a call a `deny` rule matched. The rule id and the message
 * come from the policy file; nothing comes from the request.
 */
export function ruleDenialText(ruleId: string, message: string | undefined): string {
  const text = `Blocked by policy (rule: ${ruleId}).`;
  return message === undefined ? text : `${text} ${message}`;
}

function denialOf(decision: Decision, call: EvaluatedCall): Enforcement {
  const { ruleId, policyHash } = decision;
  if (ruleId === ERROR_RULE_ID) {
    return denied("evaluation", ruleId, ERROR_DENIAL_TEXT, policyHash, call);
  }
  if (ruleId === DEFAULT_RULE_ID) {
    return denied("default", ruleId, DEFAULT_DENIAL_TEXT, policyHash, call);
  }
  return denied("rule", ruleId, ruleDenialText(ruleId, decision.message), policyHash, call);
}

function enforce(
  message: unknown,
  options: EnforcementOptions,
  approvalWaitSeconds: number,
): Enforcement {
  const policy = options.policy();
  const policyHash = policy.hash;

  // What goes to the upstream is this text and nothing else. Everything
  // below looks at what this text says, not at the line the client sent.
  let text: string;
  let request: unknown;
  try {
    text = JSON.stringify(message);
    request = JSON.parse(text);
  } catch {
    return denied("not_serializable", ERROR_RULE_ID, ERROR_DENIAL_TEXT, policyHash);
  }

  if (!isObject(request)) {
    return malformed("params", policyHash);
  }
  const params = own(request, "params");
  if (!isObject(params)) {
    return malformed("params", policyHash);
  }
  // What is forwarded carries every member of the request. A server that
  // matches member names loosely would read `Name` where the policy read
  // `name`, so a request with both, or with the look-alike alone, is refused.
  if (hasLookalikeKey(request, ENVELOPE_KEYS) || hasLookalikeKey(params, CALL_KEYS)) {
    return malformed("lookalike_key", policyHash);
  }
  const name = own(params, "name");
  if (typeof name !== "string" || name.length === 0) {
    return malformed("name", policyHash);
  }
  if (name.length > options.maxToolNameLength) {
    return malformed("name_too_long", policyHash);
  }
  const args = own(params, "arguments");
  if (args !== undefined && args !== null && !isObject(args)) {
    return malformed("arguments", policyHash, name);
  }

  const call: EvaluatedCall = Object.freeze({
    tool: name,
    arguments: args as JsonValue | undefined,
  });
  const decision = evaluate(policy, call, { approvalWaitSeconds });
  if (decision.action === "deny") {
    return denialOf(decision, call);
  }
  const { ruleId } = decision;
  // Anything that is not a plain `allow` needs a human: nothing else lets a call through.
  const requiresApproval = decision.action !== "allow";
  if (requiresApproval && options.store === "memory") {
    return denied("approval_unavailable", ruleId, MEMORY_STORE_APPROVAL_TEXT, policyHash, call);
  }

  // Checked before anybody is asked: an approval of a call that cannot be sent would be worthless.
  const line = Buffer.from(text, "utf8");
  if (line.length > options.maxMessageBytes) {
    return denied("too_large", ERROR_RULE_ID, ERROR_DENIAL_TEXT, policyHash, call);
  }
  if (requiresApproval) {
    const asked = decision.approval;
    const approval: RequiredApproval = Object.freeze({
      reason: asked?.reason,
      // The evaluator was given the configured wait, so a rule without one has it.
      waitSeconds: asked?.waitSeconds ?? approvalWaitSeconds,
      approvers: asked?.approvers,
    });
    return Object.freeze({ outcome: "approval", line, ruleId, policyHash, call, approval });
  }
  return Object.freeze({ outcome: "forward", line, ruleId, policyHash, call });
}

/**
 * Builds the function that decides what happens to each `tools/call`
 * request: checks its shape, evaluates the policy and, when the policy allows
 * the call, produces the line to send to the upstream.
 *
 * **What is evaluated is what is forwarded.** The request is written back as
 * JSON once, and that text is both what the policy is evaluated on (it is
 * parsed again for that) and what goes to the upstream. The line the client
 * sent is not used again. A key that appears twice, an unusual escape or a
 * number that does not fit a double therefore cannot make the upstream see a
 * call the policy did not see: both see the same text.
 *
 * - `params` must be an object, `params.name` a non-empty string within the
 *   limit, and `params.arguments` an object, `null` or absent. Anything else
 *   is `malformed`, and is not evaluated.
 * - A request with a member that reads like `jsonrpc`, `id`, `method` or
 *   `params` without being it, or whose `params` has one that reads like
 *   `name` or `arguments`, is `malformed` too: the upstream might read that
 *   member in place of the one that was evaluated. Members of `arguments`
 *   are not looked at: their names belong to the tool.
 * - Absent and `null` arguments are evaluated as an empty object and
 *   forwarded as they came: absent stays absent, `null` stays `null`.
 * - Everything else in the request is forwarded too: other members of
 *   `params`, such as `_meta`, are part of the text.
 * - Only an `allow` decision forwards. `deny`, no matching rule and an
 *   evaluation that could not be completed all deny, and so does anything
 *   that throws.
 * - A `require_approval` decision is `approval`: the line is produced, and
 *   whoever gets it must not send it before a human approved the call. With
 *   the `memory` store, which keeps no approvals, it is a denial.
 * - The answer to a denied call is fixed wording plus the id and the message
 *   of the rule. It never repeats the tool name, the arguments or anything
 *   else the request carried.
 *
 * The function returned never throws and keeps nothing between calls.
 *
 * @throws RangeError when a limit is not a positive integer, or the wait is
 *   not a whole number of seconds from 0 to {@link MAX_APPROVAL_WAIT_SECONDS}.
 */
export function createEnforcer(options: EnforcementOptions): ToolCallEnforcer {
  requirePositiveInteger(options.maxToolNameLength, "maxToolNameLength");
  requirePositiveInteger(options.maxMessageBytes, "maxMessageBytes");
  const wait = options.approvalWaitSeconds ?? DEFAULT_APPROVAL_WAIT_SECONDS;
  if (!Number.isSafeInteger(wait) || wait < 0 || wait > MAX_APPROVAL_WAIT_SECONDS) {
    throw new RangeError(
      `approvalWaitSeconds must be an integer from 0 to ${String(MAX_APPROVAL_WAIT_SECONDS)}`,
    );
  }
  return (message) => {
    try {
      return enforce(message, options, wait);
    } catch {
      // Whatever went wrong, the call is not forwarded.
      return denied("failure", ERROR_RULE_ID, ERROR_DENIAL_TEXT, undefined);
    }
  };
}
