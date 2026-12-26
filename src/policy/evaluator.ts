import { normalizeValue } from "./normalizers.js";
import { testValues } from "./operators.js";
import { resolvePath } from "./path.js";
import { MAX_CONDITION_DEPTH, MAX_RULES } from "./schema.js";
import type {
  Action,
  Condition,
  JsonValue,
  Leaf,
  Operator,
  Policy,
  Rule,
  RuleApproval,
} from "./schema.js";

/** The rule id of a decision made because no rule matched the call. */
export const DEFAULT_RULE_ID = "__default__";
/** The rule id of a decision made because the call could not be evaluated. */
export const ERROR_RULE_ID = "__error__";

/**
 * Longest tool name that is compared with the rules, in UTF-16 code units.
 * Matching a name against a glob costs up to the length of the name times
 * the length of the glob, and the name is chosen by the caller, so the
 * evaluator bounds it itself instead of trusting whoever calls it to. A
 * longer name is denied with {@link ERROR_RULE_ID}.
 */
export const MAX_EVALUATED_TOOL_NAME_LENGTH = 1024;

/** A tool call, as far as the policy is concerned. */
export interface ToolCall {
  /** The name of the tool, exactly as the caller wrote it. */
  readonly tool: string;
  /**
   * The arguments of the call: an object, or `undefined` or `null` when the
   * call has none, which is evaluated like an empty object. Anything else is
   * not a tool call and is denied with {@link ERROR_RULE_ID}.
   */
  readonly arguments: JsonValue | undefined;
}

/** What the evaluator takes from outside the policy file. */
export interface EvaluationOptions {
  /**
   * The configured approval wait. A `require_approval` rule that does not
   * set its own wait gets this one; a rule that does keeps its own.
   */
  readonly approvalWaitSeconds?: number | undefined;
}

/** What the policy says about one call. Frozen. */
export interface Decision {
  readonly action: Action;
  /** The id of the rule that decided, {@link DEFAULT_RULE_ID} or {@link ERROR_RULE_ID}. */
  readonly ruleId: string;
  /** The message of the `deny` rule that decided, when it has one. */
  readonly message: string | undefined;
  /**
   * Set exactly when the action is `require_approval`: the reason and the
   * approvers of the rule, and its wait or else the configured one.
   */
  readonly approval: RuleApproval | undefined;
  /** The hash of the policy that decided. */
  readonly policyHash: string;
}

/** `not_evaluated`: an earlier condition had already settled the answer. */
export type Truth = "true" | "false" | "indeterminate" | "not_evaluated";

/**
 * Why a test came out the way it did.
 *
 * - `satisfied`, `unsatisfied`: the operator judged what the path led to.
 * - `path_not_resolved`: the path leads nowhere in the arguments. False.
 * - `no_usable_value`: no value the path led to can be normalized (none is a
 *   string, or `url_decode` met an invalid sequence). False.
 * - `path_limit`: the wildcards of the path go through too many elements.
 * - `normalizer_limit`: a normalizer was given, or produced, more than it
 *   takes.
 * - `test_limit`: the operator was given a string longer than it looks into,
 *   or a value that is not JSON, or the match did not finish.
 *
 * The last three are indeterminate.
 */
export type LeafReason =
  | "satisfied"
  | "unsatisfied"
  | "path_not_resolved"
  | "no_usable_value"
  | "path_limit"
  | "normalizer_limit"
  | "test_limit";

/** What became of one condition. Nothing here repeats any part of the arguments. */
export interface ConditionExplanation {
  readonly kind: Condition["kind"];
  readonly result: Truth;
  /** Of a test: the path, as written in the policy. */
  readonly arg: string | undefined;
  /** Of a test: its operator. */
  readonly operator: Operator | undefined;
  /** Of a test that was evaluated. */
  readonly reason: LeafReason | undefined;
  /** Of a test that was evaluated and whose path was resolved: how many values the path led to. */
  readonly values: number | undefined;
  /**
   * Of `all`, `any` and `not`: their conditions, in file order, those that
   * were not evaluated included. Empty for a test, and for a combinator that
   * was itself not evaluated.
   */
  readonly conditions: readonly ConditionExplanation[];
}

/**
 * What became of one rule.
 *
 * - `tool_not_matched`: the rule is about other tools. Its `when` was not looked at.
 * - `condition_false`: the rule is about this tool and its `when` is false.
 * - `matched`: the rule decided.
 * - `indeterminate`: its `when` could not be evaluated, which ended the evaluation.
 */
export interface RuleExplanation {
  readonly ruleId: string;
  /** 1-based line of the rule in the policy file. */
  readonly line: number;
  readonly outcome: "tool_not_matched" | "condition_false" | "matched" | "indeterminate";
  /** `undefined` when the rule has no `when`, or when its tool did not match. */
  readonly when: ConditionExplanation | undefined;
}

/**
 * Why a call was denied with {@link ERROR_RULE_ID}.
 *
 * - `tool_name`: the name is not a string, or is longer than {@link MAX_EVALUATED_TOOL_NAME_LENGTH}.
 * - `arguments`: the arguments are neither an object nor absent.
 * - `policy_limit`: the policy has more rules, or deeper conditions, than a loaded policy can have.
 * - `condition`: a test was indeterminate.
 * - `exception`: something threw.
 */
export type EvaluationError =
  "tool_name" | "arguments" | "policy_limit" | "condition" | "exception";

/** A decision and how it was reached. */
export interface Explanation {
  readonly decision: Decision;
  /** Every rule that was looked at, in order. Rules after the one that decided are not listed. */
  readonly rules: readonly RuleExplanation[];
  /** Set exactly when the decision has {@link ERROR_RULE_ID}. */
  readonly error: EvaluationError | undefined;
}

type Determinate = "true" | "false";
type Outcome = Determinate | "indeterminate";

/**
 * Whether a tool name is what a glob describes. `*` stands for any run of
 * characters, the empty one included, and `?` for exactly one character (one
 * Unicode code point, so a character outside the Basic Multilingual Plane is
 * one, and so is a lone surrogate). Every other character stands for itself:
 * there are no classes, no escapes and no negation, and case matters.
 *
 * Takes at most the length of the name times the length of the glob, and no
 * stack: after a mismatch it goes back to the last `*` only.
 */
export function matchesGlob(glob: string, name: string): boolean {
  if (!glob.includes("*") && !glob.includes("?")) {
    return glob === name;
  }
  const pattern = Array.from(glob);
  const text = Array.from(name);
  let p = 0;
  let t = 0;
  let star = -1;
  let resume = 0;
  while (t < text.length) {
    const wanted = pattern[p];
    if (wanted === "*") {
      star = p;
      resume = t;
      p += 1;
    } else if (wanted !== undefined && (wanted === "?" || wanted === text[t])) {
      p += 1;
      t += 1;
    } else if (star >= 0) {
      // Let the last star take one more character and try again from there.
      resume += 1;
      p = star + 1;
      t = resume;
    } else {
      return false;
    }
  }
  while (pattern[p] === "*") {
    p += 1;
  }
  return p === pattern.length;
}

function appliesTo(rule: Rule, tool: string): boolean {
  return rule.tools.some((glob) => matchesGlob(glob, tool));
}

/** Thrown inside one evaluation, and caught by it, to end it with {@link ERROR_RULE_ID}. */
class Abort extends Error {
  constructor(readonly reason: EvaluationError) {
    super(reason);
  }
}

/**
 * One evaluation of one call. With `explain`, it also records what became of
 * each rule and condition; the decision is reached by the same steps either
 * way, so an explanation can never describe a different decision.
 */
class Evaluation {
  readonly rules: RuleExplanation[] = [];
  readonly #arguments: JsonValue | undefined;
  readonly #explain: boolean;

  constructor(args: JsonValue | undefined, explain: boolean) {
    this.#arguments = args;
    this.#explain = explain;
  }

  /** The rule that decides the call, or `undefined` when none matches. */
  decide(rules: readonly Rule[], tool: string): Rule | undefined {
    for (const rule of rules) {
      if (!appliesTo(rule, tool)) {
        this.#record(rule, "tool_not_matched", undefined);
        continue;
      }
      if (rule.when === undefined) {
        this.#record(rule, "matched", undefined);
        return rule;
      }
      const [outcome, explanation] = this.#condition(rule.when, 0);
      if (outcome === "indeterminate") {
        this.#record(rule, "indeterminate", explanation);
        throw new Abort("condition");
      }
      if (outcome === "true") {
        this.#record(rule, "matched", explanation);
        return rule;
      }
      this.#record(rule, "condition_false", explanation);
    }
    return undefined;
  }

  #record(
    rule: Rule,
    outcome: RuleExplanation["outcome"],
    when: ConditionExplanation | undefined,
  ): void {
    if (this.#explain) {
      this.rules.push({ ruleId: rule.id, line: rule.line, outcome, when });
    }
  }

  /** `depth` counts the combinators around `condition`. */
  #condition(condition: Condition, depth: number): [Outcome, ConditionExplanation | undefined] {
    if (condition.kind === "leaf") {
      return this.#leaf(condition);
    }
    if (depth >= MAX_CONDITION_DEPTH) {
      throw new Abort("policy_limit");
    }
    if (condition.kind === "not") {
      const [inner, explanation] = this.#condition(condition.condition, depth + 1);
      const outcome = inner === "indeterminate" ? inner : inner === "true" ? "false" : "true";
      return [outcome, this.#combinator("not", outcome, explanation && [explanation])];
    }
    // `all` is settled by its first false condition, `any` by its first true one.
    const settling: Determinate = condition.kind === "all" ? "false" : "true";
    let outcome: Outcome = settling === "true" ? "false" : "true";
    const explanations: ConditionExplanation[] = [];
    let settled = false;
    for (const child of condition.conditions) {
      if (settled) {
        // Only an explanation goes on past the condition that settled the answer.
        explanations.push(notEvaluated(child));
        continue;
      }
      const [inner, explanation] = this.#condition(child, depth + 1);
      if (explanation !== undefined) {
        explanations.push(explanation);
      }
      if (inner === "indeterminate" || inner === settling) {
        outcome = inner;
        settled = true;
        if (!this.#explain) {
          break;
        }
      }
    }
    return [
      outcome,
      this.#combinator(condition.kind, outcome, this.#explain ? explanations : undefined),
    ];
  }

  #combinator(
    kind: "all" | "any" | "not",
    result: Outcome,
    conditions: readonly ConditionExplanation[] | undefined,
  ): ConditionExplanation | undefined {
    return conditions === undefined
      ? undefined
      : {
          kind,
          result,
          arg: undefined,
          operator: undefined,
          reason: undefined,
          values: undefined,
          conditions,
        };
  }

  #leaf(leaf: Leaf): [Outcome, ConditionExplanation | undefined] {
    const [reason, values] = judge(leaf, this.#arguments);
    const outcome: Outcome =
      reason === "satisfied"
        ? "true"
        : reason === "path_limit" || reason === "normalizer_limit" || reason === "test_limit"
          ? "indeterminate"
          : "false";
    return [
      outcome,
      this.#explain
        ? {
            kind: "leaf",
            result: outcome,
            arg: leaf.arg,
            operator: leaf.test.operator,
            reason,
            values,
            conditions: [],
          }
        : undefined,
    ];
  }
}

/** What an explanation says of a condition that did not have to be evaluated. */
function notEvaluated(condition: Condition): ConditionExplanation {
  const leaf = condition.kind === "leaf";
  return {
    kind: condition.kind,
    result: "not_evaluated",
    arg: leaf ? condition.arg : undefined,
    operator: leaf ? condition.test.operator : undefined,
    reason: undefined,
    values: undefined,
    conditions: [],
  };
}

/**
 * Applies one test to the arguments of a call: resolves its path, normalizes
 * each value the path led to, and hands what is left to the operator.
 *
 * - A value that cannot be normalized satisfies nothing, whatever the
 *   operator, the negated ones included. It is as if the path had not led
 *   to it.
 * - `exists` is about the path, not about the values, so it is given the
 *   values as they were resolved: `exists: true` holds for a number even
 *   when the test lists normalizers.
 * - One value that makes a normalizer or the operator indeterminate makes
 *   the test indeterminate, even when another value satisfies it.
 */
function judge(leaf: Leaf, args: JsonValue | undefined): [LeafReason, number | undefined] {
  const resolution = resolvePath(leaf.path, args);
  if (resolution.kind !== "values") {
    return ["path_limit", undefined];
  }
  const { values } = resolution;
  const count = values.length;
  let usable: readonly JsonValue[] = values;
  if (leaf.test.operator !== "exists" && leaf.normalize.length > 0) {
    const normalized: JsonValue[] = [];
    for (const value of values) {
      const normalization = normalizeValue(leaf.normalize, value);
      if (normalization.outcome === "indeterminate") {
        return ["normalizer_limit", count];
      }
      if (normalization.outcome === "value") {
        normalized.push(normalization.value);
      }
    }
    usable = normalized;
  }
  const verdict = testValues(leaf.test, usable);
  if (verdict === "indeterminate") {
    return ["test_limit", count];
  }
  if (verdict === "satisfied") {
    return ["satisfied", count];
  }
  if (count === 0) {
    return ["path_not_resolved", count];
  }
  return [usable.length === 0 ? "no_usable_value" : "unsatisfied", count];
}

function isObject(value: JsonValue | undefined): boolean {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function run(
  policy: Policy,
  call: ToolCall,
  options: EvaluationOptions | undefined,
  explain: boolean,
): Explanation {
  const { hash } = policy;
  let evaluation: Evaluation | undefined;
  try {
    const { tool, arguments: args } = call;
    if (typeof (tool as unknown) !== "string" || tool.length > MAX_EVALUATED_TOOL_NAME_LENGTH) {
      throw new Abort("tool_name");
    }
    if (args !== undefined && args !== null && !isObject(args)) {
      throw new Abort("arguments");
    }
    if (policy.rules.length > MAX_RULES) {
      throw new Abort("policy_limit");
    }
    evaluation = new Evaluation(args, explain);
    const rule = evaluation.decide(policy.rules, tool);
    const decision: Decision =
      rule === undefined
        ? {
            action: "deny",
            ruleId: DEFAULT_RULE_ID,
            message: undefined,
            approval: undefined,
            policyHash: hash,
          }
        : {
            action: rule.action,
            ruleId: rule.id,
            message: rule.action === "deny" ? rule.message : undefined,
            approval:
              rule.action === "require_approval"
                ? Object.freeze({
                    reason: rule.approval?.reason,
                    waitSeconds: rule.approval?.waitSeconds ?? options?.approvalWaitSeconds,
                    approvers: rule.approval?.approvers,
                  })
                : undefined,
            policyHash: hash,
          };
    return { decision: Object.freeze(decision), rules: evaluation.rules, error: undefined };
  } catch (error) {
    return {
      decision: Object.freeze({
        action: "deny",
        ruleId: ERROR_RULE_ID,
        message: undefined,
        approval: undefined,
        policyHash: hash,
      }),
      rules: evaluation?.rules ?? [],
      error: error instanceof Abort ? error.reason : "exception",
    };
  }
}

/**
 * Decides what the policy says about one tool call.
 *
 * - Rules are tried in file order. The first one that is about the tool
 *   (its name is, or matches, one of the rule's names or globs; see
 *   {@link matchesGlob}) and whose `when` is true decides, and no rule after
 *   it is looked at. A rule without `when` decides for every call of its tools.
 * - When no rule decides, the call is denied with {@link DEFAULT_RULE_ID}.
 * - `all` is true when every condition is, `any` when some condition is,
 *   `not` when its condition is false. Conditions are evaluated in file
 *   order, and `all` and `any` stop at the first one that settles them.
 * - **A call that cannot be evaluated is denied** with {@link ERROR_RULE_ID}:
 *   a test that is indeterminate (a limit was exceeded), anything that
 *   throws, a tool name that is not a string or is longer than
 *   {@link MAX_EVALUATED_TOOL_NAME_LENGTH}, arguments that are neither an
 *   object nor absent. The evaluation stops there: the rule in question is
 *   never skipped in favor of a later one. A rule that is not about the tool
 *   is not evaluated at all, so it cannot make a call indeterminate.
 *
 * Pure: the same policy and the same call give the same decision; nothing
 * is read from anywhere else, neither the policy nor the call is changed,
 * and no code held by the arguments is run. Never throws, whatever the call
 * is, for a policy that came from the loader.
 */
export function evaluate(policy: Policy, call: ToolCall, options?: EvaluationOptions): Decision {
  return run(policy, call, options, false).decision;
}

/**
 * {@link evaluate}, with an account of every rule that was looked at and of
 * what each of its conditions came to. The decision is the one `evaluate`
 * gives. The account names rules, paths and operators from the policy and
 * never repeats a tool name or an argument.
 */
export function explain(policy: Policy, call: ToolCall, options?: EvaluationOptions): Explanation {
  return run(policy, call, options, true);
}
