import { resolve } from "node:path";

import { ConfigError, printable } from "../config/index.js";
import { ACTIONS, explain, lintPolicy, loadPolicy } from "../policy/index.js";
import type {
  Action,
  ConditionExplanation,
  EvaluationError,
  Explanation,
  JsonValue,
  LeafReason,
  Policy,
  RuleExplanation,
} from "../policy/index.js";
import type { CliDeps } from "./deps.js";
import { EXIT_CONFIG, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { report } from "./load.js";

type PolicyDeps = Pick<CliDeps, "cwd" | "stdout" | "stderr">;

export const NO_WARNINGS_TEXT = "chaperone: no warnings.\n";
/** Fixed text on purpose: what was given to `--args` or `--tool` is never echoed back. */
export const INVALID_ARGS_TEXT = "chaperone: --args is not valid JSON.\n";
export const EMPTY_TOOL_TEXT = "chaperone: --tool must not be empty.\n";

/** The actions `--expect` takes. */
export const EXPECTABLE: readonly Action[] = ACTIONS;

function load(file: string, deps: PolicyDeps): Policy | undefined {
  try {
    return loadPolicy(resolve(deps.cwd, file));
  } catch (error) {
    if (error instanceof ConfigError) {
      report(deps.stderr, error);
      return undefined;
    }
    throw error;
  }
}

/**
 * `chaperone policy lint <file>`: prints what the policy probably did not
 * mean, one warning per line, on stdout. Exit code 0 whether or not there are
 * warnings, 78 when the file is not a valid policy.
 */
export function policyLintCommand(file: string, deps: PolicyDeps): number {
  const policy = load(file, deps);
  if (policy === undefined) {
    return EXIT_CONFIG;
  }
  const warnings = lintPolicy(policy);
  for (const warning of warnings) {
    const arg = warning.arg === undefined ? "" : ` (arg ${warning.arg})`;
    deps.stdout.write(
      printable(
        `${policy.file}:${String(warning.line)}: warning: rule ${warning.ruleId}: ` +
          `${warning.message}${arg} [${warning.code}]`,
      ) + "\n",
    );
  }
  deps.stdout.write(
    warnings.length === 0
      ? NO_WARNINGS_TEXT
      : `chaperone: ${String(warnings.length)} ${warnings.length === 1 ? "warning" : "warnings"}.\n`,
  );
  return EXIT_OK;
}

export interface PolicyTestOptions {
  /** The tool name of the call to evaluate. */
  readonly tool: string;
  /** The arguments of the call, as JSON text. */
  readonly args: string;
  /** Also print every rule that was looked at. */
  readonly explain: boolean;
  /** The action the decision should have. */
  readonly expect: Action | undefined;
}

const ERROR_TEXT: Readonly<Record<EvaluationError, string>> = {
  tool_name: "the tool name is too long to be evaluated",
  arguments: "the arguments are not a JSON object",
  policy_limit: "the policy is larger than a policy may be",
  condition: "a test could not be evaluated",
  exception: "the evaluation failed",
};

const OUTCOME_TEXT: Readonly<Record<RuleExplanation["outcome"], string>> = {
  tool_not_matched: "not about this tool",
  condition_false: "condition false",
  matched: "matched",
  indeterminate: "could not be evaluated",
};

const REASON_TEXT: Readonly<Record<LeafReason, string>> = {
  satisfied: "satisfied",
  unsatisfied: "not satisfied",
  path_not_resolved: "the path does not resolve",
  no_usable_value: "no value the normalizers can take",
  path_limit: "the wildcards go through too many elements",
  normalizer_limit: "a string is longer than a normalizer takes, or has too many combining marks",
  test_limit: "a string is longer than the operator looks into",
};

const RESULT_TEXT: Readonly<Record<ConditionExplanation["result"], string>> = {
  true: "true",
  false: "false",
  indeterminate: "indeterminate",
  not_evaluated: "not evaluated",
};

/** One line per condition, indented by depth. Uses no stack, however deep the condition is. */
function conditionLines(when: ConditionExplanation): string[] {
  const lines: string[] = [];
  const pending: { condition: ConditionExplanation; depth: number }[] = [
    { condition: when, depth: 2 },
  ];
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { condition, depth } = next;
    const what =
      condition.kind === "leaf"
        ? `${String(condition.arg)} ${String(condition.operator)}`
        : condition.kind;
    let detail = "";
    if (condition.reason !== undefined) {
      const values =
        condition.values === undefined
          ? ""
          : `, ${String(condition.values)} ${condition.values === 1 ? "value" : "values"}`;
      detail = ` (${REASON_TEXT[condition.reason]}${values})`;
    }
    lines.push(`${"  ".repeat(depth)}${what}: ${RESULT_TEXT[condition.result]}${detail}`);
    // Pushed last first, so that they come off the stack in file order.
    for (const child of [...condition.conditions].reverse()) {
      pending.push({ condition: child, depth: depth + 1 });
    }
  }
  return lines;
}

function decisionLines(policy: Policy, explanation: Explanation): string[] {
  const { decision } = explanation;
  const rule = policy.rules.find((candidate) => candidate.id === decision.ruleId);
  const where = rule === undefined ? "" : ` (line ${String(rule.line)})`;
  const lines = [`decision: ${decision.action}`, `rule: ${decision.ruleId}${where}`];
  if (explanation.error !== undefined) {
    lines.push(`reason: ${ERROR_TEXT[explanation.error]}`);
  }
  if (decision.message !== undefined) {
    lines.push(`message: ${decision.message}`);
  }
  if (decision.approval?.reason !== undefined) {
    lines.push(`approval reason: ${decision.approval.reason}`);
  }
  if (decision.approval?.approvers !== undefined) {
    lines.push(`approvers: ${decision.approval.approvers.join(", ")}`);
  }
  if (decision.approval?.waitSeconds !== undefined) {
    lines.push(`approval wait: ${String(decision.approval.waitSeconds)} seconds`);
  }
  lines.push(`policy: ${policy.hash}`);
  return lines;
}

function explanationLines(explanation: Explanation): string[] {
  const lines = ["rules looked at, in order:"];
  for (const rule of explanation.rules) {
    lines.push(`  ${rule.ruleId} (line ${String(rule.line)}): ${OUTCOME_TEXT[rule.outcome]}`);
    if (rule.when !== undefined) {
      lines.push(...conditionLines(rule.when));
    }
  }
  if (explanation.rules.length === 0) {
    lines.push("  none");
  }
  return lines;
}

/**
 * `chaperone policy test <file> --tool <name> --args <json>`: says what the
 * policy decides about one call, without running anything. Prints the
 * decision and the rule that made it on stdout; with `explain`, also every
 * rule that was looked at and what became of each of its conditions.
 *
 * Exit code 0 when the call was evaluated, whatever the decision; with
 * `expect`, 0 when the decision is the expected one and 1 when it is not; 64
 * when `--args` is not JSON or `--tool` is empty; 78 when the file is not a
 * valid policy.
 *
 * Nothing printed repeats the tool name or any part of the arguments.
 */
export function policyTestCommand(
  file: string,
  options: PolicyTestOptions,
  deps: PolicyDeps,
): number {
  if (options.tool === "") {
    deps.stderr.write(EMPTY_TOOL_TEXT);
    return EXIT_USAGE;
  }
  let args: JsonValue;
  try {
    args = JSON.parse(options.args) as JsonValue;
  } catch {
    deps.stderr.write(INVALID_ARGS_TEXT);
    return EXIT_USAGE;
  }
  const policy = load(file, deps);
  if (policy === undefined) {
    return EXIT_CONFIG;
  }
  const explanation = explain(policy, { tool: options.tool, arguments: args });
  const lines = decisionLines(policy, explanation);
  if (options.explain) {
    lines.push(...explanationLines(explanation));
  }
  for (const line of lines) {
    deps.stdout.write(`${printable(line)}\n`);
  }
  const { action } = explanation.decision;
  if (options.expect !== undefined && options.expect !== action) {
    deps.stderr.write(`chaperone: expected ${options.expect}, the decision is ${action}.\n`);
    return EXIT_ERROR;
  }
  return EXIT_OK;
}
