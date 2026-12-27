import { createHash } from "node:crypto";

import {
  ConfigError,
  decodeText,
  describeIssues,
  issueAt,
  parseYaml,
  readFileBytes,
} from "../config/index.js";
import type { ConfigIssue, FileReader, ParsedYaml, YamlValue } from "../config/index.js";
import { parsePath } from "./path.js";
import type { Segment } from "./path.js";
import { compilePattern } from "./regex.js";
import type { CompiledPattern } from "./regex.js";
import {
  JSON_TYPES,
  MAX_CONDITION_DEPTH,
  MAX_PATTERN_LENGTH,
  NORMALIZERS,
  OPERATORS,
  policyFileSchema,
  REGEX_FLAGS,
  RULE_ID_PATTERN,
} from "./schema.js";
import type {
  Condition,
  Leaf,
  Normalizer,
  Operator,
  Policy,
  PolicyFile,
  Rule,
  Test,
} from "./schema.js";

type Path = readonly PropertyKey[];
type Mapping = Readonly<Record<string, YamlValue>>;

function isMapping(value: YamlValue | undefined): value is Mapping {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The value of an own key of a mapping read from the file. Nothing is ever read from a prototype. */
function own(mapping: Mapping, key: string): YamlValue | undefined {
  return Object.hasOwn(mapping, key) ? mapping[key] : undefined;
}

const COMBINATORS: readonly string[] = ["all", "any", "not"];
const NOT_AN_INTEGER = "must be a non-negative integer";

/**
 * What is wrong with the value given to an operator, or `undefined` when it
 * can be used. The wording is fixed: it never repeats the value.
 */
function operandProblem(operator: Operator, value: YamlValue): string | undefined {
  switch (operator) {
    case "equals":
    case "not_equals":
    case "contains":
    case "not_contains":
      return undefined;
    case "in":
    case "not_in":
      return Array.isArray(value) ? undefined : "must be a list";
    case "matches":
    case "not_matches":
      if (typeof value !== "string") {
        return "must be a string";
      }
      return value.length > MAX_PATTERN_LENGTH
        ? `must be at most ${String(MAX_PATTERN_LENGTH)} characters`
        : undefined;
    case "starts_with":
    case "ends_with":
      return typeof value === "string" ? undefined : "must be a string";
    case "gt":
    case "gte":
    case "lt":
    case "lte":
      return typeof value === "number" ? undefined : "must be a number";
    case "exists":
      return typeof value === "boolean" ? undefined : "must be true or false";
    case "type":
      return (JSON_TYPES as readonly unknown[]).includes(value)
        ? undefined
        : `must be one of: ${JSON_TYPES.join(", ")}`;
    case "max_length":
    case "min_length":
      return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
        ? undefined
        : NOT_AN_INTEGER;
  }
}

const ONLY_FLAGS = new RegExp(`^[${REGEX_FLAGS.join("")}]*$`);

/** Whether `flags` holds only supported letters, each at most once. */
function validFlags(flags: string): boolean {
  return ONLY_FLAGS.test(flags) && new Set(flags).size === flags.length;
}

/** Checks one policy file's rules and turns them into what the evaluator uses. */
class Builder {
  readonly issues: ConfigIssue[] = [];
  readonly #document: ParsedYaml;
  readonly #data: Mapping;

  constructor(document: ParsedYaml, data: Mapping) {
    this.#document = document;
    this.#data = data;
  }

  #reject(path: Path, message: string): undefined {
    this.issues.push({
      ...issueAt(this.#document, path, message),
      ...ruleOf(this.#data, path),
    });
    return undefined;
  }

  /** One rule, of a file whose shape is valid. */
  rule(parsed: PolicyFile["rules"][number], index: number): Rule {
    const path: Path = ["rules", index];
    if (parsed.message !== undefined && parsed.action !== "deny") {
      this.#reject([...path, "message"], "is only allowed when action is deny");
    }
    if (parsed.approval !== undefined && parsed.action !== "require_approval") {
      this.#reject([...path, "approval"], "is only allowed when action is require_approval");
    }
    // The schema hands `when` over untouched: it is the data read from the file.
    const when =
      parsed.when === undefined
        ? undefined
        : this.#condition(parsed.when as YamlValue, [...path, "when"], 0);
    return {
      id: parsed.id,
      description: parsed.description,
      tools: typeof parsed.tool === "string" ? [parsed.tool] : parsed.tool,
      when,
      action: parsed.action,
      message: parsed.message,
      approval:
        parsed.approval === undefined
          ? undefined
          : {
              reason: parsed.approval.reason,
              waitSeconds: parsed.approval.wait_seconds,
              approvers: parsed.approval.approvers,
            },
      line: this.#document.locate(path).line,
    };
  }

  /** `depth` is the number of combinators the condition is inside of. */
  #condition(value: YamlValue | undefined, path: Path, depth: number): Condition | undefined {
    if (!isMapping(value)) {
      this.#reject(path, "must be a mapping");
      return;
    }
    const keys = Object.keys(value);
    const combinator = keys.find((key) => COMBINATORS.includes(key));
    if (combinator === undefined) {
      return this.#leaf(value, keys, path);
    }
    for (const key of keys) {
      if (key !== combinator) {
        this.#reject([...path, key], `is not allowed next to ${combinator}`);
      }
    }
    const inner = [...path, combinator];
    if (depth >= MAX_CONDITION_DEPTH) {
      this.#reject(
        inner,
        `conditions are nested more than ${String(MAX_CONDITION_DEPTH)} levels deep`,
      );
      return;
    }
    const operand = own(value, combinator);
    if (combinator === "not") {
      const condition = this.#condition(operand, inner, depth + 1);
      return condition === undefined ? undefined : { kind: "not", condition };
    }
    if (!Array.isArray(operand)) {
      this.#reject(inner, "must be a list");
      return;
    }
    if (operand.length === 0) {
      this.#reject(inner, "must not be empty");
      return;
    }
    const conditions: Condition[] = [];
    operand.forEach((item, index) => {
      const condition = this.#condition(item, [...inner, index], depth + 1);
      if (condition !== undefined) {
        conditions.push(condition);
      }
    });
    // Incomplete when an item was rejected, and then never used: the load fails.
    return { kind: combinator as "all" | "any", conditions };
  }

  #leaf(value: Mapping, keys: readonly string[], path: Path): Leaf | undefined {
    const before = this.issues.length;
    const arg = own(value, "arg");
    let segments: readonly Segment[] = [];
    if (arg === undefined) {
      this.#reject([...path, "arg"], "is required");
    } else if (typeof arg !== "string") {
      this.#reject([...path, "arg"], "must be a string");
    } else {
      const parsed = parsePath(arg);
      if (parsed.ok) {
        ({ segments } = parsed);
      } else {
        this.#reject([...path, "arg"], parsed.message);
      }
    }

    const normalize = this.#normalize(own(value, "normalize"), [...path, "normalize"]);

    const operators: Operator[] = [];
    let unknown = false;
    for (const key of keys) {
      if ((OPERATORS as readonly string[]).includes(key)) {
        operators.push(key as Operator);
      } else if (key !== "arg" && key !== "normalize" && key !== "flags") {
        unknown = true;
        this.#reject([...path, key], "is not a known operator");
      }
    }
    const [operator, ...extra] = operators;
    for (const key of extra) {
      this.#reject([...path, key], "a condition takes exactly one operator");
    }
    if (operator === undefined) {
      // An unknown operator, reported above, is reason enough.
      if (!unknown) {
        this.#reject(path, "a condition needs exactly one operator");
      }
      return undefined;
    }

    const operand = own(value, operator) as YamlValue;
    const problem = operandProblem(operator, operand);
    if (problem !== undefined) {
      this.#reject([...path, operator], problem);
    }

    const flags = own(value, "flags");
    if (flags !== undefined) {
      if (operator !== "matches" && operator !== "not_matches") {
        this.#reject([...path, "flags"], "is only allowed with matches or not_matches");
      } else if (typeof flags !== "string") {
        this.#reject([...path, "flags"], "must be a string");
      } else if (!validFlags(flags)) {
        this.#reject(
          [...path, "flags"],
          `must hold only the letters ${REGEX_FLAGS.join(", ")}, each at most once`,
        );
      }
    }

    if (this.issues.length > before) {
      return undefined;
    }
    let pattern: CompiledPattern | undefined;
    if (operator === "matches" || operator === "not_matches") {
      // Checked above: the pattern is a string within the limit, and so are the flags.
      const compilation = compilePattern(operand as string, (flags ?? "") as string);
      if (!compilation.ok) {
        this.#reject([...path, operator], compilation.message);
        return undefined;
      }
      ({ pattern } = compilation);
    }
    const test =
      pattern === undefined
        ? { operator, value: operand }
        : { operator, value: operand, flags: flags ?? "", pattern };
    // Every part was checked above against what its operator takes.
    return { kind: "leaf", arg: arg as string, path: segments, normalize, test: test as Test };
  }

  #normalize(value: YamlValue | undefined, path: Path): Normalizer[] {
    const result: Normalizer[] = [];
    if (value === undefined) {
      return result;
    }
    if (!Array.isArray(value)) {
      this.#reject(path, "must be a list");
      return result;
    }
    value.forEach((item, index) => {
      if ((NORMALIZERS as readonly unknown[]).includes(item)) {
        result.push(item as Normalizer);
      } else {
        this.#reject([...path, index], "is not a known normalizer");
      }
    });
    return result;
  }

  /** Reports every rule id that an earlier rule already has. */
  uniqueIds(rules: readonly Rule[]): void {
    const first = new Map<string, number>();
    rules.forEach((rule, index) => {
      const line = first.get(rule.id);
      if (line === undefined) {
        first.set(rule.id, rule.line);
      } else {
        this.#reject(
          ["rules", index, "id"],
          `duplicate rule id, first used on line ${String(line)}`,
        );
      }
    });
  }
}

/**
 * What to add to an issue at `path`: the id of the rule it is in, when the
 * file gives that rule a well-formed one. An id that is not is never repeated.
 */
function ruleOf(data: Mapping, path: Path): Pick<ConfigIssue, "rule"> {
  const [first, index] = path;
  if (first !== "rules" || typeof index !== "number") {
    return {};
  }
  // An issue has a numbered place under `rules` only when `rules` is a list.
  const rule = (own(data, "rules") as readonly YamlValue[])[index];
  const id = isMapping(rule) ? own(rule, "id") : undefined;
  return typeof id === "string" && RULE_ID_PATTERN.test(id) ? { rule: id } : {};
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const item of Object.values(value)) {
      deepFreeze(item);
    }
  }
  return value;
}

/**
 * Checks the bytes of a policy file and returns the policy they describe.
 *
 * The file is validated strictly, first in shape and then in meaning: an
 * unknown key, a missing `default: deny`, a rule id used twice or reserved, a
 * condition without exactly one operator, an argument path that is malformed
 * or too long, an operator given the wrong kind
 * of value, a pattern that is not a valid regular expression or that needs
 * backtracking (lookahead, lookbehind, a backreference), an unknown normalizer, `message` outside a `deny` rule or
 * `approval` outside a `require_approval` rule each reject the whole file.
 * Nothing about a policy is ever guessed or defaulted to something more
 * permissive.
 *
 * Pure: the same bytes give the same policy, and nothing is read or written.
 *
 * @param file Names the file in errors and in the result. It is not opened.
 * @throws ConfigError with every problem found, each with its line and
 * column in the file and, inside a rule, the id of the rule. No message
 * repeats a value from the file.
 */
export function parsePolicy(bytes: Uint8Array, file: string): Policy {
  const yaml = parseYaml(decodeText(bytes, file, "policy"));
  if (!yaml.ok) {
    throw new ConfigError(file, yaml.issues);
  }
  const { document } = yaml;
  const data = document.value;
  if (!isMapping(data)) {
    throw new ConfigError(file, [
      {
        message: data === null ? "policy file is empty" : "policy file must contain a mapping",
        line: 1,
        column: 1,
      },
    ]);
  }

  const shape = policyFileSchema.safeParse(data);
  if (!shape.success) {
    throw new ConfigError(
      file,
      describeIssues(shape.error.issues, data, document, (path) => ruleOf(data, path)),
    );
  }

  const builder = new Builder(document, data);
  const rules = shape.data.rules.map((rule, index) => builder.rule(rule, index));
  builder.uniqueIds(rules);
  if (builder.issues.length > 0) {
    throw new ConfigError(file, builder.issues);
  }

  return deepFreeze({
    file,
    hash: createHash("sha256").update(bytes).digest("hex"),
    version: shape.data.version,
    default: shape.data.default,
    settings: { hideDeniedTools: shape.data.settings.hide_denied_tools },
    rules,
  });
}

/**
 * Reads and checks a policy file. See {@link parsePolicy}.
 *
 * @throws ConfigError when the file cannot be read or is not a valid policy.
 */
export function loadPolicy(path: string, fs?: FileReader): Policy {
  return parsePolicy(readFileBytes(path, "policy", fs), path);
}

/**
 * Reads a policy file again. When the file holds, byte for byte, what
 * `current` was loaded from, `current` itself is returned and nothing is
 * parsed; otherwise the file is checked as {@link loadPolicy} checks it.
 *
 * @throws ConfigError when the file cannot be read or is not a valid policy.
 */
export function reloadPolicy(path: string, current: Policy, fs?: FileReader): Policy {
  const bytes = readFileBytes(path, "policy", fs);
  if (createHash("sha256").update(bytes).digest("hex") === current.hash) {
    return current;
  }
  return parsePolicy(bytes, path);
}
