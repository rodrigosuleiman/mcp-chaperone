import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";

import {
  ACTIONS,
  DEFAULT_RULE_ID,
  ERROR_RULE_ID,
  evaluate,
  explain,
  matchesGlob,
  MAX_COMBINING_SEQUENCE,
  normalizeValue,
  parsePolicy,
  resolvePath,
  testValues,
} from "../../src/policy/index.js";
import type { Condition, Decision, JsonValue, Policy, ToolCall } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** A string that `nfkc` refuses, which makes a test that normalizes it indeterminate. */
const UNSAFE = `a${"\u0301".repeat(MAX_COMBINING_SEQUENCE + 1)}`;

const TOOLS = ["query", "read_file", "write_file", "get-item"];
const tool = fc.constantFrom(...TOOLS);
const glob = fc.constantFrom(...TOOLS, "*", "?*", "*_file", "read_*", "qu?ry", "*e*", "get-????");

const arg = fc.constantFrom(
  "sql",
  "n",
  "flag",
  "options.mode",
  "files[0]",
  "files[*]",
  "files[*].path",
  "missing",
);
const word = fc.constantFrom("select", "drop", "a", "x", "/etc", "", " ", ";");
const small = fc.integer({ min: -2, max: 3 });
const scalar = fc.oneof(word, small, fc.boolean(), fc.constant(null));
const normalize = fc.subarray(["nfkc", "trim", "lower", "collapse_whitespace", "path"], {
  maxLength: 3,
});

/** One operator with a value of the kind it takes, as the keys of a leaf. */
const operator = fc.oneof(
  fc.record({ equals: scalar }),
  fc.record({ not_equals: scalar }),
  fc.record({ in: fc.array(scalar, { maxLength: 3 }) }),
  fc.record({ not_in: fc.array(scalar, { maxLength: 3 }) }),
  fc.record({ matches: fc.constantFrom("^select", "drop", "^\\s*$", "[a-c]+") }),
  fc.record({
    not_matches: fc.constantFrom("^select", "drop", ";"),
    flags: fc.constantFrom("", "i"),
  }),
  fc.record({ contains: scalar }),
  fc.record({ not_contains: scalar }),
  fc.record({ starts_with: word }),
  fc.record({ ends_with: word }),
  fc.record({ gt: small }),
  fc.record({ gte: small }),
  fc.record({ lt: small }),
  fc.record({ lte: small }),
  fc.record({ exists: fc.boolean() }),
  fc.record({ type: fc.constantFrom("string", "number", "boolean", "object", "array", "null") }),
  fc.record({ max_length: fc.nat({ max: 6 }) }),
  fc.record({ min_length: fc.nat({ max: 6 }) }),
);

const leaf = fc
  .tuple(arg, fc.option(normalize, { nil: undefined }), operator)
  .map(([path, normalizers, test]) => ({
    arg: path,
    ...(normalizers === undefined ? {} : { normalize: normalizers }),
    ...test,
  }));

/** A condition as written in a file, at most four combinators deep. */
const condition = fc.letrec<{ node: unknown }>((tie) => ({
  node: fc.oneof(
    { maxDepth: 4, depthSize: "small" },
    leaf,
    fc.record({ all: fc.array(tie("node"), { minLength: 1, maxLength: 3 }) }),
    fc.record({ any: fc.array(tie("node"), { minLength: 1, maxLength: 3 }) }),
    fc.record({ not: tie("node") }),
  ),
})).node;

interface WrittenRule {
  readonly id: string;
  readonly tool: string | string[];
  readonly action: string;
  readonly when?: unknown;
}

const rule = fc
  .record({
    tool: fc.oneof(glob, fc.array(glob, { minLength: 1, maxLength: 3 })),
    when: fc.option(condition, { nil: undefined }),
    action: fc.constantFrom(...ACTIONS),
    extra: fc.boolean(),
  })
  .map(({ tool: tools, when, action, extra }) => ({
    tool: tools,
    action,
    ...(when === undefined ? {} : { when }),
    ...(extra && action === "deny" ? { message: "Not allowed." } : {}),
    ...(extra && action === "require_approval"
      ? { approval: { reason: "Needs sign-off.", wait_seconds: 5, approvers: ["maria"] } }
      : {}),
  }));

/** The rules of a valid policy file, as the data the file holds. */
const writtenRules: fc.Arbitrary<WrittenRule[]> = fc
  .array(rule, { maxLength: 6 })
  .map((rules) => rules.map((item, index) => ({ id: `rule-${String(index)}`, ...item })));

function load(rules: readonly WrittenRule[]): Policy {
  const text = stringify({ version: 1, default: "deny", rules });
  return parsePolicy(new TextEncoder().encode(text), "policy.yaml");
}

const value: fc.Arbitrary<JsonValue> = fc.oneof(
  { weight: 6, arbitrary: scalar },
  {
    weight: 2,
    arbitrary: fc.constantFrom("SELECT 1", "  select\u00a01", "drop table t;", "/etc/../srv"),
  },
  { weight: 1, arbitrary: fc.constant(UNSAFE) },
);
const file = fc.oneof(
  value,
  fc.record({ path: value }, { requiredKeys: [] }) as fc.Arbitrary<JsonValue>,
);

/** Arguments that the conditions above have something to say about. */
const shaped: fc.Arbitrary<JsonValue> = fc.record(
  {
    sql: value,
    n: value,
    flag: value,
    options: fc.oneof(value, fc.record({ mode: value }, { requiredKeys: [] })),
    files: fc.oneof(value, fc.array(file, { maxLength: 4 })),
  },
  { requiredKeys: [] },
);

/** A call: mostly one the rules are about, sometimes anything at all. */
const toolCall: fc.Arbitrary<ToolCall> = fc.record({
  tool: fc.oneof(
    { weight: 5, arbitrary: tool },
    { weight: 1, arbitrary: fc.string({ unit: "binary" }) },
  ),
  arguments: fc.oneof(
    { weight: 8, arbitrary: shaped },
    { weight: 1, arbitrary: fc.constantFrom(undefined, null) },
    { weight: 1, arbitrary: fc.jsonValue() as fc.Arbitrary<JsonValue> },
  ),
});

function deepFreeze<T>(input: T): T {
  if (typeof input === "object" && input !== null) {
    Object.freeze(input);
    Object.values(input).forEach(deepFreeze);
  }
  return input;
}

/** A policy as text. A compiled pattern is replaced by what it says about a few texts. */
function comparable(policy: Policy): string {
  return JSON.stringify(policy, (_key, item: unknown) =>
    typeof item === "function"
      ? ["", "a", "select 1", "drop;"].map((sample) => (item as (text: string) => boolean)(sample))
      : item,
  );
}

/** What a decision says, without the hash of the policy that made it. */
function verdict(decision: Decision): Omit<Decision, "policyHash"> {
  const { action, ruleId, message, approval } = decision;
  return { action, ruleId, message, approval };
}

type Reference = boolean | "indeterminate";

/**
 * A second evaluator, written the plain way: every condition of a rule is
 * evaluated, none is skipped, and one indeterminate test anywhere in the
 * rule makes the rule indeterminate.
 */
function referenceCondition(condition: Condition, args: JsonValue | undefined): Reference {
  if (condition.kind === "leaf") {
    const resolution = resolvePath(condition.path, args);
    if (resolution.kind !== "values") {
      return "indeterminate";
    }
    if (condition.test.operator === "exists") {
      return resolution.values.length > 0 === condition.test.value;
    }
    const usable: JsonValue[] = [];
    let unknown = false;
    for (const item of resolution.values) {
      const normalization = normalizeValue(condition.normalize, item);
      unknown ||= normalization.outcome === "indeterminate";
      if (normalization.outcome === "value") {
        usable.push(normalization.value);
      }
    }
    const result = testValues(condition.test, usable);
    return unknown || result === "indeterminate" ? "indeterminate" : result === "satisfied";
  }
  if (condition.kind === "not") {
    const inner = referenceCondition(condition.condition, args);
    return inner === "indeterminate" ? inner : !inner;
  }
  const inner = condition.conditions.map((child) => referenceCondition(child, args));
  if (inner.includes("indeterminate")) {
    return "indeterminate";
  }
  return condition.kind === "all" ? !inner.includes(false) : inner.includes(true);
}

/** The id of the rule the reference says decides, or `undefined` when it cannot tell. */
function reference(policy: Policy, call: ToolCall): string | undefined {
  for (const item of policy.rules) {
    if (!item.tools.some((pattern) => matchesGlob(pattern, call.tool))) {
      continue;
    }
    const result = item.when === undefined ? true : referenceCondition(item.when, call.arguments);
    if (result === "indeterminate") {
      return undefined;
    }
    if (result) {
      return item.id;
    }
  }
  return DEFAULT_RULE_ID;
}

function isObject(input: JsonValue | undefined): boolean {
  return typeof input === "object" && input !== null && !Array.isArray(input);
}

describe("evaluate properties", () => {
  it(
    "PROP-01 every evaluation ends with one of the three actions, made by a rule of the policy, the default or an error",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, (rules, call) => {
          const policy = load(rules);
          const decision = evaluate(policy, call, { approvalWaitSeconds: 45 });
          expect(ACTIONS).toContain(decision.action);
          expect(decision.policyHash).toBe(policy.hash);
          const decider = policy.rules.find((item) => item.id === decision.ruleId);
          if (decider === undefined) {
            expect([DEFAULT_RULE_ID, ERROR_RULE_ID]).toContain(decision.ruleId);
            expect(decision.action).toBe("deny");
            expect(decision.message).toBeUndefined();
            expect(decision.approval).toBeUndefined();
          } else {
            expect(decision.action).toBe(decider.action);
            expect(decision.message).toBe(decider.message);
            expect(decision.approval === undefined).toBe(decider.action !== "require_approval");
            expect(decider.tools.some((pattern) => matchesGlob(pattern, call.tool))).toBe(true);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-02 two evaluations of the same call give the same decision, and so do two loads of the same file",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, toolCall, (rules, call, other) => {
          const policy = load(rules);
          const first = evaluate(policy, call);
          // Another call in between leaves nothing behind.
          evaluate(policy, other);
          expect(evaluate(policy, call)).toEqual(first);
          expect(evaluate(load(rules), structuredClone(call))).toEqual(first);
          expect(explain(policy, call).decision).toEqual(first);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-03 a rule added at the end never changes the decision of a call that a rule had decided",
    async () => {
      await fc.assert(
        fc.property(writtenRules, rule, toolCall, (rules, added, call) => {
          const before = evaluate(load(rules), call);
          const after = evaluate(load([...rules, { id: "added", ...added }]), call);
          if (before.ruleId === DEFAULT_RULE_ID) {
            // Only the added rule can have decided, or have failed to be evaluated.
            expect([DEFAULT_RULE_ID, ERROR_RULE_ID, "added"]).toContain(after.ruleId);
          } else {
            expect(verdict(after)).toEqual(verdict(before));
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-04 with a policy that has no rules every call is denied",
    async () => {
      const empty = load([]);
      await fc.assert(
        fc.property(
          fc.oneof(
            toolCall,
            fc.record({ tool: fc.string(), arguments: fc.jsonValue() as fc.Arbitrary<JsonValue> }),
          ),
          (call) => {
            const decision = evaluate(empty, call);
            const wellFormed =
              call.tool.length <= 1024 &&
              (call.arguments === undefined || call.arguments === null || isObject(call.arguments));
            expect(decision).toEqual({
              action: "deny",
              ruleId: wellFormed ? DEFAULT_RULE_ID : ERROR_RULE_ID,
              message: undefined,
              approval: undefined,
              policyHash: empty.hash,
            });
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-05 removing an allow rule never turns a deny into an allow, unless it is the rule that could not be evaluated",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, (rules, call) => {
          const policy = load(rules);
          const explanation = explain(policy, call);
          const before = explanation.decision;
          fc.pre(before.action === "deny");
          // The rule at which an evaluation stopped without an answer, if any.
          const stopped = explanation.rules.find(
            (item) => item.outcome === "indeterminate",
          )?.ruleId;
          rules.forEach((removed, index) => {
            if (removed.action !== "allow") {
              return;
            }
            const after = evaluate(load(rules.filter((_item, other) => other !== index)), call);
            if (removed.id === stopped) {
              // Denied because of where the evaluation stopped, not by a rule:
              // without that rule the evaluation goes on. See the unit tests.
              expect(before.ruleId).toBe(ERROR_RULE_ID);
            } else {
              expect(verdict(after)).toEqual(verdict(before));
            }
          });
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-06 an evaluation changes neither the arguments nor the policy",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, (rules, call) => {
          const policy = load(rules);
          const policyBefore = comparable(policy);
          const callBefore = JSON.stringify(call);
          const keysBefore = isObject(call.arguments) ? Object.keys(call.arguments as object) : [];
          const decision = evaluate(policy, call);
          expect(explain(policy, call).decision).toEqual(decision);
          expect(JSON.stringify(call)).toBe(callBefore);
          expect(isObject(call.arguments) ? Object.keys(call.arguments as object) : []).toEqual(
            keysBefore,
          );
          expect(comparable(policy)).toBe(policyBefore);
          // Nothing was written anywhere: a deeply frozen call gets the same answer.
          expect(evaluate(policy, deepFreeze(structuredClone(call)))).toEqual(decision);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "agrees with an evaluator that skips nothing, whenever that one can tell",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, (rules, call) => {
          const policy = load(rules);
          const decision = evaluate(policy, call);
          const wellFormed =
            call.tool.length <= 1024 &&
            (call.arguments === undefined || call.arguments === null || isObject(call.arguments));
          if (!wellFormed) {
            expect(decision.ruleId).toBe(ERROR_RULE_ID);
            return;
          }
          const expected = reference(policy, call);
          if (expected === undefined) {
            // Skipping a condition that did not matter may still give an
            // answer where the reference has none, but never a different one
            // from what the conditions that were evaluated say.
            return;
          }
          expect(decision.ruleId).toBe(expected);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "an explanation accounts for the decision: rules in order, ending at the one that decided",
    async () => {
      await fc.assert(
        fc.property(writtenRules, toolCall, (rules, call) => {
          const policy = load(rules);
          const { decision, rules: looked, error } = explain(policy, call);
          expect(error === undefined).toBe(decision.ruleId !== ERROR_RULE_ID);
          expect(looked.map((item) => item.ruleId)).toEqual(
            policy.rules.slice(0, looked.length).map((item) => item.id),
          );
          const last = looked.at(-1);
          looked.slice(0, -1).forEach((item) => {
            expect(["tool_not_matched", "condition_false"]).toContain(item.outcome);
          });
          if (decision.ruleId === DEFAULT_RULE_ID) {
            expect(looked).toHaveLength(policy.rules.length);
            expect(last?.outcome ?? "condition_false").not.toBe("matched");
          } else if (decision.ruleId === ERROR_RULE_ID) {
            expect(error === "condition").toBe(last?.outcome === "indeterminate");
          } else {
            expect(last).toMatchObject({ ruleId: decision.ruleId, outcome: "matched" });
          }
          for (const item of looked) {
            const written = policy.rules.find((one) => one.id === item.ruleId);
            expect(item.line).toBe(written?.line);
            const expected = {
              matched: "true",
              condition_false: "false",
              indeterminate: "indeterminate",
            };
            if (item.outcome !== "tool_not_matched" && written?.when !== undefined) {
              expect(item.when?.result).toBe(expected[item.outcome]);
            } else {
              expect(item.when).toBeUndefined();
            }
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "a glob agrees with the regular expression it stands for",
    async () => {
      const piece = fc.constantFrom("*", "?", "a", "b", ".", "\u{1f600}", "\ud83d", "\ude00");
      const pattern = fc.array(piece, { maxLength: 8 }).map((pieces) => pieces.join(""));
      const name = fc
        .array(fc.constantFrom("a", "b", ".", "\u{1f600}", "\ud83d", "\ude00", "*", "?"), {
          maxLength: 10,
        })
        .map((pieces) => pieces.join(""));
      await fc.assert(
        fc.property(pattern, name, (globText, text) => {
          // Compared code point by code point, so that the reference does not
          // depend on how a regular expression treats lone surrogates.
          const code = (input: string): string =>
            Array.from(input, (character) =>
              String.fromCharCode(0x100 + ((character.codePointAt(0) ?? 0) % 0x4000)),
            ).join("");
          const source = Array.from(globText, (character) =>
            character === "*"
              ? ".*"
              : character === "?"
                ? "."
                : code(character).replace(/[\\^$.|?*+()[\]{}]/g, "\\$&"),
          ).join("");
          const expected = new RegExp(`^${source}$`, "su").test(code(text));
          expect(matchesGlob(globText, text)).toBe(expected);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
