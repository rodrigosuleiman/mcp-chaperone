import { createHash } from "node:crypto";

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";

import { ConfigError } from "../../src/config/index.js";
import {
  ACTIONS,
  JSON_TYPES,
  MAX_CONDITION_DEPTH,
  NORMALIZERS,
  parsePolicy,
} from "../../src/policy/index.js";
import type { Condition, Policy } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/**
 * Room for a thousand files to be parsed on a slow machine. Nothing is
 * asserted about how long a run takes.
 */
const TIMEOUT_MS = 60_000;
const FILE = "policy.yaml";

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** The policy, or the error that rejected the file. Anything else thrown fails the test. */
function outcome(input: Uint8Array): Policy | ConfigError {
  try {
    return parsePolicy(input, FILE);
  } catch (error) {
    if (error instanceof ConfigError) {
      return error;
    }
    throw error;
  }
}

const json = fc.jsonValue({ maxDepth: 1 }).filter((value) => !Object.is(value, -0));
const text = fc.string({ maxLength: 12 });
const arg = fc.constantFrom(
  "sql",
  "path",
  "options.dry_run",
  "files[0].path",
  "files[*].path",
  'headers."x.custom"',
  '""',
);
const normalize = fc.array(fc.constantFrom(...NORMALIZERS), { maxLength: 3 });

/** A pattern that compiles: a few real ones, and any text with its special characters escaped. */
const pattern = fc.oneof(
  fc.constantFrom("", "^select\\s", "(a|b)+$", "\\p{L}{2,3}", "[^/]+\\.csv$"),
  text.map((literal) => literal.replace(/[\\^$.|?*+()[\]{}]/g, "\\$&")),
);

/** One operator with a value of the kind it takes, as the keys of a leaf. */
const test = fc.oneof(
  fc.record({ equals: json }),
  fc.record({ not_equals: json }),
  fc.record({ in: fc.array(json, { maxLength: 3 }) }),
  fc.record({ not_in: fc.array(json, { maxLength: 3 }) }),
  fc.record({ matches: pattern }),
  fc.record({ not_matches: pattern, flags: fc.constantFrom("", "i", "ms", "smi") }),
  fc.record({ contains: json }),
  fc.record({ not_contains: json }),
  fc.record({ starts_with: text }),
  fc.record({ ends_with: text }),
  fc.record({ gt: fc.integer() }),
  fc.record({ gte: fc.double({ noNaN: true, noDefaultInfinity: true }) }),
  fc.record({ lt: fc.integer() }),
  fc.record({ lte: fc.integer() }),
  fc.record({ exists: fc.boolean() }),
  fc.record({ type: fc.constantFrom(...JSON_TYPES) }),
  fc.record({ max_length: fc.nat() }),
  fc.record({ min_length: fc.nat() }),
);

const leaf = fc
  .tuple(arg, fc.option(normalize, { nil: undefined }), test)
  .map(([path, normalizers, operator]) => ({
    arg: path,
    ...(normalizers === undefined ? {} : { normalize: normalizers }),
    ...operator,
  }));

/** A condition as written in a file, at most {@link MAX_CONDITION_DEPTH} combinators deep. */
const condition = fc.letrec<{ node: unknown }>((tie) => ({
  node: fc.oneof(
    { maxDepth: MAX_CONDITION_DEPTH, depthSize: "small" },
    leaf,
    fc.record({ all: fc.array(tie("node"), { minLength: 1, maxLength: 2 }) }),
    fc.record({ any: fc.array(tie("node"), { minLength: 1, maxLength: 2 }) }),
    fc.record({ not: tie("node") }),
  ),
})).node;

const toolName = fc.constantFrom("query", "write_file", "read_*", "*", "?", "get-item");

const rule = fc
  .record({
    tool: fc.oneof(toolName, fc.array(toolName, { minLength: 1, maxLength: 3 })),
    when: fc.option(condition, { nil: undefined }),
    action: fc.constantFrom(...ACTIONS),
    description: fc.option(text, { nil: undefined }),
    extra: fc.boolean(),
  })
  .map(({ tool, when, action, description, extra }) => ({
    tool,
    action,
    ...(when === undefined ? {} : { when }),
    ...(description === undefined ? {} : { description }),
    ...(extra && action === "deny" ? { message: "Not allowed." } : {}),
    ...(extra && action === "require_approval"
      ? { approval: { reason: "Needs sign-off.", wait_seconds: 5, approvers: ["maria"] } }
      : {}),
  }));

/** A valid policy file, as the data it holds. */
const policyData = fc
  .record({
    rules: fc.array(rule, { maxLength: 3 }),
    hide: fc.option(fc.boolean(), { nil: undefined }),
  })
  .map(({ rules, hide }) => ({
    version: 1,
    default: "deny",
    ...(hide === undefined ? {} : { settings: { hide_denied_tools: hide } }),
    rules: rules.map((item, index) => ({ id: `rule-${String(index)}`, ...item })),
  }));

/**
 * A policy as text, for comparing two loads. A compiled pattern, the one
 * thing two loads do not share, is replaced by what it says about a few texts.
 */
function comparable(policy: unknown): string {
  return JSON.stringify(policy, (_key, value: unknown) =>
    typeof value === "function"
      ? ["", "a", "ab", "select 1", "É", "x.csv"].map((sample) =>
          (value as (text: string) => boolean)(sample),
        )
      : value,
  );
}

function depthOf(node: Condition): number {
  switch (node.kind) {
    case "leaf":
      return 0;
    case "not":
      return 1 + depthOf(node.condition);
    case "all":
    case "any":
      return 1 + Math.max(...node.conditions.map(depthOf));
  }
}

describe("parsePolicy properties", () => {
  it(
    "loads every valid policy, keeping the rules, their order and what they say",
    async () => {
      await fc.assert(
        fc.property(policyData, fc.boolean(), (data, asJson) => {
          const source = asJson ? JSON.stringify(data) : stringify(data);
          const policy = outcome(bytes(source));
          if (policy instanceof ConfigError) {
            throw policy;
          }
          expect(policy.hash).toBe(createHash("sha256").update(source).digest("hex"));
          expect(policy.default).toBe("deny");
          expect(policy.settings.hideDeniedTools).toBe(data.settings?.hide_denied_tools ?? true);
          expect(policy.rules.map((item) => item.id)).toEqual(data.rules.map((item) => item.id));
          policy.rules.forEach((item, index) => {
            const written = data.rules[index] ?? { tool: "", action: "" };
            expect(item.action).toBe(written.action);
            expect(item.tools).toEqual(
              typeof written.tool === "string" ? [written.tool] : written.tool,
            );
            expect(item.when === undefined).toBe(!("when" in written));
            expect(item.message === undefined).toBe(!("message" in written));
            expect(item.approval === undefined).toBe(!("approval" in written));
            if (item.when !== undefined) {
              expect(depthOf(item.when)).toBeLessThanOrEqual(MAX_CONDITION_DEPTH);
            }
          });
          // The same bytes give the same policy.
          expect(comparable(outcome(bytes(source)))).toBe(comparable(policy));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "rejects a valid policy once one part of it is replaced by something it never takes",
    async () => {
      const breakage = fc.constantFrom<[string, unknown]>(
        ["version", 2],
        ["default", "allow"],
        ["default", null],
        ["rules", {}],
        ["settings", []],
        ["unknown", true],
      );
      const ruleBreakage = fc.constantFrom<[string, unknown]>(
        ["id", "__error__"],
        ["id", "Not An Id"],
        ["tool", ""],
        ["tool", []],
        ["action", "permit"],
        ["when", {}],
        ["when", { all: [] }],
        ["when", { arg: "sql" }],
        ["when", { arg: "sql", equals: 1, gt: 2 }],
        ["when", { arg: "sql", like: 1 }],
        ["when", { arg: "a..b", exists: true }],
        ["when", { arg: "files[x]", exists: true }],
        ["when", { not: { arg: Array.from({ length: 17 }, () => "k").join("."), exists: true } }],
        ["then", "allow"],
      );
      await fc.assert(
        fc.property(
          policyData,
          breakage,
          ruleBreakage,
          fc.nat(),
          (data, [key, value], [ruleKey, ruleValue], pick) => {
            const broken = outcome(bytes(stringify({ ...data, [key]: value })));
            expect(broken).toBeInstanceOf(ConfigError);

            if (data.rules.length > 0) {
              const index = pick % data.rules.length;
              const rules = data.rules.map((item, position) =>
                position === index ? { ...item, [ruleKey]: ruleValue } : item,
              );
              const result = outcome(bytes(stringify({ ...data, rules })));
              expect(result).toBeInstanceOf(ConfigError);
              const paths = (result as ConfigError).issues.map((issue) => issue.path ?? "");
              expect(paths.length).toBeGreaterThan(0);
              // Nothing is reported about the rules that were left alone.
              for (const path of paths) {
                expect(path.startsWith(`rules[${String(index)}].`)).toBe(true);
              }
            }
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "never throws anything but a ConfigError, whatever the bytes",
    async () => {
      await fc.assert(
        fc.property(fc.uint8Array({ maxLength: 256 }), (input) => {
          const result = outcome(input);
          if (result instanceof ConfigError) {
            expect(result.issues.length).toBeGreaterThan(0);
          } else {
            expect(result.default).toBe("deny");
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "gives every problem of any YAML document a line and a column inside the file",
    async () => {
      const fragment = fc.constantFrom(
        "version: 1\n",
        "version: 2\n",
        "default: deny\n",
        "default: allow\n",
        "rules: []\n",
        "rules:\n",
        "  - id: a\n",
        "  - id: A\n",
        "  - id: __default__\n",
        "    tool: query\n",
        "    tool: []\n",
        "    action: allow\n",
        "    action: deny\n",
        "    action: permit\n",
        "    message: no\n",
        "    approval: {reason: why}\n",
        "    when: {arg: sql, equals: 1}\n",
        "    when: {arg: sql}\n",
        "    when: {all: []}\n",
        "    when: {arg: sql, in: 1, gt: a}\n",
        "    when: {not: {arg: sql, matches: x, flags: g}}\n",
        "    when: {arg: sql, normalize: [shout], exists: true}\n",
        "    when: {arg: 'files[*].path', exists: true}\n",
        "    when: {arg: a..b, exists: true}\n",
        "    when: {any: [{arg: 'a[', gt: 1}, {arg: 'a[-1]', gt: x}]}\n",
        "settings: {hide_denied_tools: 1}\n",
        "extra: true\n",
        "  bad indent\n",
      );
      await fc.assert(
        fc.property(fc.array(fragment, { maxLength: 12 }), (fragments) => {
          const source = fragments.join("");
          const result = outcome(bytes(source));
          if (result instanceof ConfigError) {
            const lineCount = source.split("\n").length;
            for (const issue of result.issues) {
              expect(issue.line).toBeGreaterThanOrEqual(1);
              expect(issue.line).toBeLessThanOrEqual(lineCount);
              expect(issue.column).toBeGreaterThanOrEqual(1);
            }
            for (const line of result.lines()) {
              expect(line).toMatch(/^policy\.yaml:\d+:\d+: /);
            }
          } else {
            // What loads says deny by default and has one rule per id.
            expect(result.default).toBe("deny");
            expect(new Set(result.rules.map((item) => item.id)).size).toBe(result.rules.length);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
