import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";

import {
  ACTIONS,
  compilePattern,
  evaluate,
  globCovers,
  isAnchored,
  lintPolicy,
  matchesGlob,
  parsePolicy,
} from "../../src/policy/index.js";
import type { JsonValue, Policy } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** Globs and names over an alphabet small enough for covers and matches to be common. */
const globText = fc
  .array(fc.constantFrom("a", "b", "*", "?", "\u{1F600}"), { maxLength: 6 })
  .map((parts) => parts.join(""));
const nameText = fc
  .array(fc.constantFrom("a", "b", "c", "\u{1F600}"), { maxLength: 7 })
  .map((parts) => parts.join(""));

const TOOLS = ["query", "read_file", "write_file"];
const toolGlob = fc.constantFrom(...TOOLS, "*", "?*", "*_file", "read_*", "qu?ry", "*e*");
const arg = fc.constantFrom("sql", "path", "n", "files[*].path");
const normalize = fc.subarray(["nfkc", "trim", "lower", "url_decode", "path"], { maxLength: 2 });
const operator = fc.oneof(
  fc.record({ equals: fc.constantFrom("a", 1, null) }),
  fc.record({ not_equals: fc.constantFrom("a", 1, null) }),
  fc.record({ not_in: fc.constant(["a", 1]) }),
  fc.record({ matches: fc.constantFrom("^select", "drop", "a$", "^a|b") }),
  fc.record({ not_matches: fc.constantFrom("^select", "drop"), flags: fc.constantFrom("", "m") }),
  fc.record({ contains: fc.constantFrom("..", 1) }),
  fc.record({ not_contains: fc.constantFrom(";", 1) }),
  fc.record({ starts_with: fc.constant("/srv/") }),
  fc.record({ exists: fc.boolean() }),
  fc.record({ gt: fc.constant(0) }),
);
const leaf = fc
  .tuple(arg, fc.option(normalize, { nil: undefined }), operator)
  .map(([path, normalizers, test]) => ({
    arg: path,
    ...(normalizers === undefined ? {} : { normalize: normalizers }),
    ...test,
  }));
const condition = fc.letrec<{ node: unknown }>((tie) => ({
  node: fc.oneof(
    { maxDepth: 3, depthSize: "small" },
    leaf,
    fc.record({ all: fc.array(tie("node"), { minLength: 1, maxLength: 3 }) }),
    fc.record({ any: fc.array(tie("node"), { minLength: 1, maxLength: 3 }) }),
    fc.record({ not: tie("node") }),
  ),
})).node;
const rule = fc.record(
  {
    tool: fc.oneof(toolGlob, fc.array(toolGlob, { minLength: 1, maxLength: 3 })),
    when: condition,
    action: fc.constantFrom(...ACTIONS),
  },
  { requiredKeys: ["tool", "action"] },
);
const writtenRules = fc
  .array(rule, { maxLength: 6 })
  .map((rules) => rules.map((item, index) => ({ id: `rule-${String(index)}`, ...item })));

function load(rules: readonly unknown[]): Policy {
  const text = stringify({ version: 1, default: "deny", rules });
  return parsePolicy(new TextEncoder().encode(text), "policy.yaml");
}

const args: fc.Arbitrary<JsonValue> = fc.record(
  {
    sql: fc.constantFrom("select 1", "drop table t;", "a", 1),
    path: fc.constantFrom("/srv/a", "/srv/../etc", "%2e%2e", "%zz"),
    n: fc.constantFrom(0, 1, "a"),
    files: fc.array(fc.record({ path: fc.constantFrom("/srv/a", "..", 1) }), { maxLength: 2 }),
  },
  { requiredKeys: [] },
);

describe("globCovers", () => {
  it(
    "is sound: a glob that covers another matches every name the other matches",
    async () => {
      await fc.assert(
        fc.property(
          globText,
          globText,
          fc.array(nameText, { maxLength: 8 }),
          (wide, narrow, names) => {
            if (globCovers(wide, narrow)) {
              for (const name of names) {
                if (matchesGlob(narrow, name)) {
                  expect(matchesGlob(wide, name)).toBe(true);
                }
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
    "covers a name exactly when the glob matches it",
    async () => {
      await fc.assert(
        fc.property(globText, nameText, (glob, name) => {
          expect(globCovers(glob, name)).toBe(matchesGlob(glob, name));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "holds of every glob with itself and under `*`, and carries over",
    async () => {
      await fc.assert(
        fc.property(globText, globText, globText, (a, b, c) => {
          expect(globCovers(a, a)).toBe(true);
          expect(globCovers("*", a)).toBe(true);
          if (globCovers(a, b) && globCovers(b, c)) {
            expect(globCovers(a, c)).toBe(true);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});

describe("isAnchored", () => {
  const literal = fc.constantFrom("a", "bc", "select");
  const alternative = fc.oneof(
    literal.map((text) => `^${text}`),
    literal.map((text) => `${text}$`),
    literal.map((text) => `\\A${text}`),
    literal.map((text) => `${text}\\z`),
    literal,
  );
  const pattern = fc
    .array(alternative, { minLength: 1, maxLength: 3 })
    .map((parts) => parts.join("|"));

  it(
    "an anchored pattern is never found in the middle of a text",
    async () => {
      await fc.assert(
        fc.property(pattern, fc.constantFrom("", "i", "s"), nameText, (source, flags, inner) => {
          const compiled = compilePattern(source, flags);
          if (!compiled.ok) {
            throw new Error("expected a valid pattern");
          }
          if (isAnchored(source, flags)) {
            // Fenced by characters no alternative holds, at both ends.
            for (const text of ["a", "bc", "select", inner]) {
              expect(compiled.pattern.test(`#${text}#`)).toBe(false);
            }
          } else {
            expect(["a", "bc", "select"].some((text) => compiled.pattern.test(`#${text}#`))).toBe(
              true,
            );
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});

describe("lintPolicy", () => {
  it(
    "a rule reported as never deciding never decides a call",
    async () => {
      await fc.assert(
        fc.property(
          writtenRules,
          fc.array(fc.tuple(fc.constantFrom(...TOOLS, "other", ""), args), { maxLength: 6 }),
          (rules, calls) => {
            const policy = load(rules);
            const dead = new Set(
              lintPolicy(policy)
                .filter((warning) => warning.code === "unreachable_rule")
                .map((warning) => warning.ruleId),
            );
            for (const [tool, callArguments] of calls) {
              expect(dead.has(evaluate(policy, { tool, arguments: callArguments }).ruleId)).toBe(
                false,
              );
            }
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "gives the same warnings every time, each about a rule of the policy, and changes nothing",
    async () => {
      await fc.assert(
        fc.property(writtenRules, (rules) => {
          const policy = load(rules);
          const before = JSON.stringify(policy);
          const warnings = lintPolicy(policy);
          expect(lintPolicy(policy)).toEqual(warnings);
          expect(lintPolicy(load(rules))).toEqual(warnings);
          expect(JSON.stringify(policy)).toBe(before);
          const order = policy.rules.map((item) => item.id);
          const seen = new Set<string>();
          let last = 0;
          for (const warning of warnings) {
            const index = order.indexOf(warning.ruleId);
            expect(index).toBeGreaterThanOrEqual(last);
            last = index;
            expect(policy.rules[index]?.line).toBe(warning.line);
            const key = `${warning.ruleId} ${warning.code} ${String(warning.arg)}`;
            expect(seen.has(key)).toBe(false);
            seen.add(key);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "says nothing about a false test in a rule where false only keeps the call out",
    async () => {
      await fc.assert(
        fc.property(fc.array(leaf, { minLength: 1, maxLength: 3 }), (leaves) => {
          const policy = load([{ id: "r", tool: "query", action: "allow", when: { all: leaves } }]);
          const codes = lintPolicy(policy).map((warning) => warning.code);
          expect(codes).not.toContain("negated_without_exists");
          expect(codes).not.toContain("url_decode_fails_open");
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
