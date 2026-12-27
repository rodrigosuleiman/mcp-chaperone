import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";

import { createToolsListFilter } from "../../src/enforcement/index.js";
import { ACTIONS, evaluate, isStaticallyDenied, parsePolicy } from "../../src/policy/index.js";
import type { JsonValue, Policy } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;
const decoder = new TextDecoder();

const TOOLS = ["query", "read_file", "write_file", "get-item", "shell"];
const glob = fc.constantFrom(...TOOLS, "*", "?*", "*_file", "read_*", "qu?ry", "*e*", "get-????");
/** A tool name: mostly one the rules are about, sometimes a near miss, sometimes anything. */
const name = fc.oneof(
  { weight: 6, arbitrary: fc.constantFrom(...TOOLS) },
  { weight: 2, arbitrary: fc.constantFrom("Query", "query ", "", "x", "read_", "__proto__") },
  { weight: 1, arbitrary: fc.string({ unit: "binary", maxLength: 12 }) },
);

const condition = fc.oneof(
  fc.record({ arg: fc.constant("sql"), contains: fc.constantFrom("drop", "select", "") }),
  fc.record({ arg: fc.constant("flag"), exists: fc.boolean() }),
  fc.record({ not: fc.record({ arg: fc.constant("n"), gt: fc.integer({ min: -1, max: 1 }) }) }),
);

const rule = fc.record(
  {
    tool: fc.oneof(glob, fc.array(glob, { minLength: 1, maxLength: 3 })),
    when: condition,
    action: fc.constantFrom(...ACTIONS),
  },
  { requiredKeys: ["tool", "action"] },
);

const policy: fc.Arbitrary<Policy> = fc
  .record({
    rules: fc.array(rule, { maxLength: 6 }),
    hide: fc.constantFrom(undefined, true),
  })
  .map(({ rules, hide }) => {
    const text = stringify({
      version: 1,
      default: "deny",
      ...(hide === undefined ? {} : { settings: { hide_denied_tools: hide } }),
      rules: rules.map((item, index) => ({ id: `rule-${String(index)}`, ...item })),
    });
    return parsePolicy(new TextEncoder().encode(text), "policy.yaml");
  });

const args: fc.Arbitrary<JsonValue | undefined> = fc.oneof(
  fc.record(
    {
      sql: fc.constantFrom("select 1", "drop table t", "", 7, null),
      flag: fc.boolean(),
      n: fc.integer({ min: -2, max: 2 }),
    },
    { requiredKeys: [] },
  ) as fc.Arbitrary<JsonValue>,
  fc.constantFrom(undefined, null),
);

/** An item of a tool list: a tool with a name, or something that has none to ask about. */
const item: fc.Arbitrary<unknown> = fc.oneof(
  {
    weight: 8,
    arbitrary: fc.record(
      { name, description: fc.string({ maxLength: 8 }), inputSchema: fc.jsonValue() },
      { requiredKeys: ["name"] },
    ),
  },
  {
    weight: 1,
    arbitrary: fc.constantFrom<unknown>(null, 7, "shell", [], {}, { name: 7 }, { name: null }),
  },
);

const extra = fc.record(
  {
    nextCursor: fc.string({ maxLength: 6 }),
    ttlMs: fc.nat(),
    cacheScope: fc.constantFrom("session", "global"),
    _meta: fc.dictionary(fc.string({ maxLength: 4 }), fc.jsonValue(), { maxKeys: 3 }),
    resultType: fc.constant("complete"),
  },
  { requiredKeys: [] },
);

const response = fc
  .record({
    id: fc.oneof(fc.integer(), fc.string({ maxLength: 6 })),
    tools: fc.array(item, { maxLength: 12 }),
    extra,
  })
  .map(({ id, tools, extra: members }) => ({ jsonrpc: "2.0", id, result: { ...members, tools } }));

function nameOf(entry: unknown): unknown {
  return typeof entry === "object" &&
    entry !== null &&
    !Array.isArray(entry) &&
    Object.hasOwn(entry, "name")
    ? (entry as { name: unknown }).name
    : undefined;
}

describe("statically denied tools", () => {
  it(
    "a tool that is statically denied is denied whatever its arguments are",
    async () => {
      await fc.assert(
        fc.property(policy, name, args, (loaded, tool, given) => {
          fc.pre(isStaticallyDenied(loaded, tool));
          expect(evaluate(loaded, { tool, arguments: given }).action).toBe("deny");
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "a call the policy does not deny is never of a statically denied tool",
    async () => {
      await fc.assert(
        fc.property(policy, name, args, (loaded, tool, given) => {
          fc.pre(evaluate(loaded, { tool, arguments: given }).action !== "deny");
          expect(isStaticallyDenied(loaded, tool)).toBe(false);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});

describe("the tools/list filter", () => {
  it(
    "takes out exactly the statically denied tools and leaves everything else as it was",
    async () => {
      await fc.assert(
        fc.property(policy, response, (loaded, message) => {
          const filter = createToolsListFilter({ policy: () => loaded, maxMessageBytes: 1 << 22 });
          const before = JSON.stringify(message);
          const filtering = filter(message);
          expect(JSON.stringify(message)).toBe(before);
          if (filtering.outcome !== "replace") {
            throw new Error(`not filtered: ${filtering.reason}`);
          }
          const expected = message.result.tools.filter((entry) => {
            const tool = nameOf(entry);
            return typeof tool !== "string" || !isStaticallyDenied(loaded, tool);
          });
          const text = decoder.decode(filtering.line);
          // Compared as text: order of the tools, order of the members and every value.
          expect(text).toBe(
            JSON.stringify({ ...message, result: { ...message.result, tools: expected } }),
          );
          expect(text).not.toMatch(/[\n\r]/);
          expect(filtering.shown).toBe(expected.length);
          expect(filtering.hidden).toBe(message.result.tools.length - expected.length);
          expect(filtering.unchecked).toBe(
            message.result.tools.filter((entry) => typeof nameOf(entry) !== "string").length,
          );
          expect(filtering.policyHash).toBe(loaded.hash);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "never hides a tool that some call could get through, and filtering twice changes nothing more",
    async () => {
      await fc.assert(
        fc.property(policy, response, args, (loaded, message, given) => {
          const filter = createToolsListFilter({ policy: () => loaded, maxMessageBytes: 1 << 22 });
          const first = filter(message);
          if (first.outcome !== "replace") {
            throw new Error(`not filtered: ${first.reason}`);
          }
          const shown = JSON.parse(decoder.decode(first.line)) as { result: { tools: unknown[] } };
          const shownNames = new Set(shown.result.tools.map(nameOf));
          for (const entry of message.result.tools) {
            const tool = nameOf(entry);
            if (typeof tool === "string" && !shownNames.has(tool)) {
              expect(evaluate(loaded, { tool, arguments: given }).action).toBe("deny");
            }
          }
          const second = filter(shown);
          if (second.outcome !== "replace") {
            throw new Error(`not filtered: ${second.reason}`);
          }
          expect(second.hidden).toBe(0);
          expect(decoder.decode(second.line)).toBe(decoder.decode(first.line));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
