import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { evaluate } from "../../src/policy/index.js";
import type { JsonValue } from "../../src/policy/index.js";
import { enforcerFor, policyOf } from "../fixtures/enforcement.js";

const RUNS = 500;
const MARKER = "MARKER-93be1d";
const decoder = new TextDecoder();

const POLICY = `version: 1
default: deny
rules:
  - id: no-drop
    tool: query
    when:
      arg: sql
      matches: "drop"
    action: deny
    message: "No drops."
  - id: no-shell
    tool: shell
    action: deny
  - id: reviewed
    tool: write_file
    action: require_approval
  - id: read-only
    tool: query
    when:
      arg: sql
      matches: "^select"
    action: allow
  - id: echo
    tool: echo
    action: allow
`;
const policy = policyOf(POLICY);
const enforce = enforcerFor(POLICY);
const NO_ALLOW_POLICY = POLICY.slice(0, POLICY.indexOf("  - id: read-only"));
const enforceWithoutAllow = enforcerFor(NO_ALLOW_POLICY);

/** JSON text for a string, with some characters written as escapes: same value, other bytes. */
function quoted(text: string, escapes: readonly boolean[]): string {
  let out = '"';
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    const plain = JSON.stringify(text[index]).slice(1, -1);
    const lone = unit >= 0xd800 && unit <= 0xdfff;
    out +=
      lone || escapes[index % Math.max(escapes.length, 1)] === true
        ? `\\u${unit.toString(16).padStart(4, "0")}`
        : plain;
  }
  return `${out}"`;
}

const escapes = fc.array(fc.boolean(), { minLength: 1, maxLength: 8 });
const gap = fc.constantFrom("", " ", "\t", "  ");

/** A JSON number as text, in spellings that do not survive being written back. */
const numberText = fc.oneof(
  fc.integer().map(String),
  fc.constantFrom("1e2", "1E+2", "0.50", "-0", "1e999", "-1e999", "9007199254740993", "1.0e0"),
);

const sqlText = fc.constantFrom(
  "select 1",
  "drop table t",
  "select 1; drop table t",
  `select '${MARKER}'`,
  `drop ${MARKER}`,
  "update t set a = 1",
  "",
);

/** The text of a JSON value an argument may have. */
const valueText: fc.Arbitrary<string> = fc.oneof(
  fc.tuple(sqlText, escapes).map(([text, flags]) => quoted(text, flags)),
  fc
    .tuple(fc.string({ unit: "binary", maxLength: 12 }), escapes)
    .map(([text, flags]) => quoted(text, flags)),
  numberText,
  fc.constantFrom("null", "true", "false", "[]", "{}", `["select 1"]`, `{"sql":"drop"}`),
);

const keyText = fc
  .tuple(fc.constantFrom("sql", "other", "__proto__", "constructor", MARKER), escapes)
  .map(([key, flags]) => quoted(key, flags));

/** The text of a JSON object whose keys may repeat, which is where the last one wins. */
function objectText(members: fc.Arbitrary<[string, string]>, max: number): fc.Arbitrary<string> {
  return fc
    .tuple(fc.array(members, { maxLength: max }), gap)
    .map(
      ([entries, space]) =>
        `{${space}${entries.map(([key, value]) => `${key}${space}:${space}${value}`).join(`,${space}`)}${space}}`,
    );
}

const argumentsText = fc.oneof(
  { weight: 6, arbitrary: objectText(fc.tuple(keyText, valueText), 5) },
  { weight: 1, arbitrary: fc.constantFrom("null", "[]", '"select 1"', "1e999", "7") },
);

const nameText = fc.oneof(
  fc
    .tuple(fc.constantFrom("query", "echo", "shell", "write_file", "other", MARKER, ""), escapes)
    .map(([name, flags]) => quoted(name, flags)),
  fc.constantFrom("null", "7", '["echo"]'),
);

const paramsMember = fc.oneof(
  { weight: 4, arbitrary: nameText.map((value): [string, string] => ['"name"', value]) },
  { weight: 4, arbitrary: argumentsText.map((value): [string, string] => ['"arguments"', value]) },
  {
    weight: 1,
    arbitrary: fc.constant<[string, string]>(['"_meta"', `{"progressToken":"${MARKER}"}`]),
  },
);

const paramsText = fc.oneof(
  { weight: 8, arbitrary: objectText(paramsMember, 5) },
  { weight: 1, arbitrary: fc.constantFrom("null", "[]", '"echo"') },
);

/** The line of a `tools/call` request, as a hostile client could spell it. */
const requestLine = fc
  .tuple(
    fc.array(paramsText, { maxLength: 2 }),
    fc.oneof(fc.integer().map(String), fc.constant(`"${MARKER}"`)),
    gap,
  )
  .map(
    ([params, id, space]) =>
      `{"jsonrpc":"2.0",${space}"id":${id},"method":"tools\\/call"${params.map((text) => `,${space}"params":${text}`).join("")}}`,
  );

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

describe("enforcement properties", () => {
  it("the generated requests cover every outcome", async () => {
    const lines = await fc.sample(requestLine, { numRuns: 2000 });
    const outcomes = new Set(lines.map((line) => enforce(JSON.parse(line)).outcome));
    expect([...outcomes].sort()).toEqual(["deny", "forward", "malformed"]);
  });

  it("what is forwarded is what the policy allows when read back, and writing it again changes nothing", async () => {
    await fc.assert(
      fc.property(requestLine, (line) => {
        const verdict = enforce(JSON.parse(line));
        if (verdict.outcome !== "forward") {
          return;
        }
        const text = decoder.decode(verdict.line);
        expect(text).not.toMatch(/[\n\r]/);
        // What the upstream will parse.
        const read = JSON.parse(text) as { params: { name: string; arguments?: JsonValue } };
        expect(JSON.stringify(read)).toBe(text);
        const args = Object.hasOwn(read.params, "arguments") ? read.params.arguments : undefined;
        const decision = evaluate(policy, { tool: read.params.name, arguments: args });
        expect(decision.action).toBe("allow");
        expect(decision.ruleId).toBe(verdict.ruleId);
        // Nothing the forwarded request says matches the deny rule.
        if (read.params.name === "query") {
          expect(
            isObject(args) && typeof args["sql"] === "string" && !args["sql"].includes("drop"),
          ).toBe(true);
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("a call the policy does not allow, read the way the upstream would read it, is never forwarded", async () => {
    await fc.assert(
      fc.property(requestLine, (line) => {
        const verdict = enforce(JSON.parse(line));
        const read: unknown = JSON.parse(JSON.stringify(JSON.parse(line)));
        const params = isObject(read) && Object.hasOwn(read, "params") ? read["params"] : undefined;
        const name = isObject(params) && Object.hasOwn(params, "name") ? params["name"] : undefined;
        const args =
          isObject(params) && Object.hasOwn(params, "arguments") ? params["arguments"] : undefined;
        const wellFormed =
          typeof name === "string" &&
          name.length > 0 &&
          (args === undefined || args === null || isObject(args));
        if (!wellFormed) {
          expect(verdict.outcome).toBe("malformed");
          return;
        }
        const decision = evaluate(policy, { tool: name, arguments: args as JsonValue | undefined });
        expect(verdict.outcome).toBe(decision.action === "allow" ? "forward" : "deny");
        expect(verdict.ruleId).toBe(decision.ruleId);
      }),
      { numRuns: RUNS },
    );
  });

  it("no answer to a call that is not forwarded repeats anything the request carried", async () => {
    await fc.assert(
      fc.property(requestLine, (line) => {
        const verdict = enforce(JSON.parse(line));
        if (verdict.outcome === "forward") {
          return;
        }
        // The call that was evaluated is kept for the audit trail and goes nowhere else.
        expect(JSON.stringify({ ...verdict, call: undefined, tool: undefined })).not.toContain(
          MARKER,
        );
        if (verdict.outcome === "deny") {
          expect([
            "Blocked by policy (rule: no-drop). No drops.",
            "Blocked by policy (rule: no-shell).",
            "Blocked by policy: no rule allows this tool call.",
            "Blocked by policy: the call could not be evaluated safely.",
            "approvals require the postgres store",
          ]).toContain(verdict.text);
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("what is forwarded names one tool and one set of arguments, also to a reader that ignores the case of member names", async () => {
    /** The word, or the word with some of its letters in upper case. */
    const spelled = (word: string): fc.Arbitrary<string> =>
      fc.oneof(
        fc.constant(word),
        fc
          .array(fc.boolean(), { minLength: word.length, maxLength: word.length })
          .map((upper) =>
            Array.from(word, (letter, index) =>
              upper[index] === true ? letter.toUpperCase() : letter,
            ).join(""),
          ),
      );
    const member = fc.oneof(
      fc.tuple(spelled("name"), fc.constantFrom('"echo"', '"shell"', '"query"')),
      fc.tuple(
        spelled("arguments"),
        fc.constantFrom("{}", '{"sql":"select 1"}', '{"sql":"drop table t"}'),
      ),
    );
    const paramsText = fc
      .array(member, { minLength: 1, maxLength: 4 })
      .map((members) => `{${members.map(([key, value]) => `"${key}":${value}`).join(",")}}`);
    const requestText = fc
      .array(fc.tuple(spelled("params"), paramsText), { minLength: 1, maxLength: 3 })
      .map(
        (members) =>
          `{"jsonrpc":"2.0","id":1,"method":"tools/call",${members
            .map(([key, value]) => `"${key}":${value}`)
            .join(",")}}`,
      );
    /** The member a reader that ignores case and keeps the last match would take. */
    const loose = (value: unknown, name: string): unknown => {
      let found: unknown;
      for (const [key, member] of Object.entries(value as Record<string, unknown>)) {
        if (key.toLowerCase() === name) {
          found = member;
        }
      }
      return found;
    };

    let forwards = 0;
    await fc.assert(
      fc.property(requestText, (text) => {
        const verdict = enforce(JSON.parse(text));
        if (verdict.outcome !== "forward") {
          return;
        }
        forwards += 1;
        const request: unknown = JSON.parse(decoder.decode(verdict.line));
        const params = loose(request, "params");
        const tool = loose(params, "name");
        expect(typeof tool).toBe("string");
        expect(
          evaluate(policy, {
            tool: tool as string,
            arguments: loose(params, "arguments") as JsonValue | undefined,
          }).action,
        ).toBe("allow");
      }),
      { numRuns: RUNS },
    );
    expect(forwards).toBeGreaterThan(0);
  });

  it("without an allow rule nothing is ever forwarded, whatever the message is", async () => {
    await fc.assert(
      fc.property(
        fc.oneof(
          requestLine.map((line) => JSON.parse(line) as unknown),
          fc.anything(),
        ),
        (message) => {
          expect(enforceWithoutAllow(message).outcome).not.toBe("forward");
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("is deterministic, never throws and leaves the message as it was, for any value", async () => {
    await fc.assert(
      fc.property(
        fc.oneof(
          requestLine.map((line) => JSON.parse(line) as unknown),
          fc.anything(),
        ),
        (message) => {
          const before = fc.stringify(message);
          const first = enforce(message);
          const second = enforce(message);
          expect(second).toEqual(first);
          expect(["forward", "deny", "malformed"]).toContain(first.outcome);
          expect(Object.isFrozen(first)).toBe(true);
          expect(fc.stringify(message)).toBe(before);
        },
      ),
      { numRuns: RUNS },
    );
  });
});
