import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { ConfigError, MAX_APPROVAL_WAIT_SECONDS } from "../../../src/config/index.js";
import type { ConfigIssue, FileReader } from "../../../src/config/index.js";
import {
  loadPolicy,
  MAX_CONDITION_DEPTH,
  MAX_MESSAGE_LENGTH,
  MAX_PATH_SEGMENTS,
  MAX_PATTERN_LENGTH,
  MAX_RULES,
  NORMALIZERS,
  OPERATORS,
  parsePolicy,
  RESERVED_RULE_IDS,
} from "../../../src/policy/index.js";
import type { Condition, Policy, Rule } from "../../../src/policy/index.js";

const FILE = "policy.yaml";
/** Stands for a compiled pattern, which is checked by what it matches elsewhere. */
const COMPILED: unknown = expect.objectContaining({ test: expect.any(Function) as unknown });
const HEAD = "version: 1\ndefault: deny\n";
const MINIMAL = `${HEAD}rules: []\n`;

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function parse(text: string): Policy {
  return parsePolicy(bytes(text), FILE);
}

function failure(run: () => unknown): ConfigError {
  try {
    run();
  } catch (error) {
    if (error instanceof ConfigError) {
      return error;
    }
    throw error;
  }
  throw new Error("expected a ConfigError");
}

/** The lines reported for a policy that must be rejected. */
function rejected(text: string): string[] {
  return failure(() => parse(text)).lines();
}

/** A policy with one rule, `id: r`, made of `body`: lines indented by four spaces. */
function withRule(body: string): string {
  return `${HEAD}rules:\n  - id: r\n${body}`;
}

/** A policy whose only rule has `when` set to `condition`, written in flow style. */
function withWhen(condition: string): string {
  return withRule(`    tool: query\n    action: allow\n    when: ${condition}\n`);
}

function onlyRule(policy: Policy): Rule {
  const [rule, ...others] = policy.rules;
  if (rule === undefined || others.length > 0) {
    throw new Error("expected exactly one rule");
  }
  return rule;
}

function whenOf(condition: string): Condition | undefined {
  return onlyRule(parse(withWhen(condition))).when;
}

/** `levels` combinators, one inside the other, around one leaf. */
function nested(levels: number, combinator: "all" | "any" | "not"): string {
  let condition = "{arg: a, exists: true}";
  for (let level = 0; level < levels; level += 1) {
    condition = combinator === "not" ? `{not: ${condition}}` : `{${combinator}: [${condition}]}`;
  }
  return condition;
}

describe("parsePolicy: document", () => {
  it("PL-01 loads the smallest policy", () => {
    expect(parse(MINIMAL)).toEqual({
      file: FILE,
      hash: createHash("sha256").update(MINIMAL).digest("hex"),
      version: 1,
      default: "deny",
      settings: { hideDeniedTools: true },
      rules: [],
    });
  });

  it("PL-02 rejects a policy without default", () => {
    expect(rejected("version: 1\nrules: []\n")).toEqual([`${FILE}:1:1: default: is required`]);
  });

  it("PL-03 rejects default: allow, and any default other than deny", () => {
    for (const value of ["allow", "require_approval", "Deny", "true", "[deny]", "~"]) {
      expect(rejected(`version: 1\ndefault: ${value}\nrules: []\n`)).toEqual([
        `${FILE}:2:1: default: must be deny`,
      ]);
    }
  });

  it("rejects a version other than 1, and a missing one", () => {
    expect(rejected("version: 2\ndefault: deny\nrules: []\n")).toEqual([
      `${FILE}:1:1: version: must be 1`,
    ]);
    expect(rejected('version: "1"\ndefault: deny\nrules: []\n')).toEqual([
      `${FILE}:1:1: version: must be 1`,
    ]);
    expect(rejected("default: deny\nrules: []\n")).toEqual([`${FILE}:1:1: version: is required`]);
  });

  it("requires rules, as a list", () => {
    expect(rejected(HEAD)).toEqual([`${FILE}:1:1: rules: is required`]);
    expect(rejected(`${HEAD}rules: {}\n`)).toEqual([`${FILE}:3:1: rules: must be a list`]);
    expect(rejected(`${HEAD}rules:\n  - deny\n`)).toEqual([
      `${FILE}:4:5: rules[0]: must be a mapping`,
    ]);
  });

  it("rejects unknown keys, including one named __proto__", () => {
    expect(rejected(`${MINIMAL}extra: 1\n__proto__: {default: allow}\n`)).toEqual([
      `${FILE}:4:1: extra: unknown key`,
      `${FILE}:5:1: __proto__: unknown key`,
    ]);
    expect(rejected(`${HEAD}settings:\n  hide_denied: true\nrules: []\n`)).toEqual([
      `${FILE}:4:3: settings.hide_denied: unknown key`,
    ]);
  });

  it("reads settings.hide_denied_tools, which is on unless turned off", () => {
    expect(parse(`${HEAD}settings: {}\nrules: []\n`).settings).toEqual({ hideDeniedTools: true });
    expect(parse(`${HEAD}settings:\n  hide_denied_tools: false\nrules: []\n`).settings).toEqual({
      hideDeniedTools: false,
    });
    expect(rejected(`${HEAD}settings:\n  hide_denied_tools: "no"\nrules: []\n`)).toEqual([
      `${FILE}:4:3: settings.hide_denied_tools: must be true or false`,
    ]);
  });

  it("PL-26 rejects an empty file, and one with nothing but comments", () => {
    for (const text of ["", "\n\n", "# nothing here\n", "---\n", "~\n"]) {
      expect(failure(() => parse(text)).issues).toEqual([
        { message: "policy file is empty", line: 1, column: 1 },
      ]);
    }
  });

  it("rejects a file that is not a mapping", () => {
    for (const text of ["- id: rule\n", "deny\n", "42\n"]) {
      expect(failure(() => parse(text)).issues).toEqual([
        { message: "policy file must contain a mapping", line: 1, column: 1 },
      ]);
    }
  });

  it("rejects invalid YAML with its position, tags and recursive aliases", () => {
    expect(failure(() => parse("version: 1\nrules: [\n")).issues).toEqual([
      {
        message: expect.stringMatching(/^invalid YAML: /) as string,
        line: expect.any(Number) as number,
        column: expect.any(Number) as number,
      },
    ]);
    expect(rejected(`${HEAD}rules: !include other.yaml\n`)).toEqual([
      `${FILE}:3:8: invalid YAML: Unresolved tag: !include`,
    ]);
    expect(rejected(`${HEAD}rules: &r [*r]\n`)).toEqual([
      `${FILE}:3:12: alias refers to a collection that contains it`,
    ]);
  });

  it("rejects bytes that are not UTF-8", () => {
    expect(failure(() => parsePolicy(Uint8Array.of(0x76, 0xff, 0xfe), FILE)).issues).toEqual([
      { message: "policy file is not valid UTF-8" },
    ]);
  });

  it("PL-25 hashes the bytes of the file with SHA-256: one more space changes the hash", () => {
    const spaced = `${MINIMAL} `;
    const marked = `\uFEFF${MINIMAL}`;
    const hashes = [MINIMAL, spaced, marked].map((text) => parse(text).hash);
    expect(hashes).toEqual(
      [MINIMAL, spaced, marked].map((text) => createHash("sha256").update(text).digest("hex")),
    );
    expect(new Set(hashes).size).toBe(3);
    expect(hashes[0]).toMatch(/^[0-9a-f]{64}$/);
    // Same policy, different bytes: only the hash differs.
    expect({ ...parse(spaced), hash: "" }).toEqual({ ...parse(MINIMAL), hash: "" });
    expect({ ...parse(marked), hash: "" }).toEqual({ ...parse(MINIMAL), hash: "" });
  });

  it("names the file as given, in the result and in errors, without opening it", () => {
    expect(parsePolicy(bytes(MINIMAL), "/nowhere/p.yaml").file).toBe("/nowhere/p.yaml");
    const error = failure(() => parsePolicy(bytes(""), "/nowhere/odd\nname.yaml"));
    expect(error.file).toBe("/nowhere/odd\nname.yaml");
    expect(error.lines()).toEqual(["/nowhere/odd\\x0aname.yaml:1:1: policy file is empty"]);
  });

  it("returns a policy that cannot be modified", () => {
    const policy = parse(
      withRule(
        "    tool: [query, write_*]\n    action: require_approval\n" +
          "    approval: {approvers: [maria]}\n" +
          "    when: {all: [{arg: a, in: [{b: [1]}]}, {not: {arg: a, equals: {c: 1}}}]}\n",
      ),
    );
    const visit = (value: unknown): void => {
      if (typeof value === "object" && value !== null) {
        expect(Object.isFrozen(value)).toBe(true);
        Object.values(value).forEach(visit);
      }
    };
    visit(policy);
    expect(() => {
      (policy.rules as Rule[]).push(onlyRule(policy));
    }).toThrow(TypeError);
  });

  it("is deterministic", () => {
    const text = withWhen("{any: [{arg: a, equals: 1}, {arg: b, matches: x, flags: i}]}");
    // A compiled pattern is the one thing two loads do not share: it is compared by what it does.
    const comparable = (policy: Policy): string =>
      JSON.stringify(policy, (_key, value: unknown) =>
        typeof value === "function"
          ? ["x", "X", "y", ""].map((sample) => (value as (text: string) => boolean)(sample))
          : value,
      );
    expect(comparable(parse(text))).toBe(comparable(parse(text)));
    expect(comparable(parse(text))).toContain('"pattern":{"test":[true,true,false,false]}');
  });
});

describe("parsePolicy: rules", () => {
  it("reads every part of a rule, in file order", () => {
    const policy = parse(`${HEAD}
rules:
  - id: read-only-sql
    description: Plain SELECT statements are allowed.
    tool: query
    when:
      all:
        - arg: sql
          normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
          matches: '^select\\s'
        - arg: sql
          normalize: [strip_sql_comments]
          not_contains: ";"
    action: allow

  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
      matches: '^(insert|update|delete)\\s'
    action: require_approval
    approval:
      reason: Data modification requires sign-off.
      wait_seconds: 45
      approvers: [maria, joao]

  - id: no-ddl
    tool: query
    action: deny
    message: Schema changes are not allowed through the agent.
`);
    expect(policy.rules).toEqual([
      {
        id: "read-only-sql",
        description: "Plain SELECT statements are allowed.",
        tools: ["query"],
        when: {
          kind: "all",
          conditions: [
            {
              kind: "leaf",
              arg: "sql",
              path: [{ kind: "key", key: "sql" }],
              normalize: ["strip_sql_comments", "collapse_whitespace", "trim", "lower"],
              test: { operator: "matches", value: "^select\\s", flags: "", pattern: COMPILED },
            },
            {
              kind: "leaf",
              arg: "sql",
              path: [{ kind: "key", key: "sql" }],
              normalize: ["strip_sql_comments"],
              test: { operator: "not_contains", value: ";" },
            },
          ],
        },
        action: "allow",
        message: undefined,
        approval: undefined,
        line: 5,
      },
      {
        id: "writes-need-approval",
        description: undefined,
        tools: ["query"],
        when: {
          kind: "leaf",
          arg: "sql",
          path: [{ kind: "key", key: "sql" }],
          normalize: ["strip_sql_comments", "collapse_whitespace", "trim", "lower"],
          test: {
            operator: "matches",
            value: "^(insert|update|delete)\\s",
            flags: "",
            pattern: COMPILED,
          },
        },
        action: "require_approval",
        message: undefined,
        approval: {
          reason: "Data modification requires sign-off.",
          waitSeconds: 45,
          approvers: ["maria", "joao"],
        },
        line: 18,
      },
      {
        id: "no-ddl",
        description: undefined,
        tools: ["query"],
        when: undefined,
        action: "deny",
        message: "Schema changes are not allowed through the agent.",
        approval: undefined,
        line: 30,
      },
    ]);
  });

  it("requires id, tool and action", () => {
    expect(rejected(`${HEAD}rules:\n  - description: nothing else\n`)).toEqual([
      `${FILE}:4:5: rules[0].id: is required`,
      `${FILE}:4:5: rules[0].tool: is required`,
      `${FILE}:4:5: rules[0].action: is required`,
    ]);
  });

  it("rejects an unknown key in a rule, including one named __proto__", () => {
    expect(
      rejected(withRule("    tool: query\n    action: deny\n    then: allow\n    __proto__: 1\n")),
    ).toEqual([
      `${FILE}:7:5: rules[0].then: unknown key (rule r)`,
      `${FILE}:8:5: rules[0].__proto__: unknown key (rule r)`,
    ]);
  });

  it("PL-04 rejects a duplicate rule id, naming both lines", () => {
    const text =
      `${HEAD}rules:\n` +
      "  - id: twice\n    tool: a\n    action: deny\n" +
      "  - id: once\n    tool: b\n    action: deny\n" +
      "  - {tool: c, action: deny, id: twice}\n" +
      "  - id: twice\n    tool: d\n    action: allow\n";
    expect(rejected(text)).toEqual([
      `${FILE}:10:29: rules[2].id: duplicate rule id, first used on line 4 (rule twice)`,
      `${FILE}:11:5: rules[3].id: duplicate rule id, first used on line 4 (rule twice)`,
    ]);
  });

  it("PL-05 rejects a rule id with characters outside a-z, 0-9 and -, or too long", () => {
    const message = "must be 1 to 64 characters from a-z, 0-9 and -";
    for (const id of ['""', "Read", "read_only", "read only", "a.b", "é", "a".repeat(65)]) {
      expect(rejected(`${HEAD}rules:\n  - id: ${id}\n    tool: q\n    action: deny\n`)).toEqual([
        `${FILE}:4:5: rules[0].id: ${message}`,
      ]);
    }
    expect(rejected(`${HEAD}rules:\n  - id: 7\n    tool: q\n    action: deny\n`)).toEqual([
      `${FILE}:4:5: rules[0].id: must be a string`,
    ]);
    const longest = "a".repeat(64);
    expect(
      onlyRule(parse(`${HEAD}rules:\n  - id: ${longest}\n    tool: q\n    action: deny\n`)).id,
    ).toBe(longest);
    expect(
      onlyRule(parse(`${HEAD}rules:\n  - id: "0-9"\n    tool: q\n    action: deny\n`)).id,
    ).toBe("0-9");
  });

  it("PL-06 rejects the reserved rule ids", () => {
    expect(RESERVED_RULE_IDS).toEqual(["__default__", "__error__", "__malformed__"]);
    for (const id of RESERVED_RULE_IDS) {
      expect(rejected(`${HEAD}rules:\n  - id: ${id}\n    tool: q\n    action: deny\n`)).toEqual([
        `${FILE}:4:5: rules[0].id: is a reserved id`,
      ]);
    }
  });

  it("PL-07 rejects an unknown action", () => {
    const message = "must be one of: allow, deny, require_approval";
    for (const action of ["permit", "Allow", "ALLOW", "true", "[allow]"]) {
      expect(rejected(withRule(`    tool: q\n    action: ${action}\n`))).toEqual([
        `${FILE}:6:5: rules[0].action: ${message} (rule r)`,
      ]);
    }
  });

  it("PL-23 takes tool as a name, a glob or a list of them", () => {
    const tools = (tool: string): readonly string[] =>
      onlyRule(parse(withRule(`    tool: ${tool}\n    action: deny\n`))).tools;
    expect(tools("query")).toEqual(["query"]);
    expect(tools('"*"')).toEqual(["*"]);
    expect(tools("read_?")).toEqual(["read_?"]);
    expect(tools("[query, 'write_*', '?', query]")).toEqual(["query", "write_*", "?", "query"]);
  });

  it("PL-24 rejects an empty tool, an empty list and an empty name in a list", () => {
    expect(rejected(withRule('    tool: ""\n    action: deny\n'))).toEqual([
      `${FILE}:5:5: rules[0].tool: must not be empty (rule r)`,
    ]);
    expect(rejected(withRule("    tool: []\n    action: deny\n"))).toEqual([
      `${FILE}:5:5: rules[0].tool: must not be empty (rule r)`,
    ]);
    expect(rejected(withRule('    tool: [query, "", write, ""]\n    action: deny\n'))).toEqual([
      `${FILE}:5:19: rules[0].tool[1]: must not be empty (rule r)`,
      `${FILE}:5:30: rules[0].tool[3]: must not be empty (rule r)`,
    ]);
    for (const tool of ["7", "{name: query}", "[query, 7]", "true"]) {
      expect(rejected(withRule(`    tool: ${tool}\n    action: deny\n`))).toEqual([
        `${FILE}:5:5: rules[0].tool: must be a tool name, a glob, or a list of them (rule r)`,
      ]);
    }
  });

  it("PL-13 rejects approval on a rule that is not require_approval", () => {
    for (const action of ["allow", "deny"]) {
      expect(
        rejected(withRule(`    tool: q\n    action: ${action}\n    approval: {reason: why}\n`)),
      ).toEqual([
        `${FILE}:7:5: rules[0].approval: is only allowed when action is require_approval (rule r)`,
      ]);
    }
    expect(rejected(withRule("    tool: q\n    action: allow\n    approval: {}\n"))).toHaveLength(
      1,
    );
  });

  it("PL-14 rejects message on a rule that is not deny", () => {
    for (const action of ["allow", "require_approval"]) {
      expect(rejected(withRule(`    tool: q\n    action: ${action}\n    message: no\n`))).toEqual([
        `${FILE}:7:5: rules[0].message: is only allowed when action is deny (rule r)`,
      ]);
    }
  });

  it("PL-15 rejects a message above 500 characters, and an empty one", () => {
    expect(MAX_MESSAGE_LENGTH).toBe(500);
    const rule = (message: string): string =>
      withRule(`    tool: q\n    action: deny\n    message: "${message}"\n`);
    expect(onlyRule(parse(rule("m".repeat(500)))).message).toBe("m".repeat(500));
    expect(rejected(rule("m".repeat(501)))).toEqual([
      `${FILE}:7:5: rules[0].message: must be at most 500 characters (rule r)`,
    ]);
    expect(rejected(rule(""))).toEqual([
      `${FILE}:7:5: rules[0].message: must not be empty (rule r)`,
    ]);
    expect(rejected(withRule("    tool: q\n    action: deny\n    message: [no]\n"))).toEqual([
      `${FILE}:7:5: rules[0].message: must be a string (rule r)`,
    ]);
  });

  it("takes approval with any, all or none of its keys, and checks each", () => {
    const approval = (text: string): string =>
      withRule(`    tool: q\n    action: require_approval\n    approval: ${text}\n`);
    expect(onlyRule(parse(approval("{}"))).approval).toEqual({
      reason: undefined,
      waitSeconds: undefined,
      approvers: undefined,
    });
    expect(onlyRule(parse(approval("{wait_seconds: 0}"))).approval?.waitSeconds).toBe(0);
    expect(
      onlyRule(parse(withRule("    tool: q\n    action: require_approval\n"))).approval,
    ).toBeUndefined();
    expect(
      rejected(approval('{reason: "", wait_seconds: -1, approvers: [], notify: true, timeout: 1}')),
    ).toEqual([
      `${FILE}:7:16: rules[0].approval.reason: must not be empty (rule r)`,
      `${FILE}:7:28: rules[0].approval.wait_seconds: must not be negative (rule r)`,
      `${FILE}:7:46: rules[0].approval.approvers: must not be empty (rule r)`,
      `${FILE}:7:61: rules[0].approval.notify: unknown key (rule r)`,
      `${FILE}:7:75: rules[0].approval.timeout: unknown key (rule r)`,
    ]);
    expect(rejected(approval('{wait_seconds: 1.5, approvers: [maria, ""]}'))).toEqual([
      `${FILE}:7:16: rules[0].approval.wait_seconds: must be an integer (rule r)`,
      `${FILE}:7:54: rules[0].approval.approvers[1]: must not be empty (rule r)`,
    ]);
    // A rule lists as many approvers as an approval takes, and no more.
    const names = (count: number): string =>
      Array.from({ length: count }, (_, n) => `a${String(n)}`).join(", ");
    expect(
      onlyRule(parse(approval(`{approvers: [${names(1000)}]}`))).approval?.approvers,
    ).toHaveLength(1000);
    expect(rejected(approval(`{approvers: [${names(1001)}]}`))).toEqual([
      `${FILE}:7:16: rules[0].approval.approvers: must list at most 1000 approvers (rule r)`,
    ]);
    // The wait becomes a timer: a day is the most it may be, far below what a timer takes.
    expect(MAX_APPROVAL_WAIT_SECONDS).toBe(86_400);
    expect(MAX_APPROVAL_WAIT_SECONDS * 1000).toBeLessThan(2 ** 31 - 1);
    expect(onlyRule(parse(approval("{wait_seconds: 86400}"))).approval?.waitSeconds).toBe(86_400);
    expect(rejected(approval("{wait_seconds: 86401}"))).toEqual([
      `${FILE}:7:16: rules[0].approval.wait_seconds: must be at most 86400 (rule r)`,
    ]);
    expect(rejected(approval("{wait_seconds: 2147484}"))).toEqual([
      `${FILE}:7:16: rules[0].approval.wait_seconds: must be at most 86400 (rule r)`,
    ]);
    expect(rejected(approval("[maria]"))).toEqual([
      `${FILE}:7:5: rules[0].approval: must be a mapping (rule r)`,
    ]);
  });

  it("PL-19 rejects more than 500 rules, and loads 500", () => {
    expect(MAX_RULES).toBe(500);
    const rules = (count: number): string =>
      `${HEAD}rules:\n` +
      Array.from(
        { length: count },
        (_unused, index) => `  - {id: r${String(index)}, tool: t, action: deny}\n`,
      ).join("");
    expect(parse(rules(500)).rules).toHaveLength(500);
    expect(rejected(rules(501))).toEqual([`${FILE}:3:1: rules: must have at most 500 rules`]);
  });

  it("names the rule of an issue only when the rule has a usable id", () => {
    const text =
      `${HEAD}rules:\n` +
      "  - {id: good, tool: q, action: no}\n" +
      '  - {id: "bad\\nid", tool: q, action: no}\n' +
      "  - {tool: q, action: no}\n" +
      "  - {id: [good], tool: q, action: no}\n";
    const error = failure(() => parse(text));
    expect(error.issues.map((issue) => [issue.path, issue.rule])).toEqual([
      ["rules[0].action", "good"],
      ["rules[1].id", undefined],
      ["rules[1].action", undefined],
      ["rules[2].id", undefined],
      ["rules[2].action", undefined],
      ["rules[3].id", undefined],
      ["rules[3].action", undefined],
    ]);
    expect(error.message).not.toContain("bad");
    // A key that only looks like a place in a rule is not in one.
    expect(
      failure(() => parse(`${HEAD}rules:\n  - {id: good, tool: q, action: deny}\n"rules[0]": 1\n`))
        .issues,
    ).toEqual([{ path: "rules[0]", message: "unknown key", line: 5, column: 1 }]);
  });
});

describe("parsePolicy: conditions", () => {
  it("reads every operator with a value of the kind it takes", () => {
    const cases: [string, unknown][] = [
      ["equals: {a: [1, null]}", { operator: "equals", value: { a: [1, null] } }],
      ["equals: ~", { operator: "equals", value: null }],
      ["not_equals: 1", { operator: "not_equals", value: 1 }],
      ["in: [a, 1, [x]]", { operator: "in", value: ["a", 1, ["x"]] }],
      ["not_in: []", { operator: "not_in", value: [] }],
      ["matches: '^a'", { operator: "matches", value: "^a", flags: "", pattern: COMPILED }],
      ["not_matches: b$", { operator: "not_matches", value: "b$", flags: "", pattern: COMPILED }],
      ["contains: 1", { operator: "contains", value: 1 }],
      ["not_contains: ;", { operator: "not_contains", value: ";" }],
      ["starts_with: /srv/", { operator: "starts_with", value: "/srv/" }],
      ["ends_with: .txt", { operator: "ends_with", value: ".txt" }],
      ["gt: 0", { operator: "gt", value: 0 }],
      ["gte: -1.5", { operator: "gte", value: -1.5 }],
      ["lt: 1e3", { operator: "lt", value: 1000 }],
      ["lte: 10", { operator: "lte", value: 10 }],
      ["exists: false", { operator: "exists", value: false }],
      ["type: array", { operator: "type", value: "array" }],
      ["max_length: 0", { operator: "max_length", value: 0 }],
      ["min_length: 3", { operator: "min_length", value: 3 }],
    ];
    expect(new Set(cases.map(([text]) => text.split(":")[0]))).toEqual(new Set(OPERATORS));
    for (const [text, test] of cases) {
      expect(whenOf(`{arg: "a.b[0]", ${text}}`)).toEqual({
        kind: "leaf",
        arg: "a.b[0]",
        path: [
          { kind: "key", key: "a" },
          { kind: "key", key: "b" },
          { kind: "index", index: 0 },
        ],
        normalize: [],
        test,
      });
    }
  });

  it("reads combinators, inside one another", () => {
    expect(
      whenOf("{any: [{not: {arg: a, exists: true}}, {all: [{arg: b, gt: 1}, {arg: c, lt: 2}]}]}"),
    ).toEqual({
      kind: "any",
      conditions: [
        {
          kind: "not",
          condition: {
            kind: "leaf",
            arg: "a",
            path: [{ kind: "key", key: "a" }],
            normalize: [],
            test: { operator: "exists", value: true },
          },
        },
        {
          kind: "all",
          conditions: [
            {
              kind: "leaf",
              arg: "b",
              path: [{ kind: "key", key: "b" }],
              normalize: [],
              test: { operator: "gt", value: 1 },
            },
            {
              kind: "leaf",
              arg: "c",
              path: [{ kind: "key", key: "c" }],
              normalize: [],
              test: { operator: "lt", value: 2 },
            },
          ],
        },
      ],
    });
  });

  it("rejects a when that is not a mapping, at any level", () => {
    for (const value of ["~", "[]", "allow", "true", "7"]) {
      expect(rejected(withWhen(value))).toEqual([
        `${FILE}:7:5: rules[0].when: must be a mapping (rule r)`,
      ]);
    }
    expect(rejected(withWhen("{all: [{arg: a, exists: true}, deny, [x]]}"))).toEqual([
      `${FILE}:7:42: rules[0].when.all[1]: must be a mapping (rule r)`,
      `${FILE}:7:48: rules[0].when.all[2]: must be a mapping (rule r)`,
    ]);
    expect(rejected(withWhen("{not: [{arg: a, exists: true}]}"))).toEqual([
      `${FILE}:7:12: rules[0].when.not: must be a mapping (rule r)`,
    ]);
  });

  it("PL-08 rejects a leaf without an operator", () => {
    expect(rejected(withWhen("{arg: sql}"))).toEqual([
      `${FILE}:7:5: rules[0].when: a condition needs exactly one operator (rule r)`,
    ]);
    expect(rejected(withWhen("{arg: sql, normalize: [trim], flags: i}"))).toEqual([
      `${FILE}:7:5: rules[0].when: a condition needs exactly one operator (rule r)`,
    ]);
    expect(rejected(withWhen("{}"))).toEqual([
      `${FILE}:7:5: rules[0].when.arg: is required (rule r)`,
      `${FILE}:7:5: rules[0].when: a condition needs exactly one operator (rule r)`,
    ]);
    expect(rejected(withWhen("{any: [{arg: a, exists: true}, {arg: b}]}"))).toEqual([
      `${FILE}:7:42: rules[0].when.any[1]: a condition needs exactly one operator (rule r)`,
    ]);
  });

  it("PL-09 rejects a leaf with two operators, whatever their values", () => {
    expect(rejected(withWhen("{arg: sql, equals: a, not_equals: b}"))).toEqual([
      `${FILE}:7:33: rules[0].when.not_equals: a condition takes exactly one operator (rule r)`,
    ]);
    expect(rejected(withWhen("{gt: 1, arg: n, lt: 9, exists: true}"))).toEqual([
      `${FILE}:7:27: rules[0].when.lt: a condition takes exactly one operator (rule r)`,
      `${FILE}:7:34: rules[0].when.exists: a condition takes exactly one operator (rule r)`,
    ]);
  });

  it("PL-10 rejects an unknown operator, including names found on every object", () => {
    for (const operator of ["equal", "regex", "Equals", "toString", "constructor", "__proto__"]) {
      expect(rejected(withWhen(`{arg: sql, ${operator}: a}`))).toEqual([
        `${FILE}:7:22: rules[0].when.${operator}: is not a known operator (rule r)`,
      ]);
    }
    // Next to a known operator too: the key is never ignored.
    expect(rejected(withWhen("{arg: sql, equals: a, unless: b}"))).toEqual([
      `${FILE}:7:33: rules[0].when.unless: is not a known operator (rule r)`,
    ]);
    expect(rejected(withWhen("{sql: select}"))).toEqual([
      `${FILE}:7:5: rules[0].when.arg: is required (rule r)`,
      `${FILE}:7:12: rules[0].when.sql: is not a known operator (rule r)`,
    ]);
  });

  it("PL-11 rejects an unknown normalizer, and a normalize that is not a list", () => {
    expect(NORMALIZERS).toEqual([
      "trim",
      "lower",
      "collapse_whitespace",
      "nfkc",
      "strip_sql_comments",
      "path",
      "url_decode",
    ]);
    expect(
      whenOf(`{arg: a, normalize: [${NORMALIZERS.join(", ")}, trim], equals: a}`),
    ).toMatchObject({ normalize: [...NORMALIZERS, "trim"] });
    expect(whenOf("{arg: a, normalize: [], equals: a}")).toMatchObject({ normalize: [] });
    expect(
      rejected(withWhen("{arg: a, normalize: [trim, upper, Lower, 7, [trim], ~], equals: a}")),
    ).toEqual([
      `${FILE}:7:38: rules[0].when.normalize[1]: is not a known normalizer (rule r)`,
      `${FILE}:7:45: rules[0].when.normalize[2]: is not a known normalizer (rule r)`,
      `${FILE}:7:52: rules[0].when.normalize[3]: is not a known normalizer (rule r)`,
      `${FILE}:7:55: rules[0].when.normalize[4]: is not a known normalizer (rule r)`,
      `${FILE}:7:63: rules[0].when.normalize[5]: is not a known normalizer (rule r)`,
    ]);
    expect(rejected(withWhen("{arg: a, normalize: trim, equals: a}"))).toEqual([
      `${FILE}:7:20: rules[0].when.normalize: must be a list (rule r)`,
    ]);
  });

  it("PL-12 rejects all: [] and any: [], and a combinator that is not a list", () => {
    for (const combinator of ["all", "any"]) {
      expect(rejected(withWhen(`{${combinator}: []}`))).toEqual([
        `${FILE}:7:12: rules[0].when.${combinator}: must not be empty (rule r)`,
      ]);
      expect(rejected(withWhen(`{${combinator}: {arg: a, exists: true}}`))).toEqual([
        `${FILE}:7:12: rules[0].when.${combinator}: must be a list (rule r)`,
      ]);
    }
    expect(rejected(withWhen("{not: {all: [{any: []}]}}"))).toEqual([
      `${FILE}:7:25: rules[0].when.not.all[0].any: must not be empty (rule r)`,
    ]);
  });

  it("rejects anything next to a combinator", () => {
    expect(rejected(withWhen("{arg: a, equals: 1, not: {arg: b, exists: true}}"))).toEqual([
      `${FILE}:7:12: rules[0].when.arg: is not allowed next to not (rule r)`,
      `${FILE}:7:20: rules[0].when.equals: is not allowed next to not (rule r)`,
    ]);
    expect(
      rejected(withWhen("{all: [{arg: a, exists: true}], any: [{arg: b, exists: true}]}")),
    ).toEqual([`${FILE}:7:43: rules[0].when.any: is not allowed next to all (rule r)`]);
  });

  it("PL-20 loads combinators 8 levels deep and rejects 9", () => {
    expect(MAX_CONDITION_DEPTH).toBe(8);
    for (const combinator of ["all", "any", "not"] as const) {
      let condition = whenOf(nested(8, combinator));
      for (let level = 0; level < 8; level += 1) {
        expect(condition?.kind).toBe(combinator);
        condition =
          condition?.kind === "not"
            ? condition.condition
            : (condition as { conditions: readonly Condition[] }).conditions[0];
      }
      expect(condition?.kind).toBe("leaf");

      const lines = rejected(withWhen(nested(9, combinator)));
      expect(lines).toHaveLength(1);
      expect(lines[0]).toMatch(
        /^policy\.yaml:7:\d+: rules\[0\]\.when\..*: conditions are nested more than 8 levels deep \(rule r\)$/,
      );
    }
    // What is below the limit is not looked at: one problem, not one per level.
    expect(rejected(withWhen(nested(20, "not")))).toHaveLength(1);
  });

  it("requires arg to be a string that is not empty", () => {
    expect(rejected(withWhen("{equals: 1}"))).toEqual([
      `${FILE}:7:5: rules[0].when.arg: is required (rule r)`,
    ]);
    expect(rejected(withWhen('{arg: "", equals: 1}'))).toEqual([
      `${FILE}:7:12: rules[0].when.arg: must not be empty (rule r)`,
    ]);
    for (const arg of ["7", "[sql]", "~", "true"]) {
      expect(rejected(withWhen(`{arg: ${arg}, equals: 1}`))).toEqual([
        `${FILE}:7:12: rules[0].when.arg: must be a string (rule r)`,
      ]);
    }
  });

  it("PL-21 loads a path of 16 segments and rejects one of 17", () => {
    const keys = (count: number): string => Array.from({ length: count }, () => "k").join(".");
    const loaded = whenOf(`{arg: ${keys(MAX_PATH_SEGMENTS)}, exists: true}`);
    expect(loaded).toMatchObject({ kind: "leaf", arg: keys(MAX_PATH_SEGMENTS) });
    expect(loaded?.kind === "leaf" ? loaded.path : []).toHaveLength(MAX_PATH_SEGMENTS);

    const tooLong = `${FILE}:7:12: rules[0].when.arg: must have at most 16 segments (rule r)`;
    expect(rejected(withWhen(`{arg: ${keys(MAX_PATH_SEGMENTS + 1)}, exists: true}`))).toEqual([
      tooLong,
    ]);
    // Indexes and wildcards are segments too.
    expect(
      whenOf('{arg: "a[0][*].b[1][*].c[2][*].d[3][*].e[4][*].f", exists: true}'),
    ).toBeDefined();
    expect(
      rejected(withWhen('{arg: "a[0][*].b[1][*].c[2][*].d[3][*].e[4][*].f.g", exists: true}')),
    ).toEqual([tooLong]);
  });

  it("PL-22 rejects a malformed path, saying where it goes wrong", () => {
    const at = `${FILE}:7:12: rules[0].when.arg:`;
    const cases: [string, string][] = [
      ["a..b", 'has an empty key, which is written as "" at character 3'],
      ['"a["', "has a bracket that is not closed at character 2"],
      ['"a[x]"', "has brackets around something that is not an index or * at character 2"],
      ['"a[-1]"', "has a negative index at character 2"],
      ['"[0]"', "must start with a key"],
      ["a.", 'has an empty key, which is written as "" at character 3'],
      ['"a b"', "has a character that is only allowed in a quoted key at character 2"],
      ['"a[0]b"', "needs a dot or a bracket at character 5"],
      ["'\"a'", "has a quoted key that is not closed at character 1"],
    ];
    for (const [arg, message] of cases) {
      expect(rejected(withWhen(`{arg: ${arg}, exists: true}`)), arg).toEqual([
        `${at} ${message} (rule r)`,
      ]);
    }
  });

  it("reports a malformed path in every leaf that has one, next to the other problems", () => {
    expect(
      rejected(
        withWhen("{all: [{arg: a..b, exists: true}, {not: {arg: c., gt: x}}, {arg: d, lt: 1}]}"),
      ),
    ).toEqual([
      `${FILE}:7:19: rules[0].when.all[0].arg: has an empty key, which is written as "" at character 3 (rule r)`,
      `${FILE}:7:52: rules[0].when.all[1].not.arg: has an empty key, which is written as "" at character 3 (rule r)`,
      `${FILE}:7:61: rules[0].when.all[1].not.gt: must be a number (rule r)`,
    ]);
  });

  it("keeps the path as written and its segments, for quoted keys, indexes and wildcards", () => {
    expect(whenOf(`{arg: 'headers."x.custom"[*].v[2]', exists: true}`)).toEqual({
      kind: "leaf",
      arg: 'headers."x.custom"[*].v[2]',
      path: [
        { kind: "key", key: "headers" },
        { kind: "key", key: "x.custom" },
        { kind: "wildcard" },
        { kind: "key", key: "v" },
        { kind: "index", index: 2 },
      ],
      normalize: [],
      test: { operator: "exists", value: true },
    });
  });

  it("PL-27 rejects in and not_in with a value that is not a list", () => {
    for (const operator of ["in", "not_in"]) {
      for (const value of ["a", "7", "{a: 1}", "~", "true"]) {
        expect(rejected(withWhen(`{arg: a, ${operator}: ${value}}`))).toEqual([
          `${FILE}:7:20: rules[0].when.${operator}: must be a list (rule r)`,
        ]);
      }
    }
  });

  it("PL-28 rejects gt, gte, lt and lte with a value that is not a number", () => {
    for (const operator of ["gt", "gte", "lt", "lte"]) {
      for (const value of ['"7"', "seven", "[7]", "~", "true", ".inf", ".nan"]) {
        const lines = rejected(withWhen(`{arg: a, ${operator}: ${value}}`));
        expect(lines).toHaveLength(1);
        expect(lines[0]).toMatch(
          value.startsWith(".")
            ? /only strings, finite numbers, booleans and null are supported$/
            : /rules\[0\]\.when\.g?l?te?: must be a number \(rule r\)$/,
        );
      }
    }
  });

  it("PL-18 rejects a pattern above 1,000 characters, and loads one of 1,000", () => {
    expect(MAX_PATTERN_LENGTH).toBe(1000);
    for (const operator of ["matches", "not_matches"]) {
      expect(whenOf(`{arg: a, ${operator}: "${"a".repeat(1000)}"}`)).toMatchObject({
        test: { operator, value: "a".repeat(1000) },
      });
      expect(rejected(withWhen(`{arg: a, ${operator}: "${"a".repeat(1001)}"}`))).toEqual([
        `${FILE}:7:20: rules[0].when.${operator}: must be at most 1000 characters (rule r)`,
      ]);
      expect(rejected(withWhen(`{arg: a, ${operator}: [a]}`))).toEqual([
        `${FILE}:7:20: rules[0].when.${operator}: must be a string (rule r)`,
      ]);
    }
  });

  it("PL-29 rejects flags with an unsupported or repeated letter", () => {
    const message = "must hold only the letters i, m, s, each at most once";
    for (const flags of ["i", "m", "s", "im", "smi", '""']) {
      expect(whenOf(`{arg: a, matches: x, flags: ${flags}}`)).toMatchObject({
        test: { operator: "matches", value: "x", flags: flags === '""' ? "" : flags },
      });
    }
    expect(whenOf("{arg: a, not_matches: x, flags: s}")).toMatchObject({
      test: { operator: "not_matches", flags: "s" },
    });
    for (const flags of ["g", "x", "u", "y", "I", "ig", "ii", "i m", "ims "]) {
      expect(rejected(withWhen(`{arg: a, matches: x, flags: "${flags}"}`))).toEqual([
        `${FILE}:7:32: rules[0].when.flags: ${message} (rule r)`,
      ]);
    }
    expect(rejected(withWhen("{arg: a, matches: x, flags: [i]}"))).toEqual([
      `${FILE}:7:32: rules[0].when.flags: must be a string (rule r)`,
    ]);
    expect(rejected(withWhen("{arg: a, contains: x, flags: i}"))).toEqual([
      `${FILE}:7:33: rules[0].when.flags: is only allowed with matches or not_matches (rule r)`,
    ]);
  });

  it("rejects the other operators given a value of the wrong kind", () => {
    const cases: [string, string[], string][] = [
      ["starts_with", ["7", "[a]", "~"], "must be a string"],
      ["ends_with", ["7", "{a: b}", "true"], "must be a string"],
      ["exists", ["yes", "1", "~", '"true"'], "must be true or false"],
      [
        "type",
        ["integer", "String", "7", "[string]", "~", "undefined"],
        "must be one of: string, number, boolean, object, array, null",
      ],
      ["max_length", ["-1", "1.5", '"3"', "~", "1e300"], "must be a non-negative integer"],
      ["min_length", ["-1", "0.5", "[1]", "true"], "must be a non-negative integer"],
    ];
    for (const [operator, values, message] of cases) {
      for (const value of values) {
        expect(rejected(withWhen(`{arg: a, ${operator}: ${value}}`))).toEqual([
          `${FILE}:7:20: rules[0].when.${operator}: ${message} (rule r)`,
        ]);
      }
    }
    expect(whenOf('{arg: a, type: "null"}')).toMatchObject({ test: { value: "null" } });
  });

  it("reports every problem of a file at once", () => {
    const text =
      `${HEAD}rules:\n` +
      "  - id: first\n    tool: q\n    action: allow\n    message: no\n" +
      "    when: {all: [{arg: a}, {arg: b, in: 1, flags: i}, {arg: c, normalize: [x], gt: 1}]}\n" +
      "  - id: first\n    tool: q\n    action: deny\n    approval: {}\n";
    expect(rejected(text)).toEqual([
      `${FILE}:7:5: rules[0].message: is only allowed when action is deny (rule first)`,
      `${FILE}:8:18: rules[0].when.all[0]: a condition needs exactly one operator (rule first)`,
      `${FILE}:8:37: rules[0].when.all[1].in: must be a list (rule first)`,
      `${FILE}:8:44: rules[0].when.all[1].flags: is only allowed with matches or not_matches (rule first)`,
      `${FILE}:8:76: rules[0].when.all[2].normalize[0]: is not a known normalizer (rule first)`,
      `${FILE}:12:5: rules[1].approval: is only allowed when action is require_approval (rule first)`,
      `${FILE}:9:5: rules[1].id: duplicate rule id, first used on line 4 (rule first)`,
    ]);
  });

  it("never repeats a value from the file in a message", () => {
    const secret = "hunter2";
    const text =
      `${HEAD}rules:\n` +
      `  - id: r\n    tool: q\n    action: ${secret}\n    message: ${secret}\n` +
      `    when: {arg: a, gt: ${secret}, normalize: [${secret}], flags: ${secret}}\n` +
      `  - id: ${secret}_\n    tool: [""]\n    action: allow\n` +
      `    when: {arg: a, type: ${secret}}\n`;
    const first = failure(() => parse(text));
    expect(first.issues.length).toBeGreaterThan(0);
    expect(first.message).not.toContain(secret);
    const second = failure(() => parse(text.replace(`action: ${secret}`, "action: deny")));
    expect(second.issues.length).toBeGreaterThan(0);
    expect(second.message).not.toContain(secret);
  });
});

describe("parsePolicy: positions", () => {
  /** One invalid policy for every check the loader makes. */
  const INVALID: string[] = [
    "",
    "- a\n",
    "version: 1\nrules: [\n",
    "version: 1\nrules: []\n",
    "version: 1\ndefault: allow\nrules: []\n",
    HEAD,
    `${MINIMAL}extra: 1\n`,
    `${HEAD}rules:\n  - {}\n`,
    `${HEAD}rules:\n  - {id: a, tool: q, action: deny}\n  - {id: a, tool: q, action: deny}\n`,
    `${HEAD}rules:\n  - {id: A, tool: q, action: deny}\n`,
    `${HEAD}rules:\n  - {id: __error__, tool: q, action: deny}\n`,
    withRule("    tool: q\n    action: no\n"),
    withRule('    tool: ""\n    action: deny\n'),
    withRule("    tool: []\n    action: deny\n"),
    withRule("    tool: q\n    action: allow\n    message: m\n"),
    withRule("    tool: q\n    action: deny\n    approval: {}\n"),
    withRule(`    tool: q\n    action: deny\n    message: "${"m".repeat(501)}"\n`),
    withWhen("~"),
    withWhen("{}"),
    withWhen("{arg: a}"),
    withWhen("{arg: a, equals: 1, gt: 2}"),
    withWhen("{arg: a, like: 1}"),
    withWhen("{arg: a, normalize: [x], equals: 1}"),
    withWhen("{all: []}"),
    withWhen("{any: []}"),
    withWhen("{not: []}"),
    withWhen(nested(9, "all")),
    withWhen("{arg: a, in: 1}"),
    withWhen("{arg: a, gt: a}"),
    withWhen("{arg: a, matches: x, flags: g}"),
    withWhen(`{arg: a, matches: "${"a".repeat(1001)}"}`),
    withWhen("{arg: a, exists: 1, all: [{arg: b, exists: true}]}"),
  ];

  it("PL-30 gives every error the file, a line and a column", () => {
    for (const text of INVALID) {
      const error = failure(() => parse(text));
      expect(error.file).toBe(FILE);
      expect(error.issues.length).toBeGreaterThan(0);
      for (const issue of error.issues) {
        expect(issue.line).toBeGreaterThanOrEqual(1);
        expect(issue.column).toBeGreaterThanOrEqual(1);
        expect(issue.line).toBeLessThanOrEqual(text.split("\n").length);
      }
      for (const line of error.lines()) {
        expect(line).toMatch(/^policy\.yaml:\d+:\d+: \S/);
      }
    }
  });

  it("points at the key the issue is about, in block and in flow style", () => {
    const text = `${HEAD}rules:
  - id: one
    tool: q
    action: allow
    when:
      any:
        - arg: a
          exists: true
        - arg: b
          normalize:
            - trim
            - shout
          equals: 1
  - { id: two, tool: q, action: deny, when: { arg: c, gt: x } }
`;
    expect(failure(() => parse(text)).issues).toEqual<ConfigIssue[]>([
      {
        path: "rules[0].when.any[1].normalize[1]",
        message: "is not a known normalizer",
        line: 14,
        column: 15,
        rule: "one",
      },
      {
        path: "rules[1].when.gt",
        message: "must be a number",
        line: 16,
        column: 55,
        rule: "two",
      },
    ]);
  });
});

describe("loadPolicy", () => {
  const scratch = mkdtempSync(join(tmpdir(), "policy-test-"));

  afterAll(() => {
    rmSync(scratch, { recursive: true, force: true });
  });

  it("reads the file and hashes exactly its bytes", () => {
    const file = join(scratch, "policy.yaml");
    const content = `\uFEFF${MINIMAL}\r\n# trailing \u00e9\n`;
    writeFileSync(file, content);
    expect(loadPolicy(file)).toEqual({
      file,
      hash: createHash("sha256").update(content).digest("hex"),
      version: 1,
      default: "deny",
      settings: { hideDeniedTools: true },
      rules: [],
    });
  });

  it("reports a file that does not exist, and an invalid one, by its path", () => {
    const missing = join(scratch, "nowhere", "policy.yaml");
    expect(failure(() => loadPolicy(missing)).lines()).toEqual([
      `${missing}: policy file not found`,
    ]);
    const invalid = join(scratch, "invalid.yaml");
    writeFileSync(invalid, "version: 1\ndefault: allow\nrules: []\n");
    expect(failure(() => loadPolicy(invalid)).lines()).toEqual([
      `${invalid}:2:1: default: must be deny`,
    ]);
  });

  it("reads through the file system it is given", () => {
    const content = bytes(MINIMAL);
    let position = 0;
    const closed: number[] = [];
    const fs: FileReader = {
      openSync: () => 9,
      fstatSync: () => ({ isFile: () => true }),
      readSync: (_descriptor, buffer, offset, length) => {
        const count = Math.min(7, length, content.length - position);
        buffer.set(content.subarray(position, position + count), offset);
        position += count;
        return count;
      },
      closeSync: (descriptor) => {
        closed.push(descriptor);
      },
    };
    expect(loadPolicy("/virtual/policy.yaml", fs).rules).toEqual([]);
    expect(closed).toEqual([9]);
  });
});
