import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import {
  EXIT_CONFIG,
  EXIT_ERROR,
  EXIT_OK,
  EXIT_USAGE,
  main,
  USAGE_ERROR_TEXT,
} from "../../../src/cli/main.js";
import {
  EMPTY_TOOL_TEXT,
  EXPECTABLE,
  INVALID_ARGS_TEXT,
  NO_WARNINGS_TEXT,
} from "../../../src/cli/policy.js";
import { loadPolicy } from "../../../src/policy/index.js";
import { fakeProcess, fakeProxy } from "./support.js";

const root = mkdtempSync(join(tmpdir(), "policy-cli-test-"));
let counter = 0;

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Writes a policy file and returns its path. */
function policyFile(text: string): string {
  counter += 1;
  const file = join(root, `policy-${String(counter)}.yaml`);
  writeFileSync(file, text);
  return file;
}

interface Outcome {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function run(argv: readonly string[], cwd = "/"): Promise<Outcome> {
  const process = fakeProcess({ cwd });
  const code = await main(argv, process.deps);
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

const USAGE_ERROR: Outcome = { code: EXIT_USAGE, stdout: "", stderr: USAGE_ERROR_TEXT };

const EXAMPLE = `version: 1
default: deny
rules:
  - id: read-only-sql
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
      wait_seconds: 30
      approvers: [maria, joao]
  - id: no-ddl
    tool: query
    action: deny
    message: Schema changes are not allowed through the agent.
`;

const WITH_WARNINGS = `version: 1
default: deny
rules:
  - id: open
    tool: "*"
    action: allow
  - id: late
    tool: fetch
    when: {arg: url, matches: example}
    action: allow
`;

const INVALID = "version: 1\ndefault: allow\nrules: []\n";

describe("policy lint", () => {
  it("CL-06 CL-34 lists the warnings on stdout, one per line, and exits 0", async () => {
    const file = policyFile(WITH_WARNINGS);
    expect(await run(["policy", "lint", file])).toEqual({
      code: EXIT_OK,
      stdout:
        `${file}:4: warning: rule open: allows every call of its tools, whatever the ` +
        "arguments: it has no `when` [allow_without_condition]\n" +
        `${file}:4: warning: rule open: allows calls of any tool: its \`tool\` matches ` +
        "every name [allow_any_tool]\n" +
        `${file}:7: warning: rule late: never decides a call: every tool it names is already ` +
        "decided by a rule without `when` that comes first (open on line 4) " +
        "[unreachable_rule]\n" +
        `${file}:7: warning: rule late: the pattern of an \`allow\` rule is not anchored ` +
        "(`^`, `$`; `\\A`, `\\z` with the `m` flag): it matches when the text merely " +
        "contains it (arg url) [unanchored_match]\n" +
        `${file}:7: warning: rule late: an \`allow\` rule tests a string without ` +
        "`normalize`: the text is compared exactly as it was sent (arg url) [no_normalizer]\n" +
        "chaperone: 5 warnings.\n",
      stderr: "",
    });
  });

  it("CL-06 says so when there is nothing to warn about, and exits 0", async () => {
    expect(await run(["policy", "lint", policyFile(EXAMPLE)])).toEqual({
      code: EXIT_OK,
      stdout: NO_WARNINGS_TEXT,
      stderr: "",
    });
  });

  it("counts a single warning in the singular", async () => {
    const file = policyFile(
      "version: 1\ndefault: deny\nrules:\n  - {id: r, tool: t, action: allow}\n",
    );
    const { stdout } = await run(["policy", "lint", file]);
    expect(stdout.endsWith("[allow_without_condition]\nchaperone: 1 warning.\n")).toBe(true);
  });

  it("LN-09 warnings do not keep the file from loading", async () => {
    const file = policyFile(WITH_WARNINGS);
    expect((await run(["policy", "lint", file])).code).toBe(EXIT_OK);
    expect(loadPolicy(file).rules).toHaveLength(2);
  });

  it("resolves a relative file against the working directory", async () => {
    const file = policyFile(WITH_WARNINGS);
    const outcome = await run(["policy", "lint", basename(file)], dirname(file));
    expect(outcome.code).toBe(EXIT_OK);
    expect(outcome.stdout.startsWith(`${file}:4: warning: `)).toBe(true);
  });

  it("CL-34 exits 78 and shows every error on stderr when the file is not a valid policy", async () => {
    const file = policyFile(INVALID);
    expect(await run(["policy", "lint", file])).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr: `chaperone: ${file}:2:1: default: must be deny\n`,
    });
  });

  it("exits 78 when the file does not exist", async () => {
    expect(await run(["policy", "lint", "/nonexistent/policy.yaml"])).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr: "chaperone: /nonexistent/policy.yaml: policy file not found\n",
    });
  });

  it("prints what the file holds on one line each, without control characters", async () => {
    const file = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        '  - {id: r, tool: t, action: allow, when: {arg: "\\"a\\e[2J\\nb\\"", matches: x}}\n',
    );
    const { code, stdout } = await run(["policy", "lint", file]);
    expect(code).toBe(EXIT_OK);
    expect(stdout).toContain('(arg "a\\x1b[2J\\x0ab") [unanchored_match]\n');
    expect(stdout).not.toContain("\u001b");
    expect(stdout.split("\n")).toHaveLength(4);
  });

  it("accepts --config, as every command does, without reading it", async () => {
    const file = policyFile(EXAMPLE);
    expect(await run(["policy", "lint", file, "--config", "/nonexistent.yaml"])).toEqual({
      code: EXIT_OK,
      stdout: NO_WARNINGS_TEXT,
      stderr: "",
    });
  });
});

describe("policy test", () => {
  const file = policyFile(EXAMPLE);
  const hash = loadPolicy(file).hash;
  const test = (...rest: string[]): Promise<Outcome> => run(["policy", "test", file, ...rest]);
  const call = (sql: string, ...rest: string[]): Promise<Outcome> =>
    test("--tool", "query", "--args", JSON.stringify({ sql }), ...rest);

  it("CL-07 CL-34 prints the decision and the rule that made it on stdout", async () => {
    expect(await call("SELECT 1")).toEqual({
      code: EXIT_OK,
      stdout: `decision: allow\nrule: read-only-sql (line 4)\npolicy: ${hash}\n`,
      stderr: "",
    });
  });

  it("CL-07 prints the message of the rule that denied", async () => {
    expect(await call("DROP TABLE t")).toEqual({
      code: EXIT_OK,
      stdout:
        "decision: deny\nrule: no-ddl (line 26)\n" +
        `message: Schema changes are not allowed through the agent.\npolicy: ${hash}\n`,
      stderr: "",
    });
  });

  it("CL-07 prints what the rule says about the approval", async () => {
    expect(await call("delete from t")).toEqual({
      code: EXIT_OK,
      stdout:
        "decision: require_approval\nrule: writes-need-approval (line 15)\n" +
        "approval reason: Data modification requires sign-off.\n" +
        "approvers: maria, joao\napproval wait: 30 seconds\n" +
        `policy: ${hash}\n`,
      stderr: "",
    });
  });

  it("prints only the action and the rule when the approval says nothing more", async () => {
    const bare = policyFile(
      "version: 1\ndefault: deny\nrules:\n  - {id: ask, tool: t, action: require_approval}\n",
    );
    const outcome = await run(["policy", "test", bare, "--tool", "t", "--args", "{}"]);
    expect(outcome.stdout).toBe(
      `decision: require_approval\nrule: ask (line 4)\npolicy: ${loadPolicy(bare).hash}\n`,
    );
  });

  it("CL-07 names the default when no rule decides", async () => {
    expect(await test("--tool", "other", "--args", "{}")).toEqual({
      code: EXIT_OK,
      stdout: `decision: deny\nrule: __default__\npolicy: ${hash}\n`,
      stderr: "",
    });
  });

  it.each(["null", "{}"])("evaluates --args %s as a call without arguments", async (args) => {
    expect((await test("--tool", "query", "--args", args)).stdout).toBe(
      `decision: deny\nrule: no-ddl (line 26)\n` +
        `message: Schema changes are not allowed through the agent.\npolicy: ${hash}\n`,
    );
  });

  it.each(["[]", '"select 1"', "7", "true"])(
    "denies --args %s, which is JSON but not an object, and says why",
    async (args) => {
      expect(await test("--tool", "query", "--args", args)).toEqual({
        code: EXIT_OK,
        stdout:
          "decision: deny\nrule: __error__\n" +
          `reason: the arguments are not a JSON object\npolicy: ${hash}\n`,
        stderr: "",
      });
    },
  );

  it("says why a call could not be evaluated", async () => {
    const long = await call("x".repeat(262_145), "--explain");
    expect(long.code).toBe(EXIT_OK);
    expect(long.stdout).toBe(
      "decision: deny\nrule: __error__\nreason: a test could not be evaluated\n" +
        `policy: ${hash}\n` +
        "rules looked at, in order:\n" +
        "  read-only-sql (line 4): could not be evaluated\n" +
        "    all: indeterminate\n" +
        "      sql matches: indeterminate " +
        "(a string is longer than a normalizer takes, or has too many combining marks, 1 value)\n" +
        "      sql not_contains: not evaluated\n",
    );
    const name = await test("--tool", "t".repeat(1025), "--args", "{}", "--explain");
    expect(name.stdout).toBe(
      "decision: deny\nrule: __error__\nreason: the tool name is too long to be evaluated\n" +
        `policy: ${hash}\nrules looked at, in order:\n  none\n`,
    );
  });

  it("says when a string is longer than an operator looks into", async () => {
    const plain = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        "  - {id: r, tool: t, action: deny, when: {arg: a, contains: x}}\n",
    );
    const args = JSON.stringify({ a: "y".repeat(262_145) });
    const outcome = await run([
      "policy",
      "test",
      plain,
      "--tool",
      "t",
      "--args",
      args,
      "--explain",
    ]);
    expect(outcome.stdout).toContain(
      "    a contains: indeterminate (a string is longer than the operator looks into, 1 value)\n",
    );
  });

  it("says when a wildcard goes through more elements than a path may", async () => {
    const wide = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        "  - {id: r, tool: t, action: deny, when: {arg: 'items[*]', equals: 1}}\n",
    );
    const args = JSON.stringify({ items: Array.from({ length: 10_001 }, () => 0) });
    const outcome = await run(["policy", "test", wide, "--tool", "t", "--args", args, "--explain"]);
    expect(outcome.stdout).toContain("rule: __error__\nreason: a test could not be evaluated\n");
    expect(outcome.stdout).toContain(
      "    items[*] equals: indeterminate (the wildcards go through too many elements)\n",
    );
  });

  it("CL-08 --explain lists every rule that was looked at and what became of its conditions", async () => {
    expect(await call("delete from t", "--explain")).toEqual({
      code: EXIT_OK,
      stdout:
        "decision: require_approval\nrule: writes-need-approval (line 15)\n" +
        "approval reason: Data modification requires sign-off.\n" +
        "approvers: maria, joao\napproval wait: 30 seconds\n" +
        `policy: ${hash}\n` +
        "rules looked at, in order:\n" +
        "  read-only-sql (line 4): condition false\n" +
        "    all: false\n" +
        "      sql matches: false (not satisfied, 1 value)\n" +
        "      sql not_contains: not evaluated\n" +
        "  writes-need-approval (line 15): matched\n" +
        "    sql matches: true (satisfied, 1 value)\n",
      stderr: "",
    });
  });

  it("CL-08 --explain says which rules are about other tools and which paths lead nowhere", async () => {
    const mixed = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        "  - {id: other, tool: read_*, action: allow}\n" +
        "  - id: nested\n    tool: t\n    action: allow\n    when:\n      any:\n" +
        "        - {arg: 'files[*].path', normalize: [path], starts_with: /srv/}\n" +
        "        - not: {arg: n, type: number}\n" +
        "        - {arg: missing, exists: true}\n" +
        "  - {id: rest, tool: t, action: deny}\n",
    );
    const args = JSON.stringify({ files: [{ path: "/etc" }, { path: 7 }, {}], n: 1 });
    expect(
      (await run(["policy", "test", mixed, "--tool", "t", "--args", args, "--explain"])).stdout,
    ).toBe(
      `decision: deny\nrule: rest (line 13)\npolicy: ${loadPolicy(mixed).hash}\n` +
        "rules looked at, in order:\n" +
        "  other (line 4): not about this tool\n" +
        "  nested (line 5): condition false\n" +
        "    any: false\n" +
        "      files[*].path starts_with: false (not satisfied, 2 values)\n" +
        "      not: false\n" +
        "        n type: true (satisfied, 1 value)\n" +
        "      missing exists: false (the path does not resolve, 0 values)\n" +
        "  rest (line 13): matched\n",
    );
    const none = JSON.stringify({ files: [{ path: 7 }] });
    expect(
      (await run(["policy", "test", mixed, "--tool", "t", "--args", none, "--explain"])).stdout,
    ).toContain("files[*].path starts_with: false (no value the normalizers can take, 1 value)\n");
  });

  it("CL-08 never repeats the tool name or any part of the arguments", async () => {
    const marker = "zzmarkerzz";
    const args = JSON.stringify({ sql: `select ${marker}`, [marker]: [marker] });
    for (const tool of ["query", marker]) {
      const outcome = await test("--tool", tool, "--args", args, "--explain", "--expect", "allow");
      expect(outcome.stdout).not.toContain(marker);
      expect(outcome.stderr).not.toContain(marker);
    }
  });

  it("CL-09 --expect exits 0 when the decision is the expected one", async () => {
    expect(await call("SELECT 1", "--expect", "allow")).toMatchObject({
      code: EXIT_OK,
      stderr: "",
    });
    expect(await call("delete from t", "--expect", "require_approval")).toMatchObject({
      code: EXIT_OK,
      stderr: "",
    });
    expect(await call("drop table t", "--expect", "deny")).toMatchObject({
      code: EXIT_OK,
      stderr: "",
    });
    expect(await test("--tool", "query", "--args", "[]", "--expect", "deny")).toMatchObject({
      code: EXIT_OK,
    });
  });

  it("CL-09 CL-34 --expect exits 1 when it is not, and still prints the decision", async () => {
    expect(await call("DROP TABLE t", "--expect", "allow")).toEqual({
      code: EXIT_ERROR,
      stdout:
        "decision: deny\nrule: no-ddl (line 26)\n" +
        `message: Schema changes are not allowed through the agent.\npolicy: ${hash}\n`,
      stderr: "chaperone: expected allow, the decision is deny.\n",
    });
    expect(await call("SELECT 1", "--expect", "deny")).toMatchObject({
      code: EXIT_ERROR,
      stderr: "chaperone: expected deny, the decision is allow.\n",
    });
    expect(await call("SELECT 1", "--expect", "require_approval")).toMatchObject({
      code: EXIT_ERROR,
    });
  });

  it("CL-09 takes the three actions and nothing else", async () => {
    expect(EXPECTABLE).toEqual(["allow", "deny", "require_approval"]);
    for (const value of ["ALLOW", "", "approve", "__error__"]) {
      expect(await call("SELECT 1", "--expect", value)).toEqual(USAGE_ERROR);
    }
  });

  it.each([
    ["truncated", '{"sql": '],
    ["empty", ""],
    ["YAML rather than JSON", "sql: select"],
    ["single-quoted", "{'sql': 1}"],
    ["followed by something", "{} {}"],
    ["a bare word", "undefined"],
  ])("CL-10 exits 64 when --args is %s, with a fixed message", async (_label, args) => {
    expect(await test("--tool", "query", "--args", args)).toEqual({
      code: EXIT_USAGE,
      stdout: "",
      stderr: INVALID_ARGS_TEXT,
    });
  });

  it("CL-10 checks --args before reading the policy file", async () => {
    expect(
      await run(["policy", "test", "/nonexistent.yaml", "--tool", "t", "--args", "{"]),
    ).toMatchObject({ code: EXIT_USAGE, stderr: INVALID_ARGS_TEXT });
  });

  it("does not fail on arguments nested deeper than anything a path reaches", async () => {
    const deep = `${"[".repeat(5000)}${"]".repeat(5000)}`;
    const outcome = await test("--tool", "query", "--args", `{"sql":${deep}}`);
    expect(outcome).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(outcome.stdout.startsWith("decision: deny\nrule: no-ddl (line 26)\n")).toBe(true);
  });

  it("exits 64 for an empty tool name, which no call can have", async () => {
    expect(await test("--tool", "", "--args", "{}")).toEqual({
      code: EXIT_USAGE,
      stdout: "",
      stderr: EMPTY_TOOL_TEXT,
    });
  });

  it("exits 78 when the file is not a valid policy", async () => {
    const invalid = policyFile(INVALID);
    expect(await run(["policy", "test", invalid, "--tool", "t", "--args", "{}"])).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr: `chaperone: ${invalid}:2:1: default: must be deny\n`,
    });
  });

  it("resolves a relative file against the working directory, and accepts --config", async () => {
    const outcome = await run(
      ["policy", "test", basename(file), "--config", "x", "--tool", "query", "--args", "{}"],
      dirname(file),
    );
    expect(outcome).toMatchObject({ code: EXIT_OK, stderr: "" });
  });

  it("prints a message from the file on one line, without control characters", async () => {
    const odd = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        '  - {id: r, tool: t, action: deny, message: "first\\nsecond\\e[2J"}\n',
    );
    const { stdout } = await run(["policy", "test", odd, "--tool", "t", "--args", "{}"]);
    expect(stdout).toContain("message: first\\x0asecond\\x1b[2J\n");
    expect(stdout.split("\n")).toHaveLength(5);
  });
});

describe("policy: command line", () => {
  const file = policyFile(EXAMPLE);

  it("CL-01 lists the policy commands in the help texts and exits 0", async () => {
    const top = await run(["--help"]);
    expect(top).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(top.stdout).toMatch(/^ {2}policy /m);

    const group = await run(["policy", "--help"]);
    expect(group).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(group.stdout).toContain("Usage: chaperone policy [options] [command]");
    expect(group.stdout).toMatch(/^ {2}lint \[options\] <file> /m);
    expect(group.stdout).toMatch(/^ {2}test \[options\] <file> /m);

    const lint = await run(["policy", "lint", "--help"]);
    expect(lint).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(lint.stdout).toContain("Usage: chaperone policy lint [options] <file>");

    const test = await run(["policy", "test", "--help"]);
    expect(test).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(test.stdout).toContain("Usage: chaperone policy test [options] <file>");
    for (const option of ["--tool <name>", "--args <json>", "--explain", "--expect <action>"]) {
      expect(test.stdout).toContain(option);
    }
    expect(test.stdout).toContain('(choices: "allow", "deny", "require_approval")');
  });

  it.each([
    ["policy without a command", ["policy"]],
    ["an unknown policy command", ["policy", "frobnicate"]],
    ["the help command, which does not exist", ["policy", "help"]],
    ["lint without a file", ["policy", "lint"]],
    ["lint with two files", ["policy", "lint", file, file]],
    ["lint with an unknown option", ["policy", "lint", file, "--explain"]],
    ["test without a file", ["policy", "test", "--tool", "t", "--args", "{}"]],
    ["test without --tool", ["policy", "test", file, "--args", "{}"]],
    ["test without --args", ["policy", "test", file, "--tool", "t"]],
    ["test with --tool without a value", ["policy", "test", file, "--args", "{}", "--tool"]],
    [
      "test with --expect without a value",
      ["policy", "test", file, "--tool", "t", "--args", "{}", "--expect"],
    ],
    [
      "test with an unknown option",
      ["policy", "test", file, "--tool", "t", "--args", "{}", "--json"],
    ],
    ["test with two files", ["policy", "test", file, file, "--tool", "t", "--args", "{}"]],
    ["a command after --", ["policy", "lint", file, "--", "server"]],
  ])("CL-02 rejects %s with exit code 64 and nothing on stdout", async (_label, argv) => {
    expect(await run(argv)).toEqual(USAGE_ERROR);
  });

  it("starts nothing and registers no handlers", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    expect(await main(["policy", "lint", file], process.deps)).toBe(EXIT_OK);
    expect(await main(["policy", "test", file, "--tool", "t", "--args", "{}"], process.deps)).toBe(
      EXIT_OK,
    );
    expect(proxy.started).toEqual([]);
    expect(process.handlers()).toBe(0);
  });

  it("rethrows what is not a problem with the file", async () => {
    const process = fakeProcess({
      // Not a string: resolving the file against it throws a TypeError.
      cwd: undefined as unknown as string,
    });
    await expect(main(["policy", "lint", "relative.yaml"], process.deps)).rejects.toThrow(
      TypeError,
    );
  });
});

describe("policy: the policy reference", () => {
  const reference = readFileSync(
    new URL("../../../docs/policy-reference.md", import.meta.url),
    "utf8",
  );
  const block = (language: string, after: string): string => {
    const start = reference.indexOf(`\`\`\`${language}\n`, reference.indexOf(after));
    const end = reference.indexOf("\n```\n", start);
    if (!reference.includes(after) || start === -1 || end === -1) {
      throw new Error("the policy reference no longer has that block");
    }
    return reference.slice(start + language.length + 4, end + 1);
  };
  const file = policyFile(block("yaml", "## Policy file"));

  it("LN-07 shows an example policy that draws no warning", async () => {
    expect(await run(["policy", "lint", file])).toEqual({
      code: EXIT_OK,
      stdout: NO_WARNINGS_TEXT,
      stderr: "",
    });
  });

  it("CL-08 shows the output the documented command gives for that policy", async () => {
    const argv = [
      "policy",
      "test",
      file,
      "--tool",
      "query",
      "--args",
      '{"sql": "DELETE FROM users"}',
    ];
    expect(reference).toContain(
      'chaperone policy test policy.yaml --tool query --args \'{"sql": "DELETE FROM users"}\' --explain',
    );
    expect((await run([...argv, "--explain"])).stdout).toBe(block("text", "## Checking a policy"));
  });
});
