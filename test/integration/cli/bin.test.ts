import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import { INVALID_ARGS_TEXT, NO_WARNINGS_TEXT } from "../../../src/cli/policy.js";
import { VALID_TEXT } from "../../../src/cli/validate.js";
import { VERSION } from "../../../src/version.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));

// A test here starts the compiled binary several times, one after the other, and on a slow
// machine each start takes about half a second: the default of five seconds per test leaves
// too little room for that. A guard against a test that never ends, never a measurement.
vi.setConfig({ testTimeout: 60_000 });
const scratch = mkdtempSync(join(tmpdir(), "bin-test-"));
let counter = 0;

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

interface Outcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runBin(args: readonly string[], env: Record<string, string> = {}): Outcome {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    timeout: 10_000,
    env: { ...inherited, ...env },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

const CONFIG = `version: 1
upstream:
  name: demo
  command: server
policy:
  path: policy.yaml
actor:
  id: alice
store:
  driver: memory
`;

/** Writes a configuration file and, unless `policy` is `null`, a policy file next to it. */
function configFile(
  config = CONFIG,
  policy: string | null = "version: 1\ndefault: deny\nrules: []\n",
): string {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const file = join(directory, "chaperone.config.yaml");
  writeFileSync(file, config);
  if (policy !== null) {
    writeFileSync(join(directory, "policy.yaml"), policy);
  }
  return file;
}

const POLICY = `version: 1
default: deny
rules:
  - id: reads
    tool: query
    when: {arg: sql, normalize: [trim, lower], matches: '^select\\s'}
    action: allow
  - id: rest
    tool: query
    action: deny
`;

/** Writes a policy file and returns its path. */
function policyFile(text: string): string {
  counter += 1;
  const file = join(scratch, `policy-${String(counter)}.yaml`);
  writeFileSync(file, text);
  return file;
}

describe("compiled binary", () => {
  beforeAll(() => {
    if (!existsSync(BIN)) {
      throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
    }
  });

  it("starts with a node shebang so it can be installed as an executable", () => {
    expect(readFileSync(BIN, "utf8").startsWith("#!/usr/bin/env node\n")).toBe(true);
  });

  it("is the file every `bin` entry of package.json points to", () => {
    const pkg: unknown = JSON.parse(
      readFileSync(new URL("../../../package.json", import.meta.url), "utf8"),
    );
    expect(pkg).toMatchObject({
      bin: { chaperone: "dist/cli/bin.js", "mcp-chaperone": "dist/cli/bin.js" },
    });
  });

  it("CL-01 prints the version and exits 0", () => {
    expect(runBin(["--version"])).toEqual({ status: 0, stdout: `${VERSION}\n`, stderr: "" });
  });

  it("CL-01 prints the help text, with every command, and exits 0", () => {
    const outcome = runBin(["--help"]);
    expect(outcome).toMatchObject({ status: 0, stderr: "" });
    expect(outcome.stdout).toMatch(/^Usage: chaperone \[options\] \[command\]\n/);
    expect(outcome.stdout).toMatch(/^ {2}run /m);
    expect(outcome.stdout).toMatch(/^ {2}validate /m);
  });

  it("CL-02 exits 64 with a fixed message on stderr and a clean stdout for an unknown command", () => {
    expect(runBin(["<script>alert(1)</script>"])).toEqual({
      status: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
    expect(runBin(["frobnicate", "--config", "x"])).toEqual({
      status: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });

  it("exits 64 when called without arguments", () => {
    expect(runBin([])).toEqual({ status: 64, stdout: "", stderr: USAGE_ERROR_TEXT });
  });

  it("CL-03 CL-34 validate exits 0 and reports on stdout when everything is valid", () => {
    expect(runBin(["validate", "--config", configFile()])).toEqual({
      status: 0,
      stdout: VALID_TEXT,
      stderr: "",
    });
  });

  it("validate takes the configuration file from CHAPERONE_CONFIG", () => {
    expect(runBin(["validate"], { CHAPERONE_CONFIG: configFile() })).toEqual({
      status: 0,
      stdout: VALID_TEXT,
      stderr: "",
    });
  });

  it("CL-04 CL-34 validate exits 78 on an invalid configuration and shows the error on stderr only", () => {
    const file = configFile(`${CONFIG}surprise: true\n`);
    expect(runBin(["validate", "--config", file])).toEqual({
      status: 78,
      stdout: "",
      stderr: `chaperone: ${file}:11:1: surprise: unknown key\n`,
    });
  });

  it("CF-13 CF-25 validate names an unset variable and never prints the value of a set one", () => {
    const file = configFile(
      CONFIG.replace("id: alice", "id: ${WHO}").replace("name: demo", "name: ${NAME}"),
    );
    const outcome = runBin(["validate", "--config", file], { NAME: "Top Secret Value" });
    expect(outcome).toEqual({
      status: 78,
      stdout: "",
      stderr:
        `chaperone: ${file}:8:3: actor.id: ` +
        "environment variable WHO is not set and the reference has no default\n",
    });
    const second = runBin(["validate", "--config", file], {
      NAME: "Top Secret Value",
      WHO: "alice",
    });
    expect(second.status).toBe(78);
    expect(second.stderr).toContain("upstream.name");
    expect(second.stderr).not.toContain("Top Secret Value");
  });

  it("CF-17 validate exits 78 when the configuration file does not exist", () => {
    const missing = join(scratch, "missing.yaml");
    expect(runBin(["validate", "--config", missing])).toEqual({
      status: 78,
      stdout: "",
      stderr: `chaperone: ${missing}: configuration file not found\n`,
    });
  });

  it("CL-05 validate exits 78 on a policy file that is missing or malformed", () => {
    const missing = runBin(["validate", "--config", configFile(CONFIG, null)]);
    expect(missing).toMatchObject({ status: 78, stdout: "" });
    expect(missing.stderr).toMatch(/^chaperone: .*policy\.yaml: policy file not found\n$/);

    const malformed = runBin(["validate", "--config", configFile(CONFIG, "rules: [\n")]);
    expect(malformed).toMatchObject({ status: 78, stdout: "" });
    expect(malformed.stderr).toMatch(/^chaperone: .*policy\.yaml:\d+:\d+: invalid YAML: /);

    const invalid = runBin([
      "validate",
      "--config",
      configFile(
        CONFIG,
        "version: 1\ndefault: deny\nrules:\n" +
          "  - {id: reads, tool: query, action: allow, when: {arg: sql, matches: 7}}\n" +
          "  - {id: reads, tool: query, action: deny, approval: {}}\n",
      ),
    ]);
    expect(invalid).toMatchObject({ status: 78, stdout: "" });
    expect(invalid.stderr.split("\n")).toEqual([
      expect.stringMatching(
        /^chaperone: .*policy\.yaml:4:62: rules\[0\]\.when\.matches: must be a string \(rule reads\)$/,
      ) as string,
      expect.stringMatching(
        /^chaperone: .*policy\.yaml:5:44: rules\[1\]\.approval: is only allowed when action is require_approval \(rule reads\)$/,
      ) as string,
      expect.stringMatching(
        /^chaperone: .*policy\.yaml:5:6: rules\[1\]\.id: duplicate rule id, first used on line 4 \(rule reads\)$/,
      ) as string,
      "",
    ]);
  });

  it("CL-33 run exits 78 without a configuration file, with nothing on stdout", () => {
    expect(runBin(["run"])).toEqual({ status: 78, stdout: "", stderr: NO_CONFIG_TEXT });
  });

  it("run exits 78 on an invalid configuration before starting anything", () => {
    const file = configFile(CONFIG.replace("version: 1", "version: 2"));
    expect(runBin(["run", "--config", file])).toEqual({
      status: 78,
      stdout: "",
      stderr: `chaperone: ${file}:1:1: version: must be 1\n`,
    });
  });

  it("CL-01 lists the policy commands in the help text", () => {
    expect(runBin(["--help"]).stdout).toMatch(/^ {2}policy /m);
    const outcome = runBin(["policy", "--help"]);
    expect(outcome).toMatchObject({ status: 0, stderr: "" });
    expect(outcome.stdout).toMatch(/^ {2}lint \[options\] <file> /m);
    expect(outcome.stdout).toMatch(/^ {2}test \[options\] <file> /m);
  });

  it("CL-06 CL-34 policy lint lists the warnings on stdout and exits 0", () => {
    const file = policyFile(
      "version: 1\ndefault: deny\nrules:\n" +
        "  - {id: open, tool: query, action: allow}\n" +
        "  - {id: late, tool: query, action: deny}\n",
    );
    expect(runBin(["policy", "lint", file])).toEqual({
      status: 0,
      stdout:
        `${file}:4: warning: rule open: allows every call of its tools, whatever the ` +
        "arguments: it has no `when` [allow_without_condition]\n" +
        `${file}:5: warning: rule late: never decides a call: every tool it names is already ` +
        "decided by a rule without `when` that comes first (open on line 4) " +
        "[unreachable_rule]\n" +
        "chaperone: 2 warnings.\n",
      stderr: "",
    });
    expect(runBin(["policy", "lint", policyFile(POLICY)])).toEqual({
      status: 0,
      stdout: NO_WARNINGS_TEXT,
      stderr: "",
    });
  });

  it("LN-09 a policy with warnings is still valid for validate", () => {
    const config = configFile(
      CONFIG,
      "version: 1\ndefault: deny\nrules:\n  - {id: open, tool: query, action: allow}\n",
    );
    expect(runBin(["validate", "--config", config])).toMatchObject({ status: 0, stderr: "" });
  });

  it("policy lint exits 78 on a file that is not a valid policy, with the error on stderr only", () => {
    const file = policyFile("version: 1\nrules: []\n");
    expect(runBin(["policy", "lint", file])).toEqual({
      status: 78,
      stdout: "",
      stderr: `chaperone: ${file}:1:1: default: is required\n`,
    });
  });

  it("CL-07 policy test prints the decision and the rule", () => {
    const file = policyFile(POLICY);
    const outcome = runBin([
      "policy",
      "test",
      file,
      "--tool",
      "query",
      "--args",
      '{"sql":"select 1"}',
    ]);
    expect(outcome).toMatchObject({ status: 0, stderr: "" });
    expect(outcome.stdout).toMatch(
      /^decision: allow\nrule: reads \(line 4\)\npolicy: [0-9a-f]{64}\n$/,
    );
    expect(runBin(["policy", "test", file, "--tool", "other", "--args", "{}"]).stdout).toMatch(
      /^decision: deny\nrule: __default__\n/,
    );
  });

  it("CL-08 policy test --explain lists the rules that were looked at", () => {
    const file = policyFile(POLICY);
    const outcome = runBin([
      "policy",
      "test",
      file,
      "--tool",
      "query",
      "--args",
      '{"sql":"drop table t"}',
      "--explain",
    ]);
    expect(outcome).toMatchObject({ status: 0, stderr: "" });
    expect(outcome.stdout.split("\n").slice(0, 2)).toEqual([
      "decision: deny",
      "rule: rest (line 8)",
    ]);
    expect(outcome.stdout.split("\n").slice(-5)).toEqual([
      "rules looked at, in order:",
      "  reads (line 4): condition false",
      "    sql matches: false (not satisfied, 1 value)",
      "  rest (line 8): matched",
      "",
    ]);
  });

  it("CL-09 policy test --expect exits 0 when the decision is the expected one and 1 when not", () => {
    const file = policyFile(POLICY);
    const call = ["policy", "test", file, "--tool", "query", "--args", '{"sql":"select 1"}'];
    expect(runBin([...call, "--expect", "allow"])).toMatchObject({ status: 0, stderr: "" });
    expect(runBin([...call, "--expect", "deny"])).toMatchObject({
      status: 1,
      stderr: "chaperone: expected deny, the decision is allow.\n",
    });
    expect(runBin([...call, "--expect", "maybe"])).toEqual({
      status: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });

  it("CL-10 policy test exits 64 when --args is not JSON, and does not repeat it", () => {
    const file = policyFile(POLICY);
    expect(
      runBin(["policy", "test", file, "--tool", "query", "--args", "{<script>alert(1)</script>"]),
    ).toEqual({ status: 64, stdout: "", stderr: INVALID_ARGS_TEXT });
  });

  it("exits 0 without a stack trace when the reader closes the pipe first", async () => {
    const child = spawn(process.execPath, [BIN, "--help"], {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 10_000,
    });
    // Close the read end before the child has had time to start writing.
    child.stdout.destroy();
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => (stderr += chunk));

    const status = await new Promise<number | null>((resolve, reject) => {
      child.on("error", reject);
      child.on("close", resolve);
    });

    expect({ status, stderr }).toEqual({ status: 0, stderr: "" });
  });
});
