import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import { VALID_TEXT } from "../../../src/cli/validate.js";
import { VERSION } from "../../../src/version.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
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
