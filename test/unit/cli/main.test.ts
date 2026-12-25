import { afterAll, describe, expect, it } from "vitest";

import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import {
  EXIT_CONFIG,
  EXIT_ERROR,
  EXIT_OK,
  EXIT_USAGE,
  main,
  USAGE_ERROR_TEXT,
} from "../../../src/cli/main.js";
import { VALID_TEXT } from "../../../src/cli/validate.js";
import { VERSION } from "../../../src/version.js";
import type { FakeProcess } from "./support.js";
import { CONFIG_TEXT, fakeProcess, fakeProxy, settle, workspace } from "./support.js";

const files = workspace();

afterAll(() => {
  files.remove();
});

interface Outcome {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function run(
  argv: readonly string[],
  process: FakeProcess = fakeProcess(),
): Promise<Outcome> {
  const code = await main(argv, process.deps);
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

const USAGE_ERROR: Outcome = { code: EXIT_USAGE, stdout: "", stderr: USAGE_ERROR_TEXT };

describe("main: help and version", () => {
  it.each(["--version", "-V"])("CL-01 prints only the version for %s and exits 0", async (flag) => {
    expect(await run([flag])).toEqual({ code: EXIT_OK, stdout: `${VERSION}\n`, stderr: "" });
  });

  it.each(["--help", "-h"])("CL-01 prints the help text for %s and exits 0", async (flag) => {
    const outcome = await run([flag]);
    expect(outcome).toMatchObject({ code: EXIT_OK, stderr: "" });
    expect(outcome.stdout.startsWith("Usage: chaperone [options] [command]\n")).toBe(true);
    expect(outcome.stdout.endsWith("\n")).toBe(true);
  });

  it("documents every command and global option in the help text", async () => {
    const { stdout } = await run(["--help"]);
    for (const word of ["run", "validate", "-V, --version", "-h, --help"]) {
      expect(stdout).toContain(word);
    }
  });

  it.each(["run", "validate"])(
    "CL-01 prints the help of the %s command and exits 0",
    async (command) => {
      const outcome = await run([command, "--help"]);
      expect(outcome).toMatchObject({ code: EXIT_OK, stderr: "" });
      expect(outcome.stdout).toContain(
        `Usage: chaperone ${command} [options] [-- <command> [args...]]`,
      );
      expect(outcome.stdout).toContain("--config <path>");
      expect(outcome.stdout).toContain("CHAPERONE_CONFIG");
    },
  );
});

describe("main: usage errors", () => {
  it("CL-02 exits 64 on an unknown command, with a fixed message that does not repeat it", async () => {
    expect(await run(["frobnicate"])).toEqual(USAGE_ERROR);
    expect(await run(["<script>alert(1)</script>"])).toEqual(USAGE_ERROR);
  });

  it.each([
    ["no arguments", []],
    ["an unknown option", ["--nope"]],
    ["an empty argument", [""]],
    ["a known flag with different case", ["--VERSION"]],
    ["a known flag with surrounding whitespace", [" --version"]],
    ["a known flag with an inline value", ["--version=1"]],
    ["a command with different case", ["RUN"]],
    ["the help command, which does not exist", ["help"]],
    ["an extra argument to run", ["run", "extra"]],
    ["an extra argument to validate", ["validate", "extra"]],
    ["an unknown option to run", ["run", "--nope"]],
    ["--config without a value", ["run", "--config"]],
    ["--config before the command", ["--config", "x.yaml", "run"]],
  ])("CL-02 rejects %s with exit code 64 and nothing on stdout", async (_label, argv) => {
    expect(await run(argv)).toEqual(USAGE_ERROR);
  });

  it.each([
    ["nothing after --", ["run", "--"]],
    ["an empty command after --", ["run", "--", ""]],
    ["-- without a command before it", ["--", "server"]],
    ["-- after a flag that is not a command", ["--version", "--", "server"]],
    ["-- after an unknown command", ["frobnicate", "--", "server"]],
  ])("rejects %s", async (_label, argv) => {
    expect(await run(argv)).toEqual(USAGE_ERROR);
  });

  it("uses the conventional exit codes", () => {
    expect([EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_CONFIG]).toEqual([0, 1, 64, 78]);
    expect(USAGE_ERROR_TEXT.endsWith("\n")).toBe(true);
  });
});

describe("main: validate", () => {
  it("CL-03 CL-34 exits 0 and says so on stdout when configuration and policy are usable", async () => {
    expect(await run(["validate", "--config", files.config()])).toEqual({
      code: EXIT_OK,
      stdout: VALID_TEXT,
      stderr: "",
    });
  });

  it("takes the configuration file from CHAPERONE_CONFIG", async () => {
    const process = fakeProcess({ env: { CHAPERONE_CONFIG: files.config() } });
    expect(await run(["validate"], process)).toMatchObject({ code: EXIT_OK, stdout: VALID_TEXT });
  });

  it("exits 78 without a configuration file", async () => {
    expect(await run(["validate"])).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr: NO_CONFIG_TEXT,
    });
  });

  it("CL-04 CL-34 exits 78 on an invalid configuration and shows every error on stderr", async () => {
    const file = files.config(
      CONFIG_TEXT.replace("name: demo", "name: Demo").replace("id: alice", 'id: ""') + "extra: 1\n",
    );
    expect(await run(["validate", "--config", file])).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr:
        `chaperone: ${file}:3:3: upstream.name: must be 1 to 64 characters from a-z, 0-9 and -\n` +
        `chaperone: ${file}:9:3: actor.id: must not be empty\n` +
        `chaperone: ${file}:12:1: extra: unknown key\n`,
    });
  });

  it("CL-04 exits 78 when the configuration file does not exist", async () => {
    const outcome = await run(["validate", "--config", "/nonexistent/chaperone.config.yaml"]);
    expect(outcome).toEqual({
      code: EXIT_CONFIG,
      stdout: "",
      stderr: "chaperone: /nonexistent/chaperone.config.yaml: configuration file not found\n",
    });
  });

  it.each([
    ["missing", null, "policy file not found"],
    ["not valid YAML", "rules: [\n", "invalid YAML: "],
    ["not a mapping", "- deny\n", "policy file must contain a mapping"],
    ["empty", "", "policy.yaml:1:1: policy file is empty"],
    ["without default: deny", "version: 1\nrules: []\n", "policy.yaml:1:1: default: is required"],
    [
      "permissive by default",
      "version: 1\ndefault: allow\nrules: []\n",
      "policy.yaml:2:1: default: must be deny",
    ],
    [
      "invalid inside a rule",
      "version: 1\ndefault: deny\nrules:\n  - id: r\n    tool: q\n    action: allow\n    when: {arg: a}\n",
      "policy.yaml:7:5: rules[0].when: a condition needs exactly one operator (rule r)",
    ],
  ])("CL-05 exits 78 when the policy file is %s", async (_label, policy, text) => {
    const outcome = await run(["validate", "--config", files.config(CONFIG_TEXT, policy)]);
    expect(outcome).toMatchObject({ code: EXIT_CONFIG, stdout: "" });
    expect(outcome.stderr).toMatch(/^chaperone: .*policy\.yaml/);
    expect(outcome.stderr).toContain(text);
  });

  it("CF-20 CF-21 counts a command given after -- as the upstream command", async () => {
    const file = files.config(CONFIG_TEXT.replace("  command: server\n  args: [--stdio]\n", ""));
    expect(await run(["validate", "--config", file])).toMatchObject({ code: EXIT_CONFIG });
    expect(await run(["validate", "--config", file, "--", "server", "--stdio"])).toMatchObject({
      code: EXIT_OK,
    });
  });

  it("starts nothing and registers no handlers", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    await run(["validate", "--config", files.config()], process);
    expect(proxy.started).toEqual([]);
    expect(process.handlers()).toBe(0);
  });
});

describe("main: run", () => {
  it("runs the gateway with the configuration and the command after --", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = run(["run", "--config", files.config(), "--", "other", "--", "-x"], process);
    await settle();
    expect(proxy.started[0]?.upstream).toMatchObject({ command: "other", args: ["--", "-x"] });

    proxy.end({ reason: "upstream_exited", upstream: { code: 7, stopRequested: false } });
    expect(await running).toMatchObject({ code: 7, stdout: "" });
  });

  it("CL-33 exits 78 without a configuration file", async () => {
    expect(await run(["run"])).toEqual({ code: EXIT_CONFIG, stdout: "", stderr: NO_CONFIG_TEXT });
  });
});

describe("main: a reader that goes away", () => {
  const brokenPipe = (): Error => Object.assign(new Error("write EPIPE"), { code: "EPIPE" });

  it("ends the process quietly when the output of a command other than run is closed", async () => {
    const process = fakeProcess();
    await run(["--help"], process);

    process.stdoutStream.emit("error", brokenPipe());
    process.stderrStream.emit("error", brokenPipe());

    expect(process.exits).toEqual([0, 0]);
    const failure = new Error("disk on fire");
    expect(() => process.stdoutStream.emit("error", failure)).toThrow(failure);
  });

  it("leaves a closed output to the proxy in run", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = run(["run", "--config", files.config()], process);
    await settle();

    process.stdoutStream.emit("error", brokenPipe());
    process.stderrStream.emit("error", brokenPipe());
    expect(process.exits).toEqual([]);

    proxy.end();
    await running;
  });
});

describe("main: unexpected failures", () => {
  it("lets an error that is not about usage or configuration through", async () => {
    const failure = new Error("stderr is gone");
    const process = fakeProcess();
    process.stderrStream.write = () => {
      throw failure;
    };
    await expect(main(["validate"], process.deps)).rejects.toBe(failure);
  });
});
