import { afterEach, describe, expect, it, vi } from "vitest";

import { HELP_TEXT, USAGE_ERROR_TEXT } from "../../src/cli/main.js";
import { VERSION } from "../../src/version.js";

interface Run {
  exitCode: typeof process.exitCode;
  stdout: string;
  stderr: string;
}

/** Loads the executable entry point in-process with a controlled `process.argv`. */
async function runBin(args: readonly string[]): Promise<Run> {
  const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
  const stderr = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  process.argv = ["node", "chaperone", ...args];
  vi.resetModules();
  await import("../../src/cli/bin.js");
  const text = (calls: readonly (readonly unknown[])[]): string =>
    calls.map((call) => String(call[0])).join("");
  const result = {
    exitCode: process.exitCode,
    stdout: text(stdout.mock.calls),
    stderr: text(stderr.mock.calls),
  };
  stdout.mockRestore();
  stderr.mockRestore();
  return result;
}

describe("bin", () => {
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;

  afterEach(() => {
    vi.restoreAllMocks();
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  });

  it("skips the runtime and script paths and writes the version to stdout", async () => {
    expect(await runBin(["--version"])).toEqual({
      exitCode: 0,
      stdout: `${VERSION}\n`,
      stderr: "",
    });
  });

  it("watches stdout and stderr for a closed pipe before writing anything", async () => {
    const stdoutOn = vi.spyOn(process.stdout, "on").mockReturnThis();
    const stderrOn = vi.spyOn(process.stderr, "on").mockReturnThis();
    const exit = vi.spyOn(process, "exit").mockReturnValue(undefined as never);

    await runBin(["--version"]);

    for (const on of [stdoutOn, stderrOn]) {
      expect(on).toHaveBeenCalledExactlyOnceWith("error", expect.any(Function));
      const listener = on.mock.calls[0]?.[1] as (error: Error) => void;
      listener(Object.assign(new Error("write EPIPE"), { code: "EPIPE" }));
    }
    expect(exit.mock.calls).toEqual([[0], [0]]);
  });

  it("writes the help text to stdout", async () => {
    expect(await runBin(["--help"])).toEqual({ exitCode: 0, stdout: HELP_TEXT, stderr: "" });
  });

  it("writes usage errors to stderr only and sets exit code 64", async () => {
    expect(await runBin(["--nope"])).toEqual({
      exitCode: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });
});
