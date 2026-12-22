import { describe, expect, it } from "vitest";

import { EXIT_OK, EXIT_USAGE, HELP_TEXT, USAGE_ERROR_TEXT, main } from "../../src/cli/main.js";
import { VERSION } from "../../src/version.js";

interface Run {
  code: number;
  stdout: string;
  stderr: string;
}

function run(argv: readonly string[]): Run {
  let stdout = "";
  let stderr = "";
  const code = main(argv, {
    stdout: (text) => (stdout += text),
    stderr: (text) => (stderr += text),
  });
  return { code, stdout, stderr };
}

describe("main", () => {
  it.each(["--version", "-V"])("prints only the version for %s", (flag) => {
    expect(run([flag])).toEqual({ code: EXIT_OK, stdout: `${VERSION}\n`, stderr: "" });
  });

  it.each(["--help", "-h"])("prints the help text for %s", (flag) => {
    expect(run([flag])).toEqual({ code: EXIT_OK, stdout: HELP_TEXT, stderr: "" });
  });

  it("documents every option it accepts in the help text", () => {
    for (const flag of ["--version", "-V", "--help", "-h"]) {
      expect(HELP_TEXT).toContain(flag);
    }
  });

  it("treats no arguments as a usage error", () => {
    expect(run([])).toEqual({ code: EXIT_USAGE, stdout: "", stderr: USAGE_ERROR_TEXT });
  });

  it.each([
    ["an unknown option", ["--nope"]],
    ["an unknown command", ["frobnicate"]],
    ["an empty argument", [""]],
    ["a known flag with different case", ["--VERSION"]],
    ["a known flag with surrounding whitespace", [" --version"]],
    ["a known flag with an inline value", ["--version=1"]],
    ["a known flag followed by another argument", ["--version", "extra"]],
    ["two known flags", ["--help", "--version"]],
  ])("rejects %s with exit code 64 and nothing on stdout", (_label, argv) => {
    expect(run(argv)).toEqual({ code: EXIT_USAGE, stdout: "", stderr: USAGE_ERROR_TEXT });
  });

  it("uses the conventional usage-error exit code", () => {
    expect(EXIT_USAGE).toBe(64);
    expect(EXIT_OK).toBe(0);
  });

  it("ends every message with a newline", () => {
    expect(HELP_TEXT.endsWith("\n")).toBe(true);
    expect(USAGE_ERROR_TEXT.endsWith("\n")).toBe(true);
  });
});
