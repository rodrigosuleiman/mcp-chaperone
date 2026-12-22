import { spawn, spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { beforeAll, describe, expect, it } from "vitest";

import { HELP_TEXT, USAGE_ERROR_TEXT } from "../../src/cli/main.js";
import { VERSION } from "../../src/version.js";

const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));

function runBin(args: readonly string[]): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    timeout: 10_000,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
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
      readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
    );
    expect(pkg).toMatchObject({
      bin: { chaperone: "dist/cli/bin.js", "mcp-chaperone": "dist/cli/bin.js" },
    });
  });

  it("prints the version and exits 0", () => {
    expect(runBin(["--version"])).toEqual({ status: 0, stdout: `${VERSION}\n`, stderr: "" });
  });

  it("prints the help text and exits 0", () => {
    expect(runBin(["--help"])).toEqual({ status: 0, stdout: HELP_TEXT, stderr: "" });
  });

  it("exits 64 with a fixed message on stderr and a clean stdout for unknown input", () => {
    expect(runBin(["<script>alert(1)</script>"])).toEqual({
      status: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });

  it("exits 64 when called without arguments", () => {
    expect(runBin([])).toEqual({ status: 64, stdout: "", stderr: USAGE_ERROR_TEXT });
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
