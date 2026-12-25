import { PassThrough } from "node:stream";

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { main, USAGE_ERROR_TEXT } from "../../src/cli/main.js";
import type { RunDeps } from "../../src/cli/run.js";

interface Outcome {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly started: number;
}

async function run(argv: readonly string[], env: Record<string, string> = {}): Promise<Outcome> {
  let stdout = "";
  let stderr = "";
  let started = 0;
  const out = new PassThrough();
  const err = new PassThrough();
  out.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  err.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  const deps: RunDeps = {
    env,
    cwd: "/nonexistent-directory-for-tests",
    stdin: new PassThrough(),
    stdout: out,
    stderr: err,
    onSignal: () => () => undefined,
    onFatal: () => () => undefined,
    exit: () => undefined,
    startProxy: () => {
      started += 1;
      return Promise.reject(new Error("nothing may be started"));
    },
  };
  const code = await main(argv, deps);
  return { code, stdout, stderr, started };
}

const KNOWN = ["run", "validate", "--config", "--", "--help", "-h", "--version", "-V"];

describe("main (properties)", () => {
  it("rejects every argument list that names no command or flag with the same fixed output", async () => {
    await fc.assert(
      fc.property(fc.array(fc.string({ unit: "binary" }), { maxLength: 8 }), async (argv) => {
        fc.pre(!argv.some((arg) => KNOWN.includes(arg)));
        expect(await run(argv)).toEqual({
          code: 64,
          stdout: "",
          stderr: USAGE_ERROR_TEXT,
          started: 0,
        });
      }),
    );
  });

  it("never throws, never starts anything without a usable configuration, and exits 0, 64 or 78", async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.oneof(fc.constantFrom(...KNOWN), fc.string()), { maxLength: 6 }),
        async (argv) => {
          const outcome = await run(argv);
          expect([0, 64, 78]).toContain(outcome.code);
          expect(outcome.started).toBe(0);
          if (outcome.code !== 0) {
            expect(outcome.stdout).toBe("");
          }
        },
      ),
    );
  });

  it("never repeats an argument it rejects", async () => {
    await fc.assert(
      fc.property(
        fc.constantFrom("run", "validate"),
        fc.string({ minLength: 12 }).filter((text) => !text.startsWith("-") && !/[\n/]/.test(text)),
        async (command, marker) => {
          for (const argv of [[marker], [command, marker], [command, `--${marker}`]]) {
            const outcome = await run(argv);
            expect(outcome.code).toBe(64);
            expect(outcome.stderr).toBe(USAGE_ERROR_TEXT);
          }
        },
      ),
    );
  });
});
