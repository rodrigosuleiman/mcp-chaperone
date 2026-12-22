import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { EXIT_USAGE, USAGE_ERROR_TEXT, main } from "../../src/cli/main.js";

const ACCEPTED = new Set(["--version", "-V", "--help", "-h"]);

function run(argv: readonly string[]): { code: number; stdout: string; stderr: string } {
  let stdout = "";
  let stderr = "";
  const code = main(argv, {
    stdout: (text) => (stdout += text),
    stderr: (text) => (stderr += text),
  });
  return { code, stdout, stderr };
}

describe("main (properties)", () => {
  it("rejects every unrecognized argument list with the same fixed output", async () => {
    await fc.assert(
      fc.property(fc.array(fc.string({ unit: "binary" }), { maxLength: 8 }), (argv) => {
        fc.pre(!(argv.length === 1 && ACCEPTED.has(argv[0] ?? "")));
        expect(run(argv)).toEqual({ code: EXIT_USAGE, stdout: "", stderr: USAGE_ERROR_TEXT });
      }),
    );
  });

  it("never throws and always returns exit code 0 or 64", async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.oneof(fc.constantFrom(...ACCEPTED), fc.string()), { maxLength: 4 }),
        (argv) => {
          expect([0, 64]).toContain(run(argv).code);
        },
      ),
    );
  });
});
