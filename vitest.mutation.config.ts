import { defineConfig } from "vitest/config";

/**
 * The tests a mutation run uses: the unit tests of the policy engine and of the
 * approval rules, and the property tests of the operators, of the path resolver
 * and of the approval state machine. They need no build, no database and no
 * child process.
 *
 * The property tests of the evaluator are left out on purpose: they take twelve
 * seconds, and every mutant of the evaluator would pay them. A mutant that only
 * they would catch is reported as a survivor, which errs on the strict side.
 */
export default defineConfig({
  test: {
    include: [
      "test/unit/policy/**/*.test.ts",
      "test/unit/approval/**/*.test.ts",
      "test/property/policy-operators.property.test.ts",
      "test/property/policy-path.property.test.ts",
      "test/property/approval-state.property.test.ts",
    ],
    setupFiles: ["test/setup/fast-check.ts"],
  },
});
