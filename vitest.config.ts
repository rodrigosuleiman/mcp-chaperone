import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: "unit",
          include: ["test/unit/**/*.test.ts"],
          // Lets memory measurements start from a collected heap.
          execArgv: ["--expose-gc"],
        },
      },
      {
        test: {
          name: "property",
          include: ["test/property/**/*.test.ts"],
          setupFiles: ["test/setup/fast-check.ts"],
        },
      },
      { test: { name: "integration", include: ["test/integration/**/*.test.ts"] } },
      { test: { name: "e2e", include: ["test/e2e/**/*.test.ts"] } },
    ],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      reporter: ["text", "lcov", "json-summary"],
      reportsDirectory: "coverage",
      // These gates fail the run. They are only ever raised, never lowered.
      thresholds: {
        lines: 90,
        branches: 85,
        "src/policy/**": { lines: 98, branches: 95 },
        "src/approval/**": { lines: 95, branches: 95 },
        "src/canonical/**": { lines: 98, branches: 95 },
        "src/redaction/**": { lines: 98, branches: 95 },
        "src/enforcement/**": { lines: 95, branches: 95 },
      },
    },
  },
});
