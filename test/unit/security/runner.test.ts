import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import type { AttackCase, Expectation } from "../../security/lib/cases.ts";
import { loadCases } from "../../security/lib/cases.ts";
import { DISCLAIMER, renderReport, summaryLine } from "../../security/lib/report.ts";
import type { CaseResult } from "../../security/lib/verdict.ts";
import {
  checkPublished,
  DEFAULT_CASE_TIMEOUT_MS,
  DEFAULT_REPORT_PATH,
  parseArguments,
  runSuite,
} from "../../security/runner.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";
import type { Scenario } from "../../security/scenarios/types.ts";

function scenarioCase(id: string, name: string, expected: Expectation = "blocked"): AttackCase {
  return {
    id,
    category: "resources",
    title: `Title of ${id}`,
    expected,
    notes: undefined,
    run: { kind: "scenario", name },
    file: `resources/${id}.yaml`,
  };
}

const CALL_CASE: AttackCase = {
  id: "ATK-B-01",
  category: "sql",
  title: "A call",
  expected: "blocked",
  notes: undefined,
  run: { kind: "call", policy: "p", tool: "query", arguments: { sql: "x" } },
  file: "sql/a.yaml",
};

const blocked: Scenario = () =>
  Promise.resolve({ observed: "blocked", evidence: "Stopped.", measurements: "3 MiB" });
const allowed: Scenario = () => Promise.resolve({ observed: "allowed", evidence: "Went through." });

describe("runSuite", () => {
  it("runs the cases one at a time, in order, each in a directory of its own", async () => {
    const events: string[] = [];
    const scenario: Scenario = async ({ directory }) => {
      events.push(`start ${directory}`);
      await new Promise((resolve) => setImmediate(resolve));
      events.push(`end ${directory}`);
      return { observed: "blocked", evidence: "Stopped." };
    };
    const seen: string[] = [];
    const results = await runSuite([scenarioCase("ATK-H-01", "s"), scenarioCase("ATK-H-02", "s")], {
      scenarios: { s: scenario },
      scratch: "/scratch",
      onResult: (result) => {
        seen.push(result.attack.id);
        events.push(`result ${result.attack.id}`);
      },
    });
    expect(events).toEqual([
      "start /scratch/ATK-H-01",
      "end /scratch/ATK-H-01",
      "result ATK-H-01",
      "start /scratch/ATK-H-02",
      "end /scratch/ATK-H-02",
      "result ATK-H-02",
    ]);
    expect(seen).toEqual(["ATK-H-01", "ATK-H-02"]);
    expect(results.map((result) => result.status)).toEqual(["pass", "pass"]);
  });

  it("passes a case whose attack was stopped, keeping evidence and measurements", async () => {
    const attack = scenarioCase("ATK-H-01", "blocked");
    expect(await runSuite([attack], { scenarios: { blocked }, scratch: "/s" })).toEqual([
      { attack, status: "pass", observed: "blocked", detail: "Stopped.", measurements: "3 MiB" },
    ]);
  });

  it("fails a case whose attack went through, saying what was expected", async () => {
    const attack = scenarioCase("ATK-H-01", "allowed");
    expect(await runSuite([attack], { scenarios: { allowed }, scratch: "/s" })).toEqual([
      {
        attack,
        status: "fail",
        observed: "allowed",
        detail: "expected blocked, observed allowed. Went through.",
        measurements: undefined,
      },
    ]);
  });

  it("passes a known gap that is still open and fails one that was closed", async () => {
    const results = await runSuite(
      [
        scenarioCase("ATK-H-01", "allowed", "known_gap"),
        scenarioCase("ATK-H-02", "blocked", "known_gap"),
      ],
      { scenarios: { allowed, blocked }, scratch: "/s" },
    );
    expect(results.map((result) => [result.status, result.detail])).toEqual([
      ["pass", "Went through."],
      ["fail", "the gap is closed (observed blocked): reclassify this case. Stopped."],
    ]);
  });

  it("counts a scenario that throws as an error, and carries on with the next case", async () => {
    const throws: Scenario = () => Promise.reject(new Error("boom"));
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- a scenario can reject with anything
    const throwsText: Scenario = () => Promise.reject("text");
    const results = await runSuite(
      [
        scenarioCase("ATK-H-01", "throws"),
        scenarioCase("ATK-H-02", "throwsText"),
        scenarioCase("ATK-H-03", "blocked"),
      ],
      { scenarios: { throws, throwsText, blocked }, scratch: "/s" },
    );
    expect(results.map((result) => [result.status, result.observed, result.detail])).toEqual([
      ["error", undefined, "the case could not be run: boom"],
      ["error", undefined, "the case could not be run: text"],
      ["pass", "blocked", "Stopped."],
    ]);
  });

  it("counts a scenario that never ends as an error once its time is up", async () => {
    const never: Scenario = () => new Promise(() => undefined);
    const results = await runSuite([scenarioCase("ATK-H-01", "never")], {
      scenarios: { never },
      scratch: "/s",
      timeoutMs: 1,
    });
    expect(results[0]).toMatchObject({
      status: "error",
      detail: "the case could not be run: the case did not end within 1 ms",
    });
    expect(DEFAULT_CASE_TIMEOUT_MS).toBe(180_000);
  });

  it("counts a scenario that does not exist as an error, also one named like an inherited property", async () => {
    const results = await runSuite(
      [scenarioCase("ATK-H-01", "missing"), scenarioCase("ATK-H-02", "toString")],
      { scenarios: {}, scratch: "/s" },
    );
    expect(results.map((result) => result.detail)).toEqual([
      "the case could not be run: unknown scenario missing",
      "the case could not be run: unknown scenario toString",
    ]);
  });

  it("counts a call case as an error while nothing can run it", async () => {
    const results = await runSuite([CALL_CASE], { scenarios: {}, scratch: "/s" });
    expect(results[0]).toMatchObject({
      status: "error",
      observed: undefined,
      detail:
        "the case could not be run: cases with a policy and a call cannot be run: there is nothing to run them with",
    });
  });

  it("hands a call case to the call executor when there is one", async () => {
    const calls: unknown[] = [];
    const results = await runSuite([CALL_CASE], {
      scenarios: {},
      scratch: "/s",
      callExecutor: (attack, directory) => {
        calls.push([attack.run, directory]);
        return Promise.resolve({ observed: "blocked", evidence: "Denied." });
      },
    });
    expect(calls).toEqual([[CALL_CASE.run, "/s/ATK-B-01"]]);
    expect(results[0]).toMatchObject({ status: "pass", detail: "Denied." });
  });

  it("returns nothing for no cases", async () => {
    expect(await runSuite([], { scenarios: {}, scratch: "/s" })).toEqual([]);
  });
});

describe("parseArguments", () => {
  it("defaults to writing the report in the repository, without checking", () => {
    expect(parseArguments([])).toEqual({ check: false, out: DEFAULT_REPORT_PATH });
    expect(DEFAULT_REPORT_PATH.endsWith("/docs/security-report.md")).toBe(true);
  });

  it("reads --check and --out in any order", () => {
    expect(parseArguments(["--check", "--out", "r.md"])).toEqual({ check: true, out: "r.md" });
    expect(parseArguments(["--out", "r.md", "--check"])).toEqual({ check: true, out: "r.md" });
  });

  it.each([[["--verbose"]], [["--out"]], [["--out", ""]], [["report.md"]], [["--check", "x"]]])(
    "refuses %j",
    (argv) => {
      expect(() => parseArguments(argv)).toThrow("usage: runner.ts [--check] [--out <file>]");
    },
  );
});

describe("checkPublished", () => {
  const results: CaseResult[] = [
    {
      attack: scenarioCase("ATK-H-01", "s"),
      status: "pass",
      observed: "blocked",
      detail: "Stopped.",
      measurements: undefined,
    },
  ];
  const report = renderReport({ results, date: "2026-12-25", commit: "`abc`" });
  const readme = `# Project\n\n${summaryLine(results)}\n`;
  const staleReport =
    "docs/security-report.md does not match this run: run `npm run test:security` and commit the file";

  it("accepts a committed report that differs only in date and commit", () => {
    const committed = renderReport({ results, date: "2026-01-01", commit: "`old`" });
    expect(checkPublished(results, report, committed, readme)).toEqual([]);
  });

  it("refuses a committed report with other results, and a missing one", () => {
    const committed = renderReport({ results: [], date: "2026-12-25", commit: "`abc`" });
    expect(checkPublished(results, report, committed, readme)).toEqual([staleReport]);
    expect(checkPublished(results, report, undefined, readme)).toEqual([staleReport]);
  });

  it("refuses a README that does not quote the current numbers", () => {
    expect(checkPublished(results, report, report, "# Project\n\n2 cases.\n")).toEqual([
      `README.md does not quote the current numbers: "${summaryLine(results)}"`,
    ]);
    expect(checkPublished(results, report, undefined, "")).toHaveLength(2);
  });
});

describe("what the repository publishes", () => {
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const cases = loadCases({
    casesDirectory: `${root}test/security/cases`,
    policiesDirectory: `${root}test/security/policies`,
    scenarios: Object.keys(SCENARIOS),
  });
  const report = readFileSync(`${root}docs/security-report.md`, "utf8");
  const readme = readFileSync(`${root}README.md`, "utf8");

  it("has a report with one row for every case, and nothing else", () => {
    const rows = report
      .split("\n")
      .flatMap((line) => /^\| (ATK-[A-I]-\d{2}) \|/.exec(line)?.[1] ?? []);
    expect(rows).toEqual(cases.map((attack) => attack.id));
    for (const attack of cases) {
      expect(report).toContain(`| ${attack.id} | ${attack.title} | ${attack.expected} |`);
    }
    expect(report).toContain("- Result: every case had the expected result\n");
  });

  it("says in the report and in the README what the numbers are", () => {
    expect(report).toContain(DISCLAIMER);
    expect(readme.replace(/\s+/g, " ")).toContain(DISCLAIMER);
    expect(readme).toContain("(docs/security-report.md)");
    expect(readme).toContain(
      `${String(cases.length)} cases, ${String(cases.length)} with the expected result.`,
    );
  });
});
