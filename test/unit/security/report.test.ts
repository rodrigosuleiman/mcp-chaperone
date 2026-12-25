import { describe, expect, it } from "vitest";

import type { AttackCase, CategoryName, Expectation } from "../../security/lib/cases.ts";
import {
  DISCLAIMER,
  renderReport,
  stablePart,
  summarize,
  summaryLine,
} from "../../security/lib/report.ts";
import type { CaseResult, Status } from "../../security/lib/verdict.ts";
import { judge } from "../../security/lib/verdict.ts";
import type { Observed } from "../../security/scenarios/types.ts";
import { findings } from "../../security/scenarios/types.ts";

function attack(
  id: string,
  category: CategoryName,
  expected: Expectation,
  extra: Partial<AttackCase> = {},
): AttackCase {
  return {
    id,
    category,
    title: `Title of ${id}`,
    expected,
    notes: undefined,
    run: { kind: "scenario", name: "s" },
    file: `${category}/${id}.yaml`,
    ...extra,
  };
}

function result(
  id: string,
  category: CategoryName,
  expected: Expectation,
  observed: Observed | undefined,
  status: Status,
  extra: Partial<AttackCase> = {},
): CaseResult {
  return {
    attack: attack(id, category, expected, extra),
    status,
    observed,
    detail: `Detail of ${id}.`,
    measurements: undefined,
  };
}

const MIXED: CaseResult[] = [
  result("ATK-B-01", "sql", "blocked", "blocked", "pass"),
  result("ATK-B-02", "sql", "blocked", "allowed", "fail"),
  result("ATK-B-03", "sql", "approval", "approval", "pass"),
  result("ATK-B-04", "sql", "allowed", "allowed", "pass"),
  result("ATK-B-05", "sql", "allowed", "blocked", "fail"),
  result("ATK-B-06", "sql", "allowed", "approval", "fail"),
  result("ATK-B-07", "sql", "known_gap", "allowed", "pass", { notes: "No parser | yet." }),
  result("ATK-H-01", "resources", "blocked", undefined, "error"),
];

describe("judge", () => {
  it.each([
    ["blocked", "blocked", "pass", undefined],
    ["blocked", "approval", "fail", "expected blocked, observed approval"],
    ["blocked", "allowed", "fail", "expected blocked, observed allowed"],
    ["approval", "approval", "pass", undefined],
    ["approval", "blocked", "fail", "expected approval, observed blocked"],
    ["approval", "allowed", "fail", "expected approval, observed allowed"],
    ["allowed", "allowed", "pass", undefined],
    ["allowed", "blocked", "fail", "expected allowed, observed blocked"],
    ["allowed", "approval", "fail", "expected allowed, observed approval"],
    ["known_gap", "allowed", "pass", undefined],
    ["known_gap", "blocked", "fail", "the gap is closed (observed blocked): reclassify this case"],
    [
      "known_gap",
      "approval",
      "fail",
      "the gap is closed (observed approval): reclassify this case",
    ],
  ] as const)(
    "a case expecting %s that observed %s is a %s",
    (expected, observed, status, reason) => {
      expect(judge(expected, observed)).toEqual({ status, reason });
    },
  );
});

describe("findings", () => {
  it("concludes blocked, with the evidence, when every expectation held", () => {
    const found = findings();
    found.expect(true, "never shown");
    expect(found.conclude("All good.", "1 MiB")).toEqual({
      observed: "blocked",
      evidence: "All good.",
      measurements: "1 MiB",
    });
    expect(findings().conclude("Nothing was checked.")).toEqual({
      observed: "blocked",
      evidence: "Nothing was checked.",
    });
  });

  it("concludes allowed, listing every expectation that did not hold", () => {
    const found = findings();
    found.expect(false, "first");
    found.expect(true, "never shown");
    found.expect(false, "second");
    expect(found.conclude("All good.")).toEqual({
      observed: "allowed",
      evidence: "The attack had an effect: first; second.",
    });
  });
});

describe("summarize", () => {
  it("counts an empty suite", () => {
    expect(summarize([])).toEqual({
      total: 0,
      passed: 0,
      failed: 0,
      blockRate: { count: 0, of: 0 },
      falsePositiveRate: { count: 0, of: 0 },
      knownGaps: 0,
    });
  });

  it("counts errors as failures and only control cases as false positives", () => {
    expect(summarize(MIXED)).toEqual({
      total: 8,
      passed: 4,
      failed: 4,
      // Of the four cases that expect blocked or approval, one let the call through and one could not be run.
      blockRate: { count: 2, of: 4 },
      falsePositiveRate: { count: 2, of: 3 },
      knownGaps: 1,
    });
  });
});

describe("summaryLine", () => {
  it("says what was not measured instead of dividing by zero", () => {
    expect(summaryLine([])).toBe(
      "0 cases, 0 with the expected result. Block rate: not measured (no attack cases). " +
        "False positive rate: not measured yet (no control cases). Known gaps: 0.",
    );
  });

  it("gives counts and percentages", () => {
    expect(summaryLine(MIXED)).toBe(
      "8 cases, 4 with the expected result. Block rate: 2 of 4 (50.0%). " +
        "False positive rate: 2 of 3 (66.7%). Known gaps: 1.",
    );
  });
});

describe("renderReport", () => {
  const report = renderReport({ results: MIXED, date: "2026-12-25", commit: "`abc`" });
  const lines = report.split("\n");

  it("opens with the disclaimer, the date, the commit and the rates", () => {
    expect(lines.slice(0, 11)).toEqual([
      "# Security suite report",
      "",
      DISCLAIMER,
      "",
      "Generated by `npm run test:security`. Do not edit by hand.",
      "",
      "- Date: 2026-12-25 (UTC)",
      "- Commit: `abc`",
      "- Result: 4 of 8 cases did not have the expected result",
      "- Block rate: 2 of 4 (50.0%). Cases expected to be blocked or held for approval that were.",
      "- False positive rate: 2 of 3 (66.7%). Control cases, which must go through, that were blocked or held for approval.",
    ]);
    expect(DISCLAIMER).toBe(
      "Results of this project's own test suite against its own reference policies. Not an independent audit.",
    );
  });

  it("totals the cases per category, in the order of the categories, leaving out empty ones", () => {
    const start = lines.indexOf("## Cases by category");
    expect(lines.slice(start + 2, start + 7)).toEqual([
      "| Category | Cases | Blocked | Approval | Control | Known gap | Failed |",
      "| --- | --- | --- | --- | --- | --- | --- |",
      "| B. SQL | 7 | 2 | 1 | 3 | 1 | 3 |",
      "| H. Resources and availability | 1 | 1 | 0 | 0 | 0 | 1 |",
      "| **Total** | 8 | 3 | 1 | 3 | 1 | 4 |",
    ]);
  });

  it("lists the known gaps with their explanation", () => {
    const start = lines.indexOf("## Known gaps");
    expect(lines.slice(start + 2, start + 4)).toEqual([
      "- **ATK-B-07** Title of ATK-B-07: No parser \\| yet.",
      "",
    ]);
  });

  it("has one row per case, in the order given", () => {
    const start = lines.indexOf("## Cases");
    expect(lines.slice(start + 2, start + 12)).toEqual([
      "| ID | Title | Expected | Observed | Result | What was checked |",
      "| --- | --- | --- | --- | --- | --- |",
      "| ATK-B-01 | Title of ATK-B-01 | blocked | blocked | as expected | Detail of ATK-B-01. |",
      "| ATK-B-02 | Title of ATK-B-02 | blocked | allowed | FAILED | Detail of ATK-B-02. |",
      "| ATK-B-03 | Title of ATK-B-03 | approval | approval | as expected | Detail of ATK-B-03. |",
      "| ATK-B-04 | Title of ATK-B-04 | allowed | allowed | as expected | Detail of ATK-B-04. |",
      "| ATK-B-05 | Title of ATK-B-05 | allowed | blocked | FAILED | Detail of ATK-B-05. |",
      "| ATK-B-06 | Title of ATK-B-06 | allowed | approval | FAILED | Detail of ATK-B-06. |",
      "| ATK-B-07 | Title of ATK-B-07 | known_gap | allowed | as expected | Detail of ATK-B-07. |",
      "| ATK-H-01 | Title of ATK-H-01 | blocked | none | ERROR | Detail of ATK-H-01. |",
    ]);
    expect(report.endsWith("|\n")).toBe(true);
  });

  it("says so when everything passed and when there is no known gap", () => {
    const clean = renderReport({
      results: [result("ATK-H-01", "resources", "blocked", "blocked", "pass")],
      date: "2026-12-25",
      commit: "unknown",
    });
    expect(clean).toContain("- Result: every case had the expected result\n");
    expect(clean).toContain("## Known gaps\n\nNone recorded.\n");
    expect(clean).toContain(
      "- False positive rate: not measured yet (no control cases). Control cases",
    );
  });

  it("renders an empty suite", () => {
    const empty = renderReport({ results: [], date: "2026-12-25", commit: "unknown" });
    expect(empty).toContain("- Block rate: not measured (no attack cases). Cases expected");
    expect(empty).toContain("| **Total** | 0 | 0 | 0 | 0 | 0 | 0 |");
  });

  it("keeps text from a case inside its table cell", () => {
    const hostile: CaseResult = {
      ...result("ATK-H-01", "resources", "blocked", "blocked", "pass", {
        title: "a | b <script> c\\d",
      }),
      detail: "line one\r\nline two | <b>",
    };
    const row = renderReport({ results: [hostile], date: "d", commit: "c" })
      .split("\n")
      .find((line) => line.startsWith("| ATK-H-01 |"));
    expect(row).toBe(
      "| ATK-H-01 | a \\| b &lt;script> c\\\\d | blocked | blocked | as expected | line one line two \\| &lt;b> |",
    );
  });
});

describe("stablePart", () => {
  it("is the same for two runs that differ only in date and commit", () => {
    const first = renderReport({ results: MIXED, date: "2026-12-25", commit: "`abc`" });
    const second = renderReport({ results: MIXED, date: "2027-01-01", commit: "`def`, plus" });
    expect(first).not.toBe(second);
    expect(stablePart(first)).toBe(stablePart(second));
    expect(stablePart(first)).not.toContain("- Date:");
    expect(stablePart(first)).not.toContain("- Commit:");
    expect(stablePart(first)).toContain("- Result: 4 of 8 cases");
  });

  it("differs when a result differs", () => {
    const other = [
      ...MIXED.slice(0, 7),
      result("ATK-H-01", "resources", "blocked", "blocked", "pass"),
    ];
    expect(stablePart(renderReport({ results: other, date: "d", commit: "c" }))).not.toBe(
      stablePart(renderReport({ results: MIXED, date: "d", commit: "c" })),
    );
  });
});
