import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { BENCHMARKS } from "../../perf/benchmarks.ts";
import { listedIds, RESULTS_END, RESULTS_START } from "../../perf/lib/report.ts";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string): string => readFileSync(fileURLToPath(new URL(path, ROOT)), "utf8");

const DOCUMENT = read("docs/performance.md");
const RESULTS = DOCUMENT.slice(
  DOCUMENT.indexOf(RESULTS_START) + RESULTS_START.length,
  DOCUMENT.indexOf(RESULTS_END),
);

/** The rows of the results table, by id. */
const rows = new Map(
  RESULTS.split("\n")
    .filter((line) => line.startsWith("| PERF-"))
    .map((line) => {
      const cells = line.split(/(?<!\\)\|/).map((cell) => cell.trim());
      return [cells[1] ?? "", { target: cells[4] ?? "", verdict: cells[5] ?? "" }] as const;
    }),
);

/** The text of a section, from its heading to the next heading of the same level. */
function section(heading: string): string {
  const start = DOCUMENT.indexOf(`\n${heading}\n`);
  expect(start).toBeGreaterThan(-1);
  const level = heading.slice(0, heading.indexOf(" "));
  const next = DOCUMENT.indexOf(`\n${level} `, start + 1);
  return DOCUMENT.slice(start, next === -1 ? undefined : next);
}

function idsIn(text: string): string[] {
  return [...new Set(text.match(/PERF-\d{2}[a-z]?/g))].sort();
}

describe("the performance document", () => {
  it("has the results between its two markers", () => {
    expect(DOCUMENT.split(RESULTS_START)).toHaveLength(2);
    expect(DOCUMENT.split(RESULTS_END)).toHaveLength(2);
    expect(DOCUMENT.indexOf(RESULTS_START)).toBeLessThan(DOCUMENT.indexOf(RESULTS_END));
  });

  it("reports every row the benchmarks report, in their order, and no other", () => {
    expect(listedIds(RESULTS)).toEqual(BENCHMARKS.flatMap((benchmark) => benchmark.rows));
    expect(rows.size).toBe(listedIds(RESULTS).length);
  });

  it("shows a complete run: the full sizes, with a database, on a machine that is described", () => {
    expect(RESULTS).toMatch(/^Measured on \d{4}-\d{2}-\d{2}\.$/m);
    expect(RESULTS).not.toContain("smoke");
    expect([...rows.values()].filter((row) => row.verdict === "not run")).toEqual([]);
    for (const line of ["Processor", "Memory", "Operating system", "Node.js", "PostgreSQL"]) {
      expect(RESULTS).toMatch(new RegExp(`^\\| ${line} \\| \\S`, "m"));
    }
    expect(RESULTS).toContain("1,000,000 events");
    expect(RESULTS).toContain("100,000 allowed calls");
    expect(RESULTS).toContain("over 100,000 runs");
  });

  it("gives every row with a target a verdict about it, and records the others", () => {
    for (const [id, row] of rows) {
      if (row.target === "—") {
        expect([id, row.verdict]).toEqual([id, "recorded"]);
      } else {
        expect([id, ["met", "**not met**"].includes(row.verdict)]).toEqual([id, true]);
      }
    }
  });

  it("explains every target that was missed, and calls no other target missed", () => {
    const missed = [...rows].filter(([, row]) => row.verdict === "**not met**").map(([id]) => id);
    const explained = [...section("## Targets that were missed").matchAll(/^### .*$/gm)].flatMap(
      (heading) => idsIn(heading[0]),
    );
    expect(explained.sort()).toEqual(missed.sort());
  });

  it("names only measurements that are in the table", () => {
    const known = new Set([...rows.keys(), ...BENCHMARKS.flatMap((benchmark) => benchmark.ids)]);
    expect(idsIn(DOCUMENT).filter((id) => !known.has(id))).toEqual([]);
  });

  it("is linked from the README and named in the changelog", () => {
    expect(read("README.md")).toContain("(docs/performance.md)");
    expect(read("CHANGELOG.md")).toContain("`docs/performance.md`");
  });

  it("names a script that exists", () => {
    const scripts = (JSON.parse(read("package.json")) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts["test:perf"]).toBe("npm run build && node test/perf/run.ts");
    expect(DOCUMENT).toContain("npm run test:perf");
  });
});
