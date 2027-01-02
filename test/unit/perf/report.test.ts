import { describe, expect, it } from "vitest";

import type { BenchmarkRun, Measurement } from "../../perf/lib/report.ts";
import {
  listedIds,
  renderResults,
  replaceResults,
  RESULTS_END,
  RESULTS_START,
} from "../../perf/lib/report.ts";

const MACHINE = {
  cpu: "Example CPU @ 3.00GHz",
  cores: 4,
  memoryBytes: 8 * 1024 ** 3,
  os: "Linux 6.1 (x64)",
  node: "v24.0.0",
  postgres: "17.2",
};

function run(measurements: Measurement[], changes: Partial<BenchmarkRun> = {}): BenchmarkRun {
  return { date: "2026-12-31", scale: "full", machine: MACHINE, measurements, ...changes };
}

const MET: Measurement = {
  id: "PERF-03",
  scenario: "A small request",
  result: "150 µs added at p95",
  target: "p95 < 2 ms added",
  verdict: "met",
  detail: "median 120 µs",
};

describe("renderResults", () => {
  it("says when and where the run was made", () => {
    const text = renderResults(run([MET]));
    expect(text.startsWith("Measured on 2026-12-31.\n")).toBe(true);
    expect(text).toContain("| Processor | Example CPU @ 3.00GHz, 4 logical cores |");
    expect(text).toContain("| Memory | 8.0 GiB |");
    expect(text).toContain("| Operating system | Linux 6.1 (x64) |");
    expect(text).toContain("| Node.js | v24.0.0 |");
    expect(text).toContain("| PostgreSQL | 17.2, on the same machine, default settings |");
    expect(text.endsWith("\n")).toBe(true);
    expect(text.endsWith("\n\n")).toBe(false);
  });

  it("writes one row per measurement, in the order given", () => {
    const text = renderResults(
      run([
        MET,
        {
          id: "PERF-01c",
          scenario: "Policy evaluation",
          result: "p95 16 ms",
          target: "p95 < 1 ms",
          verdict: "not_met",
        },
        { id: "PERF-06a", scenario: "Calls", result: "900", target: null, verdict: "recorded" },
        { id: "PERF-05", scenario: "Call", result: "no database", target: "x", verdict: "not_run" },
      ]),
    );
    expect(text).toContain(
      "| PERF-03 | A small request | 150 µs added at p95 | p95 < 2 ms added | met | median 120 µs |\n",
    );
    expect(text).toContain(
      "| PERF-01c | Policy evaluation | p95 16 ms | p95 < 1 ms | **not met** |  |\n",
    );
    expect(text).toContain("| PERF-06a | Calls | 900 | — | recorded |  |\n");
    expect(text).toContain("| PERF-05 | Call | no database | x | not run |  |");
    expect(listedIds(text)).toEqual(["PERF-03", "PERF-01c", "PERF-06a", "PERF-05"]);
  });

  it("never lets a missed target read as anything else", () => {
    const text = renderResults(run([{ ...MET, verdict: "not_met" }]));
    expect(text).toContain("| **not met** |");
    expect(text).not.toContain("| met |");
  });

  it("says that a smoke run says nothing about the targets", () => {
    expect(renderResults(run([MET], { scale: "smoke" }))).toContain(
      "Measured on 2026-12-31 with the sizes of a smoke run, which say nothing about the targets.",
    );
  });

  it("says that the measurements with a database were not run when there was none", () => {
    expect(renderResults(run([MET], { machine: { ...MACHINE, postgres: null } }))).toContain(
      "| PostgreSQL | none: the measurements that need a database were not run |",
    );
  });

  it("keeps every value inside its cell", () => {
    const text = renderResults(
      run([{ ...MET, scenario: "a | b\nc", result: "1 |\r\n 2", detail: "  x\ty  " }]),
    );
    expect(text).toContain("| PERF-03 | a \\| b c | 1 \\| 2 | p95 < 2 ms added | met | x y |");
    const rows = text.split("\n").filter((line) => line.startsWith("| PERF-"));
    expect(rows).toHaveLength(1);
  });

  it("refuses an id that is not one, an id used twice and a verdict that is not one", () => {
    for (const id of ["PERF-3", "perf-03", "PERF-03ab", "ATK-A-01", "PERF-03 |", ""]) {
      expect(() => renderResults(run([{ ...MET, id }]))).toThrow(
        new TypeError("a measurement must be named PERF-NN, with at most one letter after it"),
      );
    }
    expect(() => renderResults(run([MET, MET]))).toThrow(
      new TypeError("two measurements have the same id"),
    );
    expect(() => renderResults(run([{ ...MET, verdict: "passed" as unknown as "met" }]))).toThrow(
      new TypeError("a measurement has a verdict that is not one"),
    );
  });
});

describe("replaceResults", () => {
  const document = `# Title\n\nBefore.\n\n${RESULTS_START}\n\nold results\n\n${RESULTS_END}\n\nAfter.\n`;

  it("replaces what stands between the markers and nothing else", () => {
    expect(replaceResults(document, "new results\n")).toBe(
      `# Title\n\nBefore.\n\n${RESULTS_START}\n\nnew results\n\n${RESULTS_END}\n\nAfter.\n`,
    );
  });

  it("gives the same document when the results are the same", () => {
    const once = replaceResults(document, "new results\n");
    expect(replaceResults(once, "\n\nnew results\n\n\n")).toBe(once);
  });

  it("fills markers that have nothing between them", () => {
    expect(replaceResults(`${RESULTS_START}${RESULTS_END}`, "x")).toBe(
      `${RESULTS_START}\n\nx\n\n${RESULTS_END}`,
    );
  });

  it("refuses a document without its two markers, once each and in order", () => {
    const problem = new Error(
      "the document must have one start marker and, after it, one end marker",
    );
    for (const bad of [
      "no markers",
      `${RESULTS_START} only the start`,
      `only the end ${RESULTS_END}`,
      `${RESULTS_END} backwards ${RESULTS_START}`,
      `${RESULTS_START} a ${RESULTS_START} b ${RESULTS_END}`,
      `${RESULTS_START} a ${RESULTS_END} b ${RESULTS_END}`,
    ]) {
      expect(() => replaceResults(bad, "x")).toThrow(problem);
    }
  });
});

describe("listedIds", () => {
  it("finds the ids of the rows and nothing else", () => {
    expect(
      listedIds("| ID | x |\n|---|---|\n| PERF-01a | y |\ntext PERF-02 text\n| PERF-13 | z |\n"),
    ).toEqual(["PERF-01a", "PERF-13"]);
    expect(listedIds("nothing")).toEqual([]);
  });
});
