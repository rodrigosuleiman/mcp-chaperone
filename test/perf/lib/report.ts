/**
 * The results of a benchmark run, and how they are written down.
 *
 * Pure, and only erasable TypeScript syntax: Node.js runs this file as is.
 */

/**
 * - `met` and `not_met`: the measurement has a target and did or did not reach it.
 * - `recorded`: there is no target; the number is written down.
 * - `not_run`: the measurement could not be made in this run, and `result` says why.
 */
export type Verdict = "met" | "not_met" | "recorded" | "not_run";

export const VERDICTS: readonly Verdict[] = ["met", "not_met", "recorded", "not_run"];

const VERDICT_TEXT: Readonly<Record<Verdict, string>> = {
  met: "met",
  not_met: "**not met**",
  recorded: "recorded",
  not_run: "not run",
};

/** One line of the results. */
export interface Measurement {
  /** `PERF-01`, or `PERF-01a` when one measurement is taken in several ways. */
  readonly id: string;
  /** What was measured and on what, with the sizes that were really used. */
  readonly scenario: string;
  /** The number the verdict is about, with its unit. */
  readonly result: string;
  /** The target, or `null` when the number is only recorded. */
  readonly target: string | null;
  readonly verdict: Verdict;
  /** The other numbers of the measurement. */
  readonly detail?: string;
}

/** Where a run was made. */
export interface Machine {
  readonly cpu: string;
  readonly cores: number;
  readonly memoryBytes: number;
  readonly os: string;
  readonly node: string;
  /** Version of the PostgreSQL server, or `null` when the run had no database. */
  readonly postgres: string | null;
}

export interface BenchmarkRun {
  /** The day of the run, as `2026-12-31`. */
  readonly date: string;
  /** `full` for the sizes the targets are about, `smoke` for a run that only proves the benchmarks work. */
  readonly scale: "full" | "smoke";
  readonly machine: Machine;
  readonly measurements: readonly Measurement[];
}

export const RESULTS_START = "<!-- results:start -->";
export const RESULTS_END = "<!-- results:end -->";

const ID = /^PERF-\d{2}[a-z]?$/;

/** A value as the content of one table cell: on one line, and no bar that would end the cell. */
function cell(text: string): string {
  return text.replace(/\s+/g, " ").trim().replaceAll("|", "\\|");
}

function gibibytes(bytes: number): string {
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

/**
 * The results as Markdown: where they were measured, then one table row per
 * measurement, in the order given.
 *
 * @throws TypeError for a measurement whose id or verdict is not one, and for an id used twice
 */
export function renderResults(run: BenchmarkRun): string {
  const seen = new Set<string>();
  for (const measurement of run.measurements) {
    if (!ID.test(measurement.id)) {
      throw new TypeError("a measurement must be named PERF-NN, with at most one letter after it");
    }
    if (seen.has(measurement.id)) {
      throw new TypeError("two measurements have the same id");
    }
    seen.add(measurement.id);
    if (!VERDICTS.includes(measurement.verdict)) {
      throw new TypeError("a measurement has a verdict that is not one");
    }
  }
  const { machine } = run;
  const lines = [
    `Measured on ${cell(run.date)}${run.scale === "smoke" ? " with the sizes of a smoke run, which say nothing about the targets" : ""}.`,
    "",
    "| | |",
    "|---|---|",
    `| Processor | ${cell(machine.cpu)}, ${String(machine.cores)} logical cores |`,
    `| Memory | ${gibibytes(machine.memoryBytes)} |`,
    `| Operating system | ${cell(machine.os)} |`,
    `| Node.js | ${cell(machine.node)} |`,
    `| PostgreSQL | ${machine.postgres === null ? "none: the measurements that need a database were not run" : `${cell(machine.postgres)}, on the same machine, default settings`} |`,
    "",
    "| ID | What was measured | Result | Target | Verdict | Other numbers |",
    "|---|---|---|---|---|---|",
    ...run.measurements.map(
      (measurement) =>
        `| ${measurement.id} | ${cell(measurement.scenario)} | ${cell(measurement.result)} | ${
          measurement.target === null ? "—" : cell(measurement.target)
        } | ${VERDICT_TEXT[measurement.verdict]} | ${cell(measurement.detail ?? "")} |`,
    ),
  ];
  return `${lines.join("\n")}\n`;
}

/**
 * `document` with what stands between its two result markers replaced by
 * `results`. The markers stay, each on a line of its own.
 *
 * @throws Error when the document does not have each marker exactly once, in order
 */
export function replaceResults(document: string, results: string): string {
  const start = document.indexOf(RESULTS_START);
  const end = document.indexOf(RESULTS_END);
  if (
    start === -1 ||
    end === -1 ||
    end < start ||
    document.includes(RESULTS_START, start + 1) ||
    document.includes(RESULTS_END, end + 1)
  ) {
    throw new Error("the document must have one start marker and, after it, one end marker");
  }
  return `${document.slice(0, start)}${RESULTS_START}\n\n${results.trim()}\n\n${document.slice(end)}`;
}

/** The ids of the measurements a rendered table lists, in order. */
export function listedIds(markdown: string): string[] {
  return [...markdown.matchAll(/^\| (PERF-\d{2}[a-z]?) \|/gm)].flatMap((match) =>
    match[1] === undefined ? [] : [match[1]],
  );
}
