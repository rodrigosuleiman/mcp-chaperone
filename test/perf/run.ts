/**
 * Runs the benchmarks and writes down what they found.
 *
 *   node test/perf/run.ts [--smoke] [--only PERF-01,PERF-03] [--json <file>] [--update <file>]
 *
 * The build in `dist/` is what is measured: run `npm run build` first, or
 * use `npm run test:perf`. The measurements that need a database use the one
 * named by `CHAPERONE_TEST_DATABASE_URL`, in schemas of their own that they
 * drop, and are reported as not run when there is none.
 *
 * - `--smoke` uses sizes that only prove the benchmarks work.
 * - `--only` runs the measurements named, separated by commas.
 * - `--json` writes the run to a file as JSON.
 * - `--update` replaces the results in a document such as
 *   `docs/performance.md`, between its two markers.
 *
 * The exit code is 0 when every measurement could be made, whatever it
 * found: a target that was missed is a result, not a failure of the run.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { cpus, release, tmpdir, totalmem, type } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { Client } from "pg";

import { testDatabaseUrl } from "../fixtures/postgres.ts";
import type { Benchmark, Sizes } from "./benchmarks.ts";
import { BENCHMARKS, FULL_SIZES, SMOKE_SIZES } from "./benchmarks.ts";
import type { BenchmarkRun, Machine, Measurement } from "./lib/report.ts";
import { renderResults, replaceResults } from "./lib/report.ts";

const BUILD = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));

export interface RunOptions {
  readonly sizes: Sizes;
  readonly scale: "full" | "smoke";
  /** The measurements to make, as `PERF-01`. Default: all of them. */
  readonly only?: readonly string[];
  /** A PostgreSQL database in which schemas may be created. */
  readonly databaseUrl: string | undefined;
  /** The benchmarks to choose from. Default: all of them. */
  readonly benchmarks?: readonly Benchmark[];
  /** Today. */
  readonly now?: Date;
  /** Called when a benchmark starts. */
  readonly onStart?: (benchmark: Benchmark) => void;
}

async function postgresVersion(databaseUrl: string | undefined): Promise<string | null> {
  if (databaseUrl === undefined) {
    return null;
  }
  const client = new Client({ connectionString: databaseUrl });
  await client.connect();
  try {
    const result = await client.query<{ server_version: string }>("SHOW server_version");
    return result.rows[0]?.server_version ?? null;
  } finally {
    await client.end();
  }
}

async function machine(databaseUrl: string | undefined): Promise<Machine> {
  const processors = cpus();
  return {
    cpu: processors[0]?.model.trim() ?? "unknown processor",
    cores: processors.length,
    memoryBytes: totalmem(),
    os: `${type()} ${release()} (${process.arch})`,
    node: process.version,
    postgres: await postgresVersion(databaseUrl),
  };
}

/**
 * Makes the measurements, one benchmark after the other, each in a directory
 * of its own that is removed afterwards.
 *
 * @throws Error when `only` names a measurement that does not exist, when the
 *   gateway is not built, and whatever a benchmark throws
 */
export async function runBenchmarks(options: RunOptions): Promise<BenchmarkRun> {
  const all = options.benchmarks ?? BENCHMARKS;
  const known = new Set(all.flatMap((benchmark) => benchmark.ids));
  for (const id of options.only ?? []) {
    if (!known.has(id)) {
      throw new Error(`there is no measurement called ${id}`);
    }
  }
  if (!existsSync(BUILD)) {
    throw new Error("the gateway is not built: run `npm run build` first");
  }
  const wanted = (id: string): boolean =>
    options.only === undefined || options.only.some((one) => id.startsWith(one));
  const measurements: Measurement[] = [];
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "chaperone-perf-")));
  try {
    for (const [index, benchmark] of all.entries()) {
      if (!benchmark.ids.some(wanted)) {
        continue;
      }
      options.onStart?.(benchmark);
      const found = await benchmark.run({
        sizes: options.sizes,
        directory: join(scratch, String(index)),
        databaseUrl: options.databaseUrl,
      });
      const reported = found.map((measurement) => measurement.id).join(", ");
      if (reported !== benchmark.rows.join(", ")) {
        throw new Error(
          `${benchmark.ids.join(", ")} reported ${reported} instead of ${benchmark.rows.join(", ")}`,
        );
      }
      measurements.push(...found.filter((measurement) => wanted(measurement.id)));
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  return {
    date: (options.now ?? new Date()).toISOString().slice(0, 10),
    scale: options.scale,
    machine: await machine(options.databaseUrl),
    measurements,
  };
}

async function main(args: readonly string[]): Promise<number> {
  const { values } = parseArgs({
    args: [...args],
    options: {
      smoke: { type: "boolean", default: false },
      only: { type: "string" },
      json: { type: "string" },
      update: { type: "string" },
    },
  });
  const run = await runBenchmarks({
    sizes: values.smoke ? SMOKE_SIZES : FULL_SIZES,
    scale: values.smoke ? "smoke" : "full",
    ...(values.only === undefined
      ? {}
      : {
          only: values.only
            .split(",")
            .map((id) => id.trim())
            .filter((id) => id !== ""),
        }),
    databaseUrl: testDatabaseUrl(),
    onStart: (benchmark) => {
      process.stderr.write(`${benchmark.ids.join(", ")}: ${benchmark.title}\n`);
    },
  });
  const results = renderResults(run);
  process.stdout.write(results);
  if (values.json !== undefined) {
    writeFileSync(values.json, `${JSON.stringify(run, null, 2)}\n`);
  }
  if (values.update !== undefined) {
    writeFileSync(values.update, replaceResults(readFileSync(values.update, "utf8"), results));
  }
  return 0;
}

if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      process.stderr.write(
        `${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`,
      );
      process.exitCode = 1;
    },
  );
}
