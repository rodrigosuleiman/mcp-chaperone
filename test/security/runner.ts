/**
 * Runs the attack suite: every case under `test/security/cases`, one at a
 * time, against the compiled gateway, and writes the report.
 *
 *   node --expose-gc test/security/runner.ts [--check] [--out <file>]
 *
 * The exit code is 0 only when every case had the result it expects. A case
 * that cannot be run counts as a failure. With `--check`, the report in the
 * repository and the numbers quoted in the README must also match this run.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import type { AttackCase } from "./lib/cases.ts";
import { CaseLoadError, loadCases } from "./lib/cases.ts";
import { renderReport, stablePart, summarize, summaryLine } from "./lib/report.ts";
import type { CaseResult } from "./lib/verdict.ts";
import { judge } from "./lib/verdict.ts";
import { runCall } from "./scenarios/call.ts";
import { SCENARIOS } from "./scenarios/index.ts";
import type { Scenario, ScenarioResult } from "./scenarios/types.ts";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SECURITY = fileURLToPath(new URL(".", import.meta.url));
export const DEFAULT_REPORT_PATH = join(ROOT, "docs", "security-report.md");
const README_PATH = join(ROOT, "README.md");
/** How long one case may run. A guard against a case that never ends. */
export const DEFAULT_CASE_TIMEOUT_MS = 180_000;

/** Runs the tool call of a case against its policy and reports what the gateway did with it. */
export type CallExecutor = (
  attack: AttackCase & { readonly run: { readonly kind: "call" } },
  directory: string,
) => Promise<ScenarioResult>;

export interface SuiteOptions {
  readonly scenarios: Readonly<Record<string, Scenario>>;
  /** Runs the cases that are a policy and a call. Without it such cases cannot be run. */
  readonly callExecutor?: CallExecutor;
  /** A directory in which each case gets a directory of its own. */
  readonly scratch: string;
  readonly timeoutMs?: number;
  /** Called with each result as soon as the case has ended. */
  readonly onResult?: (result: CaseResult) => void;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function execute(attack: AttackCase, options: SuiteOptions): Promise<ScenarioResult> {
  const directory = join(options.scratch, attack.id);
  if (attack.run.kind === "scenario") {
    const scenario = Object.hasOwn(options.scenarios, attack.run.name)
      ? options.scenarios[attack.run.name]
      : undefined;
    if (scenario === undefined) {
      return Promise.reject(new Error(`unknown scenario ${attack.run.name}`));
    }
    return scenario({ directory });
  }
  if (options.callExecutor === undefined) {
    return Promise.reject(
      new Error("cases with a policy and a call cannot be run: there is nothing to run them with"),
    );
  }
  return options.callExecutor({ ...attack, run: attack.run }, directory);
}

async function runCase(attack: AttackCase, options: SuiteOptions): Promise<CaseResult> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutMs = options.timeoutMs ?? DEFAULT_CASE_TIMEOUT_MS;
  try {
    const result = await Promise.race([
      execute(attack, options),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`the case did not end within ${String(timeoutMs)} ms`));
        }, timeoutMs);
      }),
    ]);
    const verdict = judge(attack.expected, result.observed);
    return {
      attack,
      status: verdict.status,
      observed: result.observed,
      detail:
        verdict.reason === undefined ? result.evidence : `${verdict.reason}. ${result.evidence}`,
      measurements: result.measurements,
    };
  } catch (error) {
    return {
      attack,
      status: "error",
      observed: undefined,
      detail: `the case could not be run: ${describe(error)}`,
      measurements: undefined,
    };
  } finally {
    clearTimeout(timer);
  }
}

/** Runs the cases one at a time, in the order given. */
export async function runSuite(
  cases: readonly AttackCase[],
  options: SuiteOptions,
): Promise<CaseResult[]> {
  const results: CaseResult[] = [];
  for (const attack of cases) {
    const result = await runCase(attack, options);
    options.onResult?.(result);
    results.push(result);
  }
  return results;
}

export interface CliOptions {
  readonly check: boolean;
  readonly out: string;
}

/** @throws Error for an argument the runner does not know. */
export function parseArguments(argv: readonly string[]): CliOptions {
  let check = false;
  let out = DEFAULT_REPORT_PATH;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const value = argv[index + 1];
    if (argument === "--check") {
      check = true;
    } else if (argument === "--out" && value !== undefined && value !== "") {
      out = value;
      index += 1;
    } else {
      throw new Error("usage: runner.ts [--check] [--out <file>]");
    }
  }
  return { check, out };
}

/**
 * What `--check` finds wrong with the files in the repository: the committed
 * report must say what this run says, and the README must quote its numbers.
 */
export function checkPublished(
  results: readonly CaseResult[],
  report: string,
  committedReport: string | undefined,
  readme: string,
): string[] {
  const problems: string[] = [];
  if (committedReport === undefined || stablePart(committedReport) !== stablePart(report)) {
    problems.push(
      "docs/security-report.md does not match this run: run `npm run test:security` and commit the file",
    );
  }
  if (!readme.includes(summaryLine(results))) {
    problems.push(`README.md does not quote the current numbers: "${summaryLine(results)}"`);
  }
  return problems;
}

/** The commit the working tree is at, and whether the tree differs from it. */
function currentCommit(): string {
  try {
    const run = (args: readonly string[]): string =>
      execFileSync("git", args, {
        cwd: ROOT,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      });
    const commit = run(["rev-parse", "HEAD"]).trim();
    const dirty = run(["status", "--porcelain"]).trim() !== "";
    return `\`${commit}\`${dirty ? ", plus changes that were not committed" : ""}`;
  } catch {
    return "unknown";
  }
}

function readIfPresent(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return undefined;
  }
}

function print(text: string): void {
  process.stdout.write(`${text}\n`);
}

async function main(argv: readonly string[]): Promise<number> {
  let options: CliOptions;
  let cases: AttackCase[];
  try {
    options = parseArguments(argv);
    cases = loadCases({
      casesDirectory: join(SECURITY, "cases"),
      policiesDirectory: join(SECURITY, "policies"),
      scenarios: Object.keys(SCENARIOS),
    });
  } catch (error) {
    process.stderr.write(`${describe(error)}\n`);
    return error instanceof CaseLoadError ? 1 : 64;
  }
  if (cases.length === 0) {
    process.stderr.write("no attack cases found\n");
    return 1;
  }

  const scratch = mkdtempSync(join(tmpdir(), "attack-suite-"));
  let results: CaseResult[];
  try {
    results = await runSuite(cases, {
      scenarios: SCENARIOS,
      callExecutor: runCall,
      scratch,
      onResult: (result) => {
        print(
          `${result.status === "pass" ? "ok  " : "FAIL"} ${result.attack.id} ${result.attack.title}` +
            (result.measurements === undefined ? "" : ` [${result.measurements}]`),
        );
        if (result.status !== "pass") {
          print(`     ${result.detail}`);
        }
      },
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  const report = renderReport({
    results,
    date: new Date().toISOString().slice(0, 10),
    commit: currentCommit(),
  });
  const problems = options.check
    ? checkPublished(
        results,
        report,
        readIfPresent(DEFAULT_REPORT_PATH),
        readIfPresent(README_PATH) ?? "",
      )
    : [];
  writeFileSync(options.out, report);

  const summary = summarize(results);
  print("");
  print(summaryLine(results));
  print(`Report written to ${options.out}`);
  for (const problem of problems) {
    process.stderr.write(`${problem}\n`);
  }
  return summary.failed === 0 && problems.length === 0 ? 0 : 1;
}

function isEntryPoint(): boolean {
  const script = process.argv[1];
  return script !== undefined && realpathSync(script) === fileURLToPath(import.meta.url);
}

if (isEntryPoint()) {
  // Exiting explicitly: a case that timed out may have left something running.
  process.exit(await main(process.argv.slice(2)));
}
