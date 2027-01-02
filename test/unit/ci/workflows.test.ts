import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string): string => readFileSync(fileURLToPath(new URL(path, ROOT)), "utf8");

interface Step {
  readonly name?: string;
  readonly uses?: string;
  readonly run?: string;
  readonly with?: Record<string, unknown>;
}

interface Job {
  readonly name?: string;
  readonly "runs-on"?: string;
  readonly "timeout-minutes"?: number;
  readonly "continue-on-error"?: unknown;
  readonly permissions?: unknown;
  readonly steps: readonly Step[];
}

interface Workflow {
  readonly name: string;
  readonly on: Record<string, unknown>;
  readonly permissions?: unknown;
  readonly concurrency?: unknown;
  readonly jobs: Record<string, Job>;
}

const FILES = readdirSync(fileURLToPath(new URL(".github/workflows/", ROOT))).sort();
const TEXTS = new Map(FILES.map((file) => [file, read(`.github/workflows/${file}`)]));
const WORKFLOWS = new Map(
  [...TEXTS].map(([file, text]) => [file, parse(text) as Workflow] as const),
);

const workflow = (file: string): Workflow => {
  const found = WORKFLOWS.get(file);
  if (found === undefined) {
    throw new Error(`no workflow ${file}`);
  }
  return found;
};

/** Every step of every job, with where it is. */
const STEPS = [...WORKFLOWS].flatMap(([file, { jobs }]) =>
  Object.entries(jobs).flatMap(([job, { steps }]) => steps.map((step) => ({ file, job, step }))),
);

const JOBS = [...WORKFLOWS].flatMap(([file, { jobs }]) =>
  Object.entries(jobs).map(([id, job]) => ({ file, id, job })),
);

const SCRIPTS = (JSON.parse(read("package.json")) as { scripts: Record<string, string> }).scripts;

/** The cron expressions of a workflow. */
function schedules(file: string): string[] {
  const schedule = workflow(file).on["schedule"];
  return Array.isArray(schedule) ? schedule.map((entry: { cron: string }) => entry.cron) : [];
}

describe("the workflows", () => {
  it("are the ones this file knows", () => {
    expect(FILES).toEqual([
      "audit.yml",
      "ci.yml",
      "demo.yml",
      "mutation.yml",
      "perf.yml",
      "release.yml",
      "security.yml",
      "windows.yml",
    ]);
  });

  it("run the tests, the attack suite and the demo on every push and pull request", () => {
    for (const file of ["ci.yml", "demo.yml", "security.yml"]) {
      expect(Object.keys(workflow(file).on).sort()).toEqual(["pull_request", "push"]);
    }
  });

  it("audit the dependencies on every push and once a day", () => {
    expect(Object.keys(workflow("audit.yml").on).sort()).toEqual([
      "push",
      "schedule",
      "workflow_dispatch",
    ]);
    expect(schedules("audit.yml")).toHaveLength(1);
    // Minute and hour fixed, every day of the month, every month, every day of the week.
    expect(schedules("audit.yml")[0]).toMatch(/^\d{1,2} \d{1,2} \* \* \*$/);
  });

  it.each(["perf.yml", "mutation.yml", "windows.yml"])(
    "run %s once a week and on demand, never on a push or a pull request",
    (file) => {
      expect(Object.keys(workflow(file).on).sort()).toEqual(["schedule", "workflow_dispatch"]);
      expect(schedules(file)).toHaveLength(1);
      // One fixed day of the week.
      expect(schedules(file)[0]).toMatch(/^\d{1,2} \d{1,2} \* \* [0-6]$/);
    },
  );

  it("never run on an event that gives code from a fork a token that can write", () => {
    for (const [, { on }] of WORKFLOWS) {
      expect(Object.keys(on)).not.toContain("pull_request_target");
      expect(Object.keys(on)).not.toContain("workflow_run");
    }
  });

  it("give the token read access to the contents and nothing else, except to release", () => {
    for (const [, { permissions }] of WORKFLOWS) {
      expect(permissions).toEqual({ contents: "read" });
    }
    const more = JOBS.filter(({ job }) => job.permissions !== undefined);
    expect(more.map(({ file, id, job }) => [`${file}:${id}`, job.permissions])).toEqual([
      ["release.yml:publish", { contents: "read", "id-token": "write" }],
      ["release.yml:github-release", { contents: "write" }],
    ]);
  });

  it("use no secret, except the npm token in the step that publishes", () => {
    for (const [file, text] of TEXTS) {
      expect(text).not.toContain("secrets:");
      expect(text.match(/secrets\s*\.\s*\w+/g) ?? []).toEqual(
        file === "release.yml" ? ["secrets.NPM_TOKEN"] : [],
      );
      expect(text).not.toMatch(/secrets\s*\[|toJSON\s*\(\s*secrets/i);
    }
    const holding = STEPS.filter(({ step }) => JSON.stringify(step).includes("secrets"));
    expect(holding.map(({ file, job, step }) => `${file}:${job}:${step.run ?? ""}`)).toEqual([
      "release.yml:publish:npm publish --provenance --access public",
    ]);
  });

  it("pin every action to a full commit, with the release it is in a comment", () => {
    const lines = [...TEXTS].flatMap(([, text]) =>
      text.split("\n").filter((line) => /^\s*(?:- )?uses:/.test(line)),
    );
    expect(lines.length).toBe(STEPS.filter(({ step }) => step.uses !== undefined).length);
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line).toMatch(/^\s+uses: actions\/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
    }
  });

  it("pin each action to one commit everywhere", () => {
    const commits = new Map<string, Set<string>>();
    for (const { step } of STEPS) {
      if (step.uses !== undefined) {
        const [action = "", commit = ""] = step.uses.split("@");
        commits.set(action, (commits.get(action) ?? new Set()).add(commit));
      }
    }
    expect([...commits.keys()].sort()).toEqual([
      "actions/checkout",
      "actions/setup-node",
      "actions/upload-artifact",
    ]);
    for (const [, used] of commits) {
      expect(used.size).toBe(1);
    }
  });

  it("check the repository out first, without leaving the token in it", () => {
    for (const { file, id, job } of JOBS) {
      if (file === "ci.yml" && id === "ci") {
        continue; // Only reads the result of the other job.
      }
      const first = job.steps[0];
      expect(first?.uses).toMatch(/^actions\/checkout@/);
      expect(first?.with).toEqual({ "persist-credentials": false });
    }
    const checkouts = STEPS.filter(
      ({ step }) => step.uses?.startsWith("actions/checkout@") === true,
    );
    expect(checkouts).toHaveLength(JOBS.length - 1);
  });

  it("give every job a time limit", () => {
    for (const { job } of JOBS) {
      expect(job["timeout-minutes"]).toBeTypeOf("number");
      expect(job["timeout-minutes"]).toBeGreaterThan(0);
      expect(job["timeout-minutes"]).toBeLessThanOrEqual(90);
    }
  });

  it("cancel a run that a newer one of the same branch replaces, but never a release", () => {
    for (const [file, { concurrency }] of WORKFLOWS) {
      expect(concurrency).toMatchObject({ "cancel-in-progress": file !== "release.yml" });
    }
  });

  it("let only the Windows job fail without failing its run", () => {
    const lenient = JOBS.filter(({ job }) => job["continue-on-error"] !== undefined);
    expect(lenient.map(({ file, id }) => `${file}:${id}`)).toEqual(["windows.yml:windows"]);
    expect(lenient[0]?.job["continue-on-error"]).toBe(true);
    expect(lenient[0]?.job["runs-on"]).toBe("windows-latest");
    for (const { file, job } of JOBS) {
      if (file !== "windows.yml" && file !== "ci.yml") {
        expect(job["runs-on"]).toBe("ubuntu-latest");
      }
    }
  });

  it("never let a step fail unnoticed", () => {
    for (const [, text] of TEXTS) {
      expect(text.match(/continue-on-error/g) ?? []).toHaveLength(
        text.includes("windows-latest") ? 1 : 0,
      );
      expect(text).not.toMatch(/\|\|\s*true/);
    }
  });

  it("put nothing of an event into a command", () => {
    for (const { step } of STEPS) {
      expect(step.run ?? "").not.toContain("${{");
    }
  });

  it("only run npm scripts that exist", () => {
    const used = STEPS.flatMap(({ step }) =>
      [...(step.run ?? "").matchAll(/npm (?:run ([a-z0-9:-]+)|(test)\b)/g)].map(
        (match) => match[1] ?? match[2] ?? "",
      ),
    );
    expect(used.length).toBeGreaterThan(10);
    for (const script of used) {
      expect(Object.keys(SCRIPTS)).toContain(script);
    }
  });

  it("install dependencies from the lockfile only", () => {
    for (const { step } of STEPS) {
      expect(step.run ?? "").not.toMatch(/npm (?:install|i|update|exec)\b|npx /);
    }
  });

  it("run the same steps as `npm run check` in the test matrix", () => {
    const runs = workflow("ci.yml").jobs["test"]?.steps.map((step) => step.run) ?? [];
    const check = (SCRIPTS["check"] ?? "").split(" && ");
    expect(check.length).toBeGreaterThan(3);
    expect(runs.filter((run) => run !== undefined && check.includes(run))).toEqual(check);
  });

  it("test on Linux and macOS with two Node.js versions", () => {
    const test = workflow("ci.yml").jobs["test"] as unknown as {
      strategy: { matrix: { os: string[]; node: number[] }; "fail-fast": boolean };
    };
    expect(test.strategy.matrix).toEqual({ os: ["ubuntu-latest", "macos-latest"], node: [24, 26] });
    expect(test.strategy["fail-fast"]).toBe(false);
  });
});

describe("the database of a job", () => {
  const SCRIPT = read("scripts/ci/start-postgres.sh");
  const START = "bash scripts/ci/start-postgres.sh";

  it("is started by one script, for every job that needs one", () => {
    const starting = STEPS.filter(({ step }) => step.run === START).map(({ file }) => file);
    expect(starting).toEqual(["ci.yml", "perf.yml", "release.yml", "security.yml"]);
    for (const [, text] of TEXTS) {
      expect(text).not.toMatch(/initdb|pg_ctl|apt-get|brew /);
    }
  });

  it("is started before the first step that runs tests", () => {
    for (const file of ["ci.yml", "perf.yml", "release.yml", "security.yml"]) {
      for (const job of Object.values(workflow(file).jobs)) {
        const runs = job.steps.map((step) => step.run ?? "");
        const started = runs.indexOf(START);
        const firstTest = runs.findIndex((run) => /npm (?:test|run test)/.test(run));
        if (firstTest !== -1) {
          expect(started).toBeGreaterThan(-1);
          expect(started).toBeLessThan(firstTest);
        }
      }
    }
  });

  it("stops at the first command that fails and listens on the loopback interface only", () => {
    expect(SCRIPT.startsWith("#!/usr/bin/env bash\n")).toBe(true);
    expect(SCRIPT).toContain("\nset -euo pipefail\n");
    expect(SCRIPT).toContain("listen_addresses=127.0.0.1");
    expect(SCRIPT).toContain("unix_socket_directories=''");
    expect(SCRIPT).toContain('--pgdata "$DATA"');
    expect(SCRIPT).toContain('readonly DATA="$RUNNER_TEMP/pgdata"');
  });

  it("hands the tests an address without a password or a host other than this machine", () => {
    const lines = SCRIPT.split("\n").filter((line) =>
      line.includes("CHAPERONE_TEST_DATABASE_URL="),
    );
    expect(lines).toEqual([
      'echo "CHAPERONE_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:$PORT/postgres" >>"$GITHUB_ENV"',
    ]);
  });
});

describe("the dependency audit", () => {
  const runs = (workflow("audit.yml").jobs["audit"]?.steps ?? []).map((step) => step.run);

  it("fails on an advisory of high severity in any dependency", () => {
    expect(runs).toContain("npm audit --audit-level=high");
    expect(runs.join("\n")).not.toMatch(/--omit|--production|--only/);
  });

  it("checks the licenses", () => {
    expect(runs).toContain("npm run audit:licenses");
  });

  it("installs nothing", () => {
    expect(runs.join("\n")).not.toMatch(/npm ci/);
    // The license check must therefore need nothing but Node.js itself.
    const imports = [...read("scripts/check-licenses.ts").matchAll(/from "([^"]+)"/g)].map(
      (m) => m[1],
    );
    expect(imports.length).toBeGreaterThan(0);
    for (const name of imports) {
      expect(name).toMatch(/^node:/);
    }
  });
});

describe("the benchmarks run", () => {
  const steps = workflow("perf.yml").jobs["benchmarks"]?.steps ?? [];

  it("writes the results to a file and publishes it, whatever the run found", () => {
    expect(steps.map((step) => step.run)).toContain(
      "npm run test:perf -- --json perf-results.json",
    );
    const publish = steps.at(-1) as Step & { if?: string };
    expect(publish.uses).toMatch(/^actions\/upload-artifact@/);
    expect(publish.if).toBe("always()");
    expect(publish.with).toMatchObject({ name: "perf-results", path: "perf-results.json" });
  });
});

describe("the mutation tests", () => {
  const CONFIG = JSON.parse(read("stryker.config.json")) as {
    testRunner: string;
    vitest: { configFile: string };
    mutate: string[];
    thresholds: { high: number; low: number; break: number };
    jsonReporter: { fileName: string };
    htmlReporter: { fileName: string };
  };
  const steps = workflow("mutation.yml").jobs["mutation"]?.steps ?? [];

  it("mutate the policy evaluator, the operators, the path resolver and the approval rules", () => {
    expect(CONFIG.mutate).toEqual([
      "src/policy/evaluator.ts",
      "src/policy/operators.ts",
      "src/policy/path.ts",
      "src/approval/state.ts",
    ]);
    for (const file of CONFIG.mutate) {
      expect(read(file).length).toBeGreaterThan(0);
    }
  });

  it("fail below a score of 80", () => {
    expect(CONFIG.thresholds.break).toBe(80);
    expect(CONFIG.thresholds.low).toBeGreaterThanOrEqual(80);
    expect(CONFIG.thresholds.high).toBeGreaterThanOrEqual(CONFIG.thresholds.low);
  });

  it("judge the mutants with tests that need no build and no database", () => {
    expect(CONFIG.testRunner).toBe("vitest");
    expect(CONFIG.vitest.configFile).toBe("vitest.mutation.config.ts");
    const config = read("vitest.mutation.config.ts");
    const included = [...config.matchAll(/"(test\/[^"]+\.test\.ts)"/g)].map((match) => match[1]);
    expect(included).toEqual([
      "test/unit/policy/**/*.test.ts",
      "test/unit/approval/**/*.test.ts",
      "test/property/policy-operators.property.test.ts",
      "test/property/policy-path.property.test.ts",
      "test/property/approval-state.property.test.ts",
    ]);
    expect(config).not.toMatch(/integration|e2e/);
  });

  it("run from the npm script and publish the report, whatever the score", () => {
    expect(SCRIPTS["test:mutation"]).toBe("stryker run");
    expect(steps.map((step) => step.run)).toContain("npm run test:mutation");
    const publish = steps.at(-1) as Step & { if?: string };
    expect(publish.uses).toMatch(/^actions\/upload-artifact@/);
    expect(publish.if).toBe("always()");
    expect(publish.with).toMatchObject({ path: "reports/mutation" });
    expect(CONFIG.jsonReporter.fileName.startsWith("reports/mutation/")).toBe(true);
    expect(CONFIG.htmlReporter.fileName.startsWith("reports/mutation/")).toBe(true);
  });

  it("leave nothing of a run in the repository or in a package", () => {
    const ignored = read(".gitignore").split("\n");
    expect(ignored).toContain("reports/");
    expect(ignored).toContain(".stryker-tmp/");
    const files = (JSON.parse(read("package.json")) as { files: string[] }).files;
    expect(files).toEqual(["dist"]);
  });

  it("pin the seed of the property tests, so that a survivor can be reproduced", () => {
    const job = workflow("mutation.yml").jobs["mutation"] as unknown as {
      env: Record<string, string>;
    };
    const ci = workflow("ci.yml").jobs["test"] as unknown as { env: Record<string, string> };
    expect(job.env["FAST_CHECK_SEED"]).toBe(ci.env["FAST_CHECK_SEED"]);
    expect(job.env["FAST_CHECK_SEED"]).toMatch(/^\d+$/);
  });
});

describe("the demo run", () => {
  const COMPOSE = "docker compose --file examples/demo/docker-compose.yml";
  const steps = (workflow("demo.yml").jobs["demo"]?.steps ?? []) as (Step & { if?: string })[];

  it("plays the demo as its README says, and ends with the script's exit code", () => {
    expect(steps.map((step) => step.run).filter((run) => run !== undefined)).toEqual([
      `${COMPOSE} up --build --exit-code-from demo`,
      `${COMPOSE} logs --no-color`,
      `${COMPOSE} down --volumes`,
    ]);
    expect(read("examples/demo/docker-compose.yml")).toContain("\n  demo:\n");
    // The README's command is the same one, given from the example's directory.
    expect(read("examples/demo/README.md")).toContain(
      "cd examples/demo\ndocker compose up --build\n",
    );
  });

  it("needs nothing on the runner but Docker", () => {
    expect(steps.filter((step) => step.uses !== undefined)).toHaveLength(1);
    expect(steps.map((step) => step.run ?? "").join("\n")).not.toMatch(/npm|node /);
  });

  it("shows the containers' logs when it fails and always stops them", () => {
    expect(steps.map((step) => step.if)).toEqual([undefined, undefined, "failure()", "always()"]);
  });
});

describe("the Windows run", () => {
  it("runs the tests that need no database", () => {
    const runs = (workflow("windows.yml").jobs["windows"]?.steps ?? []).map((step) => step.run);
    expect(runs.filter((run) => run !== undefined)).toEqual([
      "npm ci",
      "npm run typecheck",
      "npm run build",
      "npm test",
    ]);
  });
});

describe("the release", () => {
  const release = workflow("release.yml");
  const runs = (job: string): (string | undefined)[] =>
    (release.jobs[job]?.steps ?? []).map((step) => step.run);
  const CHECK = 'node scripts/release.ts "$GITHUB_REF_NAME"';

  it("starts when a version tag is pushed, and from nothing else", () => {
    expect(release.on).toEqual({ push: { tags: ["v*"] } });
  });

  it("publishes only what was verified, and announces only what was published", () => {
    const needs = Object.entries(release.jobs).map(([id, job]) => [
      id,
      (job as Job & { needs?: string }).needs,
    ]);
    expect(needs).toEqual([
      ["verify", undefined],
      ["publish", "verify"],
      ["github-release", "publish"],
    ]);
    for (const job of Object.values(release.jobs)) {
      expect((job as Job & { if?: string }).if).toBeUndefined();
      for (const step of job.steps) {
        expect((step as Step & { if?: string }).if).toBeUndefined();
      }
    }
  });

  it("checks the tag against the versions and the changelog before anything is installed", () => {
    const verify = runs("verify").filter((run) => run !== undefined);
    expect(verify[0]).toBe(CHECK);
    expect(verify.indexOf("npm ci")).toBe(1);
    expect(read("scripts/release.ts").length).toBeGreaterThan(0);
  });

  it("runs every step of `npm run check` and the attack suite on the tagged commit", () => {
    const verify = runs("verify");
    const check = (SCRIPTS["check"] ?? "").split(" && ");
    expect(verify.filter((run) => run !== undefined && check.includes(run))).toEqual(check);
    const suite = (workflow("security.yml").jobs["attack-suite"]?.steps ?? [])
      .map((step) => step.run)
      .filter((run) => run?.startsWith("npm run test:security") === true);
    expect(suite).toHaveLength(1);
    expect(verify).toContain(suite[0]);
  });

  it("builds the package before it publishes it, with provenance", () => {
    expect(runs("publish").filter((run) => run !== undefined)).toEqual([
      "npm ci",
      "npm run build",
      "npm publish --provenance --access public",
    ]);
    // Nothing builds the package on `npm publish`, and the package holds only what was built.
    expect(
      Object.keys(SCRIPTS).filter((name) => /^(?:pre|post)?(?:pack|publish)/.test(name)),
    ).toEqual([]);
    const setup = release.jobs["publish"]?.steps.find(
      (step) => step.uses?.startsWith("actions/setup-node@") === true,
    );
    expect(setup?.with).toEqual({
      "node-version-file": ".nvmrc",
      "registry-url": "https://registry.npmjs.org",
    });
  });

  it("names the repository the provenance statement will be checked against", () => {
    const manifest = JSON.parse(read("package.json")) as {
      name: string;
      private?: unknown;
      repository: { type: string; url: string };
    };
    expect(manifest.name).toBe("mcp-chaperone");
    expect(manifest.private).toBeUndefined();
    expect(manifest.repository).toEqual({
      type: "git",
      url: "git+https://github.com/rodrigosuleiman/mcp-chaperone.git",
    });
  });

  it("creates the GitHub release from the changelog, in a job that installs and builds nothing", () => {
    expect(runs("github-release").filter((run) => run !== undefined)).toEqual([
      `${CHECK} --notes release-notes.md`,
      'gh release create "$GITHUB_REF_NAME" --verify-tag --title "$GITHUB_REF_NAME" --notes-file release-notes.md',
    ]);
    const create = release.jobs["github-release"]?.steps.at(-1) as Step & {
      env?: Record<string, string>;
    };
    expect(create.env).toEqual({ GH_TOKEN: "${{ github.token }}" });
  });

  it("restores no cache in a job that publishes", () => {
    expect(read(".github/workflows/release.yml")).not.toMatch(/cache/);
  });
});
