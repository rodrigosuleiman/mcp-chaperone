/** The database commands of the compiled binary, and `run` in front of a real database. */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));

// A test here starts the compiled binary several times, one after the other, and on a slow
// machine each start takes about half a second: the default of five seconds per test leaves
// too little room for that. A guard against a test that never ends, never a measurement.
vi.setConfig({ testTimeout: 60_000 });
const MIGRATIONS = fileURLToPath(new URL("../../../dist/store/migrations", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "db-test-"));

const CONFIG = `version: 1
upstream:
  name: demo
  command: ${JSON.stringify(process.execPath)}
  args: ["-e", "process.stdin.resume()"]
policy:
  path: policy.yaml
  watch: false
actor:
  id: alice
store:
  driver: postgres
  url: \${CHAPERONE_DATABASE_URL}
`;

interface Outcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runBin(args: readonly string[], databaseUrl: string): Outcome {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    // An empty stdin: `run` sees its client go away at once.
    input: "",
    env: {
      ...inherited,
      CHAPERONE_CONFIG: join(scratch, "chaperone.config.yaml"),
      CHAPERONE_DATABASE_URL: databaseUrl,
    },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function logs(stderr: string): Record<string, unknown>[] {
  return stderr
    .split("\n")
    .filter((line) => line.startsWith("{"))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(scratch, "chaperone.config.yaml"), CONFIG);
  writeFileSync(join(scratch, "policy.yaml"), "version: 1\ndefault: deny\nrules: []\n");
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("the build", () => {
  it("ships the SQL migrations next to the compiled store", () => {
    const source = fileURLToPath(new URL("../../../src/store/migrations", import.meta.url));
    expect(readdirSync(MIGRATIONS).sort()).toEqual(readdirSync(source).sort());
    expect(readdirSync(MIGRATIONS)).toContain("0001_initial_schema.sql");
  });
});

describe.skipIf(DATABASE === undefined)("compiled binary with a database", () => {
  let schema: TestSchema;

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
  });

  afterEach(async () => {
    await schema.drop();
  });

  it("CL-11 db status and db migrate work: pending, applied, up to date, nothing left to apply", () => {
    expect(runBin(["db", "status"], schema.url)).toEqual({
      status: 1,
      stdout:
        "schema version: 0\nexpected version: 2\n" +
        "status: 2 migration(s) pending. Run 'chaperone db migrate' to bring it up to date.\n",
      stderr: "",
    });
    expect(runBin(["db", "migrate"], schema.url)).toEqual({
      status: 0,
      stdout: "chaperone: the database schema went from version 0 to version 2.\n",
      stderr: "",
    });
    expect(runBin(["db", "status"], schema.url)).toEqual({
      status: 0,
      stdout: "schema version: 2\nexpected version: 2\nstatus: up to date\n",
      stderr: "",
    });
    expect(runBin(["db", "migrate"], schema.url)).toEqual({
      status: 0,
      stdout: "chaperone: the database schema is at version 2: nothing to apply.\n",
      stderr: "",
    });
  });

  it("CL-11 db migrate leaves the tables of the schema and no connection behind", async () => {
    expect(runBin(["db", "migrate"], schema.url).status).toBe(0);
    const tables = await schema.admin.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name",
      [schema.name],
    );
    expect(tables.rows.map((row) => row.table_name)).toEqual([
      "approvals",
      "approvers",
      "audit_events",
      "schema_migrations",
    ]);
    // The server takes a moment to notice that a connection was closed.
    await until(async () => (await schema.connections()) === 0);
  });

  it("CL-12 run exits 78 on a schema that was not migrated, says to migrate, and migrates nothing itself", async () => {
    const outcome = runBin(["run"], schema.url);

    expect(outcome.status).toBe(78);
    expect(outcome.stdout).toBe("");
    expect(logs(outcome.stderr)).toMatchObject([
      {
        level: "error",
        component: "run",
        schema: 0,
        expected: 2,
        msg: "the database schema is older than this version of chaperone needs: run 'chaperone db migrate'",
      },
    ]);
    const tables = await schema.admin.query(
      "SELECT 1 FROM information_schema.tables WHERE table_schema = $1",
      [schema.name],
    );
    expect(tables.rows).toEqual([]);
  });

  it("CL-12 run starts once the schema is migrated, and leaves no connection behind when it ends", async () => {
    expect(runBin(["db", "migrate"], schema.url).status).toBe(0);

    const outcome = runBin(["run"], schema.url);

    expect(outcome.status).toBe(0);
    expect(outcome.stdout).toBe("");
    expect(logs(outcome.stderr).map((record) => record["msg"])).toContain("gateway started");
    // The server takes a moment to notice that a connection was closed.
    await until(async () => (await schema.connections()) === 0);
  });

  it("CL-12 run exits 78 on a schema that is ahead of it", async () => {
    expect(runBin(["db", "migrate"], schema.url).status).toBe(0);
    await schema.admin.query(
      "INSERT INTO schema_migrations (version, name, applied_at) VALUES (3, 'from_the_future', now())",
    );

    const outcome = runBin(["run"], schema.url);
    expect(outcome.status).toBe(78);
    expect(logs(outcome.stderr)).toMatchObject([
      { schema: 3, expected: 2, msg: expect.stringContaining("upgrade chaperone") as unknown },
    ]);
    expect(runBin(["db", "status"], schema.url)).toMatchObject({
      status: 1,
      stdout: expect.stringContaining("ahead of this version") as unknown,
    });
    // Migrating a database that is ahead is refused, and changes nothing.
    expect(runBin(["db", "migrate"], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr: "chaperone: the database schema is not the one this version works with.\n",
    });
  });
});

describe("compiled binary without a database to reach", () => {
  // Nothing listens on port 1.
  const UNREACHABLE = "postgres://gateway:hunter2@127.0.0.1:1/audit";

  it.each(["db status", "db migrate", "run"])(
    "CL-32 %s exits 1 and never prints the connection URL",
    (command) => {
      const args = command.split(" ");
      const outcome = runBin(args, UNREACHABLE);
      expect(outcome.status).toBe(1);
      expect(outcome.stdout).toBe("");
      expect(outcome.stderr).not.toBe("");
      expect(outcome.stderr).not.toMatch(/hunter2|gateway:|127\.0\.0\.1/);
      if (args[0] === "db") {
        expect(outcome.stderr).toBe("chaperone: the database cannot be reached.\n");
      } else {
        expect(logs(outcome.stderr)).toMatchObject([
          { reason: "unavailable", msg: "the database of the store cannot be used" },
        ]);
      }
    },
  );
});
