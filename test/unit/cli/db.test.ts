import { afterAll, describe, expect, it } from "vitest";

import { MIGRATE_HINT, NO_DATABASE_TEXT } from "../../../src/cli/db.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { main, USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import { createMemoryStore, latestSchemaVersion, StoreError } from "../../../src/store/index.js";
import type { Store, StoreProblem, StoreSelection } from "../../../src/store/index.js";
import { CONFIG_TEXT, fakeProcess, workspace } from "./support.js";

const files = workspace();

afterAll(() => {
  files.remove();
});

const SECRET_URL = "postgres://gateway:hunter2@db.internal:5432/audit";
const POSTGRES_CONFIG = CONFIG_TEXT.replace(
  "driver: memory",
  `driver: postgres\n  url: ${SECRET_URL}`,
);

interface FakeDatabase {
  readonly open: (selection: StoreSelection) => Store;
  /** What the store was opened with, in order. */
  readonly opened: StoreSelection[];
  /** The version the schema is at. */
  version: number;
  migrations: number;
  closes: number;
}

/** A store whose schema is at `version` and that `migrate()` brings to the latest, or that fails. */
function fakeDatabase(
  version: number,
  failing: { schemaVersion?: StoreError; migrate?: StoreError; open?: Error } = {},
): FakeDatabase {
  const database: FakeDatabase = {
    opened: [],
    version,
    migrations: 0,
    closes: 0,
    open: (selection) => {
      database.opened.push(selection);
      if (failing.open !== undefined) {
        throw failing.open;
      }
      return {
        ...createMemoryStore(),
        schemaVersion: () =>
          failing.schemaVersion === undefined
            ? Promise.resolve(database.version)
            : Promise.reject(failing.schemaVersion),
        migrate: () => {
          database.migrations += 1;
          if (failing.migrate !== undefined) {
            return Promise.reject(failing.migrate);
          }
          database.version = Math.max(database.version, latestSchemaVersion());
          return Promise.resolve();
        },
        close: () => {
          database.closes += 1;
          return Promise.resolve();
        },
      };
    },
  };
  return database;
}

interface Outcome {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(
  argv: readonly string[],
  database: FakeDatabase,
  env: Record<string, string> = {},
): Promise<Outcome> {
  const process = fakeProcess({ env, openStore: database.open });
  const code = await main(argv, process.deps);
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

describe("db migrate", () => {
  it("CL-11 applies what is missing, says from which version to which, and exits 0", async () => {
    const database = fakeDatabase(0);
    const file = files.config(POSTGRES_CONFIG);

    expect(await run(["db", "migrate", "--config", file], database)).toEqual({
      code: 0,
      stdout: "chaperone: the database schema went from version 0 to version 2.\n",
      stderr: "",
    });
    expect(database.opened).toEqual([{ driver: "postgres", url: SECRET_URL }]);
    expect(database.migrations).toBe(1);
    expect(database.closes).toBe(1);
  });

  it("CL-11 says there is nothing to apply when the schema is up to date, and exits 0", async () => {
    const database = fakeDatabase(2);
    const file = files.config(POSTGRES_CONFIG);
    expect(await run(["db", "migrate"], database, { CHAPERONE_CONFIG: file })).toEqual({
      code: 0,
      stdout: "chaperone: the database schema is at version 2: nothing to apply.\n",
      stderr: "",
    });
    expect(database.closes).toBe(1);
  });

  it("does not need the policy file", async () => {
    const database = fakeDatabase(0);
    const file = files.config(POSTGRES_CONFIG, null);
    expect((await run(["db", "migrate", "--config", file], database)).code).toBe(0);
    expect((await run(["db", "status", "--config", file], database)).code).toBe(0);
  });

  it.each<[StoreProblem, { field?: string; sqlState?: string }, string]>([
    ["unavailable", {}, "chaperone: the database cannot be reached.\n"],
    [
      "timeout",
      { sqlState: "57014" },
      "chaperone: the database did not answer in time [SQLSTATE 57014].\n",
    ],
    [
      "migration_failed",
      { field: "initial_schema", sqlState: "42P07" },
      "chaperone: a migration failed and was rolled back (initial_schema) [SQLSTATE 42P07].\n",
    ],
    ["schema", {}, "chaperone: the database schema is not the one this version works with.\n"],
  ])(
    "exits 1 and says why, in fixed words, when migrating fails as %s",
    async (problem, details, text) => {
      const database = fakeDatabase(0, { migrate: new StoreError(problem, details) });
      const file = files.config(POSTGRES_CONFIG);
      expect(await run(["db", "migrate", "--config", file], database)).toEqual({
        code: 1,
        stdout: "",
        stderr: text,
      });
      expect(database.closes).toBe(1);
    },
  );
});

describe("db status", () => {
  it("CL-11 prints both versions and exits 0 when the schema is the one this gateway needs", async () => {
    const database = fakeDatabase(2);
    const file = files.config(POSTGRES_CONFIG);
    expect(await run(["db", "status", "--config", file], database)).toEqual({
      code: 0,
      stdout: "schema version: 2\nexpected version: 2\nstatus: up to date\n",
      stderr: "",
    });
    expect(database.migrations).toBe(0);
    expect(database.closes).toBe(1);
  });

  it("CL-11 exits 1 and says how to migrate when migrations are pending, without applying them", async () => {
    const database = fakeDatabase(0);
    const file = files.config(POSTGRES_CONFIG);
    expect(await run(["db", "status", "--config", file], database)).toEqual({
      code: 1,
      stdout: `schema version: 0\nexpected version: 2\nstatus: 2 migration(s) pending. ${MIGRATE_HINT}\n`,
      stderr: "",
    });
    expect(MIGRATE_HINT).toBe("Run 'chaperone db migrate' to bring it up to date.");
    expect(database.migrations).toBe(0);
    expect(database.version).toBe(0);
  });

  it("exits 1 when the database is ahead of this version", async () => {
    const database = fakeDatabase(7);
    const file = files.config(POSTGRES_CONFIG);
    expect(await run(["db", "status", "--config", file], database)).toEqual({
      code: 1,
      stdout:
        "schema version: 7\nexpected version: 2\n" +
        "status: the database is ahead of this version of chaperone. Upgrade chaperone.\n",
      stderr: "",
    });
  });

  it("exits 1 when the database cannot be reached, and closes the store", async () => {
    const database = fakeDatabase(0, { schemaVersion: new StoreError("unavailable") });
    const file = files.config(POSTGRES_CONFIG);
    expect(await run(["db", "status", "--config", file], database)).toEqual({
      code: 1,
      stdout: "",
      stderr: "chaperone: the database cannot be reached.\n",
    });
    expect(database.closes).toBe(1);
  });
});

describe("db: what both commands share", () => {
  it.each(["migrate", "status"])(
    "CL-32 %s never prints the connection URL, whatever fails",
    async (command) => {
      const file = files.config(POSTGRES_CONFIG);
      for (const failing of [
        { schemaVersion: new StoreError("unavailable") },
        { schemaVersion: new StoreError("failed", { sqlState: "XX000" }) },
        { migrate: new StoreError("migration_failed", { field: "initial_schema" }) },
        {},
      ]) {
        const outcome = await run(["db", command, "--config", file], fakeDatabase(0, failing));
        expect(outcome.stdout + outcome.stderr).not.toMatch(/hunter2|db\.internal|gateway:/);
      }
    },
  );

  it.each(["migrate", "status"])(
    "%s exits 78 for a store.url that is not a PostgreSQL URL, without repeating it",
    async (command) => {
      const file = files.config(
        CONFIG_TEXT.replace("driver: memory", "driver: postgres\n  url: mysql://u:hunter2@h/db"),
      );
      const process = fakeProcess();
      // The real store is opened: it refuses the URL before connecting to anything.
      const code = await main(["db", command, "--config", file], {
        ...process.deps,
        openStore: undefined,
      } as never);
      expect(code).toBe(78);
      expect(process.stdout()).toBe("");
      expect(process.stderr()).toBe("chaperone: store.url is not a PostgreSQL connection URL.\n");
    },
  );

  it.each(["migrate", "status"])(
    "%s exits 78 with the memory store, which has no database, and opens nothing",
    async (command) => {
      const database = fakeDatabase(0);
      const file = files.config();
      expect(await run(["db", command, "--config", file], database)).toEqual({
        code: 78,
        stdout: "",
        stderr: NO_DATABASE_TEXT,
      });
      expect(database.opened).toEqual([]);
    },
  );

  it.each(["migrate", "status"])(
    "%s exits 78 without a configuration file or with an invalid one",
    async (command) => {
      const database = fakeDatabase(0);
      expect(await run(["db", command], database)).toEqual({
        code: 78,
        stdout: "",
        stderr: NO_CONFIG_TEXT,
      });
      const file = files.config(`${POSTGRES_CONFIG}unknown: 1\n`);
      const outcome = await run(["db", command, "--config", file], database);
      expect(outcome.code).toBe(78);
      expect(outcome.stderr).toContain("unknown");
      expect(outcome.stdout).toBe("");
      expect(database.opened).toEqual([]);
    },
  );

  it.each(["migrate", "status"])(
    "%s lets an error that is not the store's through, after closing the store",
    async (command) => {
      const file = files.config(POSTGRES_CONFIG);
      const opening = fakeDatabase(0, { open: new TypeError("not the store's") });
      await expect(run(["db", command, "--config", file], opening)).rejects.toThrow(TypeError);

      const bug = fakeDatabase(0, { schemaVersion: new RangeError("bug") as never });
      await expect(run(["db", command, "--config", file], bug)).rejects.toThrow(RangeError);
      expect(bug.closes).toBe(1);
    },
  );

  it.each([
    ["db alone", ["db"]],
    ["an unknown db command", ["db", "reset"]],
    ["an extra argument", ["db", "migrate", "now"]],
    ["an unknown option", ["db", "status", "--json"]],
    ["an upstream command", ["db", "migrate", "--", "server"]],
  ])("CL-02 rejects %s with exit code 64", async (_label, argv) => {
    expect(await run(argv, fakeDatabase(0))).toEqual({
      code: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });

  it("CL-01 documents both commands in the help text", async () => {
    const database = fakeDatabase(0);
    const top = await run(["--help"], database);
    expect(top.stdout).toContain("db");
    const db = await run(["db", "--help"], database);
    expect(db).toMatchObject({ code: 0, stderr: "" });
    expect(db.stdout).toContain("migrate [options]");
    expect(db.stdout).toContain("status [options]");
    for (const command of ["migrate", "status"]) {
      const help = await run(["db", command, "--help"], database);
      expect(help).toMatchObject({ code: 0, stderr: "" });
      expect(help.stdout).toContain("--config <path>");
    }
    expect(database.opened).toEqual([]);
  });
});
