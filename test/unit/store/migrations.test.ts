import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import {
  bundledMigrations,
  checkMigrations,
  loadMigrations,
  MAX_MIGRATION_BYTES,
  MAX_MIGRATIONS,
} from "../../../src/store/migrations.js";
import { latestSchemaVersion, StoreError } from "../../../src/store/index.js";
import type { Migration } from "../../../src/store/index.js";

const root = mkdtempSync(join(tmpdir(), "migrations-test-"));
let counter = 0;

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

function directory(files: Record<string, string>): string {
  counter += 1;
  const path = join(root, `case-${String(counter)}`);
  mkdirSync(path);
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(path, name), content);
  }
  return path;
}

function refused(action: () => unknown): boolean {
  try {
    action();
    return false;
  } catch (error) {
    expect(error).toBeInstanceOf(StoreError);
    expect((error as StoreError).problem).toBe("invalid_migrations");
    expect(String(error)).toBe("StoreError: the migration files cannot be used");
    return true;
  }
}

describe("loading migrations", () => {
  it("reads every NNNN_name.sql file of the directory, in order, and ignores other files", () => {
    const path = directory({
      "0002_add_index.sql": "CREATE INDEX i ON t (id);\n",
      "0001_create_table.sql": "CREATE TABLE t (id INTEGER);\n",
      "0003_x9_y.sql": "SELECT 1",
      "README.md": "not a migration",
      "notes.txt": "nor this",
    });
    expect(loadMigrations(path)).toEqual([
      { version: 1, name: "create_table", sql: "CREATE TABLE t (id INTEGER);\n" },
      { version: 2, name: "add_index", sql: "CREATE INDEX i ON t (id);\n" },
      { version: 3, name: "x9_y", sql: "SELECT 1" },
    ]);
  });

  it("reads an empty directory as no migrations", () => {
    expect(loadMigrations(directory({}))).toEqual([]);
  });

  it.each<[string, Record<string, string>]>([
    ["a .sql file not named NNNN_name.sql", { "0001_ok.sql": "SELECT 1", "extra.sql": "SELECT 1" }],
    ["a number of three digits", { "001_short.sql": "SELECT 1" }],
    ["an upper-case name", { "0001_Create.sql": "SELECT 1" }],
    ["a name with a hyphen", { "0001_create-table.sql": "SELECT 1" }],
    ["no name", { "0001_.sql": "SELECT 1" }],
    ["numbers that start at 2", { "0002_second.sql": "SELECT 1" }],
    ["numbers that start at 0", { "0000_zero.sql": "SELECT 1", "0001_one.sql": "SELECT 1" }],
    ["a gap", { "0001_one.sql": "SELECT 1", "0003_three.sql": "SELECT 1" }],
    ["a number used twice", { "0001_one.sql": "SELECT 1", "0001_uno.sql": "SELECT 1" }],
    ["an empty file", { "0001_empty.sql": "" }],
    ["a file of white space", { "0001_blank.sql": " \n\t\n" }],
    ["a NUL character", { "0001_nul.sql": "SELECT '\0'" }],
    ["a file over the size limit", { "0001_huge.sql": "-".repeat(MAX_MIGRATION_BYTES + 1) }],
  ])("refuses %s", (_, files) => {
    expect(refused(() => loadMigrations(directory(files)))).toBe(true);
  });

  it("takes a file of exactly the size limit", () => {
    const sql = `SELECT 1 ${"-".repeat(MAX_MIGRATION_BYTES - 9)}`;
    expect(loadMigrations(directory({ "0001_big.sql": sql }))[0]?.sql).toHaveLength(
      MAX_MIGRATION_BYTES,
    );
  });

  it("refuses a directory that does not exist, one that is a file, and a migration that is a directory", () => {
    expect(refused(() => loadMigrations(join(root, "missing")))).toBe(true);
    const path = directory({ "file.txt": "x" });
    expect(refused(() => loadMigrations(join(path, "file.txt")))).toBe(true);
    mkdirSync(join(path, "0001_dir.sql"));
    expect(refused(() => loadMigrations(path))).toBe(true);
  });

  it("refuses more migrations than it would ever have, in a directory or in a list", () => {
    const files: Record<string, string> = {};
    const list: Migration[] = [];
    for (let n = 1; n <= MAX_MIGRATIONS + 1; n += 1) {
      files[`${String(n).padStart(4, "0")}_m.sql`] = "SELECT 1";
      list.push({ version: n, name: "m", sql: "SELECT 1" });
    }
    expect(refused(() => loadMigrations(directory(files)))).toBe(true);
    expect(refused(() => checkMigrations(list))).toBe(true);
    expect(checkMigrations(list.slice(0, MAX_MIGRATIONS))).toHaveLength(MAX_MIGRATIONS);
  });
});

describe("the migrations that ship with the gateway", () => {
  it("are read once, are numbered from 1 and give the schema version", () => {
    const migrations = bundledMigrations();
    expect(bundledMigrations()).toBe(migrations);
    expect(migrations.map((migration) => migration.version)).toEqual(
      migrations.map((_, index) => index + 1),
    );
    expect(migrations[0]?.name).toBe("initial_schema");
    expect(latestSchemaVersion()).toBe(migrations.length);
    expect(migrations[1]?.name).toBe("audit_events_insert_only");
    expect(latestSchemaVersion()).toBe(2);
  });

  it("create the three tables, and never drop, update or delete anything", () => {
    // The one place those words may appear: the trigger that refuses them.
    const trigger = "BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events";
    const all = bundledMigrations()
      .map((migration) => migration.sql)
      .join("\n");
    expect(all.split(trigger)).toHaveLength(2);
    const sql = all.replace(trigger, "").replace(/^--.*$/gm, "");
    for (const table of ["audit_events", "approvals", "approvers"]) {
      expect(sql).toContain(`CREATE TABLE ${table} (`);
    }
    expect(sql).not.toMatch(/\b(DROP|DELETE|UPDATE|TRUNCATE|GRANT)\b/i);
  });
});
