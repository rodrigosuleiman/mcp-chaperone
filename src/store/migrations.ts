import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { StoreError } from "./types.js";

/** One step of the database schema. Applied once, in order, and never edited afterwards. */
export interface Migration {
  /** 1 for the first, without gaps. */
  readonly version: number;
  /** Lower-case letters, digits and underscores. */
  readonly name: string;
  /** One or more SQL statements, run in a single transaction. */
  readonly sql: string;
}

/** `NNNN_name.sql`. */
const FILE_NAME = /^(\d{4})_([a-z0-9_]{1,100})\.sql$/;
/** More migration files than this is a mistake, not a schema. */
export const MAX_MIGRATIONS = 1000;
/** Largest migration file that is read, in bytes. */
export const MAX_MIGRATION_BYTES = 1_048_576;

/**
 * Checks that migrations are numbered from 1 without gaps or repeats, in
 * order. Throws a {@link StoreError} (`invalid_migrations`) otherwise.
 */
export function checkMigrations(migrations: readonly Migration[]): readonly Migration[] {
  if (migrations.length > MAX_MIGRATIONS) {
    throw new StoreError("invalid_migrations");
  }
  migrations.forEach((migration, index) => {
    if (
      migration.version !== index + 1 ||
      !/^[a-z0-9_]{1,100}$/.test(migration.name) ||
      migration.sql.trim() === "" ||
      migration.sql.includes("\0")
    ) {
      throw new StoreError("invalid_migrations");
    }
  });
  return migrations;
}

/**
 * Reads the migrations of a directory: every file named `NNNN_name.sql`, in
 * order. Throws a {@link StoreError} (`invalid_migrations`) when the
 * directory cannot be read, when a `.sql` file is not named that way, when a
 * file is empty or too large, or when the numbers do not run from 0001
 * without gaps.
 */
export function loadMigrations(directory: string): readonly Migration[] {
  let names: string[];
  try {
    names = readdirSync(directory).filter((name) => name.endsWith(".sql"));
  } catch {
    throw new StoreError("invalid_migrations");
  }
  if (names.length > MAX_MIGRATIONS) {
    throw new StoreError("invalid_migrations");
  }
  const migrations = names.sort().map((file): Migration => {
    const match = FILE_NAME.exec(file);
    if (match === null) {
      throw new StoreError("invalid_migrations");
    }
    let sql: string;
    try {
      const path = join(directory, file);
      if (statSync(path).size > MAX_MIGRATION_BYTES) {
        throw new StoreError("invalid_migrations");
      }
      sql = readFileSync(path, "utf8");
    } catch {
      throw new StoreError("invalid_migrations");
    }
    return { version: Number(match[1]), name: String(match[2]), sql };
  });
  return checkMigrations(migrations);
}

let bundled: readonly Migration[] | undefined;

/** The migrations that ship with this version, read once. */
export function bundledMigrations(): readonly Migration[] {
  bundled ??= loadMigrations(fileURLToPath(new URL("./migrations", import.meta.url)));
  return bundled;
}

/** The schema version this version of the gateway works with. */
export function latestSchemaVersion(): number {
  return bundledMigrations().length;
}
