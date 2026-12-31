import type { Writable } from "node:stream";

import type { GatewayConfig } from "../config/index.js";
import { latestSchemaVersion, openStore, StoreError } from "../store/index.js";
import type { Store, StoreSelection } from "../store/index.js";
import type { CliDeps } from "./deps.js";
import { EXIT_CONFIG, EXIT_ERROR, EXIT_OK } from "./exit-codes.js";
import { loadConfigOrReport } from "./load.js";

export interface DbDeps extends Pick<CliDeps, "env" | "cwd" | "stdout" | "stderr"> {
  /** Replaces the store that is opened. For tests. */
  readonly openStore?: (selection: StoreSelection) => Store;
}

export const NO_DATABASE_TEXT =
  "chaperone: store.driver is memory: there is no database. " +
  "Set store.driver to postgres and store.url to use one.\n";

export const MIGRATE_HINT = "Run 'chaperone db migrate' to bring it up to date.";

/**
 * Says why a store operation failed, in fixed words: never the connection
 * URL, a statement or anything the database answered, except its five-character
 * error code.
 */
export function reportStoreError(stderr: Writable, error: StoreError): void {
  const about = error.field === undefined ? "" : ` (${error.field})`;
  const state = error.sqlState === undefined ? "" : ` [SQLSTATE ${error.sqlState}]`;
  stderr.write(`chaperone: ${error.message}${about}${state}.\n`);
}

/**
 * Loads the configuration and runs `action` on the database it names, which
 * is closed afterwards. The action is also handed the configuration.
 * Resolves with the exit code: the action's own, 78 when there is no usable
 * configuration or no database in it, and 1 when the database fails, with
 * the reason on stderr.
 */
export async function withDatabase(
  config: string | undefined,
  deps: DbDeps,
  action: (store: Store, config: GatewayConfig) => Promise<number>,
): Promise<number> {
  const loaded: GatewayConfig | undefined = loadConfigOrReport(
    { config, upstreamCommand: undefined },
    deps,
  );
  if (loaded === undefined) {
    return EXIT_CONFIG;
  }
  if (loaded.store.driver === "memory") {
    deps.stderr.write(NO_DATABASE_TEXT);
    return EXIT_CONFIG;
  }
  let store: Store | undefined;
  try {
    store = (deps.openStore ?? openStore)(loaded.store);
    return await action(store, loaded);
  } catch (error) {
    if (!(error instanceof StoreError)) {
      throw error;
    }
    reportStoreError(deps.stderr, error);
    return error.problem === "invalid_url" ? EXIT_CONFIG : EXIT_ERROR;
  } finally {
    await store?.close();
  }
}

function schemaText(current: number, expected: number): string {
  const versions = `chaperone: the database schema is at version ${String(current)} and this version of chaperone works with version ${String(expected)}.`;
  return current < expected ? `${versions} ${MIGRATE_HINT}\n` : `${versions} Upgrade chaperone.\n`;
}

/**
 * Like {@link withDatabase}, for a command that reads or writes what the
 * database holds. Like `run`, such a command works with one schema version
 * only: with any other it exits with 78, says how to migrate, and neither
 * reads nor writes anything.
 */
export function withCurrentDatabase(
  config: string | undefined,
  deps: DbDeps,
  action: (store: Store, config: GatewayConfig) => Promise<number>,
): Promise<number> {
  return withDatabase(config, deps, async (store, loaded) => {
    const current = await store.schemaVersion();
    const expected = latestSchemaVersion();
    if (current !== expected) {
      deps.stderr.write(schemaText(current, expected));
      return EXIT_CONFIG;
    }
    return action(store, loaded);
  });
}

/**
 * `chaperone db migrate`: applies the migrations the database is missing,
 * each in a transaction of its own. Nothing else ever changes the schema.
 * Exit code 0 when the schema is at the version this gateway works with.
 */
export function dbMigrateCommand(config: string | undefined, deps: DbDeps): Promise<number> {
  return withDatabase(config, deps, async (store) => {
    const before = await store.schemaVersion();
    await store.migrate();
    const after = await store.schemaVersion();
    deps.stdout.write(
      after === before
        ? `chaperone: the database schema is at version ${String(after)}: nothing to apply.\n`
        : `chaperone: the database schema went from version ${String(before)} to version ${String(after)}.\n`,
    );
    return EXIT_OK;
  });
}

/**
 * `chaperone db status`: prints the version the database schema is at and the
 * version this gateway works with, and changes nothing. Exit code 0 when they
 * are the same and 1 when they are not.
 */
export function dbStatusCommand(config: string | undefined, deps: DbDeps): Promise<number> {
  return withDatabase(config, deps, async (store) => {
    const current = await store.schemaVersion();
    const expected = latestSchemaVersion();
    deps.stdout.write(
      `schema version: ${String(current)}\nexpected version: ${String(expected)}\n`,
    );
    if (current === expected) {
      deps.stdout.write("status: up to date\n");
      return EXIT_OK;
    }
    deps.stdout.write(
      current < expected
        ? `status: ${String(expected - current)} migration(s) pending. ${MIGRATE_HINT}\n`
        : "status: the database is ahead of this version of chaperone. Upgrade chaperone.\n",
    );
    return EXIT_ERROR;
  });
}
