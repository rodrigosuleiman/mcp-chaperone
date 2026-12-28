/** A PostgreSQL schema of its own for each test file that needs a database. */
import { randomBytes } from "node:crypto";

import { Client } from "pg";

/** Names the database the integration tests may use. They create and drop schemas in it. */
export const TEST_DATABASE_ENV = "CHAPERONE_TEST_DATABASE_URL";

/**
 * The test database, or `undefined` when none was named. Under continuous
 * integration a missing database is an error: the tests that need it must
 * never be skipped there.
 */
export function testDatabaseUrl(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const url = env[TEST_DATABASE_ENV];
  if (url !== undefined && url !== "") {
    return url;
  }
  if (env["CI"] !== undefined && env["CI"] !== "" && env["CI"] !== "false") {
    throw new Error(`${TEST_DATABASE_ENV} is not set: the database tests cannot be skipped in CI`);
  }
  return undefined;
}

export interface TestSchema {
  /** Name of the schema. */
  readonly name: string;
  /** Connection URL whose connections work in the schema and carry `applicationName`. */
  readonly url: string;
  /** What the connections made from `url` call themselves. Unique to this schema. */
  readonly applicationName: string;
  /** A connection for the test itself, working in the schema. */
  readonly admin: Client;
  /** How many connections made from `url` are open right now. */
  connections(): Promise<number>;
  /** Drops the schema and closes `admin`. */
  drop(): Promise<void>;
}

/** Creates an empty schema with a random name in the test database. */
export async function createTestSchema(databaseUrl: string): Promise<TestSchema> {
  const name = `test_${randomBytes(8).toString("hex")}`;
  const applicationName = `chaperone-${name}`;
  const url = new URL(databaseUrl);
  url.searchParams.set("options", `-c search_path=${name}`);
  const adminUrl = url.toString();
  url.searchParams.set("application_name", applicationName);
  const admin = new Client({ connectionString: adminUrl });
  await admin.connect();
  // The name is made of hex digits above: nothing in it needs quoting.
  await admin.query(`CREATE SCHEMA ${name}`);
  return {
    name,
    url: url.toString(),
    applicationName,
    admin,
    connections: async () => {
      const result = await admin.query<{ count: string }>(
        "SELECT count(*)::text AS count FROM pg_stat_activity WHERE application_name = $1",
        [applicationName],
      );
      return Number(result.rows[0]?.count);
    },
    drop: async () => {
      await admin.query(`DROP SCHEMA ${name} CASCADE`);
      await admin.end();
    },
  };
}

/** Waits until `condition` holds, asking again every few milliseconds. The test's own timeout bounds it. */
export async function until(condition: () => Promise<boolean>): Promise<void> {
  while (!(await condition())) {
    await new Promise<void>((done) => {
      setTimeout(done, 10);
    });
  }
}
