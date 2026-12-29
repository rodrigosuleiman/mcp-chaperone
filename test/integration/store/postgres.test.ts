/** What only the PostgreSQL driver has: migrations, time limits, the pool, and what the database itself refuses. */
import { createServer, connect as connectTcp } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { verifyChain } from "../../../src/audit/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import {
  bundledMigrations,
  createPostgresStore,
  MAX_POOL_CONNECTIONS,
  StoreError,
} from "../../../src/store/index.js";
import type {
  AuditEventInput,
  Migration,
  PostgresStoreOptions,
  Store,
} from "../../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const NOW = new Date("2026-12-27T12:00:00.000Z");

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function event(n: number, extra: Partial<AuditEventInput> = {}): AuditEventInput {
  return { id: uuid(n), ts: new Date(NOW.getTime() + n), eventType: "call_decision", ...extra };
}

/** `problem`, the field and the SQLSTATE of the error an operation was rejected with. */
async function failure(action: Promise<unknown>): Promise<string> {
  try {
    await action;
    return "resolved";
  } catch (error) {
    if (error instanceof StoreError) {
      return [error.problem, error.field, error.sqlState]
        .filter((part) => part !== undefined)
        .join(" ");
    }
    throw error;
  }
}

async function collect<T>(items: AsyncIterable<T>): Promise<T[]> {
  const all: T[] = [];
  for await (const item of items) {
    all.push(item);
  }
  return all;
}

const TABLE = (name: string): Migration[] => [
  { version: 1, name: "first", sql: `CREATE TABLE ${name}_one (id INTEGER PRIMARY KEY)` },
];

describe.skipIf(DATABASE === undefined)("postgres store", () => {
  let schema: TestSchema;
  const stores: Store[] = [];

  function open(options: Partial<PostgresStoreOptions> = {}): Store {
    const store = createPostgresStore({ url: schema.url, now: () => NOW, ...options });
    stores.push(store);
    return store;
  }

  async function tables(): Promise<string[]> {
    const result = await schema.admin.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name",
      [schema.name],
    );
    return result.rows.map((row) => row.table_name);
  }

  async function applied(): Promise<unknown[]> {
    const result = await schema.admin.query<Record<string, unknown>>(
      "SELECT version, name, applied_at FROM schema_migrations ORDER BY version",
    );
    return result.rows;
  }

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
  });

  afterEach(async () => {
    await Promise.all(stores.splice(0).map((store) => store.close()));
    await schema.drop();
  });

  describe("migrations", () => {
    it("PG-01 migrate on an empty database applies every migration", async () => {
      const store = open();
      expect(await store.schemaVersion()).toBe(0);
      expect(await tables()).toEqual([]);

      await store.migrate();

      expect(await tables()).toEqual([
        "approvals",
        "approvers",
        "audit_events",
        "schema_migrations",
      ]);
      expect(await applied()).toEqual([
        { version: 1, name: "initial_schema", applied_at: NOW },
        { version: 2, name: "audit_events_insert_only", applied_at: NOW },
      ]);
      const triggers = await schema.admin.query<{ tgname: string }>(
        "SELECT tgname FROM pg_trigger WHERE tgrelid = 'audit_events'::regclass AND NOT tgisinternal",
      );
      expect(triggers.rows).toEqual([{ tgname: "audit_events_insert_only" }]);
      const indexes = await schema.admin.query<{ indexname: string }>(
        "SELECT indexname FROM pg_indexes WHERE schemaname = $1 ORDER BY indexname",
        [schema.name],
      );
      expect(indexes.rows.map((row) => row.indexname)).toEqual([
        "approvals_lookup",
        "approvals_pkey",
        "approvals_status",
        "approvers_name_key",
        "approvers_pkey",
        "approvers_token_hash_key",
        "audit_events_actor",
        "audit_events_approval",
        "audit_events_call",
        "audit_events_id_key",
        "audit_events_pkey",
        "audit_events_tool",
        "audit_events_ts",
        "schema_migrations_pkey",
      ]);
    });

    it("dates what it creates with the system clock, and names it with random ids, by default", async () => {
      const store = createPostgresStore({ url: schema.url });
      stores.push(store);
      // Only `Date` is replaced: the timers the driver needs keep running.
      vi.useFakeTimers({ toFake: ["Date"], now: new Date("2031-05-06T07:08:09.123Z") });
      try {
        await store.migrate();
        const approver = await store.addApprover("alice", "hash");
        vi.setSystemTime(new Date("2031-05-06T07:08:10.000Z"));
        await store.disableApprover("alice");

        expect(await applied()).toEqual([
          { version: 1, name: "initial_schema", applied_at: new Date("2031-05-06T07:08:09.123Z") },
          {
            version: 2,
            name: "audit_events_insert_only",
            applied_at: new Date("2031-05-06T07:08:09.123Z"),
          },
        ]);
        expect(await store.listApprovers()).toEqual([
          {
            id: approver.id,
            name: "alice",
            tokenHash: "hash",
            createdAt: new Date("2031-05-06T07:08:09.123Z"),
            disabledAt: new Date("2031-05-06T07:08:10.000Z"),
          },
        ]);
        expect(approver.id).toMatch(
          /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
        );
      } finally {
        vi.useRealTimers();
      }
    });

    it("ships its migrations numbered from 1, without gaps", () => {
      expect(bundledMigrations().map((migration) => [migration.version, migration.name])).toEqual([
        [1, "initial_schema"],
        [2, "audit_events_insert_only"],
      ]);
    });

    it("PG-02 migrate twice applies nothing the second time", async () => {
      let time = NOW.getTime();
      const store = open({ now: () => new Date((time += 1000)) });
      await store.migrate();
      const first = await applied();
      await store.appendAudit(event(1));

      await store.migrate();
      await open().migrate();

      expect(await applied()).toEqual(first);
      expect(await store.schemaVersion()).toBe(2);
      expect(await store.listAudit({})).toHaveLength(1);
    });

    it("PG-03 migrations started at the same time, from several processes' worth of stores, do not conflict", async () => {
      const several = Array.from({ length: 6 }, () => open());
      await Promise.all(several.map((store) => store.migrate()));

      expect(await applied()).toHaveLength(2);
      expect(await Promise.all(several.map((store) => store.schemaVersion()))).toEqual([
        2, 2, 2, 2, 2, 2,
      ]);
    });

    it("PG-04 schemaVersion is the number of the last migration applied", async () => {
      const three: Migration[] = [
        ...TABLE("t"),
        {
          version: 2,
          name: "second",
          sql: "CREATE TABLE t_two (id INTEGER); CREATE INDEX t_two_id ON t_two (id)",
        },
        { version: 3, name: "third", sql: "ALTER TABLE t_two ADD COLUMN note TEXT" },
      ];
      const store = open({ migrations: three.slice(0, 2) });
      expect(await store.schemaVersion()).toBe(0);
      await store.migrate();
      expect(await store.schemaVersion()).toBe(2);

      const newer = open({ migrations: three });
      expect(await newer.schemaVersion()).toBe(2);
      await newer.migrate();
      expect(await newer.schemaVersion()).toBe(3);
      expect(await store.schemaVersion()).toBe(3);
      expect(await applied()).toEqual([
        { version: 1, name: "first", applied_at: NOW },
        { version: 2, name: "second", applied_at: NOW },
        { version: 3, name: "third", applied_at: NOW },
      ]);
    });

    it("PG-05 a migration that fails is rolled back whole and is not recorded, and nothing after it runs", async () => {
      const broken: Migration[] = [
        ...TABLE("t"),
        {
          version: 2,
          name: "breaks",
          sql: "CREATE TABLE t_two (id INTEGER); INSERT INTO t_two VALUES (1); SELECT 1 / 0",
        },
        { version: 3, name: "never", sql: "CREATE TABLE t_three (id INTEGER)" },
      ];
      const store = open({ migrations: broken });

      expect(await failure(store.migrate())).toBe("migration_failed breaks 22012");

      expect(await store.schemaVersion()).toBe(1);
      expect(await tables()).toEqual(["schema_migrations", "t_one"]);
      expect(await applied()).toEqual([{ version: 1, name: "first", applied_at: NOW }]);

      // With the migration corrected, the rest is applied from where it stopped.
      const fixed = open({
        migrations: [
          ...TABLE("t"),
          { version: 2, name: "breaks", sql: "CREATE TABLE t_two (id INTEGER)" },
          { version: 3, name: "never", sql: "CREATE TABLE t_three (id INTEGER)" },
        ],
      });
      await fixed.migrate();
      expect(await fixed.schemaVersion()).toBe(3);
      expect(await tables()).toEqual(["schema_migrations", "t_one", "t_three", "t_two"]);
    });

    it("never repeats the text of a failed migration", async () => {
      const store = open({
        migrations: [{ version: 1, name: "secretive", sql: "SELECT 'hunter2' FROM no_such_table" }],
      });
      const error = await store.migrate().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(StoreError);
      expect(String(error)).toBe("StoreError: a migration failed and was rolled back");
      expect(error).toMatchObject({ field: "secretive", sqlState: "42P01" });
      expect(JSON.stringify(error)).not.toContain("hunter2");
    });

    it("refuses to migrate a database that is ahead of it, or that something else migrated", async () => {
      const two: Migration[] = [
        ...TABLE("t"),
        { version: 2, name: "second", sql: "CREATE TABLE t_two (id INTEGER)" },
      ];
      await open({ migrations: two }).migrate();

      expect(await failure(open({ migrations: two.slice(0, 1) }).migrate())).toBe("schema");
      expect(
        await failure(
          open({
            migrations: [...TABLE("t"), { version: 2, name: "another", sql: "SELECT 1" }],
          }).migrate(),
        ),
      ).toBe("schema");
      expect(await applied()).toHaveLength(2);
    });

    it("refuses migrations that are not numbered from 1 without gaps, before connecting", () => {
      const bad: Migration[][] = [
        [{ version: 2, name: "second", sql: "SELECT 1" }],
        [...TABLE("t"), { version: 3, name: "third", sql: "SELECT 1" }],
        [...TABLE("t"), ...TABLE("t")],
        [{ version: 1, name: "Bad Name", sql: "SELECT 1" }],
        [{ version: 1, name: "empty", sql: "  \n" }],
        [{ version: 1, name: "nul", sql: "SELECT '\0'" }],
        Array.from({ length: 1001 }, (_, index) => ({
          version: index + 1,
          name: "many",
          sql: "SELECT 1",
        })),
      ];
      for (const migrations of bad) {
        expect(() => createPostgresStore({ url: schema.url, migrations })).toThrow(
          "the migration files cannot be used",
        );
      }
    });

    it("says the schema is missing when the database was never migrated, and changes nothing by itself", async () => {
      const store = open();
      expect(await failure(store.appendAudit(event(1)))).toBe("schema 42P01");
      expect(await failure(store.listAudit({}))).toBe("schema 42P01");
      expect(await failure(collect(store.iterateAudit()))).toBe("schema 42P01");
      expect(await failure(store.auditHead())).toBe("schema 42P01");
      expect(await failure(store.addApprover("alice", "hash"))).toBe("schema 42P01");
      expect(await failure(store.listApprovers())).toBe("schema 42P01");
      expect(await store.schemaVersion()).toBe(0);
      expect(await tables()).toEqual([]);
    });
  });

  describe("what the database holds", () => {
    let store: Store;

    beforeEach(async () => {
      store = open();
      await store.migrate();
    });

    it("PG-18 the CHECK constraint refuses a status that is not one of the six", async () => {
      const insert = (status: string): Promise<unknown> =>
        schema.admin.query(
          `INSERT INTO approvals (id, created_at, expires_at, status, actor, upstream, tool,
             fingerprint, args_redacted, rule_id, policy_hash)
           VALUES (gen_random_uuid(), now(), now(), $1, 'alice', 'files', 'write', 'f', '{}', 'r', 'p')`,
          [status],
        );
      for (const status of ["pending", "approved", "denied", "expired", "cancelled", "consumed"]) {
        await insert(status);
      }
      for (const status of ["", "PENDING", "granted", "pending "]) {
        await expect(insert(status)).rejects.toMatchObject({
          code: "23514",
          constraint: "approvals_status_check",
        });
      }
      const count = await schema.admin.query("SELECT count(*)::int AS n FROM approvals");
      expect(count.rows).toEqual([{ n: 6 }]);
    });

    it("refuses, in the database too, an approver name outside a-z, 0-9 and -", async () => {
      await expect(
        schema.admin.query(
          "INSERT INTO approvers (id, name, token_hash, created_at) VALUES (gen_random_uuid(), 'Not Valid', 'h', now())",
        ),
      ).rejects.toMatchObject({ code: "23514", constraint: "approvers_name_check" });
    });

    it("stores a string PostgreSQL cannot hold under a marker, and every other string as it is", async () => {
      await store.appendAudit(
        event(1, {
          tool: "plain 'text' \\ with \"quotes\"",
          actor: "nul\0here",
          clientName: "[ESCAPED]mine",
          argsRedacted: { plain: "C:\\dir", "k\0": ["\ud800"] },
        }),
      );
      const stored = await schema.admin.query(
        "SELECT tool, actor, client_name, args_redacted FROM audit_events",
      );
      expect(stored.rows).toEqual([
        {
          tool: "plain 'text' \\ with \"quotes\"",
          actor: '[ESCAPED]"nul\\u0000here"',
          client_name: '[ESCAPED]"[ESCAPED]mine"',
          args_redacted: { plain: "C:\\dir", '[ESCAPED]"k\\u0000"': ['[ESCAPED]"\\ud800"'] },
        },
      ]);
    });

    it("stores times to the millisecond, whatever time zone the session is in", async () => {
      const ts = new Date("2026-03-08T02:30:00.123Z");
      await store.appendAudit(event(1, { ts }));
      const url = new URL(schema.url);
      url.searchParams.set(
        "options",
        `${String(url.searchParams.get("options"))} -c timezone=America/Sao_Paulo`,
      );
      const elsewhere = open({ url: url.toString() });
      expect((await elsewhere.listAudit({}))[0]?.ts).toEqual(ts);
      expect((await elsewhere.listAudit({ since: ts }))[0]?.ts).toEqual(ts);
      expect(await elsewhere.listAudit({ until: ts })).toEqual([]);
      const raw = await schema.admin.query("SELECT ts FROM audit_events");
      expect(raw.rows).toEqual([{ ts }]);
    });

    it("reports a row it did not write as it is, and one it cannot read as corrupt", async () => {
      const insert = (seq: number | string, columns: Record<string, unknown>): Promise<unknown> => {
        const names = ["seq", "event_type", "hash", ...Object.keys(columns)];
        return schema.admin.query(
          `INSERT INTO audit_events (id, ts, ${names.join(", ")})
           VALUES (gen_random_uuid(), now(), ${names.map((_, index) => `$${String(index + 1)}`).join(", ")})`,
          [seq, "from_the_future", "h", ...Object.values(columns)],
        );
      };
      await insert(1, { decision: "unheard_of", outcome: "odd" });
      const [foreign] = await store.listAudit({});
      expect(foreign).toMatchObject({
        seq: 1,
        eventType: "from_the_future",
        decision: "unheard_of",
        outcome: "odd",
        hash: "h",
      });

      const unreadable: Record<string, unknown>[] = [
        { tool: "[ESCAPED]not json" },
        { actor: "[ESCAPED]123" },
        { args_redacted: JSON.stringify({ k: "[ESCAPED]{}" }) },
        { detail: JSON.stringify({ "[ESCAPED]": 1 }) },
        { detail: `${"[".repeat(258)}"[ESCAPED]\\"x\\""${"]".repeat(258)}` },
      ];
      for (const [index, columns] of unreadable.entries()) {
        await insert(10 + index, columns);
        expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");
        expect(await failure(collect(store.iterateAudit(10 + index)))).toBe("corrupt");
      }
      // A time that has no date, and columns that are no longer what the migrations made them.
      await schema.admin.query(
        "INSERT INTO audit_events (seq, id, ts, event_type, hash) VALUES (40, gen_random_uuid(), '20000-01-01', 'x', 'h')",
      );
      expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");
      await schema.admin.query(
        "INSERT INTO audit_events (seq, id, ts, event_type, hash) VALUES (41, gen_random_uuid(), 'infinity', 'x', 'h')",
      );
      expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");
      await schema.admin.query("ALTER TABLE audit_events ALTER COLUMN hash DROP NOT NULL");
      await insert(42, { prev_hash: "p" });
      // Only the owner of the table can do this: the trigger refuses the update below otherwise.
      await schema.admin.query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_insert_only");
      await schema.admin.query("UPDATE audit_events SET hash = NULL WHERE seq = 42");
      expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");
      expect(await failure(store.auditHead())).toBe("corrupt");
      await schema.admin.query(
        "ALTER TABLE audit_events ALTER COLUMN args_truncated TYPE TEXT USING 'yes'",
      );
      await insert(43, { args_truncated: "yes" });
      expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");

      await insert("9007199254740993", {});
      expect(await failure(store.auditHead())).toBe("corrupt");
      expect(await failure(store.listAudit({ limit: 1 }))).toBe("corrupt");
    });

    it("reports what the database refuses for a reason of its own, with the database's code and nothing of its message", async () => {
      await schema.admin.query(
        "ALTER TABLE audit_events ADD CONSTRAINT no_secrets CHECK (tool <> 'hunter2')",
      );
      const error = await store.appendAudit(event(1, { tool: "hunter2" })).catch((e: unknown) => e);
      expect(error).toMatchObject({ problem: "failed", sqlState: "23514", field: undefined });
      expect(String(error)).toBe("StoreError: the database refused the operation");

      // A uniqueness the gateway does not know by name is still a duplicate.
      await schema.admin.query("CREATE UNIQUE INDEX one_per_tool ON audit_events (tool)");
      await store.appendAudit(event(2, { tool: "read" }));
      expect(await failure(store.appendAudit(event(3, { tool: "read" })))).toBe("duplicate 23505");
      // Nothing of the refused appends was kept, and the trail carries on.
      const next = await store.appendAudit(event(4, { tool: "write" }));
      expect((await store.listAudit({})).map((record) => record.id)).toEqual([uuid(2), uuid(4)]);
      expect(next.prevHash).toBe((await store.listAudit({ tool: "read" }))[0]?.hash);
    });

    it("PG-23 a megabyte of text in an argument is cut by the redactor long before it reaches the database", async () => {
      const created = createRedactor({ maxArgBytes: 8192 });
      if (!created.ok) {
        throw new Error("the redactor could not be created");
      }
      const megabyte = "x".repeat(1_048_576);
      const { value, truncated } = created.redactor.redact({ content: megabyte, path: "/tmp/a" });

      await store.appendAudit(event(1, { argsRedacted: value as never, argsTruncated: truncated }));

      const stored = await schema.admin.query<{ bytes: number; truncated: boolean; text: string }>(
        "SELECT octet_length(args_redacted::text) AS bytes, args_truncated AS truncated, args_redacted::text AS text FROM audit_events",
      );
      expect(stored.rows[0]?.truncated).toBe(true);
      expect(stored.rows[0]?.bytes).toBeLessThanOrEqual(8192);
      expect(stored.rows[0]?.text).toContain("[TRUNCATED 1048576 bytes]");
      expect(stored.rows[0]?.text).not.toContain("xxxx");

      // Handed to the store unredacted, it is refused before anything is sent.
      const before = await schema.connections();
      const closed = open({ url: "postgres://127.0.0.1:1/nothing-listens-here" });
      expect(await failure(closed.appendAudit(event(2, { argsRedacted: { megabyte } })))).toBe(
        "too_large argsRedacted",
      );
      expect(await failure(store.appendAudit(event(2, { argsRedacted: { megabyte } })))).toBe(
        "too_large argsRedacted",
      );
      expect(await schema.connections()).toBe(before);
      expect(await store.listAudit({})).toHaveLength(1);
    });
  });

  describe("the audit trail in the database", () => {
    let store: Store;

    beforeEach(async () => {
      store = open();
      await store.migrate();
      for (let n = 1; n <= 5; n += 1) {
        await store.appendAudit(event(n, { actor: "alice", tool: "query" }));
      }
    });

    /** SQLSTATE and message of what the database answered, or "accepted". */
    async function refusal(sql: string): Promise<string> {
      try {
        await schema.admin.query(sql);
        return "accepted";
      } catch (error) {
        const { code, message } = error as { code?: string; message: string };
        return `${String(code)} ${message}`;
      }
    }

    async function rowsAsText(): Promise<string> {
      const result = await schema.admin.query(
        "SELECT seq, id, actor, tool, prev_hash, hash FROM audit_events ORDER BY seq",
      );
      return JSON.stringify(result.rows);
    }

    const allowChanges = (): Promise<unknown> =>
      schema.admin.query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_insert_only");

    it("PG-06 an UPDATE of audit_events is refused by the trigger, whether or not it matches a row", async () => {
      const before = await rowsAsText();
      for (const sql of [
        "UPDATE audit_events SET actor = 'mallory' WHERE seq = 3",
        "UPDATE audit_events SET actor = 'mallory'",
        "UPDATE audit_events SET hash = hash WHERE false",
        "INSERT INTO audit_events (seq, id, ts, event_type, hash) VALUES (3, gen_random_uuid(), now(), 'x', 'h') ON CONFLICT (seq) DO UPDATE SET actor = 'mallory'",
      ]) {
        expect(await refusal(sql)).toBe("23001 audit_events is insert-only: UPDATE is refused");
      }
      expect(await rowsAsText()).toBe(before);
    });

    it("PG-07 a DELETE from audit_events is refused", async () => {
      const before = await rowsAsText();
      for (const sql of [
        "DELETE FROM audit_events WHERE seq = 5",
        "DELETE FROM audit_events",
        "DELETE FROM audit_events WHERE false",
      ]) {
        expect(await refusal(sql)).toBe("23001 audit_events is insert-only: DELETE is refused");
      }
      expect(await rowsAsText()).toBe(before);
    });

    it("PG-08 a TRUNCATE of audit_events is refused, alone or with other tables", async () => {
      const before = await rowsAsText();
      for (const sql of [
        "TRUNCATE audit_events",
        "TRUNCATE TABLE audit_events RESTART IDENTITY CASCADE",
        "TRUNCATE approvers, audit_events",
      ]) {
        expect(await refusal(sql)).toBe("23001 audit_events is insert-only: TRUNCATE is refused");
      }
      expect(await rowsAsText()).toBe(before);
    });

    it("keeps taking events after a refused change, and the trail stays intact", async () => {
      expect(await refusal("DELETE FROM audit_events")).toMatch(/^23001 /);
      const next = await store.appendAudit(event(6));
      expect(next.seq).toBe(6);
      expect(await verifyChain(store.iterateAudit())).toEqual({
        ok: true,
        events: 6,
        head: { seq: 6, hash: next.hash },
      });
      expect(await store.auditHead()).toEqual({ seq: 6, hash: next.hash });
    });

    it("PG-09 200 appends at once over 4 connections leave one intact chain", async () => {
      const busy = open({ maxConnections: 4 });
      const appended = await Promise.all(
        Array.from({ length: 200 }, (_, n) => busy.appendAudit(event(100 + n, { tool: "echo" }))),
      );

      const records = await collect(store.iterateAudit());
      expect(records).toHaveLength(205);
      const verdict = await verifyChain(records);
      expect(verdict).toEqual({
        ok: true,
        events: 205,
        head: await store.auditHead(),
      });
      // Every event is chained to the one recorded just before it: no event shares a predecessor.
      expect(new Set(records.map((record) => record.prevHash)).size).toBe(205);
      expect(new Set(records.map((record) => record.seq)).size).toBe(205);
      // What each append resolved with is what the trail holds.
      const bySeq = new Map(records.map((record) => [record.seq, record]));
      for (const record of appended) {
        expect(bySeq.get(record.seq)).toEqual(record);
      }
    }, 60_000);

    it("verifies what was read back, whatever the events hold and whatever time zone the reader is in", async () => {
      const awkward = await store.appendAudit(
        event(50, {
          actor: "[ESCAPED]not escaped",
          tool: "nul\0 and a lone surrogate \ud800",
          clientName: "'; DROP TABLE audit_events; --",
          argsRedacted: {
            "key\0": "\udc00",
            "[ESCAPED]": ["[ESCAPED]", 1e21, 1.5, -0, 0.1, 9007199254740991, true, null],
            nested: { b: 2, a: { z: "é🙂", y: "" } },
          },
          argsTruncated: true,
          durationMs: 2_147_483_647,
          resultBytes: 0,
          detail: "a string, not an object",
          ts: new Date("2026-12-27T23:59:59.999Z"),
        }),
      );
      await store.appendAudit(event(51));

      const url = new URL(schema.url);
      url.searchParams.set(
        "options",
        `${String(url.searchParams.get("options"))} -c TimeZone=Pacific/Kiritimati`,
      );
      const elsewhere = open({ url: url.toString() });
      const records = await collect(elsewhere.iterateAudit());
      expect(records[5]).toEqual(awkward);
      expect(await verifyChain(records)).toMatchObject({ ok: true, events: 7 });
    });

    it("finds what the owner of the table changed behind the trigger, and where", async () => {
      const head = await store.auditHead();
      expect(await verifyChain(store.iterateAudit())).toMatchObject({ ok: true, events: 5 });
      await allowChanges();

      // An event changed in place.
      await schema.admin.query("UPDATE audit_events SET actor = 'mallory' WHERE seq = 2");
      expect(await verifyChain(store.iterateAudit())).toEqual({
        ok: false,
        events: 1,
        seq: 2,
        problem: "hash_mismatch",
      });
      await schema.admin.query("UPDATE audit_events SET actor = 'alice' WHERE seq = 2");
      expect((await verifyChain(store.iterateAudit())).ok).toBe(true);

      // A JSON column changed where there was none.
      await schema.admin.query("UPDATE audit_events SET detail = '{}' WHERE seq = 4");
      expect(await verifyChain(store.iterateAudit())).toMatchObject({
        seq: 4,
        problem: "hash_mismatch",
      });
      await schema.admin.query("UPDATE audit_events SET detail = NULL WHERE seq = 4");

      // An event removed from the middle.
      await schema.admin.query("DELETE FROM audit_events WHERE seq = 3");
      expect(await verifyChain(store.iterateAudit())).toEqual({
        ok: false,
        events: 2,
        seq: 4,
        problem: "broken_link",
      });

      // Events removed from the end: only the head noted beforehand tells.
      await schema.admin.query("DELETE FROM audit_events WHERE seq >= 3");
      expect(await verifyChain(store.iterateAudit())).toMatchObject({ ok: true, events: 2 });
      expect(await verifyChain(store.iterateAudit(), { expectHead: head?.hash ?? "" })).toEqual({
        ok: false,
        events: 2,
        seq: 2,
        problem: "head_mismatch",
      });

      // The whole trail removed.
      await schema.admin.query("TRUNCATE audit_events");
      expect(await verifyChain(store.iterateAudit())).toEqual({ ok: true, events: 0, head: null });
      expect(await verifyChain(store.iterateAudit(), { expectHead: head?.hash ?? "" })).toEqual({
        ok: false,
        events: 0,
        seq: null,
        problem: "head_mismatch",
      });
    });

    it("does not call a trail verified when a row cannot be read", async () => {
      await allowChanges();
      await schema.admin.query("UPDATE audit_events SET tool = '[ESCAPED]not json' WHERE seq = 4");
      expect(await failure(verifyChain(store.iterateAudit()))).toBe("corrupt");
    });
  });

  describe("time limits and the pool", () => {
    let blackHole: Server;
    const held: Socket[] = [];

    beforeAll(async () => {
      // Accepts connections and never says anything.
      blackHole = createServer((socket) => {
        held.push(socket);
        socket.on("error", () => undefined);
      });
      await new Promise<void>((done) => blackHole.listen(0, "127.0.0.1", done));
    });

    afterAll(async () => {
      for (const socket of held) {
        socket.destroy();
      }
      await new Promise((done) => blackHole.close(done));
    });

    it("PG-19 with the database unavailable, every operation fails instead of waiting", async () => {
      const silent = `postgres://user:s3cret-pass@127.0.0.1:${String((blackHole.address() as AddressInfo).port)}/db`;
      const targets = [
        "postgres://user:s3cret-pass@127.0.0.1:1/nothing-listens-here",
        silent,
        // The server answers, and refuses: there is no such database.
        schema.url.replace(/\/[^/?]+\?/, "/no_such_database_here?"),
      ];
      for (const url of targets) {
        const store = open({ url, connectTimeoutMs: 300 });
        const operations: (() => Promise<unknown>)[] = [
          () => store.schemaVersion(),
          () => store.migrate(),
          () => store.appendAudit(event(1)),
          () => store.listAudit({}),
          () => collect(store.iterateAudit()),
          () => store.auditHead(),
          () => store.addApprover("alice", "hash"),
          () => store.findApproverByTokenHash("hash"),
          () => store.listApprovers(),
          () => store.disableApprover("alice"),
        ];
        for (const operation of operations) {
          const error = await operation().catch((caught: unknown) => caught);
          expect(error).toBeInstanceOf(StoreError);
          expect((error as StoreError).problem).toBe("unavailable");
          // Fixed words: nothing of the URL, least of all its password.
          expect(String(error)).toBe("StoreError: the database cannot be reached");
          expect(JSON.stringify(error)).not.toContain("s3cret");
        }
      }
    }, 60_000);

    it("PG-20 the pool never holds more connections than its maximum, however many operations are waiting", async () => {
      for (const [maxConnections, expected] of [
        [2, 2],
        [undefined, MAX_POOL_CONNECTIONS],
      ] as const) {
        const store = open(maxConnections === undefined ? {} : { maxConnections });
        await store.migrate();
        let most = 0;
        const state = { running: true };
        const watching = (async () => {
          while (state.running) {
            most = Math.max(most, await schema.connections());
          }
        })();

        const work = Array.from({ length: 150 }, (_, n) =>
          n % 3 === 0 ? store.appendAudit(event(n)) : store.listAudit({}),
        );
        await Promise.all(work);
        state.running = false;
        await watching;

        expect(most).toBeGreaterThanOrEqual(1);
        expect(most).toBeLessThanOrEqual(expected);
        await store.close();
        await until(async () => (await schema.connections()) === 0);
        await schema.admin.query(
          "DROP TABLE audit_events, approvals, approvers, schema_migrations",
        );
        await schema.admin.query("DROP FUNCTION audit_events_refuse_change()");
      }
    }, 60_000);

    it("refuses one operation more than it lets wait, at once, and takes the next when one has ended", async () => {
      const store = open({ maxPendingOperations: 8, maxConnections: 2 });
      await store.migrate();
      await store.appendAudit(event(1));

      // Another session holds the table: whatever is started now has to wait.
      const blocker = await createTestSchema(String(DATABASE));
      try {
        await blocker.admin.query("BEGIN");
        await blocker.admin.query(
          `LOCK TABLE ${schema.name}.audit_events IN ACCESS EXCLUSIVE MODE`,
        );
        const waiting = Array.from({ length: 8 }, () => store.listAudit({}));
        expect(await failure(store.listAudit({}))).toBe("busy");
        expect(await failure(store.appendAudit(event(2)))).toBe("busy");
        expect(await failure(store.migrate())).toBe("busy");
        expect(await failure(collect(store.iterateAudit()))).toBe("busy");
        await blocker.admin.query("ROLLBACK");

        const listed = await Promise.all(waiting);
        expect(listed.map((records) => records.length)).toEqual([1, 1, 1, 1, 1, 1, 1, 1]);
      } finally {
        await blocker.drop();
      }
      expect((await store.appendAudit(event(2))).seq).toBeGreaterThan(1);
    }, 30_000);

    it("refuses a pool of no connections or of more than five, and time limits that are not positive", () => {
      const cases: Partial<PostgresStoreOptions>[] = [
        { maxConnections: 0 },
        { maxConnections: 6 },
        { maxConnections: 1.5 },
        { connectTimeoutMs: 0 },
        { statementTimeoutMs: -1 },
        { migrationTimeoutMs: 2 ** 31 },
        { maxPendingOperations: 0 },
        { maxPendingOperations: 1.5 },
        { statementTimeoutMs: Number.NaN },
      ];
      for (const options of cases) {
        expect(() => createPostgresStore({ url: schema.url, ...options })).toThrow(
          "the store was given a value it cannot record",
        );
      }
    });

    it.each([
      "",
      "not a url",
      "http://localhost/db",
      "mysql://localhost/db",
      "/var/run/postgresql",
      "postgres",
      7,
      undefined,
    ])("refuses %j as a connection URL, without repeating it", (url) => {
      let thrown: unknown;
      try {
        createPostgresStore({ url: url as string });
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(StoreError);
      expect(String(thrown)).toBe("StoreError: store.url is not a PostgreSQL connection URL");
    });

    it("accepts both spellings of the scheme", async () => {
      for (const scheme of ["postgres:", "postgresql:"]) {
        const store = open({ url: schema.url.replace(/^[a-z]+:/, scheme) });
        expect(await store.schemaVersion()).toBe(0);
      }
    });

    it("PG-21 a statement that takes too long is interrupted by the statement time limit", async () => {
      const store = open({ statementTimeoutMs: 200 });
      await store.migrate();
      await store.appendAudit(event(1));

      // Another session holds the table: every statement on it has to wait.
      const blocker = await createTestSchema(String(DATABASE));
      try {
        await blocker.admin.query("BEGIN");
        await blocker.admin.query(
          `LOCK TABLE ${schema.name}.audit_events IN ACCESS EXCLUSIVE MODE`,
        );
        expect(await failure(store.listAudit({}))).toBe("timeout 57014");
        expect(await failure(store.appendAudit(event(2)))).toBe("timeout 57014");
        expect(await failure(store.auditHead())).toBe("timeout 57014");
        await blocker.admin.query("ROLLBACK");
      } finally {
        await blocker.drop();
      }

      // Nothing was left half done, and the store works again.
      expect((await store.listAudit({})).map((record) => record.id)).toEqual([uuid(1)]);
      const next = await store.appendAudit(event(2));
      expect(next.prevHash).toBe((await store.listAudit({}))[0]?.hash);
    }, 30_000);

    it("PG-21 a migration that takes too long is interrupted, rolled back and not recorded", async () => {
      const store = open({
        migrationTimeoutMs: 200,
        migrations: [
          ...TABLE("t"),
          { version: 2, name: "slow", sql: "CREATE TABLE t_two (id INTEGER); SELECT pg_sleep(60)" },
        ],
      });
      expect(await failure(store.migrate())).toBe("timeout slow 57014");
      expect(await store.schemaVersion()).toBe(1);
      expect(await tables()).toEqual(["schema_migrations", "t_one"]);
    }, 30_000);

    it("stops waiting for a database that went silent in the middle of a conversation", async () => {
      // A relay in front of the database that can stop passing anything on.
      const target = new URL(schema.url);
      const databaseHost = target.hostname;
      const databasePort = Number(target.port === "" ? 5432 : target.port);
      let silent = false;
      const sockets: Socket[] = [];
      const relay = createServer((client) => {
        const upstream = connectTcp(databasePort, databaseHost);
        sockets.push(client, upstream);
        client.on("data", (chunk) => {
          if (!silent) {
            upstream.write(chunk);
          }
        });
        upstream.on("data", (chunk) => {
          if (!silent) {
            client.write(chunk);
          }
        });
        client.on("error", () => undefined);
        upstream.on("error", () => undefined);
        client.on("close", () => upstream.destroy());
        upstream.on("close", () => client.destroy());
      });
      await new Promise<void>((done) => relay.listen(0, "127.0.0.1", done));
      try {
        target.hostname = "127.0.0.1";
        target.port = String((relay.address() as AddressInfo).port);
        const store = open({ url: target.toString(), statementTimeoutMs: 100, maxConnections: 1 });
        await store.migrate();
        await store.appendAudit(event(1));

        silent = true;
        expect(await failure(store.appendAudit(event(2)))).toBe("timeout");
        silent = false;

        // The connection that went silent was discarded: the next operation gets a new one.
        expect((await store.listAudit({})).map((record) => record.id)).toEqual([uuid(1)]);
      } finally {
        for (const socket of sockets) {
          socket.destroy();
        }
        await new Promise((done) => relay.close(done));
      }
    }, 30_000);

    it("survives its connections being ended by the server while idle or in use", async () => {
      const store = open();
      await store.migrate();
      await Promise.all(Array.from({ length: 10 }, (_, n) => store.appendAudit(event(n))));
      expect(await schema.connections()).toBeGreaterThan(0);

      const kill = (): Promise<unknown> =>
        schema.admin.query(
          "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1",
          [schema.applicationName],
        );
      await kill();
      await until(async () => (await schema.connections()) === 0);

      // The next operations either fail as unavailable or run on a new connection. None hangs.
      await until(async () => (await failure(store.auditHead())) === "resolved");
      expect((await store.listAudit({})).length).toBe(10);

      // Ended in the middle of a statement: the operation fails, the store carries on.
      const slow = open({
        migrations: [
          ...bundledMigrations(),
          { version: bundledMigrations().length + 1, name: "slow", sql: "SELECT pg_sleep(60)" },
        ],
      });
      const migrating = failure(slow.migrate());
      await until(async () => (await schema.connections()) > 0);
      await until(async () => {
        const active = await schema.admin.query(
          "SELECT 1 FROM pg_stat_activity WHERE application_name = $1 AND query LIKE '%pg_sleep%'",
          [schema.applicationName],
        );
        return active.rows.length > 0;
      });
      await kill();
      expect(await migrating).toMatch(/^unavailable slow/);
      await until(async () => (await failure(store.auditHead())) === "resolved");
    }, 30_000);

    it("PG-22 close releases every connection, after letting what was running finish", async () => {
      const store = open();
      await store.migrate();
      const running = Promise.all(
        Array.from({ length: 30 }, (_, n) => store.appendAudit(event(n))),
      );
      await until(async () => (await schema.connections()) > 0);

      const closed = store.close();
      // Nothing new starts once closing began; what had started is finished first.
      expect(await failure(store.auditHead())).toBe("closed");
      expect(await running).toHaveLength(30);
      await closed;
      await store.close();

      // The server takes a moment to notice that a connection was closed.
      await until(async () => (await schema.connections()) === 0);
      const recorded = await schema.admin.query("SELECT count(*)::int AS n FROM audit_events");
      expect(recorded.rows).toEqual([{ n: 30 }]);
    });
  });
});
