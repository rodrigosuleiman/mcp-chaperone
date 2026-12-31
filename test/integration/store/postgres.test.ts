/** What only the PostgreSQL driver has: migrations, time limits, the pool, and what the database itself refuses. */
import { randomUUID } from "node:crypto";
import { createServer, connect as connectTcp } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { verifyChain } from "../../../src/audit/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import {
  APPROVALS_CHANNEL,
  bundledMigrations,
  createPostgresStore,
  MAX_POOL_CONNECTIONS,
  StoreError,
} from "../../../src/store/index.js";
import type {
  ApprovalDecision,
  AuditEventInput,
  Migration,
  NewApproval,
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

  describe("approvals in the database", () => {
    const FINGERPRINT = "f".repeat(64);
    /** Long enough that only what is being tested ends a wait. */
    const LONG_MS = 60_000;
    /** A periodic reading that never comes within a test. */
    const NEVER_MS = 3_600_000;
    const at = (seconds: number): Date => new Date(NOW.getTime() + seconds * 1000);
    const signal = new AbortController().signal;
    let store: Store;

    function approval(n: number, extra: Partial<NewApproval> = {}): NewApproval {
      return {
        id: uuid(n),
        createdAt: NOW,
        ttlSeconds: 600,
        actor: "alice",
        upstream: "files",
        tool: "write_file",
        fingerprint: FINGERPRINT,
        argsRedacted: { path: "/tmp/x" },
        ruleId: "writes",
        policyHash: "a".repeat(64),
        ...extra,
      };
    }

    function approve(approver = "bob"): ApprovalDecision {
      return { action: "approve", approver, grantTtlSeconds: 300, forbidSelfApproval: true };
    }

    /** The backends of this schema's stores that are listening for changes of approvals. */
    async function listeners(): Promise<number[]> {
      const found = await schema.admin.query<{ pid: number }>(
        `SELECT pid FROM pg_stat_activity
           WHERE application_name = $1 AND query = $2 AND state = 'idle' ORDER BY pid`,
        [schema.applicationName, `LISTEN ${APPROVALS_CHANNEL}`],
      );
      return found.rows.map((row) => row.pid);
    }

    /**
     * Resolves once every wait begun on `waiter` so far has done its first
     * reading: from then on, such a wait only ends by an announcement, by
     * the periodic reading or by its time limit. `waiter` has a pool of one
     * connection, so what it is asked is answered in the order it was asked.
     */
    async function firstReadingsDone(waiter: Store): Promise<void> {
      // The first readings are all asked for at once, when the listening connection is up.
      await until(async () => {
        const reading = await schema.admin.query(
          `SELECT 1 FROM pg_stat_activity
             WHERE application_name = $1 AND query LIKE '%WHERE id = ANY ($1::uuid[])%'`,
          [schema.applicationName],
        );
        return reading.rows.length > 0;
      });
      await waiter.schemaVersion();
    }

    beforeEach(async () => {
      store = open();
      await store.migrate();
    });

    it("PG-11 of 50 consumers of one grant at once, over several processes' worth of stores, exactly one wins", async () => {
      await store.createApproval(approval(1));
      await store.decideApproval(uuid(1), approve(), at(10));
      const stores = [store, open(), open(), open(), open()];

      const answers = await Promise.all(
        Array.from({ length: 50 }, (_, n) =>
          (stores[n % stores.length] ?? store).consumeGrant(uuid(1), uuid(0x100 + n), at(20)),
        ),
      );

      expect(answers.filter((answer) => answer)).toHaveLength(1);
      expect(await store.getApproval(uuid(1))).toMatchObject({
        status: "consumed",
        consumedAt: at(20),
        consumedByInstance: uuid(0x100 + answers.indexOf(true)),
      });
      expect(await store.findGrant(FINGERPRINT, "alice", at(21))).toBeNull();
    });

    it("AW-12 of 50 identical calls that ask at once over several processes' worth of stores, one creates the approval", async () => {
      const stores = [store, open(), open(), open(), open()];

      const opened = await Promise.all(
        Array.from({ length: 50 }, (_, n) =>
          (stores[n % stores.length] ?? store).openApproval(approval(0x100 + n), 2),
        ),
      );

      expect(opened.filter((one) => one.outcome === "created")).toHaveLength(1);
      expect(opened.filter((one) => one.outcome === "existing")).toHaveLength(49);
      expect(new Set(opened.map((one) => one.approval?.id)).size).toBe(1);
      expect(await store.listApprovals({})).toHaveLength(1);
    });

    it("AW-16 of 50 different calls of one actor that ask at once over several stores, the limit is never passed", async () => {
      const stores = [store, open(), open(), open(), open()];

      const opened = await Promise.all(
        Array.from({ length: 50 }, (_, n) =>
          (stores[n % stores.length] ?? store).openApproval(
            approval(0x100 + n, { fingerprint: `call-${String(n)}` }),
            7,
          ),
        ),
      );

      expect(opened.filter((one) => one.outcome === "created")).toHaveLength(7);
      expect(opened.filter((one) => one.outcome === "limit")).toHaveLength(43);
      expect(await store.countPending("alice", at(1))).toBe(7);
    });

    it("calls of different actors that ask at once do not count against each other", async () => {
      const stores = [store, open(), open()];

      const opened = await Promise.all(
        Array.from({ length: 30 }, (_, n) =>
          (stores[n % stores.length] ?? store).openApproval(
            approval(0x100 + n, {
              actor: `actor-${String(n % 3)}`,
              fingerprint: `call-${String(n)}`,
            }),
            4,
          ),
        ),
      );

      expect(opened.filter((one) => one.outcome === "created")).toHaveLength(12);
      for (const actor of ["actor-0", "actor-1", "actor-2"]) {
        expect(await store.countPending(actor, at(1))).toBe(4);
      }
    });

    it("PG-12 of 20 decisions on one pending approval at once, exactly one wins", async () => {
      await store.createApproval(approval(1));
      const stores = [store, open(), open(), open()];

      const results = await Promise.all(
        Array.from({ length: 20 }, (_, n) =>
          (stores[n % stores.length] ?? store).decideApproval(
            uuid(1),
            n % 2 === 0
              ? approve(`approver-${String(n)}`)
              : { action: "deny", approver: `approver-${String(n)}`, note: `note ${String(n)}` },
            at(5),
          ),
        ),
      );

      const won = results.flatMap((result, n) =>
        result.ok ? [{ n, approval: result.approval }] : [],
      );
      expect(won).toHaveLength(1);
      const winner = won[0];
      const recorded = await store.getApproval(uuid(1));
      expect(recorded).toEqual(winner?.approval);
      // Everything recorded is the winner's: no field of another decision got in.
      const approvedIt = Number(winner?.n) % 2 === 0;
      expect(recorded).toMatchObject({
        status: approvedIt ? "approved" : "denied",
        decidedBy: `approver-${String(winner?.n)}`,
        decidedAt: at(5),
        decisionNote: approvedIt ? null : `note ${String(winner?.n)}`,
        grantExpiresAt: approvedIt ? at(305) : null,
      });
      for (const result of results.filter((other) => !other.ok)) {
        expect(result).toEqual({ ok: false, reason: "conflict", status: recorded?.status });
      }
    });

    it("PG-13 approving and cancelling at the same time: exactly one wins, and what is recorded is the winner's", async () => {
      const other = open();
      const outcomes = new Set<string>();
      for (let round = 0; round < 40; round += 1) {
        await store.createApproval(approval(round));
        // Which one is sent first changes from round to round.
        const steps = [
          (): Promise<unknown> => store.decideApproval(uuid(round), approve(), at(5)),
          (): Promise<unknown> => other.cancelApproval(uuid(round), at(5)),
        ];
        const order = round % 2 === 0 ? [0, 1] : [1, 0];
        const answers: unknown[] = [];
        await Promise.all(
          order.map(async (index) => {
            answers[index] = await (steps[index] as () => Promise<unknown>)();
          }),
        );
        const [decided, cancelled] = answers as [{ ok: boolean }, boolean];

        const recorded = await store.getApproval(uuid(round));
        expect(decided.ok).not.toBe(cancelled);
        if (cancelled) {
          expect(decided).toEqual({ ok: false, reason: "conflict", status: "cancelled" });
          expect(recorded).toMatchObject({
            status: "cancelled",
            decidedBy: null,
            decidedAt: null,
            grantExpiresAt: null,
          });
          expect(await store.findGrant(FINGERPRINT, "alice", at(6))).toBeNull();
        } else {
          expect(decided).toEqual({ ok: true, approval: recorded });
          expect(recorded).toMatchObject({ status: "approved", decidedBy: "bob" });
          expect(await store.consumeGrant(uuid(round), uuid(0xabc), at(6))).toBe(true);
        }
        outcomes.add(String(recorded?.status));
      }
      expect([...outcomes].every((status) => ["approved", "cancelled"].includes(status))).toBe(
        true,
      );
    }, 30_000);

    it("using a grant and recording its expiry at the same time: exactly one wins", async () => {
      const other = open();
      for (let round = 0; round < 20; round += 1) {
        await store.createApproval(approval(round));
        await store.decideApproval(uuid(round), approve(), at(10));
        // The expiry is recorded for a later time than the grant is used at: both are due.
        const [consumed, expired] = await Promise.all([
          store.consumeGrant(uuid(round), uuid(0xabc), at(20)),
          other.expireDue(at(310)),
        ]);
        const recorded = await store.getApproval(uuid(round));
        expect([consumed, expired]).toEqual(consumed ? [true, 0] : [false, 1]);
        expect(recorded).toMatchObject(
          consumed
            ? { status: "consumed", consumedAt: at(20), consumedByInstance: uuid(0xabc) }
            : { status: "expired", consumedAt: null, consumedByInstance: null },
        );
      }
    }, 30_000);

    it("announces every change of an approval with its id, and nothing else", async () => {
      // The channel belongs to the whole database, and other test files, running at the same
      // time in schemas of their own, announce the ids every file numbers from 1. The
      // approvals of this test have ids nobody else has, so that what is heard is its own.
      const ids = new Map<number, string>();
      const id = (n: number): string => {
        const known = ids.get(n) ?? randomUUID();
        ids.set(n, known);
        return known;
      };
      const sentinel = randomUUID();
      const heard: string[] = [];
      schema.admin.on("notification", ({ channel, payload }) => {
        if (
          channel === APPROVALS_CHANNEL &&
          payload !== undefined &&
          (payload === sentinel || [...ids.values()].includes(payload))
        ) {
          heard.push(payload);
        }
      });
      await schema.admin.query(`LISTEN ${APPROVALS_CHANNEL}`);
      const settled = async (): Promise<string[]> => {
        // Notifications arrive in order: once this one is here, every earlier one is.
        await schema.admin.query("SELECT pg_notify($1, $2)", [APPROVALS_CHANNEL, sentinel]);
        await until(() => Promise.resolve(heard.includes(sentinel)));
        // Nothing of this test's own may come after the sentinel either.
        expect(heard.at(-1)).toBe(sentinel);
        return heard.splice(0).slice(0, -1);
      };

      for (const n of [1, 2, 3, 4, 5]) {
        await store.createApproval(approval(n, { id: id(n), ttlSeconds: n === 5 ? 60 : 600 }));
      }
      // Creating announces nothing, and neither does a step that changes nothing.
      await store.consumeGrant(id(1), uuid(0xabc), at(5));
      await store.decideApproval(id(1), approve("alice"), at(5));
      await store.cancelApproval(id(9), at(5));
      await store.expireDue(at(5));
      expect(await settled()).toEqual([]);

      await store.decideApproval(id(1), approve(), at(10));
      await store.decideApproval(id(2), { action: "deny", approver: "bob" }, at(10));
      await store.cancelApproval(id(3), at(10));
      await store.consumeGrant(id(1), uuid(0xabc), at(11));
      expect(await settled()).toEqual([id(1), id(2), id(3), id(1)]);

      // 5 expires at 60; 4 is approved and its grant runs out at 310.
      await store.decideApproval(id(4), approve(), at(10));
      expect(await store.expireDue(at(400))).toBe(2);
      expect((await settled()).sort()).toEqual([id(4), id(4), id(5)].sort());
      await schema.admin.query(`UNLISTEN ${APPROVALS_CHANNEL}`);
    });

    it("PG-14 waitForChange is woken by the notification of a decision made through another store", async () => {
      // The periodic reading never comes: only a notification can end these waits.
      const waiter = open({ approvalPollIntervalMs: NEVER_MS, maxConnections: 1 });
      for (const n of [1, 2, 3, 4]) {
        await store.createApproval(approval(n));
      }
      const waiting = [1, 2, 3, 4].map((n) => waiter.waitForChange(uuid(n), LONG_MS, signal));
      await until(async () => (await listeners()).length === 1);
      // From here on nothing is read unless it is announced.
      await firstReadingsDone(waiter);

      const decider = open();
      await decider.decideApproval(uuid(1), approve(), at(10));
      expect(await waiting[0]).toMatchObject({ id: uuid(1), status: "approved", decidedBy: "bob" });
      await decider.decideApproval(uuid(2), { action: "deny", approver: "bob" }, at(10));
      expect(await waiting[1]).toMatchObject({ id: uuid(2), status: "denied" });
      await decider.cancelApproval(uuid(3), at(10));
      expect(await waiting[2]).toMatchObject({ id: uuid(3), status: "cancelled" });
      await decider.expireDue(at(600));
      expect(await waiting[3]).toMatchObject({ id: uuid(4), status: "expired" });
    });

    it("listens on one connection, however many calls wait, and takes none from the pool while they wait", async () => {
      const waiter = open({ approvalPollIntervalMs: NEVER_MS, maxConnections: 1 });
      for (let n = 0; n < 30; n += 1) {
        await store.createApproval(approval(n));
      }
      const waiting = Array.from({ length: 30 }, (_, n) =>
        waiter.waitForChange(uuid(n), LONG_MS, signal),
      );
      await until(async () => (await listeners()).length === 1);

      // With a pool of one connection, the store still answers while 30 calls wait.
      expect(await waiter.countPending("alice", at(1))).toBe(30);
      expect(await waiter.expireDue(at(600))).toBe(30);
      const ended = await Promise.all(waiting);
      expect(ended.map((found) => found?.status)).toEqual(
        Array.from({ length: 30 }, () => "expired"),
      );
      expect(await listeners()).toHaveLength(1);
    });

    it("PG-15 with the listening connection down, the periodic reading finds the change", async () => {
      // A relay in front of the database that cuts every connection that asks to listen.
      const target = new URL(schema.url);
      const databasePort = Number(target.port === "" ? 5432 : target.port);
      const sockets: Socket[] = [];
      let cut = 0;
      const relay = createServer((client) => {
        const upstream = connectTcp(databasePort, target.hostname);
        sockets.push(client, upstream);
        client.on("data", (chunk) => {
          if (chunk.includes("LISTEN ")) {
            cut += 1;
            client.destroy();
            upstream.destroy();
          } else {
            upstream.write(chunk);
          }
        });
        upstream.on("data", (chunk) => client.write(chunk));
        client.on("error", () => undefined);
        upstream.on("error", () => undefined);
        client.on("close", () => upstream.destroy());
        upstream.on("close", () => client.destroy());
      });
      await new Promise<void>((done) => relay.listen(0, "127.0.0.1", done));
      try {
        const relayed = new URL(schema.url);
        relayed.hostname = "127.0.0.1";
        relayed.port = String((relay.address() as AddressInfo).port);
        const waiter = open({ url: relayed.toString(), approvalPollIntervalMs: 20 });
        await store.createApproval(approval(1));
        await store.createApproval(approval(2));

        const waiting = waiter.waitForChange(uuid(1), LONG_MS, signal);
        const other = waiter.waitForChange(uuid(2), LONG_MS, signal);
        // The store keeps trying to listen, and never can.
        await until(() => Promise.resolve(cut >= 3));
        expect(await listeners()).toEqual([]);

        // Decided through another store: the announcement reaches nobody.
        await store.decideApproval(uuid(1), approve(), at(10));
        expect(await waiting).toMatchObject({ id: uuid(1), status: "approved" });
        // Changed behind the store's back, with no announcement at all.
        await schema.admin.query("UPDATE approvals SET status = 'cancelled' WHERE id = $1", [
          uuid(2),
        ]);
        expect(await other).toMatchObject({ id: uuid(2), status: "cancelled" });
      } finally {
        for (const socket of sockets) {
          socket.destroy();
        }
        await new Promise((done) => relay.close(done));
      }
    }, 30_000);

    it("PG-16 the listening connection is opened again after it was ended, and finds what changed meanwhile", async () => {
      const waiter = open({ approvalPollIntervalMs: NEVER_MS, maxConnections: 1 });
      await store.createApproval(approval(1));
      await store.createApproval(approval(2));
      const waiting = waiter.waitForChange(uuid(1), LONG_MS, signal);
      const other = waiter.waitForChange(uuid(2), LONG_MS, signal);
      await until(async () => (await listeners()).length === 1);
      const [first] = await listeners();
      await firstReadingsDone(waiter);

      // Changed with no announcement, then the listening connection is ended by the server.
      await schema.admin.query("UPDATE approvals SET status = 'cancelled' WHERE id = $1", [
        uuid(2),
      ]);
      await schema.admin.query("SELECT pg_terminate_backend($1)", [first]);
      await until(async () => {
        const now = await listeners();
        return now.length === 1 && now[0] !== first;
      });
      // Reading again is part of coming back: what was missed while it was down is found.
      expect(await other).toMatchObject({ id: uuid(2), status: "cancelled" });

      // The new connection hears what is announced from now on.
      await store.decideApproval(uuid(1), approve(), at(10));
      expect(await waiting).toMatchObject({ id: uuid(1), status: "approved" });
    }, 30_000);

    it("lets only so many calls wait at once, and takes the next when one has ended", async () => {
      const waiter = open({ maxWaiters: 2, approvalPollIntervalMs: NEVER_MS });
      await store.createApproval(approval(1));
      const controller = new AbortController();
      const first = waiter.waitForChange(uuid(1), LONG_MS, controller.signal);
      const second = waiter.waitForChange(uuid(1), LONG_MS, signal);
      expect(await failure(waiter.waitForChange(uuid(1), LONG_MS, signal))).toBe("busy");
      expect(await failure(waiter.waitForChange(uuid(2), LONG_MS, signal))).toBe("busy");
      // A look that waits for nothing is not a wait.
      expect(await waiter.waitForChange(uuid(1), 0, signal)).toBeNull();

      controller.abort();
      expect(await first).toBeNull();
      const third = waiter.waitForChange(uuid(1), LONG_MS, signal);
      await store.cancelApproval(uuid(1), at(10));
      expect(await Promise.all([second, third])).toMatchObject([
        { status: "cancelled" },
        { status: "cancelled" },
      ]);

      expect(() => open({ maxWaiters: 0 })).toThrow(StoreError);
      expect(() => open({ maxWaiters: 1.5 })).toThrow(StoreError);
      expect(() => open({ approvalPollIntervalMs: 0 })).toThrow(StoreError);
      try {
        open({ approvalPollIntervalMs: -1 });
      } catch (error) {
        expect((error as StoreError).field).toBe("approvalPollIntervalMs");
      }
    });

    it("waits out a database that cannot be reached, and reports one that answers with something unreadable", async () => {
      // Nothing listens there: every reading fails, and the wait ends at its time limit.
      const unreachable = open({
        url: "postgres://user:s3cret-pass@127.0.0.1:1/nothing-listens-here",
        connectTimeoutMs: 300,
        approvalPollIntervalMs: 20,
      });
      expect(await unreachable.waitForChange(uuid(1), 200, signal)).toBeNull();
      // A look that does not wait says what went wrong.
      expect(await failure(unreachable.waitForChange(uuid(1), 0, signal))).toBe("unavailable");

      // An approved approval without the end of its grant: no version of the store writes that.
      await store.createApproval(approval(1));
      const waiter = open({ approvalPollIntervalMs: 20 });
      const waiting = failure(waiter.waitForChange(uuid(1), LONG_MS, signal));
      await schema.admin.query("UPDATE approvals SET status = 'approved' WHERE id = $1", [uuid(1)]);
      expect(await waiting).toBe("corrupt");
    }, 30_000);

    it("reports an approval it cannot read as corrupt, and decides nothing about it", async () => {
      const broken: [string, unknown[]][] = [
        ["status = 'approved'", []],
        ["allowed_approvers = ARRAY['bob', NULL]", []],
        ["actor = '[ESCAPED]not json'", []],
        ["reason = '[ESCAPED]123'", []],
        ["allowed_approvers = ARRAY['[ESCAPED]{}']", []],
        ["args_redacted = $2::jsonb", [JSON.stringify({ k: "[ESCAPED]{}" })]],
        ["expires_at = 'infinity'", []],
        ["created_at = '20000-01-01'", []],
      ];
      for (const [index, [change, values]] of broken.entries()) {
        const id = uuid(index + 1);
        await store.createApproval(approval(index + 1, { actor: `actor-${String(index)}` }));
        await schema.admin.query(`UPDATE approvals SET ${change} WHERE id = $1`, [id, ...values]);

        expect(await failure(store.getApproval(id))).toBe("corrupt");
        expect(await failure(store.listApprovals({ limit: 1 }))).toBe("corrupt");
        expect(await failure(store.waitForChange(id, 0, signal))).toMatch(/^(corrupt|resolved)$/);
        // A decision on it is an error, and changes nothing.
        const status = (): Promise<unknown[]> =>
          schema.admin
            .query<Record<string, unknown>>(
              "SELECT status, decided_by FROM approvals WHERE id = $1",
              [id],
            )
            .then((result) => result.rows);
        const before = await status();
        expect(
          await failure(store.decideApproval(id, { action: "deny", approver: "carol" }, at(1))),
        ).toBe("corrupt");
        expect(await status()).toEqual(before);
      }
    });

    it("stores what an approval holds as it is, and what PostgreSQL cannot hold under the marker", async () => {
      await store.createApproval(
        approval(1, {
          actor: "nul \0 inside",
          tool: "plain",
          argsRedacted: { key: "lone \ud800" },
          allowedApprovers: ["bob", "odd \0 name"],
        }),
      );
      const raw = await schema.admin.query(
        "SELECT actor, tool, args_redacted, allowed_approvers, status, created_at, expires_at FROM approvals",
      );
      expect(raw.rows).toEqual([
        {
          actor: '[ESCAPED]"nul \\u0000 inside"',
          tool: "plain",
          args_redacted: { key: '[ESCAPED]"lone \\ud800"' },
          allowed_approvers: ["bob", '[ESCAPED]"odd \\u0000 name"'],
          status: "pending",
          created_at: NOW,
          expires_at: at(600),
        },
      ]);
    });

    it("reads the times of an approval alike, whatever time zone the session is in", async () => {
      const zoned = new URL(schema.url);
      zoned.searchParams.set(
        "options",
        `${String(zoned.searchParams.get("options"))} -c TimeZone=Asia/Kathmandu`,
      );
      const far = open({ url: zoned.toString() });
      await far.createApproval(approval(1));
      await far.decideApproval(uuid(1), approve(), at(10));
      await far.consumeGrant(uuid(1), uuid(0xabc), new Date(at(310).getTime() - 1));
      const expected = {
        createdAt: NOW,
        expiresAt: at(600),
        decidedAt: at(10),
        grantExpiresAt: at(310),
        consumedAt: new Date(at(310).getTime() - 1),
      };
      expect(await far.getApproval(uuid(1))).toMatchObject(expected);
      expect(await store.getApproval(uuid(1))).toMatchObject(expected);
    });

    it("close ends the listening connection too, and what was waiting", async () => {
      const waiter = open({ approvalPollIntervalMs: 20 });
      await store.createApproval(approval(1));
      const waiting = failure(waiter.waitForChange(uuid(1), LONG_MS, signal));
      await until(async () => (await listeners()).length === 1);
      await store.close();

      await waiter.close();
      expect(await waiting).toBe("closed");
      // The server takes a moment to notice that a connection was closed.
      await until(async () => (await schema.connections()) === 0);

      // Closed while the listening connection was still being opened: it is not left behind.
      const hasty = open({ approvalPollIntervalMs: NEVER_MS });
      const pending = failure(hasty.waitForChange(uuid(1), LONG_MS, signal));
      await hasty.close();
      expect(await pending).toBe("closed");
      await until(async () => (await schema.connections()) === 0);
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
          () => store.findGrant("f", "alice", NOW),
          () => store.consumeGrant(uuid(1), uuid(2), NOW),
          () => store.findPending("f", "alice", NOW),
          () => store.countPending("alice", NOW),
          () =>
            store.createApproval({
              id: uuid(1),
              createdAt: NOW,
              ttlSeconds: 60,
              actor: "alice",
              upstream: "files",
              tool: "write_file",
              fingerprint: "f",
              argsRedacted: {},
              ruleId: "writes",
              policyHash: "p",
            }),
          () => store.getApproval(uuid(1)),
          () => store.listApprovals({}),
          () => store.decideApproval(uuid(1), { action: "deny", approver: "bob" }, NOW),
          () => store.cancelApproval(uuid(1), NOW),
          () => store.expireDue(NOW),
          () => store.waitForChange(uuid(1), 0, new AbortController().signal),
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
