import { describe, expect, it, vi } from "vitest";

import {
  createMemoryStore,
  createPostgresStore,
  DEFAULT_MEMORY_AUDIT_EVENTS,
  latestSchemaVersion,
  openStore,
  StoreError,
} from "../../../src/store/index.js";
import type { AuditEventInput, AuditEventRecord, Store } from "../../../src/store/index.js";

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function event(n: number): AuditEventInput {
  return { id: uuid(n), ts: new Date(1_800_000_000_000 + n), eventType: "call_decision" };
}

async function collect(events: AsyncIterable<AuditEventRecord>): Promise<AuditEventRecord[]> {
  const all: AuditEventRecord[] = [];
  for await (const record of events) {
    all.push(record);
  }
  return all;
}

async function fill(store: Store, from: number, to: number): Promise<AuditEventRecord[]> {
  const records: AuditEventRecord[] = [];
  for (let n = from; n <= to; n += 1) {
    records.push(await store.appendAudit(event(n)));
  }
  return records;
}

describe("memory store", () => {
  it("numbers events from 1, without gaps", async () => {
    const store = createMemoryStore();
    expect((await fill(store, 1, 5)).map((record) => record.seq)).toEqual([1, 2, 3, 4, 5]);
  });

  it("keeps ten thousand events by default", () => {
    expect(DEFAULT_MEMORY_AUDIT_EVENTS).toBe(10_000);
  });

  it("forgets the oldest events past its limit, and carries the positions and the chain on", async () => {
    const store = createMemoryStore({ maxAuditEvents: 3 });
    const records = await fill(store, 1, 7);

    expect(await store.listAudit({})).toEqual(records.slice(4));
    expect(await collect(store.iterateAudit())).toEqual(records.slice(4));
    expect(await collect(store.iterateAudit(1))).toEqual(records.slice(4));
    expect(await collect(store.iterateAudit(6))).toEqual(records.slice(5));
    expect(await collect(store.iterateAudit(8))).toEqual([]);
    expect(await store.auditHead()).toEqual({ seq: 7, hash: records[6]?.hash });
    expect(records.map((record) => record.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    records.forEach((record, index) => {
      expect(record.prevHash).toBe(index === 0 ? null : records[index - 1]?.hash);
    });
  });

  it("keeps iterating in order while the oldest events are being forgotten", async () => {
    const store = createMemoryStore({ maxAuditEvents: 2 });
    await fill(store, 1, 2);
    const seen: number[] = [];
    for await (const record of store.iterateAudit()) {
      seen.push(record.seq);
      if (seen.length === 1) {
        // The event that would have come next is forgotten: the walk goes on from the oldest kept.
        await fill(store, 3, 5);
      }
    }
    expect(seen).toEqual([1, 4, 5]);
  });

  it("refuses the id of an event it still holds, and takes it again once that event is forgotten", async () => {
    const store = createMemoryStore({ maxAuditEvents: 1 });
    await store.appendAudit(event(1));
    await expect(store.appendAudit(event(1))).rejects.toMatchObject({ problem: "duplicate" });
    await store.appendAudit(event(2));
    await expect(store.appendAudit(event(1))).resolves.toMatchObject({ seq: 3 });
  });

  it("holds one event when asked to, and refuses a limit that is not a count", () => {
    expect(() => createMemoryStore({ maxAuditEvents: 1 })).not.toThrow();
    for (const maxAuditEvents of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => createMemoryStore({ maxAuditEvents })).toThrow(StoreError);
    }
  });

  it("dates and names what it creates with the system clock and random ids by default", async () => {
    const store = createMemoryStore();
    vi.useFakeTimers({ now: new Date("2031-05-06T07:08:09.123Z") });
    try {
      const alice = await store.addApprover("alice", "hash-a");
      const bob = await store.addApprover("bob", "hash-b");
      vi.setSystemTime(new Date("2031-05-06T07:08:10.000Z"));
      await store.disableApprover("bob");

      expect(alice.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
      expect(alice.id).not.toBe(bob.id);
      expect(await store.listApprovers()).toEqual([
        { ...alice, createdAt: new Date("2031-05-06T07:08:09.123Z") },
        {
          ...bob,
          createdAt: new Date("2031-05-06T07:08:09.123Z"),
          disabledAt: new Date("2031-05-06T07:08:10.000Z"),
        },
      ]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not let a caller change what it holds through what it returned or was given", async () => {
    const now = new Date(1_800_000_000_000);
    const store = createMemoryStore({ now: () => now });
    const added = await store.addApprover("alice", "hash");
    added.createdAt.setTime(0);
    now.setTime(5);
    await store.disableApprover("alice");
    const [listed] = await store.listApprovers();
    listed?.disabledAt?.setTime(0);
    listed?.createdAt.setTime(0);

    expect(await store.listApprovers()).toEqual([
      {
        id: added.id,
        name: "alice",
        tokenHash: "hash",
        createdAt: new Date(1_800_000_000_000),
        disabledAt: new Date(5),
      },
    ]);

    const head = await (async () => {
      await store.appendAudit(event(1));
      return store.auditHead();
    })();
    if (head !== null) {
      head.seq = 99;
    }
    expect((await store.auditHead())?.seq).toBe(1);
  });

  it("is always at the schema version this gateway works with, and never does anything synchronously", async () => {
    const store = createMemoryStore();
    expect(await store.schemaVersion()).toBe(latestSchemaVersion());
    let settled = false;
    const appending = store.appendAudit(event(1)).then(() => {
      settled = true;
    });
    expect(settled).toBe(false);
    await appending;
    expect(settled).toBe(true);
  });
});

describe("opening the store of the configuration", () => {
  it("opens a memory store for the memory driver", async () => {
    const store = openStore({ driver: "memory" });
    await store.appendAudit(event(1));
    expect((await store.auditHead())?.seq).toBe(1);
    await store.close();
  });

  it("opens the PostgreSQL store for the postgres driver, without connecting", async () => {
    // Nothing listens there: opening must not need the database.
    const store = openStore({ driver: "postgres", url: "postgres://127.0.0.1:1/x" });
    await expect(store.schemaVersion()).rejects.toMatchObject({ problem: "unavailable" });
    await store.close();
    await expect(store.schemaVersion()).rejects.toMatchObject({ problem: "closed" });
  });

  it("refuses a URL that is not a PostgreSQL URL, in fixed words", () => {
    expect(() => openStore({ driver: "postgres", url: "mysql://user:hunter2@host/db" })).toThrow(
      "store.url is not a PostgreSQL connection URL",
    );
    try {
      createPostgresStore({ url: "https://user:hunter2@host/db" });
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(StoreError);
      expect(JSON.stringify(error) + String(error)).not.toContain("hunter2");
    }
  });
});
