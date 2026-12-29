import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import { afterAll, afterEach, describe, expect, it, vi } from "vitest";

import {
  CHAIN_PROBLEM_TEXT,
  csvCell,
  CSV_COLUMNS,
  DEFAULT_TAIL_EVENTS,
  EMPTY_TRAIL_TEXT,
  EXPECT_HEAD_TEXT,
  EXPORT_FILE_REMOVED_TEXT,
  EXPORT_INCOMPLETE_TEXT,
  FOLLOW_INTERVAL_MS,
  MAX_SHOWN_LENGTH,
  NOT_VERIFIED_TEXT,
  OUT_EXISTS_TEXT,
  OUT_UNWRITABLE_TEXT,
  OUTPUT_CHUNK_LENGTH,
  OUTPUT_FAILED_TEXT,
  parseInstant,
  shown,
  TAIL_COUNT_TEXT,
  TIME_RANGE_TEXT,
  TIME_TEXT,
  UNANCHORED_NOTE,
} from "../../../src/cli/audit.js";
import type { AuditDeps, ExportFile } from "../../../src/cli/audit.js";
import { NO_DATABASE_TEXT } from "../../../src/cli/db.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { main, USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import {
  auditRecordColumns,
  createMemoryStore,
  latestSchemaVersion,
  StoreError,
} from "../../../src/store/index.js";
import type {
  AuditEventInput,
  AuditEventRecord,
  JsonValue,
  Store,
  StoreProblem,
  StoreSelection,
} from "../../../src/store/index.js";
import { CONFIG_TEXT, fakeProcess, settle, workspace } from "./support.js";
import type { FakeProcess } from "./support.js";

const files = workspace();
const scratch = mkdtempSync(join(tmpdir(), "audit-test-"));

afterAll(() => {
  files.remove();
  rmSync(scratch, { recursive: true, force: true });
});

afterEach(() => {
  vi.useRealTimers();
});

const SECRET_URL = "postgres://gateway:hunter2@db.internal:5432/audit";
const POSTGRES_CONFIG = CONFIG_TEXT.replace(
  "driver: memory",
  `driver: postgres\n  url: ${SECRET_URL}`,
);
const T0 = Date.parse("2026-12-01T00:00:00.000Z");
const INSTANCE = "00000000-0000-4000-8000-0000000000aa";

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

/** Event `n`: a decision about a call, one minute after the event before it. */
function event(n: number, fields: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    id: uuid(n),
    ts: new Date(T0 + n * 60_000),
    eventType: "call_decision",
    gatewayInstance: INSTANCE,
    actor: "alice",
    upstream: "demo",
    callId: uuid(1000 + n),
    tool: "query",
    decision: "allow",
    ruleId: "read-only-sql",
    ...fields,
  };
}

interface Trail {
  /** Pass as `openStore`. */
  readonly open: (selection: StoreSelection) => Store;
  /** The store behind the commands. It stays usable after a command has closed its own view of it. */
  readonly store: Store;
  readonly records: AuditEventRecord[];
  append(input: AuditEventInput): Promise<AuditEventRecord>;
  opened: number;
  closes: number;
  /** How often the trail was read, by any method. */
  reads: number;
}

/** A database that holds `events`, with `overrides` in place of the store's own methods. */
async function trail(
  events: readonly AuditEventInput[] = [],
  overrides: (store: Store) => Partial<Store> = () => ({}),
): Promise<Trail> {
  const store = createMemoryStore();
  const records: AuditEventRecord[] = [];
  const result: Trail = {
    store,
    records,
    opened: 0,
    closes: 0,
    reads: 0,
    append: async (input) => {
      const record = await store.appendAudit(input);
      records.push(record);
      return record;
    },
    open: () => {
      result.opened += 1;
      return {
        ...store,
        listAudit: (filter) => {
          result.reads += 1;
          return store.listAudit(filter);
        },
        iterateAudit: (fromSeq) => {
          result.reads += 1;
          return store.iterateAudit(fromSeq);
        },
        auditHead: () => {
          result.reads += 1;
          return store.auditHead();
        },
        ...overrides(store),
        close: () => {
          result.closes += 1;
          return Promise.resolve();
        },
      };
    },
  };
  for (const input of events) {
    await result.append(input);
  }
  return result;
}

function range(from: number, to: number): AuditEventInput[] {
  const events: AuditEventInput[] = [];
  for (let n = from; n <= to; n += 1) {
    events.push(event(n));
  }
  return events;
}

interface Outcome {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(
  argv: readonly string[],
  database: Trail,
  extra: Partial<AuditDeps> = {},
  config: string = files.config(POSTGRES_CONFIG),
): Promise<Outcome> {
  const process = fakeProcess({ openStore: database.open });
  const code = await main([...argv, "--config", config], { ...process.deps, ...extra });
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

function jsonLines(text: string): JsonValue[] {
  expect(text.endsWith("\n") || text === "").toBe(true);
  return text
    .split("\n")
    .slice(0, -1)
    .map((line) => JSON.parse(line) as JsonValue);
}

/** Reads CSV as RFC 4180 describes it. Throws on anything that is not that. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let index = 0;
  for (;;) {
    let cell = "";
    if (text[index] === '"') {
      index += 1;
      for (;;) {
        const character = text[index];
        if (character === undefined) {
          throw new Error("a quoted cell does not end");
        }
        index += 1;
        if (character !== '"') {
          cell += character;
        } else if (text[index] === '"') {
          cell += '"';
          index += 1;
        } else {
          break;
        }
      }
    } else {
      while (index < text.length && text[index] !== "," && text[index] !== "\n") {
        if (text[index] === '"' || text[index] === "\r") {
          throw new Error("a quote or a carriage return in a cell that is not quoted");
        }
        cell += text.charAt(index);
        index += 1;
      }
    }
    row.push(cell);
    const next = text[index];
    index += 1;
    if (next === ",") {
      continue;
    }
    if (next !== "\n") {
      throw new Error("a row does not end with a line feed");
    }
    rows.push(row);
    row = [];
    if (index === text.length) {
      return rows;
    }
  }
}

function tamper(
  change: (records: AuditEventRecord[]) => AuditEventRecord[],
): (store: Store) => Partial<Store> {
  return (store) => ({
    iterateAudit: () => {
      async function* iterate(): AsyncGenerator<AuditEventRecord> {
        const all: AuditEventRecord[] = [];
        for await (const record of store.iterateAudit()) {
          all.push(record);
        }
        yield* change(all);
      }
      return iterate();
    },
  });
}

describe("audit tail", () => {
  it("CL-22 prints the last N events, oldest first, one line each", async () => {
    const database = await trail([
      ...range(1, 4),
      event(5, { decision: "deny", ruleId: "__default__", tool: "drop_table" }),
      event(6, {
        eventType: "call_completed",
        decision: "deny",
        ruleId: "__default__",
        tool: "drop_table",
        outcome: "not_forwarded",
        durationMs: 0,
      }),
      event(7, {
        eventType: "gateway_stop",
        callId: null,
        tool: null,
        decision: null,
        ruleId: null,
      }),
    ]);

    expect(await run(["audit", "tail", "-n", "3"], database)).toEqual({
      code: 0,
      stdout:
        `5 2026-12-01T00:05:00.000Z call_decision actor=alice upstream=demo tool=drop_table decision=deny rule=__default__ call=${uuid(1005)}\n` +
        `6 2026-12-01T00:06:00.000Z call_completed actor=alice upstream=demo tool=drop_table decision=deny rule=__default__ outcome=not_forwarded duration_ms=0 call=${uuid(1006)}\n` +
        "7 2026-12-01T00:07:00.000Z gateway_stop actor=alice upstream=demo\n",
      stderr: "",
    });
    expect(database.closes).toBe(1);
  });

  it("CL-22 prints ten events without -n, and all of them when there are fewer", async () => {
    expect(DEFAULT_TAIL_EVENTS).toBe(10);
    const many = await run(["audit", "tail"], await trail(range(1, 12)));
    expect(many.stdout.split("\n").map((line) => line.split(" ")[0])).toEqual([
      ...["3", "4", "5", "6", "7", "8", "9", "10", "11", "12"],
      "",
    ]);

    const few = await run(["audit", "tail", "--lines", "500"], await trail(range(1, 2)));
    expect(few.stdout.split("\n")).toHaveLength(3);
    expect(await run(["audit", "tail"], await trail())).toEqual({
      code: 0,
      stdout: "",
      stderr: "",
    });
  });

  it("CL-22 --json prints each event whole, as one JSON object per line", async () => {
    const database = await trail([
      event(1, { argsRedacted: { sql: "select 1", password: "[REDACTED]" }, argsTruncated: false }),
      event(2, { eventType: "call_completed", outcome: "forwarded_ok", resultBytes: 12 }),
    ]);
    const outcome = await run(["audit", "tail", "--json"], database);

    expect(outcome.code).toBe(0);
    expect(jsonLines(outcome.stdout)).toEqual(database.records.map(auditRecordColumns));
    expect(Object.keys(jsonLines(outcome.stdout)[0] as object).slice(0, 3)).toEqual([
      "seq",
      "id",
      "ts",
    ]);
    expect(Object.keys(jsonLines(outcome.stdout)[0] as object).slice(-2)).toEqual([
      "prev_hash",
      "hash",
    ]);
  });

  it.each(["0", "-1", "1.5", "abc", "", "10001", "99999", "1e3", " 5", "05"])(
    "exits 64 for -n %j and reads nothing",
    async (count) => {
      const database = await trail(range(1, 3));
      expect(await run(["audit", "tail", `--lines=${count}`], database)).toEqual({
        code: 64,
        stdout: "",
        stderr: TAIL_COUNT_TEXT,
      });
      expect(TAIL_COUNT_TEXT).toBe("chaperone: -n takes a number of events from 1 to 10000.\n");
      expect(database.opened).toBe(0);
    },
  );

  it("takes -n up to ten thousand", async () => {
    const outcome = await run(["audit", "tail", "-n", "10000"], await trail(range(1, 3)));
    expect(outcome.code).toBe(0);
    expect(outcome.stdout.split("\n")).toHaveLength(4);
  });

  it("never lets a recorded value forge a field, a line or a terminal command", async () => {
    const database = await trail([
      event(1, { tool: "query decision=allow rule=ok" }),
      event(2, { tool: "a\nb 3 2026-12-01T00:00:00.000Z call_decision decision=allow" }),
      event(3, { tool: "\u001b[2J\u001b]0;owned\u0007", clientName: "x" }),
      event(4, { tool: "txt.exe\u202egpj", actor: "al\u200bice\u009b31m" }),
      event(5, { tool: 'say "hi" \\ there' }),
      event(6, { tool: "\ud83d", upstream: "p\u2028q\ue000\u{10ffff}" }),
      event(7, { tool: "" }),
    ]);
    const outcome = await run(["audit", "tail"], database);

    expect(outcome.stdout.split("\n")).toHaveLength(8);
    // Nothing but printable ASCII and line feeds reaches the terminal here.
    expect(outcome.stdout).toMatch(/^[\x20-\x7e\n]*$/);
    const tools = outcome.stdout
      .split("\n")
      .slice(0, -1)
      .map((line) => /tool=(.*) decision=allow rule=read-only-sql call=/.exec(line)?.[1]);
    expect(tools).toEqual([
      '"query decision=allow rule=ok"',
      '"a\\nb 3 2026-12-01T00:00:00.000Z call_decision decision=allow"',
      '"\\u001b[2J\\u001b]0;owned\\u0007"',
      '"txt.exe\\u202egpj"',
      '"say \\"hi\\" \\\\ there"',
      '"\\ud83d"',
      '""',
    ]);
    expect(outcome.stdout).toContain('actor="al\\u200bice\\u009b31m"');
    expect(outcome.stdout).toContain('upstream="p\\u2028q\\ue000\\udbff\\udfff"');
  });

  it("shows who decided an approval, and a dash for a time that is not one", async () => {
    const database = await trail(
      [
        event(1, {
          eventType: "approval_decision",
          approvalId: uuid(77),
          decidedBy: "maria",
          decision: "approval_granted",
          callId: null,
        }),
      ],
      (store) => ({
        listAudit: async (filter) =>
          (await store.listAudit(filter)).map((record) => ({
            ...record,
            ts: new Date(Number.NaN),
          })),
      }),
    );
    expect((await run(["audit", "tail"], database)).stdout).toBe(
      "1 - approval_decision actor=alice upstream=demo tool=query decision=approval_granted " +
        `rule=read-only-sql approval=${uuid(77)} by=maria\n`,
    );
  });

  it("cuts a long value and says by how much", async () => {
    const database = await trail([
      event(1, { tool: "a".repeat(MAX_SHOWN_LENGTH) }),
      event(2, { tool: "a".repeat(MAX_SHOWN_LENGTH + 1) }),
      event(3, { tool: `${"é".repeat(MAX_SHOWN_LENGTH - 1)}\u{1f600}${"z".repeat(1000)}` }),
    ]);
    const lines = (await run(["audit", "tail"], database)).stdout.split("\n");

    expect(MAX_SHOWN_LENGTH).toBe(64);
    expect(lines[0]).toContain(` tool=${"a".repeat(64)} `);
    expect(lines[1]).toContain(` tool="${"a".repeat(64)}"...(+1) `);
    // The cut falls inside a surrogate pair: the half that is left is written as an escape.
    expect(lines[2]).toContain(` tool="${"é".repeat(63)}\\ud83d"...(+1001) `);
  });

  it("shown: plain values are printed bare, everything else quoted", () => {
    expect(shown("call_decision")).toBe("call_decision");
    expect(shown("n:7")).toBe("n:7");
    expect(shown("a/b@c.d-e")).toBe("a/b@c.d-e");
    expect(shown("a b")).toBe('"a b"');
    expect(shown("a=b")).toBe('"a=b"');
    expect(shown("")).toBe('""');
    expect(shown("ação")).toBe('"ação"');
    expect(shown("\u007f\u0085")).toBe('"\\u007f\\u0085"');
  });

  describe("--follow", () => {
    /** Runs `tail --follow` with a pause the test ends by hand. */
    function follow(
      database: Trail,
      argv: readonly string[] = [],
    ): {
      process: FakeProcess;
      done: Promise<number>;
      /** Resolves once the command is waiting to look again. */
      waiting(): Promise<void>;
      /** Ends the pause the command is in. */
      look(): void;
      pauses(): number;
    } {
      const process = fakeProcess({ openStore: database.open });
      let pauses = 0;
      let end: () => void = () => undefined;
      let arrived: () => void = () => undefined;
      let arrival = new Promise<void>((done) => {
        arrived = done;
      });
      const followPause = (signal: AbortSignal): Promise<void> =>
        new Promise<void>((done) => {
          pauses += 1;
          end = done;
          signal.addEventListener("abort", () => {
            done();
          });
          arrived();
        });
      const done = main(
        ["audit", "tail", "--follow", ...argv, "--config", files.config(POSTGRES_CONFIG)],
        { ...process.deps, followPause },
      );
      return {
        process,
        done,
        pauses: () => pauses,
        waiting: () => arrival,
        look: () => {
          arrival = new Promise<void>((next) => {
            arrived = next;
          });
          end();
        },
      };
    }

    it("CL-23 prints the last events, then each new one as it is recorded, until it is told to stop", async () => {
      const database = await trail(range(1, 3));
      const tail = follow(database, ["-n", "2"]);

      await tail.waiting();
      expect(
        tail.process
          .stdout()
          .split("\n")
          .map((line) => line.split(" ")[0]),
      ).toEqual(["2", "3", ""]);

      await database.append(event(4, { tool: "write_file" }));
      await database.append(event(5));
      tail.look();
      await tail.waiting();
      expect(
        tail.process
          .stdout()
          .split("\n")
          .map((line) => line.split(" ")[0]),
      ).toEqual([...["2", "3", "4", "5"], ""]);
      expect(tail.process.stdout()).toContain(" tool=write_file ");

      // Nothing new: nothing printed, and nothing printed twice.
      tail.look();
      await tail.waiting();
      await database.append(event(6));
      tail.look();
      await tail.waiting();
      expect(tail.process.stdout().split("\n")).toHaveLength(6);

      expect(tail.process.handlers()).toBe(3);
      tail.process.signal("SIGINT");
      expect(await tail.done).toBe(0);
      expect(tail.process.handlers()).toBe(0);
      expect(tail.process.stderr()).toBe("");
      expect(database.closes).toBe(1);
      expect(tail.pauses()).toBe(4);
    });

    it("CL-23 follows a trail that starts empty, in JSON too", async () => {
      const database = await trail();
      const tail = follow(database, ["--json"]);
      await tail.waiting();
      expect(tail.process.stdout()).toBe("");

      const record = await database.append(event(1));
      tail.look();
      await tail.waiting();
      expect(jsonLines(tail.process.stdout())).toEqual([auditRecordColumns(record)]);

      tail.process.signal("SIGTERM");
      expect(await tail.done).toBe(0);
    });

    it("exits 1 and says why when the database fails while following", async () => {
      let fail = false;
      const database = await trail(range(1, 2), (store) => ({
        iterateAudit: (fromSeq) => {
          if (fail) {
            throw new StoreError("unavailable");
          }
          return store.iterateAudit(fromSeq);
        },
      }));
      const tail = follow(database);
      await tail.waiting();
      fail = true;
      tail.look();

      expect(await tail.done).toBe(1);
      expect(tail.process.stderr()).toBe("chaperone: the database cannot be reached.\n");
      expect(tail.process.handlers()).toBe(0);
      expect(database.closes).toBe(1);
    });

    it("looks again every second by itself, and a signal ends the wait at once", async () => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const database = await trail(range(1, 1));
      const process = fakeProcess({ openStore: database.open });
      const done = main(
        ["audit", "tail", "--follow", "--config", files.config(POSTGRES_CONFIG)],
        process.deps,
      );
      await settle();
      expect(process.stdout().split("\n")).toHaveLength(2);

      await database.append(event(2));
      await vi.advanceTimersByTimeAsync(FOLLOW_INTERVAL_MS - 1);
      await settle();
      expect(process.stdout().split("\n")).toHaveLength(2);
      await vi.advanceTimersByTimeAsync(1);
      await settle();
      expect(process.stdout().split("\n")).toHaveLength(3);
      expect(FOLLOW_INTERVAL_MS).toBe(1000);

      expect(vi.getTimerCount()).toBe(1);
      process.signal("SIGHUP");
      expect(await done).toBe(0);
      // The timer of the wait that was cut short is not left behind.
      expect(vi.getTimerCount()).toBe(0);
    });

    it("stops without waiting when the signal comes while the first events are being read", async () => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const process = fakeProcess();
      const database = await trail(range(1, 2), (store) => ({
        listAudit: (filter) => {
          process.signal("SIGTERM");
          return store.listAudit(filter);
        },
      }));
      const code = await main(
        ["audit", "tail", "--follow", "--config", files.config(POSTGRES_CONFIG)],
        { ...process.deps, openStore: database.open },
      );

      expect(code).toBe(0);
      expect(process.stdout().split("\n")).toHaveLength(3);
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  it("exits 1 when the output cannot be written", async () => {
    const database = await trail(range(1, 3));
    const process = fakeProcess({ openStore: database.open });
    const broken = new Writable({
      write: (_chunk, _encoding, callback) => {
        callback(Object.assign(new Error("gone"), { code: "EPIPE" }));
      },
    });
    const code = await main(["audit", "tail", "--config", files.config(POSTGRES_CONFIG)], {
      ...process.deps,
      stdout: broken,
    });

    expect(code).toBe(1);
    expect(process.stderr()).toBe(OUTPUT_FAILED_TEXT);
    // The reader of stdout is gone: the executable ends there, quietly.
    expect(process.exits).toEqual([0]);
    expect(database.closes).toBe(1);
  });
});

describe("audit export", () => {
  const HOSTILE = [
    event(1, { argsRedacted: { note: 'line one\nline two\r\n{"seq":999,"hash":"forged"}' } }),
    event(2, { tool: '"}\n{"seq": 1000, "event_type": "call_decision"}' }),
    event(3, { clientName: "a\u2028b\u2029c\u0085d\u001be\u009bf\u202eg", detail: { "k\n": [1] } }),
    event(4, { tool: "\ud800 half", clientVersion: "\u{1f600}" }),
  ];

  it("CL-24 --format jsonl writes one valid JSON object per event, in the order they were recorded", async () => {
    const database = await trail(range(1, 5));
    const outcome = await run(["audit", "export", "--format", "jsonl"], database);

    expect(outcome.code).toBe(0);
    expect(outcome.stderr).toBe("");
    expect(jsonLines(outcome.stdout)).toEqual(database.records.map(auditRecordColumns));
    expect(database.closes).toBe(1);
  });

  it("CL-24 writes nothing for a trail without events", async () => {
    expect(await run(["audit", "export", "--format", "jsonl"], await trail())).toEqual({
      code: 0,
      stdout: "",
      stderr: "",
    });
  });

  it("CL-24 values with line breaks and forged JSON stay one line per event, and read back as recorded", async () => {
    const database = await trail(HOSTILE);
    const outcome = await run(["audit", "export", "--format", "jsonl"], database);

    expect(outcome.stdout.split("\n")).toHaveLength(HOSTILE.length + 1);
    // No character a terminal or a reader of lines acts on is written as itself.
    for (const character of ["\r", "\u2028", "\u2029", "\u0085", "\u001b", "\u009b", "\u202e"]) {
      expect(outcome.stdout).not.toContain(character);
    }
    expect(outcome.stdout).toMatch(/^[\x20-\x7e\n\u{1f600}]*$/u);
    expect(jsonLines(outcome.stdout)).toEqual(database.records.map(auditRecordColumns));
    expect(jsonLines(outcome.stdout).map((line) => (line as { seq: number }).seq)).toEqual([
      1, 2, 3, 4,
    ]);
  });

  it("CL-25 --format csv writes a header and one row per event", async () => {
    const database = await trail([
      event(1, { argsRedacted: { sql: "select 1" }, argsTruncated: false }),
      event(2, {
        eventType: "call_completed",
        outcome: "forwarded_ok",
        durationMs: 12,
        resultBytes: 345,
        requestId: "n:7",
      }),
    ]);
    const outcome = await run(["audit", "export", "--format", "csv"], database);
    const rows = parseCsv(outcome.stdout);

    expect(outcome.code).toBe(0);
    expect(outcome.stdout).not.toContain("\r");
    expect(rows[0]).toEqual(CSV_COLUMNS);
    expect(rows).toHaveLength(3);
    for (const row of rows) {
      expect(row).toHaveLength(CSV_COLUMNS.length);
    }
    const cell = (row: number, column: string): string | undefined =>
      rows[row]?.[CSV_COLUMNS.indexOf(column)];
    expect(cell(1, "seq")).toBe("1");
    expect(cell(1, "id")).toBe(uuid(1));
    expect(cell(1, "ts")).toBe("2026-12-01T00:01:00.000Z");
    expect(cell(1, "event_type")).toBe("call_decision");
    expect(cell(1, "args_redacted")).toBe('{"sql":"select 1"}');
    expect(cell(1, "args_truncated")).toBe("false");
    expect(cell(1, "outcome")).toBe("");
    expect(cell(1, "prev_hash")).toBe("");
    expect(cell(1, "hash")).toBe(database.records[0]?.hash);
    expect(cell(2, "duration_ms")).toBe("12");
    expect(cell(2, "result_bytes")).toBe("345");
    expect(cell(2, "request_id")).toBe("n:7");
    expect(cell(2, "prev_hash")).toBe(database.records[0]?.hash);
  });

  it("CL-25 the columns are the fields of an event, in the order the JSON form has them", async () => {
    const database = await trail();
    expect(CSV_COLUMNS).toEqual(Object.keys(auditRecordColumns(await database.append(event(1)))));
    expect(Object.isFrozen(CSV_COLUMNS)).toBe(true);
    expect(await run(["audit", "export", "--format", "csv"], await trail())).toEqual({
      code: 0,
      stdout: `${CSV_COLUMNS.join(",")}\n`,
      stderr: "",
    });
  });

  it("CL-25 values with commas, quotes and line breaks stay inside their cell", async () => {
    const database = await trail(HOSTILE);
    const rows = parseCsv((await run(["audit", "export", "--format", "csv"], database)).stdout);
    const column = (name: string): (string | undefined)[] =>
      rows.slice(1).map((row) => row[CSV_COLUMNS.indexOf(name)]);

    expect(rows).toHaveLength(HOSTILE.length + 1);
    expect(column("seq")).toEqual(["1", "2", "3", "4"]);
    expect(column("tool")[1]).toBe('"}\n{"seq": 1000, "event_type": "call_decision"}');
    expect(JSON.parse(column("args_redacted")[0] ?? "")).toEqual({
      note: 'line one\nline two\r\n{"seq":999,"hash":"forged"}',
    });
    expect(column("detail")[2]).toBe('{"k\\n":[1]}');
  });

  it("CL-26 a value that begins with =, +, - or @ gets an apostrophe in front", async () => {
    const database = await trail([
      event(1, { tool: "=cmd|'/c calc'!A1" }),
      event(2, { tool: "+1+1", actor: "@SUM(A1)" }),
      event(3, { tool: "-2+3", clientName: '=HYPERLINK("http://example.invalid","x")' }),
      event(4, { tool: "\t=1+1", upstream: "\r=1+1" }),
      event(5, { tool: "safe=1", detail: -5 }),
      event(6, { argsRedacted: "=1+1", detail: { "=k": "=v" } }),
    ]);
    const rows = parseCsv((await run(["audit", "export", "--format", "csv"], database)).stdout);
    const column = (name: string): (string | undefined)[] =>
      rows.slice(1).map((row) => row[CSV_COLUMNS.indexOf(name)]);

    expect(column("tool")).toEqual([
      "'=cmd|'/c calc'!A1",
      "'+1+1",
      "'-2+3",
      "'\t=1+1",
      "safe=1",
      "query",
    ]);
    expect(column("actor")[1]).toBe("'@SUM(A1)");
    expect(column("client_name")[2]).toBe('\'=HYPERLINK("http://example.invalid","x")');
    expect(column("upstream")[3]).toBe("'\r=1+1");
    expect(column("detail")[4]).toBe("'-5");
    // JSON text begins with a quote, a brace or a bracket, never with what starts a formula.
    expect(column("args_redacted")[5]).toBe('"=1+1"');
    expect(column("detail")[5]).toBe('{"=k":"=v"}');
    // No cell of the whole export begins with one of the characters.
    for (const row of rows) {
      for (const value of row) {
        expect(value).not.toMatch(/^[=+\-@\t\r]/);
      }
    }
  });

  it.each<[string, JsonValue, string]>([
    ["tool", null, ""],
    ["tool", "", '""'],
    ["tool", "query", "query"],
    ["tool", "a,b", '"a,b"'],
    ["tool", 'a"b', '"a""b"'],
    ["tool", "a\nb", '"a\nb"'],
    ["tool", "a\rb", '"a\rb"'],
    ["tool", " a", '" a"'],
    ["tool", "a ", '"a "'],
    ["tool", "=a", "'=a"],
    ["tool", "+a", "'+a"],
    ["tool", "-a", "'-a"],
    ["tool", "@a", "'@a"],
    ["tool", "\ta", "'\ta"],
    ["tool", "\ra", '"\'\ra"'],
    ["tool", '=a,"b"', '"\'=a,""b"""'],
    ["tool", "'=a", "'=a"],
    ["tool", "a=b", "a=b"],
    ["duration_ms", 0, "0"],
    ["args_truncated", true, "true"],
    ["args_truncated", false, "false"],
    ["args_redacted", {}, "{}"],
    ["args_redacted", { a: [1, "x"] }, '"{""a"":[1,""x""]}"'],
    ["args_redacted", "text", '"""text"""'],
    ["detail", 7, "7"],
    ["detail", -7, "'-7"],
    ["detail", true, "true"],
    ["tool", ["never", "an array"], '"[""never"",""an array""]"'],
  ])("CL-26 csvCell(%j, %j) is %j", (column, value, text) => {
    expect(csvCell(column, value)).toBe(text);
  });

  describe("--since and --until", () => {
    // Events 1 to 6, at 00:01 to 00:06 on 2026-12-01 UTC.
    async function seqs(...argv: string[]): Promise<number[]> {
      const outcome = await run(
        ["audit", "export", "--format", "jsonl", ...argv],
        await trail(range(1, 6)),
      );
      expect(outcome.code).toBe(0);
      return jsonLines(outcome.stdout).map((line) => (line as { seq: number }).seq);
    }

    it("CL-27 --since keeps the events at or after the time", async () => {
      expect(await seqs("--since", "2026-12-01T00:03:00Z")).toEqual([3, 4, 5, 6]);
      expect(await seqs("--since", "2026-12-01T00:03:00.001Z")).toEqual([4, 5, 6]);
    });

    it("CL-27 --until keeps the events before the time", async () => {
      expect(await seqs("--until", "2026-12-01T00:03:00Z")).toEqual([1, 2]);
      expect(await seqs("--until", "2026-12-01T00:03:00.001Z")).toEqual([1, 2, 3]);
    });

    it("CL-27 both together keep what lies between them", async () => {
      expect(
        await seqs("--since", "2026-12-01T00:02:00Z", "--until", "2026-12-01T00:05:00Z"),
      ).toEqual([2, 3, 4]);
      expect(await seqs("--since", "2026-12-02", "--until", "2026-12-03")).toEqual([]);
      expect(await seqs("--since", "2026-12-01", "--until", "2026-12-02")).toEqual([
        1, 2, 3, 4, 5, 6,
      ]);
    });

    it("CL-27 a time is read in the zone it names", async () => {
      // 21:04 on the day before, three hours behind UTC, is 00:04 UTC.
      expect(await seqs("--since", "2026-11-30T21:04:00-03:00")).toEqual([4, 5, 6]);
      expect(await seqs("--until", "2026-12-01T05:34+05:30")).toEqual([1, 2, 3]);
    });

    it("CL-27 the filter goes by the time of each event, not by its position", async () => {
      const database = await trail([
        event(1, { ts: new Date("2026-12-05T00:00:00Z") }),
        event(2, { ts: new Date("2026-12-01T00:00:00Z") }),
        event(3, { ts: new Date("2026-12-03T00:00:00Z") }),
      ]);
      const outcome = await run(
        ["audit", "export", "--format", "jsonl", "--since", "2026-12-02", "--until", "2026-12-04"],
        database,
      );
      expect(jsonLines(outcome.stdout).map((line) => (line as { seq: number }).seq)).toEqual([3]);
    });

    it.each([
      "yesterday",
      "",
      "2026-12-01T00:00:00",
      "2026-12-01 00:00:00Z",
      "2026-02-30",
      "2026-13-01",
      "2026-00-10",
      "2026-12-00",
      "2026-12-01T24:00:00Z",
      "2026-12-01T00:60:00Z",
      "2026-12-01T00:00:60Z",
      "2026-12-01T00:00:00+15:00",
      "2026-12-01T00:00:00+01:60",
      "2026-12-01T00:00:00.0000Z",
      "0000-01-01",
      "0001-01-01T00:00:00+01:00",
      "9999-12-31T23:59:59-01:00",
      "10000-01-01",
      "1767225600",
      "2026-12-01T00:00:00Z\n",
      "2026-12-01Z",
    ])("exits 64 for the time %j and reads nothing", async (time) => {
      const database = await trail(range(1, 2));
      for (const option of ["--since", "--until"]) {
        expect(
          await run(["audit", "export", "--format", "jsonl", `${option}=${time}`], database),
        ).toEqual({ code: 64, stdout: "", stderr: TIME_TEXT });
      }
      expect(database.opened).toBe(0);
    });

    it("exits 64 when --since is not earlier than --until", async () => {
      const database = await trail(range(1, 2));
      for (const until of ["2026-12-01", "2026-11-30"]) {
        expect(
          await run(
            ["audit", "export", "--format", "csv", "--since", "2026-12-01", "--until", until],
            database,
          ),
        ).toEqual({ code: 64, stdout: "", stderr: TIME_RANGE_TEXT });
      }
      expect(database.opened).toBe(0);
    });

    it.each<[string, string]>([
      ["2026-12-01", "2026-12-01T00:00:00.000Z"],
      ["2024-02-29", "2024-02-29T00:00:00.000Z"],
      ["2026-12-01T08:30Z", "2026-12-01T08:30:00.000Z"],
      ["2026-12-01T08:30:15Z", "2026-12-01T08:30:15.000Z"],
      ["2026-12-01T08:30:15.5Z", "2026-12-01T08:30:15.500Z"],
      ["2026-12-01T08:30:15.25Z", "2026-12-01T08:30:15.250Z"],
      ["2026-12-01T08:30:15.123Z", "2026-12-01T08:30:15.123Z"],
      ["2026-12-01T08:30:00-03:00", "2026-12-01T11:30:00.000Z"],
      ["2026-12-01T08:30:00+14:00", "2026-11-30T18:30:00.000Z"],
      ["2026-12-01T08:30:00+00:00", "2026-12-01T08:30:00.000Z"],
      ["0001-01-01", "0001-01-01T00:00:00.000Z"],
      ["0099-03-04T05:06:07Z", "0099-03-04T05:06:07.000Z"],
      ["9999-12-31T23:59:59.999Z", "9999-12-31T23:59:59.999Z"],
    ])("parseInstant(%j) is %s", (text, instant) => {
      expect(parseInstant(text)?.toISOString()).toBe(instant);
    });

    it("parseInstant refuses a day its month does not have", () => {
      expect(parseInstant("2026-02-29")).toBeUndefined();
      expect(parseInstant("2026-04-31")).toBeUndefined();
      expect(parseInstant("2026-12-32")).toBeUndefined();
    });
  });

  describe("--out", () => {
    it("CL-24 creates the file, readable by its owner only, and writes nothing to stdout", async () => {
      const database = await trail(range(1, 4));
      const out = join(scratch, "export.jsonl");
      expect(await run(["audit", "export", "--format", "jsonl", "--out", out], database)).toEqual({
        code: 0,
        stdout: "",
        stderr: "",
      });
      expect(jsonLines(readFileSync(out, "utf8"))).toEqual(
        database.records.map(auditRecordColumns),
      );
      expect(statSync(out).mode & 0o777).toBe(0o600);
    });

    it("resolves a relative name against the working directory", async () => {
      const database = await trail(range(1, 2));
      const process = fakeProcess({ openStore: database.open, cwd: scratch });
      const code = await main(
        [
          ...["audit", "export", "--format", "csv", "--out", "relative.csv"],
          ...["--config", files.config(POSTGRES_CONFIG)],
        ],
        process.deps,
      );
      expect(code).toBe(0);
      expect(parseCsv(readFileSync(join(scratch, "relative.csv"), "utf8"))).toHaveLength(3);
    });

    it("never replaces a file: exits 1, leaves it as it was and reads nothing", async () => {
      const database = await trail(range(1, 2));
      const out = join(scratch, "taken.jsonl");
      writeFileSync(out, "what was there\n");
      expect(await run(["audit", "export", "--format", "jsonl", "--out", out], database)).toEqual({
        code: 1,
        stdout: "",
        stderr: OUT_EXISTS_TEXT,
      });
      expect(readFileSync(out, "utf8")).toBe("what was there\n");
      expect(database.reads).toBe(0);
      expect(database.closes).toBe(1);
    });

    it("exits 1 when the file cannot be created, without repeating its name", async () => {
      const database = await trail(range(1, 2));
      const out = join(scratch, "no-such-directory", "export.jsonl");
      expect(await run(["audit", "export", "--format", "jsonl", "--out", out], database)).toEqual({
        code: 1,
        stdout: "",
        stderr: OUT_UNWRITABLE_TEXT,
      });
      expect(database.reads).toBe(0);
    });

    it("removes the file when the trail cannot be read to its end", async () => {
      const database = await trail(range(1, 5), (store) => ({
        iterateAudit: () => {
          async function* iterate(): AsyncGenerator<AuditEventRecord> {
            let read = 0;
            for await (const record of store.iterateAudit()) {
              if (read === 3) {
                throw new StoreError("timeout", { sqlState: "57014" });
              }
              read += 1;
              yield record;
            }
          }
          return iterate();
        },
      }));
      const out = join(scratch, "partial.jsonl");
      expect(await run(["audit", "export", "--format", "jsonl", "--out", out], database)).toEqual({
        code: 1,
        stdout: "",
        stderr:
          EXPORT_FILE_REMOVED_TEXT +
          "chaperone: the database did not answer in time [SQLSTATE 57014].\n",
      });
      expect(existsSync(out)).toBe(false);
      expect(database.closes).toBe(1);
    });

    /** A file that fails as told, in place of the real one. */
    function failingFile(failing: "write" | "sync" | "close"): {
      createFile: (path: string) => Promise<ExportFile>;
      written: string[];
      closes: number;
    } {
      const state = {
        written: [] as string[],
        closes: 0,
        createFile: (path: string): Promise<ExportFile> => {
          writeFileSync(path, "");
          return Promise.resolve({
            writeFile: (text: string) => {
              if (failing === "write" && state.written.length === 1) {
                return Promise.reject(Object.assign(new Error("disk full"), { code: "ENOSPC" }));
              }
              state.written.push(text);
              return Promise.resolve();
            },
            sync: () =>
              failing === "sync" ? Promise.reject(new Error("sync failed")) : Promise.resolve(),
            close: () => {
              state.closes += 1;
              return failing === "close" && state.closes === 1
                ? Promise.reject(new Error("close failed"))
                : Promise.resolve();
            },
          });
        },
      };
      return state;
    }

    it.each(["write", "sync", "close"] as const)(
      "removes the file and exits 1 when its %s fails",
      async (failing) => {
        // Enough events for more than one chunk.
        const big = "x".repeat(4000);
        const database = await trail(
          range(1, 40).map((input) => ({ ...input, argsRedacted: { big } })),
        );
        const file = failingFile(failing);
        const out = join(scratch, `failing-${failing}.jsonl`);
        expect(
          await run(["audit", "export", "--format", "jsonl", "--out", out], database, {
            createFile: file.createFile,
          }),
        ).toEqual({
          code: 1,
          stdout: "",
          stderr: EXPORT_FILE_REMOVED_TEXT + OUTPUT_FAILED_TEXT,
        });
        expect(existsSync(out)).toBe(false);
        expect(file.closes).toBeGreaterThanOrEqual(1);
        expect(database.closes).toBe(1);
      },
    );
  });

  it("says that what was written is incomplete when the trail cannot be read to its end", async () => {
    const database = await trail(range(1, 5), (store) => ({
      iterateAudit: () => {
        async function* iterate(): AsyncGenerator<AuditEventRecord> {
          for await (const record of store.iterateAudit()) {
            if (record.seq === 3) {
              throw new StoreError("corrupt");
            }
            yield record;
          }
        }
        return iterate();
      },
    }));
    const outcome = await run(["audit", "export", "--format", "csv"], database);
    expect(outcome.code).toBe(1);
    expect(outcome.stderr).toBe(
      EXPORT_INCOMPLETE_TEXT + "chaperone: the database holds a record that cannot be read.\n",
    );
  });

  it("writes a long trail in chunks, in order and whole, to stdout and to a file", async () => {
    const big = "y".repeat(1000);
    const database = await trail(
      range(1, 300).map((input) => ({ ...input, argsRedacted: { big } })),
    );
    const process = fakeProcess({ openStore: database.open });
    const chunks: number[] = [];
    process.stdoutStream.on("data", (chunk: Buffer) => chunks.push(chunk.length));
    const config = files.config(POSTGRES_CONFIG);
    expect(
      await main(["audit", "export", "--format", "jsonl", "--config", config], process.deps),
    ).toBe(0);
    const expected = database.records.map(auditRecordColumns);
    expect(jsonLines(process.stdout())).toEqual(expected);
    // Nothing near the whole export is ever held: it leaves a chunk at a time.
    expect(OUTPUT_CHUNK_LENGTH).toBe(65_536);
    expect(chunks.length).toBeGreaterThan(4);
    expect(Math.max(...chunks)).toBeLessThan(OUTPUT_CHUNK_LENGTH + 2000);

    const out = join(scratch, "long.jsonl");
    expect((await run(["audit", "export", "--format", "jsonl", "--out", out], database)).code).toBe(
      0,
    );
    expect(jsonLines(readFileSync(out, "utf8"))).toEqual(expected);
  });

  it("exits 1 when stdout cannot be written", async () => {
    const database = await trail(range(1, 3));
    const process = fakeProcess({ openStore: database.open });
    const broken = new Writable({
      write: (_chunk, _encoding, callback) => {
        callback(Object.assign(new Error("gone"), { code: "EPIPE" }));
      },
    });
    const code = await main(
      ["audit", "export", "--format", "csv", "--config", files.config(POSTGRES_CONFIG)],
      { ...process.deps, stdout: broken },
    );
    expect(code).toBe(1);
    expect(process.stderr()).toBe(EXPORT_INCOMPLETE_TEXT + OUTPUT_FAILED_TEXT);
  });

  it.each([
    [["audit", "export"]],
    [["audit", "export", "--format", "xml"]],
    [["audit", "export", "--format", "JSONL"]],
    [["audit", "export", "--format"]],
  ])("exits 64 for %j", async (argv) => {
    const database = await trail(range(1, 2));
    expect(await run(argv, database)).toEqual({ code: 64, stdout: "", stderr: USAGE_ERROR_TEXT });
    expect(database.opened).toBe(0);
  });
});

describe("audit verify", () => {
  it("CL-28 exits 0 on a trail whose chain is intact, and prints its head", async () => {
    const database = await trail(range(1, 7));
    const head = database.records[6]?.hash ?? "";

    expect(await run(["audit", "verify"], database)).toEqual({
      code: 0,
      stdout:
        "audit trail: intact\n" +
        "events checked: 7\n" +
        "head seq: 7\n" +
        `head hash: ${head}\n` +
        UNANCHORED_NOTE,
      stderr: "",
    });
    expect(head).toMatch(/^[0-9a-f]{64}$/);
    expect(database.closes).toBe(1);
  });

  it("CL-28 exits 0 on a trail without events", async () => {
    expect(await run(["audit", "verify"], await trail())).toEqual({
      code: 0,
      stdout:
        "audit trail: intact\nevents checked: 0\nhead: none (the trail has no events)\n" +
        UNANCHORED_NOTE,
      stderr: "",
    });
  });

  it("CL-29 exits 1 and names the position of an event that was changed, and nothing of its content", async () => {
    const database = await trail(
      range(1, 6),
      tamper((records) =>
        records.map((record) =>
          record.seq === 4 ? { ...record, decision: "deny", tool: "s3cret-tool" } : record,
        ),
      ),
    );

    expect(await run(["audit", "verify"], database)).toEqual({
      code: 1,
      stdout:
        "audit trail: NOT intact\n" +
        "problem: hash_mismatch\n" +
        "seq: 4\n" +
        "events that fit before it: 3\n" +
        "the event at this position is not what was recorded: it was changed after it was written\n",
      stderr: "",
    });
  });

  it.each<[string, (records: AuditEventRecord[]) => AuditEventRecord[], string, number, number]>([
    ["removed from the middle", (all) => all.filter((r) => r.seq !== 3), "broken_link", 4, 2],
    ["removed from the beginning", (all) => all.slice(1), "broken_link", 2, 0],
    [
      "exchanged with its neighbour",
      (all) => [...all.slice(0, 2), all[3], all[2], ...all.slice(4)] as AuditEventRecord[],
      "broken_link",
      4,
      2,
    ],
    [
      "written twice",
      (all) => [...all.slice(0, 3), all[2], ...all.slice(3)] as AuditEventRecord[],
      "out_of_order",
      3,
      3,
    ],
    [
      "given the hash of another event",
      (all) => all.map((r) => (r.seq === 5 ? { ...r, hash: all[0]?.hash ?? "" } : r)),
      "hash_mismatch",
      5,
      4,
    ],
  ])("CL-29 exits 1 for an event %s", async (_what, change, problem, seq, fit) => {
    const outcome = await run(["audit", "verify"], await trail(range(1, 6), tamper(change)));
    expect(outcome).toEqual({
      code: 1,
      stdout:
        "audit trail: NOT intact\n" +
        `problem: ${problem}\n` +
        `seq: ${String(seq)}\n` +
        `events that fit before it: ${String(fit)}\n` +
        `${CHAIN_PROBLEM_TEXT[problem as keyof typeof CHAIN_PROBLEM_TEXT]}\n`,
      stderr: "",
    });
  });

  it("CL-30 --expect-head with another hash exits 1", async () => {
    const database = await trail(range(1, 5));
    const earlier = database.records[2]?.hash ?? "";

    expect(await run(["audit", "verify", "--expect-head", "0".repeat(64)], database)).toEqual({
      code: 1,
      stdout:
        "audit trail: NOT intact\n" +
        "problem: head_mismatch\n" +
        "seq: 5\n" +
        "events that fit before it: 5\n" +
        "every event fits, but the trail does not end at the expected hash: events were removed " +
        "from the end, or added after the hash was noted\n",
      stderr: "",
    });
    // The hash of an event that is not the last one is not the head either.
    expect((await run(["audit", "verify", "--expect-head", earlier], database)).code).toBe(1);
  });

  it("CL-30 --expect-head with the hash of the last event exits 0, in either case of letters", async () => {
    const database = await trail(range(1, 5));
    const head = database.records[4]?.hash ?? "";
    const intact =
      `audit trail: intact\nevents checked: 5\nhead seq: 5\nhead hash: ${head}\n` +
      "expected head: matched\n";

    expect(await run(["audit", "verify", "--expect-head", head], database)).toEqual({
      code: 0,
      stdout: intact,
      stderr: "",
    });
    expect(await run(["audit", "verify", `--expect-head=${head.toUpperCase()}`], database)).toEqual(
      { code: 0, stdout: intact, stderr: "" },
    );
  });

  it("CL-30 events removed from the end are found only with the head that was noted", async () => {
    const whole = await trail(range(1, 6));
    const noted = whole.records[5]?.hash ?? "";
    const cut = await trail(
      range(1, 6),
      tamper((records) => records.slice(0, 4)),
    );

    expect((await run(["audit", "verify"], cut)).code).toBe(0);
    const outcome = await run(["audit", "verify", "--expect-head", noted], cut);
    expect(outcome.code).toBe(1);
    expect(outcome.stdout).toContain("problem: head_mismatch\nseq: 4\n");
  });

  it("CL-30 an expected head on a trail without events exits 1", async () => {
    const outcome = await run(["audit", "verify", "--expect-head", "a".repeat(64)], await trail());
    expect(outcome.code).toBe(1);
    expect(outcome.stdout).toContain(
      "problem: head_mismatch\nseq: none (the trail has no events)\nevents that fit before it: 0\n",
    );
  });

  it.each(["", "abc", "0".repeat(63), "0".repeat(65), `${"0".repeat(63)}g`, ` ${"0".repeat(64)}`])(
    "exits 64 for --expect-head %j and reads nothing",
    async (hash) => {
      const database = await trail(range(1, 2));
      expect(await run(["audit", "verify", `--expect-head=${hash}`], database)).toEqual({
        code: 64,
        stdout: "",
        stderr: EXPECT_HEAD_TEXT,
      });
      expect(database.opened).toBe(0);
    },
  );

  it("exits 1 and never says intact when the trail cannot be read to its end", async () => {
    const database = await trail(range(1, 5), (store) => ({
      iterateAudit: () => {
        async function* iterate(): AsyncGenerator<AuditEventRecord> {
          for await (const record of store.iterateAudit()) {
            if (record.seq === 4) {
              throw new StoreError("unavailable");
            }
            yield record;
          }
        }
        return iterate();
      },
    }));

    expect(await run(["audit", "verify"], database)).toEqual({
      code: 1,
      stdout: "",
      stderr: NOT_VERIFIED_TEXT + "chaperone: the database cannot be reached.\n",
    });
    expect(NOT_VERIFIED_TEXT).toContain("NOT verified");
    expect(database.closes).toBe(1);
  });
});

describe("audit verify with a reader that went away", () => {
  function brokenPipe(): Writable {
    return new Writable({
      write: (_chunk, _encoding, callback) => {
        callback(Object.assign(new Error("gone"), { code: "EPIPE" }));
      },
    });
  }

  async function verify(database: Trail): Promise<{ code: number; exits: number[] }> {
    const process = fakeProcess({ openStore: database.open });
    const stdout = brokenPipe();
    const stderr = brokenPipe();
    const code = await main(["audit", "verify", "--config", files.config(POSTGRES_CONFIG)], {
      ...process.deps,
      stdout,
      stderr,
    });
    // The failed writes are reported after they were answered: they end nothing either.
    await settle();
    return { code, exits: process.exits };
  }

  it("still exits 1 for a trail that is not intact: a closed pipe is not a quiet exit with 0", async () => {
    const changed = await trail(
      range(1, 4),
      tamper((records) => records.map((r) => (r.seq === 2 ? { ...r, actor: "mallory" } : r))),
    );
    expect(await verify(changed)).toEqual({ code: 1, exits: [] });
  });

  it("still exits 1 for a trail that could not be read", async () => {
    const unreadable = await trail(range(1, 4), () => ({
      iterateAudit: () => {
        throw new StoreError("unavailable");
      },
    }));
    expect(await verify(unreadable)).toEqual({ code: 1, exits: [] });
  });

  it("exits 1 for an intact trail too: an answer nobody could read is not a success", async () => {
    expect(await verify(await trail(range(1, 4)))).toEqual({ code: 1, exits: [] });
  });
});

describe("audit head", () => {
  it("CL-31 prints the position and the hash of the last event", async () => {
    const database = await trail(range(1, 3));
    expect(await run(["audit", "head"], database)).toEqual({
      code: 0,
      stdout: `seq: 3\nhash: ${database.records[2]?.hash ?? ""}\n`,
      stderr: "",
    });
    expect(database.closes).toBe(1);
  });

  it("CL-31 says so when the trail has no events, and exits 0", async () => {
    expect(await run(["audit", "head"], await trail())).toEqual({
      code: 0,
      stdout: EMPTY_TRAIL_TEXT,
      stderr: "",
    });
  });

  it("CL-31 what audit head prints is what audit verify --expect-head takes", async () => {
    const database = await trail(range(1, 4));
    const printed = /^hash: ([0-9a-f]{64})$/m.exec((await run(["audit", "head"], database)).stdout);
    expect(
      (await run(["audit", "verify", "--expect-head", printed?.[1] ?? ""], database)).code,
    ).toBe(0);
  });

  it("prints a hash that is not one as an escaped value", async () => {
    const database = await trail(range(1, 1), () => ({
      auditHead: () => Promise.resolve({ seq: 1, hash: "\u001b[31mred" }),
    }));
    expect((await run(["audit", "head"], database)).stdout).toBe(
      'seq: 1\nhash: "\\u001b[31mred"\n',
    );
  });
});

describe("audit: what the commands share", () => {
  const COMMANDS: readonly (readonly string[])[] = [
    ["audit", "tail"],
    ["audit", "tail", "--follow"],
    ["audit", "export", "--format", "jsonl"],
    ["audit", "export", "--format", "csv", "--out", join(scratch, "never-created.csv")],
    ["audit", "verify"],
    ["audit", "head"],
  ];

  it.each(COMMANDS)(
    "%s %s %s: exits 78 with the memory store, which has no database",
    async (...argv) => {
      const database = await trail(range(1, 2));
      expect(await run(argv, database, {}, files.config())).toEqual({
        code: 78,
        stdout: "",
        stderr: NO_DATABASE_TEXT,
      });
      expect(database.opened).toBe(0);
    },
  );

  it.each(COMMANDS)("%s %s %s: exits 78 without a configuration file", async (...argv) => {
    const database = await trail(range(1, 2));
    const process = fakeProcess({ openStore: database.open });
    expect(await main(argv, process.deps)).toBe(78);
    expect(process.stderr()).toBe(NO_CONFIG_TEXT);
    expect(process.stdout()).toBe("");
  });

  it.each(COMMANDS)(
    "%s %s %s: reads the configuration named by CHAPERONE_CONFIG, without the policy file",
    async (...argv) => {
      const database = await trail(range(1, 2));
      const process = fakeProcess({
        openStore: database.open,
        env: { CHAPERONE_CONFIG: files.config(POSTGRES_CONFIG, null) },
      });
      const done = main(argv, {
        ...process.deps,
        followPause: () =>
          new Promise<void>((done) => {
            setImmediate(done);
          }),
      });
      if (argv.includes("--follow")) {
        await settle();
        process.signal("SIGTERM");
      }
      expect(await done).toBe(0);
      rmSync(join(scratch, "never-created.csv"), { force: true });
    },
  );

  it.each(COMMANDS)(
    "%s %s %s: exits 78 on a schema that is behind, says how to migrate and reads nothing",
    async (...argv) => {
      const database = await trail(range(1, 2), () => ({
        schemaVersion: () => Promise.resolve(latestSchemaVersion() - 1),
      }));
      expect(await run(argv, database)).toEqual({
        code: 78,
        stdout: "",
        stderr:
          `chaperone: the database schema is at version ${String(latestSchemaVersion() - 1)} and this ` +
          `version of chaperone works with version ${String(latestSchemaVersion())}. ` +
          "Run 'chaperone db migrate' to bring it up to date.\n",
      });
      expect(database.reads).toBe(0);
      expect(database.closes).toBe(1);
      expect(existsSync(join(scratch, "never-created.csv"))).toBe(false);
    },
  );

  it.each(COMMANDS)("%s %s %s: exits 78 on a schema that is ahead", async (...argv) => {
    const database = await trail(range(1, 2), () => ({
      schemaVersion: () => Promise.resolve(latestSchemaVersion() + 1),
    }));
    const outcome = await run(argv, database);
    expect(outcome.code).toBe(78);
    expect(outcome.stdout).toBe("");
    expect(outcome.stderr).toMatch(/works with version \d+\. Upgrade chaperone\.\n$/);
    expect(database.reads).toBe(0);
  });

  it.each(COMMANDS)("%s %s %s: exits 78 when store.url is not a database URL", async (...argv) => {
    const process = fakeProcess({
      openStore: () => {
        throw new StoreError("invalid_url");
      },
    });
    const code = await main([...argv, "--config", files.config(POSTGRES_CONFIG)], process.deps);
    expect(code).toBe(78);
    expect(process.stderr()).toBe("chaperone: store.url is not a PostgreSQL connection URL.\n");
  });

  const PROBLEMS: readonly StoreProblem[] = [
    "unavailable",
    "timeout",
    "schema",
    "corrupt",
    "failed",
  ];

  it.each(COMMANDS)(
    "CL-32 %s %s %s: never prints the connection URL, whatever fails, and exits 1",
    async (...argv) => {
      for (const problem of PROBLEMS) {
        const failure = (): never => {
          throw new StoreError(problem, { sqlState: "08006" });
        };
        for (const overrides of [
          { schemaVersion: failure },
          { listAudit: failure, iterateAudit: failure, auditHead: failure },
        ] as Partial<Store>[]) {
          const database = await trail(range(1, 2), () => overrides);
          const outcome = await run(argv, database);
          expect(outcome.code).toBe(1);
          expect(outcome.stdout).not.toContain("intact");
          for (const secret of ["hunter2", "db.internal", "gateway:", SECRET_URL]) {
            expect(outcome.stdout + outcome.stderr).not.toContain(secret);
          }
          expect(outcome.stderr).toMatch(/\[SQLSTATE 08006\]\.\n$/);
          expect(database.closes).toBe(1);
        }
      }
      expect(existsSync(join(scratch, "never-created.csv"))).toBe(false);
    },
  );

  it("CL-34 results go to stdout and problems to stderr", async () => {
    const database = await trail(range(1, 2));
    for (const argv of COMMANDS.filter(
      (command) => !command.includes("--follow") && !command.includes("--out"),
    )) {
      const outcome = await run(argv, database);
      expect(outcome.stdout).not.toBe("");
      expect(outcome.stderr).toBe("");
    }
  });

  it.each([
    [["audit"]],
    [["audit", "show"]],
    [["audit", "head", "extra"]],
    [["audit", "tail", "--unknown"]],
    [["audit", "verify", "--expect-head"]],
    [["audit", "tail", "-n"]],
  ])("exits 64 for %j, without repeating what was typed", async (argv) => {
    const process = fakeProcess();
    expect(await main(argv, process.deps)).toBe(64);
    expect(process.stderr()).toBe(USAGE_ERROR_TEXT);
    expect(process.stdout()).toBe("");
  });

  it("CL-01 --help lists the four commands and their options", async () => {
    const process = fakeProcess();
    expect(await main(["audit", "--help"], process.deps)).toBe(0);
    for (const command of ["tail", "export", "verify", "head"]) {
      expect(process.stdout()).toMatch(new RegExp(`^  ${command} `, "m"));
    }
    for (const [command, options] of [
      ["tail", ["-n, --lines <count>", "--follow", "--json", "--config <path>"]],
      ["export", ["--format <format>", "--since <time>", "--until <time>", "--out <file>"]],
      ["verify", ["--expect-head <hash>", "--config <path>"]],
      ["head", ["--config <path>"]],
    ] as const) {
      const help = fakeProcess();
      expect(await main(["audit", command, "--help"], help.deps)).toBe(0);
      for (const option of options) {
        expect(help.stdout()).toContain(option);
      }
      expect(help.stderr()).toBe("");
    }
  });
});
