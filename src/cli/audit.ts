import { open, unlink } from "node:fs/promises";
import { resolve } from "node:path";
import type { Writable } from "node:stream";

import { verifyChain } from "../audit/index.js";
import type { ChainProblem } from "../audit/index.js";
import { auditRecordColumns, latestSchemaVersion, MAX_AUDIT_LIST_LIMIT } from "../store/index.js";
import type { AuditEventRecord, JsonValue, Store } from "../store/index.js";
import { MIGRATE_HINT, withDatabase } from "./db.js";
import type { DbDeps } from "./db.js";
import { SHUTDOWN_SIGNALS } from "./deps.js";
import type { CliDeps } from "./deps.js";
import { EXIT_CONFIG, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";

/** What an export needs of the file it creates. */
export interface ExportFile {
  /** Appends `text`. */
  writeFile(text: string, encoding: "utf8"): Promise<unknown>;
  /** Resolves once what was written is on the disk. */
  sync(): Promise<void>;
  close(): Promise<void>;
}

export interface AuditDeps extends DbDeps, Pick<CliDeps, "onSignal"> {
  /**
   * Replaces the creation of the file named by `audit export --out`. It must
   * fail when the file exists. For tests.
   */
  readonly createFile?: (path: string) => Promise<ExportFile>;
  /**
   * Replaces the pause between two looks at the trail in `audit tail --follow`.
   * Resolves when the pause is over or `signal` is aborted. For tests.
   */
  readonly followPause?: (signal: AbortSignal) => Promise<void>;
}

/** How many events `audit tail` prints when `-n` is not given. */
export const DEFAULT_TAIL_EVENTS = 10;
/** How long `audit tail --follow` waits before it looks for new events again, in milliseconds. */
export const FOLLOW_INTERVAL_MS = 1000;
/** How much text is collected before it is handed to the output, in UTF-16 code units. */
export const OUTPUT_CHUNK_LENGTH = 65_536;
/** The longest value `audit tail` prints whole in its one-line form, in UTF-16 code units. */
export const MAX_SHOWN_LENGTH = 64;

export const TAIL_COUNT_TEXT = `chaperone: -n takes a number of events from 1 to ${String(MAX_AUDIT_LIST_LIMIT)}.\n`;
export const TIME_TEXT =
  "chaperone: --since and --until take a date (2026-12-31, meaning 00:00 UTC) or a time with " +
  "its zone (2026-12-31T08:30:00Z, 2026-12-31T08:30:00-03:00), in the years 0001 to 9999.\n";
export const TIME_RANGE_TEXT = "chaperone: --since must be earlier than --until.\n";
export const EXPECT_HEAD_TEXT =
  "chaperone: --expect-head takes the hash of an event: 64 hexadecimal digits.\n";
export const OUT_EXISTS_TEXT =
  "chaperone: the file named by --out already exists. Nothing was written: an export never replaces a file.\n";
export const OUT_UNWRITABLE_TEXT =
  "chaperone: the file named by --out cannot be created. Nothing was written.\n";
export const OUTPUT_FAILED_TEXT = "chaperone: the output could not be written.\n";
export const EXPORT_FILE_REMOVED_TEXT =
  "chaperone: the export stopped before the end of the trail. The output file was removed.\n";
export const EXPORT_INCOMPLETE_TEXT =
  "chaperone: the export stopped before the end of the trail. What was written is incomplete.\n";
export const NOT_VERIFIED_TEXT =
  "chaperone: the audit trail could not be read to its end. It was NOT verified.\n";
export const EMPTY_TRAIL_TEXT = "chaperone: the audit trail has no events.\n";
export const UNANCHORED_NOTE =
  "note: without --expect-head, events removed from the end of the trail are not detected.\n";

/** What each problem of a chain means, in fixed words. Nothing of an event is ever part of it. */
export const CHAIN_PROBLEM_TEXT: Readonly<Record<ChainProblem, string>> = {
  out_of_order: "the event at this position does not come after the event before it",
  broken_link:
    "the event at this position is not chained to the event before it: an event was removed, " +
    "inserted or moved just before it, or the trail does not begin with its first event",
  hash_mismatch:
    "the event at this position is not what was recorded: it was changed after it was written",
  head_mismatch:
    "every event fits, but the trail does not end at the expected hash: events were removed " +
    "from the end, or added after the hash was noted",
};

/** The output of a command could not be written. Carries nothing of what was being written. */
class OutputError extends Error {
  constructor() {
    super("the output could not be written");
    this.name = "OutputError";
  }
}

interface Output {
  /** Takes `text`. Resolves once it is collected or handed on: at most one chunk is ever held. */
  write(text: string): Promise<void>;
  /** Hands on what was collected and resolves once the destination has taken it. */
  flush(): Promise<void>;
}

/**
 * Collects text and hands it on in chunks, waiting for the destination to
 * take each chunk before the next one is collected. What is held is one
 * chunk and the text that completed it, whatever the length of the trail.
 */
function bufferedOutput(emit: (chunk: string) => Promise<void>): Output {
  let pending = "";
  const flush = async (): Promise<void> => {
    if (pending === "") {
      return;
    }
    const chunk = pending;
    pending = "";
    try {
      await emit(chunk);
    } catch {
      throw new OutputError();
    }
  };
  return {
    write: async (text) => {
      pending += text;
      if (pending.length >= OUTPUT_CHUNK_LENGTH) {
        await flush();
      }
    },
    flush,
  };
}

function streamOutput(stream: Writable): Output {
  return bufferedOutput(
    (chunk) =>
      new Promise<void>((done, failed) => {
        stream.write(chunk, (error) => {
          if (error === null || error === undefined) {
            done();
          } else {
            failed(error);
          }
        });
      }),
  );
}

// Control and format characters (the ones that move the cursor, change the
// direction of text or cannot be seen), line and paragraph separators,
// private-use and unassigned code points.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu;

/** A character as the JSON escape of each of its UTF-16 code units. */
function escaped(character: string): string {
  let text = "";
  for (let index = 0; index < character.length; index += 1) {
    text += `\\u${character.charCodeAt(index).toString(16).padStart(4, "0")}`;
  }
  return text;
}

/**
 * JSON text of one line in which nothing but printable characters is left:
 * `JSON.stringify` escapes line breaks, the other ASCII control characters
 * and halves of surrogate pairs, and the characters it leaves alone that a
 * terminal or a reader of lines could act on (other control characters,
 * direction marks, the Unicode line separators) are escaped here. They only
 * occur inside strings, where the escape means the same character.
 */
function printableJson(value: JsonValue): string {
  return JSON.stringify(value).replace(HIDDEN, escaped);
}

/** One event as a line of JSON: what `tail --json` and `export --format jsonl` write. */
function jsonLine(record: AuditEventRecord): string {
  return `${printableJson(auditRecordColumns(record))}\n`;
}

const PLAIN_VALUE = /^[A-Za-z0-9_.:/@-]{1,64}$/;

/**
 * A recorded value as part of one line on a terminal. A value made of plain
 * characters is printed as it is. Anything else is printed in double quotes
 * with JSON escapes, and every character that could move the cursor, hide
 * text or change its direction is written as an escape, so that a tool name
 * or a client name chosen by a model cannot forge a field, a line or a
 * terminal command. Long values are cut and say by how much.
 */
export function shown(value: string): string {
  if (PLAIN_VALUE.test(value)) {
    return value;
  }
  const kept = value.slice(0, MAX_SHOWN_LENGTH);
  // Half of a surrogate pair, cut or sent that way, is escaped too.
  const quoted = printableJson(kept);
  return kept.length === value.length
    ? quoted
    : `${quoted}...(+${String(value.length - kept.length)})`;
}

/** The fields `audit tail` shows after the position, the time and the type: label and column. */
const SHOWN_FIELDS: readonly (readonly [string, string])[] = [
  ["actor", "actor"],
  ["upstream", "upstream"],
  ["tool", "tool"],
  ["decision", "decision"],
  ["rule", "rule_id"],
  ["outcome", "outcome"],
  ["duration_ms", "duration_ms"],
  ["approval", "approval_id"],
  ["by", "decided_by"],
  ["call", "call_id"],
];

/** One event as one line for a person: position, time, type, then the fields that have a value. */
function humanLine(record: AuditEventRecord): string {
  const columns = auditRecordColumns(record);
  const parts = [
    String(record.seq),
    typeof columns["ts"] === "string" ? columns["ts"] : "-",
    shown(record.eventType),
  ];
  for (const [label, column] of SHOWN_FIELDS) {
    const value = columns[column];
    if (typeof value === "string") {
      parts.push(`${label}=${shown(value)}`);
    } else if (typeof value === "number") {
      parts.push(`${label}=${String(value)}`);
    }
  }
  return `${parts.join(" ")}\n`;
}

/** The columns of a CSV export, in order: the position, the event, the previous hash and the hash. */
export const CSV_COLUMNS: readonly string[] = Object.freeze([
  "seq",
  "id",
  "ts",
  "event_type",
  "gateway_instance",
  "actor",
  "os_user",
  "client_name",
  "client_version",
  "protocol_version",
  "upstream",
  "call_id",
  "request_id",
  "tool",
  "args_redacted",
  "args_truncated",
  "args_fingerprint",
  "decision",
  "rule_id",
  "policy_hash",
  "approval_id",
  "decided_by",
  "outcome",
  "duration_ms",
  "result_bytes",
  "trace_id",
  "detail",
  "prev_hash",
  "hash",
]);

/** The columns whose value is JSON data and is written as JSON text, whatever its type. */
const JSON_COLUMNS: ReadonlySet<string> = new Set(["args_redacted", "detail"]);
// What makes a spreadsheet read a cell as a formula: these characters at its start.
const FORMULA_START = /^[=+\-@\t\r]/;
const NEEDS_QUOTES = /[",\r\n]|^\s|\s$/;

/**
 * One cell of the CSV export. A column without a value is an empty cell and
 * an empty string is `""`. A cell whose text begins with `=`, `+`, `-`, `@`,
 * a tab or a carriage return gets an apostrophe in front, so that no
 * spreadsheet evaluates what a model put in an argument. Cells are quoted as
 * RFC 4180 asks, so a line break inside a value stays inside its cell.
 */
export function csvCell(column: string, value: JsonValue): string {
  if (value === null) {
    return "";
  }
  const text =
    JSON_COLUMNS.has(column) || typeof value === "object" ? JSON.stringify(value) : String(value);
  const safe = FORMULA_START.test(text) ? `'${text}` : text;
  return safe === "" || NEEDS_QUOTES.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

function csvLine(record: AuditEventRecord): string {
  const columns = auditRecordColumns(record);
  return `${CSV_COLUMNS.map((column) => csvCell(column, columns[column] ?? null)).join(",")}\n`;
}

const INSTANT =
  /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?(Z|[+-]\d{2}:\d{2}))?$/;

/**
 * The instant a `--since` or `--until` value names, or `undefined` when it
 * names none. A date alone is midnight UTC; a time must say its zone, so
 * that the same command means the same thing on every machine. A date that
 * does not exist (February 30) is refused, never moved to the next month.
 */
export function parseInstant(text: string): Date | undefined {
  const match = INSTANT.exec(text);
  if (match === null) {
    return undefined;
  }
  const number = (index: number): number => Number(match[index] ?? "0");
  const [year, month, day, hour, minute, second] = [1, 2, 3, 4, 5, 6].map(number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const millisecond = Number((match[7] ?? "0").padEnd(3, "0"));
  const zone = match[8] ?? "Z";
  const offsetHours = zone === "Z" ? 0 : Number(zone.slice(1, 3));
  const offsetMinutes = zone === "Z" ? 0 : Number(zone.slice(4, 6));
  if (
    year < 1 ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    offsetHours > 14 ||
    offsetMinutes > 59
  ) {
    return undefined;
  }
  const local = new Date(0);
  local.setUTCFullYear(year, month - 1, day);
  if (local.getUTCMonth() !== month - 1 || local.getUTCDate() !== day) {
    return undefined;
  }
  local.setUTCHours(hour, minute, second, millisecond);
  const offset = (zone.startsWith("-") ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * 60_000;
  const instant = new Date(local.getTime() - offset);
  // The zone can move a time at either end of the range out of it.
  const instantYear = instant.getUTCFullYear();
  return instantYear < 1 || instantYear > 9999 ? undefined : instant;
}

function schemaText(current: number, expected: number): string {
  const versions = `chaperone: the database schema is at version ${String(current)} and this version of chaperone works with version ${String(expected)}.`;
  return current < expected ? `${versions} ${MIGRATE_HINT}\n` : `${versions} Upgrade chaperone.\n`;
}

/**
 * Runs `action` on the audit trail the configuration names. Like `run`,
 * these commands work with one schema version only: with any other they
 * exit with 78 and say how to migrate, and read nothing. An output that
 * cannot be written ends the command with 1.
 */
function withTrail(
  config: string | undefined,
  deps: AuditDeps,
  action: (store: Store) => Promise<number>,
): Promise<number> {
  return withDatabase(config, deps, async (store) => {
    const current = await store.schemaVersion();
    const expected = latestSchemaVersion();
    if (current !== expected) {
      deps.stderr.write(schemaText(current, expected));
      return EXIT_CONFIG;
    }
    try {
      return await action(store);
    } catch (error) {
      if (!(error instanceof OutputError)) {
        throw error;
      }
      deps.stderr.write(OUTPUT_FAILED_TEXT);
      return EXIT_ERROR;
    }
  });
}

function defaultPause(signal: AbortSignal): Promise<void> {
  return new Promise<void>((done) => {
    if (signal.aborted) {
      done();
      return;
    }
    const finish = (): void => {
      clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      done();
    };
    const timer = setTimeout(finish, FOLLOW_INTERVAL_MS);
    signal.addEventListener("abort", finish);
  });
}

export interface AuditTailOptions {
  readonly config: string | undefined;
  /** Value of `-n`, as given. */
  readonly lines: string | undefined;
  readonly follow: boolean;
  readonly json: boolean;
}

/**
 * `chaperone audit tail`: prints the most recent events, oldest first, one
 * per line; with `--json`, as one JSON object per line. With `--follow` it
 * then prints each new event as it is recorded, until the process is asked
 * to stop, and exits with 0.
 */
export function auditTailCommand(options: AuditTailOptions, deps: AuditDeps): Promise<number> {
  let limit = DEFAULT_TAIL_EVENTS;
  if (options.lines !== undefined) {
    limit = /^[1-9][0-9]{0,4}$/.test(options.lines) ? Number(options.lines) : 0;
    if (limit < 1 || limit > MAX_AUDIT_LIST_LIMIT) {
      deps.stderr.write(TAIL_COUNT_TEXT);
      return Promise.resolve(EXIT_USAGE);
    }
  }
  const line = options.json ? jsonLine : humanLine;
  return withTrail(options.config, deps, async (store) => {
    const output = streamOutput(deps.stdout);
    const stop = new AbortController();
    const unlisten = options.follow
      ? SHUTDOWN_SIGNALS.map((signal) =>
          deps.onSignal(signal, () => {
            stop.abort();
          }),
        )
      : [];
    try {
      let last = 0;
      for (const record of await store.listAudit({ limit })) {
        await output.write(line(record));
        last = record.seq;
      }
      await output.flush();
      if (!options.follow) {
        return EXIT_OK;
      }
      const pause = deps.followPause ?? defaultPause;
      for (;;) {
        await pause(stop.signal);
        if (stop.signal.aborted) {
          return EXIT_OK;
        }
        // Appends are serialized, so every event recorded later has a later position.
        for await (const record of store.iterateAudit(last + 1)) {
          await output.write(line(record));
          last = record.seq;
        }
        await output.flush();
      }
    } finally {
      for (const undo of unlisten) {
        undo();
      }
    }
  });
}

export const EXPORT_FORMATS = ["jsonl", "csv"] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

export interface AuditExportOptions {
  readonly config: string | undefined;
  readonly format: ExportFormat;
  /** Value of `--since`, as given: events at or after this time. */
  readonly since: string | undefined;
  /** Value of `--until`, as given: events before this time. */
  readonly until: string | undefined;
  /** Value of `--out`, as given: a file to create. Without it the export goes to stdout. */
  readonly out: string | undefined;
}

interface ExportTarget {
  readonly output: Output;
  /** Makes what was written durable and releases the destination. */
  finish(): Promise<void>;
  /** Releases the destination after a failure and says, on stderr, what is left of the export. */
  abandon(): Promise<void>;
}

/** Created, never replaced, and readable by its owner only: an export holds the whole trail. */
function createFile(path: string): Promise<ExportFile> {
  return open(path, "wx", 0o600);
}

async function fileTarget(path: string, deps: AuditDeps): Promise<ExportTarget | undefined> {
  let file: ExportFile;
  try {
    file = await (deps.createFile ?? createFile)(path);
  } catch (error) {
    deps.stderr.write(
      (error as NodeJS.ErrnoException).code === "EEXIST" ? OUT_EXISTS_TEXT : OUT_UNWRITABLE_TEXT,
    );
    return undefined;
  }
  return {
    output: bufferedOutput(async (chunk) => {
      await file.writeFile(chunk, "utf8");
    }),
    finish: async () => {
      try {
        await file.sync();
        await file.close();
      } catch {
        throw new OutputError();
      }
    },
    abandon: async () => {
      // Half an export must not be mistaken for a whole one.
      await file.close().catch(() => undefined);
      await unlink(path).catch(() => undefined);
      deps.stderr.write(EXPORT_FILE_REMOVED_TEXT);
    },
  };
}

function stdoutTarget(deps: AuditDeps): ExportTarget {
  return {
    output: streamOutput(deps.stdout),
    finish: () => Promise.resolve(),
    abandon: () => {
      deps.stderr.write(EXPORT_INCOMPLETE_TEXT);
      return Promise.resolve();
    },
  };
}

/**
 * `chaperone audit export`: writes every event of the trail, in the order
 * they were recorded, as JSON lines or as CSV with a header, to stdout or to
 * a new file. `--since` and `--until` keep the events recorded from the
 * first time on and before the second. The trail is read and written a page
 * at a time, so its length does not matter. When the export cannot be
 * completed, the command exits with 1 and removes the file it created.
 */
export function auditExportCommand(options: AuditExportOptions, deps: AuditDeps): Promise<number> {
  const since = options.since === undefined ? undefined : parseInstant(options.since);
  const until = options.until === undefined ? undefined : parseInstant(options.until);
  if (
    (options.since !== undefined && since === undefined) ||
    (options.until !== undefined && until === undefined)
  ) {
    deps.stderr.write(TIME_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  if (since !== undefined && until !== undefined && since.getTime() >= until.getTime()) {
    deps.stderr.write(TIME_RANGE_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  const line = options.format === "csv" ? csvLine : jsonLine;
  return withTrail(options.config, deps, async (store) => {
    const target =
      options.out === undefined
        ? stdoutTarget(deps)
        : await fileTarget(resolve(deps.cwd, options.out), deps);
    if (target === undefined) {
      return EXIT_ERROR;
    }
    try {
      if (options.format === "csv") {
        await target.output.write(`${CSV_COLUMNS.join(",")}\n`);
      }
      // The time of an event is set by the gateway that wrote it, so times do
      // not grow with positions: every event is looked at.
      for await (const record of store.iterateAudit()) {
        const time = record.ts.getTime();
        if (
          (since === undefined || time >= since.getTime()) &&
          (until === undefined || time < until.getTime())
        ) {
          await target.output.write(line(record));
        }
      }
      await target.output.flush();
      await target.finish();
    } catch (error) {
      await target.abandon();
      throw error;
    }
    return EXIT_OK;
  });
}

export interface AuditVerifyOptions {
  readonly config: string | undefined;
  /** Value of `--expect-head`, as given. */
  readonly expectHead: string | undefined;
}

/**
 * `chaperone audit verify`: reads the whole trail in order and checks the
 * hash chain. Exit code 0 only when every event fits (and, with
 * `--expect-head`, the trail ends at that hash); 1 when an event does not
 * fit, with its position and the kind of problem, and 1 when the trail could
 * not be read to its end. Nothing of an event's content is printed. The exit
 * code never depends on whether the output could be written: a broken pipe
 * does not end this command with 0.
 */
export function auditVerifyCommand(options: AuditVerifyOptions, deps: AuditDeps): Promise<number> {
  const expectHead = options.expectHead?.toLowerCase();
  if (expectHead !== undefined && !/^[0-9a-f]{64}$/.test(expectHead)) {
    deps.stderr.write(EXPECT_HEAD_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  // A reader that went away must not turn the answer into a quiet exit: the
  // exit code is the answer, and it is still given when nothing can be printed.
  // The listeners stay: a stream reports a failed write after the write has
  // been answered, and the process ends with the code returned here.
  const ignore = (): void => undefined;
  deps.stdout.on("error", ignore);
  deps.stderr.on("error", ignore);
  return verifyTrail(options.config, expectHead, deps);
}

function verifyTrail(
  config: string | undefined,
  expectHead: string | undefined,
  deps: AuditDeps,
): Promise<number> {
  const output = streamOutput(deps.stdout);
  return withTrail(config, deps, async (store) => {
    let result;
    try {
      result = await verifyChain(
        store.iterateAudit(),
        expectHead === undefined ? {} : { expectHead },
      );
    } catch (error) {
      // A trail that could not be read was not verified, whatever was read of it fitted.
      deps.stderr.write(NOT_VERIFIED_TEXT);
      throw error;
    }
    if (!result.ok) {
      await output
        .write(
          "audit trail: NOT intact\n" +
            `problem: ${result.problem}\n` +
            `seq: ${result.seq === null ? "none (the trail has no events)" : String(result.seq)}\n` +
            `events that fit before it: ${String(result.events)}\n` +
            `${CHAIN_PROBLEM_TEXT[result.problem]}\n`,
        )
        .then(() => output.flush());
      return EXIT_ERROR;
    }
    await output.write(
      "audit trail: intact\n" +
        `events checked: ${String(result.events)}\n` +
        (result.head === null
          ? "head: none (the trail has no events)\n"
          : `head seq: ${String(result.head.seq)}\nhead hash: ${result.head.hash}\n`) +
        (expectHead === undefined ? UNANCHORED_NOTE : "expected head: matched\n"),
    );
    // An answer nobody could read is not reported as success.
    await output.flush();
    return EXIT_OK;
  });
}

/**
 * `chaperone audit head`: prints the position and the hash of the last
 * event. Noted somewhere outside the database and given to `audit verify
 * --expect-head` later, the hash is what makes events removed from the end
 * of the trail detectable.
 */
export function auditHeadCommand(config: string | undefined, deps: AuditDeps): Promise<number> {
  return withTrail(config, deps, async (store) => {
    const head = await store.auditHead();
    deps.stdout.write(
      head === null ? EMPTY_TRAIL_TEXT : `seq: ${String(head.seq)}\nhash: ${shown(head.hash)}\n`,
    );
    return EXIT_OK;
  });
}
