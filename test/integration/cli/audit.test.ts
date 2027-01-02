/** The audit commands of the compiled binary, in front of a real database. */
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { auditRecordColumns, createPostgresStore } from "../../../src/store/index.js";
import type { AuditEventInput, AuditEventRecord, Store } from "../../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));

// A test here starts the compiled binary several times, one after the other, and on a slow
// machine each start takes about half a second: the default of five seconds per test leaves
// too little room for that. A guard against a test that never ends, never a measurement.
vi.setConfig({ testTimeout: 60_000 });
const scratch = mkdtempSync(join(tmpdir(), "audit-cli-test-"));
const T0 = Date.parse("2026-12-01T00:00:00.000Z");

const CONFIG = `version: 1
upstream:
  name: demo
  command: ${JSON.stringify(process.execPath)}
policy:
  path: policy.yaml
actor:
  id: alice
store:
  driver: postgres
  url: \${CHAPERONE_DATABASE_URL}
`;

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function event(n: number, fields: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    id: uuid(n),
    ts: new Date(T0 + n * 60_000),
    eventType: "call_decision",
    actor: "alice",
    upstream: "demo",
    tool: "query",
    decision: "allow",
    ruleId: "read-only-sql",
    ...fields,
  };
}

function environment(databaseUrl: string): NodeJS.ProcessEnv {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  return {
    ...inherited,
    CHAPERONE_CONFIG: join(scratch, "chaperone.config.yaml"),
    CHAPERONE_DATABASE_URL: databaseUrl,
  };
}

interface Outcome {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runBin(args: readonly string[], databaseUrl: string): Outcome {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    input: "",
    cwd: scratch,
    env: environment(databaseUrl),
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function jsonLines(text: string): unknown[] {
  return text
    .split("\n")
    .slice(0, -1)
    .map((line) => JSON.parse(line) as unknown);
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(scratch, "chaperone.config.yaml"), CONFIG);
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe.skipIf(DATABASE === undefined)("audit commands of the compiled binary", () => {
  let schema: TestSchema;
  let store: Store;
  let records: AuditEventRecord[];
  const children: ChildProcessWithoutNullStreams[] = [];

  async function append(...events: AuditEventInput[]): Promise<void> {
    for (const input of events) {
      records.push(await store.appendAudit(input));
    }
  }

  const allowChanges = (): Promise<unknown> =>
    schema.admin.query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_insert_only");

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
    store = createPostgresStore({ url: schema.url });
    await store.migrate();
    records = [];
  });

  afterEach(async () => {
    for (const child of children.splice(0)) {
      child.kill("SIGKILL");
    }
    await store.close();
    await schema.drop();
  });

  it("CL-22 audit tail -n prints the last events, and --json prints them whole", async () => {
    await append(event(1), event(2), event(3, { tool: "write_file", decision: "deny" }));

    expect(runBin(["audit", "tail", "-n", "2"], schema.url)).toEqual({
      status: 0,
      stdout:
        "2 2026-12-01T00:02:00.000Z call_decision actor=alice upstream=demo tool=query decision=allow rule=read-only-sql\n" +
        "3 2026-12-01T00:03:00.000Z call_decision actor=alice upstream=demo tool=write_file decision=deny rule=read-only-sql\n",
      stderr: "",
    });
    const json = runBin(["audit", "tail", "--json"], schema.url);
    expect(json.status).toBe(0);
    expect(jsonLines(json.stdout)).toEqual(records.map(auditRecordColumns));
  });

  it("CL-23 audit tail --follow prints events as other processes record them, and ends with 0 on SIGTERM", async () => {
    await append(event(1));
    const child = spawn(process.execPath, [BIN, "audit", "tail", "--follow", "--json"], {
      cwd: scratch,
      env: environment(schema.url),
    });
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) => {
      child.on("exit", (code, signal) => {
        done({ code, signal });
      });
    });

    await until(() => Promise.resolve(stdout.split("\n").length === 2));
    await append(event(2), event(3));
    await until(() => Promise.resolve(stdout.split("\n").length === 4));
    expect(jsonLines(stdout)).toEqual(records.map(auditRecordColumns));

    child.kill("SIGTERM");
    expect(await exited).toEqual({ code: 0, signal: null });
    expect(stderr).toBe("");
    // Nothing of the command is left connected once the test's own store is closed.
    // The server takes a moment to notice that a connection was closed.
    await store.close();
    await until(async () => (await schema.connections()) === 0);
  });

  it("CL-24 CL-25 audit export writes what the database holds, strings PostgreSQL cannot hold included", async () => {
    await append(
      event(1, { argsRedacted: { note: "a\u0000b", "k\ud800": "line\nbreak" } }),
      event(2, { tool: "=1+1", clientName: 'x","y' }),
      event(3, { eventType: "call_completed", outcome: "forwarded_ok", durationMs: 3 }),
    );

    const jsonl = runBin(["audit", "export", "--format", "jsonl"], schema.url);
    expect(jsonl.status).toBe(0);
    expect(jsonl.stdout.split("\n")).toHaveLength(4);
    expect(jsonLines(jsonl.stdout)).toEqual(records.map(auditRecordColumns));

    const csv = runBin(["audit", "export", "--format", "csv", "--out", "trail.csv"], schema.url);
    expect(csv).toEqual({ status: 0, stdout: "", stderr: "" });
    const written = readFileSync(join(scratch, "trail.csv"), "utf8");
    rmSync(join(scratch, "trail.csv"));
    expect(written.startsWith("seq,id,ts,event_type,")).toBe(true);
    // CL-26: the formula is neutralized, and the quotes of a value are doubled.
    expect(written).toContain(",'=1+1,");
    expect(written).toContain(',"x"",""y",');
    expect(written).toContain(",forwarded_ok,3,");
  });

  it("CL-27 audit export --since --until filters by the time of the events", async () => {
    await append(event(1), event(2), event(3), event(4));
    const outcome = runBin(
      [
        ...["audit", "export", "--format", "jsonl"],
        ...["--since", "2026-12-01T00:02:00Z", "--until", "2026-11-30T21:04:00-03:00"],
      ],
      schema.url,
    );
    expect(outcome.status).toBe(0);
    expect(jsonLines(outcome.stdout)).toEqual(records.slice(1, 3).map(auditRecordColumns));
  });

  it("CL-28 CL-31 audit head prints the last event and audit verify exits 0 on the trail as written", async () => {
    await append(...[1, 2, 3, 4, 5].map((n) => event(n)));
    const head = records[4]?.hash ?? "";

    expect(runBin(["audit", "head"], schema.url)).toEqual({
      status: 0,
      stdout: `seq: 5\nhash: ${head}\n`,
      stderr: "",
    });
    expect(runBin(["audit", "verify"], schema.url)).toEqual({
      status: 0,
      stdout:
        `audit trail: intact\nevents checked: 5\nhead seq: 5\nhead hash: ${head}\n` +
        "note: without --expect-head, events removed from the end of the trail are not detected.\n",
      stderr: "",
    });
    expect(runBin(["audit", "verify", "--expect-head", head], schema.url).status).toBe(0);
  });

  it("CL-28 a trail longer than one page of the store verifies", async () => {
    // The store reads 500 events at a time.
    for (let n = 1; n <= 620; n += 1) {
      await append(event(n));
    }
    const outcome = runBin(["audit", "verify"], schema.url);
    expect(outcome.status).toBe(0);
    expect(outcome.stdout).toContain("events checked: 620\nhead seq: 620\n");
    const exported = runBin(["audit", "export", "--format", "jsonl"], schema.url);
    expect(jsonLines(exported.stdout)).toEqual(records.map(auditRecordColumns));
  }, 60_000);

  it("CL-29 audit verify exits 1 and names the position of a row changed in the database", async () => {
    await append(...[1, 2, 3, 4, 5].map((n) => event(n, { tool: "s3cret-tool" })));
    await allowChanges();
    await schema.admin.query("UPDATE audit_events SET decision = 'deny' WHERE seq = 3");

    expect(runBin(["audit", "verify"], schema.url)).toEqual({
      status: 1,
      stdout:
        "audit trail: NOT intact\nproblem: hash_mismatch\nseq: 3\nevents that fit before it: 2\n" +
        "the event at this position is not what was recorded: it was changed after it was written\n",
      stderr: "",
    });
  });

  it("CL-29 audit verify still exits 1 when nobody reads its output", async () => {
    await append(...[1, 2, 3].map((n) => event(n)));
    await allowChanges();
    await schema.admin.query("UPDATE audit_events SET actor = 'mallory' WHERE seq = 2");

    const child = spawn(process.execPath, [BIN, "audit", "verify"], {
      cwd: scratch,
      env: environment(schema.url),
    });
    children.push(child);
    // The reading ends of both pipes are closed before the command has anything to say.
    child.stdout.destroy();
    child.stderr.destroy();
    const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
      (done) => {
        child.on("exit", (code, signal) => {
          done({ code, signal });
        });
      },
    );
    expect(exit).toEqual({ code: 1, signal: null });
  });

  it("CL-29 audit verify exits 1 for a row removed from the middle", async () => {
    await append(...[1, 2, 3, 4, 5].map((n) => event(n)));
    await allowChanges();
    await schema.admin.query("DELETE FROM audit_events WHERE seq = 2");

    const outcome = runBin(["audit", "verify"], schema.url);
    expect(outcome.status).toBe(1);
    expect(outcome.stdout).toContain(
      "problem: broken_link\nseq: 3\nevents that fit before it: 1\n",
    );
  });

  it("CL-30 rows removed from the end are found with the head noted earlier, and only with it", async () => {
    await append(...[1, 2, 3, 4, 5].map((n) => event(n)));
    const noted = /^hash: ([0-9a-f]{64})$/m.exec(runBin(["audit", "head"], schema.url).stdout)?.[1];
    await allowChanges();
    await schema.admin.query("DELETE FROM audit_events WHERE seq > 3");

    expect(runBin(["audit", "verify"], schema.url).status).toBe(0);
    const outcome = runBin(["audit", "verify", "--expect-head", String(noted)], schema.url);
    expect(outcome.status).toBe(1);
    expect(outcome.stdout).toContain("problem: head_mismatch\nseq: 3\n");
    expect(runBin(["audit", "verify", "--expect-head", "f".repeat(64)], schema.url).status).toBe(1);
  });

  it("exits 1 and says the trail was not verified when a row cannot be read", async () => {
    await append(event(1), event(2));
    await schema.admin.query(
      "INSERT INTO audit_events (id, ts, event_type, hash) VALUES (gen_random_uuid(), 'infinity', 'x', 'h')",
    );
    expect(runBin(["audit", "verify"], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr:
        "chaperone: the audit trail could not be read to its end. It was NOT verified.\n" +
        "chaperone: the database holds a record that cannot be read.\n",
    });
  });

  it("the commands leave no connection behind and change nothing", async () => {
    await append(event(1), event(2));
    const before = await schema.admin.query("SELECT * FROM audit_events ORDER BY seq");
    for (const args of [
      ["audit", "tail"],
      ["audit", "export", "--format", "csv"],
      ["audit", "verify"],
      ["audit", "head"],
    ]) {
      expect(runBin(args, schema.url).status).toBe(0);
    }
    expect((await schema.admin.query("SELECT * FROM audit_events ORDER BY seq")).rows).toEqual(
      before.rows,
    );
    await store.close();
    await until(async () => (await schema.connections()) === 0);
  });
});

describe.skipIf(DATABASE === undefined)("audit commands without a usable database", () => {
  const COMMANDS = [
    ["audit", "tail"],
    ["audit", "export", "--format", "jsonl"],
    ["audit", "verify"],
    ["audit", "head"],
  ];

  it("exit 78 on a schema that was not migrated, and say how to migrate", async () => {
    const schema = await createTestSchema(String(DATABASE));
    try {
      for (const args of COMMANDS) {
        expect(runBin(args, schema.url)).toEqual({
          status: 78,
          stdout: "",
          stderr:
            "chaperone: the database schema is at version 0 and this version of chaperone works " +
            "with version 2. Run 'chaperone db migrate' to bring it up to date.\n",
        });
      }
    } finally {
      await schema.drop();
    }
  });

  it("CL-32 exit 1 without printing the connection URL when the database cannot be reached", () => {
    // Nothing listens on port 1.
    const url = "postgres://gateway:hunter2@127.0.0.1:1/audit";
    for (const args of COMMANDS) {
      const outcome = runBin(args, url);
      expect(outcome).toEqual({
        status: 1,
        stdout: "",
        stderr: "chaperone: the database cannot be reached.\n",
      });
    }
  });
});
