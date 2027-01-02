import { readFileSync } from "node:fs";
import { Writable } from "node:stream";

import { afterAll, describe, expect, it, vi } from "vitest";

import { approverTokenHash, MAX_DECISION_NOTE_LENGTH } from "../../../src/approval/index.js";
import {
  APPROVAL_ID_TEXT,
  APPROVAL_UNKNOWN_TEXT,
  approvalColumns,
  APPROVER_NOT_ALLOWED_TEXT,
  APPROVER_TOKEN_ENV,
  DECISION_NOT_AUDITED_TEXT,
  LIST_CUT_NOTE,
  NO_APPROVALS_TEXT,
  NO_APPROVALS_WITH_STATUS_TEXT,
  NO_TOKEN_TEXT,
  NOTE_TEXT,
  notPendingText,
  SELF_APPROVAL_TEXT,
  TOKEN_REFUSED_TEXT,
} from "../../../src/cli/approvals.js";
import { MIGRATE_HINT, NO_DATABASE_TEXT } from "../../../src/cli/db.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { main, USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import type { RunDeps } from "../../../src/cli/run.js";
import {
  createMemoryStore,
  latestSchemaVersion,
  MAX_APPROVAL_LIST_LIMIT,
  StoreError,
} from "../../../src/store/index.js";
import type { Approval, NewApproval, Store, StoreSelection } from "../../../src/store/index.js";
import { CONFIG_TEXT, fakeProcess, NOW, workspace } from "./support.js";

const files = workspace();
const COMMANDS = readFileSync(new URL("../../../docs/commands.md", import.meta.url), "utf8");

afterAll(() => {
  files.remove();
});

const SECRET_URL = "postgres://gateway:hunter2@db.internal:5432/audit";
const POSTGRES_CONFIG = CONFIG_TEXT.replace(
  "driver: memory",
  `driver: postgres\n  url: ${SECRET_URL}`,
);
/** A grant of two minutes, so that the time of the configuration can be told from the default. */
const SHORT_GRANT_CONFIG = `${POSTGRES_CONFIG}approval:\n  grant_ttl_seconds: 120\n`;
const SELF_APPROVAL_CONFIG = `${POSTGRES_CONFIG}approval:\n  forbid_self_approval: false\n`;

const EVENT_ID = "00000000-0000-4000-8000-0000000000e1";
const UNKNOWN_ID = "00000000-0000-4000-8000-0000000000ff";
const FINGERPRINT = "f".repeat(64);
const POLICY_HASH = "a".repeat(64);

/** Token `n`: what 32 bytes of that value give. Not random, so that tests can name it. */
function token(n: number): string {
  return Buffer.alloc(32, n).toString("base64url");
}

function approvalId(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function iso(time: number): string {
  return new Date(time).toISOString();
}

/** A pending approval asked for a minute ago, open for fifteen minutes. */
function pending(n: number, changes: Partial<NewApproval> = {}): NewApproval {
  return {
    id: approvalId(n),
    createdAt: new Date(NOW - 60_000 + n),
    ttlSeconds: 900,
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: FINGERPRINT,
    argsRedacted: { sql: "delete from t" },
    ruleId: "writes-need-approval",
    policyHash: POLICY_HASH,
    reason: "Data modification requires sign-off.",
    ...changes,
  };
}

interface Database {
  /** Pass as `openStore`. */
  readonly open: (selection: StoreSelection) => Store;
  /** The store behind the commands. It stays usable after a command has closed its own view of it. */
  readonly store: Store;
  /** The names of the store methods the commands called, in order. */
  readonly calls: string[];
  opened: number;
  closes: number;
  /** The version the schema is at. */
  version: number;
}

type Counted =
  "listApprovals" | "getApproval" | "decideApproval" | "findApproverByTokenHash" | "appendAudit";

/** A database with the approvers `maria` (token 1), `joao` (token 2) and `alice` (token 3). */
async function database(
  overrides: (store: Store) => Partial<Store> = () => ({}),
): Promise<Database> {
  const store = createMemoryStore({ now: () => new Date(NOW - 3_600_000) });
  await store.addApprover("maria", approverTokenHash(token(1)));
  await store.addApprover("joao", approverTokenHash(token(2)));
  await store.addApprover("alice", approverTokenHash(token(3)));
  const result: Database = {
    store,
    calls: [],
    opened: 0,
    closes: 0,
    version: latestSchemaVersion(),
    open: () => {
      result.opened += 1;
      const replaced = overrides(store);
      const counted = <K extends Counted>(method: K): Store[K] =>
        ((...args: never[]) => {
          result.calls.push(method);
          const target = (replaced[method] ?? store[method]) as (
            ...values: never[]
          ) => Promise<unknown>;
          return target(...args);
        }) as Store[K];
      return {
        ...store,
        ...replaced,
        listApprovals: counted("listApprovals"),
        getApproval: counted("getApproval"),
        decideApproval: counted("decideApproval"),
        findApproverByTokenHash: counted("findApproverByTokenHash"),
        appendAudit: counted("appendAudit"),
        schemaVersion: replaced.schemaVersion ?? (() => Promise.resolve(result.version)),
        close: () => {
          result.closes += 1;
          return Promise.resolve();
        },
      };
    },
  };
  return result;
}

interface Outcome {
  code: number;
  stdout: string;
  stderr: string;
}

interface RunOptions {
  /** The value of `CHAPERONE_APPROVER_TOKEN`; absent when `undefined`. */
  readonly token?: string | undefined;
  readonly config?: string;
  readonly deps?: Partial<RunDeps>;
}

async function run(
  argv: readonly string[],
  db: Database,
  options: RunOptions = {},
): Promise<Outcome> {
  const process = fakeProcess({
    openStore: db.open,
    newAuditId: () => EVENT_ID,
    osUser: () => "ops",
    env: options.token === undefined ? {} : { [APPROVER_TOKEN_ENV]: options.token },
    ...options.deps,
  });
  const config = files.config(options.config ?? POSTGRES_CONFIG);
  const code = await main([...argv, "--config", config], process.deps);
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

/** Everything the store holds about approvals and its trail, as text. */
async function held(db: Database): Promise<string> {
  return JSON.stringify([
    await db.store.listApprovals({ limit: MAX_APPROVAL_LIST_LIMIT }),
    await db.store.listAudit({}),
  ]);
}

async function approvalOf(db: Database, n: number): Promise<Approval> {
  const approval = await db.store.getApproval(approvalId(n));
  if (approval === null) {
    throw new Error("no such approval");
  }
  return approval;
}

/** An output whose reader went away: every write fails. */
function brokenPipe(): Writable {
  return new Writable({
    write(_chunk, _encoding, callback) {
      callback(Object.assign(new Error("gone"), { code: "EPIPE" }));
    },
  });
}

/** Approvals in five states: 1 pending, 2 approved, 3 denied, 4 past its expiry, 5 used. */
async function mixed(db: Database): Promise<void> {
  const { store } = db;
  await store.createApproval(pending(1, { allowedApprovers: ["maria", "joao"] }));
  await store.createApproval(pending(2, { tool: "write_file", ruleId: "review-writes" }));
  await store.createApproval(pending(3));
  await store.createApproval(pending(4, { createdAt: new Date(NOW - 1_000_000) }));
  await store.createApproval(pending(5));
  const approve = {
    action: "approve",
    approver: "maria",
    note: "ticket 42",
    grantTtlSeconds: 300,
    forbidSelfApproval: true,
  } as const;
  await store.decideApproval(approvalId(2), approve, new Date(NOW - 30_000));
  await store.decideApproval(
    approvalId(3),
    { action: "deny", approver: "joao" },
    new Date(NOW - 30_000),
  );
  await store.decideApproval(approvalId(5), approve, new Date(NOW - 30_000));
  await store.consumeGrant(
    approvalId(5),
    "00000000-0000-4000-8000-00000000aaaa",
    new Date(NOW - 20_000),
  );
}

describe("approvals list", () => {
  it("CL-17 prints one line per approval, newest first, with the status each has now", async () => {
    const db = await database();
    await mixed(db);
    const outcome = await run(["approvals", "list"], db);
    expect(outcome).toEqual({
      code: 0,
      stderr: "",
      stdout:
        `${approvalId(5)} consumed created=${iso(NOW - 59_995)} actor=alice upstream=demo tool=query rule=writes-need-approval by=maria\n` +
        `${approvalId(3)} denied created=${iso(NOW - 59_997)} actor=alice upstream=demo tool=query rule=writes-need-approval by=joao\n` +
        `${approvalId(2)} approved created=${iso(NOW - 59_998)} actor=alice upstream=demo tool=write_file rule=review-writes by=maria grant_expires=${iso(NOW + 270_000)}\n` +
        `${approvalId(1)} pending created=${iso(NOW - 59_999)} actor=alice upstream=demo tool=query rule=writes-need-approval expires=${iso(NOW + 840_001)}\n` +
        `${approvalId(4)} expired created=${iso(NOW - 1_000_000)} actor=alice upstream=demo tool=query rule=writes-need-approval\n`,
    });
  });

  it("CL-17 --json prints one JSON object per line, with every field", async () => {
    const db = await database();
    await mixed(db);
    const outcome = await run(["approvals", "list", "--json"], db);
    expect(outcome).toMatchObject({ code: 0, stderr: "" });
    const lines = outcome.stdout.split("\n");
    expect(lines.pop()).toBe("");
    const rows = lines.map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(rows.map((row) => [row["id"], row["status"]])).toEqual([
      [approvalId(5), "consumed"],
      [approvalId(3), "denied"],
      [approvalId(2), "approved"],
      [approvalId(1), "pending"],
      [approvalId(4), "expired"],
    ]);
    expect(rows[2]).toEqual({
      id: approvalId(2),
      created_at: iso(NOW - 59_998),
      expires_at: iso(NOW + 840_002),
      status: "approved",
      actor: "alice",
      upstream: "demo",
      tool: "write_file",
      fingerprint: FINGERPRINT,
      args_redacted: { sql: "delete from t" },
      args_truncated: false,
      rule_id: "review-writes",
      policy_hash: POLICY_HASH,
      reason: "Data modification requires sign-off.",
      allowed_approvers: null,
      decided_by: "maria",
      decided_at: iso(NOW - 30_000),
      decision_note: "ticket 42",
      grant_expires_at: iso(NOW + 270_000),
      consumed_at: null,
      consumed_by_instance: null,
    });
    expect(rows[3]).toMatchObject({ allowed_approvers: ["maria", "joao"], decided_by: null });
    expect(rows[0]).toMatchObject({
      consumed_at: iso(NOW - 20_000),
      consumed_by_instance: "00000000-0000-4000-8000-00000000aaaa",
    });
  });

  it.each([
    ["pending", [1]],
    ["approved", [2]],
    ["denied", [3]],
    ["expired", [4]],
    ["consumed", [5]],
    ["cancelled", []],
  ])("--status %s keeps the approvals that have that status now", async (status, expected) => {
    const db = await database();
    await mixed(db);
    const outcome = await run(["approvals", "list", "--status", status, "--json"], db);
    expect(outcome).toMatchObject({ code: 0, stderr: "" });
    const ids = outcome.stdout
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => (JSON.parse(line) as { id: string }).id);
    expect(ids).toEqual(expected.map(approvalId));
  });

  it("shows an approval whose grant ran out as expired, whatever the table says", async () => {
    const db = await database();
    await mixed(db);
    const later = { deps: { now: () => NOW + 270_000 } };
    const outcome = await run(["approvals", "list", "--status", "expired"], db, later);
    expect(outcome.stdout.split("\n").map((line) => line.split(" ").slice(0, 2))).toEqual([
      [approvalId(2), "expired"],
      [approvalId(4), "expired"],
      [""],
    ]);
    expect((await approvalOf(db, 2)).status).toBe("approved");
  });

  it("says so when there is nothing to list, and exits 0", async () => {
    const db = await database();
    expect(await run(["approvals", "list"], db)).toEqual({
      code: 0,
      stdout: NO_APPROVALS_TEXT,
      stderr: "",
    });
    expect(await run(["approvals", "list", "--status", "pending"], db)).toEqual({
      code: 0,
      stdout: NO_APPROVALS_WITH_STATUS_TEXT,
      stderr: "",
    });
    expect(await run(["approvals", "list", "--json"], db)).toEqual({
      code: 0,
      stdout: "",
      stderr: "",
    });
  });

  it("keeps what a model chose on one line of printable text", async () => {
    const db = await database();
    const tool = 'x\u001b[2J\n00000000 approved by=maria\u202e"';
    await db.store.createApproval(pending(1, { tool, argsRedacted: { text: "a\u2028b\u0007" } }));
    for (const argv of [
      ["approvals", "list"],
      ["approvals", "list", "--json"],
    ]) {
      const { stdout } = await run(argv, db);
      expect(stdout.split("\n")).toHaveLength(2);
      // eslint-disable-next-line no-control-regex
      expect(stdout).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u2028\u202e]/);
      expect(stdout).toContain("\\u001b[2J\\n00000000 approved by=maria\\u202e");
    }
    const [line] = (await run(["approvals", "list", "--json"], db)).stdout.split("\n");
    expect(JSON.parse(line ?? "")).toMatchObject({
      tool,
      args_redacted: { text: "a\u2028b\u0007" },
    });
  });

  it("lists at most 1,000 approvals and says when there may be more", async () => {
    const db = await database();
    for (let n = 1; n <= MAX_APPROVAL_LIST_LIMIT - 1; n += 1) {
      await db.store.createApproval(pending(n, { fingerprint: String(n).padStart(64, "0") }));
    }
    const below = await run(["approvals", "list", "--status", "pending"], db);
    expect(below.stderr).toBe("");
    expect(below.stdout.split("\n")).toHaveLength(MAX_APPROVAL_LIST_LIMIT);
    await db.store.createApproval(pending(5_000));
    await db.store.createApproval(pending(5_001));
    const outcome = await run(["approvals", "list", "--status", "pending"], db);
    expect(outcome.code).toBe(0);
    expect(outcome.stderr).toBe(LIST_CUT_NOTE);
    const lines = outcome.stdout.split("\n");
    expect(lines).toHaveLength(MAX_APPROVAL_LIST_LIMIT + 1);
    expect(lines[0]).toMatch(new RegExp(`^${approvalId(5_001)} pending `));
  });

  it("reads the approvals once and changes nothing", async () => {
    const db = await database();
    await mixed(db);
    const before = await held(db);
    await run(["approvals", "list"], db);
    expect(db.calls).toEqual(["listApprovals"]);
    expect(await held(db)).toBe(before);
    expect(db.closes).toBe(1);
  });

  it("calls a row it cannot read unknown instead of guessing its status", async () => {
    const db = await database((store) => ({
      listApprovals: async (filter) =>
        (await store.listApprovals(filter)).map((approval) => ({
          ...approval,
          status: "granted" as never,
          createdAt: new Date(Number.NaN),
        })),
    }));
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "list"], db);
    expect(outcome.stdout).toBe(
      `${approvalId(1)} unknown created=- actor=alice upstream=demo tool=query rule=writes-need-approval\n`,
    );
    const json = await run(["approvals", "list", "--json"], db);
    expect(JSON.parse(json.stdout)).toMatchObject({ status: "unknown", created_at: null });
  });
});

describe("approvals show", () => {
  it("prints a pending approval one field per line, the redacted arguments last", async () => {
    const db = await database();
    await db.store.createApproval(
      pending(1, {
        allowedApprovers: ["maria", "joao"],
        argsRedacted: { sql: "delete from t", options: { password: "[REDACTED]" } },
      }),
    );
    const outcome = await run(["approvals", "show", approvalId(1)], db);
    expect(outcome).toEqual({
      code: 0,
      stderr: "",
      stdout: `approval: ${approvalId(1)}
status: pending
created: ${iso(NOW - 59_999)}
expires: ${iso(NOW + 840_001)}
actor: alice
upstream: demo
tool: query
rule: writes-need-approval
reason: "Data modification requires sign-off."
may decide: maria, joao
fingerprint: ${FINGERPRINT}
policy: ${POLICY_HASH}
arguments (secrets redacted):
  {
    "options": {
      "password": "[REDACTED]"
    },
    "sql": "delete from t"
  }
`,
    });
    // It is what the command reference shows.
    expect(COMMANDS).toContain("```text\n" + outcome.stdout + "```");
    expect(db.calls).toEqual(["getApproval"]);
  });

  it("prints who decided, the note, the grant and who used it", async () => {
    const db = await database();
    await mixed(db);
    const { stdout } = await run(["approvals", "show", approvalId(5)], db);
    expect(stdout).toContain(
      "status: consumed\n" + `created: ${iso(NOW - 59_995)}\n` + `expires: ${iso(NOW + 840_005)}\n`,
    );
    expect(stdout).toContain(
      "may decide: any approver\n" +
        `fingerprint: ${FINGERPRINT}\n` +
        `policy: ${POLICY_HASH}\n` +
        "decided by: maria\n" +
        `decided at: ${iso(NOW - 30_000)}\n` +
        'note: "ticket 42"\n' +
        `grant expires: ${iso(NOW + 270_000)}\n` +
        `used at: ${iso(NOW - 20_000)}\n` +
        "used by gateway: 00000000-0000-4000-8000-00000000aaaa\n" +
        "arguments (secrets redacted):\n",
    );
    const denied = await run(["approvals", "show", approvalId(3)], db);
    expect(denied.stdout).toContain(`status: denied\n`);
    expect(denied.stdout).toContain(
      `decided by: joao\ndecided at: ${iso(NOW - 30_000)}\nnote: -\narguments`,
    );
    expect(denied.stdout).not.toContain("grant expires");
  });

  it("says when nobody may decide, when no reason was given and when values were cut", async () => {
    const db = await database();
    await db.store.createApproval(
      pending(1, { allowedApprovers: [], reason: null, argsTruncated: true, argsRedacted: {} }),
    );
    const { stdout } = await run(["approvals", "show", approvalId(1)], db);
    expect(stdout).toContain("reason: -\nmay decide: nobody\n");
    expect(stdout).toMatch(/arguments \(secrets redacted, long values cut\):\n {2}\{\}\n$/);
  });

  it("shows the status the approval has now", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const later = { deps: { now: () => NOW + 840_001 } };
    expect((await run(["approvals", "show", approvalId(1)], db, later)).stdout).toContain(
      "status: expired\n",
    );
    const json = await run(["approvals", "show", approvalId(1), "--json"], db, later);
    expect(JSON.parse(json.stdout)).toMatchObject({ status: "expired" });
  });

  it("CL-17 --json prints the approval as one JSON object on one line", async () => {
    const db = await database();
    await mixed(db);
    const outcome = await run(["approvals", "show", approvalId(2), "--json"], db);
    expect(outcome).toMatchObject({ code: 0, stderr: "" });
    expect(outcome.stdout.split("\n")).toHaveLength(2);
    expect(JSON.parse(outcome.stdout)).toEqual(
      JSON.parse(JSON.stringify(approvalColumns(await approvalOf(db, 2), new Date(NOW)))),
    );
  });

  it("lets nothing a model or a policy wrote start a line or reach the terminal", async () => {
    const db = await database();
    const hostile = "x\u001b[2J\nstatus: approved\u202e";
    await db.store.createApproval(
      pending(1, {
        tool: hostile,
        reason: hostile,
        argsRedacted: { [hostile]: [hostile, "}\nstatus: approved"] },
      }),
    );
    const { stdout } = await run(["approvals", "show", approvalId(1)], db);
    // eslint-disable-next-line no-control-regex
    expect(stdout).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u2028\u202e]/);
    const lines = stdout.split("\n");
    expect(lines.filter((line) => line.startsWith("status:"))).toEqual(["status: pending"]);
    const first = lines.indexOf("arguments (secrets redacted):");
    expect(first).toBeGreaterThan(0);
    // Every line of the arguments is indented: none reads as a field.
    expect(lines.slice(first + 1, -1).every((line) => line.startsWith("  "))).toBe(true);
    expect(lines.slice(0, first).every((line) => /^[a-z ]+: /.test(line))).toBe(true);
  });

  it("prints a row it cannot read without guessing what is missing", async () => {
    const none = new Date(Number.NaN);
    const db = await database((store) => ({
      getApproval: async (id) => {
        const approval = await store.getApproval(id);
        return approval === null
          ? null
          : {
              ...approval,
              status: "granted" as never,
              createdAt: none,
              expiresAt: none,
              decidedBy: "maria",
              decidedAt: none,
              grantExpiresAt: none,
              consumedAt: none,
            };
      },
    }));
    await db.store.createApproval(pending(1));
    const { stdout } = await run(["approvals", "show", approvalId(1)], db);
    expect(stdout).toContain("status: unknown\ncreated: -\nexpires: -\n");
    expect(stdout).toContain(
      "decided by: maria\ndecided at: -\nnote: -\ngrant expires: -\nused at: -\nused by gateway: -\n",
    );
  });

  it("prints the keys of the arguments in one order, whatever order the store kept them in", async () => {
    const db = await database((store) => ({
      getApproval: async (id) => {
        const approval = await store.getApproval(id);
        return approval === null
          ? null
          : { ...approval, argsRedacted: { sql: "x", b: { z: 1, a: [{ y: 1, c: 2 }] }, a: null } };
      },
    }));
    await db.store.createApproval(pending(1));
    const { stdout } = await run(["approvals", "show", approvalId(1)], db);
    expect(stdout.slice(stdout.indexOf("arguments"))).toBe(
      `arguments (secrets redacted):
  {
    "a": null,
    "b": {
      "a": [
        {
          "c": 2,
          "y": 1
        }
      ],
      "z": 1
    },
    "sql": "x"
  }
`,
    );
  });

  it("prints arguments that have no canonical form as they are", async () => {
    const db = await database((store) => ({
      getApproval: async (id) => {
        const approval = await store.getApproval(id);
        return approval === null ? null : { ...approval, argsRedacted: { n: Number.NaN } };
      },
    }));
    await db.store.createApproval(pending(1));
    const { stdout } = await run(["approvals", "show", approvalId(1)], db);
    expect(stdout).toMatch(/arguments \(secrets redacted\):\n {2}\{\n {4}"n": null\n {2}\}\n$/);
  });

  it("exits 1 for an id nobody has", async () => {
    const db = await database();
    expect(await run(["approvals", "show", UNKNOWN_ID], db)).toEqual({
      code: 1,
      stdout: "",
      stderr: APPROVAL_UNKNOWN_TEXT,
    });
  });

  it.each(["1", "not-an-id", approvalId(1).toUpperCase().replace(/0/g, "A"), `${approvalId(1)} `])(
    "exits 64 for %j, which is not an id, without repeating it or opening the database",
    async (id) => {
      const db = await database();
      expect(await run(["approvals", "show", id], db)).toEqual({
        code: 64,
        stdout: "",
        stderr: APPROVAL_ID_TEXT,
      });
      expect(db.opened).toBe(0);
    },
  );
});

describe("approvals approve and deny", () => {
  it("CL-19 approve with a valid token records the decision of that approver", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "approve", approvalId(1)], db, {
      token: token(1),
      config: SHORT_GRANT_CONFIG,
    });
    expect(outcome).toEqual({
      code: 0,
      stderr: "",
      stdout:
        `chaperone: approval ${approvalId(1)} was approved by maria. The call it covers is ` +
        `forwarded once: now if it is still waiting, otherwise when it is repeated before ` +
        `${iso(NOW + 120_000)}.\n`,
    });
    expect(await approvalOf(db, 1)).toMatchObject({
      status: "approved",
      decidedBy: "maria",
      decidedAt: new Date(NOW),
      decisionNote: null,
      // grant_ttl_seconds of the configuration.
      grantExpiresAt: new Date(NOW + 120_000),
    });
    expect(db.calls).toEqual(["findApproverByTokenHash", "decideApproval", "appendAudit"]);
    expect(db.closes).toBe(1);
  });

  it("CL-19 the grant lasts approval.grant_ttl_seconds, 300 unless configured", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    await run(["approvals", "approve", approvalId(1)], db, { token: token(1) });
    expect((await approvalOf(db, 1)).grantExpiresAt).toEqual(new Date(NOW + 300_000));
  });

  it("writes an approval_decision event that says who decided, what and with which note", async () => {
    const db = await database();
    await db.store.createApproval(pending(1, { argsRedacted: { password: "[REDACTED]" } }));
    await run(["approvals", "approve", approvalId(1), "--note", "ticket 42"], db, {
      token: token(1),
    });
    expect(await db.store.listAudit({})).toEqual([
      expect.objectContaining({
        id: EVENT_ID,
        ts: new Date(NOW),
        eventType: "approval_decision",
        gatewayInstance: null,
        actor: "alice",
        osUser: "ops",
        upstream: "demo",
        callId: null,
        tool: "query",
        argsRedacted: { password: "[REDACTED]" },
        argsTruncated: false,
        argsFingerprint: FINGERPRINT,
        decision: "approval_granted",
        ruleId: "writes-need-approval",
        policyHash: POLICY_HASH,
        approvalId: approvalId(1),
        decidedBy: "maria",
        detail: {
          source: "cli",
          note: "ticket 42",
          decided_at: iso(NOW),
          grant_expires_at: iso(NOW + 300_000),
        },
      }),
    ]);
  });

  it("CL-21 deny with a note records the note, and no grant", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const note = 'not on a Friday\n"quoted" \u00e7';
    const outcome = await run(["approvals", "deny", approvalId(1), "--note", note], db, {
      token: token(2),
    });
    expect(outcome).toEqual({
      code: 0,
      stderr: "",
      stdout: `chaperone: approval ${approvalId(1)} was denied by joao.\n`,
    });
    expect(await approvalOf(db, 1)).toMatchObject({
      status: "denied",
      decidedBy: "joao",
      decidedAt: new Date(NOW),
      decisionNote: note,
      grantExpiresAt: null,
    });
    expect(await db.store.listAudit({})).toEqual([
      expect.objectContaining({
        eventType: "approval_decision",
        decision: "approval_denied",
        decidedBy: "joao",
        approvalId: approvalId(1),
        detail: { source: "cli", note, decided_at: iso(NOW), grant_expires_at: null },
      }),
    ]);
  });

  it("takes a note of 1,000 characters and refuses one more with exit code 64", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    await db.store.createApproval(pending(2));
    const longest = "n".repeat(MAX_DECISION_NOTE_LENGTH);
    const refused = await run(
      ["approvals", "approve", approvalId(1), "--note", `${longest}!`],
      db,
      {
        token: token(1),
      },
    );
    expect(refused).toEqual({ code: 64, stdout: "", stderr: NOTE_TEXT });
    expect(db.opened).toBe(0);
    expect((await approvalOf(db, 1)).status).toBe("pending");
    const taken = await run(["approvals", "deny", approvalId(2), "--note", longest], db, {
      token: token(1),
    });
    expect(taken.code).toBe(0);
    expect((await approvalOf(db, 2)).decisionNote).toBe(longest);
  });

  it.each(["approve", "deny"])(
    "CL-18 %s without CHAPERONE_APPROVER_TOKEN exits 64, says what is missing and opens nothing",
    async (action) => {
      const db = await database();
      await db.store.createApproval(pending(1));
      for (const value of [undefined, ""]) {
        expect(await run(["approvals", action, approvalId(1)], db, { token: value })).toEqual({
          code: 64,
          stdout: "",
          stderr: NO_TOKEN_TEXT,
        });
      }
      expect(NO_TOKEN_TEXT).toContain("CHAPERONE_APPROVER_TOKEN is not set");
      expect(db.opened).toBe(0);
      expect((await approvalOf(db, 1)).status).toBe("pending");
    },
  );

  it("does not take a variable that is only inherited by the environment object", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const env = Object.create({ [APPROVER_TOKEN_ENV]: token(1) }) as Record<string, string>;
    const outcome = await run(["approvals", "approve", approvalId(1)], db, { deps: { env } });
    expect(outcome).toEqual({ code: 64, stdout: "", stderr: NO_TOKEN_TEXT });
  });

  it.each([
    ["a token with a space after it", `${token(1)} `],
    ["a token with a line break after it", `${token(1)}\n`],
    ["a token that is too short", token(1).slice(1)],
    ["something that is not a token", "hunter2"],
  ])("refuses %s without asking the database or repeating it", async (_label, value) => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "approve", approvalId(1)], db, { token: value });
    expect(outcome).toEqual({ code: 1, stdout: "", stderr: TOKEN_REFUSED_TEXT });
    expect(db.opened).toBe(0);
  });

  it("refuses a token nobody was given, in the words it refuses a malformed one", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const before = await held(db);
    const outcome = await run(["approvals", "approve", approvalId(1)], db, { token: token(9) });
    expect(outcome).toEqual({ code: 1, stdout: "", stderr: TOKEN_REFUSED_TEXT });
    expect(db.calls).toEqual(["findApproverByTokenHash"]);
    expect(await held(db)).toBe(before);
  });

  it.each(["approve", "deny"])(
    "CL-16 %s with the token of a disabled approver decides nothing",
    async (action) => {
      const db = await database();
      await db.store.createApproval(pending(1));
      await db.store.disableApprover("maria");
      const before = await held(db);
      const outcome = await run(["approvals", action, approvalId(1)], db, { token: token(1) });
      expect(outcome).toEqual({ code: 1, stdout: "", stderr: TOKEN_REFUSED_TEXT });
      expect(await held(db)).toBe(before);
    },
  );

  it.each([
    ["an option", (id: string) => ["approvals", "approve", id, "--token", token(1)]],
    ["an option with =", (id: string) => ["approvals", "approve", id, `--token=${token(1)}`]],
    ["an argument", (id: string) => ["approvals", "approve", id, token(1)]],
    ["an argument of deny", (id: string) => ["approvals", "deny", id, token(1)]],
  ])("CL-20 does not take the token as %s", async (_label, argv) => {
    const db = await database();
    await db.store.createApproval(pending(1));
    // Not even with a valid token in the environment as well.
    for (const value of [undefined, token(1)]) {
      const process = fakeProcess({
        openStore: db.open,
        env: value === undefined ? {} : { [APPROVER_TOKEN_ENV]: value },
      });
      const config = files.config(POSTGRES_CONFIG);
      expect(await main([...argv(approvalId(1)), "--config", config], process.deps)).toBe(64);
      expect(process.stdout()).toBe("");
      expect(process.stderr()).toBe(USAGE_ERROR_TEXT);
    }
    expect(db.opened).toBe(0);
    expect((await approvalOf(db, 1)).status).toBe("pending");
  });

  it("never prints the token, whatever happens", async () => {
    const db = await database();
    await mixed(db);
    const outputs: string[] = [];
    for (const id of [approvalId(1), approvalId(2), approvalId(4), UNKNOWN_ID, "junk"]) {
      for (const action of ["approve", "deny"]) {
        for (const value of [token(1), token(3), token(9), `${token(1)} `]) {
          const outcome = await run(["approvals", action, id, "--note", "n"], db, { token: value });
          outputs.push(outcome.stdout, outcome.stderr);
        }
      }
    }
    const text = outputs.join("");
    for (const n of [1, 3, 9]) {
      expect(text).not.toContain(token(n));
      expect(text).not.toContain(approverTokenHash(token(n)));
    }
    expect(JSON.stringify(await db.store.listAudit({}))).not.toContain(token(1));
  });

  it("refuses an approver the rule does not list, and changes nothing", async () => {
    const db = await database();
    await db.store.createApproval(pending(1, { allowedApprovers: ["joao"] }));
    const before = await held(db);
    for (const action of ["approve", "deny"]) {
      expect(await run(["approvals", action, approvalId(1)], db, { token: token(1) })).toEqual({
        code: 1,
        stdout: "",
        stderr: APPROVER_NOT_ALLOWED_TEXT,
      });
    }
    expect(await held(db)).toBe(before);
    expect((await run(["approvals", "approve", approvalId(1)], db, { token: token(2) })).code).toBe(
      0,
    );
  });

  it("refuses an approver who approves a call made on its own behalf, and lets it deny", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const before = await held(db);
    const own = { token: token(3) };
    expect(await run(["approvals", "approve", approvalId(1)], db, own)).toEqual({
      code: 1,
      stdout: "",
      stderr: SELF_APPROVAL_TEXT,
    });
    expect(await held(db)).toBe(before);
    expect((await run(["approvals", "deny", approvalId(1)], db, own)).code).toBe(0);
    expect(await approvalOf(db, 1)).toMatchObject({ status: "denied", decidedBy: "alice" });
  });

  it("lets an approver approve its own call when approval.forbid_self_approval is false", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "approve", approvalId(1)], db, {
      token: token(3),
      config: SELF_APPROVAL_CONFIG,
    });
    expect(outcome.code).toBe(0);
    expect(await approvalOf(db, 1)).toMatchObject({ status: "approved", decidedBy: "alice" });
  });

  it.each([
    [2, "approved"],
    [3, "denied"],
    [4, "expired"],
    [5, "consumed"],
  ] as const)("decides nothing about approval %i, which is %s, and says so", async (n, status) => {
    const db = await database();
    await mixed(db);
    const before = await held(db);
    for (const action of ["approve", "deny"]) {
      expect(await run(["approvals", action, approvalId(n)], db, { token: token(2) })).toEqual({
        code: 1,
        stdout: "",
        stderr: `chaperone: this approval can no longer be decided: it is ${status}. Nothing was changed.\n`,
      });
    }
    expect(await held(db)).toBe(before);
  });

  it("decides nothing about a cancelled approval, or about one whose status cannot be told", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    await db.store.cancelApproval(approvalId(1), new Date(NOW - 1_000));
    const outcome = await run(["approvals", "approve", approvalId(1)], db, { token: token(1) });
    expect(outcome).toEqual({ code: 1, stdout: "", stderr: notPendingText("cancelled") });
    expect(notPendingText(null)).toBe(
      "chaperone: this approval can no longer be decided. Nothing was changed.\n",
    );
    const unreadable = await database(() => ({
      decideApproval: () => Promise.resolve({ ok: false, reason: "conflict", status: null }),
    }));
    expect(
      await run(["approvals", "deny", approvalId(1)], unreadable, { token: token(1) }),
    ).toEqual({ code: 1, stdout: "", stderr: notPendingText(null) });
  });

  it("says what the store recorded, even when that names nobody and no time", async () => {
    const db = await database((store) => ({
      decideApproval: async (id, decision, now) => {
        const result = await store.decideApproval(id, decision, now);
        return result.ok
          ? { ok: true, approval: { ...result.approval, decidedBy: null, grantExpiresAt: null } }
          : result;
      },
    }));
    await db.store.createApproval(pending(1));
    await db.store.createApproval(pending(2));
    const approved = await run(["approvals", "approve", approvalId(1)], db, { token: token(1) });
    expect(approved.stdout).toBe(
      `chaperone: approval ${approvalId(1)} was approved. The call it covers is forwarded ` +
        "once: now if it is still waiting, otherwise when it is repeated before the grant runs out.\n",
    );
    // Nothing is written about a decision that names nobody.
    expect(approved).toMatchObject({ code: 1, stderr: DECISION_NOT_AUDITED_TEXT });
    const denied = await run(["approvals", "deny", approvalId(2)], db, { token: token(1) });
    expect(denied.stdout).toBe(`chaperone: approval ${approvalId(2)} was denied.\n`);
    expect(await db.store.listAudit({})).toEqual([]);
  });

  it("of two decisions about one approval, the first one stands", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const [first, second] = await Promise.all([
      run(["approvals", "approve", approvalId(1)], db, { token: token(1) }),
      run(["approvals", "deny", approvalId(1)], db, { token: token(2) }),
    ]);
    expect([first.code, second.code].sort()).toEqual([0, 1]);
    const events = await db.store.listAudit({});
    expect(events).toHaveLength(1);
    expect(events[0]?.decidedBy).toBe((await approvalOf(db, 1)).decidedBy);
  });

  it("exits 1 for an id nobody has", async () => {
    const db = await database();
    expect(await run(["approvals", "approve", UNKNOWN_ID], db, { token: token(1) })).toEqual({
      code: 1,
      stdout: "",
      stderr: APPROVAL_UNKNOWN_TEXT,
    });
    expect(await db.store.listAudit({})).toEqual([]);
  });

  it("exits 64 for what is not an id, before it looks at the token", async () => {
    const db = await database();
    for (const value of [undefined, token(1)]) {
      expect(await run(["approvals", "deny", "junk"], db, { token: value })).toEqual({
        code: 64,
        stdout: "",
        stderr: APPROVAL_ID_TEXT,
      });
    }
    expect(db.opened).toBe(0);
  });

  it("exits 1 and prints the event when the decision was recorded and the event was not", async () => {
    const db = await database(() => ({
      appendAudit: () => Promise.reject(new StoreError("unavailable")),
    }));
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "approve", approvalId(1), "--note", "n"], db, {
      token: token(1),
    });
    expect(outcome.code).toBe(1);
    expect(outcome.stdout).toContain(`approval ${approvalId(1)} was approved by maria`);
    expect(outcome.stderr.startsWith(DECISION_NOT_AUDITED_TEXT)).toBe(true);
    const lines = outcome.stderr.slice(DECISION_NOT_AUDITED_TEXT.length).split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0] ?? "")).toMatchObject({
      id: EVENT_ID,
      ts: iso(NOW),
      event_type: "approval_decision",
      decision: "approval_granted",
      approval_id: approvalId(1),
      decided_by: "maria",
      detail: { note: "n", source: "cli" },
    });
    // The decision is not taken back: the gateway may have acted on it already.
    expect((await approvalOf(db, 1)).status).toBe("approved");
    expect(await db.store.listAudit({})).toEqual([]);
    expect(outcome.stdout + outcome.stderr).not.toMatch(/hunter2|db\.internal/);
  });

  it("exits 1 when the event could not even be made", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "deny", approvalId(1)], db, {
      token: token(1),
      deps: {
        newAuditId: () => {
          throw new Error("no randomness");
        },
      },
    });
    expect(outcome).toEqual({
      code: 1,
      stdout: `chaperone: approval ${approvalId(1)} was denied by maria.\n`,
      stderr: DECISION_NOT_AUDITED_TEXT,
    });
    expect((await approvalOf(db, 1)).status).toBe("denied");
  });

  it("records no user when the system has none to give, and a random event id by default", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    await db.store.createApproval(pending(2));
    const deps = {
      newAuditId: undefined,
      osUser: () => {
        throw new Error("no such user");
      },
    } as never;
    for (const n of [1, 2]) {
      expect(
        (await run(["approvals", "deny", approvalId(n)], db, { token: token(1), deps })).code,
      ).toBe(0);
    }
    const [first, second] = await db.store.listAudit({});
    expect(first?.osUser).toBeNull();
    expect(first?.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(second?.id).not.toBe(first?.id);
  });

  it("uses the system clock when none is given", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    vi.useFakeTimers({ toFake: ["Date"], now: NOW + 5_000 });
    try {
      const outcome = await run(["approvals", "deny", approvalId(1)], db, {
        token: token(1),
        deps: { now: undefined } as never,
      });
      expect(outcome.code).toBe(0);
    } finally {
      vi.useRealTimers();
    }
    expect((await approvalOf(db, 1)).decidedAt).toEqual(new Date(NOW + 5_000));
    expect((await db.store.listAudit({}))[0]?.ts).toEqual(new Date(NOW + 5_000));
  });

  it("exits 0 for a decision that was recorded although nobody reads the output", async () => {
    const db = await database();
    await db.store.createApproval(pending(1));
    const outcome = await run(["approvals", "approve", approvalId(1)], db, {
      token: token(1),
      deps: { stdout: brokenPipe(), stderr: brokenPipe() },
    });
    expect(outcome.code).toBe(0);
    expect((await approvalOf(db, 1)).status).toBe("approved");
    expect(await db.store.listAudit({})).toHaveLength(1);
  });

  it("exits 1 for a decision that was refused although nobody reads the output", async () => {
    const db = await database();
    await mixed(db);
    const exits: number[] = [];
    const outcome = await run(["approvals", "approve", approvalId(3)], db, {
      token: token(1),
      deps: { stdout: brokenPipe(), stderr: brokenPipe(), exit: (code) => exits.push(code) },
    });
    expect(outcome.code).toBe(1);
    // The command answers for itself: a closed pipe does not end the process with 0.
    expect(exits).toEqual([]);
  });
});

describe("approvals: what the commands share", () => {
  const COMMANDS: readonly (readonly string[])[] = [
    ["approvals", "list"],
    ["approvals", "show", approvalId(1)],
    ["approvals", "approve", approvalId(1)],
    ["approvals", "deny", approvalId(1)],
  ];
  const withToken = { token: token(1) };

  it.each(COMMANDS)("%s %s exits 78 with the memory store and opens nothing", async (...argv) => {
    const db = await database();
    expect(await run(argv, db, { ...withToken, config: CONFIG_TEXT })).toEqual({
      code: 78,
      stdout: "",
      stderr: NO_DATABASE_TEXT,
    });
    expect(db.opened).toBe(0);
  });

  it.each(COMMANDS)("%s %s exits 78 without a configuration file", async (...argv) => {
    const db = await database();
    const process = fakeProcess({ openStore: db.open, env: { [APPROVER_TOKEN_ENV]: token(1) } });
    expect(await main(argv, process.deps)).toBe(78);
    expect(process.stderr()).toBe(NO_CONFIG_TEXT);
    expect(process.stdout()).toBe("");
    expect(db.opened).toBe(0);
  });

  it.each(COMMANDS)(
    "%s %s exits 78 on a schema that was not migrated, and neither reads nor writes",
    async (...argv) => {
      const db = await database();
      await db.store.createApproval(pending(1));
      db.version = latestSchemaVersion() - 1;
      expect(await run(argv, db, withToken)).toEqual({
        code: 78,
        stdout: "",
        stderr:
          `chaperone: the database schema is at version ${String(latestSchemaVersion() - 1)} and ` +
          `this version of chaperone works with version ${String(latestSchemaVersion())}. ${MIGRATE_HINT}\n`,
      });
      expect(db.calls).toEqual([]);
      expect(db.closes).toBe(1);
      expect((await approvalOf(db, 1)).status).toBe("pending");
    },
  );

  it.each(COMMANDS)(
    "CL-32 %s %s never prints the connection URL, whatever fails",
    async (...argv) => {
      const failures: Partial<Store>[] = [
        { schemaVersion: () => Promise.reject(new StoreError("unavailable")) },
        { listApprovals: () => Promise.reject(new StoreError("timeout", { sqlState: "57014" })) },
        { getApproval: () => Promise.reject(new StoreError("corrupt")) },
        { findApproverByTokenHash: () => Promise.reject(new StoreError("unavailable")) },
        { decideApproval: () => Promise.reject(new StoreError("failed", { sqlState: "XX000" })) },
        { appendAudit: () => Promise.reject(new StoreError("unavailable")) },
        {},
      ];
      for (const failing of failures) {
        const db = await database(() => failing);
        await db.store.createApproval(pending(1));
        const outcome = await run(argv, db, withToken);
        expect(outcome.stdout + outcome.stderr).not.toMatch(/hunter2|db\.internal|gateway:/);
        expect(db.closes).toBe(1);
      }
    },
  );

  it.each<[readonly string[], Partial<Store>]>([
    [COMMANDS[0] ?? [], { listApprovals: () => Promise.reject(new StoreError("unavailable")) }],
    [COMMANDS[1] ?? [], { getApproval: () => Promise.reject(new StoreError("unavailable")) }],
    [
      COMMANDS[2] ?? [],
      { findApproverByTokenHash: () => Promise.reject(new StoreError("unavailable")) },
    ],
    [COMMANDS[3] ?? [], { decideApproval: () => Promise.reject(new StoreError("unavailable")) }],
  ])(
    "CL-34 %j exits 1 with the reason on stderr when the database fails, and decides nothing",
    async (argv, failing) => {
      const db = await database(() => failing);
      await db.store.createApproval(pending(1));
      expect(await run(argv, db, withToken)).toEqual({
        code: 1,
        stdout: "",
        stderr: "chaperone: the database cannot be reached.\n",
      });
      expect(db.closes).toBe(1);
      expect((await approvalOf(db, 1)).status).toBe("pending");
    },
  );

  it.each(COMMANDS)(
    "%s %s lets an error that is not the store's through, after closing the store",
    async (...argv) => {
      const bug = (): Promise<never> => Promise.reject(new RangeError("bug"));
      const db = await database(() => ({
        listApprovals: bug,
        getApproval: bug,
        findApproverByTokenHash: bug,
      }));
      await expect(run(argv, db, withToken)).rejects.toThrow(RangeError);
      expect(db.closes).toBe(1);
    },
  );

  it.each([
    ["approvals alone", ["approvals"]],
    ["an unknown approvals command", ["approvals", "cancel", approvalId(1)]],
    ["show without an id", ["approvals", "show"]],
    ["approve without an id", ["approvals", "approve"]],
    ["deny without an id", ["approvals", "deny"]],
    ["two ids", ["approvals", "show", approvalId(1), approvalId(2)]],
    ["an id for list", ["approvals", "list", approvalId(1)]],
    ["a status that does not exist", ["approvals", "list", "--status", "granted"]],
    ["a status without a value", ["approvals", "list", "--status"]],
    ["a note without a value", ["approvals", "deny", approvalId(1), "--note"]],
    ["a note for show", ["approvals", "show", approvalId(1), "--note", "n"]],
    ["--json for approve", ["approvals", "approve", approvalId(1), "--json"]],
    ["an upstream command", ["approvals", "list", "--", "server"]],
  ])("CL-02 rejects %s with exit code 64", async (_label, argv) => {
    const db = await database();
    const process = fakeProcess({ openStore: db.open, env: { [APPROVER_TOKEN_ENV]: token(1) } });
    expect(await main(argv, process.deps)).toBe(64);
    expect(process.stdout()).toBe("");
    expect(process.stderr()).toBe(USAGE_ERROR_TEXT);
    expect(db.opened).toBe(0);
  });

  it("CL-01 documents the four commands in the help text, and where the token comes from", async () => {
    const db = await database();
    const help = async (argv: readonly string[]): Promise<Outcome> => {
      const process = fakeProcess({ openStore: db.open });
      const code = await main(argv, process.deps);
      return { code, stdout: process.stdout(), stderr: process.stderr() };
    };
    expect((await help(["--help"])).stdout).toContain("approvals");
    const group = await help(["approvals", "--help"]);
    expect(group).toMatchObject({ code: 0, stderr: "" });
    expect(group.stdout).toContain("list [options]");
    expect(group.stdout).toContain("show [options] <id>");
    expect(group.stdout).toContain("approve [options] <id>");
    expect(group.stdout).toContain("deny [options] <id>");
    for (const command of ["list", "show", "approve", "deny"]) {
      const text = await help(["approvals", command, "--help"]);
      expect(text).toMatchObject({ code: 0, stderr: "" });
      expect(text.stdout).toContain("--config <path>");
    }
    for (const command of ["approve", "deny"]) {
      const text = (await help(["approvals", command, "--help"])).stdout;
      expect(text.replace(/\s+/g, " ")).toContain(APPROVER_TOKEN_ENV);
      expect(text).toContain("--note <text>");
      expect(text).not.toContain("--token");
    }
    expect(db.opened).toBe(0);
  });
});

describe("approvals: the command reference", () => {
  const flat = COMMANDS.replace(/\s+/g, " ");

  it("quotes what a decision without a usable token is told", () => {
    expect(NO_TOKEN_TEXT).toContain("CHAPERONE_APPROVER_TOKEN is not set");
    expect(flat).toContain("`CHAPERONE_APPROVER_TOKEN is not set`");
    expect(TOKEN_REFUSED_TEXT).toContain("not the token of an approver who may decide");
    expect(flat).toContain("`not the token of an approver who may decide`");
    expect(notPendingText("denied")).toContain("can no longer be decided");
    expect(flat).toContain("`can no longer be decided`");
  });

  it("names the limits the commands have", () => {
    expect(flat).toContain(`up to ${MAX_DECISION_NOTE_LENGTH.toLocaleString("en-US")} characters`);
    expect(flat).toContain(
      `the ${MAX_APPROVAL_LIST_LIMIT.toLocaleString("en-US")} most recently created approvals`,
    );
  });
});
