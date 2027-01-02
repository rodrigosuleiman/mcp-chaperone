import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { Writable } from "node:stream";

import { afterAll, describe, expect, it } from "vitest";

import { approverTokenHash, isApproverToken } from "../../../src/approval/index.js";
import {
  APPROVER_EXISTS_TEXT,
  APPROVER_NAME_TEXT,
  APPROVER_UNKNOWN_TEXT,
  NO_APPROVERS_TEXT,
  TOKEN_NOT_SHOWN_ACTIVE_TEXT,
  TOKEN_NOT_SHOWN_TEXT,
  TOKEN_ONCE_TEXT,
} from "../../../src/cli/approver.js";
import type { ApproverDeps } from "../../../src/cli/approver.js";
import { MIGRATE_HINT, NO_DATABASE_TEXT } from "../../../src/cli/db.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { main, USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import {
  createMemoryStore,
  latestSchemaVersion,
  MAX_APPROVERS,
  StoreError,
} from "../../../src/store/index.js";
import type { Approver, Store, StoreSelection } from "../../../src/store/index.js";
import { CONFIG_TEXT, fakeProcess, workspace } from "./support.js";

const files = workspace();

afterAll(() => {
  files.remove();
});

const SECRET_URL = "postgres://gateway:hunter2@db.internal:5432/audit";
const POSTGRES_CONFIG = CONFIG_TEXT.replace(
  "driver: memory",
  `driver: postgres\n  url: ${SECRET_URL}`,
);
const T0 = Date.parse("2026-12-01T00:00:00.000Z");

/** Token `n`: what 32 bytes of that value give. Not random, so that tests can name it. */
function token(n: number): string {
  return Buffer.alloc(32, n).toString("base64url");
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

interface Registry {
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

/**
 * A database of approvers whose clock moves one minute with each thing it
 * dates, with `overrides` in place of the store's own methods.
 */
function registry(overrides: (store: Store) => Partial<Store> = () => ({})): Registry {
  let minute = 0;
  const store = createMemoryStore({
    now: () => {
      minute += 1;
      return new Date(T0 + minute * 60_000);
    },
  });
  const result: Registry = {
    store,
    calls: [],
    opened: 0,
    closes: 0,
    version: latestSchemaVersion(),
    open: () => {
      result.opened += 1;
      const replaced = overrides(store);
      const counted = <K extends "addApprover" | "listApprovers" | "disableApprover">(
        method: K,
      ): Store[K] =>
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
        addApprover: counted("addApprover"),
        listApprovers: counted("listApprovers"),
        disableApprover: counted("disableApprover"),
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

async function run(
  argv: readonly string[],
  database: Registry,
  extra: Partial<ApproverDeps> = {},
  config: string = files.config(POSTGRES_CONFIG),
): Promise<Outcome> {
  const process = fakeProcess({ openStore: database.open });
  const code = await main([...argv, "--config", config], { ...process.deps, ...extra });
  return { code, stdout: process.stdout(), stderr: process.stderr() };
}

/** Everything the store holds about its approvers, as text. */
async function held(database: Registry): Promise<string> {
  return JSON.stringify(await database.store.listApprovers());
}

/** An output whose reader went away: every write fails. */
function brokenPipe(): Writable {
  return new Writable({
    write(_chunk, _encoding, callback) {
      callback(Object.assign(new Error("gone"), { code: "EPIPE" }));
    },
  });
}

describe("approver add", () => {
  it("CL-13 prints the token once, on stdout, and the store keeps only its SHA-256", async () => {
    const database = registry();
    const outcome = await run(["approver", "add", "maria"], database, {
      newToken: () => token(1),
    });

    expect(outcome).toEqual({
      code: 0,
      stdout: `approver: maria\ntoken: ${token(1)}\n${TOKEN_ONCE_TEXT}`,
      stderr: "",
    });
    expect(outcome.stdout.split(token(1))).toHaveLength(2);
    expect(await database.store.listApprovers()).toEqual([
      {
        id: expect.stringMatching(/^[0-9a-f-]{36}$/) as string,
        name: "maria",
        tokenHash: sha256(token(1)),
        createdAt: new Date(T0 + 60_000),
        disabledAt: null,
      },
    ]);
    expect(await held(database)).not.toContain(token(1));
    // What signing in and deciding will ask the store.
    expect(await database.store.findApproverByTokenHash(approverTokenHash(token(1)))).toMatchObject(
      { name: "maria" },
    );
    expect(database.calls).toEqual(["addApprover"]);
    expect(database.closes).toBe(1);
  });

  it("CL-13 makes a new random token for each approver", async () => {
    const database = registry();
    const tokens: string[] = [];
    for (const name of ["maria", "joao", "ana"]) {
      const outcome = await run(["approver", "add", name], database);
      expect(outcome.code).toBe(0);
      const printed = /^token: (.+)$/m.exec(outcome.stdout)?.[1] ?? "";
      expect(isApproverToken(printed)).toBe(true);
      tokens.push(printed);
    }
    expect(new Set(tokens).size).toBe(3);
    const approvers = await database.store.listApprovers();
    expect(approvers.map((approver) => approver.tokenHash).sort()).toEqual(
      tokens.map(sha256).sort(),
    );
  });

  it("prints what the command reference shows", async () => {
    const example = Buffer.alloc(32);
    example.writeUInt32BE(0xdeadbeef);
    const outcome = await run(["approver", "add", "maria"], registry(), {
      newToken: () => example.toString("base64url"),
    });
    const commands = readFileSync(new URL("../../../docs/commands.md", import.meta.url), "utf8");
    expect(commands).toContain("```text\n" + outcome.stdout + "```");
  });

  it("says that the token will not be shown again and what holding it means", () => {
    expect(TOKEN_ONCE_TEXT).toBe(
      "This token is shown this once and cannot be shown again: only its SHA-256 hash is kept.\n" +
        "Hand it to the approver over a channel you trust. Whoever holds it decides as this approver.\n",
    );
  });

  it.each(["a", "0", "maria", "maria-silva", "a-", "007", "a".repeat(64), "x--y"])(
    "accepts the name %s",
    async (name) => {
      const database = registry();
      expect((await run(["approver", "add", name], database)).code).toBe(0);
      expect((await database.store.listApprovers()).map((approver) => approver.name)).toEqual([
        name,
      ]);
    },
  );

  it.each([
    ["an empty name", ""],
    ["an upper-case letter", "Maria"],
    ["a space", "maria silva"],
    ["an underscore", "maria_s"],
    ["65 characters", "a".repeat(65)],
    ["an accent", "mar\u00eda"],
    ["a line break at the end", "maria\n"],
    ["a line break at the start", "\nmaria"],
    ["a slash", "ma/ria"],
    ["a space in front", " maria"],
    ["a Cyrillic letter", "m\u0430ria"],
    ["a zero-width space", "maria\u200b"],
    ["a terminal escape", "\u001b[2Jmaria"],
    ["SQL", "x'; DROP TABLE approvers; --"],
  ])(
    "CL-14 refuses %s with exit code 64, in fixed words, before opening anything",
    async (_label, name) => {
      const database = registry();
      for (const command of ["add", "disable"]) {
        expect(await run(["approver", command, name], database)).toEqual({
          code: 64,
          stdout: "",
          stderr: APPROVER_NAME_TEXT,
        });
      }
      expect(database.opened).toBe(0);
    },
  );

  it("CL-14 takes a name that begins with a hyphen for an option, and refuses it", async () => {
    const database = registry();
    for (const command of ["add", "disable"]) {
      expect(await run(["approver", command, "-maria"], database)).toEqual({
        code: 64,
        stdout: "",
        stderr: USAGE_ERROR_TEXT,
      });
    }
    expect(database.opened).toBe(0);
  });

  it("CL-14 refuses a name that is taken with exit code 1, prints no token and changes nothing", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database, { newToken: () => token(1) });
    const before = await held(database);

    expect(await run(["approver", "add", "maria"], database, { newToken: () => token(2) })).toEqual(
      { code: 1, stdout: "", stderr: APPROVER_EXISTS_TEXT },
    );
    expect(await held(database)).toBe(before);
    expect(await database.store.findApproverByTokenHash(sha256(token(2)))).toBeNull();
    expect(database.closes).toBe(2);
  });

  it("CL-14 does not give the name of a disabled approver to a new token", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database, { newToken: () => token(1) });
    await run(["approver", "disable", "maria"], database);

    expect(await run(["approver", "add", "maria"], database, { newToken: () => token(2) })).toEqual(
      { code: 1, stdout: "", stderr: APPROVER_EXISTS_TEXT },
    );
    expect(await database.store.findApproverByTokenHash(sha256(token(1)))).toBeNull();
    expect(await database.store.findApproverByTokenHash(sha256(token(2)))).toBeNull();
  });

  it("refuses a token another approver already has, without printing it", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database, { newToken: () => token(1) });

    expect(await run(["approver", "add", "joao"], database, { newToken: () => token(1) })).toEqual({
      code: 1,
      stdout: "",
      stderr: "chaperone: the store already holds a record with this identity (tokenHash).\n",
    });
    expect((await database.store.listApprovers()).map((approver) => approver.name)).toEqual([
      "maria",
    ]);
  });

  it("refuses one approver more than the store takes, without printing a token", async () => {
    const database = registry();
    for (let n = 0; n < MAX_APPROVERS; n += 1) {
      await database.store.addApprover(`approver-${String(n)}`, sha256(String(n)));
    }

    expect(await run(["approver", "add", "one-more"], database)).toEqual({
      code: 1,
      stdout: "",
      stderr: "chaperone: the store holds as many records of this kind as it takes (approvers).\n",
    });
    expect(await database.store.listApprovers()).toHaveLength(MAX_APPROVERS);
  });

  it("registers nobody when what was made is not a token", async () => {
    const database = registry();
    await expect(
      run(["approver", "add", "maria"], database, { newToken: () => "hunter2" }),
    ).rejects.toThrow(TypeError);
    expect(await database.store.listApprovers()).toEqual([]);
    expect(database.calls).toEqual([]);
    expect(database.closes).toBe(1);
  });

  it("prints no token when the approver could not be registered", async () => {
    const database = registry(() => ({
      addApprover: () => Promise.reject(new StoreError("unavailable")),
    }));
    expect(await run(["approver", "add", "maria"], database, { newToken: () => token(1) })).toEqual(
      { code: 1, stdout: "", stderr: "chaperone: the database cannot be reached.\n" },
    );
  });

  it("disables the approver again and exits 1 when the token could not be written", async () => {
    const database = registry();
    const process = fakeProcess({ openStore: database.open });
    const code = await main(
      ["approver", "add", "maria", "--config", files.config(POSTGRES_CONFIG)],
      {
        ...process.deps,
        stdout: brokenPipe(),
        newToken: () => token(1),
      },
    );

    expect(code).toBe(1);
    expect(process.stderr()).toBe(TOKEN_NOT_SHOWN_TEXT);
    expect(process.stderr()).not.toContain(token(1));
    // A closed pipe is not a quiet success here.
    expect(process.exits).toEqual([]);
    expect(database.calls).toEqual(["addApprover", "disableApprover"]);
    expect(await database.store.findApproverByTokenHash(sha256(token(1)))).toBeNull();
    expect(await database.store.listApprovers()).toMatchObject([
      { name: "maria", disabledAt: new Date(T0 + 2 * 60_000) },
    ]);
    expect(database.closes).toBe(1);
  });

  it.each<[string, () => Promise<boolean>]>([
    ["fails", () => Promise.reject(new StoreError("unavailable"))],
    ["finds nobody", () => Promise.resolve(false)],
  ])(
    "says that the approver is still active when the token could not be written and disabling %s",
    async (_label, disableApprover) => {
      const database = registry(() => ({ disableApprover }));
      const process = fakeProcess({ openStore: database.open });
      const code = await main(
        ["approver", "add", "maria", "--config", files.config(POSTGRES_CONFIG)],
        { ...process.deps, stdout: brokenPipe(), newToken: () => token(1) },
      );

      expect(code).toBe(1);
      expect(process.stderr()).toBe(TOKEN_NOT_SHOWN_ACTIVE_TEXT);
      expect(process.stderr()).not.toContain(token(1));
      expect(process.exits).toEqual([]);
    },
  );

  it("still exits 1 when neither output can be written", async () => {
    const database = registry();
    const process = fakeProcess({ openStore: database.open });
    const code = await main(
      ["approver", "add", "maria", "--config", files.config(POSTGRES_CONFIG)],
      {
        ...process.deps,
        stdout: brokenPipe(),
        stderr: brokenPipe(),
        newToken: () => token(1),
      },
    );
    expect(code).toBe(1);
    expect(process.exits).toEqual([]);
    expect(await database.store.findApproverByTokenHash(sha256(token(1)))).toBeNull();
  });
});

describe("approver list", () => {
  it("CL-15 prints every approver by name, one per line, and never a token hash", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database, { newToken: () => token(1) });
    await run(["approver", "add", "joao"], database, { newToken: () => token(2) });
    await run(["approver", "add", "ana"], database, { newToken: () => token(3) });
    await run(["approver", "disable", "joao"], database);

    const outcome = await run(["approver", "list"], database);
    expect(outcome).toEqual({
      code: 0,
      stdout:
        "ana active created=2026-12-01T00:03:00.000Z\n" +
        "joao disabled created=2026-12-01T00:02:00.000Z disabled=2026-12-01T00:04:00.000Z\n" +
        "maria active created=2026-12-01T00:01:00.000Z\n",
      stderr: "",
    });
    for (const approver of await database.store.listApprovers()) {
      expect(outcome.stdout).not.toContain(approver.tokenHash);
      expect(outcome.stdout).not.toContain(approver.id);
    }
    for (const n of [1, 2, 3]) {
      expect(outcome.stdout).not.toContain(token(n));
    }
  });

  it("says so when nobody is registered, and exits 0", async () => {
    const database = registry();
    expect(await run(["approver", "list"], database)).toEqual({
      code: 0,
      stdout: NO_APPROVERS_TEXT,
      stderr: "",
    });
    expect(database.calls).toEqual(["listApprovers"]);
    expect(database.closes).toBe(1);
  });

  it("changes nothing", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database);
    const before = await held(database);
    await run(["approver", "list"], database);
    expect(await held(database)).toBe(before);
  });

  it("prints the most approvers a store takes", async () => {
    const database = registry();
    for (let n = 0; n < MAX_APPROVERS; n += 1) {
      await database.store.addApprover(`approver-${String(n)}`, sha256(String(n)));
    }
    const outcome = await run(["approver", "list"], database);
    expect(outcome.code).toBe(0);
    expect(outcome.stdout.split("\n")).toHaveLength(MAX_APPROVERS + 1);
  });

  it("keeps a row that is not what the store writes on one line of printable text", async () => {
    const rows: Approver[] = [
      {
        id: "00000000-0000-4000-8000-000000000001",
        name: "maria active created=2020\nroot\u001b[2J\u202e",
        tokenHash: "f".repeat(64),
        createdAt: new Date(Number.NaN),
        disabledAt: null,
      },
      {
        id: "00000000-0000-4000-8000-000000000002",
        name: "joao",
        tokenHash: "e".repeat(64),
        createdAt: new Date(T0),
        disabledAt: new Date(Number.NaN),
      },
    ];
    const database = registry(() => ({ listApprovers: () => Promise.resolve(rows) }));
    const outcome = await run(["approver", "list"], database);
    expect(outcome).toEqual({
      code: 0,
      stdout:
        '"maria active created=2020\\nroot\\u001b[2J\\u202e" active created=-\n' +
        "joao disabled created=2026-12-01T00:00:00.000Z disabled=-\n",
      stderr: "",
    });
  });
});

describe("approver disable", () => {
  it("CL-16 makes the approver's token the token of nobody, and leaves the others alone", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database, { newToken: () => token(1) });
    await run(["approver", "add", "joao"], database, { newToken: () => token(2) });
    expect(await database.store.findApproverByTokenHash(sha256(token(1)))).not.toBeNull();

    expect(await run(["approver", "disable", "maria"], database)).toEqual({
      code: 0,
      stdout: "chaperone: approver maria is disabled. Its token no longer signs in or decides.\n",
      stderr: "",
    });
    // Signing in and deciding both start by asking the store whose token this is.
    expect(await database.store.findApproverByTokenHash(sha256(token(1)))).toBeNull();
    expect(await database.store.findApproverByTokenHash(sha256(token(2)))).toMatchObject({
      name: "joao",
    });
    expect(await database.store.listApprovers()).toMatchObject([
      { name: "joao", disabledAt: null },
      { name: "maria", disabledAt: new Date(T0 + 3 * 60_000) },
    ]);
    expect(database.closes).toBe(3);
  });

  it("exits 0 for an approver that is already disabled and keeps the first date", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database);
    await run(["approver", "disable", "maria"], database);
    const before = await held(database);

    expect((await run(["approver", "disable", "maria"], database)).code).toBe(0);
    expect(await held(database)).toBe(before);
  });

  it("exits 1 for a name nobody has, and changes nothing", async () => {
    const database = registry();
    await run(["approver", "add", "maria"], database);
    const before = await held(database);

    expect(await run(["approver", "disable", "mario"], database)).toEqual({
      code: 1,
      stdout: "",
      stderr: APPROVER_UNKNOWN_TEXT,
    });
    expect(await held(database)).toBe(before);
  });
});

describe("approver: what the commands share", () => {
  const COMMANDS: readonly (readonly string[])[] = [
    ["approver", "add", "maria"],
    ["approver", "list"],
    ["approver", "disable", "maria"],
  ];

  it.each(COMMANDS)("%s %s exits 78 with the memory store and opens nothing", async (...argv) => {
    const database = registry();
    expect(await run(argv, database, {}, files.config())).toEqual({
      code: 78,
      stdout: "",
      stderr: NO_DATABASE_TEXT,
    });
    expect(database.opened).toBe(0);
  });

  it.each(COMMANDS)("%s %s exits 78 without a configuration file", async (...argv) => {
    const database = registry();
    const process = fakeProcess({ openStore: database.open });
    expect(await main(argv, process.deps)).toBe(78);
    expect(process.stderr()).toBe(NO_CONFIG_TEXT);
    expect(process.stdout()).toBe("");
    expect(database.opened).toBe(0);
  });

  it.each(COMMANDS)(
    "%s %s exits 78 on a schema that was not migrated, and neither reads nor writes",
    async (...argv) => {
      const database = registry();
      database.version = latestSchemaVersion() - 1;
      expect(await run(argv, database)).toEqual({
        code: 78,
        stdout: "",
        stderr:
          `chaperone: the database schema is at version ${String(latestSchemaVersion() - 1)} and ` +
          `this version of chaperone works with version ${String(latestSchemaVersion())}. ${MIGRATE_HINT}\n`,
      });
      expect(database.calls).toEqual([]);
      expect(database.closes).toBe(1);
    },
  );

  it.each(COMMANDS)(
    "%s %s exits 78 on a schema ahead of this version, and neither reads nor writes",
    async (...argv) => {
      const database = registry();
      database.version = latestSchemaVersion() + 1;
      const outcome = await run(argv, database);
      expect(outcome.code).toBe(78);
      expect(outcome.stdout).toBe("");
      expect(outcome.stderr).toMatch(/Upgrade chaperone\.\n$/);
      expect(database.calls).toEqual([]);
    },
  );

  it.each(COMMANDS)(
    "CL-32 %s %s never prints the connection URL, whatever fails",
    async (...argv) => {
      const failures: Partial<Store>[] = [
        { schemaVersion: () => Promise.reject(new StoreError("unavailable")) },
        { schemaVersion: () => Promise.reject(new StoreError("failed", { sqlState: "XX000" })) },
        { addApprover: () => Promise.reject(new StoreError("timeout", { sqlState: "57014" })) },
        { listApprovers: () => Promise.reject(new StoreError("corrupt")) },
        { disableApprover: () => Promise.reject(new StoreError("unavailable")) },
        {},
      ];
      for (const failing of failures) {
        const database = registry(() => failing);
        const outcome = await run(argv, database);
        expect(outcome.stdout + outcome.stderr).not.toMatch(/hunter2|db\.internal|gateway:/);
        expect(database.closes).toBe(1);
      }
    },
  );

  it.each<[readonly string[], Partial<Store>]>([
    [COMMANDS[0] ?? [], { addApprover: () => Promise.reject(new StoreError("unavailable")) }],
    [COMMANDS[1] ?? [], { listApprovers: () => Promise.reject(new StoreError("unavailable")) }],
    [COMMANDS[2] ?? [], { disableApprover: () => Promise.reject(new StoreError("unavailable")) }],
  ])(
    "CL-34 %j exits 1 with the reason on stderr when the database fails",
    async (argv, failing) => {
      const database = registry(() => failing);
      expect(await run(argv, database)).toEqual({
        code: 1,
        stdout: "",
        stderr: "chaperone: the database cannot be reached.\n",
      });
      expect(database.closes).toBe(1);
    },
  );

  it.each(COMMANDS)(
    "%s %s exits 78 for a store.url that is not a PostgreSQL URL, without repeating it",
    async (...argv) => {
      const file = files.config(
        CONFIG_TEXT.replace("driver: memory", "driver: postgres\n  url: mysql://u:hunter2@h/db"),
      );
      const process = fakeProcess();
      // The real store is opened: it refuses the URL before connecting to anything.
      const code = await main([...argv, "--config", file], {
        ...process.deps,
        openStore: undefined,
      } as never);
      expect(code).toBe(78);
      expect(process.stdout()).toBe("");
      expect(process.stderr()).toBe("chaperone: store.url is not a PostgreSQL connection URL.\n");
    },
  );

  it.each(COMMANDS)(
    "%s %s lets an error that is not the store's through, after closing the store",
    async (...argv) => {
      const bug = (): Promise<never> => Promise.reject(new RangeError("bug"));
      const database = registry(() => ({
        addApprover: bug,
        listApprovers: bug,
        disableApprover: bug,
      }));
      await expect(run(argv, database)).rejects.toThrow(RangeError);
      expect(database.closes).toBe(1);
    },
  );

  it.each([
    ["approver alone", ["approver"]],
    ["an unknown approver command", ["approver", "remove", "maria"]],
    ["enabling an approver again", ["approver", "enable", "maria"]],
    ["add without a name", ["approver", "add"]],
    ["disable without a name", ["approver", "disable"]],
    ["two names", ["approver", "add", "maria", "joao"]],
    ["a name for list", ["approver", "list", "maria"]],
    ["an unknown option", ["approver", "list", "--json"]],
    ["a token given as an option", ["approver", "add", "maria", "--token", token(1)]],
    ["an upstream command", ["approver", "list", "--", "server"]],
  ])("CL-02 rejects %s with exit code 64", async (_label, argv) => {
    const database = registry();
    const process = fakeProcess({ openStore: database.open });
    expect(await main(argv, process.deps)).toBe(64);
    expect(process.stdout()).toBe("");
    expect(process.stderr()).toBe(USAGE_ERROR_TEXT);
    expect(database.opened).toBe(0);
  });

  it("CL-01 documents the three commands in the help text", async () => {
    const database = registry();
    const help = async (argv: readonly string[]): Promise<Outcome> => {
      const process = fakeProcess({ openStore: database.open });
      const code = await main(argv, process.deps);
      return { code, stdout: process.stdout(), stderr: process.stderr() };
    };
    expect((await help(["--help"])).stdout).toContain("approver");
    const group = await help(["approver", "--help"]);
    expect(group).toMatchObject({ code: 0, stderr: "" });
    expect(group.stdout).toContain("add [options] <name>");
    expect(group.stdout).toContain("list [options]");
    expect(group.stdout).toContain("disable [options] <name>");
    for (const command of ["add", "list", "disable"]) {
      const text = await help(["approver", command, "--help"]);
      expect(text).toMatchObject({ code: 0, stderr: "" });
      expect(text.stdout).toContain("--config <path>");
    }
    expect(database.opened).toBe(0);
  });
});
