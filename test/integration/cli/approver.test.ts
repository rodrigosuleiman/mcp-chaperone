/** The approver commands of the compiled binary, in front of a real database. */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { approverTokenHash, isApproverToken } from "../../../src/approval/index.js";
import {
  APPROVER_EXISTS_TEXT,
  APPROVER_NAME_TEXT,
  APPROVER_UNKNOWN_TEXT,
  NO_APPROVERS_TEXT,
  TOKEN_NOT_SHOWN_TEXT,
  TOKEN_ONCE_TEXT,
} from "../../../src/cli/approver.js";
import { createPostgresStore } from "../../../src/store/index.js";
import type { Store } from "../../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../../fixtures/postgres.js";
import type { TestSchema } from "../../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));

// A test here starts the compiled binary several times, one after the other, and on a slow
// machine each start takes about half a second: the default of five seconds per test leaves
// too little room for that. A guard against a test that never ends, never a measurement.
vi.setConfig({ testTimeout: 60_000 });
const scratch = mkdtempSync(join(tmpdir(), "approver-cli-test-"));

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

/** Runs the binary without waiting for it, so that several can run at once. */
function startBin(
  args: readonly string[],
  databaseUrl: string,
  options: { closeStdout?: boolean } = {},
): Promise<Outcome> {
  const child = spawn(process.execPath, [BIN, ...args], {
    cwd: scratch,
    env: environment(databaseUrl),
  });
  let stdout = "";
  let stderr = "";
  if (options.closeStdout === true) {
    // The reader goes away before the command has anything to write.
    child.stdout.destroy();
  } else {
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  }
  child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  child.stdin.end();
  return new Promise<Outcome>((done) => {
    child.on("close", (status) => {
      done({ status, stdout, stderr });
    });
  });
}

function tokenOf(stdout: string): string {
  return /^token: (.+)$/m.exec(stdout)?.[1] ?? "";
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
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

describe.skipIf(DATABASE === undefined)("approver commands of the compiled binary", () => {
  let schema: TestSchema;
  let store: Store;

  /** Every row of the approvers table, each as one text. */
  async function rows(): Promise<string[]> {
    const result = await schema.admin.query<{ row: string }>(
      "SELECT approvers::text AS row FROM approvers ORDER BY name",
    );
    return result.rows.map((found) => found.row);
  }

  beforeEach(async () => {
    schema = await createTestSchema(String(DATABASE));
    store = createPostgresStore({ url: schema.url });
    await store.migrate();
  });

  afterEach(async () => {
    await store.close();
    await schema.drop();
  });

  it("CL-13 approver add prints a token once and the database holds only its SHA-256", async () => {
    const added = runBin(["approver", "add", "maria"], schema.url);
    const token = tokenOf(added.stdout);

    expect(isApproverToken(token)).toBe(true);
    expect(added).toEqual({
      status: 0,
      stdout: `approver: maria\ntoken: ${token}\n${TOKEN_ONCE_TEXT}`,
      stderr: "",
    });
    const found = await schema.admin.query<{ name: string; token_hash: string; disabled: boolean }>(
      "SELECT name, token_hash, disabled_at IS NOT NULL AS disabled FROM approvers",
    );
    expect(found.rows).toEqual([{ name: "maria", token_hash: sha256(token), disabled: false }]);
    // Nothing in the row is the token, whole or decoded.
    const [row] = await rows();
    expect(row).not.toContain(token);
    expect(row).not.toContain(Buffer.from(token, "base64url").toString("hex"));
    // What signing in and deciding ask the store.
    expect(await store.findApproverByTokenHash(approverTokenHash(token))).toMatchObject({
      name: "maria",
      disabledAt: null,
    });
    // No other command prints it again.
    for (const args of [
      ["approver", "list"],
      ["approver", "disable", "maria"],
    ]) {
      const outcome = runBin(args, schema.url);
      expect(outcome.stdout + outcome.stderr).not.toContain(token);
    }
  });

  it("CL-13 two approvers get two tokens", async () => {
    const one = tokenOf(runBin(["approver", "add", "maria"], schema.url).stdout);
    const other = tokenOf(runBin(["approver", "add", "joao"], schema.url).stdout);
    expect(isApproverToken(one)).toBe(true);
    expect(isApproverToken(other)).toBe(true);
    expect(one).not.toBe(other);
    expect(await store.findApproverByTokenHash(sha256(one))).toMatchObject({ name: "maria" });
    expect(await store.findApproverByTokenHash(sha256(other))).toMatchObject({ name: "joao" });
  });

  it("CL-14 a name that is taken or not a name is refused, and the table stays as it was", async () => {
    expect(runBin(["approver", "add", "maria"], schema.url).status).toBe(0);
    const before = await rows();

    expect(runBin(["approver", "add", "maria"], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVER_EXISTS_TEXT,
    });
    for (const name of ["Maria", "maria silva", "x'; DROP TABLE approvers; --", "a".repeat(65)]) {
      expect(runBin(["approver", "add", name], schema.url)).toEqual({
        status: 64,
        stdout: "",
        stderr: APPROVER_NAME_TEXT,
      });
    }
    expect(await rows()).toEqual(before);
  });

  it("CL-14 of several registrations of one name at once, one gets a token", async () => {
    const outcomes = await Promise.all(
      Array.from({ length: 6 }, () => startBin(["approver", "add", "maria"], schema.url)),
    );

    const winners = outcomes.filter((outcome) => outcome.status === 0);
    expect(winners).toHaveLength(1);
    for (const outcome of outcomes) {
      if (outcome.status !== 0) {
        expect(outcome).toEqual({ status: 1, stdout: "", stderr: APPROVER_EXISTS_TEXT });
      }
    }
    const found = await schema.admin.query<{ token_hash: string }>(
      "SELECT token_hash FROM approvers",
    );
    expect(found.rows).toEqual([{ token_hash: sha256(tokenOf(winners[0]?.stdout ?? "")) }]);
  });

  it("CL-15 approver list prints names, state and dates, and never a hash", async () => {
    expect(runBin(["approver", "list"], schema.url)).toEqual({
      status: 0,
      stdout: NO_APPROVERS_TEXT,
      stderr: "",
    });
    runBin(["approver", "add", "maria"], schema.url);
    runBin(["approver", "add", "ana"], schema.url);
    runBin(["approver", "disable", "maria"], schema.url);

    const listed = runBin(["approver", "list"], schema.url);
    const instant = String.raw`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z`;
    expect(listed.status).toBe(0);
    expect(listed.stderr).toBe("");
    expect(listed.stdout).toMatch(
      new RegExp(
        `^ana active created=${instant}\nmaria disabled created=${instant} disabled=${instant}\n$`,
      ),
    );
    const found = await schema.admin.query<{ id: string; token_hash: string }>(
      "SELECT id::text AS id, token_hash FROM approvers",
    );
    expect(found.rows).toHaveLength(2);
    for (const row of found.rows) {
      expect(listed.stdout).not.toContain(row.token_hash);
      expect(listed.stdout).not.toContain(row.id);
    }
  });

  it("CL-16 approver disable makes the token the token of nobody, once and for all", async () => {
    const maria = tokenOf(runBin(["approver", "add", "maria"], schema.url).stdout);
    const joao = tokenOf(runBin(["approver", "add", "joao"], schema.url).stdout);

    expect(runBin(["approver", "disable", "maria"], schema.url)).toEqual({
      status: 0,
      stdout: "chaperone: approver maria is disabled. Its token no longer signs in or decides.\n",
      stderr: "",
    });
    expect(await store.findApproverByTokenHash(approverTokenHash(maria))).toBeNull();
    expect(await store.findApproverByTokenHash(approverTokenHash(joao))).toMatchObject({
      name: "joao",
    });

    // A second time changes nothing, and the name is not given to another token.
    const before = await rows();
    expect(runBin(["approver", "disable", "maria"], schema.url).status).toBe(0);
    expect(runBin(["approver", "add", "maria"], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVER_EXISTS_TEXT,
    });
    expect(await rows()).toEqual(before);
    expect(await store.findApproverByTokenHash(approverTokenHash(maria))).toBeNull();

    expect(runBin(["approver", "disable", "mario"], schema.url)).toEqual({
      status: 1,
      stdout: "",
      stderr: APPROVER_UNKNOWN_TEXT,
    });
  });

  it("an approver whose token nobody could read is disabled, and the command exits 1", async () => {
    const outcome = await startBin(["approver", "add", "maria"], schema.url, {
      closeStdout: true,
    });

    expect(outcome).toEqual({ status: 1, stdout: "", stderr: TOKEN_NOT_SHOWN_TEXT });
    const found = await schema.admin.query<{ name: string; disabled: boolean }>(
      "SELECT name, disabled_at IS NOT NULL AS disabled FROM approvers",
    );
    expect(found.rows).toEqual([{ name: "maria", disabled: true }]);
  });

  it("the commands leave no connection behind", async () => {
    runBin(["approver", "add", "maria"], schema.url);
    runBin(["approver", "list"], schema.url);
    runBin(["approver", "disable", "maria"], schema.url);
    await store.close();
    // The server takes a moment to notice that a connection was closed.
    await until(async () => (await schema.connections()) === 0);
  });
});

describe.skipIf(DATABASE === undefined)("approver commands without a usable database", () => {
  const COMMANDS = [
    ["approver", "add", "maria"],
    ["approver", "list"],
    ["approver", "disable", "maria"],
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
      expect(runBin(args, url)).toEqual({
        status: 1,
        stdout: "",
        stderr: "chaperone: the database cannot be reached.\n",
      });
    }
  });
});
