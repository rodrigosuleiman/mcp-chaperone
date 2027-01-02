/**
 * The demo of `examples/demo`, played as its README says but without Docker: the script is
 * started as a program of its own, against a real PostgreSQL, the compiled gateway and the
 * compiled `chaperone ui`. The shop's tables and the gateway's live in two schemas of the
 * test database instead of two databases.
 *
 * The script is only worth something if it fails when the gateway does not do its job, so
 * it is also played against gateways with a policy that lets too much through.
 */
import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { verifyChain } from "../../src/audit/index.js";
import { createPostgresStore } from "../../src/store/index.js";
import type { Store } from "../../src/store/index.js";
import { createTestSchema, testDatabaseUrl, until } from "../fixtures/postgres.js";
import type { TestSchema } from "../fixtures/postgres.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const DEMO = fileURLToPath(new URL("../../examples/demo/", import.meta.url));
const SCRIPT = join(DEMO, "demo.ts");
const CONFIG = join(DEMO, "chaperone.config.yaml");
const SEED = readFileSync(join(DEMO, "initdb", "02-shop.sql"), "utf8");
const POLICY = readFileSync(join(DEMO, "policy.yaml"), "utf8");
const TEST_TIMEOUT_MS = 90_000;
const ADDRESS = /^chaperone: the approval interface is at (http:\/\/[^/\s]+)\/$/m;

const STEPS = [
  "[1/5] A read goes through",
  "[2/5] A DELETE is held until a person decides",
  "[3/5] A reviewer decides on the web interface",
  "[4/5] DROP TABLE is denied",
  "[5/5] The audit trail is intact",
];

const scratch = mkdtempSync(join(tmpdir(), "e2e-demo-"));
let counter = 0;

const schemas: TestSchema[] = [];
const stores: Store[] = [];
const children: ChildProcess[] = [];

/** The environment of this process without the gateway's own variables. */
function cleanEnv(): Record<string, string> {
  return Object.fromEntries(
    Object.entries(process.env).filter(
      (entry): entry is [string, string] =>
        entry[1] !== undefined &&
        !entry[0].startsWith("CHAPERONE_") &&
        !entry[0].startsWith("DEMO_"),
    ),
  );
}

interface Played {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

interface Playing {
  /** What the script has printed so far. */
  readonly printed: () => string;
  readonly done: Promise<Played>;
}

/** Starts the script. */
function play(args: readonly string[], env: Record<string, string>): Playing {
  const child = spawn(process.execPath, [SCRIPT, ...args], {
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  return {
    printed: () => stdout,
    done: new Promise((resolve) => {
      child.once("close", (code) => {
        resolve({ code, stdout, stderr });
      });
    }),
  };
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const child of children.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      const gone = new Promise((done) => child.once("close", done));
      child.kill("SIGTERM");
      await gone;
    }
  }
  for (const store of stores.splice(0)) {
    await store.close();
  }
  for (const schema of schemas.splice(0)) {
    await schema.drop();
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

interface Stage {
  readonly store: Store;
  /** A connection to the shop's tables. */
  readonly shop: TestSchema["admin"];
  /** What the script needs in its environment. */
  readonly env: Record<string, string>;
  /** Where the web interface listens. */
  readonly ui: string;
  /** Writes a gateway configuration that differs from the demo's in its policy only; resolves with its path. */
  readonly configWith: (policy: string) => string;
}

/** The shop's data, the gateway's migrated database and a running web interface. */
async function stage(): Promise<Stage> {
  const gateway = await createTestSchema(String(DATABASE));
  schemas.push(gateway);
  const shop = await createTestSchema(String(DATABASE));
  schemas.push(shop);
  await shop.admin.query(SEED);
  const store = createPostgresStore({ url: gateway.url, maxConnections: 2 });
  stores.push(store);
  await store.migrate();

  const env = {
    ...cleanEnv(),
    CHAPERONE_DATABASE_URL: gateway.url,
    SHOP_DATABASE_URL: shop.url,
  };
  const daemon = spawn(process.execPath, [BIN, "ui", "--port", "0", "--config", CONFIG], { env });
  children.push(daemon);
  let printed = "";
  daemon.stdout.on("data", (chunk: Buffer) => (printed += chunk.toString("utf8")));
  let ui = "";
  await until(() => {
    ui = ADDRESS.exec(printed)?.[1] ?? "";
    if (ui === "" && daemon.exitCode !== null) {
      throw new Error(`chaperone ui exited with ${String(daemon.exitCode)}`);
    }
    return Promise.resolve(ui !== "");
  });

  return {
    store,
    shop: shop.admin,
    env: { ...env, DEMO_UI_URL: ui },
    ui,
    configWith: (policy) => {
      counter += 1;
      const directory = join(scratch, `case-${String(counter)}`);
      mkdirSync(directory);
      writeFileSync(join(directory, "policy.yaml"), policy);
      const file = join(directory, "chaperone.config.yaml");
      // JSON is YAML.
      writeFileSync(
        file,
        JSON.stringify({
          version: 1,
          upstream: {
            name: "shop-db",
            command: process.execPath,
            args: [join(DEMO, "server.ts")],
            env: { DATABASE_URL: shop.url },
          },
          policy: { path: "policy.yaml" },
          actor: { id: "demo-agent" },
          store: { driver: "postgres", url: gateway.url },
          logging: { level: "error" },
        }),
      );
      return file;
    },
  };
}

async function plans(shop: Stage["shop"]): Promise<string[]> {
  const result = await shop.query<{ plan: string }>("SELECT plan FROM customers ORDER BY id");
  return result.rows.map((row) => row.plan);
}

/** Signs in with the token the script printed, and decides the one approval that waits. */
async function decideInBrowserPlace(
  ui: string,
  playing: Playing,
  action: "approve" | "deny",
): Promise<void> {
  let token = "";
  await until(() => {
    token = /sign in {3}with this token: (\S+)$/m.exec(playing.printed())?.[1] ?? "";
    return Promise.resolve(token !== "" && playing.printed().includes("waiting for your decision"));
  });
  const login = await fetch(`${ui}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-chaperone-csrf": "sign-in" },
    body: JSON.stringify({ token }),
  });
  expect(login.status).toBe(200);
  const cookie = login.headers.getSetCookie()[0]?.split(";")[0] ?? "";
  const { csrf } = (await login.json()) as { csrf: string };
  const list = await fetch(`${ui}/api/approvals?status=pending`, { headers: { cookie } });
  const { approvals } = (await list.json()) as { approvals: { id: string }[] };
  expect(approvals).toHaveLength(1);
  const decided = await fetch(`${ui}/api/approvals/${String(approvals[0]?.id)}/${action}`, {
    method: "POST",
    headers: { cookie, "content-type": "application/json", "x-chaperone-csrf": csrf },
    body: JSON.stringify({ note: "decided by the test" }),
  });
  expect(decided.status).toBe(200);
}

describe.skipIf(DATABASE === undefined)("the demo", { timeout: TEST_TIMEOUT_MS }, () => {
  it("E2E-17: plays from beginning to end and exits with 0", async () => {
    const { store, shop, env } = await stage();
    expect(await plans(shop)).toEqual(["pro", "basic", "trial", "pro", "trial"]);

    const { code, stdout, stderr } = await play([], env).done;
    expect(code, stderr).toBe(0);

    // Every step was announced, in order, and the script says it all held.
    const lines = stdout.split("\n");
    expect(lines.filter((line) => line.startsWith("["))).toEqual(STEPS);
    expect(lines).toContain("Demo finished: every step did what it says.");
    expect(stdout).toContain(
      "Blocked by policy (rule: no-other-sql). Only SELECT, INSERT, UPDATE and DELETE statements are accepted.",
    );
    expect(stdout).toContain("audit trail: intact");
    expect(stdout).not.toContain("DEMO FAILED");
    // The reviewer's token is only shown to a person who has to type it.
    expect(stdout).not.toMatch(/token/i);

    // What the script says happened to the shop did happen: the trial customers are gone,
    // with their orders, and the table the agent tried to drop is there.
    expect(await plans(shop)).toEqual(["pro", "basic", "pro"]);
    const orders = await shop.query("SELECT id FROM orders");
    expect(orders.rowCount).toBe(5);

    // One approval, asked for by the agent, decided by the reviewer of this run, used once.
    const approvals = await store.listApprovals({ limit: 10 });
    expect(approvals).toHaveLength(1);
    expect(approvals[0]).toMatchObject({
      status: "consumed",
      actor: "demo-agent",
      upstream: "shop-db",
      tool: "query",
      ruleId: "writes-need-approval",
      argsRedacted: { sql: "DELETE FROM customers WHERE plan = 'trial'" },
    });
    expect(approvals[0]?.decidedBy).toMatch(/^reviewer-[0-9a-f]{8}$/);
    expect(stdout).toContain(`approval  ${String(approvals[0]?.id)}`);

    // The trail: the DROP was decided and never forwarded, the gateway stopped, the chain holds.
    const trail = await store.listAudit({ limit: 100 });
    const ends = trail
      .filter((event) => event.eventType === "call_completed")
      .map((event) => [event.decision, event.ruleId, event.outcome]);
    expect(ends).toContainEqual(["approval_granted", "writes-need-approval", "forwarded_ok"]);
    expect(ends.filter(([decision]) => decision === "deny")).toEqual([
      ["deny", "no-other-sql", "not_forwarded"],
    ]);
    expect(trail.at(-1)?.eventType).toBe("gateway_stop");
    expect(await verifyChain(store.iterateAudit())).toMatchObject({ ok: true });

    // Played again on the same data, there is nothing left to show, and the script says so.
    const again = await play([], env).done;
    expect(again.code).toBe(1);
    expect(again.stdout).toContain("DEMO FAILED: no trial customer is left to delete");
    expect(await store.listApprovals({ limit: 10 })).toHaveLength(1);
  });

  it("with --manual, waits for a person, who approves", async () => {
    const { store, shop, env, ui } = await stage();
    const playing = play(["--manual"], { ...env, DEMO_UI_PUBLIC_URL: "http://demo.example:8787" });
    await decideInBrowserPlace(ui, playing, "approve");

    const { code, stdout } = await playing.done;
    expect(code).toBe(0);
    expect(stdout.split("\n").filter((line) => line.startsWith("["))).toEqual(STEPS);
    // A person is sent to the address they can open, not to the one the script uses.
    expect(stdout).toContain("  open      http://demo.example:8787/\n");
    expect(stdout).toContain("the server deleted 2 rows, and no trial customer is left.");
    expect(await plans(shop)).toEqual(["pro", "basic", "pro"]);
    expect((await store.listApprovals({ limit: 10 }))[0]).toMatchObject({
      status: "consumed",
      decisionNote: "decided by the test",
    });
  });

  it("with --manual, keeps asking for as long as the person takes", async () => {
    const { store, shop, env, ui, configWith } = await stage();
    // The gateway holds the call for a second at a time and then tells the agent to come back.
    const impatient = POLICY.replace("wait_seconds: 30", "wait_seconds: 1");
    expect(impatient).not.toBe(POLICY);
    const playing = play(["--manual", "--config", configWith(impatient)], env);
    await until(() =>
      Promise.resolve(playing.printed().includes("still pending. The agent asks again")),
    );
    expect(await plans(shop)).toEqual(["pro", "basic", "trial", "pro", "trial"]);
    await decideInBrowserPlace(ui, playing, "approve");

    const { code, stdout } = await playing.done;
    expect(code).toBe(0);
    expect(stdout.split("\n").filter((line) => line.startsWith("["))).toEqual(STEPS);
    expect(stdout.match(/still pending/g)).toHaveLength(1);
    expect(await plans(shop)).toEqual(["pro", "basic", "pro"]);
    // Every repetition joined the approval that was already waiting.
    expect(await store.listApprovals({ limit: 10 })).toHaveLength(1);
  });

  it("with --manual, a person who denies is obeyed: the rows stay and the rest is played", async () => {
    const { store, shop, env, ui } = await stage();
    const playing = play(["--manual"], env);
    await decideInBrowserPlace(ui, playing, "deny");

    const { code, stdout } = await playing.done;
    expect(code).toBe(0);
    expect(stdout.split("\n").filter((line) => line.startsWith("["))).toEqual(STEPS);
    expect(stdout).toContain("  denied. The agent was told: A human reviewer denied this action");
    expect(stdout).toContain("the 2 trial customers are still there.");
    expect(await plans(shop)).toEqual(["pro", "basic", "trial", "pro", "trial"]);
    expect((await store.listApprovals({ limit: 10 }))[0]).toMatchObject({ status: "denied" });
  });

  it("fails when the gateway lets the DROP through", async () => {
    const { shop, env, configWith } = await stage();
    const permissive = POLICY.replace(
      /action: deny\n {4}message: Only SELECT[^\n]*\n/,
      "action: allow\n",
    );
    expect(permissive).not.toBe(POLICY);

    const { code, stdout } = await play(["--config", configWith(permissive)], env).done;
    expect(code).toBe(1);
    expect(stdout).toContain("DEMO FAILED: the call should have been blocked by policy, and got:");
    expect(stdout).not.toContain("Demo finished");
    expect(stdout).not.toContain("[5/5]");
    // The server did what this gateway let it do.
    await expect(shop.query("SELECT 1 FROM customers")).rejects.toMatchObject({ code: "42P01" });
  });

  it("fails when the gateway does not hold the DELETE for a person", async () => {
    const { store, env, configWith } = await stage();
    const permissive = POLICY.replace(
      /action: require_approval\n(?: {4,}[^\n]*\n)+/,
      "action: allow\n",
    );
    expect(permissive).not.toBe(POLICY);

    const { code, stdout } = await play(["--config", configWith(permissive)], env).done;
    expect(code).toBe(1);
    expect(stdout).toContain(
      "DEMO FAILED: the DELETE should have been held for a decision, and was answered at once:",
    );
    expect(stdout).not.toContain("[3/5]");
    expect(await store.listApprovals({ limit: 10 })).toEqual([]);
  });

  it("fails before the agent does anything when the web interface is not there", async () => {
    const { store, shop, env } = await stage();
    // A port nothing listens on: it was free a moment ago.
    const listener = createServer().listen(0, "127.0.0.1");
    await new Promise((listening) => listener.once("listening", listening));
    const { port } = listener.address() as AddressInfo;
    await new Promise((closed) => listener.close(closed));

    const { code, stdout } = await play([], {
      ...env,
      DEMO_UI_URL: `http://127.0.0.1:${String(port)}`,
    }).done;
    expect(code).toBe(1);
    expect(stdout).toContain("DEMO FAILED: the web interface did not answer.");
    expect(stdout).not.toContain("[1/5]");
    expect(await plans(shop)).toEqual(["pro", "basic", "trial", "pro", "trial"]);
    expect((await store.listAudit({ limit: 10 })).map((event) => event.eventType)).toEqual([]);
  });

  it("fails when the gateway's database was never prepared", async () => {
    const { env } = await stage();
    const empty = await createTestSchema(String(DATABASE));
    schemas.push(empty);

    const { code, stdout } = await play([], { ...env, CHAPERONE_DATABASE_URL: empty.url }).done;
    expect(code).toBe(1);
    expect(stdout).toContain("DEMO FAILED: `chaperone approver add` exited with 78.");
  });
});

describe("the demo script's command line", { timeout: TEST_TIMEOUT_MS }, () => {
  const run = (args: readonly string[], env: Record<string, string> = {}): Played => {
    const result = spawnSync(process.execPath, [SCRIPT, ...args], {
      encoding: "utf8",
      env: { ...cleanEnv(), ...env },
    });
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
  };

  it("prints what it takes with --help", () => {
    const { code, stdout, stderr } = run(["--help"]);
    expect(code).toBe(0);
    expect(stderr).toBe("");
    expect(stdout).toContain("Usage: node examples/demo/demo.ts [--manual] [--config <file>]");
    for (const name of ["CHAPERONE_DATABASE_URL", "SHOP_DATABASE_URL", "DEMO_UI_URL"]) {
      expect(stdout).toContain(name);
    }
  });

  it.each([[["--nope"]], [["--config"]], [["extra"]]])("refuses %j with exit code 64", (args) => {
    const { code, stdout, stderr } = run(args);
    expect(code).toBe(64);
    expect(stdout).toBe("");
    expect(stderr).toContain("Usage: node examples/demo/demo.ts");
  });

  it.each(["CHAPERONE_DATABASE_URL", "SHOP_DATABASE_URL"])(
    "names %s when it is not set, and starts nothing",
    (missing) => {
      const env = { CHAPERONE_DATABASE_URL: "postgres://x", SHOP_DATABASE_URL: "postgres://y" };
      const { code, stdout } = run([], { ...env, [missing]: "" });
      expect(code).toBe(1);
      expect(stdout).toContain(`DEMO FAILED: ${missing} is not set. See --help.`);
      expect(stdout).not.toContain("mcp-chaperone demo");
    },
  );
});
