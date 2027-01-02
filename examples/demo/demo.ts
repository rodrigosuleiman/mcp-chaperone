/**
 * The demo, played from beginning to end: an agent (an MCP client built with the official
 * SDK) works on the shop database through the gateway.
 *
 *   1. it reads customers: the policy allows it, the server answers;
 *   2. it deletes customers: the gateway holds the call and asks a person;
 *   3. a reviewer approves on the web interface, and the held call goes through;
 *   4. it drops the table: the policy denies it, and the server never hears of it;
 *   5. `chaperone audit verify` confirms that the trail of all this is intact.
 *
 * Every step checks what it claims, against the gateway's answer and against the database,
 * and the script exits with 0 only when all of them held.
 *
 * Without `--manual` the script also plays the reviewer, through the same HTTP interface the
 * web page uses. With `--manual` it prints where to sign in and waits for a person to decide.
 *
 * It needs the compiled gateway (`npm run build`), a PostgreSQL database for the gateway
 * that `chaperone db migrate` has prepared (CHAPERONE_DATABASE_URL), the shop database
 * (SHOP_DATABASE_URL) and a running `chaperone ui` (DEMO_UI_URL). The Compose file next to
 * this script provides all of it.
 *
 * This file uses only erasable TypeScript syntax, so Node.js runs it without a build step.
 */
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync } from "node:fs";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const DEFAULT_CONFIG = fileURLToPath(new URL("chaperone.config.yaml", import.meta.url));
const DEFAULT_UI_URL = "http://127.0.0.1:8787";

const EXIT_OK = 0;
const EXIT_FAILED = 1;
const EXIT_USAGE = 64;

const USAGE = `Usage: node examples/demo/demo.ts [--manual] [--config <file>]

Plays the demo: a read that is allowed, a DELETE that waits for a person, its approval on
the web interface, a DROP TABLE that is denied, and the verification of the audit trail.

  --manual         wait for a person to decide on the web interface, instead of deciding
                   in the reviewer's place
  --config <file>  gateway configuration (default: chaperone.config.yaml next to this script)

Environment:
  CHAPERONE_DATABASE_URL  the gateway's database, prepared with \`chaperone db migrate\`
  SHOP_DATABASE_URL       the database the shop-db server runs statements on
  DEMO_UI_URL             where \`chaperone ui\` is reached (default: ${DEFAULT_UI_URL})
  DEMO_UI_PUBLIC_URL      the address a person opens in a browser, when it is another one
`;

const READ_SQL = "SELECT id, name, plan FROM customers ORDER BY id";
const COUNT_TRIAL_SQL = "SELECT count(*)::int AS trial FROM customers WHERE plan = 'trial'";
const DELETE_SQL = "DELETE FROM customers WHERE plan = 'trial'";
const DROP_SQL = "DROP TABLE customers CASCADE";

/** What the gateway answers while nobody has decided, and when a reviewer said no. */
const PENDING = "This action requires human approval and is still pending (approval: ";
const DENIED = "A human reviewer denied this action (approval: ";

/** Time between two looks at the list of pending approvals, in milliseconds. */
const POLL_MS = 200;
/** How long a request to the web interface may take, in milliseconds. */
const HTTP_TIMEOUT_MS = 10_000;
/** How long a command of the gateway may take, in milliseconds. */
const COMMAND_TIMEOUT_MS = 60_000;

/** A step whose claim did not hold. The message says what was expected and what happened. */
class StepFailed extends Error {}

interface Options {
  readonly manual: boolean;
  readonly config: string;
}

/** The command line, or `undefined` when it is not one this script takes. */
function optionsOf(args: readonly string[]): Options | "help" | undefined {
  let manual = false;
  let config = DEFAULT_CONFIG;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--help" || arg === "-h") {
      return "help";
    }
    if (arg === "--manual") {
      manual = true;
    } else if (arg === "--config" && args[index + 1] !== undefined) {
      index += 1;
      config = String(args[index]);
    } else {
      return undefined;
    }
  }
  return { manual, config };
}

function say(line = ""): void {
  process.stdout.write(`${line}\n`);
}

function step(number: number, title: string): void {
  say();
  say(`[${String(number)}/5] ${title}`);
}

function pause(ms: number): Promise<void> {
  return new Promise((done) => {
    setTimeout(done, ms);
  });
}

/** The answer to a tool call: its one block of text, and whether it reports an error. */
interface Answer {
  readonly text: string;
  readonly isError: boolean;
}

interface Rows {
  readonly rowCount: number | null;
  readonly rows: readonly Readonly<Record<string, unknown>>[];
}

/** An approval as the web interface lists it. Only what this script reads. */
interface Approval {
  readonly id: string;
  readonly status: string;
  readonly actor: string;
  readonly tool: string;
  readonly rule_id: string;
  readonly reason: string | null;
  readonly args_redacted: unknown;
}

/** A reviewer signed in to the web interface. */
interface Reviewer {
  readonly name: string;
  readonly token: string;
  readonly get: (path: string) => Promise<Response>;
  readonly post: (path: string, body: unknown) => Promise<Response>;
}

/**
 * The address with its host name looked up. The interface answers only requests sent to an
 * IP address, to `localhost` or to a name it was told it has, which is what keeps a page of
 * another site from reaching it under a name of that site's own. The name a Compose network
 * gives the container is none of these.
 */
async function byAddress(base: string): Promise<string> {
  const url = new URL(base);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) === 0 && host !== "localhost") {
    const { address, family } = await lookup(host);
    url.hostname = family === 6 ? `[${address}]` : address;
  }
  return url.origin;
}

async function main(options: Options): Promise<void> {
  for (const name of ["CHAPERONE_DATABASE_URL", "SHOP_DATABASE_URL"]) {
    if ((process.env[name] ?? "") === "") {
      throw new StepFailed(`${name} is not set. See --help.`);
    }
  }
  if (!existsSync(BIN)) {
    throw new StepFailed("dist/cli/bin.js is missing: run `npm run build` first.");
  }
  const uiUrl = process.env["DEMO_UI_URL"] ?? DEFAULT_UI_URL;
  const publicUrl = process.env["DEMO_UI_PUBLIC_URL"] ?? uiUrl;

  /** Runs a command of the gateway with the demo's configuration. */
  const chaperone = (args: readonly string[]): { status: number | null; stdout: string } => {
    const result = spawnSync(process.execPath, [BIN, ...args, "--config", options.config], {
      encoding: "utf8",
      timeout: COMMAND_TIMEOUT_MS,
      stdio: ["ignore", "pipe", "inherit"],
    });
    return { status: result.status, stdout: result.stdout };
  };

  say("mcp-chaperone demo");
  say("  agent (this script)  ->  gateway (chaperone run)  ->  shop-db server  ->  PostgreSQL");

  // The reviewer. A name is never given to a second token, so every run registers its own.
  const name = `reviewer-${randomBytes(4).toString("hex")}`;
  const added = chaperone(["approver", "add", name]);
  const token = /^token: (.+)$/m.exec(added.stdout)?.[1];
  if (added.status !== 0 || token === undefined) {
    throw new StepFailed(
      `\`chaperone approver add\` exited with ${String(added.status)}. Is the gateway's ` +
        "database reachable, and was `chaperone db migrate` run on it?",
    );
  }
  const reviewer = await signIn(await byAddress(uiUrl), name, token);

  // The agent. It starts the gateway in place of the server, as any MCP client would.
  const client = new Client({ name: "demo-agent", version: "1.0.0" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [BIN, "run", "--config", options.config],
      env: Object.fromEntries(
        Object.entries(process.env).filter(
          (entry): entry is [string, string] => entry[1] !== undefined,
        ),
      ),
      stderr: "inherit",
    }),
  );
  const call = async (sql: string): Promise<Answer> => {
    const result = await client.callTool({ name: "query", arguments: { sql } });
    const [block] = result.content as { type: string; text?: string }[];
    return { text: block?.text ?? "", isError: result.isError === true };
  };
  /** The rows of a statement that must go through. */
  const read = async (sql: string): Promise<Rows> => {
    const answer = await call(sql);
    if (answer.isError) {
      throw new StepFailed(`"${sql}" should have gone through, and got: ${answer.text}`);
    }
    return JSON.parse(answer.text) as Rows;
  };
  const trialCustomers = async (): Promise<number> =>
    Number((await read(COUNT_TRIAL_SQL)).rows[0]?.["trial"]);

  try {
    step(1, "A read goes through");
    say(`  agent calls query: ${READ_SQL}`);
    const customers = await read(READ_SQL);
    if (customers.rows.length === 0) {
      throw new StepFailed("the customers table is empty: the shop data was not loaded.");
    }
    say(`  allowed by the policy; the server answered with ${String(customers.rows.length)} rows:`);
    for (const row of customers.rows) {
      say(`    ${String(row["id"])}  ${String(row["name"])}  (${String(row["plan"])})`);
    }
    const before = await trialCustomers();
    if (before === 0) {
      throw new StepFailed(
        "no trial customer is left to delete: the demo was already played on this data. " +
          "Start again from fresh data (`docker compose down`, then `docker compose up`).",
      );
    }

    step(2, "A DELETE is held until a person decides");
    say(`  agent calls query: ${DELETE_SQL}`);
    let held = hold(call(DELETE_SQL));
    const approval = await pendingApproval(reviewer, held);
    if (approval.rule_id !== "writes-need-approval") {
      throw new StepFailed(`the call is held by rule ${approval.rule_id}, not by the policy's.`);
    }
    if ((await trialCustomers()) !== before) {
      throw new StepFailed("rows were deleted before anybody decided.");
    }
    say("  the gateway did not forward it. It recorded an approval and is waiting:");
    say(`    approval  ${approval.id}`);
    say(`    asked by  ${approval.actor}`);
    say(`    rule      ${approval.rule_id}`);
    say(`    reason    ${approval.reason ?? ""}`);
    say(`  the ${String(before)} trial customers are still there.`);

    step(3, "A reviewer decides on the web interface");
    if (options.manual) {
      say(`  open      ${publicUrl}/`);
      say(`  sign in   with this token: ${reviewer.token}`);
      say("  waiting for your decision...");
    } else {
      say(`  ${reviewer.name} signs in at ${publicUrl}/ and approves it.`);
      say("  (This script decides in the reviewer's place, through the HTTP interface the page");
      say("  uses. Run it with --manual to decide in a browser yourself.)");
      const decided = await reviewer.post(`/api/approvals/${approval.id}/approve`, {
        note: "Trial accounts may go. Approved for the demo.",
      });
      if (decided.status !== 200) {
        throw new StepFailed(`the interface answered the approval with ${String(decided.status)}.`);
      }
    }
    let answer = await held.answer;
    // The gateway holds a call for a limited time and then tells the agent to ask again.
    // The same call joins the approval that is already waiting.
    for (let asked = 1; answer.isError && answer.text.startsWith(PENDING); asked += 1) {
      if (asked === 1) {
        say("  still pending. The agent asks again, as the gateway told it to...");
      }
      held = hold(call(DELETE_SQL));
      answer = await held.answer;
    }
    const after = await trialCustomers();
    if (answer.isError && answer.text.startsWith(DENIED) && options.manual) {
      if (after !== before) {
        throw new StepFailed("the deletion was denied, and rows are gone all the same.");
      }
      say(`  denied. The agent was told: ${answer.text}`);
      say(`  the ${String(before)} trial customers are still there.`);
    } else {
      if (answer.isError) {
        throw new StepFailed(`the held call did not go through: ${answer.text}`);
      }
      const deleted = (JSON.parse(answer.text) as Rows).rowCount;
      if (deleted !== before || after !== 0) {
        throw new StepFailed(
          `${String(before)} trial customers were to be deleted; the server reported ` +
            `${String(deleted)} and ${String(after)} are left.`,
        );
      }
      say("  approved. The gateway forwarded the call it had been holding;");
      say(`  the server deleted ${String(deleted)} rows, and no trial customer is left.`);
    }

    step(4, "DROP TABLE is denied");
    say(`  agent calls query: ${DROP_SQL}`);
    const dropped = await call(DROP_SQL);
    if (!dropped.isError || !dropped.text.startsWith("Blocked by policy (rule: no-other-sql).")) {
      throw new StepFailed(`the call should have been blocked by policy, and got: ${dropped.text}`);
    }
    const left = await read(READ_SQL);
    say("  the gateway answered, and the server never saw the call:");
    say(`    ${dropped.text}`);
    say(`  the customers table is still there, with ${String(left.rows.length)} rows.`);
  } finally {
    // Closing the client stops the gateway, which records that it stopped.
    await client.close();
  }

  step(5, "The audit trail is intact");
  const tail = chaperone(["audit", "tail", "-n", "14"]);
  if (tail.status !== 0) {
    throw new StepFailed(`\`chaperone audit tail\` exited with ${String(tail.status)}.`);
  }
  say("  chaperone audit tail -n 14");
  for (const line of tail.stdout.trimEnd().split("\n")) {
    say(`    ${line}`);
  }
  const verified = chaperone(["audit", "verify"]);
  say("  chaperone audit verify");
  for (const line of verified.stdout.trimEnd().split("\n")) {
    say(`    ${line}`);
  }
  if (verified.status !== 0) {
    throw new StepFailed(`\`chaperone audit verify\` exited with ${String(verified.status)}.`);
  }

  say();
  say("Demo finished: every step did what it says.");
  say(`The trail and the approvals can be read at ${publicUrl}/`);
}

/** A call that may be waiting at the gateway, and whether it has been answered. */
interface Held {
  readonly answer: Promise<Answer>;
  readonly answered: () => boolean;
}

function hold(answer: Promise<Answer>): Held {
  let answered = false;
  const settle = (): void => {
    answered = true;
  };
  answer.then(settle, settle);
  return { answer, answered: () => answered };
}

/** Signs the approver in, as the page's own script does. */
async function signIn(base: string, name: string, token: string): Promise<Reviewer> {
  const send = async (path: string, init: RequestInit): Promise<Response> => {
    try {
      return await fetch(`${base}${path}`, {
        ...init,
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
    } catch {
      throw new StepFailed(
        "the web interface did not answer. Is `chaperone ui` running where DEMO_UI_URL says?",
      );
    }
  };
  const login = await send("/api/login", {
    method: "POST",
    headers: { "content-type": "application/json", "x-chaperone-csrf": "sign-in" },
    body: JSON.stringify({ token }),
  });
  if (login.status !== 200) {
    throw new StepFailed(`the web interface answered the sign-in with ${String(login.status)}.`);
  }
  const cookie = login.headers.getSetCookie()[0]?.split(";")[0] ?? "";
  const { csrf } = (await login.json()) as { csrf: string };
  return {
    name,
    token,
    get: (path) => send(path, { headers: { cookie } }),
    post: (path, body) =>
      send(path, {
        method: "POST",
        headers: { cookie, "content-type": "application/json", "x-chaperone-csrf": csrf },
        body: JSON.stringify(body),
      }),
  };
}

/** The approval the held DELETE is waiting for, once the interface lists it. */
async function pendingApproval(reviewer: Reviewer, held: Held): Promise<Approval> {
  for (;;) {
    const response = await reviewer.get("/api/approvals?status=pending");
    if (response.status !== 200) {
      throw new StepFailed(`the interface answered the list with ${String(response.status)}.`);
    }
    const { approvals } = (await response.json()) as { approvals: Approval[] };
    const found = approvals.find(
      (approval) =>
        approval.tool === "query" &&
        (approval.args_redacted as { sql?: unknown } | null)?.sql === DELETE_SQL,
    );
    if (found !== undefined) {
      return found;
    }
    if (held.answered()) {
      const answer = await held.answer;
      throw new StepFailed(
        `the DELETE should have been held for a decision, and was answered at once: ${answer.text}`,
      );
    }
    await pause(POLL_MS);
  }
}

const options = optionsOf(process.argv.slice(2));
if (options === "help") {
  process.stdout.write(USAGE);
} else if (options === undefined) {
  process.stderr.write(USAGE);
  process.exitCode = EXIT_USAGE;
} else {
  try {
    await main(options);
    process.exitCode = EXIT_OK;
  } catch (error) {
    say();
    say(
      error instanceof StepFailed
        ? `DEMO FAILED: ${error.message}`
        : `DEMO FAILED: ${error instanceof Error ? error.message : "unexpected error"}`,
    );
    process.exitCode = EXIT_FAILED;
  }
}
