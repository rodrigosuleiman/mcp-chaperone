import { readFileSync } from "node:fs";

import { afterAll, describe, expect, it } from "vitest";

import { MIGRATE_HINT, NO_DATABASE_TEXT } from "../../../src/cli/db.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import { main, USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import {
  DEFAULT_UI_HOST,
  DEFAULT_UI_PORT,
  NO_TLS_REFUSED_TEXT,
  UI_HOST_TEXT,
  UI_PORT_TEXT,
} from "../../../src/cli/ui.js";
import { createMemoryStore, latestSchemaVersion } from "../../../src/store/index.js";
import {
  CSRF_HEADER,
  LOGIN_ATTEMPTS_PER_WINDOW,
  LOGIN_WINDOW_MS,
  SECURITY_HEADERS,
  SIGN_IN_CSRF,
} from "../../../src/ui/index.js";
import type { Store } from "../../../src/store/index.js";
import { CONFIG_TEXT, fakeProcess, workspace } from "./support.js";

const files = workspace();
const COMMANDS = readFileSync(new URL("../../../docs/commands.md", import.meta.url), "utf8");
const POSTGRES_CONFIG = CONFIG_TEXT.replace(
  "driver: memory",
  "driver: postgres\n  url: postgres://gateway:hunter2@db.internal:5432/audit",
);

afterAll(() => {
  files.remove();
});

/** Runs `chaperone ui` with arguments that must end it before it listens anywhere. */
async function run(
  args: readonly string[],
  open?: () => Store,
): Promise<{ code: number; stdout: string; stderr: string; handlers: number }> {
  const process = fakeProcess(open === undefined ? {} : { openStore: open });
  const code = await main(["ui", ...args], process.deps);
  return {
    code,
    stdout: process.stdout(),
    stderr: process.stderr(),
    handlers: process.handlers(),
  };
}

describe("chaperone ui, before it listens", () => {
  it("is listed in the help, with its options", async () => {
    const process = fakeProcess();
    expect(await main(["--help"], process.deps)).toBe(0);
    expect(process.stdout()).toMatch(
      /^ {2}ui \[options\]\s+serve the web interface approvers decide on/m,
    );
    const help = await run(["--help"]);
    expect(help.code).toBe(0);
    for (const option of [
      "--host <address>",
      "--port <port>",
      "--i-understand-no-tls",
      "--config <path>",
    ]) {
      expect(help.stdout).toContain(option);
    }
    expect(help.stdout).toContain(`(default: ${DEFAULT_UI_HOST})`);
    expect(help.stdout).toContain(`(default: ${String(DEFAULT_UI_PORT)})`);
    expect([DEFAULT_UI_HOST, DEFAULT_UI_PORT]).toEqual(["127.0.0.1", 8787]);
  });

  it.each(["-1", "65536", "99999", "100000", "8787.5", "http", "0x50", " 80", "", "1e3"])(
    "refuses the port %j with exit code 64 and opens nothing",
    async (port) => {
      let opened = 0;
      const outcome = await run(["--port", port, "--config", files.config(POSTGRES_CONFIG)], () => {
        opened += 1;
        return createMemoryStore();
      });
      expect(outcome).toEqual({ code: 64, stdout: "", stderr: UI_PORT_TEXT, handlers: 0 });
      expect(opened).toBe(0);
    },
  );

  it.each(["localhost", "example.com", "127.0.0.1:80", "127.1", "", "*", "[::1]"])(
    "refuses the host %j, which is not an IP address, with exit code 64",
    async (host) => {
      const outcome = await run(["--host", host, "--config", files.config(POSTGRES_CONFIG)]);
      expect(outcome).toEqual({ code: 64, stdout: "", stderr: UI_HOST_TEXT, handlers: 0 });
    },
  );

  it.each([
    "0.0.0.0",
    "192.168.1.10",
    "10.0.0.1",
    "128.0.0.1",
    "::",
    "::ffff:127.0.0.1",
    "fe80::1",
    "::1%lo0",
  ])("UI-41: refuses to listen on %s without --i-understand-no-tls, and says why", async (host) => {
    let opened = 0;
    const outcome = await run(["--host", host, "--config", files.config(POSTGRES_CONFIG)], () => {
      opened += 1;
      return createMemoryStore();
    });
    expect(outcome).toEqual({ code: 64, stdout: "", stderr: NO_TLS_REFUSED_TEXT, handlers: 0 });
    expect(opened).toBe(0);
    expect(NO_TLS_REFUSED_TEXT).toContain("--i-understand-no-tls");
    expect(NO_TLS_REFUSED_TEXT).toContain("Nothing was started.");
  });

  it("needs a configuration file", async () => {
    expect(await run([])).toEqual({ code: 78, stdout: "", stderr: NO_CONFIG_TEXT, handlers: 0 });
  });

  it("needs a database: with the memory store it exits with 78", async () => {
    const outcome = await run(["--config", files.config()]);
    expect(outcome).toEqual({ code: 78, stdout: "", stderr: NO_DATABASE_TEXT, handlers: 0 });
  });

  it.each([
    [0, MIGRATE_HINT],
    [latestSchemaVersion() - 1, MIGRATE_HINT],
    [latestSchemaVersion() + 1, "Upgrade chaperone."],
  ])(
    "never migrates: with the schema at version %s it exits with 78 and listens nowhere",
    async (version, hint) => {
      let closes = 0;
      const memory = createMemoryStore();
      const outcome = await run(["--port", "0", "--config", files.config(POSTGRES_CONFIG)], () => ({
        ...memory,
        schemaVersion: () => Promise.resolve(version),
        close: () => {
          closes += 1;
          return memory.close();
        },
      }));
      expect(outcome.code).toBe(78);
      expect(outcome.stdout).toBe("");
      expect(outcome.stderr).toBe(
        `chaperone: the database schema is at version ${String(version)} and this version of ` +
          `chaperone works with version ${String(latestSchemaVersion())}. ${hint}\n`,
      );
      expect(outcome.handlers).toBe(0);
      expect(closes).toBe(1);
    },
  );

  it.each([
    ["an option it does not have", ["--tls"]],
    ["an argument", ["now"]],
    ["--host without a value", ["--host"]],
  ])("answers %s with the usage error", async (_what, args) => {
    expect(await run(args)).toEqual({
      code: 64,
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
      handlers: 0,
    });
  });
});

describe("ui: the command reference", () => {
  const flat = COMMANDS.replace(/\s+/g, " ");

  it("shows the command with the address it listens on by default", () => {
    expect(COMMANDS).toContain(
      `chaperone ui                                # http://${DEFAULT_UI_HOST}:${String(DEFAULT_UI_PORT)}/\n`,
    );
    expect(flat).toContain("It listens on `127.0.0.1` unless told otherwise.");
    expect(flat).toContain("it refuses to start without `--i-understand-no-tls`");
  });

  it.each([
    "`GET /healthz`",
    '`POST /api/login` with `{"token": "..."}`',
    "`POST /api/logout`",
    "`GET /api/approvals?status=`",
    "`GET /api/approvals/:id`",
    '`POST /api/approvals/:id/approve` with `{"note"?}`',
    '`POST /api/approvals/:id/deny` with `{"note"?}`',
    "`GET /api/audit?tool=&actor=&decision=&limit=`",
    "| `/` ",
    "| `/approvals/:id` ",
    "| `/history` ",
    "| `/audit` ",
  ])("names %s", (address) => {
    expect(COMMANDS).toContain(address);
  });

  it("says what a POST must carry, and what every answer carries", () => {
    expect(flat).toContain(
      "Every `POST` carries an `X-Chaperone-CSRF` header: the word `" +
        SIGN_IN_CSRF +
        "` on `POST /api/login`, and the `csrf` value that request answered with on every " +
        "`POST` of the session after it.",
    );
    expect(CSRF_HEADER).toBe("x-chaperone-csrf");
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
      expect(flat.toLowerCase()).toContain(`\`${name}: ${value.toLowerCase()}\``);
    }
  });

  it("says how many attempts to sign in an address has, and what the server answers to", () => {
    expect(LOGIN_ATTEMPTS_PER_WINDOW).toBe(5);
    expect(LOGIN_WINDOW_MS).toBe(60_000);
    expect(flat).toContain("**Five attempts to sign in per minute from one address.**");
    expect(flat).toContain(
      "A request whose `Host` header is not an IP address, `localhost` or the host name of " +
        "`approval.notify.ui_base_url` is answered `421`",
    );
    expect(flat).toContain("`421` for a `Host` header the server does not answer to");
    expect(flat).toContain("`429` for too many attempts to sign in");
  });

  it("no longer says that the protection against other pages is missing", () => {
    const start = COMMANDS.indexOf("\n## The web interface\n");
    expect(start).toBeGreaterThanOrEqual(0);
    const section = COMMANDS.slice(start);
    expect(section).not.toContain("Not built yet");
    expect(section).toContain("(limitations.md#the-web-interface)");
  });
});
