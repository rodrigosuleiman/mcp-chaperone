/**
 * The package as somebody else gets it: `npm pack` makes the tarball, `npm install` puts it in
 * an empty directory with nothing but what the package itself asks for, and everything is then
 * run from there. What the tests of the source tree cannot see is what this file is for: a
 * file the build does not ship, or a dependency the gateway needs and only declares for
 * development.
 *
 * Installing needs the packages the gateway depends on, from npm's cache or from the registry.
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { VALID_TEXT } from "../../src/cli/validate.js";
import { DEFAULT_DENIAL_TEXT } from "../../src/enforcement/index.js";
import { VERSION } from "../../src/version.js";
import { createTestSchema, testDatabaseUrl } from "../fixtures/postgres.js";
import type { TestSchema } from "../fixtures/postgres.js";
import { sdkLegacyServerCommand } from "../fixtures/sdk-server-legacy.js";

const DATABASE = testDatabaseUrl();
const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const BUILT = join(ROOT, "dist", "cli", "bin.js");
const INSTALL_TIMEOUT_MS = 300_000;
const TEST_TIMEOUT_MS = 60_000;
const PACKAGE_NAME = "mcp-chaperone";
/** The two names the command is installed under. */
const COMMANDS = ["chaperone", "mcp-chaperone"];

const POLICY = `version: 1
default: deny
rules:
  - id: allow-echo
    tool: echo
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "e2e-package-"));
/** The empty directory the package is installed in. */
const clean = join(scratch, "clean");
/** Where the installed package ends up. */
const installed = join(clean, "node_modules", PACKAGE_NAME);

interface Run {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

/** Runs a program to its end. Nothing of the gateway's own environment reaches it. */
function run(command: string, args: readonly string[], cwd: string, timeout = 30_000): Run {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
  const result = spawnSync(command, args, { cwd, encoding: "utf8", timeout, input: "", env });
  if (result.error !== undefined) {
    throw result.error;
  }
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** The same, for a program that must succeed. Gives what it printed. */
function ok(command: string, args: readonly string[], cwd: string, timeout?: number): string {
  const result = run(command, args, cwd, timeout);
  expect({ command, args, status: result.status, stderr: result.stderr }).toMatchObject({
    command,
    args,
    status: 0,
  });
  return result.stdout;
}

/** The installed command, the way a shell finds it: `npx`, without permission to download it. */
function npx(args: readonly string[], cwd = clean): Run {
  return run("npx", ["--no-install", ...args], cwd);
}

/** Every file under a directory, as paths relative to it with forward slashes. */
function filesUnder(directory: string, prefix = ""): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? filesUnder(join(directory, entry.name), `${prefix}${entry.name}/`)
      : [`${prefix}${entry.name}`],
  );
}

interface Packed {
  readonly filename: string;
  readonly files: { path: string }[];
}

let packed: Packed;
const schemas: TestSchema[] = [];
const clients: Client[] = [];

beforeAll(() => {
  if (!existsSync(BUILT)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
  mkdirSync(clean);
  // Lifecycle scripts are off for both steps: the tarball is made of what is already built,
  // and nothing the gateway depends on needs to run code to be installed.
  const output = ok(
    "npm",
    ["pack", "--json", "--ignore-scripts", "--pack-destination", scratch],
    ROOT,
    INSTALL_TIMEOUT_MS,
  );
  const [entry] = JSON.parse(output) as Packed[];
  if (entry === undefined) {
    throw new Error("npm pack reported no tarball");
  }
  packed = entry;
  writeFileSync(join(clean, "package.json"), JSON.stringify({ name: "clean", private: true }));
  ok(
    "npm",
    [
      "install",
      join(scratch, packed.filename),
      "--ignore-scripts",
      "--prefer-offline",
      "--no-audit",
      "--no-fund",
    ],
    clean,
    INSTALL_TIMEOUT_MS,
  );
}, INSTALL_TIMEOUT_MS * 2);

afterEach(async () => {
  for (const client of clients.splice(0)) {
    await client.close();
  }
  for (const schema of schemas.splice(0)) {
    await schema.drop();
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

/** Writes a configuration and a policy in a directory of their own, outside the installation. */
function configure(name: string, store: Record<string, unknown>): string {
  const directory = join(scratch, name);
  mkdirSync(directory);
  const server = sdkLegacyServerCommand();
  const file = join(directory, "chaperone.config.yaml");
  // JSON is YAML.
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "sdk", command: server.command, args: server.args },
      policy: { path: "policy.yaml" },
      actor: { id: "agent" },
      store,
      logging: { level: "error" },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), POLICY);
  return file;
}

describe(
  "the package installed from its tarball in an empty directory",
  { timeout: TEST_TIMEOUT_MS },
  () => {
    it("E2E-16: the tarball holds the built gateway, its migrations and its papers, and nothing else", () => {
      const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
        version: string;
      };
      expect(packed.filename).toBe(`${PACKAGE_NAME}-${manifest.version}.tgz`);
      const paths = packed.files.map((file) => file.path).sort();
      const outside = paths.filter((path) => !path.startsWith("dist/"));
      expect(outside).toEqual(["LICENSE", "README.md", "package.json"]);
      // Everything the build made is in it, and so nothing the build did not make.
      expect(paths.filter((path) => path.startsWith("dist/"))).toEqual(
        filesUnder(join(ROOT, "dist"), "dist/").sort(),
      );
      expect(paths).toContain("dist/cli/bin.js");
      // The migrations are data, not compiled code: the ones in the source tree are all there.
      const migrations = readdirSync(join(ROOT, "src", "store", "migrations")).sort();
      expect(migrations.length).toBeGreaterThan(0);
      expect(paths.filter((path) => path.startsWith("dist/store/migrations/"))).toEqual(
        migrations.map((name) => `dist/store/migrations/${name}`),
      );
      // No source, no test, no example, no environment file.
      expect(
        paths.filter(
          (path) =>
            /(^|\/)(src|test|examples|scripts|node_modules|\.github)\//.test(path) ||
            /(^|\/)\.env/.test(path) ||
            (path.endsWith(".ts") && !path.endsWith(".d.ts")),
        ),
      ).toEqual([]);
    });

    it("E2E-16: the installation holds the package and what it depends on, without anything it only develops with", () => {
      expect(filesUnder(installed).sort()).toEqual(packed.files.map((file) => file.path).sort());
      const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
        dependencies: Record<string, string>;
        devDependencies: Record<string, string>;
      };
      const present = (name: string): boolean => existsSync(join(clean, "node_modules", name));
      expect(Object.keys(manifest.dependencies).filter((name) => !present(name))).toEqual([]);
      // The tests of the source tree would pass with a runtime dependency declared as a
      // development one. Here there is none to lean on.
      expect(Object.keys(manifest.devDependencies).filter(present)).toEqual([]);
      expect(readdirSync(join(clean, "node_modules", ".bin")).sort()).toEqual(
        expect.arrayContaining(COMMANDS),
      );
    });

    it.each(COMMANDS)("E2E-16: `npx %s --help` works", (command) => {
      const help = npx([command, "--help"]);
      expect({ status: help.status, stderr: help.stderr }).toEqual({ status: 0, stderr: "" });
      expect(help.stdout).toMatch(/^Usage: chaperone \[options\] \[command\]\n/);
      for (const name of [
        "run",
        "validate",
        "policy",
        "db",
        "audit",
        "approver",
        "approvals",
        "ui",
      ]) {
        expect(help.stdout).toMatch(new RegExp(`^  ${name}\\b`, "m"));
      }
      // It is the installed copy that answered, not the one in the source tree.
      const version = npx([command, "--version"]);
      expect(version).toEqual({ status: 0, stdout: `${VERSION}\n`, stderr: "" });
    });

    it("E2E-16: outside the installation, `npx` does not find the command", () => {
      const elsewhere = join(scratch, "elsewhere");
      mkdirSync(elsewhere);
      const result = npx([PACKAGE_NAME, "--help"], elsewhere);
      expect(result.status).not.toBe(0);
      expect(result.stdout).not.toContain("Usage:");
    });

    it("E2E-16: the installed gateway checks a configuration and a policy", () => {
      const file = configure("validate", { driver: "memory" });
      const valid = npx([PACKAGE_NAME, "validate", "--config", file]);
      expect(valid).toEqual({ status: 0, stdout: VALID_TEXT, stderr: "" });

      writeFileSync(join(scratch, "validate", "policy.yaml"), "version: 1\ndefault: allow\n");
      const invalid = npx([PACKAGE_NAME, "validate", "--config", file]);
      expect(invalid.status).toBe(78);
      expect(invalid.stdout).toBe("");
      expect(invalid.stderr).toContain("policy.yaml");
    });

    it("E2E-16: the installed gateway runs between a client and a server, and applies the policy", async () => {
      const file = configure("run", { driver: "memory" });
      const errors: Error[] = [];
      const client = new Client({ name: "e2e-client", version: "0.0.1" });
      client.onerror = (error) => {
        errors.push(error);
      };
      clients.push(client);
      // The client starts the command npm installed, as an application's configuration would.
      await client.connect(
        new StdioClientTransport({
          command: join(clean, "node_modules", ".bin", PACKAGE_NAME),
          args: ["run", "--config", file],
          stderr: "pipe",
        }),
      );

      // Only `echo` has a rule, so it is the only tool the client is offered.
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["echo"]);
      const echoed = await client.callTool({ name: "echo", arguments: { text: "from a tarball" } });
      expect(echoed.isError).not.toBe(true);
      expect(echoed.content).toEqual([{ type: "text", text: "from a tarball" }]);
      const denied = await client.callTool({ name: "query", arguments: { sql: "select 1" } });
      expect(denied.isError).toBe(true);
      expect(denied.content).toEqual([{ type: "text", text: DEFAULT_DENIAL_TEXT }]);
      expect(errors).toEqual([]);
    });

    it.skipIf(DATABASE === undefined)(
      "E2E-16: the installed gateway creates its schema in a database and keeps a trail that verifies",
      async () => {
        const schema = await createTestSchema(String(DATABASE));
        schemas.push(schema);
        const file = configure("database", { driver: "postgres", url: schema.url });
        const chaperone = (args: readonly string[]): Run =>
          npx([PACKAGE_NAME, ...args, "--config", file]);

        // A database nobody prepared: the gateway refuses to run and says what to do.
        const early = chaperone(["run"]);
        expect(early.status).toBe(78);
        expect(early.stderr).toContain("chaperone db migrate");

        // The migrations came with the package.
        expect(chaperone(["db", "migrate"]).status).toBe(0);
        const status = chaperone(["db", "status"]);
        expect(status.status).toBe(0);
        expect(status.stdout).toContain("status: up to date\n");
        const version = /^schema version: (\d+)$/m.exec(status.stdout)?.[1];
        expect(Number(version)).toBe(
          readdirSync(join(installed, "dist", "store", "migrations")).length,
        );

        const client = new Client({ name: "e2e-client", version: "0.0.1" });
        clients.push(client);
        await client.connect(
          new StdioClientTransport({
            command: join(clean, "node_modules", ".bin", PACKAGE_NAME),
            args: ["run", "--config", file],
            stderr: "pipe",
          }),
        );
        const echoed = await client.callTool({ name: "echo", arguments: { text: "recorded" } });
        expect(echoed.content).toEqual([{ type: "text", text: "recorded" }]);
        await client.close();

        const verified = chaperone(["audit", "verify"]);
        expect(verified.status).toBe(0);
        expect(verified.stdout).toMatch(/^audit trail: intact$/m);
        const tail = chaperone(["audit", "tail", "--json"]);
        expect(tail.status).toBe(0);
        const events = tail.stdout
          .split("\n")
          .filter((line) => line !== "")
          .map((line) => (JSON.parse(line) as { event_type: string }).event_type);
        expect(events).toEqual([
          "gateway_start",
          "call_decision",
          "call_completed",
          "gateway_stop",
        ]);
      },
    );
  },
);
