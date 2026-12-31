/**
 * The deferred approval flow from end to end, in each protocol era: a client built with the
 * official MCP SDK starts the compiled gateway, which keeps its approvals and its audit trail
 * in a real PostgreSQL database and starts a server built with the official SDK. The approver
 * is somebody else, at a terminal, with the compiled command line and a token.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { Client as ModernClient } from "@modelcontextprotocol/client";
import { StdioClientTransport as ModernStdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { Client as LegacyClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport as LegacyStdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { approvalPendingText } from "../../src/approval/index.js";
import { APPROVER_TOKEN_ENV } from "../../src/cli/approvals.js";
import { createPostgresStore } from "../../src/store/index.js";
import type { Store } from "../../src/store/index.js";
import { createTestSchema, testDatabaseUrl } from "../fixtures/postgres.js";
import type { TestSchema } from "../fixtures/postgres.js";
import { sdkLegacyServerCommand } from "../fixtures/sdk-server-legacy.js";
import { sdkModernServerCommand } from "../fixtures/sdk-server-modern.js";
import { SDK_QUERY_ROWS } from "../fixtures/sdk-server-shared.js";

const DATABASE = testDatabaseUrl();
const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const TEST_TIMEOUT_MS = 60_000;
const CLIENT_INFO = { name: "e2e-client", version: "0.0.1" };
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/;

/** A statement that changes rows waits one second for a reviewer; any other query goes through. */
const POLICY = `version: 1
default: deny
rules:
  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^(insert|update|delete) "
    action: require_approval
    approval:
      reason: Data modification requires sign-off.
      wait_seconds: 1
  - id: read-only-sql
    tool: query
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "e2e-approval-"));
let counter = 0;

type ToolResult = Readonly<Record<string, unknown>>;

interface SdkClient {
  callTool(name: string, args: Record<string, unknown>): Promise<ToolResult>;
  close(): Promise<void>;
}

interface GatewayCommand {
  readonly command: string;
  readonly args: string[];
  /** Kept away from the output of the tests. */
  readonly stderr: "pipe";
}

interface Scenario {
  readonly title: string;
  readonly server: { command: string; args: string[] };
  readonly connect: (gateway: GatewayCommand, errors: Error[]) => Promise<SdkClient>;
}

const scenarios: readonly Scenario[] = [
  {
    title: "legacy era: 1.x SDK client and 1.x SDK server",
    server: sdkLegacyServerCommand(),
    connect: async (gateway, errors) => {
      const client = new LegacyClient(CLIENT_INFO);
      client.onerror = (error) => {
        errors.push(error);
      };
      await client.connect(new LegacyStdioClientTransport(gateway));
      return {
        callTool: (name, args) => client.callTool({ name, arguments: args }),
        close: () => client.close(),
      };
    },
  },
  {
    title: "modern era: 2.x SDK client pinned to 2026-07-28 and 2.x SDK server",
    server: sdkModernServerCommand(),
    connect: async (gateway, errors) => {
      const client = new ModernClient(CLIENT_INFO, {
        versionNegotiation: { mode: { pin: "2026-07-28" } },
      });
      client.onerror = (error) => {
        errors.push(error);
      };
      await client.connect(new ModernStdioClientTransport(gateway));
      return {
        callTool: (name, args) => client.callTool({ name, arguments: args }),
        close: () => client.close(),
      };
    },
  },
];

function textOf(result: ToolResult): string {
  expect(result["content"]).toHaveLength(1);
  const [block] = result["content"] as { type: string; text: string }[];
  expect(block?.type).toBe("text");
  return block?.text ?? "";
}

const clients: SdkClient[] = [];
const schemas: TestSchema[] = [];
const stores: Store[] = [];

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const client of clients.splice(0)) {
    await client.close();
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

describe.skipIf(DATABASE === undefined).each(scenarios)(
  "$title",
  { timeout: TEST_TIMEOUT_MS },
  (scenario) => {
    it("E2E-07: a call is answered as pending, approved from the command line, and goes through when it is repeated", async () => {
      const schema = await createTestSchema(String(DATABASE));
      schemas.push(schema);
      const store = createPostgresStore({ url: schema.url, maxConnections: 2 });
      stores.push(store);
      await store.migrate();

      counter += 1;
      const directory = join(scratch, `case-${String(counter)}`);
      mkdirSync(directory);
      const file = join(directory, "chaperone.config.yaml");
      // JSON is YAML.
      writeFileSync(
        file,
        JSON.stringify({
          version: 1,
          upstream: { name: "sdk", command: scenario.server.command, args: scenario.server.args },
          policy: { path: "policy.yaml" },
          actor: { id: "agent" },
          store: { driver: "postgres", url: schema.url },
          logging: { level: "error" },
        }),
      );
      writeFileSync(join(directory, "policy.yaml"), POLICY);

      /** The approver's terminal: the compiled command line with the same configuration. */
      const chaperone = (args: readonly string[], token?: string): string => {
        const inherited = Object.fromEntries(
          Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
        );
        const result = spawnSync(process.execPath, [BIN, ...args, "--config", file], {
          encoding: "utf8",
          timeout: 30_000,
          input: "",
          env: { ...inherited, ...(token === undefined ? {} : { [APPROVER_TOKEN_ENV]: token }) },
        });
        expect({ args, status: result.status, stderr: result.stderr }).toEqual({
          args,
          status: 0,
          stderr: "",
        });
        return result.stdout;
      };
      const token = /^token: (.+)$/m.exec(chaperone(["approver", "add", "maria"]))?.[1] ?? "";

      const errors: Error[] = [];
      const client = await scenario.connect(
        { command: process.execPath, args: [BIN, "run", "--config", file], stderr: "pipe" },
        errors,
      );
      clients.push(client);
      const args = { sql: "DELETE FROM users WHERE id = 7" };

      // A query that changes nothing needs nobody.
      const read = await client.callTool("query", { sql: "select 1" });
      expect(read["isError"]).not.toBe(true);

      // 1. The call: nobody decides within the wait, so the client is told to come back.
      const first = await client.callTool("query", args);
      expect(first["isError"]).toBe(true);
      const id = UUID.exec(textOf(first))?.[0] ?? "";
      expect(textOf(first)).toBe(approvalPendingText(id));

      // 2. The approver finds it, looks at it and approves it.
      const listed = chaperone(["approvals", "list", "--status", "pending"]);
      expect(listed).toMatch(
        new RegExp(`^${id} pending [^\\n]* actor=agent upstream=sdk tool=query `),
      );
      const shown = chaperone(["approvals", "show", id]);
      expect(shown).toContain('reason: "Data modification requires sign-off."');
      expect(shown).toContain('"sql": "DELETE FROM users WHERE id = 7"');
      expect(chaperone(["approvals", "approve", id, "--note", "ticket 42"], token)).toContain(
        `approval ${id} was approved by maria`,
      );

      // 3. The same call again uses the approval: the server's own answer comes back.
      const second = await client.callTool("query", args);
      expect(second["isError"]).not.toBe(true);
      expect(JSON.parse(textOf(second))).toEqual({ sql: args.sql, rows: SDK_QUERY_ROWS });

      // 4. The approval let one call through. The next identical call asks again.
      const third = await client.callTool("query", args);
      expect(third["isError"]).toBe(true);
      const next = UUID.exec(textOf(third))?.[0] ?? "";
      expect(next).not.toBe(id);
      expect(textOf(third)).toBe(approvalPendingText(next));

      expect(errors).toEqual([]);
      expect(chaperone(["approvals", "show", id])).toContain("status: consumed\n");

      // 5. The trail tells the whole story, and it is intact.
      const trail = (await store.listAudit({ limit: 100 }))
        .filter((event) => event.approvalId === id || event.eventType === "approval_decision")
        .map((event) => [event.eventType, event.decision, event.decidedBy, event.outcome]);
      expect(trail).toEqual([
        ["approval_requested", "approval_pending", null, null],
        ["call_completed", "approval_pending", null, "not_forwarded"],
        ["approval_decision", "approval_granted", "maria", null],
        ["call_decision", "approval_granted", null, null],
        ["call_completed", "approval_granted", null, "forwarded_ok"],
      ]);
      chaperone(["audit", "verify"]);
    });
  },
);
