/**
 * The MCP server of the demo: one tool, `query`, that runs a SQL statement on the shop
 * database and answers with the rows. It is built with the official SDK and served over
 * stdio, and it does whatever it is asked: deciding what may be asked is the gateway's job.
 *
 * The database is named by the `DATABASE_URL` environment variable.
 *
 * This file uses only erasable TypeScript syntax, so Node.js runs it without a build step.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import pg from "pg";
import { z } from "zod";

/** The most rows one answer carries. */
const MAX_ROWS = 100;
/** How long the database may take to connect, and to run one statement, in milliseconds. */
const DATABASE_TIMEOUT_MS = 5000;

interface ToolResult {
  /** The SDK types a result as open to further members. */
  [key: string]: unknown;
  content: { type: "text"; text: string }[];
  isError?: boolean;
}

function text(value: string, isError = false): ToolResult {
  return { content: [{ type: "text", text: value }], ...(isError ? { isError } : {}) };
}

/** The five-character code PostgreSQL gives an error, when the error is one of its own. */
function sqlStateOf(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[0-9A-Z]{5}$/.test(code) ? code : undefined;
}

const url = process.env["DATABASE_URL"];
if (url === undefined || url === "") {
  process.stderr.write("shop-db: DATABASE_URL is not set\n");
  process.exit(78);
}

const pool = new pg.Pool({
  connectionString: url,
  max: 1,
  connectionTimeoutMillis: DATABASE_TIMEOUT_MS,
  statement_timeout: DATABASE_TIMEOUT_MS,
});
// A connection that breaks while idle is replaced by the pool on the next statement.
pool.on("error", () => undefined);

const server = new McpServer({ name: "shop-db", version: "1.0.0" });

server.registerTool(
  "query",
  {
    description:
      "Runs one SQL statement on the shop database (tables: customers, orders) and returns " +
      "the rows it produced and the number of rows it read or changed.",
    inputSchema: { sql: z.string() },
  },
  async ({ sql }) => {
    try {
      const result = await pool.query<Record<string, unknown>>(sql);
      // A string with several statements comes back as a list of results.
      const results = Array.isArray(result) ? (result as (typeof result)[]) : [result];
      const last = results.at(-1);
      const rows = last?.rows ?? [];
      return text(
        JSON.stringify({
          command: last?.command ?? null,
          rowCount: last?.rowCount ?? null,
          rows: rows.slice(0, MAX_ROWS),
          ...(rows.length > MAX_ROWS ? { truncated: true } : {}),
        }),
      );
    } catch (error) {
      const state = sqlStateOf(error);
      return text(
        state === undefined
          ? "The database could not be reached."
          : `The database refused the statement (SQLSTATE ${state}): ${(error as Error).message}`,
        true,
      );
    }
  },
);

const transport = new StdioServerTransport();
transport.onclose = () => {
  void pool.end();
};
// The gateway ends the server by closing its input.
process.stdin.on("end", () => {
  void server.close();
});
await server.connect(transport);
