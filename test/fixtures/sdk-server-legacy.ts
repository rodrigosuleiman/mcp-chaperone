/**
 * A minimal MCP server of the legacy era (protocol revisions up to `2025-11-25`), built with
 * the official SDK of that era, `@modelcontextprotocol/sdk` 1.x, and served over stdio.
 *
 * It only speaks after an `initialize` handshake and does not know `server/discover`. Its
 * tools, resource and prompt are the ones in `sdk-server-shared.ts`.
 *
 * Start it with {@link sdkLegacyServerCommand}. Like the other fixtures, this file uses only
 * erasable TypeScript syntax, so Node.js runs it without a build step.
 */
import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import {
  announceProcess,
  echoResult,
  failResult,
  inventoryResult,
  promptText,
  queryResult,
  runSlow,
  SDK_LEGACY_SERVER_NAME,
  SDK_PROMPT_NAME,
  SDK_RESOURCE_MIME_TYPE,
  SDK_RESOURCE_NAME,
  SDK_RESOURCE_TEXT,
  SDK_RESOURCE_URI,
  SDK_SERVER_VERSION,
  snapshotResult,
  writeFileResult,
} from "./sdk-server-shared.ts";

const SDK_LEGACY_SERVER_PATH = fileURLToPath(import.meta.url);

/** How to start this server: pass these to `spawn`, or to the gateway under test. */
export function sdkLegacyServerCommand(): { command: string; args: string[] } {
  return { command: process.execPath, args: [SDK_LEGACY_SERVER_PATH] };
}

function createServer(): McpServer {
  const server = new McpServer({ name: SDK_LEGACY_SERVER_NAME, version: SDK_SERVER_VERSION });

  server.registerTool(
    "echo",
    { description: "Returns its text argument.", inputSchema: { text: z.string() } },
    (args) => echoResult(args),
  );
  server.registerTool(
    "query",
    { description: "Pretends to run a SQL statement.", inputSchema: { sql: z.string() } },
    (args) => queryResult(args),
  );
  server.registerTool(
    "write_file",
    {
      description: "Pretends to write a file.",
      inputSchema: { path: z.string(), content: z.string() },
    },
    (args) => writeFileResult(args),
  );
  server.registerTool(
    "slow",
    {
      description: "Reports progress, then finishes or waits to be cancelled.",
      inputSchema: {
        steps: z.number().int().min(0).max(100).default(0),
        hold: z.boolean().default(false),
      },
    },
    (args, extra) =>
      runSlow(args, {
        signal: extra.signal,
        progressToken: extra._meta?.progressToken,
        notify: (params) => extra.sendNotification({ method: "notifications/progress", params }),
      }),
  );
  server.registerTool("fail", { description: "Always reports a tool error." }, () => failResult());

  server.registerTool(
    "inventory",
    {
      description: "Reports the stock of a warehouse as structured content.",
      inputSchema: { warehouse: z.string() },
      outputSchema: {
        warehouse: z.string(),
        total: z.number(),
        ratio: z.number(),
        audited: z.boolean(),
        note: z.string().nullable(),
        items: z.array(
          z.object({ sku: z.string(), quantity: z.number(), tags: z.array(z.string()) }),
        ),
      },
    },
    (args) => inventoryResult(args),
  );
  server.registerTool(
    "snapshot",
    {
      description: "Returns a picture of one mebibyte.",
      inputSchema: { seed: z.number().int().min(0).max(4_294_967_295) },
    },
    (args) => snapshotResult(args),
  );

  server.registerResource(
    SDK_RESOURCE_NAME,
    SDK_RESOURCE_URI,
    { mimeType: SDK_RESOURCE_MIME_TYPE },
    (uri) => ({
      contents: [{ uri: uri.href, mimeType: SDK_RESOURCE_MIME_TYPE, text: SDK_RESOURCE_TEXT }],
    }),
  );

  server.registerPrompt(
    SDK_PROMPT_NAME,
    { description: "Asks for a greeting.", argsSchema: { name: z.string() } },
    ({ name }) => ({
      messages: [{ role: "user", content: { type: "text", text: promptText(name) } }],
    }),
  );

  return server;
}

const entry = process.argv[1];
if (entry !== undefined && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  announceProcess();
  await createServer().connect(new StdioServerTransport());
}
