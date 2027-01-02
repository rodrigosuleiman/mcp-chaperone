/**
 * A minimal MCP server of the modern era (protocol revision `2026-07-28`), built with the
 * official SDK of that era, `@modelcontextprotocol/server` 2.x, and served over stdio.
 *
 * There is no handshake: every request names its protocol revision, and `server/discover` says
 * what the server supports. The SDK could also serve the legacy era from the same definition;
 * that is switched off here, so an `initialize` request is answered with an error and a test
 * that reaches this server is known to have spoken the modern protocol. Its tools, resource and
 * prompt are the ones in `sdk-server-shared.ts`.
 *
 * Start it with {@link sdkModernServerCommand}. Like the other fixtures, this file uses only
 * erasable TypeScript syntax, so Node.js runs it without a build step.
 */
import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

import {
  announceProcess,
  echoResult,
  failResult,
  inventoryResult,
  promptText,
  queryResult,
  runSlow,
  SDK_MODERN_SERVER_NAME,
  SDK_PROMPT_NAME,
  SDK_RESOURCE_MIME_TYPE,
  SDK_RESOURCE_NAME,
  SDK_RESOURCE_TEXT,
  SDK_RESOURCE_URI,
  SDK_SERVER_VERSION,
  snapshotResult,
  writeFileResult,
} from "./sdk-server-shared.ts";

const SDK_MODERN_SERVER_PATH = fileURLToPath(import.meta.url);

/** How to start this server: pass these to `spawn`, or to the gateway under test. */
export function sdkModernServerCommand(): { command: string; args: string[] } {
  return { command: process.execPath, args: [SDK_MODERN_SERVER_PATH] };
}

function createServer(): McpServer {
  const server = new McpServer({ name: SDK_MODERN_SERVER_NAME, version: SDK_SERVER_VERSION });

  server.registerTool(
    "echo",
    { description: "Returns its text argument.", inputSchema: z.object({ text: z.string() }) },
    (args) => echoResult(args),
  );
  server.registerTool(
    "query",
    {
      description: "Pretends to run a SQL statement.",
      inputSchema: z.object({ sql: z.string() }),
    },
    (args) => queryResult(args),
  );
  server.registerTool(
    "write_file",
    {
      description: "Pretends to write a file.",
      inputSchema: z.object({ path: z.string(), content: z.string() }),
    },
    (args) => writeFileResult(args),
  );
  server.registerTool(
    "slow",
    {
      description: "Reports progress, then finishes or waits to be cancelled.",
      inputSchema: z.object({
        steps: z.number().int().min(0).max(100).default(0),
        hold: z.boolean().default(false),
      }),
    },
    (args, ctx) =>
      runSlow(args, {
        signal: ctx.mcpReq.signal,
        progressToken: ctx.mcpReq._meta?.progressToken,
        notify: (params) => ctx.mcpReq.notify({ method: "notifications/progress", params }),
      }),
  );
  server.registerTool("fail", { description: "Always reports a tool error." }, () => failResult());

  server.registerTool(
    "inventory",
    {
      description: "Reports the stock of a warehouse as structured content.",
      inputSchema: z.object({ warehouse: z.string() }),
      outputSchema: z.object({
        warehouse: z.string(),
        total: z.number(),
        ratio: z.number(),
        audited: z.boolean(),
        note: z.string().nullable(),
        items: z.array(
          z.object({ sku: z.string(), quantity: z.number(), tags: z.array(z.string()) }),
        ),
      }),
    },
    (args) => inventoryResult(args),
  );
  server.registerTool(
    "snapshot",
    {
      description: "Returns a picture of one mebibyte.",
      inputSchema: z.object({ seed: z.number().int().min(0).max(4_294_967_295) }),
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
    { description: "Asks for a greeting.", argsSchema: z.object({ name: z.string() }) },
    ({ name }) => ({
      messages: [{ role: "user", content: { type: "text", text: promptText(name) } }],
    }),
  );

  return server;
}

const entry = process.argv[1];
if (entry !== undefined && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  announceProcess();
  serveStdio(createServer, { legacy: "reject" });
}
