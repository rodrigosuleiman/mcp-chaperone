/** The two protocol eras, each with a client and a server built with the official SDK of that era. */
import { Client as ModernClient } from "@modelcontextprotocol/client";
import { StdioClientTransport as ModernStdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { Client as LegacyClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport as LegacyStdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { expect } from "vitest";

import { sdkLegacyServerCommand } from "../fixtures/sdk-server-legacy.js";
import { sdkModernServerCommand } from "../fixtures/sdk-server-modern.js";

const CLIENT_INFO = { name: "e2e-client", version: "0.0.1" };

export type ToolResult = Readonly<Record<string, unknown>>;

export interface SdkClient {
  callTool(name: string, args: Record<string, unknown>): Promise<ToolResult>;
  close(): Promise<void>;
}

export interface GatewayCommand {
  readonly command: string;
  readonly args: string[];
  /** Kept away from the output of the tests. */
  readonly stderr: "pipe";
}

export interface Scenario {
  readonly title: string;
  readonly server: { command: string; args: string[] };
  readonly connect: (gateway: GatewayCommand, errors: Error[]) => Promise<SdkClient>;
}

export const scenarios: readonly Scenario[] = [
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

export function textOf(result: ToolResult): string {
  expect(result["content"]).toHaveLength(1);
  const [block] = result["content"] as { type: string; text: string }[];
  expect(block?.type).toBe("text");
  return block?.text ?? "";
}
