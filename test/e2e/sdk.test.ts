/**
 * The compiled gateway between a client and a server that are both built with the official MCP
 * SDK, in each protocol era: the 1.x SDK for the legacy era (an `initialize` handshake) and the
 * 2.x SDK for the modern era (`server/discover` and per-request metadata).
 *
 * The client starts the gateway the way a real application does, as a child process it talks
 * to over stdio, and the gateway starts the server. Nothing here looks at bytes: a test passes
 * when the SDK client, with all its own validation, gets what the SDK server sent.
 */
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

import { Client as ModernClient } from "@modelcontextprotocol/client";
import { StdioClientTransport as ModernStdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { Client as LegacyClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport as LegacyStdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, afterEach, describe, expect, it } from "vitest";

import { UPSTREAM_STDERR_PREFIX } from "../../src/upstream/index.js";
import { sdkLegacyServerCommand } from "../fixtures/sdk-server-legacy.js";
import { sdkModernServerCommand } from "../fixtures/sdk-server-modern.js";
import {
  inventoryOf,
  promptText,
  SDK_FAIL_TEXT,
  SDK_LEGACY_SERVER_NAME,
  SDK_MODERN_SERVER_NAME,
  SDK_PROMPT_NAME,
  SDK_QUERY_ROWS,
  SDK_RESOURCE_MIME_TYPE,
  SDK_RESOURCE_NAME,
  SDK_RESOURCE_TEXT,
  SDK_RESOURCE_URI,
  SDK_SERVER_PID_DIR_ENV,
  SDK_SERVER_VERSION,
  SDK_SLOW_CANCELLED_TEXT,
  SDK_SNAPSHOT_BYTES,
  SDK_SNAPSHOT_MIME_TYPE,
  SDK_TOOL_NAMES,
  slowFinishedText,
  snapshotDigest,
} from "../fixtures/sdk-server-shared.js";

const BIN = fileURLToPath(new URL("../../dist/cli/bin.js", import.meta.url));
const MODERN_REVISION = "2026-07-28";
const WAIT_MS = 15_000;
const TEST_TIMEOUT_MS = 60_000;
/**
 * How long the gateway waits for the server to end by itself once its input is closed. Long
 * enough that a signal is only ever sent to a server that ignores the closed input, however
 * slow the machine.
 */
const GRACE_MS = 5_000;
const CLIENT_INFO = { name: "e2e-client", version: "0.0.1" };

const DENIED_BY_RULE_TEXT =
  "Blocked by policy (rule: no-delete). Deleting rows is not allowed through the agent.";
const DENIED_BY_DEFAULT_TEXT = "Blocked by policy: no rule allows this tool call.";
/** Lets every tool of the SDK server through, except a query that deletes. */
const POLICY = `version: 1
default: deny
rules:
  - id: no-delete
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^delete "
    action: deny
    message: "Deleting rows is not allowed through the agent."
${SDK_TOOL_NAMES.map((name) => `  - id: allow-${name.replace("_", "-")}\n    tool: ${name}\n    action: allow\n`).join("")}`;

/** Denies `slow` outright and says nothing about `fail`: neither may be offered to the client. */
const NARROW_POLICY = `version: 1
default: deny
rules:
  - id: no-slow
    tool: slow
    action: deny
    message: "Slow calls are switched off."
  - id: no-delete
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: "^delete "
    action: deny
  - id: allow-query
    tool: query
    action: allow
  - id: review-writes
    tool: write_file
    action: require_approval
  - id: allow-echo
    tool: echo
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "e2e-sdk-"));
let counter = 0;

// --- What a test needs from an SDK client, whichever SDK it comes from ---------------------

interface Progress {
  readonly progress: number;
  readonly total?: number | undefined;
  readonly message?: string | undefined;
}

interface CallOptions {
  readonly onprogress?: (progress: Progress) => void;
  readonly signal?: AbortSignal;
}

/** A tool result as either SDK hands it over: `content`, and `isError` when the tool failed. */
type ToolResult = Readonly<Record<string, unknown>>;

interface SdkClient {
  /** Name and version the server reported about itself. */
  serverInfo(): { name: string; version: string } | undefined;
  /** The protocol revision the client and the server settled on. */
  protocolVersion(): string | undefined;
  listTools(): Promise<{ tools: { name: string }[] }>;
  callTool(name: string, args: Record<string, unknown>, options?: CallOptions): Promise<ToolResult>;
  listResources(): Promise<{ resources: { uri: string; name: string }[] }>;
  readResource(uri: string): Promise<{ contents: unknown[] }>;
  listPrompts(): Promise<{ prompts: { name: string }[] }>;
  getPrompt(name: string, args: Record<string, string>): Promise<{ messages: unknown[] }>;
  close(): Promise<void>;
}

/** How to start the gateway, in the terms both SDK transports share. */
interface GatewayCommand {
  readonly command: string;
  readonly args: string[];
  readonly stderr: "pipe";
}

interface Connection {
  readonly client: SdkClient;
  /** The gateway's stderr. */
  readonly stderr: Readable;
  /** Process id of the gateway the client is talking to. */
  readonly gatewayPid: number;
}

function requireStream(stream: unknown): Readable {
  if (stream === null) {
    throw new Error("the transport did not expose the gateway's stderr");
  }
  return stream as Readable;
}

function requirePid(pid: number | null): number {
  if (pid === null) {
    throw new Error("the transport did not start the gateway");
  }
  return pid;
}

/** A client of the 1.x SDK: it opens with `initialize` and knows nothing else. */
async function connectLegacyClient(gateway: GatewayCommand, errors: Error[]): Promise<Connection> {
  const transport = new LegacyStdioClientTransport(gateway);
  const stderr = requireStream(transport.stderr);
  const client = new LegacyClient(CLIENT_INFO);
  client.onerror = (error) => {
    errors.push(error);
  };
  await client.connect(transport);
  return {
    stderr,
    gatewayPid: requirePid(transport.pid),
    client: {
      serverInfo: () => client.getServerVersion(),
      // The 1.x client does not expose the negotiated revision for stdio.
      protocolVersion: () => undefined,
      listTools: () => client.listTools(),
      callTool: (name, args, options) =>
        client.callTool({ name, arguments: args }, undefined, options),
      listResources: () => client.listResources(),
      readResource: (uri) => client.readResource({ uri }),
      listPrompts: () => client.listPrompts(),
      getPrompt: (name, args) => client.getPrompt({ name, arguments: args }),
      close: () => client.close(),
    },
  };
}

/**
 * A client of the 2.x SDK. It first asks `server/discover`, on a second gateway process that
 * it starts and discards. Pinned to a revision it then speaks the modern protocol or fails; in
 * `auto` mode it falls back to `initialize` when the answer is not a modern one.
 */
async function connectModernClient(
  gateway: GatewayCommand,
  errors: Error[],
  mode: "auto" | { pin: string },
): Promise<Connection> {
  const transport = new ModernStdioClientTransport(gateway);
  const stderr = requireStream(transport.stderr);
  const client = new ModernClient(CLIENT_INFO, { versionNegotiation: { mode } });
  client.onerror = (error) => {
    errors.push(error);
  };
  await client.connect(transport);
  return {
    stderr,
    gatewayPid: requirePid(transport.pid),
    client: {
      serverInfo: () => client.getServerVersion(),
      protocolVersion: () => client.getNegotiatedProtocolVersion(),
      listTools: () => client.listTools(),
      callTool: (name, args, options) => client.callTool({ name, arguments: args }, options),
      listResources: () => client.listResources(),
      readResource: (uri) => client.readResource({ uri }),
      listPrompts: () => client.listPrompts(),
      getPrompt: (name, args) => client.getPrompt({ name, arguments: args }),
      close: () => client.close(),
    },
  };
}

// --- Scenarios -------------------------------------------------------------------------------

interface Scenario {
  readonly title: string;
  /** The era the gateway must detect on the connection. */
  readonly era: "legacy" | "modern";
  readonly server: { command: string; args: string[] };
  readonly serverName: string;
  /** The revision the client must end up with, when the client can tell. */
  readonly protocolVersion: string | undefined;
  /**
   * Gateway processes the client starts for one connection. The 2.x client asks
   * `server/discover` on a process of its own, which it then discards.
   */
  readonly gatewayProcesses: number;
  readonly connect: (gateway: GatewayCommand, errors: Error[]) => Promise<Connection>;
}

const legacyScenario: Scenario = {
  title: "legacy era: 1.x SDK client and 1.x SDK server",
  era: "legacy",
  server: sdkLegacyServerCommand(),
  serverName: SDK_LEGACY_SERVER_NAME,
  protocolVersion: undefined,
  gatewayProcesses: 1,
  connect: connectLegacyClient,
};

const modernScenario: Scenario = {
  title: "modern era: 2.x SDK client pinned to 2026-07-28 and 2.x SDK server",
  era: "modern",
  server: sdkModernServerCommand(),
  serverName: SDK_MODERN_SERVER_NAME,
  protocolVersion: MODERN_REVISION,
  gatewayProcesses: 2,
  connect: (gateway, errors) => connectModernClient(gateway, errors, { pin: MODERN_REVISION }),
};

const autoModernScenario: Scenario = {
  title: "version negotiation: 2.x SDK client in auto mode and 2.x SDK server",
  era: "modern",
  server: sdkModernServerCommand(),
  serverName: SDK_MODERN_SERVER_NAME,
  protocolVersion: MODERN_REVISION,
  gatewayProcesses: 2,
  connect: (gateway, errors) => connectModernClient(gateway, errors, "auto"),
};

const autoLegacyScenario: Scenario = {
  title: "version negotiation: 2.x SDK client in auto mode and 1.x SDK server",
  era: "legacy",
  server: sdkLegacyServerCommand(),
  serverName: SDK_LEGACY_SERVER_NAME,
  protocolVersion: "2025-11-25",
  gatewayProcesses: 2,
  connect: (gateway, errors) => connectModernClient(gateway, errors, "auto"),
};

// --- A session: one client, the gateway it started and the server behind it ----------------

interface Session {
  readonly client: SdkClient;
  /** Errors the SDK client reported outside a request, such as output it could not parse. */
  readonly errors: readonly Error[];
  readonly gatewayPid: number;
  /** Lines the gateway wrote to stderr so far. */
  readonly stderrLines: () => readonly string[];
  /** Resolves with the first stderr line, past or future, that satisfies `predicate`. */
  readonly stderrLine: (predicate: (line: string) => boolean) => Promise<string>;
  /** The JSON records the gateway logged so far. */
  readonly logs: () => Record<string, unknown>[];
  /** Every server process started for this session, with the gateway process that started it. */
  readonly processes: () => { server: number; gateway: number }[];
  readonly close: () => Promise<void>;
}

const sessions: Session[] = [];
const strays = new Set<number>();

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Resolves once no process with this pid exists any more. A process that ended takes a moment to be reaped. */
async function gone(pid: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (isAlive(pid)) {
    if (Date.now() > deadline) {
      throw new Error(`process ${String(pid)} is still alive`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function collectLines(stream: Readable): Pick<Session, "stderrLines" | "stderrLine"> {
  const lines: string[] = [];
  const waiters = new Set<() => void>();
  let rest = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk: string) => {
    const parts = (rest + chunk).split("\n");
    rest = parts.pop() ?? "";
    lines.push(...parts);
    for (const waiter of waiters) {
      waiter();
    }
  });
  return {
    stderrLines: () => lines,
    stderrLine: (predicate) =>
      new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => {
          waiters.delete(check);
          reject(new Error(`no such line on stderr; got:\n${lines.join("\n")}`));
        }, WAIT_MS);
        function check(): void {
          const found = lines.find(predicate);
          if (found !== undefined) {
            clearTimeout(timer);
            waiters.delete(check);
            resolve(found);
          }
        }
        waiters.add(check);
        check();
      }),
  };
}

function parseLogs(lines: readonly string[]): Record<string, unknown>[] {
  return lines.flatMap((line) =>
    line.startsWith("{") ? [JSON.parse(line) as Record<string, unknown>] : [],
  );
}

async function openSession(scenario: Scenario, policy = POLICY): Promise<Session> {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  const pids = join(directory, "pids");
  mkdirSync(pids, { recursive: true });
  const file = join(directory, "chaperone.config.yaml");
  // JSON is YAML.
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: {
        name: "sdk",
        command: scenario.server.command,
        args: scenario.server.args,
        env: { [SDK_SERVER_PID_DIR_ENV]: pids },
        shutdown_grace_ms: GRACE_MS,
      },
      policy: { path: "policy.yaml" },
      actor: { id: "tester" },
      store: { driver: "memory" },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), policy);

  const processes = (): { server: number; gateway: number }[] =>
    readdirSync(pids).map((name) => ({
      server: Number(name),
      gateway: Number(readFileSync(join(pids, name), "utf8")),
    }));
  const errors: Error[] = [];
  let connection: Connection;
  try {
    connection = await scenario.connect(
      { command: process.execPath, args: [BIN, "run", "--config", file], stderr: "pipe" },
      errors,
    );
  } finally {
    for (const { server, gateway } of processes()) {
      strays.add(server).add(gateway);
    }
  }
  strays.add(connection.gatewayPid);
  const stderr = collectLines(connection.stderr);
  const session: Session = {
    client: connection.client,
    errors,
    gatewayPid: connection.gatewayPid,
    ...stderr,
    logs: () => parseLogs(stderr.stderrLines()),
    processes,
    close: () => connection.client.close(),
  };
  sessions.push(session);
  return session;
}

function textOf(result: ToolResult): string {
  expect(result["content"]).toHaveLength(1);
  const [block] = result["content"] as { type: string; text: string }[];
  expect(block?.type).toBe("text");
  return block?.text ?? "";
}

/** Resolves once the gateway has logged that it stopped, with the record. */
async function stopRecord(session: Session): Promise<Record<string, unknown>> {
  const line = await session.stderrLine((candidate) => candidate.includes('"gateway stopped"'));
  return JSON.parse(line) as Record<string, unknown>;
}

afterEach(async () => {
  for (const session of sessions.splice(0)) {
    await session.close();
  }
  for (const pid of strays) {
    if (isAlive(pid)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // It ended in between.
      }
    }
  }
  strays.clear();
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

// --- Tests -----------------------------------------------------------------------------------

/** What every pairing of client and server must manage: connect, list, call, and leave nothing behind. */
function connectionTests(scenario: Scenario, id: string): void {
  it(`${id}: the client connects, lists the tools and calls them`, async () => {
    const session = await openSession(scenario);
    const { client } = session;

    expect(client.serverInfo()).toMatchObject({
      name: scenario.serverName,
      version: SDK_SERVER_VERSION,
    });
    expect(client.protocolVersion()).toBe(scenario.protocolVersion);

    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual([...SDK_TOOL_NAMES]);

    const echoed = await client.callTool("echo", { text: 'through the gateway: "é", 🚀, \n' });
    expect(echoed["isError"]).not.toBe(true);
    expect(textOf(echoed)).toBe('through the gateway: "é", 🚀, \n');

    const sql = "SELECT id, name FROM users WHERE name <> 'x' -- all of them";
    const queried = await client.callTool("query", { sql });
    expect(JSON.parse(textOf(queried))).toEqual({ sql, rows: SDK_QUERY_ROWS });

    const written = await client.callTool("write_file", { path: "/tmp/a b.txt", content: "héllo" });
    expect(textOf(written)).toBe("would write 6 bytes to /tmp/a b.txt");

    // An error reported by the tool is a result the client can read, not a failed request.
    const failed = await client.callTool("fail", {});
    expect(failed["isError"]).toBe(true);
    expect(textOf(failed)).toBe(SDK_FAIL_TEXT);

    // The gateway followed the conversation without taking part in it.
    await session.stderrLine((line) => line.includes('"protocol era detected"'));
    const eras = session.logs().filter((record) => record["msg"] === "protocol era detected");
    expect(eras.map((record) => record["era"])).toEqual([scenario.era]);
    expect(session.logs().filter((record) => record["level"] === "error")).toEqual([]);
    expect(session.errors).toEqual([]);
  });

  it(`${scenario.era === "legacy" ? "E2E-02" : "E2E-04"} E2E-05: a denied call reaches the client as a tool error it accepts and can read`, async () => {
    const session = await openSession(scenario);
    const { client } = session;

    // Denied by a rule: the client gets a result, not a failed request, and the rule's words.
    const deleted = await client.callTool("query", { sql: "  DELETE FROM users" });
    expect(deleted["isError"]).toBe(true);
    expect(textOf(deleted)).toBe(DENIED_BY_RULE_TEXT);

    // A tool no rule mentions, which the server does not have either: denied by default.
    const unknown = await client.callTool("drop_database", { name: "production" });
    expect(unknown["isError"]).toBe(true);
    expect(textOf(unknown)).toBe(DENIED_BY_DEFAULT_TEXT);

    // The connection is as good as before: the next allowed call goes through.
    const sql = "SELECT 1";
    const queried = await client.callTool("query", { sql });
    expect(queried["isError"]).not.toBe(true);
    expect(JSON.parse(textOf(queried))).toEqual({ sql, rows: SDK_QUERY_ROWS });

    // The SDK client raised nothing about the shape of what the gateway answered.
    expect(session.errors).toEqual([]);
    await session.stderrLine((line) => line.includes('"allow-query"'));
    const decisions = session
      .logs()
      .filter((record) => record["msg"] === "tool call decided")
      .map((record) => [record["decision"], record["rule"]]);
    expect(decisions).toEqual([
      ["deny", "no-delete"],
      ["deny", "__default__"],
      ["allow", "allow-query"],
    ]);
  });

  it("E2E-09: the tools the client is offered do not include the ones the policy denies outright", async () => {
    const session = await openSession(scenario, NARROW_POLICY);
    const { client } = session;

    // The server has seven tools. `slow` is denied by a rule without a condition and no rule
    // is about `fail`, `inventory` or `snapshot`; the other three may get through, depending
    // on the call.
    const shown = ["echo", "query", "write_file"];
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(shown);
    const full = (await openSession(scenario)).client;
    const everything = await full.listTools();
    expect(everything.tools.map((tool) => tool.name)).toEqual([...SDK_TOOL_NAMES]);
    // What is left of each tool is what the server said about it.
    expect(tools).toEqual(everything.tools.filter((tool) => shown.includes(tool.name)));

    // Hiding a tool is not what protects it: calling it anyway is denied.
    const slow = await client.callTool("slow", { steps: 1 });
    expect(slow["isError"]).toBe(true);
    expect(textOf(slow)).toBe("Blocked by policy (rule: no-slow). Slow calls are switched off.");
    const failed = await client.callTool("fail", {});
    expect(failed["isError"]).toBe(true);
    expect(textOf(failed)).toBe(DENIED_BY_DEFAULT_TEXT);
    // And a tool that is shown still works.
    const echoed = await client.callTool("echo", { text: "still here" });
    expect(textOf(echoed)).toBe("still here");

    await session.stderrLine((line) => line.includes('"allow-echo"'));
    expect(session.logs().filter((record) => record["level"] === "error")).toEqual([]);
    expect(session.errors).toEqual([]);
  });

  it("E2E-13: closing the client ends the gateway and the server, and no process is left", async () => {
    const session = await openSession(scenario);
    await session.client.listTools();
    const processes = session.processes();
    expect(processes).toHaveLength(scenario.gatewayProcesses);
    expect(processes.map((entry) => entry.gateway)).toContain(session.gatewayPid);

    await session.close();

    for (const { server, gateway } of processes) {
      await gone(server);
      await gone(gateway);
    }
    // The gateway was not killed: it saw its input close and wound the server down itself,
    // and closing the server's input was enough.
    expect(await stopRecord(session)).toMatchObject({
      reason: "client_closed",
      escalation: "none",
    });
    expect(session.errors).toEqual([]);
  });
}

/** The rest of the protocol surface, for the pairing of each era's own client and server. */
function relayTests(scenario: Scenario): void {
  it("E2E-10: resources and prompts of the server are reachable", async () => {
    const session = await openSession(scenario);
    const { client } = session;

    const { resources } = await client.listResources();
    expect(resources).toHaveLength(1);
    expect(resources[0]).toMatchObject({ uri: SDK_RESOURCE_URI, name: SDK_RESOURCE_NAME });
    const { contents } = await client.readResource(SDK_RESOURCE_URI);
    expect(contents).toEqual([
      { uri: SDK_RESOURCE_URI, mimeType: SDK_RESOURCE_MIME_TYPE, text: SDK_RESOURCE_TEXT },
    ]);

    const { prompts } = await client.listPrompts();
    expect(prompts.map((prompt) => prompt.name)).toEqual([SDK_PROMPT_NAME]);
    const { messages } = await client.getPrompt(SDK_PROMPT_NAME, { name: "Ada" });
    expect(messages).toEqual([
      { role: "user", content: { type: "text", text: promptText("Ada") } },
    ]);

    // The server's own errors reach the client as errors.
    await expect(client.readResource("fixture://notes/missing")).rejects.toThrow(/not found/i);
    expect(session.errors).toEqual([]);
  });

  it("E2E-11: progress notifications of the server reach the client, in order", async () => {
    const session = await openSession(scenario);
    const abort = new AbortController();
    const seen: Progress[] = [];

    // The server reports three steps and then waits, so that the test, not a race between the
    // last notification and the result, decides when the call is over.
    const call = session.client.callTool(
      "slow",
      { steps: 3, hold: true },
      {
        signal: abort.signal,
        onprogress: (progress) => {
          seen.push(progress);
          if (seen.length === 3) {
            abort.abort(new Error("seen enough"));
          }
        },
      },
    );

    await expect(call).rejects.toThrow("seen enough");
    expect(seen).toEqual([
      { progress: 1, total: 3, message: "step 1 of 3" },
      { progress: 2, total: 3, message: "step 2 of 3" },
      { progress: 3, total: 3, message: "step 3 of 3" },
    ]);

    // A call that asked for no progress gets none, and its result.
    expect(textOf(await session.client.callTool("slow", { steps: 2 }))).toBe(slowFinishedText(2));
    expect(session.errors).toEqual([]);
  });

  it("E2E-12: a cancellation by the client reaches the server", async () => {
    const session = await openSession(scenario);
    const abort = new AbortController();
    let reports = 0;

    // The server reports one step and then waits. The step proves the call is running there.
    const call = session.client.callTool(
      "slow",
      { steps: 1, hold: true },
      {
        signal: abort.signal,
        onprogress: () => {
          reports += 1;
          abort.abort(new Error("cancelled by the test"));
        },
      },
    );

    await expect(call).rejects.toThrow("cancelled by the test");
    expect(reports).toBe(1);
    // A cancelled request is not answered, so the server says on stderr that it was told.
    await session.stderrLine((line) => line === UPSTREAM_STDERR_PREFIX + SDK_SLOW_CANCELLED_TEXT);

    // The connection is still good.
    expect(textOf(await session.client.callTool("echo", { text: "still here" }))).toBe(
      "still here",
    );
    expect(session.errors).toEqual([]);
  });

  it("E2E-18: a tool result with structured content crosses the gateway intact", async () => {
    const session = await openSession(scenario);
    const { client } = session;

    // The client checks structured content against the schema the tool declared, which it
    // learns from the list: that must cross the gateway too.
    const { tools } = await client.listTools();
    const declared = tools.find((tool) => tool.name === "inventory") as
      { outputSchema?: { type?: unknown; required?: unknown } } | undefined;
    expect(declared?.outputSchema?.type).toBe("object");
    expect(declared?.outputSchema?.required).toEqual(
      expect.arrayContaining(["warehouse", "total", "ratio", "audited", "note", "items"]),
    );

    const warehouse = 'north "annex" \u00e9\u{1f680}';
    const result = await client.callTool("inventory", { warehouse });
    expect(result["isError"]).not.toBe(true);
    // Value for value and type for type: null stays null, 0.125 stays a fraction, an empty
    // array stays an array, and no member is added, dropped or reordered into something else.
    expect(result["structuredContent"]).toStrictEqual(inventoryOf(warehouse));
    expect(JSON.stringify(result["structuredContent"])).toBe(
      JSON.stringify(inventoryOf(warehouse)),
    );
    // The text next to it is the server's as well.
    expect(textOf(result)).toBe(JSON.stringify(inventoryOf(warehouse)));

    expect(session.logs().filter((record) => record["level"] === "error")).toEqual([]);
    expect(session.errors).toEqual([]);
  });

  it("E2E-19: a tool result with one mebibyte of binary content in base64 crosses the gateway intact", async () => {
    const session = await openSession(scenario);
    const { client } = session;

    for (const seed of [1, 4_294_967_295]) {
      const result = await client.callTool("snapshot", { seed });
      expect(result["isError"]).not.toBe(true);
      expect(result["content"]).toHaveLength(1);
      const [block] = result["content"] as { type: string; data: string; mimeType: string }[];
      expect(block?.type).toBe("image");
      expect(block?.mimeType).toBe(SDK_SNAPSHOT_MIME_TYPE);
      const data = block?.data ?? "";
      // Canonical base64 of exactly the bytes the server made: decoding and encoding again
      // gives the same text, so nothing was cut, padded or re-encoded on the way.
      const bytes = Buffer.from(data, "base64");
      expect(bytes.toString("base64") === data).toBe(true);
      expect(bytes).toHaveLength(SDK_SNAPSHOT_BYTES);
      expect(createHash("sha256").update(bytes).digest("hex")).toBe(snapshotDigest(seed));
    }
    // The two pictures differ, so the second answer was not the first one again.
    expect(snapshotDigest(1)).not.toBe(snapshotDigest(4_294_967_295));

    // A result of this size did not cost the connection anything.
    expect(textOf(await client.callTool("echo", { text: "still here" }))).toBe("still here");
    expect(session.logs().filter((record) => record["level"] === "error")).toEqual([]);
    expect(session.errors).toEqual([]);
  });

  it("E2E-13: closing the client while a call is in flight leaves no process either", async () => {
    const session = await openSession(scenario);
    let started: () => void = () => undefined;
    const running = new Promise<void>((resolve) => {
      started = resolve;
    });
    const call = session.client
      .callTool("slow", { steps: 1, hold: true }, { onprogress: started })
      .then(
        () => "answered",
        () => "rejected",
      );
    await running;
    const processes = session.processes();
    expect(processes).toHaveLength(scenario.gatewayProcesses);

    await session.close();

    expect(await call).toBe("rejected");
    for (const { server, gateway } of processes) {
      await gone(server);
      await gone(gateway);
    }
    expect(await stopRecord(session)).toMatchObject({ reason: "client_closed" });
  });
}

describe(legacyScenario.title, { timeout: TEST_TIMEOUT_MS }, () => {
  connectionTests(legacyScenario, "E2E-01");
  relayTests(legacyScenario);
});

describe(modernScenario.title, { timeout: TEST_TIMEOUT_MS }, () => {
  connectionTests(modernScenario, "E2E-03");
  relayTests(modernScenario);
});

// The 2.x client decides the era by probing. The gateway must relay the probe and its answer
// untouched, or the client ends up speaking the wrong protocol to the server.
describe(autoModernScenario.title, { timeout: TEST_TIMEOUT_MS }, () => {
  connectionTests(autoModernScenario, "E2E-03");
});

describe(autoLegacyScenario.title, { timeout: TEST_TIMEOUT_MS }, () => {
  connectionTests(autoLegacyScenario, "E2E-01");
});
