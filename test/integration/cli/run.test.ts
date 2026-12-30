import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { UPSTREAM_STDERR_PREFIX } from "../../../src/upstream/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import {
  fakeUpstreamCommand,
  HUGE_LINE_METHOD,
  IGNORING_SIGTERM_TEXT,
  SPAWNED_METHOD,
  STAYING_ALIVE_TEXT,
} from "../../fixtures/fake-upstream.js";
import type { Harness, HarnessExit } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import { ALLOW_ALL_POLICY } from "../../fixtures/enforcement.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const GRACE_MS = 200;
const scratch = mkdtempSync(join(tmpdir(), "run-test-"));
let counter = 0;

interface GatewayOptions {
  /** Extra keys for the `upstream` section of the configuration. */
  readonly upstream?: Record<string, unknown>;
  /** Extra top-level sections of the configuration. */
  readonly config?: Record<string, unknown>;
  /** Extra environment variables for the gateway process. */
  readonly env?: Record<string, string>;
  /** Start the upstream from a command after `--` instead of from the configuration. */
  readonly commandLine?: boolean;
  /** Do not wait for the gateway to report that it has started. */
  readonly noWait?: boolean;
}

interface Gateway {
  readonly harness: Harness;
  /** Process id of the upstream, from the gateway's startup record. */
  readonly upstreamPid: number;
  /** The JSON records the gateway logged so far. */
  readonly logs: () => Record<string, unknown>[];
}

const gateways: Harness[] = [];
const strays: number[] = [];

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

/** The message of the records that carry an audit event, which the memory store writes to stderr. */
const AUDIT_EVENT = '"msg":"audit event"';

/**
 * The log records, without the audit events. Those are the audit trail of a
 * gateway that has no database, not what it logs about its work: they name
 * the tool, the client and the arguments as redacted.
 */
function parseLogs(lines: readonly string[]): Record<string, unknown>[] {
  return lines.flatMap((line) => {
    if (!line.startsWith("{") || line.includes(AUDIT_EVENT)) {
      return [];
    }
    return [JSON.parse(line) as Record<string, unknown>];
  });
}

/** Everything written to stderr except the audit events. */
function logText(harness: Harness): string {
  return harness
    .stderrLines()
    .filter((line) => !line.includes(AUDIT_EVENT))
    .join("\n");
}

/** Runs the compiled gateway as a process, in front of a fake upstream it starts itself. */
async function startGateway(
  script: FakeUpstreamScript,
  options: GatewayOptions = {},
): Promise<Gateway> {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const fake = fakeUpstreamCommand(script);
  const file = join(directory, "chaperone.config.yaml");
  // JSON is YAML: the script travels as is.
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: {
        name: "fake",
        ...(options.commandLine === true ? {} : { command: fake.command, args: fake.args }),
        env: fake.env,
        shutdown_grace_ms: GRACE_MS,
        ...options.upstream,
      },
      policy: { path: "policy.yaml" },
      actor: { id: "tester" },
      store: { driver: "memory" },
      ...options.config,
    }),
  );
  // These tests are about the process and its streams: the policy allows every call.
  writeFileSync(join(directory, "policy.yaml"), ALLOW_ALL_POLICY);

  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const harness = await startHarness({
    kind: "binary",
    command: process.execPath,
    args: [
      BIN,
      "run",
      "--config",
      file,
      ...(options.commandLine === true ? ["--", fake.command, ...fake.args] : []),
    ],
    env: { ...inherited, ...options.env },
  });
  gateways.push(harness);
  let upstreamPid = -1;
  if (options.noWait !== true) {
    const started = await harness.expectStderr((line) => line.includes('"gateway started"'), {
      timeoutMs: WAIT_MS,
    });
    upstreamPid = (JSON.parse(started) as { pid: number }).pid;
    strays.push(upstreamPid);
  }
  return { harness, upstreamPid, logs: () => parseLogs(harness.stderrLines()) };
}

function request(id: number | string, method: string, params?: unknown): unknown {
  return { jsonrpc: "2.0", id, method, ...(params === undefined ? {} : { params }) };
}

function hasId(id: number | string | null): (message: unknown) => boolean {
  return (message) => (message as { id?: unknown }).id === id;
}

async function exitOf(harness: Harness): Promise<HarnessExit> {
  return harness.exited();
}

const ECHO: FakeUpstreamScript = {
  rules: [
    { method: "ping", do: [{ type: "result", result: { ok: true } }] },
    { method: "inspect", do: [{ type: "inspect" }] },
  ],
};

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const harness of gateways.splice(0)) {
    harness.signal("SIGKILL");
    await harness.exited().catch(() => undefined);
  }
  for (const pid of strays.splice(0)) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already gone, as it should be.
    }
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("chaperone run: relaying", () => {
  it("relays requests and responses between the client and the upstream it starts", async () => {
    const { harness } = await startGateway(ECHO);

    await harness.send(request(1, "ping"));
    await harness.send(request("1", "ping"));

    expect(await harness.expect(hasId(1), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { ok: true },
    });
    expect(await harness.expect(hasId("1"), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: "1",
      result: { ok: true },
    });
    expect((await harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);
  });

  it("CF-20 starts the command given after -- when the configuration has none", async () => {
    const { harness } = await startGateway(ECHO, { commandLine: true });
    await harness.send(request(1, "ping"));
    expect(await harness.expect(hasId(1), { timeoutMs: WAIT_MS })).toMatchObject({
      result: { ok: true },
    });
    expect((await harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);
  });

  it("UP-03 UP-04 UP-05 gives the upstream the configured variables and the gateway's own, minus CHAPERONE_*", async () => {
    const { harness } = await startGateway(ECHO, {
      upstream: {
        env: {
          ...fakeUpstreamCommand(ECHO).env,
          CONFIGURED: "${GATEWAY_ONLY_SOURCE}",
        },
      },
      env: {
        CHAPERONE_DATABASE_URL: "postgres://audit-secret",
        CHAPERONE_ACTOR: "tester",
        GATEWAY_ONLY_SOURCE: "interpolated",
        PLAIN_VARIABLE: "inherited",
      },
    });

    await harness.send(request(1, "inspect"));
    const response = (await harness.expect(hasId(1), { timeoutMs: WAIT_MS })) as {
      result: { env: Record<string, string> };
    };
    const { env } = response.result;

    expect(env["CONFIGURED"]).toBe("interpolated");
    expect(env["PLAIN_VARIABLE"]).toBe("inherited");
    expect(Object.keys(env).filter((name) => name.toUpperCase().startsWith("CHAPERONE_"))).toEqual(
      [],
    );
    expect(JSON.stringify(env)).not.toContain("audit-secret");
    await harness.close({ timeoutMs: WAIT_MS });
  });

  it("UP-06 runs the upstream in the configured working directory, relative to the configuration file", async () => {
    const { harness } = await startGateway(ECHO, { upstream: { cwd: "." } });
    await harness.send(request(1, "inspect"));
    const response = (await harness.expect(hasId(1), { timeoutMs: WAIT_MS })) as {
      result: { cwd: string };
    };
    expect(
      response.result.cwd.startsWith(scratch) || response.result.cwd.includes("run-test-"),
    ).toBe(true);
    await harness.close({ timeoutMs: WAIT_MS });
  });

  it("UP-08 UP-09 relays the upstream's stderr to stderr with a prefix and never to stdout", async () => {
    const { harness } = await startGateway({
      onStart: [{ type: "stderr", text: '{"jsonrpc":"2.0","id":1,"result":"forged"}' }],
      rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
    });

    await harness.expectStderr(
      (line) => line === `${UPSTREAM_STDERR_PREFIX}{"jsonrpc":"2.0","id":1,"result":"forged"}`,
      { timeoutMs: WAIT_MS },
    );
    await harness.send(request(2, "ping"));
    await harness.expect(hasId(2), { timeoutMs: WAIT_MS });
    await harness.close({ timeoutMs: WAIT_MS });

    expect(harness.stdoutLines()).toEqual(['{"jsonrpc":"2.0","id":2,"result":{}}']);
  });

  it("PX-17 PX-18 writes nothing but JSON-RPC messages to stdout, with logging at its most verbose", async () => {
    const { harness, logs } = await startGateway(
      {
        onStart: [
          { type: "raw", text: "this is not JSON" },
          { type: "send", message: { jsonrpc: "2.0", id: 999, result: "leaked-content-marker" } },
          { type: "send", message: [{ jsonrpc: "2.0", method: "batched" }] },
          { type: "huge", bytes: 70_000 },
          { type: "stderr", text: "upstream diagnostics" },
          { type: "send", message: { jsonrpc: "2.0", method: "notifications/ready" } },
        ],
        rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
      },
      { config: { logging: { level: "trace" }, limits: { max_message_bytes: 65_536 } } },
    );

    await harness.expect(
      (message) => (message as { method?: string }).method === "notifications/ready",
      {
        timeoutMs: WAIT_MS,
      },
    );
    await harness.sendRaw("{not json\n");
    await harness.sendRaw("[]\n");
    await harness.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "x" } });
    await harness.send(request(5, " Tools/Call "));
    await harness.send(request(6, "ping"));
    await harness.expect(hasId(6), { timeoutMs: WAIT_MS });
    expect((await harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

    expect(harness.invalidStdoutLines()).toEqual([]);
    expect(harness.unterminatedStdout()).toBe("");
    expect(harness.messages()).toEqual([
      { jsonrpc: "2.0", method: "notifications/ready" },
      { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
      { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
      { jsonrpc: "2.0", id: 5, error: { code: -32601, message: "Method not found" } },
      { jsonrpc: "2.0", id: 6, result: {} },
    ]);
    for (const line of harness.stdoutLines()) {
      expect(line).not.toMatch(/[\r\n]/);
    }

    // Everything else went to stderr: the upstream's own, and one record per decision.
    expect(harness.stderrLines()).toContain(`${UPSTREAM_STDERR_PREFIX}upstream diagnostics`);
    const proxyRecords = logs()
      .filter((record) => record["component"] === "proxy")
      .map((record) => [record["msg"], record["from"] ?? "client", record["reason"]]);
    expect(proxyRecords).toEqual(
      expect.arrayContaining([
        ["message dropped", "upstream", "invalid_json"],
        ["message dropped", "upstream", "unsolicited_response"],
        ["message dropped", "upstream", "batch"],
        ["message dropped", "upstream", "oversized"],
        ["message refused", "client", "invalid_json"],
        ["message refused", "client", "batch"],
        ["message dropped", "client", "tools_call_notification"],
        ["message refused", "client", "tools_call_lookalike"],
      ]),
    );
    const stderr = logText(harness);
    expect(stderr).not.toContain("leaked-content-marker");
    expect(stderr).not.toContain(HUGE_LINE_METHOD);
    for (const record of logs()) {
      expect(record).toMatchObject({
        level: expect.stringMatching(/^(trace|debug|info|warn|error)$/) as string,
        time: expect.any(Number) as number,
        instance: expect.stringMatching(/^[0-9a-f-]{36}$/) as string,
        // The components `run` logs under. The watcher of the policy file is one of them: on
        // some systems it reports the file the test has just written, and says so at this level.
        component: expect.stringMatching(/^(run|proxy|policy|audit)$/) as string,
        msg: expect.any(String) as string,
      });
    }
  });
});

describe("chaperone run: protocol era", () => {
  const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
  const SCRIPT: FakeUpstreamScript = {
    rules: [
      {
        method: "initialize",
        do: [{ type: "result", result: { protocolVersion: "2025-11-25", capabilities: {} } }],
      },
      { method: "tools/call", do: [{ type: "result", result: { content: [] } }] },
    ],
  };

  function eraRecords(records: Record<string, unknown>[]): unknown[] {
    return records
      .filter((record) => typeof record["era"] === "string")
      .map((record) => [record["level"], record["component"], record["era"], record["msg"]]);
  }

  it("ER-05 warns once, on stderr, about tool calls with no handshake and no protocol version", async () => {
    const { harness, logs } = await startGateway(SCRIPT);
    for (const id of [1, 2, 3]) {
      await harness.send(request(id, "tools/call", { name: "secret-tool-name", arguments: {} }));
      await harness.expect(hasId(id), { timeoutMs: WAIT_MS });
    }
    expect((await harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

    expect(eraRecords(logs())).toEqual([
      [
        "warn",
        "proxy",
        "legacy",
        "tool call without a handshake or a protocol version: treated as a legacy request",
      ],
    ]);
    // The calls were relayed, and nothing about them went to the log.
    expect(harness.messages()).toHaveLength(3);
    expect(harness.invalidStdoutLines()).toEqual([]);
    expect(logText(harness)).not.toContain("secret-tool-name");
  });

  it("ER-01 ER-03 logs the era a client shows, and never what the client says about itself", async () => {
    const { harness, logs } = await startGateway(SCRIPT);
    await harness.send(
      request(0, "initialize", {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "client-name-marker", version: "client-version-marker" },
      }),
    );
    await harness.expect(hasId(0), { timeoutMs: WAIT_MS });
    await harness.send(request(1, "tools/call", { name: "echo" }));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });
    await harness.send(
      request(2, "tools/call", {
        name: "echo",
        _meta: {
          [VERSION_KEY]: "version-marker",
          "io.modelcontextprotocol/clientInfo": { name: "client-name-marker" },
          traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        },
      }),
    );
    await harness.expect(hasId(2), { timeoutMs: WAIT_MS });
    expect((await harness.close({ timeoutMs: WAIT_MS })).code).toBe(0);

    expect(eraRecords(logs())).toEqual([
      ["info", "proxy", "legacy", "protocol era detected"],
      ["info", "proxy", "modern", "protocol era detected"],
    ]);
    const stderr = logText(harness);
    for (const marker of [
      "client-name-marker",
      "client-version-marker",
      "version-marker",
      "4bf92f35",
    ]) {
      expect(stderr).not.toContain(marker);
    }
    expect(harness.invalidStdoutLines()).toEqual([]);
  });
});

describe("chaperone run: ending", () => {
  it.each([3, 42])("UP-10 exits with code %i when the upstream exits with it", async (code) => {
    const { harness, upstreamPid, logs } = await startGateway({
      rules: [
        { method: "ping", do: [{ type: "result", result: {} }] },
        { method: "quit", do: [{ type: "exit", code }] },
      ],
    });
    await harness.send(request(1, "ping"));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });

    await harness.send(request(2, "quit"));

    expect(await exitOf(harness)).toEqual({ code, signal: null });
    await gone(upstreamPid);
    expect(logs().at(-1)).toMatchObject({ level: "error", code, msg: "the upstream exited" });
  });

  it("UP-10 answers the tool calls left pending when the upstream exits, then exits with its code", async () => {
    const { harness } = await startGateway({
      rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
      exitAfter: { messages: 3, code: 9 },
    });
    await harness.send(request(1, "ping"));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });

    await harness.send(request(2, "tools/call", { name: "slow", arguments: {} }));
    await harness.send(request(3, "resources/list"));

    expect(await harness.expect(hasId(2), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: 2,
      error: { code: -32603, message: "upstream exited" },
    });
    expect(await exitOf(harness)).toEqual({ code: 9, signal: null });
    expect(harness.messages()).toHaveLength(2);
  });

  it("UP-11 exits with code 1 when a signal ends the upstream", async () => {
    const { harness, upstreamPid } = await startGateway({
      rules: [
        { method: "ping", do: [{ type: "result", result: {} }] },
        { method: "crash", do: [{ type: "kill", signal: "SIGKILL" }] },
      ],
    });
    await harness.send(request(1, "ping"));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });

    await harness.send(request(2, "crash"));

    expect(await exitOf(harness)).toEqual({ code: 1, signal: null });
    await gone(upstreamPid);
  });

  it("UP-12 UP-16 ends the upstream and exits 0 when the client closes the gateway's stdin", async () => {
    const { harness, upstreamPid, logs } = await startGateway(ECHO);
    expect(isAlive(upstreamPid)).toBe(true);

    harness.closeInput();

    expect(await exitOf(harness)).toEqual({ code: 0, signal: null });
    await gone(upstreamPid);
    expect(logs().at(-1)).toMatchObject({
      level: "info",
      reason: "client_closed",
      escalation: "none",
      msg: "gateway stopped",
    });
  });

  it("UP-13 UP-16 kills an upstream that ignores both the closed stdin and SIGTERM", async () => {
    const { harness, upstreamPid, logs } = await startGateway({
      onStdinEnd: "stay",
      ignoreSigterm: true,
    });

    harness.closeInput();
    await harness.expectStderr(
      (line) => line === `${UPSTREAM_STDERR_PREFIX}${STAYING_ALIVE_TEXT}`,
      {
        timeoutMs: WAIT_MS,
      },
    );

    expect(await exitOf(harness)).toEqual({ code: 0, signal: null });
    await gone(upstreamPid);
    expect(harness.stderrLines()).toContain(`${UPSTREAM_STDERR_PREFIX}${IGNORING_SIGTERM_TEXT}`);
    expect(logs().at(-1)).toMatchObject({ escalation: "SIGKILL", msg: "gateway stopped" });
  });

  it.each([
    ["UP-14", "SIGTERM"],
    ["UP-15", "SIGINT"],
  ] as const)("%s UP-16 ends the upstream and exits 0 on %s", async (_id, signal) => {
    const { harness, upstreamPid, logs } = await startGateway(ECHO);
    await harness.send(request(1, "ping"));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });

    expect(harness.signal(signal)).toBe(true);

    expect(await exitOf(harness)).toEqual({ code: 0, signal: null });
    await gone(upstreamPid);
    expect(logs().map((record) => record["msg"])).toEqual(
      expect.arrayContaining(["signal received, shutting down", "gateway stopped"]),
    );
    expect(
      logs().find((record) => record["msg"] === "signal received, shutting down"),
    ).toMatchObject({ signal });
    expect(harness.messages()).toHaveLength(1);
  });

  it("UP-14 UP-16 ends the processes the upstream started too, even ones that ignore SIGTERM", async () => {
    const { harness, upstreamPid } = await startGateway({
      onStart: [{ type: "spawn", script: { onStdinEnd: "stay", ignoreSigterm: true } }],
      onStdinEnd: "stay",
      ignoreSigterm: true,
    });
    const spawned = (await harness.expect(
      (message) => (message as { method?: string }).method === SPAWNED_METHOD,
      { timeoutMs: WAIT_MS },
    )) as { params: { pid: number } };
    const grandchild = spawned.params.pid;
    strays.push(grandchild);
    // It reports staying alive only after it has installed its SIGTERM handler.
    await harness.expectStderr(
      (line) => line === `${UPSTREAM_STDERR_PREFIX}${STAYING_ALIVE_TEXT}`,
      {
        timeoutMs: WAIT_MS,
      },
    );

    harness.signal("SIGTERM");

    expect(await exitOf(harness)).toEqual({ code: 0, signal: null });
    await gone(upstreamPid);
    await gone(grandchild);
  });

  it("UP-14 answers a pending tool call before exiting on a signal", async () => {
    const { harness } = await startGateway({ rules: [] });
    await harness.send(request(7, "tools/call", { name: "slow", arguments: {} }));
    // The request is on its way once a later one has been refused in order.
    await harness.sendRaw("[]\n");
    await harness.expect(hasId(null), { timeoutMs: WAIT_MS });

    harness.signal("SIGTERM");

    expect(await harness.expect(hasId(7), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: 7,
      error: { code: -32603, message: "upstream exited" },
    });
    expect(await exitOf(harness)).toEqual({ code: 0, signal: null });
  });
});

describe("chaperone run: an upstream that does not start", () => {
  it("UP-02 exits 1 with a clear error, and a clean stdout, when the command does not exist", async () => {
    const { harness, logs } = await startGateway(ECHO, {
      upstream: { command: join(scratch, "no-such-program"), args: [] },
      noWait: true,
    });

    expect(await exitOf(harness)).toEqual({ code: 1, signal: null });
    expect(harness.stdoutLines()).toEqual([]);
    expect(logs()).toEqual([
      expect.objectContaining({
        level: "error",
        component: "run",
        reason: "ENOENT",
        msg: "the upstream could not be started",
      }),
    ]);
  });

  it.each([
    [0, 1],
    [5, 5],
  ])(
    "UP-17 reports an upstream that exits with code %i at once as a failure to start, exit %i",
    async (code, expected) => {
      const { harness, logs } = await startGateway(
        {
          onStart: [
            { type: "stderr", text: "usage: server [options]" },
            { type: "exit", code },
          ],
        },
        { noWait: true },
      );

      expect(await exitOf(harness)).toEqual({ code: expected, signal: null });
      expect(harness.stdoutLines()).toEqual([]);
      expect(harness.stderrLines()).toContain(`${UPSTREAM_STDERR_PREFIX}usage: server [options]`);
      expect(logs().at(-1)).toMatchObject({
        level: "error",
        code,
        msg: "the upstream failed to start: it exited without writing anything to stdout",
      });
    },
  );

  it("UP-07 passes arguments with shell syntax to the upstream literally", async () => {
    const fake = fakeUpstreamCommand(ECHO);
    const hostile = [
      "a b",
      "$(touch pwned)",
      "; exit 3",
      "&& false",
      '"quoted"',
      "`id`",
      "${HOME}",
    ];
    const { harness } = await startGateway(ECHO, {
      upstream: { args: [...fake.args, ...hostile.slice(0, -1), "$${HOME}".slice(1)] },
      env: { HOME: "/home/interpolated" },
    });
    await harness.send(request(1, "inspect"));
    const response = (await harness.expect(hasId(1), { timeoutMs: WAIT_MS })) as {
      result: { argv: string[] };
    };
    // Only the ${VAR} reference is replaced, by the gateway and not by a shell.
    expect(response.result.argv.slice(-hostile.length)).toEqual([
      ...hostile.slice(0, -1),
      "/home/interpolated",
    ]);
    await harness.close({ timeoutMs: WAIT_MS });
  });
});
