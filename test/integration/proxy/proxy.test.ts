import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";

import { afterAll, afterEach, describe, expect, it } from "vitest";

import type { ConnectionEra } from "../../../src/era/index.js";
import type { ProxyEvent, ProxyExit, RunningProxy } from "../../../src/proxy/index.js";
import { startProxy } from "../../../src/proxy/index.js";
import {
  buildUpstreamEnv,
  exitCodeFor,
  UPSTREAM_STDERR_PREFIX,
  UpstreamStartError,
} from "../../../src/upstream/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand, HUGE_LINE_METHOD } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";
import { forwardEverything } from "../../fixtures/enforcement.js";
import { unaudited } from "../../fixtures/audit.js";

const WAIT_MS = 10_000;
const GRACE_MS = 200;
const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
const scratch = mkdtempSync(join(tmpdir(), "proxy-test-"));

interface Gateway {
  readonly harness: Harness;
  readonly events: ProxyEvent[];
  /** What the proxy knows about the client's protocol era. */
  era(): ConnectionEra;
  /** How the proxy ended. Only available once the harness has exited. */
  exit(): ProxyExit;
  /** Process id of the upstream. */
  upstreamPid(): number;
}

interface GatewayOptions {
  readonly maxMessageBytes?: number;
  /** Also write every proxy event to stderr, as a logger at its most verbose level would. */
  readonly logEvents?: boolean;
}

const gateways: Gateway[] = [];
const proxies: RunningProxy[] = [];

function upstreamOptions(script: FakeUpstreamScript): {
  command: string;
  args: string[];
  env: Record<string, string>;
  startTimeoutMs: number;
  shutdownGraceMs: number;
} {
  const { command, args, env } = fakeUpstreamCommand(script);
  return {
    command,
    args,
    env: buildUpstreamEnv(process.env, env),
    startTimeoutMs: WAIT_MS,
    shutdownGraceMs: GRACE_MS,
  };
}

/** Runs the proxy in this process, in front of a fake upstream running as a real process. */
async function startGateway(
  script: FakeUpstreamScript,
  options: GatewayOptions = {},
): Promise<Gateway> {
  const events: ProxyEvent[] = [];
  let exit: ProxyExit | undefined;
  let pid: number | undefined;
  let running: RunningProxy | undefined;
  let started: () => void = () => undefined;
  const ready = new Promise<void>((resolve) => {
    started = resolve;
  });
  const harness = await startHarness({
    kind: "inProcess",
    run: async (io) => {
      const proxy = await startProxy({
        input: io.stdin,
        output: io.stdout,
        maxMessageBytes: options.maxMessageBytes ?? MAX_MESSAGE_BYTES,
        enforce: forwardEverything,
        audit: unaudited,
        onEvent: (event) => {
          if (event.type === "call_decided" || event.type === "call_completed") {
            // What was decided about tool calls is the subject of the enforcement tests.
            return;
          }
          events.push(event);
          if (options.logEvents === true) {
            io.stderr.write(`${JSON.stringify({ level: "trace", ...event })}\n`);
          }
        },
        upstream: { ...upstreamOptions(script), stderr: io.stderr },
      });
      pid = proxy.pid;
      running = proxy;
      proxies.push(proxy);
      started();
      exit = await proxy.exited;
      return exitCodeFor(exit.upstream);
    },
  });
  await ready;
  const gateway: Gateway = {
    harness,
    events,
    era: () => {
      if (running === undefined) {
        throw new Error("the proxy has not started");
      }
      return running.era;
    },
    exit: () => {
      if (exit === undefined) {
        throw new Error("the proxy has not ended yet");
      }
      return exit;
    },
    upstreamPid: () => {
      if (pid === undefined) {
        throw new Error("the upstream has no pid");
      }
      return pid;
    },
  };
  gateways.push(gateway);
  return gateway;
}

afterEach(async () => {
  for (const proxy of proxies.splice(0)) {
    proxy.stop();
    await proxy.exited;
  }
  for (const gateway of gateways.splice(0)) {
    await gateway.harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

type Message = Record<string, unknown>;

function hasId(id: number | string): (message: unknown) => boolean {
  return (message) => (message as Message)["id"] === id;
}

function hasMethod(method: string): (message: unknown) => boolean {
  return (message) => (message as Message)["method"] === method;
}

function request(id: number | string, method: string, params?: unknown): Message {
  return params === undefined
    ? { jsonrpc: "2.0", id, method }
    : { jsonrpc: "2.0", id, method, params };
}

/** The lines the upstream has received so far, as text, asked for with a request of its own. */
async function transcript(gateway: Gateway): Promise<string[]> {
  const id = `transcript-${String(gateway.harness.messages().length)}-${String(Math.random())}`;
  await gateway.harness.send(request(id, "fake/transcript"));
  const response = (await gateway.harness.expect(hasId(id), { timeoutMs: WAIT_MS })) as {
    result: { lines: string[] };
  };
  // The last line is the transcript request itself.
  return response.result.lines.slice(0, -1).map((line) => Buffer.from(line, "base64").toString());
}

const TRANSCRIPT_RULE = { method: "fake/transcript", do: [{ type: "transcript" }] } as const;
const ECHO_RULE = { method: "fake/echo", do: [{ type: "echo" }] } as const;

function echoed(response: unknown): string {
  return Buffer.from((response as { result: { line: string } }).result.line, "base64").toString();
}

/** Resolves once no process with this id exists any more. */
async function gone(pid: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    try {
      process.kill(pid, 0);
    } catch {
      return;
    }
    if (Date.now() > deadline) {
      throw new Error(`process ${String(pid)} is still running`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe("transparent relay", () => {
  it("PX-01 relays an ordinary request and brings the response back", async () => {
    const gateway = await startGateway({
      rules: [{ method: "tools/list", do: [{ type: "result", result: { tools: [] } }] }],
    });
    await gateway.harness.send(request(1, "tools/list"));
    expect(await gateway.harness.expect(hasId(1))).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { tools: [] },
    });
    expect(gateway.events).toEqual([]);
  });

  it("PX-02 delivers a relayed message to the upstream byte for byte", async () => {
    const gateway = await startGateway({ rules: [ECHO_RULE] });
    // Unusual spacing, key order and a duplicate key: nothing is parsed and written again.
    const line =
      '{ "method" : "fake/echo","params":{"b":1,"a":[1,  2],"b":2},\t"id":7 , "jsonrpc":"2.0" }';
    await gateway.harness.sendRaw(`${line}\n`);
    expect(echoed(await gateway.harness.expect(hasId(7)))).toBe(line);
  });

  it("PX-03 relays a notification from the client to the upstream", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    const line = '{"jsonrpc":"2.0","method":"notifications/initialized"}';
    await gateway.harness.sendRaw(`${line}\n`);
    expect(await transcript(gateway)).toEqual([line]);
  });

  it("PX-04 relays a notification from the upstream to the client, byte for byte", async () => {
    const line = '{"jsonrpc":"2.0",  "method":"notifications/tools/list_changed" }';
    const gateway = await startGateway({ onStart: [{ type: "raw", text: line }] });
    await gateway.harness.expect(hasMethod("notifications/tools/list_changed"));
    expect(gateway.harness.stdoutLines()).toEqual([line.trimEnd()]);
  });

  it("PX-05 relays a request from the upstream and the client's response to it", async () => {
    const gateway = await startGateway({
      rules: [
        {
          method: "fake/ask",
          do: [{ type: "send", message: { jsonrpc: "2.0", id: "srv-1", method: "roots/list" } }],
        },
        TRANSCRIPT_RULE,
      ],
    });
    await gateway.harness.send({ jsonrpc: "2.0", method: "fake/ask" });
    expect(await gateway.harness.expect(hasMethod("roots/list"))).toEqual({
      jsonrpc: "2.0",
      id: "srv-1",
      method: "roots/list",
    });
    const response = '{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}';
    await gateway.harness.sendRaw(`${response}\n`);
    expect((await transcript(gateway)).at(-1)).toBe(response);
    expect(gateway.events).toEqual([]);
  });

  it("PX-06 relays a method it does not know, and the upstream's error for it", async () => {
    const error = { code: -32601, message: "Method not found", data: { method: "x/unknown" } };
    const gateway = await startGateway({
      rules: [{ method: "x/unknown", do: [{ type: "error", error }] }],
    });
    await gateway.harness.send(request("u", "x/unknown", { any: "thing" }));
    expect(await gateway.harness.expect(hasId("u"))).toEqual({ jsonrpc: "2.0", id: "u", error });
  });

  it("PX-07 keeps the order of relayed messages in each direction", async () => {
    const fromUpstream = Array.from({ length: 300 }, (_, n) => ({
      jsonrpc: "2.0",
      method: "notifications/fake/tick",
      params: { n },
    }));
    const gateway = await startGateway({
      onStart: fromUpstream.map((message) => ({ type: "send" as const, message })),
      rules: [TRANSCRIPT_RULE],
    });
    const fromClient = Array.from({ length: 300 }, (_, n) =>
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/fake/tock", params: { n } }),
    );
    await gateway.harness.sendRaw(`${fromClient.join("\n")}\n`);
    expect(await transcript(gateway)).toEqual(fromClient);
    await gateway.harness.expect(
      (message) => (message as { params?: { n?: number } }).params?.n === 299,
    );
    expect(gateway.harness.messages().filter(hasMethod("notifications/fake/tick"))).toEqual(
      fromUpstream,
    );
  });

  it("PX-08 gives each of a hundred concurrent requests the response with its own id", async () => {
    const gateway = await startGateway({
      rules: [
        { method: "fake/slow", do: [{ type: "delay", ms: 100 }, { type: "echo" }] },
        { method: "fake/fast", do: [{ type: "echo" }] },
      ],
    });
    const requests = Array.from({ length: 100 }, (_, n) =>
      request(n % 3 === 0 ? `r${String(n)}` : n, n % 2 === 0 ? "fake/slow" : "fake/fast", { n }),
    );
    await gateway.harness.sendRaw(
      `${requests.map((message) => JSON.stringify(message)).join("\n")}\n`,
    );
    for (const message of requests) {
      const id = message["id"] as number | string;
      const response = await gateway.harness.expect(hasId(id), { timeoutMs: WAIT_MS });
      expect(JSON.parse(echoed(response))).toEqual(message);
    }
    expect(gateway.harness.messages()).toHaveLength(100);
  });

  it("PX-09 keeps a numeric id and a string id with the same text apart", async () => {
    const gateway = await startGateway({
      rules: [
        { method: "fake/hold", do: [{ type: "delay", ms: 50 }, { type: "echo" }] },
        ECHO_RULE,
      ],
    });
    await gateway.harness.send(request(1, "fake/hold", { which: "number" }));
    await gateway.harness.send(request("1", "fake/echo", { which: "string" }));
    // The string id is answered while the numeric one is still pending.
    const text = await gateway.harness.expect(hasId("1"));
    const number = await gateway.harness.expect(hasId(1));
    expect(JSON.parse(echoed(text))).toMatchObject({ id: "1", params: { which: "string" } });
    expect(JSON.parse(echoed(number))).toMatchObject({ id: 1, params: { which: "number" } });
    expect(gateway.harness.messages()).toHaveLength(2);
    expect(gateway.events).toEqual([]);
  });

  it("PX-10 refuses a request whose id is still pending and does not forward it", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    await gateway.harness.send(request(5, "fake/first"));
    await gateway.harness.send(request(5, "fake/second"));
    expect(await gateway.harness.expect(hasId(5))).toEqual({
      jsonrpc: "2.0",
      id: 5,
      error: { code: -32600, message: "Invalid Request" },
    });
    expect(await transcript(gateway)).toEqual([JSON.stringify(request(5, "fake/first"))]);
  });

  it("PX-11 drops a response from the upstream that answers nothing the client asked", async () => {
    const forged = { jsonrpc: "2.0", id: 999, result: { content: [{ type: "text", text: "x" }] } };
    const gateway = await startGateway({
      onStart: [{ type: "send", message: forged }],
      rules: [
        {
          method: "fake/poke",
          do: [
            { type: "send", message: { ...forged, id: "never-sent" } },
            {
              type: "send",
              message: { jsonrpc: "2.0", id: null, error: { code: 1, message: "x" } },
            },
            { type: "result", result: { ok: true } },
          ],
        },
      ],
    });
    await gateway.harness.send(request(1, "fake/poke"));
    expect(await gateway.harness.expect(hasId(1))).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { ok: true },
    });
    expect(gateway.harness.messages()).toHaveLength(1);
    expect(gateway.events.map((event) => [event.type, "reason" in event && event.reason])).toEqual([
      ["dropped", "unsolicited_response"],
      ["dropped", "unsolicited_response"],
      ["dropped", "unsolicited_response"],
    ]);
  });

  it("PX-12 answers invalid JSON from the client with -32700 and a null id", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    await gateway.harness.sendRaw('{"jsonrpc":"2.0","id":1,"method":"tools/call",\n');
    expect(await gateway.harness.expect(() => true)).toEqual({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    });
    expect(await transcript(gateway)).toEqual([]);
  });

  it("PX-13 answers a batch from the client with a single -32600 and forwards nothing", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    await gateway.harness.send([
      request(1, "tools/list"),
      request(2, "tools/call", { name: "echo" }),
      { jsonrpc: "2.0", method: "notifications/initialized" },
    ]);
    expect(await gateway.harness.expect(() => true)).toEqual({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    });
    expect(await transcript(gateway)).toEqual([]);
    // One error for the whole batch, and the transcript response: nothing else.
    expect(gateway.harness.messages()).toHaveLength(2);
  });

  it("PX-14 drops a batch from the upstream", async () => {
    const gateway = await startGateway({
      rules: [
        {
          method: "fake/poke",
          do: [
            {
              type: "send",
              message: [
                { jsonrpc: "2.0", id: 1, result: { forged: true } },
                { jsonrpc: "2.0", method: "notifications/fake/in-batch" },
              ],
            },
            { type: "result", result: { ok: true } },
          ],
        },
      ],
    });
    await gateway.harness.send(request(1, "fake/poke"));
    expect(await gateway.harness.expect(hasId(1))).toMatchObject({ result: { ok: true } });
    expect(gateway.harness.messages()).toHaveLength(1);
    expect(gateway.events).toMatchObject([{ type: "dropped", from: "upstream", reason: "batch" }]);
  });

  it("PX-15 drops a client message above the limit and handles the next one", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] }, { maxMessageBytes: 2048 });
    const big = JSON.stringify(request(1, "tools/call", { pad: "x".repeat(2048) }));
    await gateway.harness.sendRaw(`${big}\n`);
    await gateway.harness.send(request(2, "fake/next"));
    expect(await transcript(gateway)).toEqual([JSON.stringify(request(2, "fake/next"))]);
    expect(gateway.harness.messages()).toHaveLength(1);
    expect(gateway.events).toEqual([
      { type: "dropped", from: "client", reason: "oversized", bytes: big.length },
    ]);
  });

  it("PX-16 drops an upstream message above the limit and relays the next one", async () => {
    const gateway = await startGateway(
      {
        rules: [
          {
            method: "fake/big",
            do: [
              { type: "huge", bytes: 2049 },
              { type: "result", result: { ok: true } },
            ],
          },
        ],
      },
      { maxMessageBytes: 2048 },
    );
    await gateway.harness.send(request(1, "fake/big"));
    expect(await gateway.harness.expect(hasId(1))).toMatchObject({ result: { ok: true } });
    expect(gateway.harness.messages()).toHaveLength(1);
    expect(gateway.events).toEqual([
      { type: "dropped", from: "upstream", reason: "oversized", bytes: 2049 },
    ]);
  });

  it("PX-21 carries a message of exactly the size limit intact, in both directions", async () => {
    const recordFile = join(scratch, "px-21.jsonl");
    const gateway = await startGateway({
      recordFile,
      rules: [
        {
          method: "fake/big",
          do: [
            { type: "huge", bytes: MAX_MESSAGE_BYTES },
            { type: "result", result: { ok: true } },
          ],
        },
      ],
    });
    const head = '{"jsonrpc":"2.0","id":1,"method":"fake/big","params":{"pad":"';
    const tail = '"}}';
    const line = `${head}${"y".repeat(MAX_MESSAGE_BYTES - head.length - tail.length)}${tail}`;
    expect(Buffer.byteLength(line)).toBe(MAX_MESSAGE_BYTES);
    await gateway.harness.sendRaw(`${line}\n`);
    expect(await gateway.harness.expect(hasId(1), { timeoutMs: WAIT_MS })).toMatchObject({
      result: { ok: true },
    });
    const recorded = readFileSync(recordFile, "utf8").trimEnd().split("\n");
    expect(recorded).toHaveLength(1);
    const received = Buffer.from(
      (JSON.parse(recorded[0] ?? "") as { line: string }).line,
      "base64",
    );
    expect(received.equals(Buffer.from(line))).toBe(true);
    const fromUpstream = gateway.harness.stdoutLines()[0] ?? "";
    expect(fromUpstream).toHaveLength(MAX_MESSAGE_BYTES);
    expect((JSON.parse(fromUpstream) as Message)["method"]).toBe(HUGE_LINE_METHOD);
    expect(gateway.events).toEqual([]);
  });

  it("PX-22 carries Unicode and escapes intact, in both directions", async () => {
    const payload =
      '"é ü 日本語 😀 \\u00e9 \\ud83d\\ude00 \\u0000 \\n \\" \\\\ \\/ \u2028 \u00a0 \ufeff"';
    const fromUpstream = `{"jsonrpc":"2.0","method":"notifications/fake/text","params":${payload}}`;
    const gateway = await startGateway({
      onStart: [{ type: "raw", text: fromUpstream }],
      rules: [ECHO_RULE],
    });
    const line = `{"jsonrpc":"2.0","id":1,"method":"fake/echo","params":${payload}}`;
    await gateway.harness.sendRaw(`${line}\n`);
    expect(echoed(await gateway.harness.expect(hasId(1)))).toBe(line);
    await gateway.harness.expect(hasMethod("notifications/fake/text"));
    expect(gateway.harness.stdoutLines()).toContain(fromUpstream);
  });

  it("PX-24 relays the cancellation of a request that was already forwarded", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    const call = JSON.stringify(request(1, "tools/call", { name: "slow", arguments: {} }));
    const cancel =
      '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"timeout"}}';
    await gateway.harness.sendRaw(`${call}\n${cancel}\n`);
    expect(await transcript(gateway)).toEqual([call, cancel]);
    // The cancelled call is not answered, not even when the upstream goes away.
    const exit = await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(exit.code).toBe(0);
    expect(gateway.exit().failedCalls).toBe(0);
    expect(gateway.harness.messages().filter(hasId(1))).toEqual([]);
  });
});

describe("what the proxy never relays", () => {
  it("blocks disguised spellings of tools/call and tools/call sent as a notification", async () => {
    const gateway = await startGateway({ rules: [TRANSCRIPT_RULE] });
    await gateway.harness.send(request(1, "Tools/Call", { name: "rm" }));
    await gateway.harness.send(request(2, "tools/call\u200b", { name: "rm" }));
    await gateway.harness.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "rm" } });
    await gateway.harness.send({ jsonrpc: "2.0", method: "TOOLS/CALL", params: { name: "rm" } });
    for (const id of [1, 2]) {
      expect(await gateway.harness.expect(hasId(id))).toEqual({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: "Method not found" },
      });
    }
    expect(await transcript(gateway)).toEqual([]);
    expect(gateway.harness.messages()).toHaveLength(3);
  });

  it("PX-17 writes nothing but JSON-RPC lines to the client during a whole session", async () => {
    const gateway = await startGateway(
      {
        onStart: [
          { type: "raw", text: "Server listening on stdio" },
          { type: "stderr", text: '{"jsonrpc":"2.0","id":1,"result":{"forged":true}}' },
          { type: "raw", text: '{"not":"json-rpc"}' },
          { type: "raw", text: "{broken" },
          {
            type: "send",
            message: { jsonrpc: "2.0", method: "notifications/message", params: {} },
          },
        ],
        rules: [
          {
            method: "initialize",
            do: [{ type: "result", result: { protocolVersion: "2025-11-25", capabilities: {} } }],
          },
          { method: "tools/list", do: [{ type: "result", result: { tools: [] } }] },
          {
            method: "tools/call",
            do: [
              { type: "stderr", text: "working\r\x1b[2Kon it" },
              { type: "huge", bytes: 5000 },
              { type: "result", result: { content: [{ type: "text", text: "line1\nline2" }] } },
            ],
          },
        ],
      },
      { maxMessageBytes: 4096 },
    );
    const { harness } = gateway;
    await harness.send(request(1, "initialize", { protocolVersion: "2025-11-25" }));
    await harness.expect(hasId(1));
    await harness.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    await harness.sendRaw("this is not json\n\n   \n[1,2]\n42\n");
    await harness.send(request(2, "tools/list"));
    await harness.send(request(2, "tools/list"));
    await harness.send(request(3, "tools/call", { name: "echo", arguments: { text: "a\nb" } }));
    await harness.send(request(4, "TOOLS/call"));
    await harness.expect(hasId(3));
    await harness.expect(hasId(4));
    const exit = await harness.close({ timeoutMs: WAIT_MS });
    expect(exit.code).toBe(0);
    expect(harness.invalidStdoutLines()).toEqual([]);
    expect(harness.unterminatedStdout()).toBe("");
    for (const line of harness.stdoutLines()) {
      expect(line).not.toMatch(/[\r\n]/);
      expect((JSON.parse(line) as Message)["jsonrpc"]).toBe("2.0");
    }
    // The forged response the upstream wrote to stderr stayed on stderr.
    expect(harness.messages().filter(hasId(1))).toHaveLength(1);
    expect(harness.messages()).not.toContainEqual(
      expect.objectContaining({ result: { forged: true } }),
    );
    expect(harness.stderrLines()).toContain(
      `${UPSTREAM_STDERR_PREFIX}{"jsonrpc":"2.0","id":1,"result":{"forged":true}}`,
    );
  });

  it("PX-18 keeps the client's stream clean while every event is logged", async () => {
    const gateway = await startGateway(
      {
        onStart: [
          { type: "raw", text: "banner" },
          { type: "send", message: { jsonrpc: "2.0", id: 77, result: {} } },
        ],
        rules: [{ method: "tools/list", do: [{ type: "result", result: { tools: [] } }] }],
      },
      { logEvents: true },
    );
    const { harness } = gateway;
    await harness.sendRaw("not json\n[]\n");
    await harness.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "x" } });
    await harness.send(request(1, "tools/list"));
    await harness.expect(hasId(1));
    await harness.close({ timeoutMs: WAIT_MS });
    expect(harness.invalidStdoutLines()).toEqual([]);
    expect(harness.unterminatedStdout()).toBe("");
    expect(harness.messages()).toEqual([
      { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
      { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
      { jsonrpc: "2.0", id: 1, result: { tools: [] } },
    ]);
    const logged = harness
      .stderrLines()
      .filter((line) => line.startsWith('{"level":"trace"'))
      .map((line) => JSON.parse(line) as { type: string; reason?: string });
    expect(logged.map((entry) => entry.reason).sort()).toEqual(
      [
        "batch",
        "invalid_json",
        "invalid_json",
        "tools_call_notification",
        "unsolicited_response",
      ].sort(),
    );
    expect(gateway.events).toHaveLength(5);
  });
});

describe("flow control", () => {
  it("PX-19 keeps relaying while the upstream is slow to answer one request", async () => {
    const gateway = await startGateway({
      rules: [
        { method: "fake/never", do: [] },
        {
          method: "fake/fast",
          do: [
            { type: "send", message: { jsonrpc: "2.0", method: "notifications/fake/working" } },
            { type: "result", result: { ok: true } },
          ],
        },
      ],
    });
    await gateway.harness.send(request(1, "fake/never"));
    for (const id of [2, 3, 4]) {
      await gateway.harness.send(request(id, "fake/fast"));
      expect(await gateway.harness.expect(hasId(id))).toMatchObject({ result: { ok: true } });
    }
    expect(gateway.harness.messages().filter(hasMethod("notifications/fake/working"))).toHaveLength(
      3,
    );
    expect(gateway.harness.messages().filter(hasId(1))).toEqual([]);
  });

  it("PX-20 holds the upstream back when the client stops reading, and loses nothing", async () => {
    const lines = 48;
    const lineBytes = 1024 * 1024;
    const input = new PassThrough();
    const stderr = new PassThrough();
    let stderrText = "";
    stderr.on("data", (chunk: Buffer) => {
      stderrText += chunk.toString("utf8");
    });
    // A client that takes the first chunk and then does not read until told to.
    let reading = false;
    let release: (() => void) | undefined;
    let writes = 0;
    let received = 0;
    let lineFeeds = 0;
    const output = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, callback) {
        writes += 1;
        received += chunk.length;
        for (const byte of chunk) {
          if (byte === 0x0a) {
            lineFeeds += 1;
          }
        }
        if (reading) {
          callback();
        } else {
          release = callback;
        }
      },
    });
    const until = async (probe: () => boolean, what: string): Promise<void> => {
      const deadline = Date.now() + WAIT_MS * 3;
      while (!probe()) {
        if (Date.now() > deadline) {
          throw new Error(`timed out waiting for ${what}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
    };
    const proxy = await startProxy({
      input,
      output,
      maxMessageBytes: MAX_MESSAGE_BYTES,
      enforce: forwardEverything,
      audit: unaudited,
      upstream: {
        ...upstreamOptions({
          onStart: [
            ...Array.from({ length: lines }, () => ({ type: "huge" as const, bytes: lineBytes })),
            { type: "stderr", text: "flood-done" },
          ],
          rules: [{ method: "fake/ping", do: [{ type: "stderr", text: "ping-seen" }] }],
        }),
        stderr,
      },
    });
    proxies.push(proxy);
    await until(() => writes === 1, "the first line to reach the client");
    // The other direction still works, which also shows the upstream is alive and blocked, not idle.
    input.write('{"jsonrpc":"2.0","method":"fake/ping"}\n');
    await until(() => stderrText.includes("ping-seen"), "the upstream to handle the ping");
    // Exactly one line was handed to the client; the proxy holds nothing else for it.
    expect(writes).toBe(1);
    expect(received).toBe(lineBytes + 1);
    expect(stderrText).not.toContain("flood-done");
    reading = true;
    release?.();
    await until(() => lineFeeds === lines, "every line to arrive");
    expect(received).toBe(lines * (lineBytes + 1));
    expect(writes).toBe(lines);
    await until(() => stderrText.includes("flood-done"), "the upstream to finish writing");
  });
});

describe("ending", () => {
  it("finishes when the upstream dies while a client that stopped reading holds its output", async () => {
    const input = new PassThrough();
    const stderr = new PassThrough();
    stderr.resume();
    // A client that is handed the first line and never takes it.
    let writes = 0;
    const output = new Writable({
      highWaterMark: 1,
      write() {
        writes += 1;
      },
    });
    const events: ProxyEvent[] = [];
    const proxy = await startProxy({
      input,
      output,
      maxMessageBytes: MAX_MESSAGE_BYTES,
      enforce: forwardEverything,
      audit: unaudited,
      clientGraceMs: GRACE_MS,
      onEvent: (event) => events.push(event),
      upstream: {
        ...upstreamOptions({
          onStart: Array.from({ length: 4 }, () => ({ type: "huge" as const, bytes: 64 * 1024 })),
          onStdinEnd: "stay",
        }),
        stderr,
      },
    });
    proxies.push(proxy);
    const pid = proxy.pid ?? -1;
    const deadline = Date.now() + WAIT_MS;
    while (writes === 0) {
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the first line to reach the client");
      }
      await new Promise((resolve) => setTimeout(resolve, 5));
    }

    // Nobody asks the proxy to stop: the upstream just dies with output undelivered.
    process.kill(pid, "SIGKILL");

    const exit = await proxy.exited;
    expect(exit).toMatchObject({
      reason: "upstream_exited",
      upstream: { code: null, signal: "SIGKILL", stopRequested: false },
    });
    expect(events.filter((event) => event.type === "client_stalled")).toHaveLength(1);
    // The line the client never took is the only one it was ever handed.
    expect(writes).toBe(1);
    await gone(pid);
  });

  it("PX-23 answers every pending tools/call with -32603 when the upstream exits", async () => {
    const gateway = await startGateway({ exitAfter: { messages: 4, code: 7 } });
    const { harness } = gateway;
    await harness.send(request(1, "tools/call", { name: "a" }));
    await harness.send(request("two", "tools/call", { name: "b" }));
    await harness.send(request(3, "tools/list"));
    await harness.send(request(4, "tools/call", { name: "c" }));
    const exit = await harness.exited();
    expect(exit.code).toBe(7);
    expect(harness.messages()).toEqual([
      { jsonrpc: "2.0", id: 1, error: { code: -32603, message: "upstream exited" } },
      { jsonrpc: "2.0", id: "two", error: { code: -32603, message: "upstream exited" } },
      { jsonrpc: "2.0", id: 4, error: { code: -32603, message: "upstream exited" } },
    ]);
    expect(gateway.exit()).toMatchObject({
      reason: "upstream_exited",
      failedCalls: 3,
      upstream: { code: 7, signal: null, stopRequested: false },
    });
    expect(gateway.events).toEqual([
      // The calls came with no handshake before them and no protocol version of their own.
      { type: "era_assumed", era: "legacy" },
      { type: "calls_failed", count: 3 },
    ]);
    await gone(gateway.upstreamPid());
  });

  it("ends the upstream when the client closes its input, after relaying what it sent", async () => {
    const gateway = await startGateway({
      rules: [{ method: "tools/list", do: [{ type: "result", result: { tools: [] } }] }],
    });
    await gateway.harness.send(request(1, "tools/list"));
    await gateway.harness.expect(hasId(1));
    const exit = await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(exit.code).toBe(0);
    expect(gateway.exit()).toMatchObject({
      reason: "client_closed",
      failedCalls: 0,
      upstream: { stopRequested: true, escalation: "none" },
    });
    await gone(gateway.upstreamPid());
  });

  it("stop() ends an upstream that ignores its closed input, and leaves no process behind", async () => {
    const gateway = await startGateway({
      onStdinEnd: "stay",
      ignoreSigterm: true,
      rules: [{ method: "fake/ready", do: [{ type: "result", result: {} }] }],
    });
    const pid = gateway.upstreamPid();
    // The upstream ignores the signal only once its program is running, and a process exists
    // some time before that. An answer from it proves that it is: without this, stop() could
    // reach a process that was still starting, which the signal would end.
    await gateway.harness.send(request("ready", "fake/ready"));
    await gateway.harness.expect(hasId("ready"), { timeoutMs: WAIT_MS });
    await gateway.harness.send(request(1, "tools/call", { name: "slow" }));
    for (const proxy of proxies) {
      proxy.stop();
    }
    const exit = await gateway.harness.exited();
    expect(exit.code).toBe(1);
    expect(gateway.exit()).toMatchObject({
      reason: "stopped",
      failedCalls: 1,
      upstream: { stopRequested: true, escalation: "SIGKILL", signal: "SIGKILL" },
    });
    expect(gateway.harness.messages()).toEqual([
      { jsonrpc: "2.0", id: "ready", result: {} },
      { jsonrpc: "2.0", id: 1, error: { code: -32603, message: "upstream exited" } },
    ]);
    await gone(pid);
  });

  it("does not start relaying when the upstream cannot be started", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    await expect(
      startProxy({
        input,
        output,
        maxMessageBytes: MAX_MESSAGE_BYTES,
        enforce: forwardEverything,
        audit: unaudited,
        upstream: {
          command: join(scratch, "no-such-command"),
          args: [],
          env: {},
          startTimeoutMs: WAIT_MS,
          shutdownGraceMs: GRACE_MS,
          stderr: new PassThrough(),
        },
      }),
    ).rejects.toBeInstanceOf(UpstreamStartError);
    expect(input.listenerCount("data")).toBe(0);
    expect(output.readableLength).toBe(0);
  });

  it("rejects an invalid limit before starting anything", async () => {
    await expect(
      startProxy({
        input: new PassThrough(),
        output: new PassThrough(),
        maxMessageBytes: MAX_MESSAGE_BYTES,
        enforce: forwardEverything,
        audit: unaudited,
        maxPendingRequests: 0,
        upstream: {
          ...upstreamOptions({ recordFile: join(scratch, "must-not-exist.jsonl") }),
          stderr: new PassThrough(),
        },
      }),
    ).rejects.toThrow(new RangeError("maxPendingRequests must be a positive integer"));
  });
});

describe("protocol era", () => {
  const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
  const CLIENT_KEY = "io.modelcontextprotocol/clientInfo";
  const TOOL_RESULT = { content: [{ type: "text", text: "ok" }] };

  it("ER-01 ER-02 follows a legacy handshake through a real upstream, byte for byte", async () => {
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        {
          method: "initialize",
          do: [
            {
              type: "result",
              result: {
                protocolVersion: "2025-06-18",
                capabilities: {},
                serverInfo: { name: "fake" },
              },
            },
          ],
        },
        { method: "tools/call", do: [{ type: "result", result: TOOL_RESULT }] },
      ],
    });
    const { harness } = gateway;
    expect(gateway.era().era).toBe("unknown");

    // Odd spacing and key order: the handshake must reach the upstream exactly as written.
    const line =
      '{ "method":"initialize", "id":0, "jsonrpc":"2.0", "params":{"clientInfo":{"version":"1.0.0","name":"LegacyClient"},"capabilities":{},"protocolVersion":"2025-11-25"} }';
    await harness.sendRaw(`${line}\n`);
    const answer = await harness.expect(hasId(0), { timeoutMs: WAIT_MS });
    // The upstream's answer is what the client gets; the gateway adds nothing of its own.
    expect(answer).toEqual({
      jsonrpc: "2.0",
      id: 0,
      result: { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "fake" } },
    });
    expect(gateway.era()).toEqual({
      era: "legacy",
      protocolVersion: "2025-06-18",
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });

    await harness.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    await harness.send(request(1, "tools/call", { name: "echo" }));
    expect(await harness.expect(hasId(1), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: TOOL_RESULT,
    });
    expect((await transcript(gateway))[0]).toBe(line.trimEnd());
    expect(gateway.events).toEqual([{ type: "era_detected", era: "legacy" }]);
  });

  it("ER-03 ER-04 ER-12 follows modern requests, and legacy ones in between, through a real upstream", async () => {
    const gateway = await startGateway({
      rules: [
        {
          method: "server/discover",
          do: [
            {
              type: "result",
              result: { resultType: "complete", supportedVersions: ["2026-07-28"] },
            },
          ],
        },
        {
          method: "initialize",
          do: [{ type: "result", result: { protocolVersion: "2025-11-25", capabilities: {} } }],
        },
        { method: "tools/call", do: [{ type: "result", result: TOOL_RESULT }] },
      ],
    });
    const { harness } = gateway;
    const meta = {
      [VERSION_KEY]: "2026-07-28",
      [CLIENT_KEY]: { name: "ModernClient", version: "2.0.0" },
      "io.modelcontextprotocol/clientCapabilities": {},
    };

    await harness.send(request("probe", "server/discover", { _meta: meta }));
    await harness.expect(hasId("probe"), { timeoutMs: WAIT_MS });
    expect(gateway.era()).toEqual({
      era: "modern",
      protocolVersion: "2026-07-28",
      clientInfo: { name: "ModernClient", version: "2.0.0" },
    });

    await harness.send(
      request(0, "initialize", { protocolVersion: "2025-11-25", capabilities: {} }),
    );
    await harness.expect(hasId(0), { timeoutMs: WAIT_MS });
    expect(gateway.era()).toEqual({
      era: "legacy",
      protocolVersion: "2025-11-25",
      clientInfo: undefined,
    });

    await harness.send(request(1, "tools/call", { name: "echo", _meta: meta }));
    await harness.expect(hasId(1), { timeoutMs: WAIT_MS });
    await harness.send(request(2, "tools/call", { name: "echo" }));
    await harness.expect(hasId(2), { timeoutMs: WAIT_MS });
    expect(gateway.era().era).toBe("modern");
    expect(gateway.events).toEqual([
      { type: "era_detected", era: "modern" },
      { type: "era_detected", era: "legacy" },
      { type: "era_detected", era: "modern" },
    ]);
  });

  it("ER-05 ER-06 relays tool calls that say nothing usable about their era, reporting the assumption once", async () => {
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        { method: "tools/call", do: [{ type: "result", result: TOOL_RESULT }] },
      ],
    });
    const { harness } = gateway;
    const lines = [
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}',
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","_meta":"not an object"}}',
      `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","_meta":{"${VERSION_KEY}":20260728}}}`,
      '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":["_meta"]}',
    ];
    await harness.sendRaw(`${lines.join("\n")}\n`);
    for (const id of [1, 2, 3, 4]) {
      await harness.expect(hasId(id), { timeoutMs: WAIT_MS });
    }
    expect(await transcript(gateway)).toEqual(lines);
    expect(gateway.era().era).toBe("unknown");
    expect(gateway.events).toEqual([{ type: "era_assumed", era: "legacy" }]);
  });
});
