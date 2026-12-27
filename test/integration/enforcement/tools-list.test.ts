import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { policyOf } from "../../fixtures/enforcement.js";
import type { FakeUpstreamRule, FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const scratch = mkdtempSync(join(tmpdir(), "tools-list-test-"));
let counter = 0;

const RULES = `rules:
  - id: no-shell
    tool: shell
    action: deny
    message: "No shell here."
  - id: no-drop
    tool: query
    when:
      arg: sql
      matches: "(?i)drop"
    action: deny
  - id: read-only
    tool: query
    when:
      arg: sql
      matches: "^select "
    action: allow
  - id: reviewed
    tool: write_file
    action: require_approval
  - id: echo
    tool: echo
    action: allow
`;
const POLICY = `version: 1\ndefault: deny\n${RULES}`;
const SHOW_ALL = `version: 1\ndefault: deny\nsettings:\n  hide_denied_tools: false\n${RULES}`;
const HASH = policyOf(POLICY).hash;

type Message = Record<string, unknown>;

interface Gateway {
  readonly harness: Harness;
  /** The JSON records the gateway logged so far. */
  logs(): Message[];
  /** The lines the upstream has received so far, as text. */
  received(): Promise<string[]>;
}

const gateways: Harness[] = [];

const TRANSCRIPT_RULE: FakeUpstreamRule = {
  method: "fake/transcript",
  do: [{ type: "transcript" }],
};
const ECHO_CALLS: FakeUpstreamRule = { method: "tools/call", do: [{ type: "echo" }] };

function tool(name: unknown, extra: Message = {}): Message {
  return {
    name,
    description: `The ${String(name)} tool.`,
    inputSchema: { type: "object", properties: {} },
    ...extra,
  };
}

const ALL_TOOLS = [
  tool("write_file", { annotations: { destructiveHint: true } }),
  tool("shell"),
  tool("query", { inputSchema: { type: "object", properties: { sql: { type: "string" } } } }),
  tool("mystery"),
  tool("echo", { title: 'Echo "é" 🚀' }),
];
const SHOWN_TOOLS = [ALL_TOOLS[0], ALL_TOOLS[2], ALL_TOOLS[4]];

/** An upstream that answers `tools/list` with these results, one per request, the last one again after that. */
function listing(...results: unknown[]): FakeUpstreamScript {
  return {
    rules: [
      TRANSCRIPT_RULE,
      ECHO_CALLS,
      ...results.map((result, index): FakeUpstreamRule => ({
        method: "tools/list",
        ...(index < results.length - 1 ? { times: 1 } : {}),
        do: [{ type: "result", result }],
      })),
    ],
  };
}

/** An upstream that writes this text, as it is, for every `tools/list` request. */
function answering(text: string): FakeUpstreamScript {
  return {
    rules: [TRANSCRIPT_RULE, ECHO_CALLS, { method: "tools/list", do: [{ type: "raw", text }] }],
  };
}

/** Runs the compiled gateway as a process, with a policy file, in front of a fake upstream. */
async function startGateway(
  script: FakeUpstreamScript,
  policy = POLICY,
  config: Record<string, unknown> = {},
): Promise<Gateway> {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const fake = fakeUpstreamCommand(script);
  const file = join(directory, "chaperone.config.yaml");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml" },
      actor: { id: "tester" },
      store: { driver: "memory" },
      logging: { level: "debug" },
      ...config,
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), policy);
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const harness = await startHarness({
    kind: "binary",
    command: process.execPath,
    args: [BIN, "run", "--config", file],
    env,
  });
  gateways.push(harness);
  await harness.expectStderr((line) => line.includes('"gateway started"'), { timeoutMs: WAIT_MS });
  let transcripts = 0;
  return {
    harness,
    logs: () =>
      harness
        .stderrLines()
        .filter((line) => line.startsWith("{"))
        .map((line) => JSON.parse(line) as Message),
    received: async () => {
      transcripts += 1;
      const id = `transcript-${String(transcripts)}`;
      await harness.send({ jsonrpc: "2.0", id, method: "fake/transcript" });
      const response = (await harness.expect(hasId(id), { timeoutMs: WAIT_MS })) as {
        result: { lines: string[] };
      };
      return response.result.lines
        .map((line) => Buffer.from(line, "base64").toString())
        .filter((line) => !line.includes('"fake/transcript"'));
    },
  };
}

function hasId(id: number | string | null): (message: unknown) => boolean {
  return (message) => (message as Message)["id"] === id;
}

function listRequest(id: number | string, params?: Message): Message {
  return { jsonrpc: "2.0", id, method: "tools/list", ...(params === undefined ? {} : { params }) };
}

function listResponse(id: number | string, result: unknown): Message {
  return { jsonrpc: "2.0", id, result };
}

/** Sends a `tools/list` request and returns the answer the client got, parsed. */
async function list(gateway: Gateway, id: number | string, params?: Message): Promise<unknown> {
  await gateway.harness.send(listRequest(id, params));
  return gateway.harness.expect(hasId(id), { timeoutMs: WAIT_MS });
}

/** The log records about tool lists, without what differs from run to run. */
function listLogs(gateway: Gateway): Message[] {
  return gateway
    .logs()
    .filter((record) => String(record["msg"]).startsWith("tool list"))
    .map(({ level, msg, hidden, shown, unchecked, reason, policy }) => ({
      level,
      msg,
      ...(hidden === undefined ? {} : { hidden }),
      ...(shown === undefined ? {} : { shown }),
      ...(unchecked === undefined ? {} : { unchecked }),
      ...(reason === undefined ? {} : { reason }),
      ...(policy === undefined ? {} : { policy }),
    }));
}

/** Waits until the gateway has logged `count` records about tool lists. */
async function listLogged(gateway: Gateway, count: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (listLogs(gateway).length < count) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${String(count)} records about tool lists`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const harness of gateways.splice(0)) {
    await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("what the client sees of tools/list", () => {
  it("TL-01 TL-02 TL-03 TL-04 TL-05 TL-06 tools denied outright are gone, the others are there, in order and unchanged", async () => {
    const gateway = await startGateway(listing({ tools: ALL_TOOLS }));
    expect(await list(gateway, 1)).toEqual(listResponse(1, { tools: SHOWN_TOOLS }));
    // The request itself went to the upstream as the client wrote it.
    expect(await gateway.received()).toEqual([JSON.stringify(listRequest(1))]);
    await listLogged(gateway, 1);
    expect(listLogs(gateway)).toEqual([
      {
        level: "debug",
        msg: "tool list filtered",
        hidden: 2,
        shown: 3,
        unchecked: 0,
        policy: HASH,
      },
    ]);
  });

  it("TL-07 every other member of the result reaches the client, each in its place", async () => {
    const result = {
      _meta: { "example.com/trace": "t-1" },
      tools: [tool("shell"), tool("echo")],
      nextCursor: "page-2",
      ttlMs: 60000,
      cacheScope: "session",
      resultType: "complete",
    };
    const gateway = await startGateway(listing(result));
    await list(gateway, "list-1");
    expect(gateway.harness.stdoutLines()).toEqual([
      JSON.stringify(listResponse("list-1", { ...result, tools: [tool("echo")] })),
    ]);
  });

  it("TL-08 with hide_denied_tools: false the client gets the upstream's line, byte for byte", async () => {
    const line =
      '{"result" : {"tools":[{"name":"shell"}, {"name":"ech\\u006f"}], "nextCursor":"2"},"id":1, "jsonrpc":"2.0"}';
    const gateway = await startGateway(answering(line), SHOW_ALL);
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([line]);
    // Nothing was hidden, and a call of the tool is still decided by the policy.
    await gateway.harness.send({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "shell", arguments: {} },
    });
    expect(await gateway.harness.expect(hasId(2), { timeoutMs: WAIT_MS })).toMatchObject({
      result: { isError: true },
    });
    expect(listLogs(gateway)).toEqual([]);
  });

  it("TL-09 a result that is not a list of tools reaches the client untouched, with a warning", async () => {
    const line = '{"jsonrpc":"2.0","id":1, "result":{"tools":{"shell":{"name":"shell"}}}}';
    const gateway = await startGateway(answering(line));
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([line]);
    await listLogged(gateway, 1);
    expect(listLogs(gateway)).toEqual([
      {
        level: "warn",
        msg: "tool list relayed without hiding denied tools",
        reason: "unexpected_shape",
        policy: HASH,
      },
    ]);
  });

  it("TL-10 an error response to tools/list reaches the client untouched", async () => {
    const line =
      '{"jsonrpc":"2.0","id":1, "error":{"code":-32603,"message":"no tools today","data":{"tools":[{"name":"shell"}]}}}';
    const gateway = await startGateway(answering(line));
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([line]);
    // The gateway is still relaying: the next request is answered too.
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([line, line]);
    expect(listLogs(gateway)).toEqual([]);
  });

  it("TL-11 every page is filtered", async () => {
    const gateway = await startGateway(
      listing(
        { tools: [tool("echo"), tool("shell")], nextCursor: "2" },
        { tools: [tool("mystery"), tool("shell")], nextCursor: "3" },
        { tools: [tool("shell"), tool("query")] },
      ),
    );
    expect(await list(gateway, 1)).toEqual(
      listResponse(1, { tools: [tool("echo")], nextCursor: "2" }),
    );
    // A page left empty still tells the client where the next one is.
    expect(await list(gateway, 2, { cursor: "2" })).toEqual(
      listResponse(2, { tools: [], nextCursor: "3" }),
    );
    expect(await list(gateway, 3, { cursor: "3" })).toEqual(
      listResponse(3, { tools: [tool("query")] }),
    );
    expect(await gateway.received()).toEqual([
      JSON.stringify(listRequest(1)),
      JSON.stringify(listRequest(2, { cursor: "2" })),
      JSON.stringify(listRequest(3, { cursor: "3" })),
    ]);
  });

  it("TL-13 EN-26 a hidden tool is denied when called, and a tool that is shown is decided by its arguments", async () => {
    const gateway = await startGateway(listing({ tools: ALL_TOOLS }));
    const listed = (await list(gateway, 1)) as { result: { tools: { name: string }[] } };
    expect(listed.result.tools.map((entry) => entry.name)).toEqual(["write_file", "query", "echo"]);

    const call = (id: number, name: string, args: Message): Message => ({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name, arguments: args },
    });
    const text = async (id: number): Promise<unknown> =>
      (
        (await gateway.harness.expect(hasId(id), { timeoutMs: WAIT_MS })) as {
          result: { content?: { text: string }[]; isError?: boolean };
        }
      ).result;
    await gateway.harness.send(call(2, "shell", { command: "id" }));
    expect(await text(2)).toEqual({
      content: [{ type: "text", text: "Blocked by policy (rule: no-shell). No shell here." }],
      isError: true,
    });
    await gateway.harness.send(call(3, "mystery", {}));
    expect(await text(3)).toEqual({
      content: [{ type: "text", text: "Blocked by policy: no rule allows this tool call." }],
      isError: true,
    });
    // Shown, because its first rule has a condition: this call is one the condition catches.
    await gateway.harness.send(call(4, "query", { sql: "DROP TABLE users" }));
    expect(await text(4)).toMatchObject({ isError: true });
    await gateway.harness.send(call(5, "query", { sql: "select 1" }));
    expect(await text(5)).not.toHaveProperty("isError");
    expect(await gateway.received()).toEqual([
      JSON.stringify(listRequest(1)),
      JSON.stringify(call(5, "query", { sql: "select 1" })),
    ]);
  });

  it("TL-14 an item whose name is not a string stays in the list, with a warning", async () => {
    const odd = [{ name: 7 }, { description: "nameless" }, "shell", null];
    const gateway = await startGateway(listing({ tools: [tool("shell"), ...odd, tool("echo")] }));
    expect(await list(gateway, 1)).toEqual(listResponse(1, { tools: [...odd, tool("echo")] }));
    await listLogged(gateway, 1);
    expect(listLogs(gateway)).toEqual([
      {
        level: "warn",
        msg: "tool list filtered: items without a name were left in it",
        hidden: 1,
        shown: 5,
        unchecked: 4,
        policy: HASH,
      },
    ]);
  });

  it("what the client reads is what was filtered: of a key written twice, only the last is left", async () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"shell"}]},' +
      '"result":{"tools":[{"name":"shell"}],"tools":[{"name":"echo","name":"shell"},{"name":"shell","name":"echo"}]}}';
    const gateway = await startGateway(answering(line));
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"}]}}',
    ]);
  });

  it("a list that would be longer than a message may be once written back reaches the client untouched, with a warning", async () => {
    // `1e20` is 4 bytes as the upstream wrote it and 21 once written back.
    const line = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","n":1e20,"pad":"${"x".repeat(925)}"},{"name":"echo"}]}}`;
    expect(line.length).toBeLessThanOrEqual(1024);
    const gateway = await startGateway(answering(line), POLICY, {
      limits: { max_message_bytes: 1024 },
    });
    await list(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([line]);
    await listLogged(gateway, 1);
    expect(listLogs(gateway)).toEqual([
      {
        level: "warn",
        msg: "tool list relayed without hiding denied tools",
        reason: "too_large",
        policy: HASH,
      },
    ]);
  });

  it("nothing the gateway logs about a list repeats a tool name or anything else from it", async () => {
    const marker = "MARKER-7d41aa";
    const gateway = await startGateway(
      listing({
        tools: [tool(marker), tool(`${marker}-2`, { description: marker }), { name: [marker] }],
        nextCursor: marker,
      }),
    );
    expect(await list(gateway, marker)).toEqual(
      listResponse(marker, { tools: [{ name: [marker] }], nextCursor: marker }),
    );
    await listLogged(gateway, 1);
    expect(gateway.harness.stderrLines().join("\n")).not.toContain(marker);
  });
});
