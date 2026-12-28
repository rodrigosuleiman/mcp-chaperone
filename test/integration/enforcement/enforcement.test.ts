import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { policyOf } from "../../fixtures/enforcement.js";
import type { FakeUpstreamAction, FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 10_000;
const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const scratch = mkdtempSync(join(tmpdir(), "enforcement-test-"));
let counter = 0;

const POLICY = `version: 1
default: deny
rules:
  - id: no-drop
    tool: query
    when:
      arg: sql
      matches: "(?i)drop"
    action: deny
    message: "Dropping tables is not allowed."
  - id: no-shell
    tool: shell
    action: deny
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: "Writes are reviewed."
  - id: read-only
    tool: query
    when:
      arg: sql
      matches: "^select "
    action: allow
  - id: echo
    tool: echo
    action: allow
  - id: unlisted
    tool: unlisted_tool
    action: allow
`;
const HASH = policyOf(POLICY).hash;

type Message = Record<string, unknown>;

/** The message of the records that carry an audit event, which the memory store writes to stderr. */
const AUDIT_EVENT = '"msg":"audit event"';

interface Gateway {
  readonly harness: Harness;
  /** The JSON records the gateway logged so far. */
  logs(): Message[];
  /** The lines the upstream has received so far, as text. */
  received(): Promise<string[]>;
}

const gateways: Harness[] = [];

const TRANSCRIPT_RULE = { method: "fake/transcript", do: [{ type: "transcript" }] } as const;

/** An upstream that answers every tool call with the exact bytes it received. */
function upstream(...onCall: FakeUpstreamAction[]): FakeUpstreamScript {
  return {
    rules: [
      TRANSCRIPT_RULE,
      { method: "tools/call", do: onCall.length === 0 ? [{ type: "echo" }] : onCall },
    ],
  };
}

/** Runs the compiled gateway as a process, with a policy file, in front of a fake upstream. */
async function startGateway(
  script: FakeUpstreamScript = upstream(),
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
  writeFileSync(join(directory, "policy.yaml"), POLICY);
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
        // Without the audit events the memory store writes there: they are not logs.
        .filter((line) => line.startsWith("{") && !line.includes(AUDIT_EVENT))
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

function call(id: number | string, name: string, args?: unknown, meta?: unknown): Message {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: {
      name,
      ...(args === undefined ? {} : { arguments: args }),
      ...(meta === undefined ? {} : { _meta: meta }),
    },
  };
}

function denial(id: number | string, text: string, modern = false): Message {
  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text }],
      isError: true,
      ...(modern ? { resultType: "complete" } : {}),
    },
  };
}

function invalidParams(id: number | string): Message {
  return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params" } };
}

/** The line the upstream says it received, from its answer to a call. */
function echoed(response: unknown): string {
  return Buffer.from((response as { result: { line: string } }).result.line, "base64").toString();
}

async function answerTo(gateway: Gateway, id: number | string | null): Promise<unknown> {
  return gateway.harness.expect(hasId(id), { timeoutMs: WAIT_MS });
}

/** The log records about tool calls, without what differs from run to run. */
function callLogs(gateway: Gateway): Message[] {
  return gateway
    .logs()
    .filter(
      (record) => record["msg"] === "tool call decided" || record["msg"] === "tool call completed",
    )
    .map(({ msg, decision, rule, cause, policy, outcome, resultBytes }) => ({
      msg,
      ...(decision === undefined ? {} : { decision }),
      ...(rule === undefined ? {} : { rule }),
      ...(cause === undefined ? {} : { cause }),
      ...(policy === undefined ? {} : { policy }),
      ...(outcome === undefined ? {} : { outcome }),
      ...(resultBytes === undefined ? {} : { resultBytes }),
    }));
}

/** Waits until the gateway has logged `count` records with this message. */
async function logged(gateway: Gateway, msg: string, count: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (gateway.logs().filter((record) => record["msg"] === msg).length < count) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${String(count)} "${msg}" records`);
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

describe("policy decisions on tools/call", () => {
  it("EN-01 an allowed call reaches the upstream and its answer comes back", async () => {
    const gateway = await startGateway();
    const message = call(1, "echo", { text: "hello" });
    await gateway.harness.send(message);
    expect(echoed(await answerTo(gateway, 1))).toBe(JSON.stringify(message));
    expect(await gateway.received()).toEqual([JSON.stringify(message)]);
    await logged(gateway, "tool call completed", 1);
    expect(callLogs(gateway)).toEqual([
      { msg: "tool call decided", decision: "allow", rule: "echo", policy: HASH },
      {
        msg: "tool call completed",
        outcome: "forwarded_ok",
        resultBytes: expect.any(Number) as number,
      },
    ]);
  });

  it("EN-02 EN-03 EN-05 a call denied by a rule never reaches the upstream, and is answered with the rule", async () => {
    const gateway = await startGateway();
    await gateway.harness.send(call(1, "query", { sql: "DROP TABLE users" }));
    expect(await answerTo(gateway, 1)).toEqual(
      denial(1, "Blocked by policy (rule: no-drop). Dropping tables is not allowed."),
    );
    await gateway.harness.send(call(2, "shell", { command: "rm -rf /" }));
    expect(await answerTo(gateway, 2)).toEqual(denial(2, "Blocked by policy (rule: no-shell)."));
    // The upstream keeps a record of every line it was sent: there is none.
    expect(await gateway.received()).toEqual([]);
    expect(callLogs(gateway)).toEqual([
      { msg: "tool call decided", decision: "deny", rule: "no-drop", cause: "rule", policy: HASH },
      { msg: "tool call completed", outcome: "not_forwarded" },
      { msg: "tool call decided", decision: "deny", rule: "no-shell", cause: "rule", policy: HASH },
      { msg: "tool call completed", outcome: "not_forwarded" },
    ]);
  });

  it("EN-04 a call no rule allows gets the default answer", async () => {
    const gateway = await startGateway();
    await gateway.harness.send(call(1, "query", { sql: "update users set admin = true" }));
    expect(await answerTo(gateway, 1)).toEqual(
      denial(1, "Blocked by policy: no rule allows this tool call."),
    );
    expect(await gateway.received()).toEqual([]);
  });

  it("EN-06 EN-07 nothing the gateway says about a denied call repeats the name or the arguments", async () => {
    const gateway = await startGateway();
    const marker = "MARKER-51c2e7";
    await gateway.harness.send(call(1, "shell", { command: marker, [marker]: [marker] }));
    await gateway.harness.send(call(2, marker, { sql: marker }));
    await gateway.harness.send(call(3, "query", { sql: `drop ${marker}` }, { [marker]: marker }));
    await gateway.harness.send(call(4, marker, [marker]));
    await gateway.harness.send(call(5, "write_file", { path: marker }));
    for (const id of [1, 2, 3, 4, 5]) {
      await answerTo(gateway, id);
    }
    expect(await gateway.received()).toEqual([]);
    expect(gateway.harness.stdoutLines().join("\n")).not.toContain(marker);
    // The audit events are the one place that names the tool and holds the arguments, redacted.
    expect(
      gateway.harness
        .stderrLines()
        .filter((line) => !line.includes(AUDIT_EVENT))
        .join("\n"),
    ).not.toContain(marker);
    const texts = gateway.harness
      .messages()
      .flatMap(
        (message) =>
          (message as { result?: { content?: { text: string }[] } }).result?.content ?? [],
      )
      .map((content) => content.text);
    expect(texts).toEqual([
      "Blocked by policy (rule: no-shell).",
      "Blocked by policy: no rule allows this tool call.",
      "Blocked by policy (rule: no-drop). Dropping tables is not allowed.",
      "approvals require the postgres store",
    ]);
  });

  it("EN-20 a call that cannot be evaluated is denied, even though a later rule would allow it", async () => {
    const gateway = await startGateway();
    await gateway.harness.send(call(1, "query", { sql: `select ${"a".repeat(262_144)}` }));
    expect(await answerTo(gateway, 1)).toEqual(
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    );
    expect(await gateway.received()).toEqual([]);
    expect(callLogs(gateway)[0]).toEqual({
      msg: "tool call decided",
      decision: "deny",
      rule: "__error__",
      cause: "evaluation",
      policy: HASH,
    });
  });

  it("a call that requires approval is denied with the memory store, and the gateway says so when it starts", async () => {
    const gateway = await startGateway();
    await gateway.harness.send(call(1, "write_file", { path: "/tmp/x", content: "x" }));
    expect(await answerTo(gateway, 1)).toEqual(denial(1, "approvals require the postgres store"));
    expect(await gateway.received()).toEqual([]);
    expect(
      gateway
        .logs()
        .filter((record) => record["level"] === "warn" && record["component"] === "run"),
    ).toEqual([
      expect.objectContaining({
        msg: "store.driver is memory: the audit trail is written to stderr and kept nowhere else, and tool calls that require approval are denied",
      }),
    ]);
    expect(callLogs(gateway)[0]).toMatchObject({ rule: "reviewed", cause: "approval_unavailable" });
  });

  it("EN-26 a tool that tools/list never showed is evaluated like any other", async () => {
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        { method: "tools/list", do: [{ type: "result", result: { tools: [{ name: "echo" }] } }] },
        { method: "tools/call", do: [{ type: "echo" }] },
      ],
    });
    await gateway.harness.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(await answerTo(gateway, 1)).toMatchObject({ result: { tools: [{ name: "echo" }] } });
    await gateway.harness.send(call(2, "unlisted_tool", {}));
    expect(echoed(await answerTo(gateway, 2))).toBe(JSON.stringify(call(2, "unlisted_tool", {})));
    await gateway.harness.send(call(3, "another_unlisted_tool", {}));
    expect(await answerTo(gateway, 3)).toEqual(
      denial(3, "Blocked by policy: no rule allows this tool call."),
    );
  });

  it("EN-27 ten concurrent calls with mixed decisions each get their own outcome", async () => {
    // The upstream holds every call it receives until it is told to answer, so the five that
    // are forwarded are all in flight while the gateway answers the other five itself.
    const forwardedIds = [8, 0, 9, 2, 5];
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        { method: "tools/call", do: [] },
        {
          method: "fake/release",
          do: forwardedIds.map((id) => ({
            type: "send" as const,
            message: {
              jsonrpc: "2.0",
              id,
              result: { content: [{ type: "text", text: `answer ${String(id)}` }] },
            },
          })),
        },
      ],
    });
    const calls: [Message, "forward" | Message][] = [
      [call(0, "echo", { n: 0 }), "forward"],
      [call(1, "shell", { n: 1 }), denial(1, "Blocked by policy (rule: no-shell).")],
      [call(2, "query", { sql: "select 2" }), "forward"],
      [
        call(3, "query", { sql: "drop table t" }),
        denial(3, "Blocked by policy (rule: no-drop). Dropping tables is not allowed."),
      ],
      [call(4, "nope", { n: 4 }), denial(4, "Blocked by policy: no rule allows this tool call.")],
      [call(5, "echo", { n: 5 }), "forward"],
      [call(6, "echo", "not an object"), invalidParams(6)],
      [call(7, "write_file", { path: "x" }), denial(7, "approvals require the postgres store")],
      [call(8, "query", { sql: "select 8" }), "forward"],
      [call(9, "echo"), "forward"],
    ];
    await gateway.harness.sendRaw(
      calls.map(([message]) => `${JSON.stringify(message)}\n`).join(""),
    );

    // The gateway's own answers arrive while the upstream has answered nothing.
    for (const [message, expected] of calls) {
      if (expected !== "forward") {
        expect(await answerTo(gateway, message["id"] as number)).toEqual(expected);
      }
    }
    expect(await gateway.received()).toEqual(
      calls
        .filter(([, expected]) => expected === "forward")
        .map(([message]) => JSON.stringify(message)),
    );
    expect(
      gateway.harness
        .messages()
        .filter((message) => typeof (message as Message)["id"] === "number"),
    ).toHaveLength(5);

    // Answered in another order than they were sent: each answer goes to its own call.
    await gateway.harness.send({ jsonrpc: "2.0", method: "fake/release" });
    for (const id of forwardedIds) {
      expect(await answerTo(gateway, id)).toEqual({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: `answer ${String(id)}` }] },
      });
    }
    await logged(gateway, "tool call completed", 9);
    expect(
      callLogs(gateway)
        .filter((record) => record["msg"] === "tool call completed")
        .map((record) => record["outcome"])
        .sort(),
    ).toEqual([
      ...Array<string>(5).fill("forwarded_ok"),
      ...Array<string>(4).fill("not_forwarded"),
    ]);
  });
});

describe("the shape of a tools/call", () => {
  it.each([
    ["EN-08 params absent", '{"jsonrpc":"2.0","id":1,"method":"tools/call"}'],
    [
      "EN-08 params that are an array",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["echo"]}',
    ],
    [
      "EN-09 name absent",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}',
    ],
    [
      "EN-09 name that is not a string",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["echo"]}}',
    ],
    ["EN-09 name empty", '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}'],
    ["EN-10 name of 257 characters", JSON.stringify(call(1, "e".repeat(257), {}))],
    ["EN-11 arguments that are an array", JSON.stringify(call(1, "echo", ["a"]))],
    ["EN-11 arguments that are a string", JSON.stringify(call(1, "echo", '{"a":1}'))],
    ["EN-11 arguments that are a number", JSON.stringify(call(1, "echo", 1))],
    [
      "a Name member next to name",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Name":"shell"}}',
    ],
    [
      "an ARGUMENTS member next to arguments",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{},"ARGUMENTS":{"a":1}}}',
    ],
  ])("%s: answered with -32602 and not forwarded", async (_, line) => {
    const gateway = await startGateway();
    await gateway.harness.sendRaw(`${line}\n`);
    expect(await answerTo(gateway, 1)).toEqual(invalidParams(1));
    expect(await gateway.received()).toEqual([]);
    expect(gateway.logs().filter((record) => record["msg"] === "message refused")).toEqual([
      expect.objectContaining({ level: "warn", reason: "malformed_tools_call", code: -32602 }),
    ]);
  });

  it.each([
    [
      "method twice, tools/call first",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping","params":{"name":"shell"}}',
      null,
      "repeated_key",
    ],
    [
      "method twice, tools/call last",
      '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"echo"}}',
      null,
      "repeated_key",
    ],
    [
      "a Method member next to method",
      '{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call","params":{"name":"shell"}}',
      1,
      "lookalike_key",
    ],
    [
      "a Params member next to params",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"Params":{"name":"shell"}}',
      1,
      "lookalike_key",
    ],
  ])(
    "a request with %s is answered with -32600 and not forwarded, whatever its method",
    async (_, line, id, reason) => {
      const gateway = await startGateway();
      await gateway.harness.sendRaw(`${line}\n`);
      expect(await answerTo(gateway, id)).toEqual({
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid Request" },
      });
      expect(await gateway.received()).toEqual([]);
      expect(gateway.logs().filter((record) => record["msg"] === "message refused")).toEqual([
        expect.objectContaining({ level: "warn", reason, code: -32600 }),
      ]);
      expect(gateway.logs().filter((record) => record["msg"] === "tool call decided")).toEqual([]);
    },
  );

  it("a notification with such an envelope is dropped and reported, and the next request is relayed", async () => {
    const gateway = await startGateway();
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","method":"tools/call","method":"ping","params":{"name":"shell"}}\n' +
        '{"jsonrpc":"2.0","method":"ping","Method":"tools/call","params":{"name":"shell"}}\n',
    );
    await gateway.harness.send(call(1, "echo"));
    await answerTo(gateway, 1);
    expect(await gateway.received()).toEqual([JSON.stringify(call(1, "echo"))]);
    expect(gateway.logs().filter((record) => record["msg"] === "message dropped")).toEqual([
      expect.objectContaining({ level: "warn", from: "client", reason: "repeated_key" }),
      expect.objectContaining({ level: "warn", from: "client", reason: "lookalike_key" }),
    ]);
  });

  it("EN-10 the limit on the name comes from the configuration", async () => {
    const gateway = await startGateway(upstream(), { limits: { max_tool_name_length: 4 } });
    await gateway.harness.send(call(1, "echo", {}));
    expect(echoed(await answerTo(gateway, 1))).toBe(JSON.stringify(call(1, "echo", {})));
    await gateway.harness.send(call(2, "echoo", {}));
    expect(await answerTo(gateway, 2)).toEqual(invalidParams(2));
  });

  it("EN-17 a tools/call notification is dropped and reported", async () => {
    const gateway = await startGateway();
    await gateway.harness.send({ jsonrpc: "2.0", method: "tools/call", params: { name: "echo" } });
    await gateway.harness.send(call(1, "echo"));
    await answerTo(gateway, 1);
    expect(await gateway.received()).toEqual([JSON.stringify(call(1, "echo"))]);
    expect(gateway.logs().filter((record) => record["msg"] === "message dropped")).toEqual([
      expect.objectContaining({ level: "warn", from: "client", reason: "tools_call_notification" }),
    ]);
  });

  it("EN-18 EN-19 a disguised spelling of tools/call is answered with -32601 and not forwarded", async () => {
    const gateway = await startGateway({
      rules: [TRANSCRIPT_RULE, { do: [{ type: "echo" }] }],
    });
    const methods = [
      "Tools/Call",
      "TOOLS/CALL",
      "tools/call ",
      " tools/call",
      "tools/call\u200b",
      "ｔｏｏｌｓ/ｃａｌｌ",
      "tools/\u00adcall",
    ];
    for (const [index, method] of methods.entries()) {
      await gateway.harness.send({ jsonrpc: "2.0", id: index, method, params: { name: "echo" } });
      expect(await answerTo(gateway, index)).toEqual({
        jsonrpc: "2.0",
        id: index,
        error: { code: -32601, message: "Method not found" },
      });
    }
    // As a notification there is nobody to answer: it is dropped.
    await gateway.harness.send({ jsonrpc: "2.0", method: "Tools/Call", params: { name: "echo" } });
    expect(await gateway.received()).toEqual([]);
    expect(
      gateway.logs().filter((record) => record["reason"] === "tools_call_lookalike"),
    ).toHaveLength(methods.length + 1);
  });
});

describe("what the upstream receives", () => {
  it("EN-12 absent arguments are forwarded absent", async () => {
    const gateway = await startGateway();
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}\n',
    );
    expect(echoed(await answerTo(gateway, 1))).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}',
    );
    // Evaluated as {}: the rule that needs an argument does not match.
    await gateway.harness.send(call(2, "query"));
    expect(await answerTo(gateway, 2)).toEqual(
      denial(2, "Blocked by policy: no rule allows this tool call."),
    );
  });

  it("EN-13 null arguments are forwarded as null", async () => {
    const gateway = await startGateway();
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":null}}\n',
    );
    expect(echoed(await answerTo(gateway, 1))).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":null}}',
    );
    await gateway.harness.send(call(2, "query", null));
    expect(await answerTo(gateway, 2)).toEqual(
      denial(2, "Blocked by policy: no rule allows this tool call."),
    );
  });

  it("EN-14 with a repeated key, the upstream receives only the value the policy evaluated", async () => {
    const gateway = await startGateway();
    // The policy sees the last value, a select, and so does the upstream: the drop is gone.
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"drop table users","sql":"select 1"}}}\n',
    );
    const line = echoed(await answerTo(gateway, 1));
    expect(line).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"select 1"}}}',
    );
    // The other way round, the last value is the drop: denied, and nothing is sent.
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query","arguments":{"sql":"select 1","sql":"drop table users"}}}\n',
    );
    expect(await answerTo(gateway, 2)).toEqual(
      denial(2, "Blocked by policy (rule: no-drop). Dropping tables is not allowed."),
    );
    // A repeated tool name and a repeated params member collapse the same way.
    await gateway.harness.sendRaw(
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"},"params":{"name":"echo","name":"shell"}}\n',
    );
    expect(await answerTo(gateway, 3)).toEqual(denial(3, "Blocked by policy (rule: no-shell)."));
    const received = await gateway.received();
    expect(received).toEqual([line]);
    expect(received.join("\n")).not.toContain("drop");
  });

  it("EN-15 the bytes forwarded are the request written back, not the line received", async () => {
    const gateway = await startGateway();
    const line =
      ' { "params" : {"arguments":{"te\\u0078t":"\\u0068i","n":1.50,"big":1E2,"s":"a\\/b"} , "name":"ec\\u0068o"},\t"method":"tools\\/call","id":1e0,"jsonrpc":"2.0" } ';
    await gateway.harness.sendRaw(`${line}\r\n`);
    const written = echoed(await answerTo(gateway, 1));
    expect(written).toBe(
      '{"params":{"arguments":{"text":"hi","n":1.5,"big":100,"s":"a/b"},"name":"echo"},"method":"tools/call","id":1,"jsonrpc":"2.0"}',
    );
    expect(written).toBe(JSON.stringify(JSON.parse(line)));
  });

  it("EN-16 other members of params, such as _meta and a progress token, are forwarded", async () => {
    const gateway = await startGateway();
    const message = {
      jsonrpc: "2.0",
      id: "with-meta",
      method: "tools/call",
      params: {
        name: "echo",
        arguments: { text: "hi" },
        _meta: {
          progressToken: "token-1",
          [VERSION_KEY]: "2026-07-28",
          traceparent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        },
        task: { ttl: 60_000 },
      },
    };
    await gateway.harness.send(message);
    expect(JSON.parse(echoed(await answerTo(gateway, "with-meta")))).toEqual(message);
  });

  it("a request that is not a tool call is still relayed as the line received", async () => {
    const gateway = await startGateway({ rules: [{ do: [{ type: "echo" }] }] });
    const line =
      '{ "method" : "resources/read","params":{"b":1,"b":2},\t"id":7 , "jsonrpc":"2.0" }';
    await gateway.harness.sendRaw(`${line}\n`);
    expect(echoed(await answerTo(gateway, 7))).toBe(line);
  });
});

describe("answers", () => {
  it("EN-21 a denial of a legacy request has no resultType", async () => {
    const gateway = await startGateway({
      rules: [
        {
          method: "initialize",
          do: [{ type: "result", result: { protocolVersion: "2025-11-25", capabilities: {} } }],
        },
      ],
    });
    await gateway.harness.send({
      jsonrpc: "2.0",
      id: 0,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "t", version: "1" },
      },
    });
    await answerTo(gateway, 0);
    await gateway.harness.send(call(1, "shell", {}));
    await answerTo(gateway, 1);
    expect(gateway.harness.stdoutLines()[1]).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Blocked by policy (rule: no-shell)."}],"isError":true}}',
    );
  });

  it("EN-22 a denial of a modern request says resultType complete", async () => {
    const gateway = await startGateway();
    await gateway.harness.send(call(1, "shell", {}, { [VERSION_KEY]: "2026-07-28" }));
    await answerTo(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([
      '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Blocked by policy (rule: no-shell)."}],"isError":true,"resultType":"complete"}}',
    ]);
  });

  it("EN-23 the upstream's answer to an allowed call is relayed byte for byte", async () => {
    const answer =
      '{"id" : 1 , "result":{"content":[ {"type":"text","text":"\\u0068i \\ud83d\\ude00"} ],"isError":false, "isError":false},"jsonrpc":"2.0"}';
    const gateway = await startGateway(upstream({ type: "raw", text: answer }));
    await gateway.harness.send(call(1, "echo", {}));
    await answerTo(gateway, 1);
    expect(gateway.harness.stdoutLines()).toEqual([answer]);
    await logged(gateway, "tool call completed", 1);
    expect(callLogs(gateway)[1]).toEqual({
      msg: "tool call completed",
      outcome: "forwarded_ok",
      resultBytes: Buffer.byteLength(answer),
    });
  });

  it("EN-24 a result with isError true from the upstream counts as a tool error", async () => {
    const result = { content: [{ type: "text", text: "no such table" }], isError: true };
    const gateway = await startGateway(upstream({ type: "result", result }));
    await gateway.harness.send(call(1, "query", { sql: "select 1" }));
    expect(await answerTo(gateway, 1)).toEqual({ jsonrpc: "2.0", id: 1, result });
    await logged(gateway, "tool call completed", 1);
    expect(callLogs(gateway)).toEqual([
      { msg: "tool call decided", decision: "allow", rule: "read-only", policy: HASH },
      {
        msg: "tool call completed",
        outcome: "forwarded_tool_error",
        resultBytes: expect.any(Number) as number,
      },
    ]);
    // The content of the result is not logged.
    expect(gateway.harness.stderrLines().join("\n")).not.toContain("no such table");
  });

  it("EN-25 a JSON-RPC error from the upstream counts as an RPC error", async () => {
    const error = { code: -32602, message: "Unknown tool: echo" };
    const gateway = await startGateway(upstream({ type: "error", error }));
    await gateway.harness.send(call(1, "echo", {}));
    expect(await answerTo(gateway, 1)).toEqual({ jsonrpc: "2.0", id: 1, error });
    await logged(gateway, "tool call completed", 1);
    expect(callLogs(gateway)[1]).toMatchObject({ outcome: "forwarded_rpc_error" });
    expect(gateway.harness.stderrLines().join("\n")).not.toContain("Unknown tool");
  });

  it("EN-28 an input_required result is relayed, and the client's retry is evaluated again", async () => {
    const inputRequired = {
      resultType: "input_required",
      inputRequests: { confirm: { method: "elicitation/create", params: { message: "Sure?" } } },
      requestState: "state-1",
    };
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        { method: "tools/call", times: 1, do: [{ type: "result", result: inputRequired }] },
        { method: "tools/call", do: [{ type: "echo" }] },
      ],
    });
    const meta = { [VERSION_KEY]: "2026-07-28" };
    await gateway.harness.send(call(1, "query", { sql: "select 1" }, meta));
    expect(await answerTo(gateway, 1)).toEqual({ jsonrpc: "2.0", id: 1, result: inputRequired });

    // The retry carries the answers. It is a new request, and the policy decides on it again.
    const retry = {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "query",
        arguments: { sql: "select 1" },
        inputResponses: { confirm: { action: "accept" } },
        requestState: "state-1",
        _meta: meta,
      },
    };
    await gateway.harness.send(retry);
    expect(echoed(await answerTo(gateway, 2))).toBe(JSON.stringify(retry));

    // A retry that changed the arguments is judged by what it now says.
    const changed = {
      ...retry,
      id: 3,
      params: { ...retry.params, arguments: { sql: "drop table users" } },
    };
    await gateway.harness.send(changed);
    expect(await answerTo(gateway, 3)).toEqual(
      denial(3, "Blocked by policy (rule: no-drop). Dropping tables is not allowed.", true),
    );
    expect(await gateway.received()).toHaveLength(2);
    await logged(gateway, "tool call completed", 3);
    expect(callLogs(gateway).filter((record) => record["msg"] === "tool call decided")).toEqual([
      { msg: "tool call decided", decision: "allow", rule: "read-only", policy: HASH },
      { msg: "tool call decided", decision: "allow", rule: "read-only", policy: HASH },
      { msg: "tool call decided", decision: "deny", rule: "no-drop", cause: "rule", policy: HASH },
    ]);
  });
});
