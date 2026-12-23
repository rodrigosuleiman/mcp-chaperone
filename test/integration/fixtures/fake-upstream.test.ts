import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, describe, expect, it } from "vitest";

import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import {
  fakeUpstreamCommand,
  HUGE_LINE_METHOD,
  HUGE_LINE_MIN_BYTES,
  IGNORING_SIGTERM_TEXT,
  loadScript,
  parseScript,
  SCRIPT_ENV,
  SCRIPT_ERROR_EXIT_CODE,
  SCRIPT_FILE_ENV,
  SPAWNED_METHOD,
  STAYING_ALIVE_TEXT,
} from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";

const scratch = mkdtempSync(join(tmpdir(), "fake-upstream-test-"));
const running: Harness[] = [];

interface StartOptions {
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly cwd?: string;
}

async function start(script: FakeUpstreamScript, options: StartOptions = {}): Promise<Harness> {
  const { command, args, env } = fakeUpstreamCommand(script);
  const harness = await startHarness({
    kind: "binary",
    command,
    args: [...args, ...(options.args ?? [])],
    env: { ...env, ...options.env },
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
  });
  running.push(harness);
  return harness;
}

/** Starts the fixture with an arbitrary environment, for the script loading cases. */
async function startWithEnv(env: Readonly<Record<string, string>>): Promise<Harness> {
  const { command, args } = fakeUpstreamCommand({});
  const harness = await startHarness({ kind: "binary", command, args, env });
  running.push(harness);
  return harness;
}

function hasId(id: string | number): (message: unknown) => boolean {
  return (message) => (message as { id?: unknown }).id === id;
}

function hasMethod(method: string): (message: unknown) => boolean {
  return (message) => (message as { method?: unknown }).method === method;
}

function decode(base64: string): string {
  return Buffer.from(base64, "base64").toString("utf8");
}

afterEach(async () => {
  for (const harness of running.splice(0)) {
    harness.signal("SIGKILL");
    await harness.exited();
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("fake upstream: answering", () => {
  it("answers a method with its fixed result and the id of the request", async () => {
    const upstream = await start({
      rules: [
        { method: "tools/list", do: [{ type: "result", result: { tools: [] } }] },
        { method: "ping", do: [{ type: "result", result: {} }] },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 7, method: "ping" });
    await upstream.send({ jsonrpc: "2.0", id: "7", method: "tools/list" });

    expect(await upstream.expect(hasId(7))).toEqual({ jsonrpc: "2.0", id: 7, result: {} });
    expect(await upstream.expect(hasId("7"))).toEqual({
      jsonrpc: "2.0",
      id: "7",
      result: { tools: [] },
    });
    expect(await upstream.close()).toEqual({ code: 0, signal: null });
  });

  it("answers with a JSON-RPC error, with and without data", async () => {
    const upstream = await start({
      rules: [
        { method: "a", do: [{ type: "error", error: { code: -32601, message: "nope" } }] },
        {
          method: "b",
          do: [{ type: "error", error: { code: -32000, message: "bad", data: { why: 1 } } }],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "a" });
    await upstream.send({ jsonrpc: "2.0", id: 2, method: "b" });

    expect(await upstream.expect(hasId(1))).toEqual({
      jsonrpc: "2.0",
      id: 1,
      error: { code: -32601, message: "nope" },
    });
    expect(await upstream.expect(hasId(2))).toEqual({
      jsonrpc: "2.0",
      id: 2,
      error: { code: -32000, message: "bad", data: { why: 1 } },
    });
  });

  it("echoes the exact bytes of the line it received", async () => {
    const upstream = await start({ rules: [{ do: [{ type: "echo" }] }] });
    // Odd spacing, a duplicated key, escapes, non-ASCII text and a trailing carriage return.
    const line =
      '{ "jsonrpc":"2.0" ,"id":1,"method":"x","params":{"a":1,"a":2,"s":"\\u00e9\\n é 日本"}}\r';

    await upstream.sendRaw(`${line}\n`);

    const reply = (await upstream.expect(hasId(1))) as { result: { line: string } };
    expect(Buffer.from(reply.result.line, "base64").equals(Buffer.from(line, "utf8"))).toBe(true);
  });

  it("reassembles lines split across chunks and separates lines sent in one chunk", async () => {
    const upstream = await start({ rules: [{ do: [{ type: "echo" }] }] });
    const first = '{"jsonrpc":"2.0","id":1,"method":"é"}';
    const bytes = Buffer.from(first, "utf8");
    const middle = bytes.indexOf(0xc3) + 1; // inside the two-byte character

    await upstream.sendRaw(bytes.subarray(0, middle));
    await upstream.sendRaw(bytes.subarray(middle));
    await upstream.sendRaw('\n{"jsonrpc":"2.0","id":2,"method":"b"}\n\n{"jsonrpc":"2.0","id":3,');
    await upstream.sendRaw('"method":"c"}\n');

    const replies = [
      await upstream.expect(hasId(1)),
      await upstream.expect(hasId(2)),
      await upstream.expect(hasId(3)),
    ] as { result: { line: string } }[];
    expect(replies.map((reply) => decode(reply.result.line))).toEqual([
      first,
      '{"jsonrpc":"2.0","id":2,"method":"b"}',
      '{"jsonrpc":"2.0","id":3,"method":"c"}',
    ]);
    // The empty line between the second and third message is not a message.
    expect(upstream.messages()).toHaveLength(3);
  });

  it("uses the first matching rule, and a rule with `times` only that many times", async () => {
    const upstream = await start({
      rules: [
        { method: "m", times: 2, do: [{ type: "result", result: "limited" }] },
        { method: "m", do: [{ type: "result", result: "after" }] },
        { do: [{ type: "result", result: "catch-all" }] },
      ],
    });

    for (const [id, method] of [
      [1, "m"],
      [2, "other"],
      [3, "m"],
      [4, "m"],
    ] as const) {
      await upstream.send({ jsonrpc: "2.0", id, method });
    }
    await upstream.expect(hasId(4));

    expect(upstream.messages()).toEqual([
      { jsonrpc: "2.0", id: 1, result: "limited" },
      { jsonrpc: "2.0", id: 2, result: "catch-all" },
      { jsonrpc: "2.0", id: 3, result: "limited" },
      { jsonrpc: "2.0", id: 4, result: "after" },
    ]);
  });

  it("stays silent for a method with no rule and for a rule with no steps", async () => {
    const upstream = await start({
      rules: [
        { method: "silent", do: [] },
        { method: "ping", do: [{ type: "result", result: {} }] },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "silent" });
    await upstream.send({ jsonrpc: "2.0", id: 2, method: "unknown" });
    await upstream.send({ jsonrpc: "2.0", id: 3, method: "ping" });
    await upstream.expect(hasId(3));
    await upstream.close();

    // Everything the process ever wrote: only the answer to the third request.
    expect(upstream.stdoutLines()).toEqual(['{"jsonrpc":"2.0","id":3,"result":{}}']);
  });

  it("does not answer a message that has no id", async () => {
    const upstream = await start({
      rules: [
        { method: "note", do: [{ type: "result", result: 1 }, { type: "echo" }] },
        { method: "ping", do: [{ type: "result", result: {} }] },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", method: "note" });
    await upstream.send({ jsonrpc: "2.0", id: null, method: "note" });
    await upstream.send({ jsonrpc: "2.0", id: 1, method: "ping" });
    await upstream.expect(hasId(1));

    expect(upstream.messages()).toHaveLength(1);
  });

  it("answers late without holding up other messages", async () => {
    const upstream = await start({
      rules: [
        {
          method: "slow",
          do: [
            { type: "delay", ms: 250 },
            { type: "result", result: "slow" },
          ],
        },
        { method: "fast", do: [{ type: "result", result: "fast" }] },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "slow" });
    await upstream.send({ jsonrpc: "2.0", id: 2, method: "fast" });
    await upstream.expect(hasId(1));

    expect(upstream.messages()).toEqual([
      { jsonrpc: "2.0", id: 2, result: "fast" },
      { jsonrpc: "2.0", id: 1, result: "slow" },
    ]);
  });

  it("still delivers a late answer after its input was closed", async () => {
    const upstream = await start({
      rules: [
        {
          method: "slow",
          do: [
            { type: "delay", ms: 100 },
            { type: "result", result: "late" },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "slow" });
    const exit = await upstream.close();

    expect(exit).toEqual({ code: 0, signal: null });
    expect(upstream.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: "late" }]);
  });
});

describe("fake upstream: unsolicited and malformed output", () => {
  it("sends a response with an id nobody used, a notification and a request of its own", async () => {
    const upstream = await start({
      rules: [
        {
          method: "go",
          do: [
            { type: "send", message: { jsonrpc: "2.0", id: 999, result: { forged: true } } },
            { type: "send", message: { jsonrpc: "2.0", method: "notifications/progress" } },
            { type: "send", message: { jsonrpc: "2.0", id: "srv-1", method: "roots/list" } },
            { type: "result", result: {} },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "go" });
    await upstream.expect(hasId(1));

    expect(upstream.messages()).toEqual([
      { jsonrpc: "2.0", id: 999, result: { forged: true } },
      { jsonrpc: "2.0", method: "notifications/progress" },
      { jsonrpc: "2.0", id: "srv-1", method: "roots/list" },
      { jsonrpc: "2.0", id: 1, result: {} },
    ]);
  });

  it("runs its startup steps before any input arrives", async () => {
    const upstream = await start({
      onStart: [
        { type: "stderr", text: "starting" },
        { type: "send", message: { jsonrpc: "2.0", method: "notifications/ready" } },
      ],
    });

    expect(await upstream.expect(hasMethod("notifications/ready"))).toEqual({
      jsonrpc: "2.0",
      method: "notifications/ready",
    });
    expect(await upstream.expectStderr((line) => line === "starting")).toBe("starting");
  });

  it("writes to stderr without touching stdout", async () => {
    const upstream = await start({
      rules: [
        {
          method: "log",
          do: [
            { type: "stderr", text: "first line" },
            { type: "stderr", text: '{"looks":"like json"}' },
            { type: "result", result: {} },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "log" });
    await upstream.expect(hasId(1));
    await upstream.close();

    expect(upstream.stderrLines()).toEqual(["first line", '{"looks":"like json"}']);
    expect(upstream.stdoutLines()).toEqual(['{"jsonrpc":"2.0","id":1,"result":{}}']);
  });

  it("writes lines that are not valid JSON", async () => {
    const upstream = await start({
      rules: [
        {
          method: "garbage",
          do: [
            { type: "raw", text: "Listening on stdio..." },
            { type: "raw", text: '{"jsonrpc":"2.0","id":1,"result":' },
            { type: "result", result: {} },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "garbage" });
    await upstream.expect(hasId(1));

    expect(upstream.invalidStdoutLines()).toEqual([
      "Listening on stdio...",
      '{"jsonrpc":"2.0","id":1,"result":',
    ]);
  });

  it("writes a line of exactly the requested size", async () => {
    const bytes = 4 * 1024 * 1024;
    const upstream = await start({
      rules: [
        {
          method: "huge",
          do: [
            { type: "huge", bytes },
            { type: "huge", bytes: HUGE_LINE_MIN_BYTES },
            { type: "result", result: {} },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "huge" });
    await upstream.expect(hasId(1), { timeoutMs: 10_000 });

    const lines = upstream.stdoutLines();
    expect(lines.map((line) => line.length)).toEqual([bytes, HUGE_LINE_MIN_BYTES, 36]);
    expect(upstream.invalidStdoutLines()).toEqual([]);
    expect(upstream.messages()[1]).toEqual({
      jsonrpc: "2.0",
      method: HUGE_LINE_METHOD,
      params: { pad: "" },
    });
  }, 15_000);

  it("writes a huge line that it never terminates", async () => {
    const bytes = 300_000;
    const upstream = await start({
      rules: [
        {
          method: "huge",
          do: [
            { type: "huge", bytes, newline: false },
            { type: "exit", code: 0 },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "huge" });
    await upstream.exited();

    expect(upstream.stdoutLines()).toEqual([]);
    expect(upstream.unterminatedStdout()).toHaveLength(bytes);
  });
});

describe("fake upstream: process behavior", () => {
  it("reports its pid, arguments, working directory and environment", async () => {
    const cwd = realpathSync(scratch);
    const args = ["two words", 'quote"d', "semi;colon", "$(touch pwned)", "&&", "*"];
    const upstream = await start(
      { rules: [{ method: "inspect", do: [{ type: "inspect" }] }] },
      { args, cwd, env: { EXTRA_VARIABLE: "extra value" } },
    );

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "inspect" });
    const reply = (await upstream.expect(hasId(1))) as {
      result: { pid: number; argv: string[]; cwd: string; env: Record<string, string> };
    };

    expect(reply.result.pid).toBe(upstream.pid);
    expect(reply.result.argv).toEqual(args);
    expect(reply.result.cwd).toBe(cwd);
    expect(reply.result.env["EXTRA_VARIABLE"]).toBe("extra value");
    // The environment is the one it was given, not a copy of this process's.
    expect(process.env["PATH"]).toBeDefined();
    expect(reply.result.env).not.toHaveProperty("PATH");
  });

  it("records every received line, answered or not, in memory and in a file", async () => {
    const recordFile = join(scratch, "record.jsonl");
    const upstream = await start({
      recordFile,
      rules: [{ method: "transcript", do: [{ type: "transcript" }] }],
    });
    const sent = [
      '{"jsonrpc":"2.0","id":1,"method":"ignored"}',
      "not json at all",
      '{"jsonrpc":"2.0","method":"notifications/x"}',
      '{"jsonrpc":"2.0","id":2,"method":"transcript"}',
    ];

    await upstream.sendRaw(`${sent.join("\n")}\n`);
    const reply = (await upstream.expect(hasId(2))) as { result: { lines: string[] } };

    expect(reply.result.lines.map(decode)).toEqual(sent);
    const recorded = readFileSync(recordFile, "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => decode((JSON.parse(line) as { line: string }).line));
    expect(recorded).toEqual(sent);
  });

  it("exits with the given code on receiving the given number of messages, leaving them unanswered", async () => {
    const upstream = await start({
      exitAfter: { messages: 3, code: 42 },
      rules: [
        { method: "ping", do: [{ type: "result", result: {} }] },
        { method: "pending", do: [] },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "ping" });
    await upstream.send({ jsonrpc: "2.0", id: 2, method: "pending" });
    await upstream.send({ jsonrpc: "2.0", id: 3, method: "ping" });

    expect(await upstream.exited()).toEqual({ code: 42, signal: null });
    expect(upstream.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: {} }]);
  });

  it("exits as a step, after delivering what it wrote before", async () => {
    const upstream = await start({
      rules: [
        {
          method: "bye",
          do: [
            { type: "result", result: "last words" },
            { type: "exit", code: 3 },
            { type: "result", result: "never sent" },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "bye" });

    expect(await upstream.exited()).toEqual({ code: 3, signal: null });
    expect(upstream.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: "last words" }]);
  });

  it("exits at startup when told to", async () => {
    const upstream = await start({
      onStart: [
        { type: "stderr", text: "cannot start" },
        { type: "exit", code: 9 },
      ],
    });

    expect(await upstream.exited()).toEqual({ code: 9, signal: null });
    expect(upstream.stderrLines()).toEqual(["cannot start"]);
    expect(upstream.stdoutLines()).toEqual([]);
  });

  it("dies by a signal when told to", async () => {
    const upstream = await start({
      rules: [
        {
          method: "die",
          do: [
            { type: "result", result: {} },
            { type: "kill", signal: "SIGKILL" },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "die" });

    expect(await upstream.exited()).toEqual({ code: null, signal: "SIGKILL" });
    expect(upstream.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: {} }]);
  });

  it("exits on SIGTERM by default", async () => {
    const upstream = await start({
      rules: [{ method: "ping", do: [{ type: "result", result: 1 }] }],
    });
    await upstream.send({ jsonrpc: "2.0", id: 1, method: "ping" });
    await upstream.expect(hasId(1));

    upstream.signal("SIGTERM");

    expect(await upstream.exited()).toEqual({ code: null, signal: "SIGTERM" });
  });

  it("ignores SIGTERM and outlives its input when told to, until it is killed", async () => {
    const upstream = await start({
      ignoreSigterm: true,
      onStdinEnd: "stay",
      rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
    });
    await upstream.send({ jsonrpc: "2.0", id: 1, method: "ping" });
    await upstream.expect(hasId(1));

    upstream.signal("SIGTERM");
    await upstream.expectStderr((line) => line === IGNORING_SIGTERM_TEXT);
    // Still serving after the signal.
    await upstream.send({ jsonrpc: "2.0", id: 2, method: "ping" });
    await upstream.expect(hasId(2));

    upstream.closeInput();
    await upstream.expectStderr((line) => line === STAYING_ALIVE_TEXT);
    upstream.signal("SIGTERM");
    await upstream.expectStderr(
      () => upstream.stderrLines().filter((line) => line === IGNORING_SIGTERM_TEXT).length === 2,
    );

    upstream.signal("SIGKILL");
    expect(await upstream.exited()).toEqual({ code: null, signal: "SIGKILL" });
  });
});

describe("fake upstream: script loading", () => {
  it("reads the script from a file", async () => {
    const file = join(scratch, "script.json");
    writeFileSync(
      file,
      JSON.stringify({
        rules: [{ method: "ping", do: [{ type: "result", result: "from file" }] }],
      }),
    );
    const upstream = await startWithEnv({ [SCRIPT_FILE_ENV]: file });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "ping" });

    expect(await upstream.expect(hasId(1))).toEqual({ jsonrpc: "2.0", id: 1, result: "from file" });
  });

  it("starts a process of its own that shares its output and outlives its stdin", async () => {
    const upstream = await start({
      rules: [
        {
          method: "launch",
          do: [
            {
              type: "spawn",
              script: {
                onStdinEnd: "stay",
                onStart: [
                  { type: "stderr", text: "child on stderr" },
                  { type: "send", message: { jsonrpc: "2.0", method: "notifications/child" } },
                ],
              },
            },
            { type: "result", result: { launched: true } },
          ],
        },
      ],
    });

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "launch" });
    const spawned = (await upstream.expect(hasMethod(SPAWNED_METHOD))) as {
      params: { pid: number };
    };
    const childPid = spawned.params.pid;
    try {
      await upstream.expect(hasId(1));
      await upstream.expect(hasMethod("notifications/child"));
      await upstream.expectStderr((text) => text === "child on stderr");
      await upstream.expectStderr((text) => text === STAYING_ALIVE_TEXT);

      expect(childPid).not.toBe(upstream.pid);
      expect(() => process.kill(childPid, 0)).not.toThrow();
    } finally {
      process.kill(childPid, "SIGKILL");
    }
  });

  it.each([
    ["no script at all", {}, `no script: set ${SCRIPT_ENV} or ${SCRIPT_FILE_ENV}`],
    [
      "both sources",
      { [SCRIPT_ENV]: "{}", [SCRIPT_FILE_ENV]: "x.json" },
      `set ${SCRIPT_ENV} or ${SCRIPT_FILE_ENV}, not both`,
    ],
    [
      "a missing file",
      { [SCRIPT_FILE_ENV]: join(scratch, "missing.json") },
      `cannot read the script file named by ${SCRIPT_FILE_ENV}`,
    ],
    ["text that is not JSON", { [SCRIPT_ENV]: "{" }, "invalid script: not valid JSON"],
    [
      "an unknown action",
      { [SCRIPT_ENV]: '{"rules":[{"do":[{"type":"explode"}]}]}' },
      "invalid script: script.rules[0].do[0].type: unknown action type",
    ],
  ])("refuses to start with %s", async (_name, env, message) => {
    const upstream = await startWithEnv(env);

    expect(await upstream.exited()).toEqual({ code: SCRIPT_ERROR_EXIT_CODE, signal: null });
    expect(upstream.stderrLines()).toEqual([`fake-upstream: ${message}`]);
    expect(upstream.stdoutLines()).toEqual([]);
  });

  it("accepts every documented field and returns the script unchanged", () => {
    const script: FakeUpstreamScript = {
      onStart: [
        { type: "delay", ms: 0 },
        { type: "send", message: null },
        { type: "raw", text: "" },
        { type: "huge", bytes: HUGE_LINE_MIN_BYTES, newline: false },
        { type: "stderr", text: "x" },
        { type: "kill", signal: "SIGINT" },
        { type: "exit", code: 255 },
      ],
      rules: [
        { do: [] },
        {
          method: "m",
          times: 1,
          do: [
            { type: "result", result: null },
            { type: "error", error: { code: -1, message: "m", data: null } },
            { type: "error", error: { code: 1, message: "" } },
            { type: "echo" },
            { type: "inspect" },
            { type: "transcript" },
            { type: "huge", bytes: HUGE_LINE_MIN_BYTES + 1 },
          ],
        },
      ],
      exitAfter: { messages: 1, code: 0 },
      ignoreSigterm: false,
      onStdinEnd: "exit",
      recordFile: "record.jsonl",
    };

    expect(parseScript(JSON.parse(JSON.stringify(script)))).toEqual(script);
    expect(parseScript({})).toEqual({});
    expect(loadScript({ [SCRIPT_ENV]: JSON.stringify(script) })).toEqual(script);
  });

  it.each<[string, unknown, string]>([
    ["a script that is not an object", [], "script: must be an object"],
    [
      "a spawn step without a script",
      { onStart: [{ type: "spawn" }] },
      "script.onStart[0].script: invalid script: script: must be an object",
    ],
    [
      "a spawn step with an invalid script",
      { rules: [{ do: [{ type: "spawn", script: { rules: [{ do: [{ type: "explode" }] }] } }] }] },
      "script.rules[0].do[0].script: invalid script: script.rules[0].do[0].type: unknown action type",
    ],
    [
      "a spawn step with an unknown key",
      { onStart: [{ type: "spawn", script: {}, detached: true }] },
      "script.onStart[0].detached: unknown key",
    ],
    ["a null script", null, "script: must be an object"],
    ["an unknown top-level key", { rule: [] }, "script.rule: unknown key"],
    ["rules that are not a list", { rules: {} }, "script.rules: must be an array"],
    ["a rule that is not an object", { rules: ["x"] }, "script.rules[0]: must be an object"],
    ["a rule without steps", { rules: [{ method: "m" }] }, "script.rules[0].do: must be an array"],
    ["an unknown rule key", { rules: [{ do: [], when: 1 }] }, "script.rules[0].when: unknown key"],
    [
      "a method that is not a string",
      { rules: [{ method: 1, do: [] }] },
      "script.rules[0].method: must be a string",
    ],
    [
      "a zero repeat count",
      { rules: [{ times: 0, do: [] }] },
      `script.rules[0].times: must be an integer from 1 to ${String(Number.MAX_SAFE_INTEGER)}`,
    ],
    ["a step that is not an object", { onStart: [1] }, "script.onStart[0]: must be an object"],
    ["a step without a type", { onStart: [{}] }, "script.onStart[0].type: must be a string"],
    [
      "an answering step at startup",
      { onStart: [{ type: "echo" }] },
      'script.onStart[0]: "echo" answers a message and cannot be used in onStart',
    ],
    [
      "a result step without a result",
      { rules: [{ do: [{ type: "result" }] }] },
      "script.rules[0].do[0].result: is required",
    ],
    [
      "an unknown key in a step",
      { rules: [{ do: [{ type: "echo", extra: 1 }] }] },
      "script.rules[0].do[0].extra: unknown key",
    ],
    [
      "an error step without an error",
      { rules: [{ do: [{ type: "error" }] }] },
      "script.rules[0].do[0].error: must be an object",
    ],
    [
      "a fractional error code",
      { rules: [{ do: [{ type: "error", error: { code: 1.5, message: "m" } }] }] },
      `script.rules[0].do[0].error.code: must be an integer from ${String(Number.MIN_SAFE_INTEGER)} to ${String(Number.MAX_SAFE_INTEGER)}`,
    ],
    [
      "an error without a message",
      { rules: [{ do: [{ type: "error", error: { code: 1 } }] }] },
      "script.rules[0].do[0].error.message: must be a string",
    ],
    [
      "a negative delay",
      { onStart: [{ type: "delay", ms: -1 }] },
      "script.onStart[0].ms: must be an integer from 0 to 600000",
    ],
    [
      "a send step without a message",
      { onStart: [{ type: "send" }] },
      "script.onStart[0].message: is required",
    ],
    [
      "raw text that is not a string",
      { onStart: [{ type: "raw", text: 1 }] },
      "script.onStart[0].text: must be a string",
    ],
    [
      "a huge line smaller than its envelope",
      { onStart: [{ type: "huge", bytes: HUGE_LINE_MIN_BYTES - 1 }] },
      `script.onStart[0].bytes: must be an integer from ${String(HUGE_LINE_MIN_BYTES)} to 2147483648`,
    ],
    [
      "a newline flag that is not a boolean",
      { onStart: [{ type: "huge", bytes: 1000, newline: "no" }] },
      "script.onStart[0].newline: must be a boolean",
    ],
    [
      "stderr text that is not a string",
      { onStart: [{ type: "stderr" }] },
      "script.onStart[0].text: must be a string",
    ],
    [
      "an exit code out of range",
      { onStart: [{ type: "exit", code: 256 }] },
      "script.onStart[0].code: must be an integer from 0 to 255",
    ],
    [
      "an unsupported signal",
      { onStart: [{ type: "kill", signal: "SIGHUP" }] },
      "script.onStart[0].signal: must be one of SIGTERM, SIGKILL, SIGINT",
    ],
    ["an exit rule that is not an object", { exitAfter: 3 }, "script.exitAfter: must be an object"],
    [
      "an exit rule that never triggers",
      { exitAfter: { messages: 0, code: 0 } },
      `script.exitAfter.messages: must be an integer from 1 to ${String(Number.MAX_SAFE_INTEGER)}`,
    ],
    [
      "an exit rule without a code",
      { exitAfter: { messages: 1 } },
      "script.exitAfter.code: must be an integer from 0 to 255",
    ],
    [
      "a SIGTERM flag that is not a boolean",
      { ignoreSigterm: "yes" },
      "script.ignoreSigterm: must be a boolean",
    ],
    [
      "an unknown stdin mode",
      { onStdinEnd: "linger" },
      'script.onStdinEnd: must be "exit" or "stay"',
    ],
    [
      "a record file that is not a string",
      { recordFile: 1 },
      "script.recordFile: must be a string",
    ],
  ])("rejects %s", (_name, script, message) => {
    expect(() => parseScript(script)).toThrow(new Error(`invalid script: ${message}`));
  });
});
