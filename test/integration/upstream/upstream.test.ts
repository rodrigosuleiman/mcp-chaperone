import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, describe, expect, it } from "vitest";

import type { FrameEvent } from "../../../src/framing/index.js";
import type { StderrSink, Upstream, UpstreamOptions } from "../../../src/upstream/index.js";
import {
  buildUpstreamEnv,
  exitCodeFor,
  failedToStart,
  startUpstream,
  UpstreamClosedError,
  UpstreamStartError,
  UPSTREAM_STDERR_PREFIX,
} from "../../../src/upstream/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import {
  fakeUpstreamCommand,
  HUGE_LINE_METHOD,
  IGNORING_SIGTERM_TEXT,
  SPAWNED_METHOD,
  STAYING_ALIVE_TEXT,
} from "../../fixtures/fake-upstream.js";

const WAIT_MS = 5000;
const scratch = realpathSync(mkdtempSync(join(tmpdir(), "upstream-test-")));
const running: Upstream[] = [];
/** Processes started by a fake upstream during a test, killed afterwards in case the test failed. */
const descendants: number[] = [];

/** Collects what the upstream produced and lets a test wait for it by condition. */
class Recorder {
  readonly frames: FrameEvent[] = [];
  readonly stderr: string[] = [];
  readonly #waiters: (() => void)[] = [];

  readonly onFrame = (event: FrameEvent): void => {
    this.frames.push(event);
    this.#wake();
  };

  readonly sink: StderrSink = {
    write: (text) => {
      this.stderr.push(text);
      this.#wake();
      return true;
    },
    once: () => undefined,
    removeListener: () => undefined,
  };

  /** Messages received so far, as parsed JSON values. */
  messages(): unknown[] {
    return this.frames.flatMap((frame) => (frame.type === "message" ? [frame.value] : []));
  }

  /** Resolves with the first value `probe` returns that is not `undefined`. */
  async until<T>(probe: () => T | undefined, what: string): Promise<T> {
    const deadline = Date.now() + WAIT_MS;
    for (;;) {
      const found = probe();
      if (found !== undefined) {
        return found;
      }
      const left = deadline - Date.now();
      if (left <= 0) {
        throw new Error(`timed out waiting for ${what}`);
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.#waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  /** Resolves with the response carrying `id`. */
  response(id: number | string): Promise<{ id: unknown; result?: unknown; error?: unknown }> {
    return this.until(
      () =>
        this.messages().find(
          (message): message is { id: unknown } => (message as { id?: unknown }).id === id,
        ),
      `the response to request ${String(id)}`,
    );
  }

  stderrLine(text: string): Promise<string> {
    return this.until(
      () => this.stderr.find((line) => line.includes(text)),
      `a stderr line containing "${text}"`,
    );
  }

  #wake(): void {
    for (const waiter of this.#waiters.splice(0)) {
      waiter();
    }
  }
}

interface StartOptions {
  readonly args?: readonly string[];
  readonly parentEnv?: Readonly<Record<string, string | undefined>>;
  readonly configuredEnv?: Readonly<Record<string, string>>;
  readonly options?: Partial<UpstreamOptions>;
}

async function start(
  script: FakeUpstreamScript,
  { args = [], parentEnv = process.env, configuredEnv = {}, options = {} }: StartOptions = {},
): Promise<{ upstream: Upstream; recorder: Recorder }> {
  const fake = fakeUpstreamCommand(script);
  const recorder = new Recorder();
  const upstream = await startUpstream({
    command: fake.command,
    args: [...fake.args, ...args],
    env: buildUpstreamEnv(parentEnv, { ...fake.env, ...configuredEnv }),
    startTimeoutMs: WAIT_MS,
    shutdownGraceMs: WAIT_MS,
    maxMessageBytes: 1024 * 1024,
    onFrame: recorder.onFrame,
    stderr: recorder.sink,
    ...options,
  });
  running.push(upstream);
  return { upstream, recorder };
}

function request(id: number, method: string): unknown {
  return { jsonrpc: "2.0", id, method };
}

interface Inspection {
  readonly pid: number;
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
}

const INSPECT: FakeUpstreamScript = { rules: [{ method: "inspect", do: [{ type: "inspect" }] }] };

async function inspect(upstream: Upstream, recorder: Recorder): Promise<Inspection> {
  await upstream.send(request(1, "inspect"));
  return (await recorder.response(1)).result as Inspection;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Resolves once no process with this pid exists any more. A killed process takes a moment to be reaped. */
async function gone(pid: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (isAlive(pid)) {
    if (Date.now() > deadline) {
      throw new Error(`process ${String(pid)} is still alive`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** A process started by the upstream that stays alive without stdin and ignores SIGTERM. */
const STUBBORN_CHILD: FakeUpstreamScript = { onStdinEnd: "stay", ignoreSigterm: true };

/** Waits until the upstream has started its stubborn child and that child is ready. Returns its pid. */
async function stubbornChild(recorder: Recorder): Promise<number> {
  const spawned = await recorder.until(
    () =>
      recorder
        .messages()
        .find(
          (message): message is { params: { pid: number } } =>
            (message as { method?: unknown }).method === SPAWNED_METHOD,
        ),
    "the pid of the process started by the upstream",
  );
  const { pid } = spawned.params;
  descendants.push(pid);
  // It reports staying alive only after it has installed its SIGTERM handler.
  await recorder.stderrLine(STAYING_ALIVE_TEXT);
  return pid;
}

function pidOf(upstream: Upstream): number {
  const { pid } = upstream;
  if (pid === undefined) {
    throw new Error("the upstream has no pid");
  }
  return pid;
}

afterEach(async () => {
  for (const upstream of running.splice(0)) {
    upstream.kill();
    await upstream.exited;
  }
  for (const pid of descendants.splice(0)) {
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

describe("upstream: starting", () => {
  it("UP-01 starts the process with the command and its arguments", async () => {
    const { upstream, recorder } = await start(INSPECT, { args: ["--port", "0", "serve"] });

    const { pid, argv } = await inspect(upstream, recorder);

    expect(pid).toBe(upstream.pid);
    expect(argv.slice(-3)).toEqual(["--port", "0", "serve"]);
  });

  it("UP-02 rejects with a clear error when the command does not exist", async () => {
    const recorder = new Recorder();
    const starting = startUpstream({
      command: join(scratch, "no-such-command"),
      args: [],
      env: {},
      startTimeoutMs: WAIT_MS,
      shutdownGraceMs: WAIT_MS,
      maxMessageBytes: 1024,
      onFrame: recorder.onFrame,
      stderr: recorder.sink,
    });

    await expect(starting).rejects.toBeInstanceOf(UpstreamStartError);
    await expect(starting).rejects.toMatchObject({
      code: "ENOENT",
      message: `upstream command not found, or its working directory does not exist: ${join(scratch, "no-such-command")}`,
    });
    expect(recorder.frames).toEqual([]);
  });

  it("rejects with the same error when the working directory does not exist", async () => {
    const fake = fakeUpstreamCommand({});
    const recorder = new Recorder();

    await expect(
      startUpstream({
        command: fake.command,
        args: fake.args,
        env: buildUpstreamEnv(process.env, fake.env),
        cwd: join(scratch, "no-such-directory"),
        startTimeoutMs: WAIT_MS,
        shutdownGraceMs: WAIT_MS,
        maxMessageBytes: 1024,
        onFrame: recorder.onFrame,
        stderr: recorder.sink,
      }),
    ).rejects.toMatchObject({ name: "UpstreamStartError", code: "ENOENT" });
  });

  it("UP-17 reports an upstream that exits right away as a failure to start", async () => {
    const { upstream, recorder } = await start({ onStart: [{ type: "exit", code: 3 }] });

    const exit = await upstream.exited;

    expect(exit).toMatchObject({ code: 3, signal: null, producedOutput: false });
    expect(failedToStart(exit)).toBe(true);
    expect(exitCodeFor(exit)).toBe(3);
    expect(recorder.messages()).toEqual([]);
  });

  it("reports a clean exit without any output as a failure to start too", async () => {
    const { upstream, recorder } = await start({
      onStart: [
        { type: "stderr", text: "usage: server [options]" },
        { type: "exit", code: 0 },
      ],
    });

    const exit = await upstream.exited;

    expect(exit).toMatchObject({ code: 0, signal: null, producedOutput: false });
    expect(failedToStart(exit)).toBe(true);
    expect(recorder.stderr).toEqual([`${UPSTREAM_STDERR_PREFIX}usage: server [options]\n`]);
  });

  it("does not report an upstream that answered before exiting as a failure to start", async () => {
    const { upstream, recorder } = await start({
      rules: [
        {
          method: "bye",
          do: [
            { type: "result", result: {} },
            { type: "exit", code: 0 },
          ],
        },
      ],
    });

    await upstream.send(request(1, "bye"));
    const exit = await upstream.exited;

    expect(recorder.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: {} }]);
    expect(exit).toMatchObject({ code: 0, producedOutput: true });
    expect(failedToStart(exit)).toBe(false);
  });
});

describe("upstream: environment, working directory and arguments", () => {
  it("UP-03 passes the configured variables to the process", async () => {
    const { upstream, recorder } = await start(INSPECT, {
      configuredEnv: { APP_DATABASE_URL: "postgres://example.invalid/app", EMPTY: "" },
    });

    const { env } = await inspect(upstream, recorder);

    expect(env["APP_DATABASE_URL"]).toBe("postgres://example.invalid/app");
    expect(env["EMPTY"]).toBe("");
  });

  it("UP-04 does not pass the gateway's own CHAPERONE_ variables to the process", async () => {
    const { upstream, recorder } = await start(INSPECT, {
      parentEnv: {
        ...process.env,
        CHAPERONE_DATABASE_URL: "postgres://example.invalid/audit",
        CHAPERONE_APPROVER_TOKEN: "not-a-real-token",
        CHAPERONE_: "bare prefix",
        chaperone_lowercase: "same variable on a case-insensitive system",
      },
    });

    const { env } = await inspect(upstream, recorder);

    expect(Object.keys(env).filter((name) => /^chaperone_/i.test(name))).toEqual([]);
    expect(JSON.stringify(env)).not.toContain("example.invalid/audit");
    expect(JSON.stringify(env)).not.toContain("not-a-real-token");
  });

  it("UP-05 passes the rest of the gateway's environment to the process", async () => {
    const { upstream, recorder } = await start(INSPECT, {
      parentEnv: {
        ...process.env,
        HOME_GROWN_SETTING: "kept",
        MY_CHAPERONE_LIKE_NAME: "kept: the prefix is not at the start",
      },
    });

    const { env } = await inspect(upstream, recorder);

    expect(env["HOME_GROWN_SETTING"]).toBe("kept");
    expect(env["MY_CHAPERONE_LIKE_NAME"]).toBe("kept: the prefix is not at the start");
    expect(env["PATH"]).toBe(process.env["PATH"]);
  });

  it("gives the process exactly the environment it was built with, nothing inherited behind its back", async () => {
    const { upstream, recorder } = await start(INSPECT, {
      parentEnv: { PATH: process.env["PATH"], ONLY_THIS: "1" },
    });

    const { env } = await inspect(upstream, recorder);

    expect(env["ONLY_THIS"]).toBe("1");
    expect(env["HOME"]).toBeUndefined();
  });

  it("UP-06 runs the process in the configured working directory", async () => {
    const { upstream, recorder } = await start(INSPECT, { options: { cwd: scratch } });

    const { cwd } = await inspect(upstream, recorder);

    expect(realpathSync(cwd)).toBe(scratch);
  });

  it("UP-07 passes arguments with spaces, quotes and shell syntax literally", async () => {
    const args = [
      "two words",
      `"double" and 'single'`,
      "; touch pwned",
      "$(touch pwned)",
      "`touch pwned`",
      "&& touch pwned",
      "| cat",
      "> pwned",
      "$HOME",
      "*",
      "",
      "tab\tand\nline feed",
    ];
    const { upstream, recorder } = await start(INSPECT, { args, options: { cwd: scratch } });

    const { argv } = await inspect(upstream, recorder);

    expect(argv.slice(-args.length)).toEqual(args);
    expect(() => realpathSync(join(scratch, "pwned"))).toThrow();
  });
});

describe("upstream: stderr", () => {
  it("UP-08 relays the upstream's stderr line by line with a prefix", async () => {
    const { recorder } = await start({
      onStart: [
        { type: "stderr", text: "starting up" },
        { type: "stderr", text: "listening" },
      ],
    });

    await recorder.stderrLine("listening");

    expect(recorder.stderr).toEqual([
      `${UPSTREAM_STDERR_PREFIX}starting up\n`,
      `${UPSTREAM_STDERR_PREFIX}listening\n`,
    ]);
  });

  it("UP-09 never lets the upstream's stderr reach the protocol stream", async () => {
    const forged = JSON.stringify({ jsonrpc: "2.0", id: 1, result: { forged: true } });
    const { upstream, recorder } = await start({
      onStart: [{ type: "stderr", text: forged }],
      rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
    });

    await upstream.send(request(2, "ping"));
    await recorder.response(2);
    await recorder.stderrLine("forged");
    await upstream.stop();

    expect(recorder.frames).toEqual([
      expect.objectContaining({ type: "message", value: { jsonrpc: "2.0", id: 2, result: {} } }),
      { type: "end", discardedBytes: 0 },
    ]);
    expect(recorder.stderr).toEqual([`${UPSTREAM_STDERR_PREFIX}${forged}\n`]);
  });

  it("neutralizes terminal escape sequences and carriage returns in relayed lines", async () => {
    const { recorder } = await start({
      onStart: [{ type: "stderr", text: '\u001b[2K\r{"level":"info","msg":"forged"}' }],
    });

    await recorder.stderrLine("forged");

    expect(recorder.stderr).toEqual([
      `${UPSTREAM_STDERR_PREFIX}\\x1b[2K\\x0d{"level":"info","msg":"forged"}\n`,
    ]);
  });
});

describe("upstream: messages", () => {
  it("delivers what the upstream writes in order, with the exact bytes of each line", async () => {
    const { upstream, recorder } = await start({
      rules: [
        {
          method: "go",
          do: [
            { type: "raw", text: '{"jsonrpc":"2.0",  "method":"notifications/a"}' },
            { type: "send", message: { jsonrpc: "2.0", method: "notifications/b" } },
            { type: "result", result: { done: true } },
          ],
        },
      ],
    });

    await upstream.send(request(7, "go"));
    await recorder.response(7);

    expect(recorder.messages()).toEqual([
      { jsonrpc: "2.0", method: "notifications/a" },
      { jsonrpc: "2.0", method: "notifications/b" },
      { jsonrpc: "2.0", id: 7, result: { done: true } },
    ]);
    const first = recorder.frames[0];
    expect(first?.type === "message" && Buffer.from(first.raw).toString("utf8")).toBe(
      '{"jsonrpc":"2.0",  "method":"notifications/a"}',
    );
  });

  it("sends a raw line to the upstream byte for byte", async () => {
    const { upstream, recorder } = await start({
      rules: [{ method: "echo", do: [{ type: "echo" }] }],
    });
    const line = '{"jsonrpc":"2.0","id":1,  "method":"echo","params":{"a":1,"a":2,"s":"\\u00e9é"}}';

    await upstream.sendRaw(Buffer.from(line, "utf8"));
    const { result } = await recorder.response(1);

    expect(Buffer.from((result as { line: string }).line, "base64").toString("utf8")).toBe(line);
  });

  it("UP-18 reports lines that are not JSON as rejected and keeps going", async () => {
    const { upstream, recorder } = await start({
      onStart: [
        { type: "raw", text: "Server listening on stdio" },
        { type: "raw", text: "{not json" },
      ],
      rules: [{ method: "ping", do: [{ type: "result", result: { ok: true } }] }],
    });

    await upstream.send(request(1, "ping"));
    const response = await recorder.response(1);

    expect(response).toEqual({ jsonrpc: "2.0", id: 1, result: { ok: true } });
    expect(recorder.frames.slice(0, 2)).toEqual([
      { type: "parse_error", reason: "invalid_json", bytes: 25 },
      { type: "parse_error", reason: "invalid_json", bytes: 9 },
    ]);
    expect(isAlive(pidOf(upstream))).toBe(true);
  });

  it("drops a line above the limit and delivers the one after it", async () => {
    const { upstream, recorder } = await start(
      {
        rules: [
          {
            method: "flood",
            do: [
              { type: "huge", bytes: 300_000 },
              { type: "result", result: { ok: true } },
            ],
          },
        ],
      },
      { options: { maxMessageBytes: 100_000 } },
    );

    await upstream.send(request(1, "flood"));
    const response = await recorder.response(1);

    expect(response).toEqual({ jsonrpc: "2.0", id: 1, result: { ok: true } });
    expect(recorder.frames[0]).toEqual({ type: "oversized", bytes: 300_000 });
    expect(JSON.stringify(recorder.messages())).not.toContain(HUGE_LINE_METHOD);
  });

  it("stops reading from the upstream while the consumer is busy", async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const observer = new Recorder();
    const { upstream, recorder } = await start(
      {
        rules: [
          {
            method: "first",
            do: [{ type: "send", message: { jsonrpc: "2.0", method: "notifications/first" } }],
          },
          {
            method: "second",
            do: [
              { type: "send", message: { jsonrpc: "2.0", method: "notifications/second" } },
              { type: "stderr", text: "second written" },
            ],
          },
        ],
      },
      {
        options: {
          onFrame: (event) => {
            observer.onFrame(event);
            return gate;
          },
        },
      },
    );

    await upstream.send(request(1, "first"));
    await observer.until(() => observer.frames[0], "the first notification");
    await upstream.send(request(2, "second"));
    await recorder.stderrLine("second written");

    // The upstream has written the second notification, but it is not read
    // while the handler of the first one is still pending.
    expect(observer.messages()).toEqual([{ jsonrpc: "2.0", method: "notifications/first" }]);

    release();
    await observer.until(() => observer.frames[1], "the second notification");
    expect(observer.messages()).toEqual([
      { jsonrpc: "2.0", method: "notifications/first" },
      { jsonrpc: "2.0", method: "notifications/second" },
    ]);
  });
});

describe("upstream: ending", () => {
  it("UP-10 reports the exit code of an upstream that exits by itself", async () => {
    const { upstream } = await start({
      rules: [{ method: "quit", do: [{ type: "exit", code: 42 }] }],
    });
    const pid = pidOf(upstream);

    await upstream.send(request(1, "quit"));
    const exit = await upstream.exited;

    expect(exit).toEqual({
      code: 42,
      signal: null,
      stopRequested: false,
      escalation: "none",
      producedOutput: false,
      failure: undefined,
      abandoned: false,
    });
    expect(exitCodeFor(exit)).toBe(42);
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-11 reports an upstream killed by a signal, which maps to exit code 1", async () => {
    const { upstream } = await start({
      rules: [{ method: "die", do: [{ type: "kill", signal: "SIGKILL" }] }],
    });
    const pid = pidOf(upstream);

    await upstream.send(request(1, "die"));
    const exit = await upstream.exited;

    expect(exit).toMatchObject({ code: null, signal: "SIGKILL", stopRequested: false });
    expect(exitCodeFor(exit)).toBe(1);
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-12 ends the upstream by closing its stdin, within the grace period", async () => {
    const { upstream, recorder } = await start({
      rules: [{ method: "ping", do: [{ type: "result", result: {} }] }],
    });
    const pid = pidOf(upstream);
    await upstream.send(request(1, "ping"));
    await recorder.response(1);

    const exit = await upstream.stop();

    expect(exit).toMatchObject({
      code: 0,
      signal: null,
      stopRequested: true,
      escalation: "none",
    });
    expect(recorder.frames.at(-1)).toEqual({ type: "end", discardedBytes: 0 });
    expect(isAlive(pid)).toBe(false);
  });

  it("sends SIGTERM to an upstream that stays alive after its stdin closed", async () => {
    const { upstream, recorder } = await start(
      { onStdinEnd: "stay", onStart: [{ type: "stderr", text: "ready" }] },
      { options: { shutdownGraceMs: 300 } },
    );
    const pid = pidOf(upstream);
    await recorder.stderrLine("ready");

    const exit = await upstream.stop();

    expect(exit).toMatchObject({
      code: null,
      signal: "SIGTERM",
      stopRequested: true,
      escalation: "SIGTERM",
    });
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-13 sends SIGKILL to an upstream that ignores SIGTERM", async () => {
    const { upstream, recorder } = await start(
      { onStdinEnd: "stay", ignoreSigterm: true, onStart: [{ type: "stderr", text: "ready" }] },
      { options: { shutdownGraceMs: 300 } },
    );
    const pid = pidOf(upstream);
    // The fixture installs its SIGTERM handler before it reports being ready.
    await recorder.stderrLine("ready");

    const exit = await upstream.stop();

    expect(recorder.stderr).toContain(`${UPSTREAM_STDERR_PREFIX}${IGNORING_SIGTERM_TEXT}\n`);
    expect(exit).toMatchObject({
      code: null,
      signal: "SIGKILL",
      stopRequested: true,
      escalation: "SIGKILL",
    });
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-16 leaves no process behind when the gateway process exits without stopping it", async () => {
    let exitHook: () => void = () => undefined;
    let removed = false;
    const { upstream } = await start(
      { onStdinEnd: "stay", ignoreSigterm: true },
      {
        options: {
          onProcessExit: (hook) => {
            exitHook = hook;
            return () => {
              removed = true;
            };
          },
        },
      },
    );
    const pid = pidOf(upstream);
    expect(isAlive(pid)).toBe(true);

    exitHook();
    const exit = await upstream.exited;

    expect(exit).toMatchObject({ signal: "SIGKILL", stopRequested: false });
    expect(isAlive(pid)).toBe(false);
    expect(removed).toBe(true);
  });

  it("UP-16 kills the upstream when the consumer of its output fails", async () => {
    const { upstream } = await start(
      { onStart: [{ type: "send", message: { jsonrpc: "2.0", method: "notifications/hello" } }] },
      {
        options: {
          onFrame: () => {
            throw new Error("consumer bug");
          },
        },
      },
    );
    const pid = pidOf(upstream);

    const exit = await upstream.exited;

    expect(exit.signal).toBe("SIGKILL");
    expect(exit.failure?.message).toBe("consumer bug");
    expect(isAlive(pid)).toBe(false);
  });

  it("refuses to send once the upstream is being stopped or has ended", async () => {
    const { upstream } = await start({});

    const stopping = upstream.stop();
    await expect(upstream.send(request(1, "late"))).rejects.toBeInstanceOf(UpstreamClosedError);
    await stopping;

    await expect(upstream.send(request(2, "later"))).rejects.toBeInstanceOf(UpstreamClosedError);
    await expect(upstream.sendRaw(Buffer.from("{}"))).rejects.toThrow(
      "the upstream is not accepting input",
    );
  });

  it("delivers output written just before the exit, then the end of the stream", async () => {
    const { upstream, recorder } = await start({
      rules: [
        {
          method: "last-words",
          do: [
            { type: "result", result: { last: true } },
            { type: "stderr", text: "goodbye" },
            { type: "exit", code: 0 },
          ],
        },
      ],
    });

    await upstream.send(request(1, "last-words"));
    await upstream.exited;

    expect(recorder.messages()).toEqual([{ jsonrpc: "2.0", id: 1, result: { last: true } }]);
    expect(recorder.frames.at(-1)).toEqual({ type: "end", discardedBytes: 0 });
    expect(recorder.stderr).toEqual([`${UPSTREAM_STDERR_PREFIX}goodbye\n`]);
  });
});

describe("upstream: processes started by the upstream", () => {
  const LAUNCHER: FakeUpstreamScript = {
    onStart: [{ type: "spawn", script: STUBBORN_CHILD }],
  };

  it("UP-16 leaves no descendant behind when the upstream exits on its closed stdin", async () => {
    const { upstream, recorder } = await start(LAUNCHER);
    const pid = pidOf(upstream);
    const childPid = await stubbornChild(recorder);
    expect(isAlive(childPid)).toBe(true);

    const exit = await upstream.stop();

    // The upstream itself left at once; what it had started was killed with it.
    expect(exit).toMatchObject({ code: 0, signal: null, stopRequested: true, escalation: "none" });
    await gone(childPid);
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-16 kills the whole process group when the upstream ignores every request to stop", async () => {
    const { upstream, recorder } = await start(
      { ...LAUNCHER, onStdinEnd: "stay", ignoreSigterm: true },
      { options: { shutdownGraceMs: 300 } },
    );
    const pid = pidOf(upstream);
    const childPid = await stubbornChild(recorder);

    const exit = await upstream.stop();

    expect(exit).toMatchObject({ code: null, signal: "SIGKILL", escalation: "SIGKILL" });
    // SIGTERM reached both processes, and both ignored it.
    expect(
      recorder.stderr.filter((line) => line.includes(IGNORING_SIGTERM_TEXT)).length,
    ).toBeGreaterThanOrEqual(2);
    await gone(childPid);
    expect(isAlive(pid)).toBe(false);
  });

  it("UP-16 leaves no descendant behind when the upstream exits by itself", async () => {
    const { upstream, recorder } = await start({
      ...LAUNCHER,
      rules: [{ method: "quit", do: [{ type: "exit", code: 7 }] }],
    });
    const childPid = await stubbornChild(recorder);

    await upstream.send(request(1, "quit"));
    const exit = await upstream.exited;

    expect(exit).toMatchObject({ code: 7, stopRequested: false });
    await gone(childPid);
  });

  it("UP-16 leaves no descendant behind when the gateway process exits", async () => {
    let exitHook: () => void = () => undefined;
    const { upstream, recorder } = await start(
      { ...LAUNCHER, onStdinEnd: "stay", ignoreSigterm: true },
      {
        options: {
          onProcessExit: (hook) => {
            exitHook = hook;
            return () => undefined;
          },
        },
      },
    );
    const pid = pidOf(upstream);
    const childPid = await stubbornChild(recorder);

    exitHook();
    const exit = await upstream.exited;

    expect(exit.signal).toBe("SIGKILL");
    await gone(childPid);
    expect(isAlive(pid)).toBe(false);
  });

  it("runs the upstream in a process group of its own, apart from the gateway's", async () => {
    const { upstream, recorder } = await start(LAUNCHER);
    const childPid = await stubbornChild(recorder);

    // Signal 0 only checks that the group exists: its id is the upstream's pid.
    expect(() => process.kill(-pidOf(upstream), 0)).not.toThrow();
    await upstream.stop();
    await gone(childPid);
    expect(() => process.kill(-pidOf(upstream), 0)).toThrow();
    // This process, which plays the gateway, was never part of that group.
    expect(isAlive(process.pid)).toBe(true);
  });
});
