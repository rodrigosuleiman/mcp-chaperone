import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { FrameEvent } from "../../../src/framing/index.js";
import type {
  SpawnFunction,
  StderrSink,
  Upstream,
  UpstreamExit,
  UpstreamOptions,
} from "../../../src/upstream/index.js";
import {
  exitCodeFor,
  failedToStart,
  MIN_KILL_WAIT_MS,
  startUpstream,
  UpstreamClosedError,
  UpstreamStartError,
} from "../../../src/upstream/index.js";

const GRACE_MS = 3000;
const START_MS = 10_000;

/** A child process under full control of the test. Nothing is started. */
class FakeChild extends EventEmitter {
  pid: number | undefined = 4242;
  readonly stdin = new PassThrough();
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  readonly signals: NodeJS.Signals[] = [];
  /** Text written to its stdin so far. */
  received = "";

  constructor() {
    super();
    this.stdin.setEncoding("utf8");
    this.stdin.on("data", (chunk: string) => {
      this.received += chunk;
    });
  }

  kill(signal: NodeJS.Signals): boolean {
    this.signals.push(signal);
    return true;
  }

  /** The operating system reports the process as started. */
  started(): void {
    this.emit("spawn");
  }

  /** The process ends. Its pipes close too, unless `holdPipes` says something still holds them. */
  ends(code: number | null, signal: NodeJS.Signals | null = null, holdPipes = false): void {
    this.emit("exit", code, signal);
    if (!holdPipes) {
      this.closes();
    }
  }

  closes(): void {
    this.stdout.end();
    this.stderr.end();
    this.emit("close", null, null);
  }
}

/** A stderr sink that records lines and applies backpressure on demand. */
class ManualSink extends EventEmitter implements StderrSink {
  readonly lines: string[] = [];
  ready = true;
  broken = false;

  write(text: string): boolean {
    if (this.broken) {
      throw new Error("stderr is closed");
    }
    this.lines.push(text);
    return this.ready;
  }
}

interface Setup {
  readonly child: FakeChild;
  readonly sink: ManualSink;
  readonly frames: FrameEvent[];
  readonly spawn: ReturnType<typeof vi.fn<SpawnFunction>>;
  readonly options: UpstreamOptions;
  hook: (() => void) | undefined;
  hookRemoved: boolean;
}

function setup(overrides: Partial<UpstreamOptions> = {}): Setup {
  const child = new FakeChild();
  const sink = new ManualSink();
  const frames: FrameEvent[] = [];
  const spawn = vi.fn<SpawnFunction>(() => child as unknown as ChildProcessWithoutNullStreams);
  const state: Setup = {
    child,
    sink,
    frames,
    spawn,
    hook: undefined,
    hookRemoved: false,
    options: {
      command: "server",
      args: ["--stdio"],
      env: { PATH: "/usr/bin" },
      startTimeoutMs: START_MS,
      shutdownGraceMs: GRACE_MS,
      maxMessageBytes: 1024,
      onFrame: (event) => {
        frames.push(event);
      },
      stderr: sink,
      spawn,
      // Most tests are about the upstream process alone; the group has tests of its own.
      processGroup: false,
      onProcessExit: (hook) => {
        state.hook = hook;
        return () => {
          state.hookRemoved = true;
        };
      },
      ...overrides,
    },
  };
  return state;
}

async function started(state: Setup): Promise<Upstream> {
  const starting = startUpstream(state.options);
  state.child.started();
  return starting;
}

/** Lets stream events and promise reactions that are already due run. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn += 1) {
    await new Promise<void>((resolve) => {
      setImmediate(resolve);
    });
  }
}

function line(value: unknown): string {
  return `${JSON.stringify(value)}\n`;
}

function messages(frames: readonly FrameEvent[]): unknown[] {
  return frames.flatMap((frame) => (frame.type === "message" ? [frame.value] : []));
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});

afterEach(() => {
  expect(vi.getTimerCount()).toBe(0);
  vi.useRealTimers();
});

describe("startUpstream: options", () => {
  it.each([
    ["an empty command", { command: "" }, "command must not be empty"],
    [
      "a negative start timeout",
      { startTimeoutMs: -1 },
      "startTimeoutMs must be a non-negative integer",
    ],
    [
      "a fractional start timeout",
      { startTimeoutMs: 1.5 },
      "startTimeoutMs must be a non-negative integer",
    ],
    [
      "a negative grace period",
      { shutdownGraceMs: -1 },
      "shutdownGraceMs must be a non-negative integer",
    ],
    [
      "an infinite grace period",
      { shutdownGraceMs: Infinity },
      "shutdownGraceMs must be a non-negative integer",
    ],
    ["a zero message limit", { maxMessageBytes: 0 }, "maxMessageBytes must be a positive integer"],
    [
      "a zero limit of pending writes",
      { maxPendingWrites: 0 },
      "maxPendingWrites must be a positive integer",
    ],
    [
      "a fractional limit of pending writes",
      { maxPendingWrites: 2.5 },
      "maxPendingWrites must be a positive integer",
    ],
  ])("rejects %s before starting anything", (_name, overrides, message) => {
    const state = setup(overrides);

    expect(() => startUpstream(state.options)).toThrow(new RangeError(message));
    expect(state.spawn).not.toHaveBeenCalled();
  });
});

describe("startUpstream: starting the process", () => {
  it("runs the command directly, with an argument vector, piped stdio and the given environment", async () => {
    const state = setup({ args: ["-y", "some server", "$(id)"], cwd: "/srv/app" });

    await started(state);

    expect(state.spawn).toHaveBeenCalledExactlyOnceWith("server", ["-y", "some server", "$(id)"], {
      cwd: "/srv/app",
      env: { PATH: "/usr/bin" },
      detached: false,
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    state.child.ends(0);
    await settle();
  });

  it("leaves the working directory unset when none is configured", async () => {
    const state = setup();

    await started(state);

    expect(state.spawn.mock.calls[0]?.[2]).not.toHaveProperty("cwd");
    state.child.ends(0);
    await settle();
  });

  it("hands the process copies, so later changes to the options do not reach it", async () => {
    const args = ["a"];
    const env = { A: "1" };
    const state = setup({ args, env });

    await started(state);

    expect(state.spawn.mock.calls[0]?.[1]).not.toBe(args);
    expect(state.spawn.mock.calls[0]?.[2].env).not.toBe(env);
    state.child.ends(0);
    await settle();
  });

  it("resolves only once the process has started", async () => {
    const state = setup();
    let resolved = false;

    const starting = startUpstream(state.options).then((upstream) => {
      resolved = true;
      return upstream;
    });
    await settle();
    expect(resolved).toBe(false);

    state.child.started();
    const upstream = await starting;

    expect(upstream.pid).toBe(4242);
    state.child.ends(0);
    await settle();
  });

  it("rejects when the command is not found", async () => {
    const state = setup();

    const starting = startUpstream(state.options);
    state.child.emit("error", Object.assign(new Error("spawn server ENOENT"), { code: "ENOENT" }));

    const error = await starting.catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(UpstreamStartError);
    expect(error).toMatchObject({
      name: "UpstreamStartError",
      code: "ENOENT",
      message: "upstream command not found, or its working directory does not exist: server",
    });
    expect((error as Error).cause).toMatchObject({ message: "spawn server ENOENT" });
    expect(state.hook).toBeUndefined();
  });

  it("rejects with the system's error code when the command cannot be executed", async () => {
    const state = setup();

    const starting = startUpstream(state.options);
    state.child.emit("error", Object.assign(new Error("spawn server EACCES"), { code: "EACCES" }));

    await expect(starting).rejects.toMatchObject({
      code: "EACCES",
      message: "upstream command could not be started (EACCES): server",
    });
  });

  it("rejects when starting fails without an error code", async () => {
    const state = setup();

    const starting = startUpstream(state.options);
    state.child.emit("error", new Error("something else"));

    await expect(starting).rejects.toMatchObject({
      code: undefined,
      message: "upstream command could not be started (unknown error): server",
    });
  });

  it("rejects when the spawn call itself throws", async () => {
    const state = setup({
      spawn: () => {
        throw Object.assign(new TypeError("bad argument"), { code: "ERR_INVALID_ARG_VALUE" });
      },
    });

    await expect(startUpstream(state.options)).rejects.toMatchObject({
      name: "UpstreamStartError",
      code: "ERR_INVALID_ARG_VALUE",
      message: "upstream command could not be started (ERR_INVALID_ARG_VALUE): server",
    });
  });

  it("rejects when the spawn call throws something that is not an error", async () => {
    const state = setup({
      spawn: () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- anything can be thrown
        throw null;
      },
    });

    await expect(startUpstream(state.options)).rejects.toMatchObject({
      code: undefined,
      message: "upstream command could not be started (unknown error): server",
    });
  });

  it("ignores a second error from a process that failed to start", async () => {
    const state = setup();
    const starting = startUpstream(state.options);
    state.child.emit("error", Object.assign(new Error("first"), { code: "ENOENT" }));
    await expect(starting).rejects.toBeInstanceOf(UpstreamStartError);

    expect(() => state.child.emit("error", new Error("second"))).not.toThrow();
  });

  it("rejects and kills the process when it does not start in time", async () => {
    const state = setup({ startTimeoutMs: 500 });

    const starting = startUpstream(state.options);
    vi.advanceTimersByTime(499);
    expect(state.child.signals).toEqual([]);
    vi.advanceTimersByTime(1);

    await expect(starting).rejects.toMatchObject({
      name: "UpstreamStartError",
      code: undefined,
      message: "upstream command did not start within 500 ms: server",
    });
    expect(state.child.signals).toEqual(["SIGKILL"]);
  });

  it("kills a process that starts after the timeout, and survives its late errors", async () => {
    const state = setup({ startTimeoutMs: 500 });
    const starting = startUpstream(state.options);
    vi.advanceTimersByTime(500);
    await expect(starting).rejects.toBeInstanceOf(UpstreamStartError);

    state.child.started();
    expect(() => state.child.emit("error", new Error("late"))).not.toThrow();

    expect(state.child.signals).toEqual(["SIGKILL", "SIGKILL"]);
    expect(state.hook).toBeUndefined();
  });
});

describe("Upstream: output", () => {
  it("delivers each stdout line as a frame, in order", async () => {
    const state = setup();
    await started(state);

    state.child.stdout.write(line({ jsonrpc: "2.0", id: 1, result: {} }));
    state.child.stdout.write(
      `${line({ jsonrpc: "2.0", method: "a" })}${line({ jsonrpc: "2.0", method: "b" })}`,
    );
    await settle();

    expect(messages(state.frames)).toEqual([
      { jsonrpc: "2.0", id: 1, result: {} },
      { jsonrpc: "2.0", method: "a" },
      { jsonrpc: "2.0", method: "b" },
    ]);
    state.child.ends(0);
    await settle();
  });

  it("joins a line that arrives in several chunks", async () => {
    const state = setup();
    await started(state);

    state.child.stdout.write('{"jsonrpc":"2.0",');
    await settle();
    expect(state.frames).toEqual([]);
    state.child.stdout.write('"method":"split"}\n');
    await settle();

    expect(messages(state.frames)).toEqual([{ jsonrpc: "2.0", method: "split" }]);
    state.child.ends(0);
    await settle();
  });

  it("reports invalid and oversized lines without their content and keeps reading", async () => {
    const state = setup({ maxMessageBytes: 32 });
    await started(state);

    state.child.stdout.write("Listening on stdio\n");
    state.child.stdout.write(`${"x".repeat(100)}\n`);
    state.child.stdout.write(Buffer.from([0xff, 0xfe, 0x0a]));
    state.child.stdout.write(line({ ok: true }));
    await settle();

    expect(state.frames).toEqual([
      { type: "parse_error", reason: "invalid_json", bytes: 18 },
      { type: "oversized", bytes: 100 },
      { type: "parse_error", reason: "invalid_utf8", bytes: 2 },
      expect.objectContaining({ type: "message", value: { ok: true } }),
    ]);
    state.child.ends(0);
    await settle();
  });

  it("reports the end of the stream last, with the size of an unterminated line", async () => {
    const state = setup();
    const upstream = await started(state);

    state.child.stdout.write(`${line({ a: 1 })}{"cut":`);
    state.child.ends(0);
    await upstream.exited;

    expect(state.frames.map((frame) => frame.type)).toEqual(["message", "end"]);
    expect(state.frames.at(-1)).toEqual({ type: "end", discardedBytes: 7 });
  });

  it("reads nothing more from the upstream while a frame is being handled", async () => {
    const releases: (() => void)[] = [];
    const seen: unknown[] = [];
    const state = setup({
      onFrame: (event) => {
        seen.push(event.type === "message" ? event.value : event.type);
        return new Promise<void>((resolve) => {
          releases.push(resolve);
        });
      },
    });
    await started(state);

    state.child.stdout.write(line({ n: 1 }));
    await settle();
    state.child.stdout.write(line({ n: 2 }));
    await settle();

    expect(seen).toEqual([{ n: 1 }]);
    expect(state.child.stdout.isPaused()).toBe(true);

    releases[0]?.();
    await settle();

    expect(seen).toEqual([{ n: 1 }, { n: 2 }]);
    releases[1]?.();
    await settle();
    expect(state.child.stdout.isPaused()).toBe(false);
    state.child.ends(0);
    await settle();
    releases[2]?.();
    await settle();
  });

  it("hands over one frame at a time, even when a chunk holds several", async () => {
    const releases: (() => void)[] = [];
    const seen: unknown[] = [];
    const state = setup({
      onFrame: (event) => {
        seen.push(event.type === "message" ? event.value : event.type);
        // The second frame is handled synchronously, the others asynchronously.
        if (seen.length === 2) {
          return undefined;
        }
        return new Promise<void>((resolve) => {
          releases.push(resolve);
        });
      },
    });
    await started(state);

    state.child.stdout.write(`${line({ n: 1 })}${line({ n: 2 })}${line({ n: 3 })}`);
    await settle();
    state.child.stdout.write(line({ n: 4 }));
    await settle();
    expect(seen).toEqual([{ n: 1 }]);
    expect(state.child.stdout.isPaused()).toBe(true);

    releases[0]?.();
    await settle();
    expect(seen).toEqual([{ n: 1 }, { n: 2 }, { n: 3 }]);
    expect(state.child.stdout.isPaused()).toBe(true);

    releases[1]?.();
    await settle();
    expect(seen).toEqual([{ n: 1 }, { n: 2 }, { n: 3 }, { n: 4 }]);

    releases[2]?.();
    state.child.ends(0);
    await settle();
    releases[3]?.();
    await settle();
  });

  it("never has two frame handlers pending at once, for thousands of lines in one chunk", async () => {
    let pending = 0;
    let mostPending = 0;
    let handled = 0;
    const state = setup({
      onFrame: async () => {
        pending += 1;
        mostPending = Math.max(mostPending, pending);
        await Promise.resolve();
        pending -= 1;
        handled += 1;
      },
    });
    const upstream = await started(state);

    state.child.stdout.write(line({ n: 0 }).repeat(5000));
    state.child.ends(0);
    await upstream.exited;

    expect(handled).toBe(5001);
    expect(mostPending).toBe(1);
  });

  it("keeps the order when output still arrives while a frame is being handled", async () => {
    let release: () => void = () => undefined;
    const seen: unknown[] = [];
    const state = setup({
      onFrame: (event) => {
        seen.push(event.type === "message" ? event.value : event.type);
        return seen.length === 1
          ? new Promise<void>((resolve) => {
              release = resolve;
            })
          : undefined;
      },
    });
    await started(state);
    state.child.stdout.write(line({ n: 1 }));
    await settle();

    // A chunk the stream had already read before it was paused.
    state.child.stdout.emit("data", Buffer.from(line({ n: 2 })));
    expect(seen).toEqual([{ n: 1 }]);

    release();
    await settle();
    expect(seen).toEqual([{ n: 1 }, { n: 2 }]);
    state.child.ends(0);
    await settle();
  });

  it("holds no frames once they have been handled", async () => {
    const state = setup();
    const upstream = await started(state);

    for (let round = 0; round < 3; round += 1) {
      state.child.stdout.write(line({ round }).repeat(100));
      await settle();
    }

    expect(messages(state.frames)).toHaveLength(300);
    state.child.ends(0);
    await upstream.exited;
    expect(state.frames.at(-1)).toEqual({ type: "end", discardedBytes: 0 });
  });

  it("reports the exit only after pending frames have been handled", async () => {
    let release: () => void = () => undefined;
    const state = setup({
      onFrame: (event) => {
        state.frames.push(event);
        return event.type === "message"
          ? new Promise<void>((resolve) => {
              release = resolve;
            })
          : undefined;
      },
    });
    const upstream = await started(state);
    let exited = false;
    void upstream.exited.then(() => {
      exited = true;
    });

    state.child.stdout.write(line({ last: true }));
    await settle();
    state.child.ends(0, null, true);
    state.child.emit("close", 0, null);
    await settle();
    expect(exited).toBe(false);

    // Not a held pipe: the consumer is still busy, however long that takes.
    vi.advanceTimersByTime(GRACE_MS * 3);
    await settle();
    expect(exited).toBe(false);
    expect(state.child.stdout.destroyed).toBe(false);

    release();
    await settle();
    expect(exited).toBe(true);
    expect(state.frames.map((frame) => frame.type)).toEqual(["message", "end"]);
  });

  it("says that the process has ended before its remaining output has been delivered", async () => {
    let release: () => void = () => undefined;
    const state = setup({
      onFrame: (event) => {
        state.frames.push(event);
        return event.type === "message"
          ? new Promise<void>((resolve) => {
              release = resolve;
            })
          : undefined;
      },
    });
    const upstream = await started(state);
    const order: string[] = [];
    void upstream.processEnded.then(() => order.push("processEnded"));
    void upstream.exited.then(() => order.push("exited"));

    state.child.stdout.write(line({ last: true }));
    await settle();
    expect(order).toEqual([]);

    state.child.ends(0);
    await settle();
    // The consumer still holds a frame: the process is known to be gone, its exit is not reported yet.
    expect(order).toEqual(["processEnded"]);

    release();
    await settle();
    expect(order).toEqual(["processEnded", "exited"]);
  });

  it("waits for the handler of the final end event too", async () => {
    let release: () => void = () => undefined;
    const state = setup({
      onFrame: (event) => {
        state.frames.push(event);
        return new Promise<void>((resolve) => {
          release = resolve;
        });
      },
    });
    const upstream = await started(state);
    let exited = false;
    void upstream.exited.then(() => {
      exited = true;
    });

    state.child.ends(0);
    await settle();
    expect(state.frames).toEqual([{ type: "end", discardedBytes: 0 }]);
    expect(exited).toBe(false);

    release();
    await settle();
    expect(exited).toBe(true);
  });
});

describe("Upstream: a failing consumer", () => {
  it("kills the upstream when onFrame throws, and reports why", async () => {
    const state = setup({
      onFrame: () => {
        throw new Error("bug in the consumer");
      },
    });
    const upstream = await started(state);

    state.child.stdout.write(`${line({ n: 1 })}${line({ n: 2 })}`);
    await settle();
    expect(state.child.signals).toEqual(["SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    const exit = await upstream.exited;

    expect(exit.failure?.message).toBe("bug in the consumer");
    expect(exit).toMatchObject({ code: null, signal: "SIGKILL", stopRequested: false });
  });

  it("kills the upstream when onFrame rejects, and delivers nothing more", async () => {
    const seen: string[] = [];
    const state = setup({
      onFrame: (event) => {
        seen.push(event.type);
        return Promise.reject(new Error("write failed"));
      },
    });
    const upstream = await started(state);

    state.child.stdout.write(line({ n: 1 }));
    await settle();
    state.child.stdout.write(line({ n: 2 }));
    await settle();
    expect(state.child.signals).toEqual(["SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    const exit = await upstream.exited;

    expect(seen).toEqual(["message"]);
    expect(exit.failure?.message).toBe("write failed");
  });

  it("keeps the first failure and replaces a thrown value that is not an error", async () => {
    let calls = 0;
    const state = setup({
      onFrame: () => {
        calls += 1;
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- anything can be thrown
        throw "a string";
      },
    });
    const upstream = await started(state);

    state.child.stdout.write(`${line({ n: 1 })}${line({ n: 2 })}`);
    await settle();
    state.child.ends(null, "SIGKILL");
    const exit = await upstream.exited;

    expect(calls).toBe(1);
    expect(exit.failure).toBeInstanceOf(Error);
    expect(exit.failure?.message).toBe("onFrame failed with a value that is not an Error");
  });

  it("reports a failure of the final end handler", async () => {
    const state = setup({
      onFrame: (event) =>
        event.type === "end" ? Promise.reject(new Error("end failed")) : undefined,
    });
    const upstream = await started(state);

    state.child.ends(0);
    const exit = await upstream.exited;

    expect(exit.failure?.message).toBe("end failed");
    expect(state.child.signals).toEqual([]);
  });
});

describe("Upstream: stderr", () => {
  it("relays stderr to the sink line by line, prefixed, and never as frames", async () => {
    const state = setup();
    const upstream = await started(state);

    state.child.stderr.write("warming up\nready");
    await settle();
    expect(state.sink.lines).toEqual(["[upstream] warming up\n"]);

    state.child.ends(0);
    await upstream.exited;

    expect(state.sink.lines).toEqual(["[upstream] warming up\n", "[upstream] ready\n"]);
    expect(state.frames).toEqual([{ type: "end", discardedBytes: 0 }]);
  });

  it("stops reading stderr while the sink is full and resumes on drain", async () => {
    const state = setup();
    await started(state);
    state.sink.ready = false;

    state.child.stderr.write("one\ntwo\n");
    await settle();
    state.child.stderr.write("three\n");
    await settle();

    expect(state.sink.lines).toEqual(["[upstream] one\n", "[upstream] two\n"]);
    expect(state.sink.listenerCount("drain")).toBe(1);
    expect(state.child.stderr.isPaused()).toBe(true);

    state.sink.ready = true;
    state.sink.emit("drain");
    await settle();

    expect(state.sink.lines).toEqual([
      "[upstream] one\n",
      "[upstream] two\n",
      "[upstream] three\n",
    ]);
    expect(state.sink.listenerCount("drain")).toBe(0);
    state.child.ends(0);
    await settle();
  });

  it.each(["close", "error"] as const)(
    "stops waiting for drain when the sink reports %s, and keeps the upstream's stderr flowing",
    async (event) => {
      const state = setup();
      const upstream = await started(state);
      state.sink.ready = false;
      state.child.stderr.write("one\n");
      await settle();
      expect(state.child.stderr.isPaused()).toBe(true);

      state.sink.emit(event);
      await settle();

      // The upstream can keep writing: its stderr is read and dropped instead of filling the pipe.
      expect(state.child.stderr.isPaused()).toBe(false);
      for (const name of ["drain", "close", "error"]) {
        expect(state.sink.listenerCount(name)).toBe(0);
      }
      state.sink.ready = true;
      state.child.stderr.write("two\n");
      state.child.stdout.write(line({ still: "working" }));
      state.child.ends(0);
      const exit = await upstream.exited;

      expect(state.sink.lines).toEqual(["[upstream] one\n"]);
      expect(messages(state.frames)).toEqual([{ still: "working" }]);
      expect(exit.failure).toBeUndefined();
    },
  );

  it("stops listening for the sink closing once it has drained", async () => {
    const state = setup();
    await started(state);
    state.sink.ready = false;
    state.child.stderr.write("one\n");
    await settle();
    expect(state.sink.listenerCount("close")).toBe(1);
    expect(state.sink.listenerCount("error")).toBe(1);

    state.sink.ready = true;
    state.sink.emit("drain");
    await settle();

    for (const name of ["drain", "close", "error"]) {
      expect(state.sink.listenerCount(name)).toBe(0);
    }
    state.child.ends(0);
    await settle();
  });

  it("gives up relaying when the sink throws, without disturbing the protocol stream", async () => {
    const state = setup();
    const upstream = await started(state);
    state.sink.broken = true;

    state.child.stderr.write("lost\n");
    state.child.stdout.write(line({ still: "working" }));
    await settle();
    state.sink.broken = false;
    state.child.stderr.write("also not relayed\n");
    state.child.ends(0);
    const exit = await upstream.exited;

    expect(state.sink.lines).toEqual([]);
    expect(messages(state.frames)).toEqual([{ still: "working" }]);
    expect(exit.failure).toBeUndefined();
  });
});

describe("Upstream: input", () => {
  it("writes messages and raw lines to the upstream's stdin, one per line, in order", async () => {
    const state = setup();
    const upstream = await started(state);

    await upstream.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    await upstream.sendRaw(Buffer.from('{"jsonrpc":"2.0",  "id":2,"method":"x"}'));
    await settle();

    expect(state.child.received).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n{"jsonrpc":"2.0",  "id":2,"method":"x"}\n',
    );
    state.child.ends(0);
    await settle();
  });

  it("refuses a send once too many are waiting for the upstream to read", async () => {
    const state = setup({ maxPendingWrites: 3 });
    const upstream = await started(state);
    // The upstream stops reading: its stdin fills up and writes start to wait.
    state.child.stdin.pause();
    const big = { pad: "x".repeat(state.child.stdin.writableHighWaterMark) };

    const waiting = [upstream.send(big), upstream.send(big), upstream.send(big)];
    const refused = upstream.send({ one: "too many" });
    const refusedRaw = upstream.sendRaw(Buffer.from("{}"));

    await expect(refused).rejects.toMatchObject({ name: "WriteQueueFullError", maxPending: 3 });
    await expect(refusedRaw).rejects.toMatchObject({ name: "WriteQueueFullError" });

    // Once the upstream reads again, the waiting sends complete and new ones are accepted.
    state.child.stdin.resume();
    await Promise.all(waiting);
    await upstream.send({ accepted: true });
    await settle();
    expect(state.child.received.endsWith('{"accepted":true}\n')).toBe(true);
    expect(state.child.received).not.toContain("too many");
    state.child.ends(0);
    await settle();
  });

  it("refuses a raw line that would not end in a bare line feed", async () => {
    const state = setup();
    const upstream = await started(state);

    await expect(upstream.sendRaw(Buffer.from('{"a":1}\r'))).rejects.toThrow(
      "a raw line must not end with a carriage return",
    );
    await expect(upstream.sendRaw(Buffer.from('{"a":1}\n{"b":2}'))).rejects.toThrow(
      "a raw line must not contain a line feed",
    );
    await upstream.sendRaw(Buffer.from('{"ok":true}'));
    await settle();

    expect(state.child.received).toBe('{"ok":true}\n');
    state.child.ends(0);
    await settle();
  });

  it("rejects sends once a stop has been requested", async () => {
    const state = setup();
    const upstream = await started(state);

    const stopping = upstream.stop();

    await expect(upstream.send({ late: true })).rejects.toBeInstanceOf(UpstreamClosedError);
    await expect(upstream.sendRaw(Buffer.from("{}"))).rejects.toBeInstanceOf(UpstreamClosedError);
    state.child.ends(0);
    await stopping;
    expect(state.child.received).toBe("");
  });

  it("rejects sends once the process has ended, even before its pipes close", async () => {
    const state = setup();
    const upstream = await started(state);

    state.child.ends(1, null, true);

    await expect(upstream.send({ late: true })).rejects.toMatchObject({
      name: "UpstreamClosedError",
      message: "the upstream is not accepting input",
    });
    state.child.closes();
    await upstream.exited;
  });

  it("rejects sends once the upstream's stdin is gone", async () => {
    const state = setup();
    const upstream = await started(state);

    state.child.stdin.destroy();

    await expect(upstream.send({ late: true })).rejects.toBeInstanceOf(UpstreamClosedError);
    state.child.ends(0);
    await settle();
  });

  it("survives errors on the upstream's pipes and on the process object", async () => {
    const state = setup();
    const upstream = await started(state);

    state.child.stdin.destroy(Object.assign(new Error("write EPIPE"), { code: "EPIPE" }));
    state.child.stdout.emit("error", new Error("read failed"));
    state.child.stderr.emit("error", new Error("read failed"));
    state.child.emit("error", new Error("kill failed"));
    await settle();

    state.child.ends(1);
    await expect(upstream.exited).resolves.toMatchObject({ code: 1, failure: undefined });
  });
});

describe("Upstream: stopping", () => {
  it("closes stdin first and sends no signal when the process ends within the grace period", async () => {
    const state = setup();
    const upstream = await started(state);

    const stopping = upstream.stop();
    await settle();
    expect(state.child.stdin.writableEnded).toBe(true);

    vi.advanceTimersByTime(GRACE_MS - 1);
    state.child.ends(0);
    const exit = await stopping;

    expect(state.child.signals).toEqual([]);
    expect(exit).toEqual({
      code: 0,
      signal: null,
      stopRequested: true,
      escalation: "none",
      producedOutput: false,
      failure: undefined,
      abandoned: false,
    });
  });

  it("sends SIGTERM after the grace period", async () => {
    const state = setup();
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);
    expect(state.child.signals).toEqual(["SIGTERM"]);

    vi.advanceTimersByTime(GRACE_MS - 1);
    state.child.ends(null, "SIGTERM");
    const exit = await stopping;

    expect(state.child.signals).toEqual(["SIGTERM"]);
    expect(exit).toMatchObject({ signal: "SIGTERM", stopRequested: true, escalation: "SIGTERM" });
  });

  it("sends SIGKILL after a second grace period", async () => {
    const state = setup();
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);
    vi.advanceTimersByTime(GRACE_MS);
    expect(state.child.signals).toEqual(["SIGTERM", "SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    const exit = await stopping;

    expect(exit).toMatchObject({ signal: "SIGKILL", stopRequested: true, escalation: "SIGKILL" });
  });

  it("goes through the stages at once with a grace period of zero", async () => {
    const state = setup({ shutdownGraceMs: 0 });
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(1);
    vi.advanceTimersByTime(1);
    expect(state.child.signals).toEqual(["SIGTERM", "SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    await stopping;
  });

  it("does nothing new when stop is called again", async () => {
    const state = setup();
    const upstream = await started(state);

    const first = upstream.stop();
    const second = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);
    void upstream.stop();

    expect(second).toBe(first);
    expect(state.child.signals).toEqual(["SIGTERM"]);
    state.child.ends(null, "SIGTERM");
    await first;
  });

  it("only reports the exit when stop is called after the process has ended", async () => {
    const state = setup();
    const upstream = await started(state);
    state.child.ends(7);
    await upstream.exited;

    const exit = await upstream.stop();

    expect(exit).toMatchObject({ code: 7, stopRequested: false, escalation: "none" });
    expect(state.child.signals).toEqual([]);
  });

  it("kills at once on kill(), and not at all once the process has ended", async () => {
    const state = setup();
    const upstream = await started(state);

    upstream.kill();
    expect(state.child.signals).toEqual(["SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    await upstream.exited;
    upstream.kill();
    expect(state.child.signals).toEqual(["SIGKILL"]);
  });
});

describe("Upstream: a process that cannot be killed", () => {
  it("gives up one grace period after the SIGKILL of stop() and reports it as abandoned", async () => {
    const state = setup();
    const upstream = await started(state);
    let exit: UpstreamExit | undefined;
    void upstream.stop().then((value) => {
      exit = value;
    });
    vi.advanceTimersByTime(2 * GRACE_MS);
    expect(state.child.signals).toEqual(["SIGTERM", "SIGKILL"]);

    vi.advanceTimersByTime(GRACE_MS - 1);
    await settle();
    expect(exit).toBeUndefined();

    vi.advanceTimersByTime(1);
    await settle();
    expect(exit).toEqual({
      code: null,
      signal: null,
      stopRequested: true,
      escalation: "SIGKILL",
      producedOutput: false,
      failure: undefined,
      abandoned: true,
    });
    expect(exitCodeFor(exit as unknown as UpstreamExit)).toBe(1);
    expect(state.hookRemoved).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("counts a process it gave up on as ended", async () => {
    const state = setup();
    const upstream = await started(state);
    let ended = false;
    void upstream.processEnded.then(() => {
      ended = true;
    });
    void upstream.stop();
    vi.advanceTimersByTime(3 * GRACE_MS - 1);
    await settle();
    expect(ended).toBe(false);

    vi.advanceTimersByTime(1);
    await settle();
    expect(ended).toBe(true);
    expect((await upstream.exited).abandoned).toBe(true);
  });

  it("lets go of the pipes of an abandoned process", async () => {
    const state = setup();
    const upstream = await started(state);

    upstream.kill();
    vi.advanceTimersByTime(GRACE_MS);
    await upstream.exited;

    expect(state.child.stdin.destroyed).toBe(true);
    expect(state.child.stdout.destroyed).toBe(true);
    expect(state.child.stderr.destroyed).toBe(true);
    await expect(upstream.sendRaw(new TextEncoder().encode("{}"))).rejects.toBeInstanceOf(
      UpstreamClosedError,
    );
  });

  it("does not report a process that ends in time as abandoned", async () => {
    const state = setup();
    const upstream = await started(state);

    upstream.kill();
    vi.advanceTimersByTime(GRACE_MS - 1);
    state.child.ends(null, "SIGKILL");
    const exit = await upstream.exited;

    expect(exit).toMatchObject({ signal: "SIGKILL", abandoned: false });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("never waits less than the minimum for the process to be reported as ended", async () => {
    const state = setup({ shutdownGraceMs: 0 });
    const upstream = await started(state);
    let ended = false;
    void upstream.exited.then(() => {
      ended = true;
    });

    upstream.kill();
    vi.advanceTimersByTime(MIN_KILL_WAIT_MS - 1);
    await settle();
    expect(ended).toBe(false);

    vi.advanceTimersByTime(1);
    expect(await upstream.exited).toMatchObject({ abandoned: true, stopRequested: false });
  });

  it("counts the wait from the first SIGKILL, however many follow", async () => {
    const state = setup();
    const upstream = await started(state);

    upstream.kill();
    vi.advanceTimersByTime(GRACE_MS - 1);
    upstream.kill();
    void upstream.stop();
    vi.advanceTimersByTime(1);

    expect(await upstream.exited).toMatchObject({ abandoned: true });
    expect(state.child.signals).toEqual(["SIGKILL", "SIGKILL"]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("keeps its report and cleans up the group when the process ends after all", async () => {
    const groupSignals: [number, NodeJS.Signals][] = [];
    const state = setup({
      processGroup: true,
      // Signalling the group fails, as it does for a process that is not ours to signal.
      signalGroup: (processGroupId, signal) => {
        groupSignals.push([processGroupId, signal]);
        return false;
      },
    });
    const upstream = await started(state);

    upstream.kill();
    vi.advanceTimersByTime(GRACE_MS);
    const exit = await upstream.exited;
    groupSignals.length = 0;
    state.child.ends(0);
    await settle();

    expect(exit).toMatchObject({ code: null, signal: null, abandoned: true });
    expect(await upstream.exited).toBe(exit);
    expect(groupSignals).toEqual([[4242, "SIGKILL"]]);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("Upstream: process group", () => {
  interface GroupSetup extends Setup {
    readonly groupSignals: [number, NodeJS.Signals][];
    /** Whether the group still has members, which is what makes signalling it succeed. */
    groupAlive: boolean;
  }

  function groupSetup(overrides: Partial<UpstreamOptions> = {}): GroupSetup {
    const groupSignals: [number, NodeJS.Signals][] = [];
    const state: GroupSetup = Object.assign(
      setup({
        processGroup: true,
        signalGroup: (processGroupId, signal) => {
          groupSignals.push([processGroupId, signal]);
          return state.groupAlive;
        },
        ...overrides,
      }),
      { groupSignals, groupAlive: true },
    );
    return state;
  }

  it("starts the upstream detached, as the leader of a group of its own", async () => {
    const state = groupSetup();

    await started(state);

    expect(state.spawn.mock.calls[0]?.[2].detached).toBe(true);
    state.child.ends(0);
    await settle();
  });

  it("uses a process group by default wherever the platform has them", async () => {
    const state = groupSetup();
    const options: UpstreamOptions = { ...state.options };
    delete (options as { processGroup?: unknown }).processGroup;

    const starting = startUpstream(options);
    state.child.started();
    await starting;

    expect(state.spawn.mock.calls[0]?.[2].detached).toBe(process.platform !== "win32");
    state.child.ends(0);
    await settle();
  });

  it("sends each stage of a stop to the whole group, not to the upstream alone", async () => {
    const state = groupSetup();
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);
    vi.advanceTimersByTime(GRACE_MS);

    expect(state.groupSignals).toEqual([
      [4242, "SIGTERM"],
      [4242, "SIGKILL"],
    ]);
    expect(state.child.signals).toEqual([]);
    state.child.ends(null, "SIGKILL");
    await stopping;
  });

  it("kills the whole group on kill(), when the gateway exits and when the consumer fails", async () => {
    const byKill = groupSetup();
    const first = await started(byKill);
    first.kill();

    const byHook = groupSetup();
    await started(byHook);
    byHook.hook?.();

    const byFailure = groupSetup({
      onFrame: () => {
        throw new Error("consumer bug");
      },
    });
    await started(byFailure);
    byFailure.child.stdout.write(line({ n: 1 }));
    await settle();

    for (const state of [byKill, byHook, byFailure]) {
      expect(state.groupSignals).toEqual([[4242, "SIGKILL"]]);
      expect(state.child.signals).toEqual([]);
      state.child.ends(null, "SIGKILL");
    }
    await settle();
  });

  it("kills what is left of the group as soon as the upstream itself has ended", async () => {
    const state = groupSetup();
    const upstream = await started(state);

    state.child.ends(0, null, true);

    // Sent on exit, before the pipes close: leftovers are what would keep them open.
    expect(state.groupSignals).toEqual([[4242, "SIGKILL"]]);
    expect(state.child.signals).toEqual([]);
    state.child.closes();
    await upstream.exited;
    upstream.kill();
    expect(state.groupSignals).toHaveLength(1);
  });

  it("falls back to signalling the upstream alone when its group cannot be signalled", async () => {
    const state = groupSetup();
    state.groupAlive = false;
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);

    expect(state.groupSignals).toEqual([[4242, "SIGTERM"]]);
    expect(state.child.signals).toEqual(["SIGTERM"]);
    state.child.ends(null, "SIGTERM");
    await stopping;
  });

  it("signals the upstream alone when it has no pid", async () => {
    const state = groupSetup();
    state.child.pid = undefined;
    const upstream = await started(state);

    upstream.kill();
    state.child.ends(null, "SIGKILL");
    await upstream.exited;

    expect(state.groupSignals).toEqual([]);
    expect(state.child.signals).toEqual(["SIGKILL"]);
  });

  it("never signals a group when the upstream does not have one", async () => {
    const state = groupSetup({ processGroup: false });
    const upstream = await started(state);

    const stopping = upstream.stop();
    vi.advanceTimersByTime(GRACE_MS);
    state.child.ends(null, "SIGTERM");
    await stopping;

    expect(state.groupSignals).toEqual([]);
    expect(state.child.signals).toEqual(["SIGTERM"]);
  });

  it("kills the group of a process that starts only after the start timeout", async () => {
    const state = groupSetup({ startTimeoutMs: 500 });
    state.child.pid = undefined;
    const starting = startUpstream(state.options);
    vi.advanceTimersByTime(500);
    await expect(starting).rejects.toBeInstanceOf(UpstreamStartError);
    // Not started yet: there is no group to signal.
    expect(state.groupSignals).toEqual([]);
    expect(state.child.signals).toEqual(["SIGKILL"]);

    state.child.pid = 4242;
    state.child.started();

    expect(state.groupSignals).toEqual([[4242, "SIGKILL"]]);
  });
});

describe("Upstream: ending", () => {
  it("records whether the upstream ever wrote to stdout", async () => {
    const silent = setup();
    const silentUpstream = await started(silent);
    silent.child.stderr.write("fatal: cannot open database\n");
    silent.child.ends(1);

    const talkative = setup();
    const talkativeUpstream = await started(talkative);
    talkative.child.stdout.write(line({ hello: true }));
    await settle();
    talkative.child.ends(1);

    expect(await silentUpstream.exited).toMatchObject({ code: 1, producedOutput: false });
    expect(await talkativeUpstream.exited).toMatchObject({ code: 1, producedOutput: true });
  });

  it("stops waiting for pipes that stay open after the process has ended", async () => {
    const state = setup();
    const upstream = await started(state);
    let exited = false;
    void upstream.exited.then(() => {
      exited = true;
    });

    state.child.stdout.write(line({ before: "exit" }));
    await settle();
    state.child.ends(0, null, true);
    await settle();
    expect(exited).toBe(false);

    vi.advanceTimersByTime(GRACE_MS);
    const exit = await upstream.exited;

    expect(exit).toMatchObject({ code: 0, producedOutput: true });
    expect(state.child.stdout.destroyed).toBe(true);
    expect(state.child.stderr.destroyed).toBe(true);
    expect(state.frames.at(-1)).toEqual({ type: "end", discardedBytes: 0 });

    // A close event that arrives after all changes nothing.
    state.child.emit("close", 0, null);
    await settle();
    expect(state.frames.filter((frame) => frame.type === "end")).toHaveLength(1);
  });

  it("kills the upstream when the gateway process exits, and removes the hook when it ends first", async () => {
    const state = setup();
    const upstream = await started(state);
    expect(state.hookRemoved).toBe(false);

    state.hook?.();
    expect(state.child.signals).toEqual(["SIGKILL"]);

    state.child.ends(null, "SIGKILL");
    await upstream.exited;
    expect(state.hookRemoved).toBe(true);
  });

  it("uses the exit event of the process by default and cleans up after itself", async () => {
    const before = process.listenerCount("exit");
    const state = setup();
    const options: UpstreamOptions = { ...state.options };
    delete (options as { onProcessExit?: unknown }).onProcessExit;

    const starting = startUpstream(options);
    state.child.started();
    const upstream = await starting;
    expect(process.listenerCount("exit")).toBe(before + 1);

    state.child.ends(0);
    await upstream.exited;
    expect(process.listenerCount("exit")).toBe(before);
  });
});

describe("exit helpers", () => {
  it("maps the upstream's exit to the gateway's exit code", () => {
    expect(exitCodeFor({ code: 0 })).toBe(0);
    expect(exitCodeFor({ code: 42 })).toBe(42);
    expect(exitCodeFor({ code: null })).toBe(1);
  });

  it("calls it a failure to start only when the upstream ended by itself without any output", () => {
    expect(failedToStart({ stopRequested: false, producedOutput: false })).toBe(true);
    expect(failedToStart({ stopRequested: false, producedOutput: true })).toBe(false);
    expect(failedToStart({ stopRequested: true, producedOutput: false })).toBe(false);
    expect(failedToStart({ stopRequested: true, producedOutput: true })).toBe(false);
  });
});
