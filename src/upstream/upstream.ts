import { spawn as nodeSpawn } from "node:child_process";
import type { ChildProcessWithoutNullStreams } from "node:child_process";

import { FrameReader, FrameWriter } from "../framing/index.js";
import type { FrameEvent } from "../framing/index.js";
import { StderrRelay } from "./stderr.js";

/** Where the upstream's stderr lines are written. `process.stderr` satisfies it. */
export interface StderrSink {
  /** Returns `false` when the caller should wait for `drain` before writing more. */
  write(text: string): boolean;
  once(event: "drain", listener: () => void): unknown;
}

/** Starts a process. `child_process.spawn` satisfies it; tests may supply their own. */
export type SpawnFunction = (
  command: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly env: Record<string, string>;
    readonly shell: false;
    readonly stdio: ["pipe", "pipe", "pipe"];
    readonly windowsHide: true;
  },
) => ChildProcessWithoutNullStreams;

export interface UpstreamOptions {
  /** Program to run. It is executed directly, never through a shell. */
  readonly command: string;
  /** Arguments, passed to the program as given: one array element is one argument. */
  readonly args: readonly string[];
  /** The complete environment of the process. See `buildUpstreamEnv`. */
  readonly env: Readonly<Record<string, string>>;
  /** Working directory. Default: the gateway's. */
  readonly cwd?: string;
  /** How long the operating system may take to start the program. */
  readonly startTimeoutMs: number;
  /** How long to wait after each step of a shutdown before taking the next one. */
  readonly shutdownGraceMs: number;
  /** Longest line accepted from the upstream's stdout. Longer ones are dropped unbuffered. */
  readonly maxMessageBytes: number;
  /**
   * Called for everything read from the upstream's stdout, in order. While a
   * returned promise is pending no further output is read from the upstream,
   * which is how a slow consumer applies backpressure to it. A handler that
   * throws or rejects gets the upstream killed: it must never be left running
   * unsupervised.
   */
  readonly onFrame: (event: FrameEvent) => void | Promise<void>;
  /** Receives the upstream's stderr, line by line, each line prefixed. */
  readonly stderr: StderrSink;
  /** Replaces `child_process.spawn`. For tests. */
  readonly spawn?: SpawnFunction;
  /**
   * Registers a hook to run when the gateway process exits and returns a
   * function that removes it. Default: the `exit` event of `process`.
   */
  readonly onProcessExit?: (hook: () => void) => () => void;
}

/** How the upstream process ended. */
export interface UpstreamExit {
  /** Exit code, or `null` when a signal ended it. */
  readonly code: number | null;
  /** The signal that ended it, or `null` when it exited by itself. */
  readonly signal: NodeJS.Signals | null;
  /** Whether `stop()` had been called by then. */
  readonly stopRequested: boolean;
  /** The strongest signal `stop()` had to send. `none`: closing its stdin was enough. */
  readonly escalation: "none" | "SIGTERM" | "SIGKILL";
  /** Whether it ever wrote anything to stdout. */
  readonly producedOutput: boolean;
  /** What `onFrame` threw or rejected with, when that is why the upstream was killed. */
  readonly failure: Error | undefined;
}

/** The upstream process could not be started. */
export class UpstreamStartError extends Error {
  /** The operating system's error code, such as `ENOENT`, when there is one. */
  readonly code: string | undefined;

  constructor(message: string, code?: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "UpstreamStartError";
    this.code = code;
  }
}

/** A message could not be sent because the upstream's input is closed. */
export class UpstreamClosedError extends Error {
  constructor() {
    super("the upstream is not accepting input");
    this.name = "UpstreamClosedError";
  }
}

/**
 * The gateway's exit code after the upstream ended by itself: the upstream's
 * own code, or 1 when a signal ended it.
 */
export function exitCodeFor(exit: Pick<UpstreamExit, "code">): number {
  return exit.code ?? 1;
}

/**
 * Whether the upstream ended by itself without ever writing to stdout: it
 * never got as far as speaking the protocol, which is reported as a startup
 * failure rather than as a server that went away.
 */
export function failedToStart(
  exit: Pick<UpstreamExit, "stopRequested" | "producedOutput">,
): boolean {
  return !exit.stopRequested && !exit.producedOutput;
}

function defaultOnProcessExit(hook: () => void): () => void {
  process.once("exit", hook);
  return () => {
    process.removeListener("exit", hook);
  };
}

function asError(value: unknown): Error {
  return value instanceof Error
    ? value
    : new Error("onFrame failed with a value that is not an Error");
}

function errorCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
}

function startError(command: string, error: unknown): UpstreamStartError {
  const code = errorCode(error);
  const message =
    code === "ENOENT"
      ? `upstream command not found, or its working directory does not exist: ${command}`
      : `upstream command could not be started (${code ?? "unknown error"}): ${command}`;
  return new UpstreamStartError(message, code, { cause: error });
}

function requireDuration(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative integer`);
  }
}

function ignore(): void {
  // Stream errors are followed by the process ending, which is what gets reported.
}

/**
 * Starts the upstream MCP server as a child process and supervises it.
 *
 * - The program is executed directly with an argument vector. No shell is
 *   involved, so nothing in the command or its arguments is interpreted.
 * - Its environment is exactly `options.env`.
 * - Resolves once the operating system has started the program. Rejects with
 *   an {@link UpstreamStartError} when it cannot be started or does not start
 *   in time; nothing is left running in that case.
 */
export function startUpstream(options: UpstreamOptions): Promise<Upstream> {
  if (options.command.length === 0) {
    throw new RangeError("command must not be empty");
  }
  requireDuration(options.startTimeoutMs, "startTimeoutMs");
  requireDuration(options.shutdownGraceMs, "shutdownGraceMs");
  // Built before anything is started, so that an invalid limit starts nothing.
  const supervisor = new Upstream(options);

  let child: ChildProcessWithoutNullStreams;
  try {
    child = (options.spawn ?? nodeSpawn)(options.command, [...options.args], {
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
      env: { ...options.env },
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
  } catch (error) {
    return Promise.reject(startError(options.command, error));
  }

  return new Promise<Upstream>((resolve, reject) => {
    const settle = (): void => {
      clearTimeout(timer);
      child.removeListener("spawn", onSpawn);
      child.removeListener("error", onError);
    };
    const onSpawn = (): void => {
      settle();
      supervisor.attach(child);
      resolve(supervisor);
    };
    const onError = (error: Error): void => {
      settle();
      child.on("error", ignore);
      reject(startError(options.command, error));
    };
    const timer = setTimeout(() => {
      settle();
      child.on("error", ignore);
      // Should it start after all, it must not outlive this decision.
      child.once("spawn", () => child.kill("SIGKILL"));
      child.kill("SIGKILL");
      reject(
        new UpstreamStartError(
          `upstream command did not start within ${String(options.startTimeoutMs)} ms: ${options.command}`,
        ),
      );
    }, options.startTimeoutMs);
    child.once("spawn", onSpawn);
    child.once("error", onError);
  });
}

/**
 * A running upstream MCP server.
 *
 * - Everything it writes to stdout is split into lines by a bounded reader
 *   and handed to `onFrame`; nothing it writes to stderr can get there.
 * - Its stderr is relayed line by line, prefixed, to the given sink.
 * - {@link Upstream.stop} ends it in stages, and it cannot outlive the
 *   gateway: when the gateway process exits for any reason while the upstream
 *   is still running, the upstream is killed.
 * - {@link Upstream.exited} settles once the process has ended and all of its
 *   output has been delivered. It never rejects.
 *
 * Created by {@link startUpstream}.
 */
export class Upstream {
  /** Resolves when the process has ended and its output has been delivered. Never rejects. */
  readonly exited: Promise<UpstreamExit>;

  readonly #options: UpstreamOptions;
  readonly #reader: FrameReader;
  readonly #relay: StderrRelay;
  #resolveExited: (exit: UpstreamExit) => void = ignore;

  #child: ChildProcessWithoutNullStreams | undefined;
  #writer: FrameWriter | undefined;
  #removeExitHook: () => void = ignore;

  /** Promises returned by `onFrame` for the chunk being read. */
  #batch: Promise<void>[] = [];
  /** Chunks whose `onFrame` promises are still pending. */
  #busy = 0;
  #producedOutput = false;
  #failure: Error | undefined;

  #stderrOpen = true;
  #stderrWaiting = false;

  #stopRequested = false;
  #escalation: UpstreamExit["escalation"] = "none";
  #stopTimer: NodeJS.Timeout | undefined;

  #status: { code: number | null; signal: NodeJS.Signals | null } | undefined;
  #closeTimer: NodeJS.Timeout | undefined;
  #closed = false;
  #finalized = false;

  /** @internal Use {@link startUpstream}. */
  constructor(options: UpstreamOptions) {
    this.#options = options;
    this.#reader = new FrameReader({
      maxMessageBytes: options.maxMessageBytes,
      onEvent: (event) => {
        this.#dispatch(event);
      },
    });
    this.#relay = new StderrRelay((line) => {
      this.#writeStderr(line);
    });
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
  }

  /** @internal Takes over a process that has just been started. */
  attach(child: ChildProcessWithoutNullStreams): void {
    this.#child = child;
    this.#writer = new FrameWriter(child.stdin);
    this.#removeExitHook = (this.#options.onProcessExit ?? defaultOnProcessExit)(() => {
      this.kill();
    });

    child.on("error", ignore);
    child.stdin.on("error", ignore);
    child.stdout.on("error", ignore);
    child.stderr.on("error", ignore);

    child.stdout.on("data", (chunk: Uint8Array) => {
      this.#producedOutput = true;
      this.#reader.push(chunk);
      this.#awaitBatch(() => {
        child.stdout.resume();
      });
      if (this.#busy > 0) {
        child.stdout.pause();
      }
    });
    child.stderr.on("data", (chunk: Uint8Array) => {
      this.#relay.push(chunk);
    });

    child.once("exit", (code, signal) => {
      this.#status = { code, signal };
      clearTimeout(this.#stopTimer);
      // The pipes normally close right away. They stay open when a process
      // the upstream started still holds them; that must not hold the gateway.
      this.#armCloseTimer();
    });
    child.once("close", () => {
      this.#closed = true;
      this.#finalize();
    });
  }

  /** Process id of the upstream. */
  get pid(): number | undefined {
    return this.#child?.pid;
  }

  /** Serializes `message` and writes it to the upstream's stdin as one line. */
  send(message: unknown): Promise<void> {
    const writer = this.#openWriter();
    return writer === undefined ? Promise.reject(new UpstreamClosedError()) : writer.write(message);
  }

  /** Writes an already serialized line to the upstream's stdin, byte for byte. */
  sendRaw(line: Uint8Array): Promise<void> {
    const writer = this.#openWriter();
    return writer === undefined ? Promise.reject(new UpstreamClosedError()) : writer.writeRaw(line);
  }

  /**
   * Ends the upstream in stages: closes its stdin, then after the grace
   * period sends `SIGTERM`, then after another grace period `SIGKILL`.
   * Resolves like {@link Upstream.exited}. Calling it again changes nothing.
   */
  stop(): Promise<UpstreamExit> {
    const child = this.#child;
    if (!this.#stopRequested && child !== undefined) {
      this.#stopRequested = true;
      if (this.#status === undefined) {
        const grace = this.#options.shutdownGraceMs;
        child.stdin.end();
        this.#stopTimer = setTimeout(() => {
          this.#escalation = "SIGTERM";
          child.kill("SIGTERM");
          this.#stopTimer = setTimeout(() => {
            this.#escalation = "SIGKILL";
            child.kill("SIGKILL");
          }, grace);
        }, grace);
      }
    }
    return this.exited;
  }

  /** Kills the upstream at once, without stages. Does nothing when it has already ended. */
  kill(): void {
    if (this.#status === undefined) {
      this.#child?.kill("SIGKILL");
    }
  }

  #openWriter(): FrameWriter | undefined {
    const stdin = this.#child?.stdin;
    const closed =
      stdin === undefined ||
      this.#stopRequested ||
      this.#status !== undefined ||
      stdin.destroyed ||
      stdin.writableEnded;
    return closed ? undefined : this.#writer;
  }

  #dispatch(event: FrameEvent): void {
    if (this.#failure !== undefined) {
      return;
    }
    try {
      const outcome = this.#options.onFrame(event);
      if (outcome instanceof Promise) {
        this.#batch.push(outcome);
      }
    } catch (error) {
      this.#fail(error);
    }
  }

  /** Waits for the promises `onFrame` returned since the last call, then calls `then`. */
  #awaitBatch(then: () => void): void {
    const batch = this.#batch;
    if (batch.length === 0) {
      return;
    }
    this.#batch = [];
    this.#busy += 1;
    void Promise.all(batch)
      .catch((error: unknown) => {
        this.#fail(error);
      })
      .then(() => {
        this.#busy -= 1;
        then();
        this.#finalize();
      });
  }

  #fail(error: unknown): void {
    this.#failure ??= asError(error);
    this.kill();
  }

  #writeStderr(line: string): void {
    if (!this.#stderrOpen) {
      return;
    }
    const sink = this.#options.stderr;
    let ready: boolean;
    try {
      ready = sink.write(line);
    } catch {
      // The gateway's own stderr is gone: there is nowhere left to relay to.
      this.#stderrOpen = false;
      return;
    }
    const stderr = this.#child?.stderr;
    if (!ready && !this.#stderrWaiting && stderr !== undefined) {
      this.#stderrWaiting = true;
      stderr.pause();
      sink.once("drain", () => {
        this.#stderrWaiting = false;
        stderr.resume();
      });
    }
  }

  #armCloseTimer(): void {
    this.#closeTimer = setTimeout(() => {
      if (this.#busy > 0) {
        // Output is still being delivered to a slow consumer: that is not a held pipe.
        this.#armCloseTimer();
        return;
      }
      this.#child?.stdout.destroy();
      this.#child?.stderr.destroy();
      this.#closed = true;
      this.#finalize();
    }, this.#options.shutdownGraceMs);
  }

  /** Reports the end of the process, once it has ended and its output has been delivered. */
  #finalize(): void {
    const status = this.#status;
    if (this.#finalized || !this.#closed || this.#busy > 0 || status === undefined) {
      return;
    }
    this.#finalized = true;
    clearTimeout(this.#closeTimer);
    this.#removeExitHook();
    this.#relay.end();
    this.#reader.end();
    const last = Promise.all(this.#batch).catch((error: unknown) => {
      this.#failure ??= asError(error);
    });
    void last.then(() => {
      this.#resolveExited({
        code: status.code,
        signal: status.signal,
        stopRequested: this.#stopRequested,
        escalation: this.#escalation,
        producedOutput: this.#producedOutput,
        failure: this.#failure,
      });
    });
  }
}
