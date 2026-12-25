import { spawn as nodeSpawn } from "node:child_process";
import type { ChildProcessWithoutNullStreams } from "node:child_process";

import { FrameReader, FrameWriter } from "../framing/index.js";
import type { FrameEvent } from "../framing/index.js";
import { StderrRelay } from "./stderr.js";

/** Where the upstream's stderr lines are written. `process.stderr` satisfies it. */
export interface StderrSink {
  /** Returns `false` when the caller should wait for `drain` before writing more. */
  write(text: string): boolean;
  once(event: "drain" | "close" | "error", listener: () => void): unknown;
  removeListener(event: "drain" | "close" | "error", listener: () => void): unknown;
}

/**
 * Sends a signal to every process of a process group. Returns `false` when
 * the signal could not be delivered, for instance because the group no
 * longer has any member.
 */
export type GroupSignaler = (processGroupId: number, signal: NodeJS.Signals) => boolean;

/** Starts a process. `child_process.spawn` satisfies it; tests may supply their own. */
export type SpawnFunction = (
  command: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly env: Record<string, string>;
    readonly detached: boolean;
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
   * Most messages that may be waiting to be written to the upstream's stdin.
   * A send beyond it is refused. Default: the frame writer's own default.
   */
  readonly maxPendingWrites?: number;
  /**
   * Called for everything read from the upstream's stdout, one frame at a
   * time, in order. While a returned promise is pending, no other frame is
   * handed over and no further output is read from the upstream, which is how
   * a slow consumer applies backpressure to it. A handler that throws or
   * rejects gets the upstream killed: it must never be left running
   * unsupervised.
   */
  readonly onFrame: (event: FrameEvent) => void | Promise<void>;
  /** Receives the upstream's stderr, line by line, each line prefixed. */
  readonly stderr: StderrSink;
  /**
   * Whether the upstream runs in a process group of its own, so that signals
   * reach the processes it starts as well (a server launched through a
   * wrapper such as `npx` is a grandchild of the gateway). Default: `true`,
   * except on Windows, which has no process groups.
   */
  readonly processGroup?: boolean;
  /** Replaces `process.kill(-processGroupId, signal)`. For tests. */
  readonly signalGroup?: GroupSignaler;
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
  /**
   * Whether the supervisor gave up on the process: it was still running a
   * while after `SIGKILL` had been sent, which means the signal could not be
   * delivered. `code` and `signal` are `null` then, and the process may
   * still exist.
   */
  readonly abandoned: boolean;
}

/**
 * Shortest time the supervisor waits, after sending `SIGKILL`, for the
 * process to be reported as ended before giving up on it. The wait is the
 * shutdown grace period when that is longer.
 */
export const MIN_KILL_WAIT_MS = 2000;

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
 *
 * The exit code plays no part. A program that prints its version or usage to
 * stderr and exits with code 0 did not start a server either, so a clean exit
 * without output counts as a failure to start as well.
 */
export function failedToStart(
  exit: Pick<UpstreamExit, "stopRequested" | "producedOutput">,
): boolean {
  return !exit.stopRequested && !exit.producedOutput;
}

function defaultSignalGroup(processGroupId: number, signal: NodeJS.Signals): boolean {
  try {
    process.kill(-processGroupId, signal);
    return true;
  } catch {
    // No such group any more, or not ours to signal.
    return false;
  }
}

function usesProcessGroup(options: UpstreamOptions): boolean {
  return options.processGroup ?? process.platform !== "win32";
}

/**
 * Signals the upstream: its whole process group when it has one, so that
 * processes it started get the signal too, and the process alone otherwise.
 */
function signalUpstream(
  options: UpstreamOptions,
  child: ChildProcessWithoutNullStreams,
  signal: NodeJS.Signals,
): void {
  const { pid } = child;
  if (
    usesProcessGroup(options) &&
    pid !== undefined &&
    (options.signalGroup ?? defaultSignalGroup)(pid, signal)
  ) {
    return;
  }
  child.kill(signal);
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
 * - It runs in a process group of its own (except on Windows), so that the
 *   signals that end it also reach the processes it starts.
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
  const { maxPendingWrites } = options;
  if (
    maxPendingWrites !== undefined &&
    (!Number.isSafeInteger(maxPendingWrites) || maxPendingWrites < 1)
  ) {
    throw new RangeError("maxPendingWrites must be a positive integer");
  }
  // Built before anything is started, so that an invalid limit starts nothing.
  const supervisor = new Upstream(options);

  let child: ChildProcessWithoutNullStreams;
  try {
    child = (options.spawn ?? nodeSpawn)(options.command, [...options.args], {
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
      env: { ...options.env },
      // A detached process leads a process group of its own.
      detached: usesProcessGroup(options),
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
      child.once("spawn", () => {
        signalUpstream(options, child, "SIGKILL");
      });
      signalUpstream(options, child, "SIGKILL");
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
 *   output has been delivered. It never rejects. {@link Upstream.processEnded}
 *   settles as soon as the process is gone, for a consumer that must not wait
 *   on its own slow delivery to learn that.
 *
 * Created by {@link startUpstream}.
 */
export class Upstream {
  /** Resolves when the process has ended and its output has been delivered. Never rejects. */
  readonly exited: Promise<UpstreamExit>;
  /**
   * Resolves as soon as the process has ended, or has been given up on,
   * which may be before the last of its output has been delivered. Never
   * rejects.
   */
  readonly processEnded: Promise<void>;

  readonly #options: UpstreamOptions;
  readonly #reader: FrameReader;
  readonly #relay: StderrRelay;
  #resolveExited: (exit: UpstreamExit) => void = ignore;
  #resolveProcessEnded: () => void = ignore;

  #child: ChildProcessWithoutNullStreams | undefined;
  #writer: FrameWriter | undefined;
  #removeExitHook: () => void = ignore;

  /** Frames read and not yet handed to `onFrame`. Never more than one chunk's worth. */
  #queue: FrameEvent[] = [];
  /** Index of the next frame of `#queue` to hand over. */
  #next = 0;
  /** Whether a promise returned by `onFrame` is pending. */
  #handling = false;
  #stdoutPaused = false;
  #producedOutput = false;
  #failure: Error | undefined;

  #stderrOpen = true;
  #stderrWaiting = false;

  #stopRequested = false;
  #escalation: UpstreamExit["escalation"] = "none";
  #stopTimer: NodeJS.Timeout | undefined;
  #killTimer: NodeJS.Timeout | undefined;
  #abandoned = false;

  #status: { code: number | null; signal: NodeJS.Signals | null } | undefined;
  #closeTimer: NodeJS.Timeout | undefined;
  #closed = false;
  #ended = false;
  #finalized = false;

  /** @internal Use {@link startUpstream}. */
  constructor(options: UpstreamOptions) {
    this.#options = options;
    this.#reader = new FrameReader({
      maxMessageBytes: options.maxMessageBytes,
      onEvent: (event) => {
        this.#queue.push(event);
      },
    });
    this.#relay = new StderrRelay((line) => {
      this.#writeStderr(line);
    });
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
    this.processEnded = new Promise((resolve) => {
      this.#resolveProcessEnded = resolve;
    });
  }

  /** @internal Takes over a process that has just been started. */
  attach(child: ChildProcessWithoutNullStreams): void {
    this.#child = child;
    this.#writer = new FrameWriter(
      child.stdin,
      this.#options.maxPendingWrites === undefined
        ? {}
        : { maxPending: this.#options.maxPendingWrites },
    );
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
      this.#pump();
    });
    child.stderr.on("data", (chunk: Uint8Array) => {
      this.#relay.push(chunk);
    });

    child.once("exit", (code, signal) => {
      clearTimeout(this.#stopTimer);
      clearTimeout(this.#killTimer);
      if (this.#abandoned) {
        // Already reported as impossible to stop. All that is left to do is clean up after it.
        this.#signalLeftovers(child);
        return;
      }
      this.#status = { code, signal };
      this.#resolveProcessEnded();
      // Whatever the upstream started must not outlive it: with the upstream
      // gone nothing supervises those processes any more.
      this.#signalLeftovers(child);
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
          signalUpstream(this.#options, child, "SIGTERM");
          this.#stopTimer = setTimeout(() => {
            this.#escalation = "SIGKILL";
            signalUpstream(this.#options, child, "SIGKILL");
            this.#expectEnd(child);
          }, grace);
        }, grace);
      }
    }
    return this.exited;
  }

  /**
   * Kills the upstream and the processes it started at once, without stages.
   * Does nothing when it has already ended.
   */
  kill(): void {
    const child = this.#child;
    if (this.#status === undefined && child !== undefined) {
      signalUpstream(this.#options, child, "SIGKILL");
      this.#expectEnd(child);
    }
  }

  /**
   * Called once `SIGKILL` has been sent. A process that is still not reported
   * as ended some time later cannot be stopped from here (the signal was not
   * delivered, for instance because the process changed owner). Waiting for
   * it any longer would leave the gateway hanging, so the supervisor lets go
   * of its pipes and reports it as abandoned.
   */
  #expectEnd(child: ChildProcessWithoutNullStreams): void {
    if (this.#killTimer !== undefined) {
      return;
    }
    this.#killTimer = setTimeout(
      () => {
        this.#abandoned = true;
        this.#status = { code: null, signal: null };
        this.#resolveProcessEnded();
        clearTimeout(this.#stopTimer);
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
        this.#closed = true;
        this.#finalize();
      },
      Math.max(this.#options.shutdownGraceMs, MIN_KILL_WAIT_MS),
    );
  }

  /** Kills what is left of the upstream's process group after the upstream itself has ended. */
  #signalLeftovers(child: ChildProcessWithoutNullStreams): void {
    const { pid } = child;
    if (usesProcessGroup(this.#options) && pid !== undefined) {
      (this.#options.signalGroup ?? defaultSignalGroup)(pid, "SIGKILL");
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

  /** Whether frames are still waiting for, or being handled by, `onFrame`. */
  #busy(): boolean {
    return this.#handling || this.#next < this.#queue.length;
  }

  /**
   * Hands the queued frames to `onFrame`, strictly one at a time. Stops at a
   * frame whose handler returns a promise, pausing the upstream's stdout, and
   * picks up again when that promise settles.
   */
  #pump(): void {
    if (this.#handling) {
      return;
    }
    for (
      let event = this.#queue[this.#next];
      event !== undefined;
      event = this.#queue[this.#next]
    ) {
      this.#next += 1;
      if (this.#failure !== undefined) {
        // The consumer has failed and the upstream is being killed: nothing more is delivered.
        continue;
      }
      let outcome: void | Promise<void>;
      try {
        outcome = this.#options.onFrame(event);
      } catch (error) {
        this.#fail(error);
        continue;
      }
      if (outcome instanceof Promise) {
        this.#handling = true;
        if (!this.#stdoutPaused) {
          this.#stdoutPaused = true;
          this.#child?.stdout.pause();
        }
        void outcome
          .catch((error: unknown) => {
            this.#fail(error);
          })
          .then(() => {
            this.#handling = false;
            this.#pump();
          });
        return;
      }
    }
    this.#queue = [];
    this.#next = 0;
    if (this.#stdoutPaused) {
      this.#stdoutPaused = false;
      this.#child?.stdout.resume();
    }
    this.#finalize();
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
    if (ready || this.#stderrWaiting || stderr === undefined) {
      return;
    }
    this.#stderrWaiting = true;
    stderr.pause();
    const settle = (): void => {
      sink.removeListener("drain", onDrain);
      sink.removeListener("close", onGone);
      sink.removeListener("error", onGone);
      this.#stderrWaiting = false;
      stderr.resume();
    };
    const onDrain = (): void => {
      settle();
    };
    const onGone = (): void => {
      // The sink will never drain. Keep reading the upstream's stderr, and
      // drop it, so that the upstream cannot block on a pipe nobody empties.
      this.#stderrOpen = false;
      settle();
    };
    sink.once("drain", onDrain);
    sink.once("close", onGone);
    sink.once("error", onGone);
  }

  #armCloseTimer(): void {
    this.#closeTimer = setTimeout(() => {
      if (this.#busy()) {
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
    if (this.#finalized || !this.#closed || this.#busy() || status === undefined) {
      return;
    }
    if (!this.#ended) {
      this.#ended = true;
      clearTimeout(this.#closeTimer);
      this.#removeExitHook();
      this.#relay.end();
      // Queues the final `end` frame; the pump comes back here once it has been handled.
      this.#reader.end();
      this.#pump();
      return;
    }
    this.#finalized = true;
    this.#resolveExited({
      code: status.code,
      signal: status.signal,
      stopRequested: this.#stopRequested,
      escalation: this.#escalation,
      producedOutput: this.#producedOutput,
      failure: this.#failure,
      abandoned: this.#abandoned,
    });
  }
}
