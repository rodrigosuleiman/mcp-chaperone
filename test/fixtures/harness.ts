/**
 * Drives a program that speaks newline-delimited JSON on stdio, for tests.
 *
 * The program is either a child process (`binary`) or a function running in
 * this process on in-memory streams (`inProcess`). Either way the test sends
 * messages to its stdin, waits for messages on its stdout by condition (never
 * by sleeping), reads what it wrote to stderr, and closes it.
 */
import { spawn } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { PassThrough } from "node:stream";

/** The streams an in-process target reads from and writes to. */
export interface HarnessIo {
  readonly stdin: Readable;
  readonly stdout: Writable;
  readonly stderr: Writable;
}

export type HarnessTarget =
  | {
      readonly kind: "binary";
      readonly command: string;
      readonly args?: readonly string[];
      /** The whole environment of the child. Default: this process's environment. */
      readonly env?: Readonly<Record<string, string | undefined>>;
      readonly cwd?: string;
    }
  | {
      readonly kind: "inProcess";
      /** Runs the program and resolves with its exit code once it is done. */
      readonly run: (io: HarnessIo) => Promise<number>;
    };

export interface HarnessExit {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
}

export interface WaitOptions {
  /** How long to wait for a match. Default: 3000 ms. */
  readonly timeoutMs?: number;
}

export interface Harness {
  /** Process id of a binary target; `undefined` for an in-process one. */
  readonly pid: number | undefined;
  /** Writes `message` to the target's stdin as one JSON line. */
  send(message: unknown): Promise<void>;
  /** Writes bytes to the target's stdin exactly as given, with no line feed added. */
  sendRaw(data: string | Uint8Array): Promise<void>;
  /**
   * Resolves with the first stdout message, not yet taken by an earlier call,
   * for which `predicate` returns true. Messages it skips stay available.
   * Rejects on timeout or when stdout ends without a match.
   */
  expect(predicate: (message: unknown) => boolean, options?: WaitOptions): Promise<unknown>;
  /** Resolves with the first stderr line, old or new, for which `predicate` returns true. */
  expectStderr(predicate: (line: string) => boolean, options?: WaitOptions): Promise<string>;
  /** Every stdout line that parsed as JSON so far, in order, taken by `expect` or not. */
  messages(): readonly unknown[];
  /** Every complete stdout line so far, as text, without the line feed. */
  stdoutLines(): readonly string[];
  /** The stdout lines that were not valid JSON. */
  invalidStdoutLines(): readonly string[];
  /** Stdout text after the last line feed: a line the target has not terminated. */
  unterminatedStdout(): string;
  /** Every complete stderr line so far, without the line feed. */
  stderrLines(): readonly string[];
  /** Closes the target's stdin without waiting for it to exit. */
  closeInput(): void;
  /** Sends a signal to a binary target. Returns false when it could not be delivered. */
  signal(signal: NodeJS.Signals): boolean;
  /** Resolves when the target has exited and its output has been read to the end. */
  exited(): Promise<HarnessExit>;
  /**
   * Closes stdin and waits for the target to exit. A binary target that is
   * still running after the timeout is killed and the call rejects.
   */
  close(options?: WaitOptions): Promise<HarnessExit>;
}

const DEFAULT_TIMEOUT_MS = 3000;

interface Waiter<T> {
  readonly predicate: (item: T) => boolean;
  readonly resolve: (item: T) => void;
  readonly reject: (error: Error) => void;
}

function asError(value: unknown): Error {
  return value instanceof Error ? value : new Error(String(value));
}

/** Calls waiting for an item that satisfies their predicate, oldest first. */
class WaiterList<T> {
  #waiters: Waiter<T>[] = [];

  /** Gives `item` to the first waiter that wants it. Returns whether one took it. */
  offer(item: T): boolean {
    for (const waiter of this.#waiters) {
      let matched: boolean;
      try {
        matched = waiter.predicate(item);
      } catch (error) {
        // A predicate that throws is a mistake in the test: fail that call, keep the item.
        this.#remove(waiter);
        waiter.reject(asError(error));
        continue;
      }
      if (matched) {
        this.#remove(waiter);
        waiter.resolve(item);
        return true;
      }
    }
    return false;
  }

  rejectAll(error: Error): void {
    const waiters = this.#waiters;
    this.#waiters = [];
    for (const waiter of waiters) {
      waiter.reject(error);
    }
  }

  add(predicate: (item: T) => boolean, timeoutMs: number, onTimeout: () => Error): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const waiter: Waiter<T> = {
        predicate,
        resolve: (item) => {
          clearTimeout(timer);
          resolve(item);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      };
      const timer = setTimeout(() => {
        this.#remove(waiter);
        reject(onTimeout());
      }, timeoutMs);
      this.#waiters.push(waiter);
    });
  }

  #remove(waiter: Waiter<T>): void {
    this.#waiters = this.#waiters.filter((other) => other !== waiter);
  }
}

/** Splits a text stream into lines and tells when it has ended. */
class LineCollector {
  readonly lines: string[] = [];
  ended = false;
  /** Pieces of the line being received; kept apart so a long line is not copied per chunk. */
  #partial: string[] = [];
  readonly #done: Promise<void>;

  constructor(stream: Readable, onLine: (line: string) => void, onEnd: () => void) {
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      if (!chunk.includes("\n")) {
        this.#partial.push(chunk);
        return;
      }
      const parts = (this.rest + chunk).split("\n");
      this.#partial = [parts.pop() ?? ""];
      for (const line of parts) {
        this.lines.push(line);
        onLine(line);
      }
    });
    this.#done = new Promise((resolve) => {
      const finish = (): void => {
        if (!this.ended) {
          this.ended = true;
          onEnd();
          resolve();
        }
      };
      stream.once("end", finish);
      stream.once("close", finish);
    });
  }

  /** Text received after the last line feed. */
  get rest(): string {
    return this.#partial.join("");
  }

  done(): Promise<void> {
    return this.#done;
  }
}

function tail(lines: readonly string[]): string {
  if (lines.length === 0) {
    return "(none)";
  }
  return lines
    .slice(-5)
    .map((line) => (line.length > 200 ? `${line.slice(0, 200)}…` : line))
    .join("\n  ");
}

function timeoutOf(options: WaitOptions | undefined): number {
  return options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
}

/** Starts the target. Rejects when a binary target cannot be started. */
export async function startHarness(target: HarnessTarget): Promise<Harness> {
  let stdin: Writable;
  let stdout: Readable;
  let stderr: Readable;
  let exit: Promise<HarnessExit>;
  let pid: number | undefined;
  let kill: (signal: NodeJS.Signals) => boolean;

  if (target.kind === "binary") {
    const child = spawn(target.command, target.args ?? [], {
      stdio: ["pipe", "pipe", "pipe"],
      ...(target.env === undefined ? {} : { env: target.env }),
      ...(target.cwd === undefined ? {} : { cwd: target.cwd }),
    });
    exit = new Promise((resolve) => {
      child.once("exit", (code, signal) => {
        resolve({ code, signal });
      });
    });
    await new Promise<void>((resolve, reject) => {
      child.once("spawn", resolve);
      child.once("error", reject);
    });
    ({ stdin, stdout, stderr } = child);
    pid = child.pid;
    kill = (signal) => child.kill(signal);
  } else {
    const input = new PassThrough();
    const output = new PassThrough();
    const errors = new PassThrough();
    exit = target.run({ stdin: input, stdout: output, stderr: errors }).then(
      (code) => {
        output.end();
        errors.end();
        return { code, signal: null };
      },
      (error: unknown) => {
        output.end();
        errors.end();
        throw error;
      },
    );
    // A failure is reported by `exited()` and `close()`, not as an unhandled rejection.
    exit.catch(() => undefined);
    stdin = input;
    stdout = output;
    stderr = errors;
    kill = () => false;
  }

  // Write failures surface through the callback of each write.
  stdin.on("error", () => undefined);

  const messages: unknown[] = [];
  const invalid: string[] = [];
  const untaken: unknown[] = [];
  const messageWaiters = new WaiterList<unknown>();
  const stderrWaiters = new WaiterList<string>();

  const out = new LineCollector(
    stdout,
    (line) => {
      let message: unknown;
      try {
        message = JSON.parse(line);
      } catch {
        invalid.push(line);
        return;
      }
      messages.push(message);
      if (!messageWaiters.offer(message)) {
        untaken.push(message);
      }
    },
    () => {
      messageWaiters.rejectAll(new Error("stdout ended before a matching message arrived"));
    },
  );
  const err = new LineCollector(
    stderr,
    (line) => {
      stderrWaiters.offer(line);
    },
    () => {
      stderrWaiters.rejectAll(new Error("stderr ended before a matching line arrived"));
    },
  );

  const finished = Promise.all([exit, out.done(), err.done()]).then(([result]) => result);
  finished.catch(() => undefined);

  function describeOutput(): string {
    return `last stdout lines:\n  ${tail(out.lines)}\nlast stderr lines:\n  ${tail(err.lines)}`;
  }

  function timeoutError(what: string, ms: number): () => Error {
    return () => new Error(`no matching ${what} within ${String(ms)} ms\n${describeOutput()}`);
  }

  function write(data: string | Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
      stdin.write(data, (error) => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });
  }

  let closing: Promise<HarnessExit> | undefined;

  return {
    pid,
    send: (message) => write(`${JSON.stringify(message)}\n`),
    sendRaw: (data) => write(data),

    expect(predicate, options) {
      try {
        for (const [index, message] of untaken.entries()) {
          if (predicate(message)) {
            untaken.splice(index, 1);
            return Promise.resolve(message);
          }
        }
      } catch (error) {
        return Promise.reject(asError(error));
      }
      if (out.ended) {
        return Promise.reject(new Error("stdout ended before a matching message arrived"));
      }
      const ms = timeoutOf(options);
      return messageWaiters.add(predicate, ms, timeoutError("stdout message", ms));
    },

    expectStderr(predicate, options) {
      try {
        const seen = err.lines.find((line) => predicate(line));
        if (seen !== undefined) {
          return Promise.resolve(seen);
        }
      } catch (error) {
        return Promise.reject(asError(error));
      }
      if (err.ended) {
        return Promise.reject(new Error("stderr ended before a matching line arrived"));
      }
      const ms = timeoutOf(options);
      return stderrWaiters.add(predicate, ms, timeoutError("stderr line", ms));
    },

    messages: () => messages,
    stdoutLines: () => out.lines,
    invalidStdoutLines: () => invalid,
    unterminatedStdout: () => out.rest,
    stderrLines: () => err.lines,

    closeInput() {
      stdin.end();
    },
    signal: (signal) => kill(signal),
    exited: () => finished,

    close(options) {
      closing ??= (async () => {
        stdin.end();
        const ms = timeoutOf(options);
        let timer: NodeJS.Timeout | undefined;
        const timedOut = new Promise<"timeout">((resolve) => {
          timer = setTimeout(() => {
            resolve("timeout");
          }, ms);
        });
        try {
          const result = await Promise.race([finished, timedOut]);
          if (result !== "timeout") {
            return result;
          }
        } finally {
          clearTimeout(timer);
        }
        if (kill("SIGKILL")) {
          await finished;
        }
        throw new Error(
          `target did not exit within ${String(ms)} ms of closing its stdin\n${describeOutput()}`,
        );
      })();
      return closing;
    },
  };
}
