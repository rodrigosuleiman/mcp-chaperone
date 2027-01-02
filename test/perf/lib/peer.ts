/**
 * A child process that speaks newline-delimited JSON-RPC on stdio, driven by
 * a benchmark: the gateway, or the server alone for the baseline.
 *
 * It keeps nothing of what the process writes but the answers somebody is
 * waiting for, so a run of any length costs the measuring process no memory.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { spawn } from "node:child_process";

const LF = 0x0a;
/** How long any single wait may last. A guard against waiting forever, never a measurement. */
export const WAIT_MS = 120_000;

export interface PeerCommand {
  readonly command: string;
  readonly args: readonly string[];
  /** The whole environment of the process. */
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
}

export interface Peer {
  readonly pid: number;
  /** Writes a request with this id and resolves with the response that carries it. */
  request(id: number, method: string, params?: unknown): Promise<unknown>;
  /** Writes a notification. */
  notify(method: string, params?: unknown): void;
  /** Resolves with the first line of stderr, old or new, that `predicate` accepts. */
  stderrLine(predicate: (line: string) => boolean): Promise<string>;
  /** Closes the process's input and resolves with its exit code once it has ended. */
  close(): Promise<number | null>;
}

interface Waiting {
  readonly resolve: (message: unknown) => void;
  readonly reject: (error: Error) => void;
  readonly timer: NodeJS.Timeout;
}

/** Calls `onLine` with each complete line of a byte stream. */
export function lineReader(onLine: (line: Buffer) => void): (chunk: Buffer) => void {
  let parts: Buffer[] = [];
  return (chunk) => {
    let start = 0;
    for (;;) {
      const end = chunk.indexOf(LF, start);
      if (end === -1) {
        if (start < chunk.length) {
          parts.push(chunk.subarray(start));
        }
        return;
      }
      const last = chunk.subarray(start, end);
      onLine(parts.length === 0 ? last : Buffer.concat([...parts, last]));
      parts = [];
      start = end + 1;
    }
  };
}

function idOf(line: Buffer): number | undefined {
  let message: unknown;
  try {
    message = JSON.parse(line.toString("utf8"));
  } catch {
    return undefined;
  }
  if (typeof message !== "object" || message === null || !("id" in message)) {
    return undefined;
  }
  return typeof message.id === "number" ? message.id : undefined;
}

export interface PeerOptions {
  /** Keep the lines of stderr, for `stderrLine`. Default: they are read and dropped. */
  readonly keepStderr?: boolean;
}

/** Starts the process. Rejects when it cannot be started. */
export async function startPeer(command: PeerCommand, options: PeerOptions = {}): Promise<Peer> {
  const child = spawn(command.command, [...command.args], {
    stdio: ["pipe", "pipe", "pipe"],
    env: command.env,
    ...(command.cwd === undefined ? {} : { cwd: command.cwd }),
  });
  const exited = new Promise<number | null>((resolve) => {
    child.once("exit", (code) => {
      resolve(code);
    });
  });
  await new Promise<void>((resolve, reject) => {
    child.once("spawn", resolve);
    child.once("error", reject);
  });
  const { pid } = child;
  if (pid === undefined) {
    throw new Error("the process has no id");
  }

  const waiting = new Map<number, Waiting>();
  const stderrLines: string[] = [];
  let stderrWatchers: { predicate: (line: string) => boolean; resolve: (line: string) => void }[] =
    [];
  let ended = false;

  const failAll = (reason: string): void => {
    for (const [id, entry] of waiting) {
      clearTimeout(entry.timer);
      entry.reject(new Error(`${reason} (request ${String(id)} had no answer)`));
    }
    waiting.clear();
  };

  child.stdout.on(
    "data",
    lineReader((line) => {
      const id = idOf(line);
      const entry = id === undefined ? undefined : waiting.get(id);
      if (id === undefined || entry === undefined) {
        return;
      }
      waiting.delete(id);
      clearTimeout(entry.timer);
      entry.resolve(JSON.parse(line.toString("utf8")) as unknown);
    }),
  );
  child.stderr.on(
    "data",
    lineReader((bytes) => {
      if (options.keepStderr !== true) {
        return;
      }
      const line = bytes.toString("utf8");
      stderrLines.push(line);
      stderrWatchers = stderrWatchers.filter((watcher) => {
        if (watcher.predicate(line)) {
          watcher.resolve(line);
          return false;
        }
        return true;
      });
    }),
  );
  child.stdin.on("error", () => {
    // A process that ended leaves nothing to write to: the pending requests say so.
  });
  void exited.then(() => {
    ended = true;
    failAll("the process ended");
  });

  const write = (message: unknown): void => {
    child.stdin.write(`${JSON.stringify(message)}\n`);
  };

  return {
    pid,
    request: (id, method, params) =>
      new Promise((resolve, reject) => {
        if (ended) {
          reject(new Error("the process has ended"));
          return;
        }
        const timer = setTimeout(() => {
          waiting.delete(id);
          reject(new Error(`no answer to request ${String(id)} (${method})`));
        }, WAIT_MS);
        waiting.set(id, { resolve, reject, timer });
        write(
          params === undefined
            ? { jsonrpc: "2.0", id, method }
            : { jsonrpc: "2.0", id, method, params },
        );
      }),
    notify: (method, params) => {
      write(params === undefined ? { jsonrpc: "2.0", method } : { jsonrpc: "2.0", method, params });
    },
    stderrLine: (predicate) => {
      const seen = stderrLines.find((line) => predicate(line));
      if (seen !== undefined) {
        return Promise.resolve(seen);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error("the line never came on stderr"));
        }, WAIT_MS);
        stderrWatchers.push({
          predicate,
          resolve: (line) => {
            clearTimeout(timer);
            resolve(line);
          },
        });
        void exited.then(() => {
          clearTimeout(timer);
          reject(new Error("the process ended before the line came on stderr"));
        });
      });
    },
    close: async () => {
      child.stdin.end();
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
      }, WAIT_MS);
      try {
        return await exited;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
