import { pino } from "pino";
import type { Logger as PinoLogger } from "pino";

import type { LogLevel } from "../config/index.js";

/** The gateway's logger. Every record is one JSON line. */
export type Logger = PinoLogger;

/**
 * Most bytes of log output that may be waiting for the reader of stderr
 * before further records are dropped instead of queued.
 */
export const DEFAULT_MAX_LOG_BACKLOG_BYTES = 1_048_576;

export interface LoggerOptions {
  /** Records below this level are not written. */
  readonly level: LogLevel;
  /** Identifies this gateway process in every record. */
  readonly instance: string;
  /**
   * Receives each record as one line of text, line feed included. Always the
   * gateway's stderr: stdout belongs to the protocol.
   */
  readonly write: (line: string) => void;
  /**
   * How many bytes handed to `write` have not been taken by the reader yet.
   * While it is above `maxBacklogBytes`, records are dropped and counted, so
   * that a reader that stops reading cannot make the log grow in memory.
   * Default: nothing is ever waiting.
   */
  readonly backlog?: () => number;
  /** Default: {@link DEFAULT_MAX_LOG_BACKLOG_BYTES}. */
  readonly maxBacklogBytes?: number;
  /** Milliseconds since the epoch. Default: the system clock. */
  readonly now?: () => number;
}

/** Returns the logger of one part of the gateway, named in the `component` field. */
export type LoggerFactory = (component: string) => Logger;

/**
 * Creates the gateway's loggers. Records carry exactly these fixed fields,
 * followed by whatever the call site adds: `level` (as a name), `time`,
 * `instance`, `component` and `msg`.
 *
 * Call sites pass identifiers, reasons, sizes and counts. Message bodies,
 * tool arguments, tokens and connection strings are never logged.
 *
 * Nothing is queued without limit: records that would pile up behind a
 * reader that is not keeping up are dropped, and the next record that gets
 * through is preceded by one that says how many were lost.
 */
export function createLogger(options: LoggerOptions): LoggerFactory {
  const now = options.now ?? (() => Date.now());
  const backlog = options.backlog ?? (() => 0);
  const maxBacklogBytes = options.maxBacklogBytes ?? DEFAULT_MAX_LOG_BACKLOG_BYTES;
  let dropped = 0;
  const write = (line: string): void => {
    if (backlog() > maxBacklogBytes) {
      dropped += 1;
      return;
    }
    if (dropped > 0) {
      options.write(
        `${JSON.stringify({
          level: "warn",
          time: now(),
          instance: options.instance,
          component: "logging",
          dropped,
          msg: "log records were dropped because stderr was not being read",
        })}\n`,
      );
      dropped = 0;
    }
    options.write(line);
  };
  const root = pino(
    {
      level: options.level,
      base: { instance: options.instance },
      timestamp: () => `,"time":${String(now())}`,
      formatters: {
        level: (label) => ({ level: label }),
      },
    },
    { write },
  );
  return (component) => root.child({ component });
}
