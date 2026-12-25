import type { Readable, Writable } from "node:stream";

import type { Environment } from "../config/index.js";

/** The signals that ask the gateway to shut down. */
export const SHUTDOWN_SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"] as const;
export type ShutdownSignal = (typeof SHUTDOWN_SIGNALS)[number];

/**
 * Everything the command line takes from the process it runs in, injected so
 * that commands can be tested without one.
 */
export interface CliDeps {
  readonly env: Environment;
  /** Working directory, against which a relative `--config` is resolved. */
  readonly cwd: string;
  readonly stdin: Readable;
  readonly stdout: Writable;
  readonly stderr: Writable;
  /** Calls `handler` whenever the process receives `signal`. Returns a function that undoes it. */
  readonly onSignal: (signal: ShutdownSignal, handler: () => void) => () => void;
  /**
   * Calls `handler` for an exception nobody caught or a promise rejection
   * nobody handled. Returns a function that undoes it.
   */
  readonly onFatal: (handler: (error: unknown) => void) => () => void;
  /** Ends the process at once. */
  readonly exit: (code: number) => void;
}

/** Name of the environment variable that names the configuration file. */
export const CONFIG_ENV = "CHAPERONE_CONFIG";

/** The configuration file to use: `--config` first, then the environment. */
export function configPath(option: string | undefined, env: Environment): string | undefined {
  if (option !== undefined) {
    return option;
  }
  const fromEnv = Object.hasOwn(env, CONFIG_ENV) ? env[CONFIG_ENV] : undefined;
  return fromEnv === undefined || fromEnv === "" ? undefined : fromEnv;
}

export const NO_CONFIG_TEXT =
  "chaperone: no configuration file. Pass --config <path> or set CHAPERONE_CONFIG.\n";
