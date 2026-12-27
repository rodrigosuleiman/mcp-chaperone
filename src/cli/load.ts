import type { Writable } from "node:stream";

import { ConfigError, loadConfig } from "../config/index.js";
import type { GatewayConfig } from "../config/index.js";
import { loadPolicy } from "../policy/index.js";
import type { Policy } from "../policy/index.js";
import type { CliDeps } from "./deps.js";
import { configPath, NO_CONFIG_TEXT } from "./deps.js";

export interface ConfigSelection {
  /** Value of `--config`, when given. */
  readonly config: string | undefined;
  /** The upstream command given after `--`, when one was. */
  readonly upstreamCommand: readonly string[] | undefined;
}

/** Writes every problem of a configuration or policy file to stderr, one per line. */
export function report(stderr: Writable, error: ConfigError): void {
  for (const line of error.lines()) {
    stderr.write(`chaperone: ${line}\n`);
  }
}

/** A configuration and the policy it names, both valid. */
export interface Loaded {
  readonly config: GatewayConfig;
  readonly policy: Policy;
}

/**
 * Loads the configuration and the policy file it names. Problems are
 * written to stderr, one per line, and `undefined` is returned.
 */
export function loadOrReport(
  selection: ConfigSelection,
  deps: Pick<CliDeps, "env" | "cwd" | "stderr">,
): Loaded | undefined {
  const path = configPath(selection.config, deps.env);
  if (path === undefined) {
    deps.stderr.write(NO_CONFIG_TEXT);
    return undefined;
  }
  try {
    const config = loadConfig({
      path,
      env: deps.env,
      cwd: deps.cwd,
      ...(selection.upstreamCommand === undefined
        ? {}
        : { upstreamCommand: selection.upstreamCommand }),
    });
    return { config, policy: loadPolicy(config.policy.path) };
  } catch (error) {
    if (error instanceof ConfigError) {
      report(deps.stderr, error);
      return undefined;
    }
    throw error;
  }
}
