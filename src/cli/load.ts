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

/** Runs `load`. Problems of a configuration or policy file are written to stderr and `undefined` is returned. */
function orReport<T>(stderr: Writable, load: () => T): T | undefined {
  try {
    return load();
  } catch (error) {
    if (error instanceof ConfigError) {
      report(stderr, error);
      return undefined;
    }
    throw error;
  }
}

/**
 * Loads the configuration alone. Problems are written to stderr, one per
 * line, and `undefined` is returned.
 */
export function loadConfigOrReport(
  selection: ConfigSelection,
  deps: Pick<CliDeps, "env" | "cwd" | "stderr">,
): GatewayConfig | undefined {
  const path = configPath(selection.config, deps.env);
  if (path === undefined) {
    deps.stderr.write(NO_CONFIG_TEXT);
    return undefined;
  }
  return orReport(deps.stderr, () =>
    loadConfig({
      path,
      env: deps.env,
      cwd: deps.cwd,
      ...(selection.upstreamCommand === undefined
        ? {}
        : { upstreamCommand: selection.upstreamCommand }),
    }),
  );
}

/**
 * Loads the configuration and the policy file it names. Problems are
 * written to stderr, one per line, and `undefined` is returned.
 */
export function loadOrReport(
  selection: ConfigSelection,
  deps: Pick<CliDeps, "env" | "cwd" | "stderr">,
): Loaded | undefined {
  const config = loadConfigOrReport(selection, deps);
  if (config === undefined) {
    return undefined;
  }
  return orReport(deps.stderr, () => ({ config, policy: loadPolicy(config.policy.path) }));
}
