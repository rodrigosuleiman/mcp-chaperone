import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { dirname, resolve } from "node:path";

import type { z } from "zod";

import { createRedactor } from "../redaction/index.js";
import type { RedactorProblem } from "../redaction/index.js";

import { ConfigError } from "./errors.js";
import type { ConfigIssue } from "./errors.js";
import { interpolate } from "./interpolate.js";
import type { Environment } from "./interpolate.js";
import { configFileSchema } from "./schema.js";
import type { ConfigFile, LogLevel } from "./schema.js";
import { parseYaml } from "./yaml.js";
import type { ParsedYaml, YamlValue } from "./yaml.js";

/** Largest configuration or policy file that is read, in bytes. */
export const MAX_FILE_BYTES = 1_048_576;

/** The gateway's configuration: validated, defaults applied, paths absolute. */
export interface GatewayConfig {
  /** Absolute path of the file it was loaded from. */
  readonly file: string;
  readonly upstream: {
    readonly name: string;
    readonly command: string;
    readonly args: readonly string[];
    /** Extra variables for the upstream only. */
    readonly env: Readonly<Record<string, string>>;
    /** Absolute. Relative paths in the file are relative to the file. */
    readonly cwd: string | undefined;
    readonly startTimeoutMs: number;
    readonly shutdownGraceMs: number;
  };
  readonly policy: {
    /** Absolute. Relative paths in the file are relative to the file. */
    readonly path: string;
    readonly watch: boolean;
  };
  readonly actor: { readonly id: string };
  readonly store:
    { readonly driver: "postgres"; readonly url: string } | { readonly driver: "memory" };
  readonly approval: {
    readonly waitSeconds: number;
    readonly ttlSeconds: number;
    readonly grantTtlSeconds: number;
    readonly forbidSelfApproval: boolean;
    readonly maxPending: number;
    readonly notify:
      | {
          readonly webhookUrl: string | undefined;
          readonly format: "slack" | "json";
          readonly uiBaseUrl: string;
          readonly includeArgs: boolean;
          readonly timeoutMs: number;
        }
      | undefined;
  };
  readonly audit: {
    readonly onFailure: "deny" | "allow";
    readonly hashChain: boolean;
    readonly maxArgBytes: number;
    readonly redactKeys: readonly string[];
    readonly redactValues: "default" | "off" | readonly string[];
  };
  readonly limits: {
    readonly maxMessageBytes: number;
    readonly maxToolNameLength: number;
  };
  readonly logging: { readonly level: LogLevel };
}

export interface LoadConfigOptions {
  /** Path of the configuration file. Relative paths are relative to `cwd`. */
  readonly path: string;
  /** Where `${VAR}` references are looked up. */
  readonly env: Environment;
  /** Default: the working directory of the process. */
  readonly cwd?: string;
  /**
   * The upstream command given on the command line, program first. When it
   * is given, it replaces both `upstream.command` and `upstream.args`.
   */
  readonly upstreamCommand?: readonly string[];
}

function errorCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
}

/** The file system calls used to read a file. `node:fs` satisfies it; tests may supply their own. */
export interface FileReader {
  openSync(path: string, flags: "r"): number;
  fstatSync(descriptor: number): { isFile(): boolean };
  readSync(
    descriptor: number,
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: null,
  ): number;
  closeSync(descriptor: number): void;
}

const NODE_FS: FileReader = { openSync, fstatSync, readSync, closeSync };

/**
 * Reads a whole file, refusing anything that is not a regular file of at most
 * {@link MAX_FILE_BYTES} bytes. `what` names the file in error messages
 * (`configuration`, `policy`).
 */
export function readFileBytes(file: string, what: string, fs: FileReader = NODE_FS): Uint8Array {
  let descriptor: number;
  try {
    descriptor = fs.openSync(file, "r");
  } catch (error) {
    const code = errorCode(error);
    throw new ConfigError(file, [
      {
        message:
          code === "ENOENT"
            ? `${what} file not found`
            : `${what} file could not be opened (${code ?? "unknown error"})`,
      },
    ]);
  }
  try {
    if (!fs.fstatSync(descriptor).isFile()) {
      throw new ConfigError(file, [{ message: `${what} file is not a regular file` }]);
    }
    // One byte more than the limit, so that a file above it is noticed however
    // large it is, or becomes while it is being read, without reading it all.
    const buffer = Buffer.alloc(MAX_FILE_BYTES + 1);
    let length = 0;
    for (;;) {
      const read = fs.readSync(descriptor, buffer, length, buffer.length - length, null);
      if (read === 0) {
        break;
      }
      length += read;
      if (length > MAX_FILE_BYTES) {
        throw new ConfigError(file, [
          { message: `${what} file is larger than ${String(MAX_FILE_BYTES)} bytes` },
        ]);
      }
    }
    return buffer.subarray(0, length);
  } catch (error) {
    if (error instanceof ConfigError) {
      throw error;
    }
    throw new ConfigError(file, [
      { message: `${what} file could not be read (${errorCode(error) ?? "unknown error"})` },
    ]);
  } finally {
    fs.closeSync(descriptor);
  }
}

/**
 * Decodes the bytes of a file as UTF-8 text. A byte order mark at the start
 * is not part of the text.
 *
 * @throws ConfigError when the bytes are not valid UTF-8.
 */
export function decodeText(bytes: Uint8Array, file: string, what: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ConfigError(file, [{ message: `${what} file is not valid UTF-8` }]);
  }
}

/** Reads a whole file as UTF-8 text, within the limits of {@link readFileBytes}. */
export function readTextFile(file: string, what: string, fs: FileReader = NODE_FS): string {
  return decodeText(readFileBytes(file, what, fs), file, what);
}

function formatPath(path: readonly PropertyKey[]): string | undefined {
  if (path.length === 0) {
    return undefined;
  }
  return path
    .map((segment, index) =>
      typeof segment === "number"
        ? `[${String(segment)}]`
        : index === 0
          ? String(segment)
          : `.${String(segment)}`,
    )
    .join("");
}

/** An issue about the key at `path`, with the position of that key in the file. */
export function issueAt(
  document: ParsedYaml,
  path: readonly PropertyKey[],
  message: string,
): ConfigIssue {
  const formatted = formatPath(path);
  return {
    message,
    ...(formatted === undefined ? {} : { path: formatted }),
    ...document.locate(path),
  };
}

/** Applies interpolation to every string value. Keys are never interpolated. */
function interpolateAll(
  value: YamlValue,
  env: Environment,
  path: PropertyKey[],
  problems: { path: PropertyKey[]; message: string }[],
): YamlValue {
  if (typeof value === "string") {
    const result = interpolate(value, env);
    if (!result.ok) {
      problems.push({ path: [...path], message: result.message });
      return value;
    }
    return result.value;
  }
  if (Array.isArray(value)) {
    return value.map((item, index) => interpolateAll(item, env, [...path, index], problems));
  }
  if (typeof value === "object" && value !== null) {
    const result: Record<string, YamlValue> = {};
    for (const [key, item] of Object.entries(value)) {
      Object.defineProperty(result, key, {
        value: interpolateAll(item, env, [...path, key], problems),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return result;
  }
  return value;
}

const EXPECTED = new Map([
  ["string", "must be a string"],
  ["number", "must be a number"],
  ["int", "must be an integer"],
  ["boolean", "must be true or false"],
  ["object", "must be a mapping"],
  ["array", "must be a list"],
  ["record", "must be a mapping"],
]);

/** What to say about a value of the wrong type, given the kind of value the schema expected. */
export function describeExpected(expected: string): string {
  return EXPECTED.get(expected) ?? "has the wrong type";
}

/** The value at `path` in the file's data, or `undefined` when there is none. */
function valueAt(root: YamlValue, path: readonly PropertyKey[]): YamlValue | undefined {
  let value: YamlValue | undefined = root;
  for (const segment of path) {
    // `Object()` makes the lookup safe on anything, including `undefined` and `null`.
    value = Object.hasOwn(Object(value) as object, segment)
      ? (value as Record<PropertyKey, YamlValue>)[segment]
      : undefined;
  }
  return value;
}

/**
 * Turns schema issues into messages of our own wording. The schema library's
 * default texts are not used, so that no message can ever repeat a value.
 *
 * @param annotate Given the path of an issue, what else to record about it.
 */
export function describeIssues(
  issues: readonly z.core.$ZodIssue[],
  data: YamlValue,
  document: ParsedYaml,
  annotate: (path: readonly PropertyKey[]) => Partial<ConfigIssue> = () => ({}),
): ConfigIssue[] {
  const result: ConfigIssue[] = [];
  // One message per key: the first problem found with it.
  const seen = new Set<string>();
  const add = (path: readonly PropertyKey[], message: string): void => {
    const key = JSON.stringify(path.map(String));
    if (!seen.has(key)) {
      seen.add(key);
      result.push({ ...issueAt(document, path, message), ...annotate(path) });
    }
  };
  for (const issue of issues) {
    if (issue.code === "unrecognized_keys") {
      for (const key of issue.keys) {
        add([...issue.path, key], "unknown key");
      }
    } else if (issue.code === "custom") {
      // Checks across keys, written in the schema with a fixed message.
      add(issue.path, issue.message);
    } else if (valueAt(data, issue.path) === undefined) {
      add(issue.path, "is required");
    } else if (issue.code === "invalid_type") {
      add(issue.path, describeExpected(issue.expected));
    } else if (issue.code === "invalid_key") {
      add(issue.path, "is not a valid name");
    } else {
      // Every other check in the schema carries a fixed message of its own.
      add(issue.path, issue.message);
    }
  }
  return result;
}

const REDACTION_KEYS = {
  maxArgBytes: "max_arg_bytes",
  redactKeys: "redact_keys",
  redactValues: "redact_values",
} as const;

/** The key of the file a problem with the redaction options is about. */
function redactionPath(problem: RedactorProblem): PropertyKey[] {
  const path: PropertyKey[] = ["audit", REDACTION_KEYS[problem.option]];
  if (problem.index !== undefined) {
    path.push(problem.index);
  }
  return path;
}

function toConfig(
  file: string,
  parsed: ConfigFile,
  command: string,
  args: readonly string[],
): GatewayConfig {
  const base = dirname(file);
  const { upstream, store, approval, audit } = parsed;
  return {
    file,
    upstream: {
      name: upstream.name,
      command,
      args,
      env: upstream.env,
      cwd: upstream.cwd === undefined ? undefined : resolve(base, upstream.cwd),
      startTimeoutMs: upstream.start_timeout_ms,
      shutdownGraceMs: upstream.shutdown_grace_ms,
    },
    policy: { path: resolve(base, parsed.policy.path), watch: parsed.policy.watch },
    actor: { id: parsed.actor.id },
    store:
      store.driver === "postgres" && store.url !== undefined
        ? { driver: "postgres", url: store.url }
        : { driver: "memory" },
    approval: {
      waitSeconds: approval.wait_seconds,
      ttlSeconds: approval.ttl_seconds,
      grantTtlSeconds: approval.grant_ttl_seconds,
      forbidSelfApproval: approval.forbid_self_approval,
      maxPending: approval.max_pending,
      notify:
        approval.notify === undefined
          ? undefined
          : {
              webhookUrl: approval.notify.webhook_url,
              format: approval.notify.format,
              uiBaseUrl: approval.notify.ui_base_url,
              includeArgs: approval.notify.include_args,
              timeoutMs: approval.notify.timeout_ms,
            },
    },
    audit: {
      onFailure: audit.on_failure,
      hashChain: audit.hash_chain,
      maxArgBytes: audit.max_arg_bytes,
      redactKeys: audit.redact_keys,
      redactValues: audit.redact_values,
    },
    limits: {
      maxMessageBytes: parsed.limits.max_message_bytes,
      maxToolNameLength: parsed.limits.max_tool_name_length,
    },
    logging: { level: parsed.logging.level },
  };
}

/**
 * Loads and validates the configuration file.
 *
 * `${VAR}` and `${VAR:-default}` in string values are replaced from `env`
 * after the YAML has been parsed, so a value can never change the structure
 * of the file. Validation is strict, and every problem found is reported
 * with the key it is about and its position in the file.
 *
 * @throws ConfigError when the file cannot be read or is not valid. No
 * message contains a value from the file or from the environment.
 */
export function loadConfig(options: LoadConfigOptions): GatewayConfig {
  const file = resolve(options.cwd ?? process.cwd(), options.path);
  const yaml = parseYaml(readTextFile(file, "configuration"));
  if (!yaml.ok) {
    throw new ConfigError(file, yaml.issues);
  }
  const { document } = yaml;

  const problems: { path: PropertyKey[]; message: string }[] = [];
  const data = interpolateAll(document.value, options.env, [], problems);
  if (problems.length > 0) {
    throw new ConfigError(
      file,
      problems.map((problem) => issueAt(document, problem.path, problem.message)),
    );
  }

  const result = configFileSchema.safeParse(data);
  if (!result.success) {
    throw new ConfigError(file, describeIssues(result.error.issues, data, document));
  }

  // The patterns are compiled here so that one that cannot be used is
  // reported with its place in the file, before anything is started.
  const redaction = createRedactor({
    maxArgBytes: result.data.audit.max_arg_bytes,
    redactKeys: result.data.audit.redact_keys,
    redactValues: result.data.audit.redact_values,
  });
  if (!redaction.ok) {
    throw new ConfigError(
      file,
      redaction.problems.map((problem) =>
        issueAt(document, redactionPath(problem), problem.message),
      ),
    );
  }

  const override = options.upstreamCommand;
  const command = override === undefined ? result.data.upstream.command : override[0];
  if (command === undefined || command === "") {
    throw new ConfigError(file, [
      issueAt(
        document,
        ["upstream", "command"],
        "is required unless a command is given after -- on the command line",
      ),
    ]);
  }
  const args = override === undefined ? result.data.upstream.args : override.slice(1);
  return toConfig(file, result.data, command, args);
}
