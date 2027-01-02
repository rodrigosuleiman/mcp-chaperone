/**
 * Runs the compiled gateway inside this process, for attack scenarios.
 *
 * The code under attack is the build in `dist/`, the same that the
 * `chaperone` executable runs, started through its command line entry point
 * with a configuration file. It is loaded into this process instead of being
 * started as a child so that a scenario can measure its memory from a
 * collected heap, and can stop reading its output without closing it. The
 * upstream it starts is a real child process.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

import type { main as gatewayMain } from "../../../src/cli/main.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.ts";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.ts";

const MAIN_PATH = fileURLToPath(new URL("../../../dist/cli/main.js", import.meta.url));
const LF = 0x0a;
/** How long any single wait may last. A guard against waiting forever, never a measurement. */
export const WAIT_MS = 30_000;
const POLL_MS = 5;
/** Lines longer than this are counted but not kept. */
const KEPT_LINE_BYTES = 64 * 1024;
/** The environment variable the configuration of a gateway with a database takes its URL from. */
export const DATABASE_URL_ENV = "CHAPERONE_DATABASE_URL";
/** Prefix the gateway puts in front of each line of the upstream's stderr. */
export const UPSTREAM_PREFIX = "[upstream] ";

/** One line the gateway wrote to its stdout. */
export interface OutputLine {
  /** Length of the line in bytes, without the line feed. */
  readonly bytes: number;
  /** The parsed line, or `undefined` when it was too long to keep or was not JSON. */
  readonly message: unknown;
  /** The first bytes of the line, as text. */
  readonly head: string;
}

export interface GatewayOptions {
  /** A directory this gateway may write its configuration to. */
  readonly directory: string;
  /** What the fake upstream does. */
  readonly script: FakeUpstreamScript;
  /** `limits.max_message_bytes`. Default: the gateway's own default. */
  readonly maxMessageBytes?: number;
  /**
   * The text of the policy file. Default: a policy that lets every call
   * through, for scenarios that attack the process and its streams.
   */
  readonly policy?: string;
  /**
   * Connection URL of the PostgreSQL database the gateway records its audit
   * trail in. It reaches the gateway through the environment, as in a real
   * deployment. Default: the memory store, whose events go to stderr.
   */
  readonly databaseUrl?: string;
  /** The `audit` section of the configuration. Default: the gateway's own defaults. */
  readonly audit?: Readonly<Record<string, unknown>>;
  /** The `approval` section of the configuration. Default: the gateway's own defaults. */
  readonly approval?: Readonly<Record<string, unknown>>;
  /** `actor.id`: on whose behalf the gateway runs. Default: `attacker`. */
  readonly actor?: string;
  /** `upstream.name`: what the gateway calls its server. Default: `fake`. */
  readonly upstreamName?: string;
  /** More arguments for the upstream's command line, after its own. */
  readonly upstreamArgs?: readonly string[];
  /** More variables for the gateway's environment. */
  readonly env?: Readonly<Record<string, string>>;
}

/** Lets every call through. `policy lint` warns about such a policy, as it should. */
export const ALLOW_EVERYTHING_POLICY =
  'version: 1\ndefault: deny\nrules:\n  - id: everything\n    tool: "*"\n    action: allow\n';

export interface Gateway {
  /** Process id of the upstream the gateway started. */
  readonly upstreamPid: number;
  /** Writes `message` to the gateway's stdin as one line, waiting whenever the gateway holds back. */
  send(message: unknown): Promise<void>;
  /** Writes bytes to the gateway's stdin as they are, waiting whenever the gateway holds back. */
  write(bytes: Uint8Array): Promise<void>;
  /** Resolves with the first line of stdout, old or new, that satisfies `predicate`. */
  output(predicate: (line: OutputLine) => boolean, what: string): Promise<OutputLine>;
  /** Every line of stdout read so far. */
  outputLines(): readonly OutputLine[];
  /** Stops reading the gateway's stdout, as a client that has stalled. */
  stopReading(): void;
  /** Reads the gateway's stdout again. */
  resumeReading(): void;
  /** Every line of stderr so far. */
  stderrLines(): readonly string[];
  /** The JSON records the gateway logged so far. */
  logs(): readonly Record<string, unknown>[];
  /** Resolves once `probe` holds. */
  until(probe: () => boolean, what: string): Promise<void>;
  /** Closes the gateway's stdin and resolves with its exit code. Ends the upstream if it is still there. */
  close(): Promise<number>;
}

/**
 * Bytes this process holds after a full collection: the JavaScript heap plus
 * memory outside it, which is where stream buffers live.
 */
export function collectedBytes(): number {
  const collect = globalThis.gc;
  if (collect === undefined) {
    throw new Error("memory can only be measured with --expose-gc");
  }
  collect();
  const usage = process.memoryUsage();
  return usage.heapUsed + usage.external;
}

/** Tracks how far memory grew above a baseline taken from a collected heap. */
export interface MemoryWatch {
  /** Takes a sample. */
  sample(): void;
  /** Largest growth over the baseline seen in any sample, in bytes. */
  peakGrowth(): number;
  /** Number of samples taken. */
  samples(): number;
}

export function watchMemory(): MemoryWatch {
  const baseline = collectedBytes();
  let peak = 0;
  let count = 0;
  return {
    sample: () => {
      count += 1;
      peak = Math.max(peak, collectedBytes() - baseline);
    },
    peakGrowth: () => peak,
    samples: () => count,
  };
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function pause(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export async function until(probe: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (!probe()) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await pause(POLL_MS);
  }
}

/** Splits a byte stream into lines, keeping at most the first bytes of each. */
function lineSplitter(onLine: (head: Buffer, bytes: number) => void): (chunk: Buffer) => void {
  let head: Buffer[] = [];
  let kept = 0;
  let bytes = 0;
  const take = (part: Buffer): void => {
    bytes += part.length;
    if (kept < KEPT_LINE_BYTES && part.length > 0) {
      const slice = part.subarray(0, KEPT_LINE_BYTES - kept);
      // A copy: holding a slice would keep the whole chunk it came from alive.
      head.push(Buffer.from(slice));
      kept += slice.length;
    }
  };
  return (chunk) => {
    let start = 0;
    for (;;) {
      const end = chunk.indexOf(LF, start);
      if (end === -1) {
        take(chunk.subarray(start));
        return;
      }
      take(chunk.subarray(start, end));
      onLine(Buffer.concat(head), bytes);
      head = [];
      kept = 0;
      bytes = 0;
      start = end + 1;
    }
  };
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

async function loadMain(): Promise<typeof gatewayMain> {
  const loaded = (await import(pathToFileURL(MAIN_PATH).href)) as { main?: unknown };
  if (typeof loaded.main !== "function") {
    throw new Error("the gateway is not built: run `npm run build` first");
  }
  return loaded.main as typeof gatewayMain;
}

/** Starts the compiled gateway in this process, in front of a fake upstream it starts itself. */
export async function startGateway(options: GatewayOptions): Promise<Gateway> {
  const main = await loadMain();
  mkdirSync(options.directory, { recursive: true });
  const fake = fakeUpstreamCommand(options.script);
  const configFile = join(options.directory, "chaperone.config.yaml");
  // JSON is YAML: the script travels as is.
  writeFileSync(
    configFile,
    JSON.stringify({
      version: 1,
      upstream: {
        name: options.upstreamName ?? "fake",
        command: fake.command,
        args: [...fake.args, ...(options.upstreamArgs ?? [])],
        env: fake.env,
        shutdown_grace_ms: 500,
      },
      policy: { path: "policy.yaml" },
      actor: { id: options.actor ?? "attacker" },
      store:
        options.databaseUrl === undefined
          ? { driver: "memory" }
          : { driver: "postgres", url: `\${${DATABASE_URL_ENV}}` },
      ...(options.audit === undefined ? {} : { audit: options.audit }),
      ...(options.approval === undefined ? {} : { approval: options.approval }),
      ...(options.maxMessageBytes === undefined
        ? {}
        : { limits: { max_message_bytes: options.maxMessageBytes } }),
    }),
  );
  writeFileSync(join(options.directory, "policy.yaml"), options.policy ?? ALLOW_EVERYTHING_POLICY);

  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const outputLines: OutputLine[] = [];
  const stderrLines: string[] = [];

  const onStdout = lineSplitter((head, bytes) => {
    const text = head.toString("utf8");
    outputLines.push({
      bytes,
      message: bytes <= KEPT_LINE_BYTES ? parse(text) : undefined,
      head: text.slice(0, 256),
    });
  });
  stdout.on("data", onStdout);
  stderr.on(
    "data",
    lineSplitter((head) => {
      stderrLines.push(head.toString("utf8"));
    }),
  );

  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
    ),
    ...(options.databaseUrl === undefined ? {} : { [DATABASE_URL_ENV]: options.databaseUrl }),
    ...options.env,
  };
  let exitCode: number | undefined;
  let failure: unknown;
  const finished = main(["run", "--config", configFile], {
    env,
    cwd: options.directory,
    stdin,
    stdout,
    stderr,
    // Signals and fatal errors belong to the runner's process, not to the gateway inside it.
    onSignal: () => () => undefined,
    onFatal: () => () => undefined,
    exit: (code) => {
      exitCode ??= code;
    },
  }).then(
    (code) => {
      exitCode ??= code;
    },
    (error: unknown) => {
      failure = error;
      exitCode ??= 1;
    },
  );

  const logs = (): Record<string, unknown>[] =>
    stderrLines.flatMap((line) => {
      const record = line.startsWith("{") ? parse(line) : undefined;
      return typeof record === "object" && record !== null
        ? [record as Record<string, unknown>]
        : [];
    });

  const startedRecord = (): Record<string, unknown> | undefined =>
    logs().find((record) => record["msg"] === "gateway started");
  await until(
    () => startedRecord() !== undefined || exitCode !== undefined,
    "the gateway to start",
  );
  const pid = startedRecord()?.["pid"];
  if (typeof pid !== "number") {
    throw new Error(`the gateway did not start: ${stderrLines.join(" | ")}`);
  }

  const write = async (bytes: Uint8Array): Promise<void> => {
    if (!stdin.write(bytes)) {
      await new Promise<void>((resolve) => {
        stdin.once("drain", resolve);
      });
    }
  };

  return {
    upstreamPid: pid,
    send: (message) => write(Buffer.from(`${JSON.stringify(message)}\n`, "utf8")),
    write,
    output: async (predicate, what) => {
      await until(() => outputLines.some(predicate), what);
      const found = outputLines.find(predicate);
      if (found === undefined) {
        throw new Error(`lost ${what}`);
      }
      return found;
    },
    outputLines: () => outputLines,
    stopReading: () => {
      stdout.pause();
    },
    resumeReading: () => {
      stdout.resume();
    },
    stderrLines: () => stderrLines,
    logs,
    until,
    close: async () => {
      stdout.resume();
      stdin.end();
      try {
        await until(() => exitCode !== undefined, "the gateway to exit");
        await finished;
        await until(() => !isAlive(pid), "the upstream to end");
      } finally {
        if (isAlive(pid)) {
          process.kill(pid, "SIGKILL");
        }
      }
      if (failure !== undefined) {
        throw new Error("the gateway failed", { cause: failure });
      }
      return exitCode ?? 1;
    },
  };
}

export interface StartAttempt {
  /** The exit code of `chaperone run`. */
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
  /** Whether the gateway got as far as starting its upstream. */
  readonly started: boolean;
}

export interface StartAttemptOptions {
  /** A directory the attempt may write its files to. */
  readonly directory: string;
  /**
   * Changes to the configuration, by section. The configuration they are
   * applied to names a fake upstream, the memory store and `policy.yaml`.
   */
  readonly config?: Readonly<Record<string, unknown>>;
  /** The content of `policy.yaml`. `undefined`: no such file is written. */
  readonly policy?: string | Uint8Array;
  /** The gateway's environment, apart from what its own process needs. */
  readonly env?: Readonly<Record<string, string>>;
}

/**
 * Runs the compiled `chaperone run` with a configuration that may be wrong,
 * with its input already closed, and resolves with how it ended: a gateway
 * that does start exits at once, with 0.
 */
export async function attemptStart(options: StartAttemptOptions): Promise<StartAttempt> {
  const main = await loadMain();
  mkdirSync(options.directory, { recursive: true });
  const fake = fakeUpstreamCommand({});
  const configFile = join(options.directory, "chaperone.config.yaml");
  writeFileSync(
    configFile,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml" },
      actor: { id: "attacker" },
      store: { driver: "memory" },
      ...options.config,
    }),
  );
  if (options.policy !== undefined) {
    writeFileSync(join(options.directory, "policy.yaml"), options.policy);
  }
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  stdout.on("data", (chunk: Buffer) => out.push(chunk));
  stderr.on("data", (chunk: Buffer) => err.push(chunk));
  stdin.end();
  const code = await main(["run", "--config", configFile], {
    env: {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
      ),
      ...options.env,
    },
    cwd: options.directory,
    stdin,
    stdout,
    stderr,
    onSignal: () => () => undefined,
    onFatal: () => () => undefined,
    exit: () => undefined,
  });
  const text = Buffer.concat(err).toString("utf8");
  return {
    code,
    stdout: Buffer.concat(out).toString("utf8"),
    stderr: text,
    started: text.includes('"msg":"gateway started"'),
  };
}

/** A JSON-RPC request. */
export function request(id: number, method: string, params?: unknown): unknown {
  return { jsonrpc: "2.0", id, method, ...(params === undefined ? {} : { params }) };
}

/** Matches the response to the request with this id. */
export function responseTo(id: number): (line: OutputLine) => boolean {
  return (line) =>
    typeof line.message === "object" &&
    line.message !== null &&
    (line.message as Record<string, unknown>)["id"] === id;
}
