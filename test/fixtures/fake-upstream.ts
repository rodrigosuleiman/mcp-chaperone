/**
 * A scriptable stand-in for an MCP server, for tests.
 *
 * Run as a process (`node test/fixtures/fake-upstream.ts`), it speaks
 * newline-delimited JSON-RPC on stdio and does exactly what its script says:
 * answer a method with a fixed result, echo the exact bytes it received, stay
 * silent, answer late, send messages nobody asked for, write to stderr, emit
 * an oversized or malformed line, report its own environment, start a process
 * of its own, exit or refuse to exit. It records every line it receives, so a test can prove what did
 * and what did not reach it.
 *
 * The script is a JSON document passed in the `FAKE_UPSTREAM_SCRIPT`
 * environment variable, or in a file named by `FAKE_UPSTREAM_SCRIPT_FILE`.
 *
 * This file deliberately shares no code with `src/`: a fixture that reused
 * the framing or classification under test could not contradict it. It uses
 * only erasable TypeScript syntax, so Node.js runs it without a build step.
 */
import { spawn } from "node:child_process";
import { appendFileSync, readFileSync, realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

/** Environment variable holding the script as JSON text. */
export const SCRIPT_ENV = "FAKE_UPSTREAM_SCRIPT";
/** Environment variable holding the path of a file with the script as JSON text. */
export const SCRIPT_FILE_ENV = "FAKE_UPSTREAM_SCRIPT_FILE";
/** Exit code used when the script is missing or invalid. */
export const SCRIPT_ERROR_EXIT_CODE = 2;
/** Method of the notification written by the `spawn` action, with `params.pid` of the new process. */
export const SPAWNED_METHOD = "notifications/fake/spawned";
/** Method of the notification written by the `huge` action. */
export const HUGE_LINE_METHOD = "notifications/fake/padding";

const HUGE_LINE_PREFIX = `{"jsonrpc":"2.0","method":"${HUGE_LINE_METHOD}","params":{"pad":"`;
const HUGE_LINE_SUFFIX = `"}}`;
/** Smallest line the `huge` action can produce, in bytes, without the line feed. */
export const HUGE_LINE_MIN_BYTES = HUGE_LINE_PREFIX.length + HUGE_LINE_SUFFIX.length;

const SIGNALS = ["SIGTERM", "SIGKILL", "SIGINT"] as const;
export type FakeUpstreamSignal = (typeof SIGNALS)[number];

/**
 * One step of a rule. Steps that answer the incoming message (`result`,
 * `error`, `echo`, `inspect`, `transcript`) reuse its id and do nothing when
 * it has none.
 */
export type FakeUpstreamAction =
  /** Answer with a fixed result. */
  | { readonly type: "result"; readonly result: unknown }
  /** Answer with a JSON-RPC error. */
  | {
      readonly type: "error";
      readonly error: { readonly code: number; readonly message: string; readonly data?: unknown };
    }
  /** Answer with `{ line }`: the exact bytes of the received line, base64-encoded. */
  | { readonly type: "echo" }
  /** Answer with `{ pid, argv, cwd, env }` of this process. */
  | { readonly type: "inspect" }
  /** Answer with `{ lines }`: every line received so far, base64-encoded, this one included. */
  | { readonly type: "transcript" }
  /** Wait before the next step. Other messages are handled meanwhile. */
  | { readonly type: "delay"; readonly ms: number }
  /** Write any JSON value as a line: a notification, a request, a response with an id nobody used. */
  | { readonly type: "send"; readonly message: unknown }
  /** Write text as is, followed by a line feed. For lines that are not valid JSON. */
  | { readonly type: "raw"; readonly text: string }
  /**
   * Write a notification that is exactly `bytes` bytes long, not counting the
   * line feed. With `newline: false` the line is never terminated.
   */
  | { readonly type: "huge"; readonly bytes: number; readonly newline?: boolean }
  /** Write text to stderr, followed by a line feed. */
  | { readonly type: "stderr"; readonly text: string }
  /**
   * Start another fake upstream with its own `script`, as a server launched
   * through a wrapper would. It shares this process's stdout and stderr and
   * its process group, has no stdin, and is left running when this process
   * ends. Its pid is announced in a `notifications/fake/spawned` notification
   * once it has started.
   */
  | { readonly type: "spawn"; readonly script: FakeUpstreamScript }
  /** Flush what was written so far and exit with this code. */
  | { readonly type: "exit"; readonly code: number }
  /** Send a signal to this process. */
  | { readonly type: "kill"; readonly signal: FakeUpstreamSignal };

export interface FakeUpstreamRule {
  /** Exact method name to match. Without it the rule matches every line, valid JSON or not. */
  readonly method?: string;
  /** Apply the rule this many times, then let later rules match. Default: no limit. */
  readonly times?: number;
  /** Steps to run, in order. An empty list means: receive and stay silent. */
  readonly do: readonly FakeUpstreamAction[];
}

export interface FakeUpstreamScript {
  /** Steps run once at startup. Steps that answer a message are not allowed here. */
  readonly onStart?: readonly FakeUpstreamAction[];
  /** Checked in order for each received line; the first match wins. No match: stay silent. */
  readonly rules?: readonly FakeUpstreamRule[];
  /**
   * Exit with `code` on receiving line number `messages`. That line is
   * recorded but not answered, so requests can be left pending.
   */
  readonly exitAfter?: { readonly messages: number; readonly code: number };
  /** Do not exit on SIGTERM. Each ignored signal is reported on stderr. */
  readonly ignoreSigterm?: boolean;
  /** `stay` keeps the process alive after stdin closes, and says so on stderr. Default: `exit`. */
  readonly onStdinEnd?: "exit" | "stay";
  /** Append every received line to this file, as JSON lines `{ "line": "<base64>" }`. */
  readonly recordFile?: string;
}

/** Text written to stderr for each SIGTERM ignored because of `ignoreSigterm`. */
export const IGNORING_SIGTERM_TEXT = "fake-upstream: ignoring SIGTERM";
/** Text written to stderr when stdin closes under `onStdinEnd: "stay"`. */
export const STAYING_ALIVE_TEXT = "fake-upstream: stdin closed, staying alive";

const FAKE_UPSTREAM_PATH = fileURLToPath(import.meta.url);

/** How to start the fake upstream with `script`: pass these to `spawn`, or to the gateway under test. */
export function fakeUpstreamCommand(script: FakeUpstreamScript): {
  command: string;
  args: string[];
  env: Record<string, string>;
} {
  return {
    command: process.execPath,
    args: [FAKE_UPSTREAM_PATH],
    env: { [SCRIPT_ENV]: JSON.stringify(script) },
  };
}

// --- Script validation -------------------------------------------------------

type JsonObject = Record<string, unknown>;

function fail(path: string, problem: string): never {
  throw new Error(`invalid script: ${path}: ${problem}`);
}

function asObject(value: unknown, path: string, allowed: readonly string[]): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail(path, "must be an object");
  }
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      fail(`${path}.${key}`, "unknown key");
    }
  }
  return value as JsonObject;
}

function asArray(value: unknown, path: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    fail(path, "must be an array");
  }
  return value as readonly unknown[];
}

function asString(value: unknown, path: string): string {
  if (typeof value !== "string") {
    fail(path, "must be a string");
  }
  return value;
}

function asInteger(value: unknown, path: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    fail(path, `must be an integer from ${String(min)} to ${String(max)}`);
  }
  return value;
}

function asBoolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") {
    fail(path, "must be a boolean");
  }
  return value;
}

const ANSWERING: ReadonlySet<string> = new Set([
  "result",
  "error",
  "echo",
  "inspect",
  "transcript",
]);

function parseAction(value: unknown, path: string, atStart: boolean): FakeUpstreamAction {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail(path, "must be an object");
  }
  const type = (value as JsonObject)["type"];
  if (typeof type !== "string") {
    fail(`${path}.type`, "must be a string");
  }
  if (atStart && ANSWERING.has(type)) {
    fail(path, `"${type}" answers a message and cannot be used in onStart`);
  }
  switch (type) {
    case "result": {
      const object = asObject(value, path, ["type", "result"]);
      if (!Object.hasOwn(object, "result")) {
        fail(`${path}.result`, "is required");
      }
      return { type, result: object["result"] };
    }
    case "error": {
      const object = asObject(value, path, ["type", "error"]);
      const error = asObject(object["error"], `${path}.error`, ["code", "message", "data"]);
      const code = asInteger(
        error["code"],
        `${path}.error.code`,
        Number.MIN_SAFE_INTEGER,
        Number.MAX_SAFE_INTEGER,
      );
      const message = asString(error["message"], `${path}.error.message`);
      return Object.hasOwn(error, "data")
        ? { type, error: { code, message, data: error["data"] } }
        : { type, error: { code, message } };
    }
    case "echo":
    case "inspect":
    case "transcript":
      asObject(value, path, ["type"]);
      return { type };
    case "delay": {
      const object = asObject(value, path, ["type", "ms"]);
      return { type, ms: asInteger(object["ms"], `${path}.ms`, 0, 600_000) };
    }
    case "send": {
      const object = asObject(value, path, ["type", "message"]);
      if (!Object.hasOwn(object, "message")) {
        fail(`${path}.message`, "is required");
      }
      return { type, message: object["message"] };
    }
    case "raw": {
      const object = asObject(value, path, ["type", "text"]);
      return { type, text: asString(object["text"], `${path}.text`) };
    }
    case "huge": {
      const object = asObject(value, path, ["type", "bytes", "newline"]);
      const bytes = asInteger(object["bytes"], `${path}.bytes`, HUGE_LINE_MIN_BYTES, 2 ** 31);
      return object["newline"] === undefined
        ? { type, bytes }
        : { type, bytes, newline: asBoolean(object["newline"], `${path}.newline`) };
    }
    case "stderr": {
      const object = asObject(value, path, ["type", "text"]);
      return { type, text: asString(object["text"], `${path}.text`) };
    }
    case "spawn": {
      const object = asObject(value, path, ["type", "script"]);
      let script: FakeUpstreamScript;
      try {
        script = parseScript(object["script"]);
      } catch (error) {
        return fail(`${path}.script`, (error as Error).message);
      }
      return { type, script };
    }
    case "exit": {
      const object = asObject(value, path, ["type", "code"]);
      return { type, code: asInteger(object["code"], `${path}.code`, 0, 255) };
    }
    case "kill": {
      const object = asObject(value, path, ["type", "signal"]);
      const signal = SIGNALS.find((name) => name === object["signal"]);
      if (signal === undefined) {
        fail(`${path}.signal`, `must be one of ${SIGNALS.join(", ")}`);
      }
      return { type, signal };
    }
    default:
      return fail(`${path}.type`, "unknown action type");
  }
}

function parseActions(value: unknown, path: string, atStart: boolean): FakeUpstreamAction[] {
  return asArray(value, path).map((item, index) =>
    parseAction(item, `${path}[${String(index)}]`, atStart),
  );
}

function parseRule(value: unknown, path: string): FakeUpstreamRule {
  const object = asObject(value, path, ["method", "times", "do"]);
  return {
    ...(object["method"] === undefined
      ? {}
      : { method: asString(object["method"], `${path}.method`) }),
    ...(object["times"] === undefined
      ? {}
      : { times: asInteger(object["times"], `${path}.times`, 1, Number.MAX_SAFE_INTEGER) }),
    do: parseActions(object["do"], `${path}.do`, false),
  };
}

/** Checks a parsed JSON value against the script format. Throws with the path of the first problem. */
export function parseScript(value: unknown): FakeUpstreamScript {
  const object = asObject(value, "script", [
    "onStart",
    "rules",
    "exitAfter",
    "ignoreSigterm",
    "onStdinEnd",
    "recordFile",
  ]);
  const script: {
    -readonly [Key in keyof FakeUpstreamScript]: FakeUpstreamScript[Key];
  } = {};
  if (object["onStart"] !== undefined) {
    script.onStart = parseActions(object["onStart"], "script.onStart", true);
  }
  if (object["rules"] !== undefined) {
    script.rules = asArray(object["rules"], "script.rules").map((rule, index) =>
      parseRule(rule, `script.rules[${String(index)}]`),
    );
  }
  if (object["exitAfter"] !== undefined) {
    const exitAfter = asObject(object["exitAfter"], "script.exitAfter", ["messages", "code"]);
    script.exitAfter = {
      messages: asInteger(
        exitAfter["messages"],
        "script.exitAfter.messages",
        1,
        Number.MAX_SAFE_INTEGER,
      ),
      code: asInteger(exitAfter["code"], "script.exitAfter.code", 0, 255),
    };
  }
  if (object["ignoreSigterm"] !== undefined) {
    script.ignoreSigterm = asBoolean(object["ignoreSigterm"], "script.ignoreSigterm");
  }
  if (object["onStdinEnd"] !== undefined) {
    const mode = object["onStdinEnd"];
    if (mode !== "exit" && mode !== "stay") {
      fail("script.onStdinEnd", 'must be "exit" or "stay"');
    }
    script.onStdinEnd = mode;
  }
  if (object["recordFile"] !== undefined) {
    script.recordFile = asString(object["recordFile"], "script.recordFile");
  }
  return script;
}

/** Reads and validates the script named by the environment. Throws when it is missing or invalid. */
export function loadScript(env: Readonly<Record<string, string | undefined>>): FakeUpstreamScript {
  const inline = env[SCRIPT_ENV];
  const file = env[SCRIPT_FILE_ENV];
  if (inline !== undefined && file !== undefined) {
    throw new Error(`set ${SCRIPT_ENV} or ${SCRIPT_FILE_ENV}, not both`);
  }
  let text: string;
  if (inline !== undefined) {
    text = inline;
  } else if (file !== undefined) {
    try {
      text = readFileSync(file, "utf8");
    } catch {
      throw new Error(`cannot read the script file named by ${SCRIPT_FILE_ENV}`);
    }
  } else {
    throw new Error(`no script: set ${SCRIPT_ENV} or ${SCRIPT_FILE_ENV}`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("invalid script: not valid JSON");
  }
  return parseScript(value);
}

// --- The process ---------------------------------------------------------------

const LF = 0x0a;
const HUGE_CHUNK_BYTES = 64 * 1024;

function run(script: FakeUpstreamScript): void {
  const rules = (script.rules ?? []).map((rule) => ({ rule, uses: 0 }));
  const received: Buffer[] = [];
  let stopped = false;
  let outputBroken = false;
  let outputTail: Promise<void> = Promise.resolve();

  // The reader going away is not this process's problem to report.
  process.stdout.on("error", () => {
    outputBroken = true;
  });

  function writeChunk(chunk: string | Uint8Array): Promise<void> {
    return new Promise((resolve) => {
      if (outputBroken) {
        resolve();
        return;
      }
      process.stdout.write(chunk, () => {
        resolve();
      });
    });
  }

  /** Runs output tasks one at a time, so that lines are never interleaved. */
  function enqueue(task: () => Promise<void>): Promise<void> {
    outputTail = outputTail.then(task);
    return outputTail;
  }

  function writeLine(text: string): Promise<void> {
    return enqueue(() => writeChunk(`${text}\n`));
  }

  function writeHuge(bytes: number, newline: boolean): Promise<void> {
    return enqueue(async () => {
      await writeChunk(HUGE_LINE_PREFIX);
      let remaining = bytes - HUGE_LINE_MIN_BYTES;
      const block = "x".repeat(HUGE_CHUNK_BYTES);
      while (remaining > 0) {
        const size = Math.min(remaining, HUGE_CHUNK_BYTES);
        await writeChunk(size === HUGE_CHUNK_BYTES ? block : block.slice(0, size));
        remaining -= size;
      }
      await writeChunk(newline ? `${HUGE_LINE_SUFFIX}\n` : HUGE_LINE_SUFFIX);
    });
  }

  async function terminate(code: number): Promise<never> {
    stopped = true;
    await outputTail;
    process.exit(code);
  }

  async function perform(
    actions: readonly FakeUpstreamAction[],
    line: Buffer | undefined,
    id: string | number | undefined,
  ): Promise<void> {
    const answer = async (body: JsonObject): Promise<void> => {
      if (id !== undefined) {
        await writeLine(JSON.stringify({ jsonrpc: "2.0", id, ...body }));
      }
    };
    for (const action of actions) {
      if (stopped) {
        return;
      }
      switch (action.type) {
        case "result":
          await answer({ result: action.result });
          break;
        case "error":
          await answer({ error: action.error });
          break;
        case "echo":
          await answer({ result: { line: (line ?? Buffer.alloc(0)).toString("base64") } });
          break;
        case "inspect":
          await answer({
            result: {
              pid: process.pid,
              argv: process.argv.slice(2),
              cwd: process.cwd(),
              env: { ...process.env },
            },
          });
          break;
        case "transcript":
          await answer({ result: { lines: received.map((item) => item.toString("base64")) } });
          break;
        case "delay":
          await new Promise((resolve) => setTimeout(resolve, action.ms));
          break;
        case "send":
          await writeLine(JSON.stringify(action.message));
          break;
        case "raw":
          await writeLine(action.text);
          break;
        case "huge":
          await writeHuge(action.bytes, action.newline ?? true);
          break;
        case "stderr":
          process.stderr.write(`${action.text}\n`);
          break;
        case "spawn": {
          const child = spawn(process.execPath, [FAKE_UPSTREAM_PATH], {
            env: { ...process.env, [SCRIPT_ENV]: JSON.stringify(action.script) },
            stdio: ["ignore", "inherit", "inherit"],
          });
          await new Promise<void>((resolve, reject) => {
            child.once("spawn", resolve);
            child.once("error", reject);
          });
          // The new process does not keep this one alive: this one still ends when its stdin closes.
          child.unref();
          await writeLine(
            JSON.stringify({ jsonrpc: "2.0", method: SPAWNED_METHOD, params: { pid: child.pid } }),
          );
          break;
        }
        case "exit":
          await terminate(action.code);
          break;
        case "kill":
          await outputTail;
          process.kill(process.pid, action.signal);
          break;
      }
    }
  }

  function handleLine(line: Buffer): void {
    if (stopped || line.length === 0) {
      return;
    }
    received.push(line);
    if (script.recordFile !== undefined) {
      appendFileSync(script.recordFile, `${JSON.stringify({ line: line.toString("base64") })}\n`);
    }
    if (script.exitAfter !== undefined && received.length >= script.exitAfter.messages) {
      void terminate(script.exitAfter.code);
      return;
    }

    let method: string | undefined;
    let id: string | number | undefined;
    try {
      const value: unknown = JSON.parse(line.toString("utf8"));
      if (typeof value === "object" && value !== null && !Array.isArray(value)) {
        const message = value as JsonObject;
        if (typeof message["method"] === "string") {
          method = message["method"];
        }
        if (typeof message["id"] === "string" || typeof message["id"] === "number") {
          id = message["id"];
        }
      }
    } catch {
      // Not JSON: only rules without a method can match it.
    }

    const match = rules.find(
      ({ rule, uses }) =>
        (rule.method === undefined || rule.method === method) &&
        (rule.times === undefined || uses < rule.times),
    );
    if (match !== undefined) {
      match.uses += 1;
      void perform(match.rule.do, line, id);
    }
  }

  if (script.ignoreSigterm === true) {
    process.on("SIGTERM", () => {
      process.stderr.write(`${IGNORING_SIGTERM_TEXT}\n`);
    });
  }

  let pending: Buffer[] = [];
  process.stdin.on("data", (chunk: Buffer) => {
    let start = 0;
    for (let end = chunk.indexOf(LF); end !== -1; end = chunk.indexOf(LF, start)) {
      pending.push(chunk.subarray(start, end));
      handleLine(Buffer.concat(pending));
      pending = [];
      start = end + 1;
    }
    if (start < chunk.length) {
      pending.push(chunk.subarray(start));
    }
  });
  process.stdin.on("end", () => {
    if (script.onStdinEnd === "stay") {
      setInterval(() => undefined, 2 ** 30);
      process.stderr.write(`${STAYING_ALIVE_TEXT}\n`);
    }
  });

  void perform(script.onStart ?? [], undefined, undefined);
}

function main(): void {
  let script: FakeUpstreamScript;
  try {
    script = loadScript(process.env);
  } catch (error) {
    process.stderr.write(`fake-upstream: ${(error as Error).message}\n`);
    process.exitCode = SCRIPT_ERROR_EXIT_CODE;
    return;
  }
  run(script);
}

const entry = process.argv[1];
if (entry !== undefined && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  main();
}
