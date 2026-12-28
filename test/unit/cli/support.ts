/** Stand-ins for the process a command runs in, shared by the command-line tests. */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";

import type { ShutdownSignal } from "../../../src/cli/deps.js";
import type { RunDeps } from "../../../src/cli/run.js";
import type { PolicyWatch, PolicyWatchOptions } from "../../../src/policy/index.js";
import type { ProxyExit, RunningProxy, StartProxyOptions } from "../../../src/proxy/index.js";
import { createMemoryStore } from "../../../src/store/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";

/** The message of the log records that carry an audit event of the memory store. */
export const AUDIT_EVENT_MESSAGE = "audit event";

export const INSTANCE = "00000000-0000-4000-8000-000000000001";
export const NOW = 1_800_000_000_000;

export interface FakeProcess {
  readonly deps: RunDeps;
  readonly stdin: PassThrough;
  readonly stdoutStream: PassThrough;
  readonly stderrStream: PassThrough;
  stdout(): string;
  stderr(): string;
  /**
   * The JSON log records written to stderr so far, without the audit events
   * the memory store has written out. Lines that are not JSON are skipped.
   */
  logs(): Record<string, unknown>[];
  /** The audit events written to stderr so far, as the records carry them. */
  auditEvents(): Record<string, unknown>[];
  /** Delivers a signal to the handlers registered for it. */
  signal(signal: ShutdownSignal): void;
  /** Reports an error nobody handled. */
  fatal(error: unknown): void;
  /** Codes `exit` was called with. */
  readonly exits: number[];
  /** How many signal and fatal-error handlers are registered right now. */
  handlers(): number;
}

export function fakeProcess(overrides: Partial<RunDeps> = {}): FakeProcess {
  const stdin = new PassThrough();
  const stdoutStream = new PassThrough();
  const stderrStream = new PassThrough();
  let stdout = "";
  let stderr = "";
  stdoutStream.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
  stderrStream.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
  const signalHandlers = new Map<ShutdownSignal, Set<() => void>>();
  const fatalHandlers = new Set<(error: unknown) => void>();
  const exits: number[] = [];
  const records = (): Record<string, unknown>[] =>
    stderr
      .split("\n")
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  return {
    stdin,
    stdoutStream,
    stderrStream,
    stdout: () => stdout,
    stderr: () => stderr,
    logs: () => records().filter((record) => record["msg"] !== AUDIT_EVENT_MESSAGE),
    auditEvents: () =>
      records()
        .filter((record) => record["msg"] === AUDIT_EVENT_MESSAGE)
        .map((record) => record["event"] as Record<string, unknown>),
    signal: (signal) => {
      for (const handler of [...(signalHandlers.get(signal) ?? [])]) {
        handler();
      }
    },
    fatal: (error) => {
      for (const handler of [...fatalHandlers]) {
        handler(error);
      }
    },
    exits,
    handlers: () =>
      fatalHandlers.size + [...signalHandlers.values()].reduce((sum, set) => sum + set.size, 0),
    deps: {
      env: {},
      cwd: "/",
      stdin,
      stdout: stdoutStream,
      stderr: stderrStream,
      onSignal: (signal, handler) => {
        const set = signalHandlers.get(signal) ?? new Set();
        signalHandlers.set(signal, set);
        set.add(handler);
        return () => {
          set.delete(handler);
        };
      },
      onFatal: (handler) => {
        fatalHandlers.add(handler);
        return () => {
          fatalHandlers.delete(handler);
        };
      },
      exit: (code) => {
        exits.push(code);
      },
      startProxy: () => Promise.reject(new Error("no proxy was expected to start")),
      // No test connects to a database unless it asks to.
      openStore: () => createMemoryStore(),
      // No test watches a real directory unless it asks to.
      watchPolicy: () => ({ close: () => undefined }),
      instanceId: () => INSTANCE,
      now: () => NOW,
      ...overrides,
    },
  };
}

export const UPSTREAM_EXIT: UpstreamExit = {
  code: 0,
  signal: null,
  stopRequested: true,
  escalation: "none",
  producedOutput: true,
  failure: undefined,
  abandoned: false,
};

export const PROXY_EXIT: ProxyExit = {
  reason: "client_closed",
  upstream: UPSTREAM_EXIT,
  failedCalls: 0,
  failure: undefined,
};

export interface FakeProxy {
  /** Pass as `startProxy`. */
  readonly start: (options: StartProxyOptions) => Promise<RunningProxy>;
  /** The options of each start, in order. */
  readonly started: StartProxyOptions[];
  /** How often `stop()` was called. */
  stops(): number;
  /** The proxy ends this way. */
  end(exit?: Partial<Omit<ProxyExit, "upstream">> & { upstream?: Partial<UpstreamExit> }): void;
}

export function fakeProxy(): FakeProxy {
  const started: StartProxyOptions[] = [];
  let stops = 0;
  let resolve: (exit: ProxyExit) => void = () => undefined;
  const exited = new Promise<ProxyExit>((done) => {
    resolve = done;
  });
  return {
    started,
    stops: () => stops,
    start: (options) => {
      started.push(options);
      return Promise.resolve({
        pid: 4242,
        era: { era: "unknown", protocolVersion: undefined, clientInfo: undefined },
        exited,
        stop: () => {
          stops += 1;
        },
      });
    },
    end: (exit = {}) => {
      resolve({ ...PROXY_EXIT, ...exit, upstream: { ...UPSTREAM_EXIT, ...exit.upstream } });
    },
  };
}

export interface FakePolicyWatch {
  /** Pass as `watchPolicy`. */
  readonly start: (options: PolicyWatchOptions) => PolicyWatch;
  /** The options of each start, in order. */
  readonly started: PolicyWatchOptions[];
  /** How often the watcher was closed. */
  closes(): number;
}

/** Stands in for the watcher of the policy file: the test decides when the file is read again. */
export function fakePolicyWatch(): FakePolicyWatch {
  const started: PolicyWatchOptions[] = [];
  let closes = 0;
  return {
    started,
    closes: () => closes,
    start: (options) => {
      started.push(options);
      return {
        close: () => {
          closes += 1;
        },
      };
    },
  };
}

export const CONFIG_TEXT = `version: 1
upstream:
  name: demo
  command: server
  args: [--stdio]
policy:
  path: ./policy.yaml
actor:
  id: alice
store:
  driver: memory
`;

export const POLICY_TEXT = "version: 1\ndefault: deny\nrules: []\n";

export interface Workspace {
  /** Writes a configuration file and, unless `policy` is `null`, the policy file next to it. */
  config(text?: string, policy?: string | null): string;
  remove(): void;
}

export function workspace(): Workspace {
  const root = mkdtempSync(join(tmpdir(), "cli-test-"));
  let counter = 0;
  return {
    config: (text = CONFIG_TEXT, policy = POLICY_TEXT) => {
      counter += 1;
      const directory = join(root, `case-${String(counter)}`);
      mkdirSync(directory);
      const file = join(directory, "chaperone.config.yaml");
      writeFileSync(file, text);
      if (policy !== null) {
        writeFileSync(join(directory, "policy.yaml"), policy);
      }
      return file;
    },
    remove: () => {
      rmSync(root, { recursive: true, force: true });
    },
  };
}

/** Lets stream events and promise reactions that are already due run. */
export async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn += 1) {
    await new Promise<void>((done) => {
      setImmediate(done);
    });
  }
}
