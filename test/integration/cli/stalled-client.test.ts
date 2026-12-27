/**
 * The compiled gateway in front of a client that stops reading its output
 * without closing it. The gateway must still end: on a signal, and when the
 * upstream goes away.
 *
 * The shared harness always reads what the program writes, so these tests
 * start the gateway themselves and leave its stdout alone.
 */
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { UPSTREAM_STDERR_PREFIX } from "../../../src/upstream/index.js";
import type { FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import { ALLOW_ALL_POLICY } from "../../fixtures/enforcement.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 15_000;
const GRACE_MS = 200;
/** The gateway only ends after its grace periods have run out, several of them in a row. */
const TEST_MS = 60_000;
const STALLED_TEXT = "the client stopped reading: output still owed to it was discarded";
const scratch = mkdtempSync(join(tmpdir(), "stalled-client-test-"));
let counter = 0;

interface Exit {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
}

interface Gateway {
  readonly child: ChildProcessWithoutNullStreams;
  readonly upstreamPid: number;
  /** Resolves once a line of the gateway's stderr satisfies `predicate`. */
  stderrLine(predicate: (line: string) => boolean): Promise<string>;
  /** The JSON records the gateway logged so far. */
  logs(): Record<string, unknown>[];
  /** How the gateway ended. Fails when it does not end. */
  exited(): Promise<Exit>;
  /** What the gateway had written to stdout and the client never read. Only once it has ended. */
  unread(): Promise<string>;
}

const children: ChildProcessWithoutNullStreams[] = [];
const strays: number[] = [];

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Resolves once `probe` holds. The deadline only guards against waiting forever. */
async function until(probe: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (!probe()) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** Starts the compiled gateway with a client that never reads its stdout. */
async function startGateway(script: FakeUpstreamScript): Promise<Gateway> {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const fake = fakeUpstreamCommand(script);
  const file = join(directory, "chaperone.config.yaml");
  // JSON is YAML: the script travels as is.
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: {
        name: "fake",
        command: fake.command,
        args: fake.args,
        env: fake.env,
        shutdown_grace_ms: GRACE_MS,
      },
      policy: { path: "policy.yaml" },
      actor: { id: "tester" },
      store: { driver: "memory" },
    }),
  );
  // These tests are about the process and its streams: the policy allows every call.
  writeFileSync(join(directory, "policy.yaml"), ALLOW_ALL_POLICY);

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const child = spawn(process.execPath, [BIN, "run", "--config", file], {
    env,
    stdio: ["pipe", "pipe", "pipe"],
  });
  children.push(child);
  // The client does not read: whatever the gateway writes stays in the pipe
  // for as long as the gateway runs. Node.js empties the pipe by itself once
  // the process has ended, which is when the listener below gets what was left.
  let unread = "";
  let stdoutEnded = false;
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    unread += chunk;
  });
  child.stdout.once("end", () => {
    stdoutEnded = true;
  });
  child.stdout.pause();
  child.stdin.on("error", () => undefined);

  const lines: string[] = [];
  let partial = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    const parts = (partial + chunk).split("\n");
    partial = parts.pop() ?? "";
    lines.push(...parts);
  });
  let exit: Exit | undefined;
  child.once("exit", (code, signal) => {
    exit = { code, signal };
  });

  const stderrLine = async (predicate: (line: string) => boolean): Promise<string> => {
    let found: string | undefined;
    await until(() => {
      found = lines.find(predicate);
      return found !== undefined;
    }, "a line on the gateway's stderr");
    return found ?? "";
  };
  const started = await stderrLine((line) => line.includes('"gateway started"'));
  const upstreamPid = (JSON.parse(started) as { pid: number }).pid;
  strays.push(upstreamPid);

  return {
    child,
    upstreamPid,
    stderrLine,
    logs: () =>
      lines.flatMap((line) =>
        line.startsWith("{") ? [JSON.parse(line) as Record<string, unknown>] : [],
      ),
    exited: async () => {
      await until(() => exit !== undefined, "the gateway to exit");
      return exit ?? { code: null, signal: null };
    },
    unread: async () => {
      await until(() => stdoutEnded, "the end of the gateway's stdout");
      return unread;
    },
  };
}

function messagesOf(logs: readonly Record<string, unknown>[]): unknown[] {
  return logs.map((record) => record["msg"]);
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const child of children.splice(0)) {
    if (child.exitCode === null && child.signalCode === null) {
      const closed = new Promise((resolve) => child.once("close", resolve));
      child.stdout.resume();
      child.kill("SIGKILL");
      await closed;
    }
  }
  for (const pid of strays.splice(0)) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already gone, as it should be.
    }
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("chaperone run: a client that stopped reading without closing its end", () => {
  it(
    "exits on SIGTERM while the upstream's output is held up by the client",
    async () => {
      // Far more than the pipe to the client and the buffers on the way can hold.
      const flood = Array.from({ length: 8 }, () => ({ type: "huge" as const, bytes: 256 * 1024 }));
      const gateway = await startGateway({
        rules: [{ method: "fake/flood", do: [{ type: "stderr", text: "flooding" }, ...flood] }],
        ignoreSigterm: true,
      });
      gateway.child.stdin.write('{"jsonrpc":"2.0","method":"fake/flood"}\n');
      // The upstream has the request, so its output is on the way whatever happens next.
      await gateway.stderrLine((line) => line === `${UPSTREAM_STDERR_PREFIX}flooding`);

      gateway.child.kill("SIGTERM");

      expect(await gateway.exited()).toEqual({ code: 0, signal: null });
      await until(() => !isAlive(gateway.upstreamPid), "the upstream to be gone");
      expect(messagesOf(gateway.logs())).toEqual(
        expect.arrayContaining(["signal received, shutting down", STALLED_TEXT, "gateway stopped"]),
      );
      expect(gateway.logs().find((record) => record["msg"] === STALLED_TEXT)).toMatchObject({
        level: "warn",
        component: "proxy",
      });
    },
    TEST_MS,
  );

  it(
    "exits with the upstream's code when it ends with more tool calls pending than the client's pipe holds answers",
    async () => {
      const calls = 1000;
      // Long ids make the answers add up to several times what fits between gateway and client.
      const idOf = (index: number): string => `${"x".repeat(240)}-${String(index)}`;
      const gateway = await startGateway({
        // An upstream that never wrote anything would be reported as one that failed to start.
        onStart: [
          { type: "send", message: { jsonrpc: "2.0", method: "notifications/fake/ready" } },
        ],
        rules: [
          { method: "tools/call", do: [] },
          { method: "fake/quit", do: [{ type: "exit", code: 3 }] },
        ],
      });
      let input = "";
      for (let index = 0; index < calls; index += 1) {
        input += `${JSON.stringify({ jsonrpc: "2.0", id: idOf(index), method: "tools/call", params: { name: "slow" } })}\n`;
      }
      gateway.child.stdin.write(`${input}{"jsonrpc":"2.0","method":"fake/quit"}\n`);

      expect(await gateway.exited()).toEqual({ code: 3, signal: null });
      const logs = gateway.logs();
      expect(logs.find((record) => record["msg"] === "the upstream exited")).toMatchObject({
        code: 3,
        failedCalls: calls,
      });
      expect(messagesOf(logs)).toContain(STALLED_TEXT);

      // What did reach the pipe is protocol only: the relayed notification, then
      // answers in the order of the calls, cut off where the client stopped taking them.
      const unread = (await gateway.unread()).split("\n");
      const complete = unread.slice(0, -1).map((line) => JSON.parse(line) as unknown);
      expect(complete.length).toBeGreaterThan(1);
      expect(complete.length).toBeLessThan(calls + 1);
      expect(complete[0]).toEqual({ jsonrpc: "2.0", method: "notifications/fake/ready" });
      expect(complete.slice(1)).toEqual(
        complete.slice(1).map((_, index) => ({
          jsonrpc: "2.0",
          id: idOf(index),
          error: { code: -32603, message: "upstream exited" },
        })),
      );
    },
    TEST_MS,
  );
});
