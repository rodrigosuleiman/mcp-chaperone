import { afterEach, describe, expect, it, vi } from "vitest";

import { USAGE_ERROR_TEXT } from "../../../src/cli/main.js";
import { FLUSH_TIMEOUT_MS } from "../../../src/cli/pipes.js";
import { VERSION } from "../../../src/version.js";

interface Run {
  exitCode: typeof process.exitCode;
  exits: unknown[];
  stdout: string;
  stderr: string;
}

type WriteArgs = [chunk: unknown, callback?: unknown];

/** Records what is written and reports each write as done, like a stream that is keeping up. */
function recorder(sink: string[]): (...args: WriteArgs) => boolean {
  return (chunk, callback) => {
    sink.push(String(chunk));
    if (typeof callback === "function") {
      (callback as () => void)();
    }
    return true;
  };
}

/** Loads the executable entry point in-process with a controlled `process.argv`. */
async function runBin(args: readonly string[]): Promise<Run> {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(process.stdout, "write").mockImplementation(recorder(out));
  vi.spyOn(process.stderr, "write").mockImplementation(recorder(err));
  const exit = vi.spyOn(process, "exit").mockReturnValue(undefined as never);
  process.argv = ["node", "chaperone", ...args];
  vi.resetModules();
  await import("../../../src/cli/bin.js");
  return {
    exitCode: process.exitCode,
    exits: exit.mock.calls.map((call) => call[0]),
    stdout: out.join(""),
    stderr: err.join(""),
  };
}

describe("bin", () => {
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  });

  it("skips the runtime and script paths, writes the version to stdout and exits 0", async () => {
    expect(await runBin(["--version"])).toEqual({
      exitCode: 0,
      exits: [0],
      stdout: `${VERSION}\n`,
      stderr: "",
    });
  });

  it("writes usage errors to stderr only and exits 64", async () => {
    expect(await runBin(["--nope"])).toEqual({
      exitCode: 64,
      exits: [64],
      stdout: "",
      stderr: USAGE_ERROR_TEXT,
    });
  });

  it("exits only after stdout and then stderr have taken everything written to them", async () => {
    const order: string[] = [];
    const callbacks: (() => void)[] = [];
    const hold =
      (name: string) =>
      (chunk: unknown, callback?: unknown): boolean => {
        if (chunk === "" && typeof callback === "function") {
          order.push(name);
          callbacks.push(callback as () => void);
        }
        return true;
      };
    vi.spyOn(process.stdout, "write").mockImplementation(hold("stdout"));
    vi.spyOn(process.stderr, "write").mockImplementation(hold("stderr"));
    const exit = vi.spyOn(process, "exit").mockReturnValue(undefined as never);
    process.argv = ["node", "chaperone", "--version"];
    vi.resetModules();
    await import("../../../src/cli/bin.js");

    expect(order).toEqual(["stdout"]);
    expect(exit).not.toHaveBeenCalled();
    callbacks[0]?.();
    expect(order).toEqual(["stdout", "stderr"]);
    expect(exit).not.toHaveBeenCalled();
    callbacks[1]?.();
    expect(exit.mock.calls).toEqual([[0]]);
  });

  it("exits anyway when stdout or stderr have not taken everything in time", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    // Readers that never take what is written: the callbacks are never called.
    const never = (): boolean => true;
    vi.spyOn(process.stdout, "write").mockImplementation(never);
    vi.spyOn(process.stderr, "write").mockImplementation(never);
    const exit = vi.spyOn(process, "exit").mockReturnValue(undefined as never);
    process.argv = ["node", "chaperone", "--nope"];
    vi.resetModules();
    await import("../../../src/cli/bin.js");

    expect(process.exitCode).toBe(64);
    vi.advanceTimersByTime(FLUSH_TIMEOUT_MS - 1);
    expect(exit).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(exit.mock.calls).toEqual([[64]]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("stops waiting for the streams once they have taken everything", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const run = await runBin(["--version"]);

    expect(run.exits).toEqual([0]);
    // Nothing is left behind that could end the process a second time.
    expect(vi.getTimerCount()).toBe(0);
  });

  it("gives the commands the environment, the working directory and the standard streams", async () => {
    vi.resetModules();
    const main = vi.fn<(argv: readonly string[], deps: Record<string, unknown>) => Promise<number>>(
      () => Promise.resolve(0),
    );
    vi.doMock("../../../src/cli/main.js", () => ({ main }));
    vi.spyOn(process.stdout, "write").mockImplementation(recorder([]));
    vi.spyOn(process.stderr, "write").mockImplementation(recorder([]));
    const exit = vi.spyOn(process, "exit").mockReturnValue(undefined as never);
    process.argv = ["node", "chaperone", "run", "--", "server"];
    await import("../../../src/cli/bin.js");
    vi.doUnmock("../../../src/cli/main.js");

    expect(main).toHaveBeenCalledOnce();
    const [argv, deps] = main.mock.calls[0] ?? [];
    expect(argv).toEqual(["run", "--", "server"]);
    expect(deps).toMatchObject({
      env: process.env,
      cwd: process.cwd(),
      stdin: process.stdin,
      stdout: process.stdout,
      stderr: process.stderr,
    });

    // Signals and unhandled errors are taken from, and given back to, the process.
    const onSignal = deps?.["onSignal"] as (signal: string, handler: () => void) => () => void;
    const onFatal = deps?.["onFatal"] as (handler: (error: unknown) => void) => () => void;
    const exitNow = deps?.["exit"] as (code: number) => void;
    const signalHandler = vi.fn();
    const fatalHandler = vi.fn();
    const before = {
      sigterm: process.listenerCount("SIGTERM"),
      exception: process.listenerCount("uncaughtException"),
      rejection: process.listenerCount("unhandledRejection"),
    };
    const removeSignal = onSignal("SIGTERM", signalHandler);
    const removeFatal = onFatal(fatalHandler);
    expect(process.listeners("SIGTERM")).toContain(signalHandler);
    expect(process.listeners("uncaughtException")).toContain(fatalHandler);
    expect(process.listeners("unhandledRejection")).toContain(fatalHandler);
    removeSignal();
    removeFatal();
    expect({
      sigterm: process.listenerCount("SIGTERM"),
      exception: process.listenerCount("uncaughtException"),
      rejection: process.listenerCount("unhandledRejection"),
    }).toEqual(before);

    exit.mockClear();
    exitNow(3);
    expect(exit.mock.calls).toEqual([[3]]);
  });
});
