import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";

import { afterEach, describe, expect, it } from "vitest";

import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness, HarnessIo } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";

const running: Harness[] = [];

async function track(harness: Promise<Harness>): Promise<Harness> {
  const started = await harness;
  running.push(started);
  return started;
}

afterEach(async () => {
  for (const harness of running.splice(0)) {
    harness.signal("SIGKILL");
    await harness.close().catch(() => undefined);
  }
});

/**
 * A small in-process program: answers each JSON line `{ id, say }` with
 * `{ id, said }`, writes `log` values to stderr, and follows a few commands
 * that make it misbehave.
 */
async function parrot(io: HarnessIo): Promise<number> {
  const lines = createInterface({ input: io.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    const message = JSON.parse(line) as {
      id?: number;
      say?: unknown;
      log?: string;
      raw?: string;
      exit?: number;
      crash?: string;
    };
    if (message.log !== undefined) {
      io.stderr.write(`${message.log}\n`);
    }
    if (message.raw !== undefined) {
      io.stdout.write(message.raw);
    }
    if (message.crash !== undefined) {
      throw new Error(message.crash);
    }
    if (message.exit !== undefined) {
      return message.exit;
    }
    if (message.id !== undefined) {
      io.stdout.write(`${JSON.stringify({ id: message.id, said: message.say })}\n`);
    }
  }
  return 0;
}

function startParrot(): Promise<Harness> {
  return track(startHarness({ kind: "inProcess", run: parrot }));
}

function hasId(id: number): (message: unknown) => boolean {
  return (message) => (message as { id?: unknown }).id === id;
}

async function rejection(promise: Promise<unknown>): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected the promise to reject");
}

describe("harness with an in-process target", () => {
  it("sends messages and resolves expectations by condition", async () => {
    const harness = await startParrot();

    await harness.send({ id: 1, say: "one" });

    expect(await harness.expect(hasId(1))).toEqual({ id: 1, said: "one" });
    expect(harness.pid).toBeUndefined();
    expect(await harness.close()).toEqual({ code: 0, signal: null });
  });

  it("resolves an expectation registered before the message exists", async () => {
    const harness = await startParrot();

    const pending = harness.expect(hasId(2));
    await harness.send({ id: 1, say: "skipped" });
    await harness.send({ id: 2, say: "wanted" });

    expect(await pending).toEqual({ id: 2, said: "wanted" });
  });

  it("gives each message to one expectation only and keeps the ones it skipped", async () => {
    const harness = await startParrot();
    for (const id of [1, 2, 3]) {
      await harness.send({ id, say: `n${String(id)}` });
    }

    expect(await harness.expect(hasId(3))).toEqual({ id: 3, said: "n3" });
    expect(await harness.expect(() => true)).toEqual({ id: 1, said: "n1" });
    expect(await harness.expect(() => true)).toEqual({ id: 2, said: "n2" });
    // All three were taken; the full history is still there.
    const error = await rejection(harness.expect(() => true, { timeoutMs: 50 }));
    expect(error.message).toMatch(/^no matching stdout message within 50 ms\n/);
    expect(harness.messages()).toEqual([
      { id: 1, said: "n1" },
      { id: 2, said: "n2" },
      { id: 3, said: "n3" },
    ]);
  });

  it("serves two waiting expectations in the order they were made", async () => {
    const harness = await startParrot();

    const first = harness.expect(() => true);
    const second = harness.expect(() => true);
    await harness.send({ id: 1, say: "a" });
    await harness.send({ id: 2, say: "b" });

    expect(await first).toEqual({ id: 1, said: "a" });
    expect(await second).toEqual({ id: 2, said: "b" });
  });

  it("times out with the recent output in the error", async () => {
    const harness = await startParrot();
    await harness.send({ id: 1, say: "x".repeat(300), log: "something on stderr" });
    await harness.expect(hasId(1));

    const error = await rejection(harness.expect(hasId(99), { timeoutMs: 50 }));

    expect(error.message).toBe(
      [
        "no matching stdout message within 50 ms",
        "last stdout lines:",
        `  {"id":1,"said":"${"x".repeat(200 - 16)}…`,
        "last stderr lines:",
        "  something on stderr",
      ].join("\n"),
    );
  });

  it("says so when nothing was written at all", async () => {
    const harness = await startParrot();

    const error = await rejection(harness.expectStderr(() => true, { timeoutMs: 50 }));

    expect(error.message).toBe(
      "no matching stderr line within 50 ms\nlast stdout lines:\n  (none)\nlast stderr lines:\n  (none)",
    );
  });

  it("fails an expectation whose predicate throws, and nothing else", async () => {
    const harness = await startParrot();
    const broken = harness.expect(() => {
      throw new Error("bad predicate");
    });
    const brokenText = harness.expect(() => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- on purpose: not an Error
      throw "bad text";
    });
    const fine = harness.expect(hasId(1));

    await harness.send({ id: 1, say: "ok" });

    expect((await rejection(broken)).message).toBe("bad predicate");
    expect((await rejection(brokenText)).message).toBe("bad text");
    expect(await fine).toEqual({ id: 1, said: "ok" });
    // The same for a message that had already arrived, and for stderr.
    await harness.send({ id: 2, say: "kept", log: "a line" });
    await harness.expectStderr((line) => line === "a line");
    const thrower = (): boolean => {
      throw new Error("late");
    };
    expect((await rejection(harness.expect(thrower))).message).toBe("late");
    expect((await rejection(harness.expectStderr(thrower))).message).toBe("late");
    expect(await harness.expect(hasId(2))).toEqual({ id: 2, said: "kept" });
  });

  it("collects stderr lines and waits for one by condition", async () => {
    const harness = await startParrot();

    const pending = harness.expectStderr((line) => line.startsWith("second"));
    await harness.send({ log: "first line" });
    await harness.send({ log: "second line" });

    expect(await pending).toBe("second line");
    // A line that already arrived matches too.
    expect(await harness.expectStderr((line) => line.startsWith("first"))).toBe("first line");
    expect(harness.stderrLines()).toEqual(["first line", "second line"]);
    expect(harness.messages()).toEqual([]);
  });

  it("keeps invalid and unterminated stdout apart from messages", async () => {
    const harness = await startParrot();

    await harness.send({ raw: 'not json\n{"ok":true}\npartial' });
    await harness.expect((message) => (message as { ok?: boolean }).ok === true);

    expect(harness.stdoutLines()).toEqual(["not json", '{"ok":true}']);
    expect(harness.invalidStdoutLines()).toEqual(["not json"]);
    expect(harness.messages()).toEqual([{ ok: true }]);
    expect(harness.unterminatedStdout()).toBe("partial");
  });

  it("writes raw bytes as given, split wherever the test wants", async () => {
    const harness = await startParrot();

    await harness.sendRaw('{"id":1,"say":"caf');
    await harness.sendRaw(Buffer.from('é"}\n{"id":2,"say":"b"}\n', "utf8"));

    expect(await harness.expect(hasId(1))).toEqual({ id: 1, said: "café" });
    expect(await harness.expect(hasId(2))).toEqual({ id: 2, said: "b" });
  });

  it("reports the exit code and rejects expectations once output has ended", async () => {
    const harness = await startParrot();
    const pendingMessage = harness.expect(() => false);
    const pendingLine = harness.expectStderr(() => false);

    await harness.send({ exit: 7 });

    expect(await harness.exited()).toEqual({ code: 7, signal: null });
    expect((await rejection(pendingMessage)).message).toBe(
      "stdout ended before a matching message arrived",
    );
    expect((await rejection(pendingLine)).message).toBe(
      "stderr ended before a matching line arrived",
    );
    expect((await rejection(harness.expect(() => true))).message).toBe(
      "stdout ended before a matching message arrived",
    );
    expect((await rejection(harness.expectStderr(() => true))).message).toBe(
      "stderr ended before a matching line arrived",
    );
    // Closing after the fact reports the same exit, and repeating it changes nothing.
    expect(await harness.close()).toEqual({ code: 7, signal: null });
    expect(await harness.close()).toEqual({ code: 7, signal: null });
  });

  it("closes the input without waiting, which lets the program finish", async () => {
    const harness = await startParrot();

    harness.closeInput();

    expect(await harness.exited()).toEqual({ code: 0, signal: null });
  });

  it("surfaces a crash of the program through exited() and close()", async () => {
    const harness = await startParrot();

    await harness.send({ crash: "boom" });

    expect((await rejection(harness.exited())).message).toBe("boom");
    expect((await rejection(harness.close())).message).toBe("boom");
  });

  it("rejects close() when the program does not finish, and cannot signal it", async () => {
    const stuck = (): Promise<number> => new Promise(() => undefined);
    const harness = await track(startHarness({ kind: "inProcess", run: stuck }));

    expect(harness.signal("SIGTERM")).toBe(false);
    const error = await rejection(harness.close({ timeoutMs: 50 }));

    expect(error.message).toMatch(/^target did not exit within 50 ms of closing its stdin\n/);
  });
});

describe("harness with a binary target", () => {
  it("rejects when the program cannot be started", async () => {
    const error = await rejection(
      startHarness({ kind: "binary", command: "/nonexistent/definitely-not-a-program" }),
    );

    expect((error as NodeJS.ErrnoException).code).toBe("ENOENT");
  });

  it("drives a child process: messages, stderr, pid and exit code", async () => {
    const { command, args, env } = fakeUpstreamCommand({
      rules: [
        {
          method: "ping",
          do: [
            { type: "stderr", text: "got ping" },
            { type: "result", result: {} },
          ],
        },
      ],
      exitAfter: { messages: 2, code: 5 },
    });
    const harness = await track(startHarness({ kind: "binary", command, args, env }));

    await harness.send({ jsonrpc: "2.0", id: 1, method: "ping" });

    expect(await harness.expect(() => true)).toEqual({ jsonrpc: "2.0", id: 1, result: {} });
    expect(await harness.expectStderr((line) => line === "got ping")).toBe("got ping");
    expect(harness.pid).toBeGreaterThan(0);
    await harness.send({ jsonrpc: "2.0", id: 2, method: "ping" });
    expect(await harness.close()).toEqual({ code: 5, signal: null });
  });

  it("inherits this process's environment unless one is given, and honors the working directory", async () => {
    const print = ["-p", "`${process.env.HARNESS_TEST_MARKER} ${process.cwd()}`"];
    const cwd = realpathSync(tmpdir());
    process.env["HARNESS_TEST_MARKER"] = "inherited";
    try {
      const inherited = await track(
        startHarness({ kind: "binary", command: process.execPath, args: print, cwd }),
      );
      const replaced = await track(
        startHarness({ kind: "binary", command: process.execPath, args: print, env: {} }),
      );

      await inherited.exited();
      await replaced.exited();

      expect(inherited.stdoutLines()).toEqual([`inherited ${cwd}`]);
      expect(replaced.stdoutLines()).toEqual([`undefined ${process.cwd()}`]);
    } finally {
      delete process.env["HARNESS_TEST_MARKER"];
    }
  });

  it("delivers signals and reports the one that ended the process", async () => {
    const { command, args, env } = fakeUpstreamCommand({ onStdinEnd: "stay" });
    const harness = await track(startHarness({ kind: "binary", command, args, env }));

    expect(harness.signal("SIGTERM")).toBe(true);

    expect(await harness.exited()).toEqual({ code: null, signal: "SIGTERM" });
    expect(harness.signal("SIGTERM")).toBe(false);
  });

  it("kills a process that does not exit after its input is closed, and rejects", async () => {
    const { command, args, env } = fakeUpstreamCommand({
      ignoreSigterm: true,
      onStdinEnd: "stay",
      onStart: [{ type: "stderr", text: "up" }],
    });
    const harness = await track(startHarness({ kind: "binary", command, args, env }));
    await harness.expectStderr((line) => line === "up");

    const error = await rejection(harness.close({ timeoutMs: 200 }));

    expect(error.message).toMatch(/^target did not exit within 200 ms of closing its stdin\n/);
    expect(await harness.exited()).toEqual({ code: null, signal: "SIGKILL" });
  });

  it("rejects a write to a process that is gone", async () => {
    const { command, args, env } = fakeUpstreamCommand({ onStart: [{ type: "exit", code: 0 }] });
    const harness = await track(startHarness({ kind: "binary", command, args, env }));
    await harness.exited();

    const error = await rejection(harness.send({ jsonrpc: "2.0", id: 1, method: "ping" }));

    expect(error).toBeInstanceOf(Error);
  });
});
