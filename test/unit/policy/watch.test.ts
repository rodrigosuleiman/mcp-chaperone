import { EventEmitter } from "node:events";
import { mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import type { PolicyReload, PolicyWatch, PolicyWatchOptions } from "../../../src/policy/index.js";
import {
  MAX_RELOAD_DELAY_MS,
  nodeDirectoryWatcher,
  RELOAD_DEBOUNCE_MS,
  watchPolicyFile,
} from "../../../src/policy/index.js";

const UNCHANGED: PolicyReload = { outcome: "unchanged", hash: "a".repeat(64) };
const ACCEPTED: PolicyReload = {
  outcome: "accepted",
  previousHash: "a".repeat(64),
  hash: "b".repeat(64),
};

function rejected(...problems: string[]): PolicyReload {
  return {
    outcome: "rejected",
    hash: "a".repeat(64),
    reason: "invalid",
    problems,
    problemCount: problems.length,
  };
}

interface Timer {
  readonly callback: () => void;
  readonly delayMs: number;
  cleared: boolean;
  fired: boolean;
}

/** A watcher with a directory and timers that only do what the test tells them to. */
interface Scene {
  readonly watch: PolicyWatch;
  readonly watched: string[];
  readonly reloads: PolicyReload[];
  /** What the next checks will find, in order; after that the file is unchanged. */
  readonly results: PolicyReload[];
  checks(): number;
  failures(): number;
  closes(): number;
  change(): void;
  fail(): void;
  /** The delays of the timers that are still due. */
  due(): number[];
  /** Lets the timer with this delay fire. */
  fire(delayMs: number): void;
  /** Timers created so far, due or not. */
  created(): number;
}

function scene(options: Partial<PolicyWatchOptions> = {}): Scene {
  const timers: Timer[] = [];
  const watched: string[] = [];
  const reloads: PolicyReload[] = [];
  const results: PolicyReload[] = [];
  let checks = 0;
  let failures = 0;
  let closes = 0;
  let change: () => void = () => undefined;
  let fail: () => void = () => undefined;
  const live = (): Timer[] => timers.filter((timer) => !timer.cleared && !timer.fired);
  const watch = watchPolicyFile({
    path: "/etc/chaperone/policy.yaml",
    check: () => {
      checks += 1;
      return results.shift() ?? UNCHANGED;
    },
    onReload: (reload) => {
      reloads.push(reload);
    },
    onWatchFailed: () => {
      failures += 1;
    },
    watchDirectory: (directory, onChange, onError) => {
      watched.push(directory);
      change = onChange;
      fail = onError;
      return {
        close: () => {
          closes += 1;
        },
      };
    },
    timers: {
      set: (callback, delayMs) => {
        const timer: Timer = { callback, delayMs, cleared: false, fired: false };
        timers.push(timer);
        return timer;
      },
      clear: (timer) => {
        if (timer !== undefined) {
          (timer as Timer).cleared = true;
        }
      },
    },
    ...options,
  });
  return {
    watch,
    watched,
    reloads,
    /** What the next checks will find, in order; after that the file is unchanged. */
    results,
    checks: () => checks,
    failures: () => failures,
    closes: () => closes,
    change: () => {
      change();
    },
    fail: () => {
      fail();
    },
    /** The delays of the timers that are still due. */
    due: () => live().map((timer) => timer.delayMs),
    /** Lets the timer with this delay fire. */
    fire: (delayMs: number) => {
      const timer = live().find((candidate) => candidate.delayMs === delayMs);
      if (timer === undefined) {
        throw new Error(`no timer of ${String(delayMs)} ms is due`);
      }
      timer.fired = true;
      timer.callback();
    },
    /** Timers created so far, due or not. */
    created: () => timers.length,
  };
}

describe("watching the policy file", () => {
  it("watches the directory of the file, and reads the file once shortly after it starts", () => {
    const s = scene();
    expect(s.watched).toEqual(["/etc/chaperone"]);
    expect(s.checks()).toBe(0);
    expect(s.due()).toEqual([MAX_RELOAD_DELAY_MS, RELOAD_DEBOUNCE_MS]);

    s.fire(RELOAD_DEBOUNCE_MS);

    expect(s.checks()).toBe(1);
    expect(s.due()).toEqual([]);
    expect(s.reloads).toEqual([UNCHANGED]);
  });

  it("waits 250 ms by default, and at most two seconds", () => {
    expect(RELOAD_DEBOUNCE_MS).toBe(250);
    expect(MAX_RELOAD_DELAY_MS).toBe(2000);
  });

  it("HR-01 reads the file after a change, once the directory has been quiet, and reports the new policy", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    s.results.push(ACCEPTED);

    s.change();
    expect(s.checks()).toBe(1);
    s.fire(RELOAD_DEBOUNCE_MS);

    expect(s.checks()).toBe(2);
    expect(s.reloads).toEqual([UNCHANGED, ACCEPTED]);
    expect(s.due()).toEqual([]);
  });

  it("HR-05 any number of changes in quick succession cost one read", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    s.results.push(ACCEPTED);

    for (let write = 0; write < 100; write += 1) {
      s.change();
    }

    // One quiet-period timer and one deadline, whatever the number of changes.
    expect(s.due()).toEqual([MAX_RELOAD_DELAY_MS, RELOAD_DEBOUNCE_MS]);
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.checks()).toBe(2);
    expect(s.reloads).toEqual([UNCHANGED, ACCEPTED]);
    expect(s.due()).toEqual([]);
  });

  it("each change starts the quiet period again", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    const before = s.created();

    s.change();
    s.change();
    s.change();

    // The first change set the deadline and a quiet timer; each later one replaced the quiet timer.
    expect(s.created() - before).toBe(4);
    expect(s.due()).toEqual([MAX_RELOAD_DELAY_MS, RELOAD_DEBOUNCE_MS]);
  });

  it("reads the file at the deadline when the directory never goes quiet, and then starts over", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    s.results.push(ACCEPTED);
    for (let write = 0; write < 50; write += 1) {
      s.change();
    }

    s.fire(MAX_RELOAD_DELAY_MS);

    expect(s.checks()).toBe(2);
    expect(s.reloads).toEqual([UNCHANGED, ACCEPTED]);
    // The quiet timer went with it: the same changes are not read twice.
    expect(s.due()).toEqual([]);

    s.change();
    expect(s.due()).toEqual([MAX_RELOAD_DELAY_MS, RELOAD_DEBOUNCE_MS]);
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.checks()).toBe(3);
  });

  it("uses the delays it is given", () => {
    const s = scene({ debounceMs: 10, maxDelayMs: 40 });
    expect(s.due()).toEqual([40, 10]);
  });

  it("reports every read that found the file unchanged", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    s.change();
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.checks()).toBe(2);
    expect(s.reloads).toEqual([UNCHANGED, UNCHANGED]);
  });

  it("HR-02 HR-03 reports a rejected file, and keeps watching", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    const broken = rejected("policy.yaml:1:1: policy file is empty");
    s.results.push(broken, ACCEPTED);

    s.change();
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.reloads).toEqual([UNCHANGED, broken]);

    s.change();
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.reloads).toEqual([UNCHANGED, broken, ACCEPTED]);
  });

  it("reports the same rejection once, however often the broken file is read again", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    const broken = rejected("policy.yaml: policy file not found");
    s.results.push(broken, rejected("policy.yaml: policy file not found"), { ...broken });

    for (let read = 0; read < 3; read += 1) {
      s.change();
      s.fire(RELOAD_DEBOUNCE_MS);
    }

    expect(s.checks()).toBe(4);
    expect(s.reloads).toEqual([UNCHANGED, broken]);
  });

  it("reports a rejection that differs from the last one in problems, count or reason", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    const first = rejected("policy.yaml:1:1: a");
    const base = { outcome: "rejected", hash: "a".repeat(64) } as const;
    const problems = ["policy.yaml:1:1: b"];
    const otherProblem = rejected("policy.yaml:1:1: b");
    const otherCount: PolicyReload = { ...base, reason: "invalid", problems, problemCount: 30 };
    const otherReason: PolicyReload = { ...base, reason: "failure", problems, problemCount: 30 };
    s.results.push(first, otherProblem, otherCount, otherReason);

    for (let read = 0; read < 4; read += 1) {
      s.change();
      s.fire(RELOAD_DEBOUNCE_MS);
    }

    expect(s.reloads).toEqual([UNCHANGED, first, otherProblem, otherCount, otherReason]);
  });

  it.each([
    ["was accepted", ACCEPTED],
    ["matched the policy in force", UNCHANGED],
  ])("reports a rejection again after a file that %s", (_, between) => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    const broken = rejected("policy.yaml:1:1: policy file is empty");
    s.results.push(broken, between, broken);

    for (let read = 0; read < 3; read += 1) {
      s.change();
      s.fire(RELOAD_DEBOUNCE_MS);
    }

    expect(s.reloads.filter((reload) => reload.outcome === "rejected")).toEqual([broken, broken]);
  });

  it("stops for good when it is closed: no timer is left, and changes are ignored", () => {
    const s = scene();
    s.change();

    s.watch.close();

    expect(s.closes()).toBe(1);
    expect(s.due()).toEqual([]);
    const created = s.created();
    s.change();
    expect(s.created()).toBe(created);
    expect(s.checks()).toBe(0);

    s.watch.close();
    expect(s.closes()).toBe(1);
  });

  it("says once that watching failed, releases the watcher, and still reads what was already due", () => {
    const s = scene();
    s.fire(RELOAD_DEBOUNCE_MS);
    s.results.push(ACCEPTED);
    s.change();

    s.fail();
    s.fail();

    expect(s.failures()).toBe(1);
    expect(s.closes()).toBe(1);
    s.fire(RELOAD_DEBOUNCE_MS);
    expect(s.reloads).toEqual([UNCHANGED, ACCEPTED]);

    // Closing afterwards does not release the watcher a second time.
    s.watch.close();
    expect(s.closes()).toBe(1);
  });

  it("does not report a failure of the watcher after it was closed", () => {
    const s = scene();
    s.watch.close();
    s.fail();
    expect(s.failures()).toBe(0);
  });

  it("is not stopped by a watcher that refuses to close", () => {
    const refusing: PolicyWatchOptions["watchDirectory"] = (_directory, _onChange, onError) => {
      queueMicrotask(onError);
      return {
        close: () => {
          throw new Error("already closed");
        },
      };
    };
    let failures = 0;
    const watch = watchPolicyFile({
      path: "/etc/chaperone/policy.yaml",
      check: () => UNCHANGED,
      onReload: () => undefined,
      onWatchFailed: () => {
        failures += 1;
      },
      watchDirectory: refusing,
      timers: { set: () => undefined, clear: () => undefined },
    });
    expect(() => {
      watch.close();
    }).not.toThrow();
    expect(failures).toBe(0);
  });

  it("throws when the directory cannot be watched, leaving no timer behind", () => {
    let timers = 0;
    expect(() =>
      watchPolicyFile({
        path: "/etc/chaperone/policy.yaml",
        check: () => UNCHANGED,
        onReload: () => undefined,
        onWatchFailed: () => undefined,
        watchDirectory: () => {
          throw new Error("ENOSPC");
        },
        timers: {
          set: () => {
            timers += 1;
            return undefined;
          },
          clear: () => undefined,
        },
      }),
    ).toThrow("ENOSPC");
    expect(timers).toBe(0);
  });
});

describe("watching a directory with fs.watch", () => {
  class FakeWatcher extends EventEmitter {
    closed = 0;
    close(): void {
      this.closed += 1;
    }
  }

  it("asks for a watcher that does not keep the process alive, and passes on changes, errors and close", () => {
    const watcher = new FakeWatcher();
    const calls: unknown[][] = [];
    let listener: () => void = () => undefined;
    let changes = 0;
    let errors = 0;

    const watch = nodeDirectoryWatcher((directory, options, onEvent) => {
      calls.push([directory, options]);
      listener = onEvent;
      return watcher;
    })(
      "/etc/chaperone",
      () => {
        changes += 1;
      },
      () => {
        errors += 1;
      },
    );

    expect(calls).toEqual([["/etc/chaperone", { persistent: false }]]);
    listener();
    listener();
    expect(changes).toBe(2);
    watcher.emit("error", new Error("EPERM"));
    expect(errors).toBe(1);
    watch.close();
    expect(watcher.closed).toBe(1);
  });

  describe("on a real directory", () => {
    const scratch = mkdtempSync(join(tmpdir(), "policy-watch-test-"));
    const WAIT_MS = 10_000;
    /**
     * The test waits seven times for the operating system to report a change, each time for
     * up to `WAIT_MS`. Its own limit has to be above all of them together, or a slow machine
     * ends the test before a wait can say which change was not seen.
     */
    const TEST_TIMEOUT_MS = 8 * WAIT_MS;

    afterAll(() => {
      rmSync(scratch, { recursive: true, force: true });
    });

    /** Resolves once `count` is reached; the test fails by timing out otherwise. */
    async function reached(count: () => number, target: number): Promise<void> {
      const deadline = Date.now() + WAIT_MS;
      while (count() < target) {
        if (Date.now() > deadline) {
          throw new Error(
            `timed out waiting for ${String(target)} checks, with ${String(count())} made`,
          );
        }
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
    }

    it(
      "HR-06 HR-08 sees a write, a rename over the file, a removal, a new file and a repointed link, and throws for a directory that is not there",
      async () => {
        const file = join(scratch, "policy.yaml");
        writeFileSync(file, "one");
        let checks = 0;
        const watch = watchPolicyFile({
          path: file,
          check: () => {
            checks += 1;
            return UNCHANGED;
          },
          onReload: () => undefined,
          onWatchFailed: () => undefined,
          debounceMs: 1,
          maxDelayMs: 50,
        });
        try {
          await reached(() => checks, 1);

          let seen = checks;
          writeFileSync(file, "two");
          await reached(() => checks, seen + 1);

          seen = checks;
          writeFileSync(join(scratch, "policy.yaml.tmp"), "three");
          renameSync(join(scratch, "policy.yaml.tmp"), file);
          await reached(() => checks, seen + 1);

          seen = checks;
          rmSync(file);
          await reached(() => checks, seen + 1);

          seen = checks;
          writeFileSync(file, "four");
          await reached(() => checks, seen + 1);

          // A symbolic link in the directory that is pointed somewhere else.
          seen = checks;
          rmSync(file);
          symlinkSync("target-a", file);
          await reached(() => checks, seen + 1);

          seen = checks;
          symlinkSync("target-b", join(scratch, "policy.yaml.link"));
          renameSync(join(scratch, "policy.yaml.link"), file);
          await reached(() => checks, seen + 1);
        } finally {
          watch.close();
        }

        expect(() =>
          watchPolicyFile({
            path: join(scratch, "missing", "policy.yaml"),
            check: () => UNCHANGED,
            onReload: () => undefined,
            onWatchFailed: () => undefined,
          }),
        ).toThrow();
      },
      TEST_TIMEOUT_MS,
    );
  });
});
