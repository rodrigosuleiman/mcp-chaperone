import { describe, expect, it, vi } from "vitest";

import { testDatabaseUrl } from "../../fixtures/postgres.ts";
import { BENCHMARKS, SMOKE_SIZES } from "../../perf/benchmarks.ts";
import type { PeerCommand } from "../../perf/lib/peer.ts";
import { startPeer } from "../../perf/lib/peer.ts";
import { listedIds, renderResults, VERDICTS } from "../../perf/lib/report.ts";
import { runBenchmarks } from "../../perf/run.ts";

// The benchmarks start the compiled gateway many times over.
vi.setConfig({ testTimeout: 180_000 });

const databaseUrl = testDatabaseUrl();

/** The measurements that need a database. */
const WITH_DATABASE = [
  "PERF-05",
  "PERF-06b",
  "PERF-07",
  "PERF-08d",
  "PERF-08e",
  "PERF-09b",
  "PERF-10",
];

/** The rows a complete run reports. */
const ROWS = BENCHMARKS.flatMap((benchmark) => benchmark.rows);

describe("the benchmarks", () => {
  it.skipIf(databaseUrl === undefined)(
    "PERF-01 to PERF-13 every measurement runs against the compiled gateway and reports a result",
    async () => {
      const started: string[] = [];
      const run = await runBenchmarks({
        sizes: SMOKE_SIZES,
        scale: "smoke",
        databaseUrl,
        now: new Date("2026-12-31T12:00:00Z"),
        onStart: (benchmark) => {
          started.push(...benchmark.ids);
        },
      });

      expect(run.date).toBe("2026-12-31");
      expect(run.scale).toBe("smoke");
      expect(started).toEqual(BENCHMARKS.flatMap((benchmark) => benchmark.ids));
      expect(ROWS).toHaveLength(26);
      expect(run.measurements.map((measurement) => measurement.id)).toEqual(ROWS);
      for (const measurement of run.measurements) {
        expect(VERDICTS).toContain(measurement.verdict);
        // With a database nothing is left out.
        expect(measurement.verdict).not.toBe("not_run");
        expect(measurement.result).toMatch(/\d/);
        expect(measurement.scenario).not.toBe("");
        // A target goes with a verdict about it, and a number without one is only recorded.
        expect(measurement.verdict === "recorded").toBe(measurement.target === null);
      }
      expect(run.machine.cores).toBeGreaterThan(0);
      expect(run.machine.postgres).toMatch(/^\d+/);
      expect(listedIds(renderResults(run))).toEqual(ROWS);
    },
  );

  it("reports the measurements that need a database as not run when there is none", async () => {
    const run = await runBenchmarks({
      sizes: SMOKE_SIZES,
      scale: "smoke",
      databaseUrl: undefined,
      only: ["PERF-05", "PERF-07", "PERF-10"],
    });
    expect(run.measurements.map((measurement) => [measurement.id, measurement.verdict])).toEqual([
      ["PERF-05", "not_run"],
      ["PERF-07", "not_run"],
      ["PERF-10", "not_run"],
    ]);
    expect(run.machine.postgres).toBeNull();
    expect(WITH_DATABASE).toEqual(expect.arrayContaining(["PERF-05", "PERF-07", "PERF-10"]));
    expect(renderResults(run)).toContain("no database was named for this run");
  });

  it("makes only the measurements that were asked for", async () => {
    const started: string[] = [];
    const run = await runBenchmarks({
      sizes: SMOKE_SIZES,
      scale: "smoke",
      databaseUrl: undefined,
      only: ["PERF-02", "PERF-13"],
      onStart: (benchmark) => {
        started.push(benchmark.title);
      },
    });
    expect(run.measurements.map((measurement) => measurement.id)).toEqual([
      "PERF-02a",
      "PERF-02b",
      "PERF-13",
    ]);
    expect(started).toEqual(["policy evaluation", "policy load"]);
  });

  it("refuses a measurement that does not exist, before running anything", async () => {
    const started: string[] = [];
    await expect(
      runBenchmarks({
        sizes: SMOKE_SIZES,
        scale: "smoke",
        databaseUrl: undefined,
        only: ["PERF-01", "PERF-99"],
        onStart: (benchmark) => {
          started.push(benchmark.title);
        },
      }),
    ).rejects.toThrow(new Error("there is no measurement called PERF-99"));
    expect(started).toEqual([]);
  });

  it("refuses a benchmark that reports other rows than the ones it declares", async () => {
    await expect(
      runBenchmarks({
        sizes: SMOKE_SIZES,
        scale: "smoke",
        databaseUrl: undefined,
        benchmarks: [
          {
            ids: ["PERF-01"],
            rows: ["PERF-01a", "PERF-01b"],
            title: "short",
            run: () =>
              Promise.resolve([
                { id: "PERF-01a", scenario: "x", result: "1", target: null, verdict: "recorded" },
              ]),
          },
        ],
      }),
    ).rejects.toThrow(new Error("PERF-01 reported PERF-01a instead of PERF-01a, PERF-01b"));
  });

  it("does not hide a benchmark that fails", async () => {
    await expect(
      runBenchmarks({
        sizes: SMOKE_SIZES,
        scale: "smoke",
        databaseUrl: undefined,
        benchmarks: [
          {
            ids: ["PERF-01"],
            rows: ["PERF-01a"],
            title: "broken",
            run: () => Promise.reject(new Error("the measurement could not be made")),
          },
        ],
      }),
    ).rejects.toThrow(new Error("the measurement could not be made"));
  });
});

describe("the process a benchmark drives", () => {
  /** Answers every request with its own params, and says hello on stderr. */
  const ECHO = `
    process.stderr.write("hello\\n");
    let rest = "";
    let held;
    const answer = (message) => {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: message.id, result: message.params ?? null }) + "\\n");
    };
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      const lines = (rest + chunk).split("\\n");
      rest = lines.pop();
      for (const line of lines) {
        const message = JSON.parse(line);
        if (message.method === "quit") process.exit(7);
        if (message.method === "hold") {
          held = message;
          continue;
        }
        if (message.id !== undefined && message.method !== "silence") {
          process.stdout.write("not json\\n");
          process.stdout.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/noise" }) + "\\n");
          answer(message);
          if (held !== undefined) {
            answer(held);
            held = undefined;
          }
        }
      }
    });
  `;
  const command: PeerCommand = {
    command: process.execPath,
    args: ["--eval", ECHO],
    env: process.env,
  };

  it("gives each request the response that carries its id, whatever else is written", async () => {
    const peer = await startPeer(command);
    try {
      expect(peer.pid).toBeGreaterThan(0);
      const [second, first] = await Promise.all([
        peer.request(2, "echo", { n: 2 }),
        peer.request(1, "echo", { n: 1 }),
      ]);
      expect(first).toEqual({ jsonrpc: "2.0", id: 1, result: { n: 1 } });
      expect(second).toEqual({ jsonrpc: "2.0", id: 2, result: { n: 2 } });
      expect(await peer.request(3, "echo")).toEqual({ jsonrpc: "2.0", id: 3, result: null });
      peer.notify("notifications/ignored", { x: 1 });
      peer.notify("notifications/ignored");
      expect(await peer.request(4, "echo", [])).toMatchObject({ id: 4, result: [] });
    } finally {
      expect(await peer.close()).toBe(0);
    }
  });

  it("gives an answer to the request it answers, not to the one that has waited longest", async () => {
    const peer = await startPeer(command);
    try {
      // The process answers the first request only after it has answered the second.
      const first = peer.request(1, "hold", "first");
      const second = await peer.request(2, "echo", "second");
      expect(second).toEqual({ jsonrpc: "2.0", id: 2, result: "second" });
      expect(await first).toEqual({ jsonrpc: "2.0", id: 1, result: "first" });
    } finally {
      await peer.close();
    }
  });

  it("keeps the lines of stderr only when asked to", async () => {
    const kept = await startPeer(command, { keepStderr: true });
    try {
      expect(await kept.stderrLine((line) => line === "hello")).toBe("hello");
      // A line that already came is found again.
      expect(await kept.stderrLine((line) => line.startsWith("hel"))).toBe("hello");
    } finally {
      await kept.close();
    }
  });

  it("fails the requests that a process that ended will never answer", async () => {
    const peer = await startPeer(command, { keepStderr: true });
    const unanswered = peer.request(1, "silence");
    const line = peer.stderrLine((text) => text === "never written");
    peer.notify("quit");
    await expect(unanswered).rejects.toThrow(
      new Error("the process ended (request 1 had no answer)"),
    );
    await expect(line).rejects.toThrow(
      new Error("the process ended before the line came on stderr"),
    );
    expect(await peer.close()).toBe(7);
    await expect(peer.request(2, "echo")).rejects.toThrow(new Error("the process has ended"));
  });

  it("rejects when the program cannot be started", async () => {
    await expect(
      startPeer({ command: "/nonexistent/program", args: [], env: process.env }),
    ).rejects.toThrow(/ENOENT/);
  });
});
