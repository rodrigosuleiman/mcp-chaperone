import { describe, expect, it } from "vitest";

import { evaluate, parsePolicy } from "../../../src/policy/index.js";
import {
  against,
  BENCHMARKS,
  FULL_SIZES,
  memoryRows,
  memoryTrend,
  overhead,
  policyText,
  queryArguments,
  SMOKE_SIZES,
} from "../../perf/benchmarks.ts";
import { lineReader } from "../../perf/lib/peer.ts";

function policy(...args: Parameters<typeof policyText>): ReturnType<typeof parsePolicy> {
  return parsePolicy(Buffer.from(policyText(...args), "utf8"), "policy.yaml");
}

describe("the policies the evaluation is measured with", () => {
  const call = { tool: "query", arguments: queryArguments(10_000) };

  it.each(["other_tools", "fields", "text"] as const)(
    "%s: has the number of rules asked for and allows the call by its last rule",
    (shape) => {
      const loaded = policy(shape, 100, true);
      expect(loaded.rules).toHaveLength(100);
      expect(evaluate(loaded, call)).toMatchObject({ action: "allow", ruleId: "read-only-sql" });
    },
  );

  it.each(["fields", "text"] as const)(
    "%s: without the last rule no rule matches and the call is denied by default",
    (shape) => {
      const loaded = policy(shape, 500, false);
      expect(loaded.rules).toHaveLength(500);
      expect(evaluate(loaded, call)).toMatchObject({ action: "deny", ruleId: "__default__" });
    },
  );

  it("fields and text: every rule is about the tool that is called", () => {
    for (const shape of ["fields", "text"] as const) {
      const { rules } = JSON.parse(policyText(shape, 100, true)) as { rules: { tool: string }[] };
      expect(rules.every((rule) => rule.tool === "query")).toBe(true);
    }
  });

  it("other_tools: only the last rule is about the tool that is called", () => {
    const { rules } = JSON.parse(policyText("other_tools", 100, true)) as {
      rules: { tool: string }[];
    };
    expect(rules.filter((rule) => rule.tool === "query")).toHaveLength(1);
    expect(rules.at(-1)?.tool).toBe("query");
  });

  it("text: a rule before the last one does match the statement it is written for", () => {
    const loaded = policy("text", 100, true);
    expect(
      evaluate(loaded, { tool: "query", arguments: { sql: "  DROP /* x */ TABLE t42 cascade" } }),
    ).toMatchObject({ action: "deny", ruleId: "rule-42" });
  });

  it("the arguments have a statement of exactly the length asked for", () => {
    expect(queryArguments(10_000).sql).toHaveLength(10_000);
    expect(queryArguments(40).sql).toHaveLength(40);
    expect(queryArguments(10_000).sql.startsWith("SELECT id, name FROM customers WHERE ")).toBe(
      true,
    );
  });
});

describe("the list of benchmarks", () => {
  it("makes every measurement from PERF-01 to PERF-13, each once", () => {
    const ids = BENCHMARKS.flatMap((benchmark) => benchmark.ids);
    expect([...ids].sort()).toEqual(
      Array.from({ length: 13 }, (_, index) => `PERF-${String(index + 1).padStart(2, "0")}`),
    );
  });

  it("uses the sizes the targets are written for", () => {
    expect(FULL_SIZES.evaluations).toBe(100_000);
    expect(FULL_SIZES.memoryCalls).toBe(100_000);
    expect(FULL_SIZES.trailEvents).toBe(1_000_000);
  });

  it("has a smoke size for every size, none larger than the full one", () => {
    expect(Object.keys(SMOKE_SIZES).sort()).toEqual(Object.keys(FULL_SIZES).sort());
    for (const [name, size] of Object.entries(SMOKE_SIZES)) {
      expect(size).toBeGreaterThan(0);
      expect(size).toBeLessThanOrEqual(FULL_SIZES[name as keyof typeof FULL_SIZES]);
    }
  });
});

describe("lineReader", () => {
  function read(chunks: string[]): string[] {
    const lines: string[] = [];
    const feed = lineReader((line) => {
      lines.push(line.toString("utf8"));
    });
    for (const chunk of chunks) {
      feed(Buffer.from(chunk, "utf8"));
    }
    return lines;
  }

  it("gives each complete line, without its line feed", () => {
    expect(read(["a\nbc\n"])).toEqual(["a", "bc"]);
  });

  it("puts together a line that came in pieces", () => {
    expect(read(["a", "b", "c\nd", "\n", "e"])).toEqual(["abc", "d"]);
  });

  it("gives empty lines as empty lines and keeps an unfinished one back", () => {
    expect(read(["\n\nx"])).toEqual(["", ""]);
    expect(read(["x"])).toEqual([]);
  });

  it("does not cut a character that came in two pieces", () => {
    const bytes = Buffer.from("é\n", "utf8");
    const lines: string[] = [];
    const feed = lineReader((line) => {
      lines.push(line.toString("utf8"));
    });
    feed(bytes.subarray(0, 1));
    feed(bytes.subarray(1));
    expect(lines).toEqual(["é"]);
  });
});

describe("how a measurement is judged", () => {
  const MIB = 1024 * 1024;

  it("a target is met only by a value under it", () => {
    expect(against(1, 0.999)).toBe("met");
    expect(against(1, 1)).toBe("not_met");
    expect(against(1, 36.6)).toBe("not_met");
  });

  it("the time added is the difference between the two 95th percentiles", () => {
    const direct = Array.from({ length: 100 }, (_, index) => 0.1 + index / 1000);
    const slower = direct.map((ms) => ms + 1.5);
    const measurement = overhead("PERF-03", "A request", 2, { direct, gateway: slower });
    expect(measurement).toMatchObject({
      id: "PERF-03",
      scenario: "A request; 100 round trips on each side, one at a time",
      result: "1.5 ms added at p95",
      target: "p95 < 2 ms added",
      verdict: "met",
    });
    expect(measurement.detail).toContain("1.5 ms added at the median");
    expect(measurement.detail).toContain("Through the gateway: median 1.65 ms, p95 1.69 ms");
    expect(measurement.detail).toContain("Server alone: median 149 µs, p95 194 µs");
  });

  it("the time added is judged against the limit, and a tail on the gateway's side counts", () => {
    const direct = Array.from({ length: 100 }, () => 0.1);
    expect(
      overhead("PERF-03", "x", 2, { direct, gateway: direct.map((ms) => ms + 2) }).verdict,
    ).toBe("not_met");
    // Fast at the median, slow for the slowest tenth: the 95th percentile is what is judged.
    const tailed = direct.map((ms, index) => (index < 90 ? ms + 0.1 : ms + 9));
    const measurement = overhead("PERF-04", "x", 5, { direct, gateway: tailed });
    expect(measurement.verdict).toBe("not_met");
    expect(measurement.result).toBe("9 ms added at p95");
  });

  it("a gateway that were faster than the server alone would show a negative number", () => {
    const gateway = Array.from({ length: 10 }, () => 0.1);
    const direct = gateway.map((ms) => ms + 0.2);
    expect(overhead("PERF-03", "x", 2, { direct, gateway }).result).toBe("-200 µs added at p95");
  });

  it("memory: the trend is read from the second half of the readings", () => {
    // Climbs while warming up, then level.
    expect(memoryTrend(90, [100, 150, 200, 200, 200, 200])).toEqual({
      last: 200,
      peak: 200,
      slope: 0,
      steady: true,
    });
    // Level, then climbing.
    expect(memoryTrend(90, [100, 100, 100, 110, 120, 130])).toMatchObject({
      last: 130,
      peak: 130,
      steady: false,
    });
    expect(memoryTrend(90, [100, 100, 100, 110, 120, 130]).slope).toBeCloseTo(10, 9);
  });

  it("memory: a rise of up to one percent of the last reading per reading is not growth", () => {
    expect(memoryTrend(90, [100, 100, 100, 101, 102]).steady).toBe(true);
    expect(memoryTrend(90, [100, 100, 100, 102, 104]).steady).toBe(false);
    // Falling is not growth.
    expect(memoryTrend(90, [100, 100, 100, 90, 80]).steady).toBe(true);
  });

  it("memory: the highest reading counts even when the last one is lower, and so does the one at rest", () => {
    expect(memoryTrend(90, [100, 300, 100, 100])).toMatchObject({ last: 100, peak: 300 });
    expect(memoryTrend(500, [100, 100])).toMatchObject({ last: 100, peak: 500 });
    expect(memoryTrend(90, [])).toEqual({ last: 90, peak: 90, slope: 0, steady: true });
  });

  it("memory: under the limit and level is met", () => {
    const [atRest, after] = memoryRows(
      ["PERF-08a", "PERF-08b"],
      "audit trail in memory",
      91 * MIB,
      [100 * MIB, 110 * MIB, 110 * MIB, 110 * MIB],
      2_500,
    );
    expect(atRest).toMatchObject({ id: "PERF-08a", result: "91 MiB", verdict: "met" });
    expect(after).toMatchObject({
      id: "PERF-08b",
      result: "110 MiB at the end, 110 MiB at the highest reading",
      verdict: "met",
    });
    expect(after.scenario).toContain("after 10,000 allowed calls, read every 2,500 calls");
    expect(after.detail).toContain("Readings, in MiB: 100, 110, 110, 110.");
  });

  it("memory: a reading at or over the limit is not met, at rest or later", () => {
    const rows = (atRest: number, series: number[]): string[] =>
      memoryRows(["PERF-08a", "PERF-08b"], "x", atRest, series, 1).map((row) => row.verdict);
    expect(rows(120 * MIB, [100 * MIB, 100 * MIB])).toEqual(["not_met", "not_met"]);
    expect(rows(91 * MIB, [100 * MIB, 235 * MIB, 235 * MIB, 235 * MIB])).toEqual([
      "met",
      "not_met",
    ]);
    // Once over the limit and back under it.
    expect(rows(91 * MIB, [130 * MIB, 100 * MIB, 100 * MIB, 100 * MIB])).toEqual([
      "met",
      "not_met",
    ]);
  });

  it("memory: under the limit but growing is not met", () => {
    const [, after] = memoryRows(
      ["PERF-08a", "PERF-08b"],
      "x",
      50 * MIB,
      [60 * MIB, 60 * MIB, 70 * MIB, 80 * MIB],
      1,
    );
    expect(after.verdict).toBe("not_met");
    expect(after.detail).toContain("Trend over the second half: 10 MiB per reading");
  });
});
