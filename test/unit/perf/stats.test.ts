import { describe, expect, it } from "vitest";

import {
  duration,
  mebibytes,
  percentile,
  significant,
  summarize,
  trend,
  whole,
} from "../../perf/lib/stats.ts";

describe("percentile", () => {
  const oneToTen = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

  it("is the smallest sample that at least that share of the samples does not exceed", () => {
    expect(percentile(oneToTen, 0.5)).toBe(5);
    expect(percentile(oneToTen, 0.95)).toBe(10);
    expect(percentile(oneToTen, 0.9)).toBe(9);
    expect(percentile(oneToTen, 0.91)).toBe(10);
    expect(percentile(oneToTen, 1)).toBe(10);
    expect(percentile(oneToTen, 0.01)).toBe(1);
  });

  it("is always one of the samples, never a value between two", () => {
    expect(percentile([1, 100], 0.5)).toBe(1);
    expect(percentile([1, 100], 0.51)).toBe(100);
    expect(percentile([7], 0.95)).toBe(7);
  });

  it("refuses an empty list and a fraction out of range", () => {
    expect(() => percentile([], 0.5)).toThrow(
      new RangeError("a percentile needs at least one sample"),
    );
    for (const fraction of [0, -0.1, 1.01, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => percentile([1], fraction)).toThrow(
        new RangeError("the fraction must be above 0 and at most 1"),
      );
    }
  });
});

describe("summarize", () => {
  it("gives the count, the extremes, the percentiles and the mean", () => {
    const samples = Array.from({ length: 100 }, (_, index) => 100 - index);
    expect(summarize(samples)).toEqual({
      count: 100,
      min: 1,
      p50: 50,
      p95: 95,
      p99: 99,
      max: 100,
      mean: 50.5,
    });
  });

  it("does not depend on the order of the samples and leaves the list as it was", () => {
    const samples = [5, 1, 4, 2, 3];
    expect(summarize(samples)).toEqual(summarize([1, 2, 3, 4, 5]));
    expect(samples).toEqual([5, 1, 4, 2, 3]);
  });

  it("sorts numbers as numbers", () => {
    expect(summarize([10, 9, 100]).p50).toBe(10);
  });

  it("summarizes a single sample", () => {
    expect(summarize([3])).toEqual({ count: 1, min: 3, p50: 3, p95: 3, p99: 3, max: 3, mean: 3 });
  });

  it("refuses an empty list and a sample that is not a finite number", () => {
    expect(() => summarize([])).toThrow(new RangeError("a summary needs at least one sample"));
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, "1" as unknown as number]) {
      expect(() => summarize([1, bad])).toThrow(
        new RangeError("every sample must be a finite number"),
      );
    }
  });
});

describe("trend", () => {
  it("is the rise from one value to the next of a straight line", () => {
    expect(trend([1, 3, 5, 7])).toBeCloseTo(2, 12);
    expect(trend([10, 7, 4])).toBeCloseTo(-3, 12);
  });

  it("is zero for a flat series and for fewer than two values", () => {
    expect(trend([4, 4, 4, 4])).toBe(0);
    expect(trend([4])).toBe(0);
    expect(trend([])).toBe(0);
  });

  it("is the slope of the least-squares line when the values do not lie on one", () => {
    // Around the line y = x: the deviations cancel.
    expect(trend([0, 2, 1, 3])).toBeCloseTo(0.8, 12);
    expect(trend([1, 0, 1, 0])).toBeCloseTo(-0.2, 12);
  });

  it("refuses a value that is not a finite number", () => {
    expect(() => trend([1, Number.NaN])).toThrow(
      new RangeError("every value must be a finite number"),
    );
  });
});

describe("how numbers are written", () => {
  it("writes three significant digits, without an exponent", () => {
    expect(significant(0)).toBe("0");
    expect(significant(1234.5)).toBe("1,235");
    expect(significant(123.45)).toBe("123");
    expect(significant(12.345)).toBe("12.3");
    expect(significant(1.2345)).toBe("1.23");
    expect(significant(0.012345)).toBe("0.0123");
    expect(significant(0.00000012345)).toBe("0.000000123");
    expect(significant(-2.5)).toBe("-2.5");
    expect(significant(2)).toBe("2");
    expect(significant(0.9996)).toBe("1");
  });

  it("writes whole numbers with separators", () => {
    expect(whole(1_000_000)).toBe("1,000,000");
    expect(whole(999.5)).toBe("1,000");
    expect(whole(0)).toBe("0");
  });

  it("writes a duration in the unit that reads best", () => {
    expect(duration(0.0123)).toBe("12.3 µs");
    expect(duration(0.5)).toBe("500 µs");
    expect(duration(1)).toBe("1 ms");
    expect(duration(45.678)).toBe("45.7 ms");
    expect(duration(999)).toBe("999 ms");
    expect(duration(1000)).toBe("1 s");
    expect(duration(61_500)).toBe("61.5 s");
    expect(duration(-0.25)).toBe("-250 µs");
    expect(duration(0)).toBe("0 µs");
  });

  it("writes a size in mebibytes", () => {
    expect(mebibytes(120 * 1024 * 1024)).toBe("120 MiB");
    expect(mebibytes(1024 * 1024 * 87.44)).toBe("87.4 MiB");
  });

  it("refuses what is not a finite number", () => {
    for (const write of [significant, whole, duration, mebibytes]) {
      expect(() => write(Number.NaN)).toThrow(
        new RangeError("only a finite number can be written"),
      );
      expect(() => write(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    }
  });
});
