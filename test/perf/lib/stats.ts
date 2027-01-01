/**
 * Arithmetic for the benchmarks: percentiles of a set of samples, the trend
 * of a series, and how a number is written in the report.
 *
 * Pure, and only erasable TypeScript syntax: Node.js runs this file as is.
 */

/** What a set of samples comes to. Every value is in the unit of the samples. */
export interface Summary {
  readonly count: number;
  readonly min: number;
  readonly p50: number;
  readonly p95: number;
  readonly p99: number;
  readonly max: number;
  readonly mean: number;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/**
 * The value below which `fraction` of the samples lie, by the nearest-rank
 * method: the smallest sample such that at least that share of the samples
 * is less than or equal to it. It is always one of the samples, never an
 * interpolation between two.
 *
 * @param sorted the samples in ascending order, at least one
 * @param fraction above 0 and at most 1
 * @throws RangeError for an empty list or a fraction out of range
 */
export function percentile(sorted: readonly number[], fraction: number): number {
  if (!isFiniteNumber(fraction) || fraction <= 0 || fraction > 1) {
    throw new RangeError("the fraction must be above 0 and at most 1");
  }
  const rank = Math.ceil(fraction * sorted.length);
  const value = sorted[Math.max(rank, 1) - 1];
  if (value === undefined) {
    throw new RangeError("a percentile needs at least one sample");
  }
  return value;
}

/**
 * Summarizes samples. The list given is not changed.
 *
 * @throws RangeError for an empty list or a sample that is not a finite number
 */
export function summarize(samples: readonly number[]): Summary {
  if (samples.length === 0) {
    throw new RangeError("a summary needs at least one sample");
  }
  if (!samples.every(isFiniteNumber)) {
    throw new RangeError("every sample must be a finite number");
  }
  const sorted = [...samples].sort((a, b) => a - b);
  let sum = 0;
  for (const sample of sorted) {
    sum += sample;
  }
  return {
    count: sorted.length,
    min: percentile(sorted, 1 / sorted.length),
    p50: percentile(sorted, 0.5),
    p95: percentile(sorted, 0.95),
    p99: percentile(sorted, 0.99),
    max: percentile(sorted, 1),
    mean: sum / sorted.length,
  };
}

/**
 * The slope of the least-squares line through the values, taken at positions
 * 0, 1, 2 and so on: by how much the series rises from one value to the next,
 * on the whole. Zero for fewer than two values.
 *
 * @throws RangeError for a value that is not a finite number
 */
export function trend(values: readonly number[]): number {
  if (!values.every(isFiniteNumber)) {
    throw new RangeError("every value must be a finite number");
  }
  const count = values.length;
  if (count < 2) {
    return 0;
  }
  const meanX = (count - 1) / 2;
  let meanY = 0;
  for (const value of values) {
    meanY += value / count;
  }
  let numerator = 0;
  let denominator = 0;
  for (const [index, value] of values.entries()) {
    numerator += (index - meanX) * (value - meanY);
    denominator += (index - meanX) ** 2;
  }
  return numerator / denominator;
}

/** A number with three significant digits and no exponent, as `1,234`, `12.3`, `0.0123`. */
export function significant(value: number): string {
  if (!Number.isFinite(value)) {
    throw new RangeError("only a finite number can be written");
  }
  if (value === 0) {
    return "0";
  }
  const magnitude = Math.floor(Math.log10(Math.abs(value)));
  const decimals = Math.min(Math.max(2 - magnitude, 0), 20);
  return new Intl.NumberFormat("en-US", {
    minimumFractionDigits: 0,
    maximumFractionDigits: decimals,
  }).format(Number(value.toFixed(decimals)));
}

/** A whole number with thousands separators. */
export function whole(value: number): string {
  if (!Number.isFinite(value)) {
    throw new RangeError("only a finite number can be written");
  }
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 }).format(Math.round(value));
}

/** A duration given in milliseconds, in the unit that reads best: `12.3 µs`, `4.56 ms`, `7.89 s`. */
export function duration(ms: number): string {
  const size = Math.abs(ms);
  if (size < 1) {
    return `${significant(ms * 1000)} µs`;
  }
  if (size < 1000) {
    return `${significant(ms)} ms`;
  }
  return `${significant(ms / 1000)} s`;
}

/** A size given in bytes, in mebibytes: `87.4 MiB`. */
export function mebibytes(bytes: number): string {
  return `${significant(bytes / (1024 * 1024))} MiB`;
}
