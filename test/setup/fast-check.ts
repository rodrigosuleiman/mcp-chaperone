import * as fc from "fast-check";

/**
 * Pins the fast-check seed when FAST_CHECK_SEED is set, so that a continuous
 * integration run is reproducible. Without the variable every run draws a
 * fresh seed, which fast-check prints when a property fails.
 */
const raw = process.env["FAST_CHECK_SEED"];
if (raw !== undefined) {
  const seed = Number(raw);
  if (raw.trim() === "" || !Number.isSafeInteger(seed)) {
    throw new Error("FAST_CHECK_SEED must be an integer");
  }
  fc.configureGlobal({ seed });
}
