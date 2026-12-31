import { describe, expect, it } from "vitest";

import {
  createLoginLimiter,
  DEFAULT_MAX_LOGIN_CLIENTS,
  LOGIN_ATTEMPTS_PER_WINDOW,
  LOGIN_WINDOW_MS,
} from "../../../src/ui/index.js";

const NOW = 1_800_000_000_000;
const ALLOWED = { allowed: true };

function refused(retryAfterSeconds: number): unknown {
  return { allowed: false, retryAfterSeconds };
}

describe("the limit on attempts to sign in", () => {
  it("lets five attempts of an address through within a minute and refuses the sixth", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time });
    for (let n = 0; n < 5; n += 1) {
      expect(limiter.attempt("192.0.2.1")).toEqual(ALLOWED);
      time += 1;
    }
    expect(limiter.attempt("192.0.2.1")).toEqual(refused(60));
    expect(limiter.size()).toBe(1);
    expect(LOGIN_ATTEMPTS_PER_WINDOW).toBe(5);
    expect(LOGIN_WINDOW_MS).toBe(60_000);
    expect(DEFAULT_MAX_LOGIN_CLIENTS).toBe(10_000);
  });

  it("says how long to wait, in whole seconds and never less than one", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time });
    for (let n = 0; n < 5; n += 1) {
      limiter.attempt("192.0.2.1");
    }
    for (const [after, wait] of [
      [0, 60],
      [1, 60],
      [1_000, 59],
      [58_999, 2],
      [59_000, 1],
      [59_999, 1],
    ] as const) {
      time = NOW + after;
      expect(limiter.attempt("192.0.2.1")).toEqual(refused(wait));
    }
  });

  it("counts an attempt for exactly one minute", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time });
    for (let n = 0; n < 5; n += 1) {
      limiter.attempt("192.0.2.1");
    }
    time = NOW + LOGIN_WINDOW_MS - 1;
    expect(limiter.attempt("192.0.2.1")).toEqual(refused(1));
    time = NOW + LOGIN_WINDOW_MS;
    for (let n = 0; n < 5; n += 1) {
      expect(limiter.attempt("192.0.2.1")).toEqual(ALLOWED);
    }
    expect(limiter.attempt("192.0.2.1")).toEqual(refused(60));
  });

  it("does not count an attempt it refused: hammering does not put the next one off", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time });
    for (let n = 0; n < 5; n += 1) {
      time = NOW + n * 10_000;
      limiter.attempt("192.0.2.1");
    }
    for (let n = 0; n < 100; n += 1) {
      time = NOW + 40_000 + n * 100;
      expect(limiter.attempt("192.0.2.1")).toMatchObject({ allowed: false });
    }
    time = NOW + 60_000;
    expect(limiter.attempt("192.0.2.1")).toEqual(ALLOWED);
    // The second attempt was made ten seconds after the first: that long until the next.
    expect(limiter.attempt("192.0.2.1")).toEqual(refused(10));
  });

  it("counts each address by itself", () => {
    const limiter = createLoginLimiter({ now: () => NOW });
    for (let n = 0; n < 5; n += 1) {
      limiter.attempt("192.0.2.1");
    }
    expect(limiter.attempt("192.0.2.1")).toEqual(refused(60));
    expect(limiter.attempt("192.0.2.2")).toEqual(ALLOWED);
    expect(limiter.attempt("::1")).toEqual(ALLOWED);
    expect(limiter.size()).toBe(3);
  });

  it("an address named like a property of every object is an address like any other", () => {
    const limiter = createLoginLimiter({ now: () => NOW });
    for (const address of ["__proto__", "constructor", "toString", ""]) {
      for (let n = 0; n < 5; n += 1) {
        expect(limiter.attempt(address)).toEqual(ALLOWED);
      }
      expect(limiter.attempt(address)).toEqual(refused(60));
    }
  });

  it("remembers a bounded number of addresses: with no room left, a new one is refused", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time, maxClients: 3 });
    for (const address of ["a", "b", "c"]) {
      expect(limiter.attempt(address)).toEqual(ALLOWED);
      time += 10_000;
    }
    for (let n = 0; n < 50; n += 1) {
      expect(limiter.attempt(`new-${String(n)}`)).toEqual(refused(60));
    }
    expect(limiter.size()).toBe(3);
    // The addresses that are being counted go on as before.
    expect(limiter.attempt("a")).toEqual(ALLOWED);
    expect(limiter.attempt("b")).toEqual(ALLOWED);
  });

  it("makes room by forgetting the addresses whose attempts are all over a minute old", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time, maxClients: 2 });
    limiter.attempt("a");
    time = NOW + 30_000;
    limiter.attempt("b");
    expect(limiter.attempt("c")).toEqual(refused(60));
    time = NOW + 59_999;
    expect(limiter.attempt("c")).toEqual(refused(60));
    time = NOW + 60_000;
    expect(limiter.attempt("c")).toEqual(ALLOWED);
    expect(limiter.size()).toBe(2);
    // "a" was forgotten and "b" was not, so "a" finds no room now.
    expect(limiter.attempt("a")).toEqual(refused(60));
    time = NOW + 90_000;
    expect(limiter.attempt("a")).toEqual(ALLOWED);
    expect(limiter.size()).toBe(2);
  });

  it("an address at its limit is not forgotten to make room for another", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time, maxClients: 1 });
    for (let n = 0; n < 5; n += 1) {
      limiter.attempt("a");
    }
    time = NOW + 59_000;
    expect(limiter.attempt("b")).toEqual(refused(60));
    expect(limiter.attempt("a")).toEqual(refused(1));
  });

  it("a clock that goes back keeps what was counted", () => {
    let time = NOW;
    const limiter = createLoginLimiter({ now: () => time });
    for (let n = 0; n < 5; n += 1) {
      limiter.attempt("a");
    }
    time = NOW - 3_600_000;
    expect(limiter.attempt("a")).toMatchObject({ allowed: false });
  });

  it("reads the system clock by default", () => {
    const limiter = createLoginLimiter();
    for (let n = 0; n < 5; n += 1) {
      expect(limiter.attempt("a")).toEqual(ALLOWED);
    }
    expect(limiter.attempt("a")).toMatchObject({ allowed: false });
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53])(
    "cannot be made to remember %s addresses",
    (maxClients) => {
      expect(() => createLoginLimiter({ maxClients })).toThrow(
        new RangeError("maxClients must be a positive integer"),
      );
    },
  );
});
