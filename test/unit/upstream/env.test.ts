import { describe, expect, it } from "vitest";

import { buildUpstreamEnv, RESERVED_ENV_PREFIX } from "../../../src/upstream/index.js";

describe("buildUpstreamEnv", () => {
  it("keeps the parent's variables", () => {
    expect(buildUpstreamEnv({ PATH: "/usr/bin", HOME: "/home/someone" })).toEqual({
      PATH: "/usr/bin",
      HOME: "/home/someone",
    });
  });

  it("drops every parent variable whose name starts with the reserved prefix", () => {
    expect(RESERVED_ENV_PREFIX).toBe("CHAPERONE_");
    expect(
      buildUpstreamEnv({
        CHAPERONE_DATABASE_URL: "postgres://example.invalid/audit",
        CHAPERONE_APPROVER_TOKEN: "not-a-real-token",
        CHAPERONE_CONFIG: "/etc/chaperone.yaml",
        CHAPERONE_: "",
        KEEP: "1",
      }),
    ).toEqual({ KEEP: "1" });
  });

  it("drops reserved names whatever their case", () => {
    expect(
      buildUpstreamEnv({ chaperone_database_url: "a", Chaperone_Actor: "b", cHaPeRoNe_x: "c" }),
    ).toEqual({});
  });

  it("keeps names that only resemble the prefix", () => {
    const parent = {
      CHAPERONE: "no underscore",
      CHAPERONEX_Y: "another word",
      MY_CHAPERONE_URL: "prefix in the middle",
      " CHAPERONE_X": "leading space is another name",
    };

    expect(buildUpstreamEnv(parent)).toEqual(parent);
  });

  it("drops variables without a value", () => {
    expect(buildUpstreamEnv({ A: undefined, B: "" })).toEqual({ B: "" });
  });

  it("applies the configured variables on top of the parent's", () => {
    expect(buildUpstreamEnv({ A: "parent", B: "parent" }, { B: "configured", C: "new" })).toEqual({
      A: "parent",
      B: "configured",
      C: "new",
    });
  });

  it("passes a configured variable as given even when its name is reserved", () => {
    expect(
      buildUpstreamEnv({ CHAPERONE_DATABASE_URL: "inherited" }, { CHAPERONE_MODE: "explicit" }),
    ).toEqual({ CHAPERONE_MODE: "explicit" });
  });

  it("treats __proto__ and constructor as plain variable names", () => {
    const parent = JSON.parse('{"__proto__":"p","constructor":"c"}') as Record<string, string>;
    const configured = JSON.parse('{"__proto__":"q"}') as Record<string, string>;

    const env = buildUpstreamEnv(parent, configured);

    expect(Object.getPrototypeOf(env)).toBe(Object.prototype);
    expect(Object.entries(env)).toEqual([
      ["__proto__", "q"],
      ["constructor", "c"],
    ]);
  });

  it("does not modify its arguments and does not read the real environment", () => {
    const parent = Object.freeze({ A: "1", CHAPERONE_X: "2" });
    const configured = Object.freeze({ B: "3" });

    const env = buildUpstreamEnv(parent, configured);

    expect(env).toEqual({ A: "1", B: "3" });
    expect(env).not.toHaveProperty("PATH");
    expect(parent).toEqual({ A: "1", CHAPERONE_X: "2" });
  });
});
