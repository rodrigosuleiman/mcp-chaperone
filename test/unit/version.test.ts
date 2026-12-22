import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { VERSION } from "../../src/version.js";

function readJson(relativePath: string): unknown {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), "utf8"));
}

function versionOf(value: unknown): unknown {
  return typeof value === "object" && value !== null && "version" in value
    ? value.version
    : undefined;
}

describe("VERSION", () => {
  it("matches the version in package.json", () => {
    expect(VERSION).toBe(versionOf(readJson("../../package.json")));
  });

  it("matches the version in package-lock.json", () => {
    expect(VERSION).toBe(versionOf(readJson("../../package-lock.json")));
  });

  it("is a semantic version", () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/);
  });
});
