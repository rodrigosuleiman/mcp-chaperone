import { describe, expect, it } from "vitest";

import { interpolate } from "../../../src/config/index.js";

describe("interpolate", () => {
  it("returns text without references unchanged", () => {
    expect(interpolate("plain text, $HOME, 100%", { HOME: "/root" })).toEqual({
      ok: true,
      value: "plain text, $HOME, 100%",
    });
    expect(interpolate("", {})).toEqual({ ok: true, value: "" });
  });

  it("CF-10 replaces ${VAR} with the value of the variable", () => {
    expect(interpolate("${A}", { A: "one" })).toEqual({ ok: true, value: "one" });
    expect(interpolate("x-${A}-${B_2}-y", { A: "one", B_2: "two" })).toEqual({
      ok: true,
      value: "x-one-two-y",
    });
  });

  it("replaces ${VAR} with an empty value when the variable is set but empty", () => {
    expect(interpolate("[${A}]", { A: "" })).toEqual({ ok: true, value: "[]" });
  });

  it("CF-11 uses the default of ${VAR:-default} when the variable is unset or empty", () => {
    expect(interpolate("${A:-fallback}", {})).toEqual({ ok: true, value: "fallback" });
    expect(interpolate("${A:-fallback}", { A: undefined })).toEqual({
      ok: true,
      value: "fallback",
    });
    expect(interpolate("${A:-fallback}", { A: "" })).toEqual({ ok: true, value: "fallback" });
    expect(interpolate("${A:-}", {})).toEqual({ ok: true, value: "" });
    expect(interpolate("${A:-a:-b c}", {})).toEqual({ ok: true, value: "a:-b c" });
  });

  it("CF-12 uses the value of ${VAR:-default} when the variable is set", () => {
    expect(interpolate("${A:-fallback}", { A: "value" })).toEqual({ ok: true, value: "value" });
  });

  it("CF-13 reports an unset variable without a default by name", () => {
    expect(interpolate("a ${MISSING} b", { OTHER: "x" })).toEqual({
      ok: false,
      message: "environment variable MISSING is not set and the reference has no default",
      variable: "MISSING",
    });
  });

  it("CF-14 does not expand references inside a value or a default", () => {
    expect(interpolate("${A}", { A: "${B}", B: "nope" })).toEqual({ ok: true, value: "${B}" });
    expect(interpolate("${A} ${B}", { A: "${B}", B: "${A}" })).toEqual({
      ok: true,
      value: "${B} ${A}",
    });
    expect(interpolate("${A:-${B}", { B: "nope" })).toEqual({ ok: true, value: "${B" });
  });

  it("CF-15 leaves command substitution, backticks and bare $VAR alone", () => {
    const text = "$(id) `id` $HOME $((1+1)) $";
    expect(interpolate(text, { HOME: "/root" })).toEqual({ ok: true, value: text });
    expect(interpolate("${A}", { A: "$(id) `id`" })).toEqual({ ok: true, value: "$(id) `id`" });
  });

  it("only reads variables the environment itself has", () => {
    expect(interpolate("${toString}", {})).toMatchObject({ ok: false, variable: "toString" });
    expect(interpolate("${constructor:-safe}", {})).toEqual({ ok: true, value: "safe" });
  });

  it.each(["${", "a ${A", "${A:-x"])("rejects the unterminated reference %j", (text) => {
    expect(interpolate(text, { A: "v" })).toEqual({
      ok: false,
      message: "unterminated variable reference: expected a closing brace",
    });
  });

  it.each(["${}", "${1A}", "${A B}", "${A-b}", "${A:b}", "${ A }", "${:-x}", "${a.b}", "${$(id)}"])(
    "rejects the malformed reference %j instead of treating it as text",
    (text) => {
      const result = interpolate(text, { A: "v" });
      expect(result.ok).toBe(false);
      expect(result).toMatchObject({
        message: expect.stringContaining("invalid variable reference") as string,
      });
    },
  );
});
