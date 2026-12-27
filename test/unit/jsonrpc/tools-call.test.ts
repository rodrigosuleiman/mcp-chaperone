import { describe, expect, it } from "vitest";

import { isLookalikeKey, matchToolsCall, TOOLS_CALL } from "../../../src/jsonrpc/index.js";

describe("matchToolsCall", () => {
  it("reports the exact name as exact", () => {
    expect(TOOLS_CALL).toBe("tools/call");
    expect(matchToolsCall("tools/call")).toBe("exact");
  });

  it.each([
    ["Tools/Call", "Tools/Call"],
    ["a leading space", " tools/call"],
    ["a trailing zero-width space", "tools/call\u200b"],
    ["a full-width first letter", "\uff54ools/call"],
  ])("JR-14 flags %s", (_label, method) => {
    expect(matchToolsCall(method)).toBe("lookalike");
  });

  it.each(["tools/callback", "tools/list", "xtools/call"])("JR-15 does not flag %s", (method) => {
    expect(matchToolsCall(method)).toBe("none");
  });

  it.each([
    ["upper case", "TOOLS/CALL"],
    ["mixed case", "tOOls/cAll"],
    ["a trailing space", "tools/call "],
    ["a trailing line feed", "tools/call\n"],
    ["a trailing carriage return and line feed", "tools/call\r\n"],
    ["a leading tab", "\ttools/call"],
    ["spaces around the slash", "tools / call"],
    ["a no-break space", "tools/call\u00a0"],
    ["an ideographic space", "\u3000tools/call"],
    ["a line separator", "tools/call\u2028"],
    ["a null character", "tools/call\u0000"],
    ["a null character inside", "tools\u0000/call"],
    ["a delete character", "tools/call\u007f"],
    ["a zero-width space inside", "to\u200bols/call"],
    ["a zero-width non-joiner", "tools/\u200ccall"],
    ["a zero-width joiner", "tools/c\u200dall"],
    ["a word joiner", "tools/call\u2060"],
    ["a soft hyphen", "tools/ca\u00adll"],
    ["a byte order mark", "\ufefftools/call"],
    ["a right-to-left override", "\u202etools/call"],
    ["a variation selector", "tools/call\ufe0f"],
    ["a Hangul filler", "tools/call\u3164"],
    ["a tag character", "tools/call\u{e0061}"],
    ["a combining grapheme joiner", "tools\u034f/call"],
    ["a full-width name", "\uff54\uff4f\uff4f\uff4c\uff53\uff0f\uff43\uff41\uff4c\uff4c"],
    [
      "a full-width upper-case name",
      "\uff34\uff2f\uff2f\uff2c\uff33\uff0f\uff23\uff21\uff2c\uff2c",
    ],
    ["mathematical bold letters", "\u{1d42d}\u{1d428}\u{1d428}\u{1d425}\u{1d42c}/call"],
    ["a long s", "tool\u017f/call"],
    ["a full-width solidus", "tools\uff0fcall"],
    ["a circled letter", "tools/\u24d2all"],
  ])("flags %s", (_label, method) => {
    expect(matchToolsCall(method)).toBe("lookalike");
  });

  it.each([
    ["an empty name", ""],
    ["only spaces", "   "],
    ["a different namespace", "resources/call"],
    ["a longer name", "tools/call/extra"],
    ["a prefix", "tools/cal"],
    ["a doubled slash", "tools//call"],
    ["a backslash", "tools\\call"],
    ["a missing slash", "toolscall"],
    ["a dot", "tools.call"],
    ["an escaped zero-width space spelled out", "tools/call\\u200b"],
    ["a Cyrillic o", "t\u043eols/call"],
    ["a Greek omicron", "t\u03bfols/call"],
    ["an accented letter", "t\u00f3ols/call"],
    ["a combining accent", "to\u0301ols/call"],
    ["a division slash", "tools\u2215call"],
    ["a fraction slash", "tools\u2044call"],
    ["another tools method", "tools/list"],
    ["a notification name", "notifications/tools/list_changed"],
    ["a task method", "tasks/result"],
  ])("does not flag %s", (_label, method) => {
    expect(matchToolsCall(method)).toBe("none");
  });

  it("handles names that are not well-formed Unicode without throwing", () => {
    expect(matchToolsCall("tools/call\ud800")).toBe("none");
    expect(matchToolsCall("\udc00tools/call")).toBe("none");
    expect(matchToolsCall("\ud800")).toBe("none");
  });

  // No clock here: folding is a fixed number of single passes over the name
  // (normalize, lower-case, normalize, one character-class replace with no
  // quantifier to backtrack), so the check is that million-character names
  // are classified correctly wherever the deciding character sits.
  it("classifies million-character names correctly", () => {
    const filler = "\u200b".repeat(1_000_000);
    expect(matchToolsCall(`tools/call${filler}`)).toBe("lookalike");
    expect(matchToolsCall(`${filler}tools/call`)).toBe("lookalike");
    expect(matchToolsCall(`tools/${filler}call`)).toBe("lookalike");
    expect(matchToolsCall(`tools/call${filler}x`)).toBe("none");
    expect(matchToolsCall(`x${filler}tools/call`)).toBe("none");
    expect(matchToolsCall("x".repeat(1_000_000))).toBe("none");
    expect(matchToolsCall("tools/call".repeat(100_000))).toBe("none");
  });
});

describe("isLookalikeKey", () => {
  const names = ["name", "arguments"];

  it.each(["name", "arguments"])("does not flag %s itself", (key) => {
    expect(isLookalikeKey(key, names)).toBe(false);
  });

  it.each([
    ["another case", "Name"],
    ["upper case", "ARGUMENTS"],
    ["a space at the end", "name "],
    ["a zero-width space", "na\u200bme"],
    ["full-width letters", "\uff4e\uff41\uff4d\uff45"],
    ["a byte order mark", "\ufeffarguments"],
    ["a long s", "argument\u017f"],
  ])("flags a key in %s", (_label, key) => {
    expect(isLookalikeKey(key, names)).toBe(true);
  });

  it.each([
    ["an empty key", ""],
    ["a longer key", "names"],
    ["a shorter key", "nam"],
    ["a Cyrillic letter", "n\u0430me"],
    ["an accented letter", "n\u00e1me"],
    ["another key", "_meta"],
    ["a key named like an inherited member", "toString"],
  ])("does not flag %s", (_label, key) => {
    expect(isLookalikeKey(key, names)).toBe(false);
  });

  it("flags nothing when there are no names", () => {
    expect(isLookalikeKey("Name", [])).toBe(false);
  });
});
