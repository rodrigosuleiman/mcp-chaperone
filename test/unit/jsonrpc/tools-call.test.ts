import { describe, expect, it, vi } from "vitest";

import {
  isLookalikeKey,
  matchToolsCall,
  MAX_FOLDED_COMBINING_SEQUENCE,
  TOOLS_CALL,
} from "../../../src/jsonrpc/index.js";
import { MAX_COMBINING_SEQUENCE } from "../../../src/policy/index.js";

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

describe("names with long runs of combining marks", () => {
  const ACUTE = "\u0301";
  const run = (length: number, mark = ACUTE): string => mark.repeat(length);

  it("has the bound of the policy's nfkc normalizer", () => {
    expect(MAX_FOLDED_COMBINING_SEQUENCE).toBe(30);
    expect(MAX_FOLDED_COMBINING_SEQUENCE).toBe(MAX_COMBINING_SEQUENCE);
  });

  it("a method with 30 marks in a row is folded and one with 31 is taken for a disguise", () => {
    expect(matchToolsCall(`tools/call${run(30)}`)).toBe("none");
    expect(matchToolsCall(`tools/call${run(31)}`)).toBe("lookalike");
    expect(matchToolsCall(`x${run(31)}`)).toBe("lookalike");
    expect(matchToolsCall(run(31))).toBe("lookalike");
  });

  it("marks that the fold removes do not get around the bound", () => {
    // The combining grapheme joiner is a mark and is ignorable: 30 of them fold away.
    expect(matchToolsCall(`tools${run(30, "\u034f")}/call`)).toBe("lookalike");
    expect(matchToolsCall(`tools${run(31, "\u034f")}/call`)).toBe("lookalike");
  });

  it("counts the halfwidth sound marks, which become combining marks, and mixed runs", () => {
    expect(matchToolsCall(`a${run(31, "\uff9e")}`)).toBe("lookalike");
    expect(matchToolsCall(`a${run(15)}${run(16, "\uff9f")}`)).toBe("lookalike");
    expect(matchToolsCall(`a${run(15)}b${run(16)}`)).toBe("none");
  });

  it("a key with 31 marks in a row is a look-alike, unless it is one of the names itself", () => {
    expect(isLookalikeKey(`name${run(30)}`, ["name"])).toBe(false);
    expect(isLookalikeKey(`name${run(31)}`, ["name"])).toBe(true);
    expect(isLookalikeKey(run(31), [])).toBe(true);
    expect(isLookalikeKey(run(31), [run(31)])).toBe(false);
  });

  it("does not normalize a name of a quarter of a million marks", () => {
    // Normalizing this run takes tens of seconds; the test passes only because nobody does.
    const marks = run(250_000);
    const normalize = vi.spyOn(String.prototype, "normalize");
    try {
      expect(matchToolsCall(`tools/call${marks}`)).toBe("lookalike");
      expect(isLookalikeKey(`method${marks}`, ["method"])).toBe(true);
      expect(normalize).not.toHaveBeenCalled();
      // The spy sees the calls that do happen.
      expect(matchToolsCall("Tools/Call")).toBe("lookalike");
      expect(normalize).toHaveBeenCalled();
    } finally {
      normalize.mockRestore();
    }
  });
});
