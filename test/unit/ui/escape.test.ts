import { describe, expect, it } from "vitest";

import { escapeHtml, shownHtml, visibleText } from "../../../src/ui/index.js";

describe("escapeHtml", () => {
  it("writes every character that opens or closes a tag, an entity or an attribute as an entity", () => {
    expect(escapeHtml(`<a href="x" title='y'>&\`=`)).toBe(
      "&lt;a href&#61;&quot;x&quot; title&#61;&#39;y&#39;&gt;&amp;&#96;&#61;",
    );
  });

  it("leaves other text as it is", () => {
    expect(escapeHtml("select * from users where id = 7".replace("=", "is"))).toBe(
      "select * from users where id is 7",
    );
    expect(escapeHtml("")).toBe("");
    expect(escapeHtml("çã 日本 🙂")).toBe("çã 日本 🙂");
  });

  it("escapes an entity that is already there once more, so that it reads as it was written", () => {
    expect(escapeHtml("&lt;script&gt;")).toBe("&amp;lt;script&amp;gt;");
  });
});

describe("visibleText", () => {
  it("shows text made of characters that can be seen as it is", () => {
    expect(visibleText("write_file")).toBe("write_file");
    expect(visibleText('a "quoted" \\ word')).toBe('a "quoted" \\ word');
  });

  it.each([
    ["a line break", "one\ntwo", '"one\\ntwo"'],
    ["a right-to-left override", "safe\u202Eevil", '"safe\\u202eevil"'],
    ["a zero-width space", "dele\u200Bte", '"dele\\u200bte"'],
    ["an escape character", "\u001B[2J", '"\\u001b[2J"'],
    ["a line separator", "a\u2028b", '"a\\u2028b"'],
    ["a tab", "a\tb", '"a\\tb"'],
    ["half of a surrogate pair", "a\uD83Db", '"a\\ud83db"'],
    ["a private-use character", "a\uE000b", '"a\\ue000b"'],
  ])("shows text with %s as a JSON string with the character escaped", (_what, value, shown) => {
    expect(visibleText(value)).toBe(shown);
  });
});

describe("shownHtml", () => {
  it("is a dash for no value", () => {
    expect(shownHtml(null)).toBe("-");
  });

  it("escapes after making the text visible", () => {
    expect(shownHtml("<b>\u202E")).toBe("&quot;&lt;b&gt;\\u202e&quot;");
    expect(shownHtml("<b>")).toBe("&lt;b&gt;");
  });
});
