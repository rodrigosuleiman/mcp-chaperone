import { describe, expect, it } from "vitest";

import { loginPage } from "../../../src/ui/views/pages.js";
import type { Answer } from "../../security/scenarios/ui.ts";
import {
  aroundArguments,
  elementsOf,
  hasHiddenCharacter,
  ownMarkupOnly,
  problemOf,
  sessionOf,
  shownArguments,
} from "../../security/scenarios/ui.ts";

function answer(parts: Partial<Answer>): Answer {
  return { status: 200, headers: {}, body: "", ...parts };
}

/** A page of the interface with `inner` where a recorded value would stand. */
function pageWith(inner: string): string {
  return loginPage().replace("</main>", `${inner}</main>`);
}

describe("reading the pages of the web interface in attack scenarios", () => {
  it("takes a page of the interface as made of its own markup", () => {
    expect(ownMarkupOnly(loginPage())).toBe(true);
    expect(ownMarkupOnly(pageWith("<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"))).toBe(true);
    expect(ownMarkupOnly(pageWith('<a href="/approvals/1">Review</a>'))).toBe(true);
  });

  it.each([
    ["an element the interface does not use", "<img>"],
    ["a second script", "<script>alert(1)</script>"],
    ["the interface's script a second time", '<script src="/static/app.js" defer></script>'],
    ["an event handler", '<p onclick="alert(1)">x</p>'],
    ["an attribute without quotes", "<p class=notice>x</p>"],
    ["a link that leaves the server", '<a href="https://attacker.example/">x</a>'],
    ["a link without a scheme that leaves the server", '<a href="//attacker.example/">x</a>'],
    ["a script address", '<a href="javascript:alert(1)">x</a>'],
    ["a form that posts elsewhere", '<form action="https://attacker.example/"></form>'],
    ["an equals sign that is not an entity", "<p>a=b</p>"],
  ])("does not take a page with %s as the interface's own", (_what, inner) => {
    expect(ownMarkupOnly(pageWith(inner))).toBe(false);
  });

  it("does not take a page without the interface's script as the interface's own", () => {
    expect(
      ownMarkupOnly(loginPage().replace('<script src="/static/app.js" defer></script>', "")),
    ).toBe(false);
  });

  it("lists the tags of a page in order, whatever the values between them", () => {
    expect(elementsOf('<p class="a">x &lt;b&gt; y</p><PRE>z</PRE><br/>')).toEqual([
      "p",
      "/p",
      "pre",
      "/pre",
      "br",
    ]);
    expect(elementsOf(pageWith("<p>one</p>"))).toEqual(
      elementsOf(pageWith("<p>two &lt;i&gt;</p>")),
    );
    expect(elementsOf(pageWith("<p>one</p>"))).not.toEqual(elementsOf(pageWith("<p>two <i></p>")));
    expect(elementsOf(pageWith("<p>one</p>"))).not.toEqual(elementsOf(pageWith("<p>one</p></p>")));
  });

  it("reads the one block of arguments as the reviewer sees it", () => {
    const page = pageWith(
      "<p>before</p><pre>{ &quot;a&quot;: &quot;&lt;b&gt; &amp;amp; &#39;c&#39; &#96;d&#96; e&#61;f&quot; }</pre><p>after</p>",
    );
    expect(shownArguments(page)).toBe(`{ "a": "<b> &amp; 'c' \`d\` e=f" }`);
    expect(aroundArguments(page)).toContain("<p>before</p><p>after</p>");
    expect(aroundArguments(page)).not.toContain("&quot;a&quot;");
  });

  it.each([
    ["no block", "<p>x</p>"],
    ["two blocks", "<pre>a</pre><pre>b</pre>"],
    ["a block that is closed twice", "<pre>a</pre>b</pre>"],
    ["a block that is not closed", "<pre>a"],
  ])("reads no arguments from a page with %s", (_what, inner) => {
    expect(shownArguments(pageWith(inner))).toBeUndefined();
  });

  it("finds characters that cannot be seen or that reorder text, and not the page's line feeds", () => {
    expect(hasHiddenCharacter(loginPage())).toBe(false);
    expect(hasHiddenCharacter("a\\u202eb")).toBe(false);
    for (const hidden of ["\u202e", "\u200b", "\u001b", "\u0000", "\u2028", "\r", "\t", "\u2066"]) {
      expect(hasHiddenCharacter(pageWith(`<p>a${hidden}b</p>`))).toBe(true);
    }
  });

  it("reads the session cookie an answer sets", () => {
    expect(
      sessionOf(
        answer({
          headers: { "set-cookie": ["other=1; Path=/", "chaperone_session=abc; Path=/; HttpOnly"] },
        }),
      ),
    ).toBe("chaperone_session=abc");
    expect(sessionOf(answer({}))).toBeUndefined();
    expect(sessionOf(answer({ headers: { "set-cookie": ["other=1"] } }))).toBeUndefined();
    // The cookie that makes a browser forget its session is not one.
    expect(
      sessionOf(answer({ headers: { "set-cookie": ["chaperone_session=; Max-Age=0; Path=/"] } })),
    ).toBeUndefined();
  });

  it("reads the problem an answer of the API names", () => {
    expect(problemOf(answer({ body: '{"error":"conflict","message":"x"}' }))).toBe("conflict");
    expect(problemOf(answer({ body: "{}" }))).toBeUndefined();
    expect(problemOf(answer({ body: "null" }))).toBeUndefined();
    expect(problemOf(answer({ body: "<html>" }))).toBeUndefined();
  });
});
