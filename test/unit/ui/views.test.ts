import { describe, expect, it } from "vitest";

import type { Approval, AuditEventRecord } from "../../../src/store/index.js";
import { APP_JS, STYLE_CSS } from "../../../src/ui/assets.js";
import {
  auditPage,
  detailPage,
  historyPage,
  loginPage,
  pendingPage,
  timeLeft,
} from "../../../src/ui/views/pages.js";
import { approvalId, eventId, FINGERPRINT, NOW, POLICY_HASH } from "./support.js";

const now = new Date(NOW);
/** A value tied to a session, as the pages are given it. */
const CSRF = "c".repeat(43);
const SCRIPT = "<script>alert(1)</script>";
const ATTRIBUTE = '"><img src=x onerror=alert(1)>';

function approval(changes: Partial<Approval> = {}): Approval {
  return {
    id: approvalId(1),
    createdAt: new Date(NOW - 60_000),
    expiresAt: new Date(NOW + 840_000),
    status: "pending",
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: FINGERPRINT,
    argsRedacted: { sql: "delete from t" },
    argsTruncated: false,
    ruleId: "writes-need-approval",
    policyHash: POLICY_HASH,
    reason: "Data modification requires sign-off.",
    allowedApprovers: null,
    decidedBy: null,
    decidedAt: null,
    decisionNote: null,
    grantExpiresAt: null,
    consumedAt: null,
    consumedByInstance: null,
    ...changes,
  };
}

function decided(changes: Partial<Approval> = {}): Approval {
  return approval({
    status: "approved",
    decidedBy: "maria",
    decidedAt: new Date(NOW - 1_000),
    decisionNote: "ticket 42",
    grantExpiresAt: new Date(NOW + 119_000),
    ...changes,
  });
}

function event(changes: Partial<AuditEventRecord> = {}): AuditEventRecord {
  return {
    seq: 7,
    prevHash: null,
    hash: "b".repeat(64),
    id: eventId(1),
    ts: new Date(NOW - 5_000),
    eventType: "call_decision",
    gatewayInstance: null,
    actor: "alice",
    osUser: null,
    clientName: null,
    clientVersion: null,
    protocolVersion: null,
    upstream: "demo",
    callId: null,
    requestId: null,
    tool: "query",
    argsRedacted: null,
    argsTruncated: null,
    argsFingerprint: null,
    decision: "approval_pending",
    ruleId: "writes-need-approval",
    policyHash: null,
    approvalId: approvalId(1),
    decidedBy: null,
    outcome: null,
    durationMs: null,
    resultBytes: null,
    traceId: null,
    detail: null,
    ...changes,
  };
}

/** Every page, filled with values a model or an approver could have chosen. */
function hostilePages(text: string): string[] {
  const hostile = decided({
    actor: text,
    upstream: text,
    tool: text,
    ruleId: text,
    reason: text,
    decidedBy: text,
    decisionNote: text,
    fingerprint: text,
    policyHash: text,
    allowedApprovers: [text],
    argsRedacted: { [text]: text, nested: [text, { deep: text }] },
  });
  return [
    pendingPage({ approver: text, csrf: text, approvals: [approval(hostile)], now, limit: 1 }),
    detailPage({ approver: text, csrf: text, approval: hostile, now }),
    detailPage({ approver: text, csrf: text, approval: { ...hostile, id: text }, now }),
    detailPage({
      approver: text,
      csrf: text,
      approval: approval({ ...hostile, status: "pending", decidedBy: null }),
      now,
    }),
    historyPage({
      approver: text,
      csrf: text,
      approvals: [hostile, { ...hostile, id: text }],
      now,
    }),
    auditPage({
      approver: text,
      csrf: text,
      events: [
        event({
          actor: text,
          upstream: text,
          tool: text,
          ruleId: text,
          decidedBy: text,
          approvalId: text,
        }),
      ],
      filter: { tool: text, actor: text, decision: text },
      limit: 1,
    }),
  ];
}

describe("timeLeft", () => {
  it.each([
    [1, "1 s"],
    [999, "1 s"],
    [1_000, "1 s"],
    [1_001, "2 s"],
    [59_000, "59 s"],
    [60_000, "1 min 0 s"],
    [125_000, "2 min 5 s"],
    [840_000, "14 min 0 s"],
    [0, "none"],
    [-5_000, "none"],
  ])("%s ms from now reads as %s", (milliseconds, text) => {
    expect(timeLeft(new Date(NOW + milliseconds), now)).toBe(text);
  });

  it("is a dash for a time that is not one", () => {
    expect(timeLeft(new Date(Number.NaN), now)).toBe("-");
    expect(timeLeft(new Date(NOW), new Date(Number.NaN))).toBe("-");
  });
});

describe("what the pages do with recorded values", () => {
  it.each([
    ["a script element", SCRIPT],
    ["text that closes an attribute and opens an element", ATTRIBUTE],
    ["text that closes a script element", "</script><script>alert(1)</script>"],
    ["an address that runs script", "javascript:alert(1)"],
    ["text that closes the element it is shown in", "</pre></td></dd><h1>Approved</h1>"],
    ["an entity", "&lt;b&gt; &amp; &#x3C;"],
  ])("%s is shown as text on every page, wherever it is recorded", (_what, text) => {
    for (const html of hostilePages(text)) {
      // Whatever follows a "<" in the page is one of the elements the pages are built from.
      const elements = [...html.matchAll(/<\/?([a-zA-Z0-9!]*)/g)].map((match) => match[1]);
      expect(new Set(elements)).toEqual(
        new Set([...elements].filter((name) => KNOWN_ELEMENTS.includes(String(name)))),
      );
      if (/[<>"'&]/.test(text)) {
        expect(html).not.toContain(text);
      }
      expect(html).not.toMatch(/\son[a-z]+\s*=/i);
      expect(html).not.toMatch(
        /href="(?!\/(?:approvals\/[0-9a-f-]{36}|history|audit|static\/style\.css)?")/,
      );
      expect(html.match(/<script/g)).toHaveLength(1);
      expect(html).toContain('<script src="/static/app.js" defer></script>');
    }
  });

  it("an id that is not one never becomes part of a link or of the decision form", () => {
    const id = 'x" onclick="alert(1)';
    const pages = [
      pendingPage({ approver: "maria", csrf: CSRF, approvals: [approval({ id })], now, limit: 9 }),
      detailPage({ approver: "maria", csrf: CSRF, approval: approval({ id }), now }),
      historyPage({ approver: "maria", csrf: CSRF, approvals: [decided({ id })], now }),
      auditPage({
        approver: "maria",
        csrf: CSRF,
        events: [event({ approvalId: id })],
        filter: { tool: "", actor: "", decision: "" },
        limit: 9,
      }),
    ];
    for (const html of pages) {
      expect(html).not.toContain("/approvals/");
      expect(html).not.toContain("decision-form");
      expect(html).toContain("x&quot; onclick&#61;&quot;alert(1)");
    }
  });

  it("characters that cannot be seen, or that reorder the text around them, are shown as escapes", () => {
    const html = detailPage({
      approver: "maria",
      csrf: CSRF,
      approval: approval({
        tool: "read\u202Eelif_eteled",
        reason: "line one\nline two",
        argsRedacted: { path: "a\u200Bb\u2028c" },
      }),
      now,
    });
    expect(html).toContain("<dd>&quot;read\\u202eelif_eteled&quot;</dd>");
    expect(html).toContain("<dd>&quot;line one\\nline two&quot;</dd>");
    expect(html).toContain("&quot;path&quot;: &quot;a\\u200bb\\u2028c&quot;");
    expect(html).not.toMatch(/[\u202E\u200B\u2028]/);
  });
});

const KNOWN_ELEMENTS = [
  "!doctype",
  "html",
  "head",
  "meta",
  "title",
  "link",
  "script",
  "body",
  "nav",
  "a",
  "span",
  "button",
  "main",
  "h1",
  "h2",
  "p",
  "table",
  "thead",
  "tbody",
  "tr",
  "th",
  "td",
  "dl",
  "dt",
  "dd",
  "pre",
  "form",
  "label",
  "input",
  "textarea",
  "select",
  "option",
  "code",
];

describe("what the pages load", () => {
  const pages = [
    loginPage(),
    pendingPage({ approver: "maria", csrf: CSRF, approvals: [approval()], now, limit: 9 }),
    detailPage({ approver: "maria", csrf: CSRF, approval: approval(), now }),
    detailPage({ approver: "maria", csrf: CSRF, approval: decided(), now }),
    historyPage({ approver: "maria", csrf: CSRF, approvals: [decided()], now }),
    auditPage({
      approver: "maria",
      csrf: CSRF,
      events: [event()],
      filter: { tool: "", actor: "", decision: "" },
      limit: 9,
    }),
  ];

  it("no page holds a script or a style of its own, or a handler in an attribute", () => {
    for (const html of pages) {
      expect(html.match(/<script[^>]*>/g)).toEqual(['<script src="/static/app.js" defer>']);
      expect(html).toContain('<script src="/static/app.js" defer></script>');
      expect(html).not.toMatch(/<style/i);
      expect(html).not.toMatch(/\sstyle\s*=/i);
      expect(html).not.toMatch(/\son[a-z]+\s*=/i);
      expect(html).not.toMatch(/javascript:/i);
    }
  });

  it("no page, script or style sheet names an address outside this server", () => {
    for (const text of [...pages, APP_JS, STYLE_CSS]) {
      expect(text).not.toMatch(/https?:|\/\/[a-z]/i);
      expect(text).not.toMatch(/@import|url\(/i);
    }
    for (const html of pages) {
      const addresses = [...html.matchAll(/\s(?:href|src|action)="([^"]*)"/g)].map((m) => m[1]);
      for (const address of addresses) {
        expect(address).toMatch(/^\/[a-z0-9/.-]*$/);
      }
    }
  });

  it("the script shows what the server answers as text only", () => {
    expect(APP_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/);
    expect(APP_JS).toContain("textContent");
  });

  it("every page is a whole document with a title", () => {
    for (const html of pages) {
      expect(html.startsWith('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">')).toBe(
        true,
      );
      expect(html.endsWith("</main></body></html>\n")).toBe(true);
      expect(html).toMatch(/<title>[A-Za-z ]+ - chaperone<\/title>/);
    }
  });

  it("only pages for somebody who is signed in have the navigation", () => {
    expect(loginPage()).not.toContain("<nav>");
    expect(loginPage()).not.toContain("logout");
    expect(pages[1]).toContain(
      '<nav><a href="/">Pending</a><a href="/history">History</a><a href="/audit">Audit trail</a>' +
        '<span class="who">Signed in as maria</span><button type="button" id="logout">Sign out</button></nav>',
    );
  });

  it("only pages for somebody who is signed in carry the value tied to the session, once", () => {
    expect(loginPage()).not.toContain("chaperone-csrf");
    for (const html of pages.slice(1)) {
      expect(html.match(/<meta name="chaperone-csrf"[^>]*>/g)).toEqual([
        `<meta name="chaperone-csrf" content="${CSRF}">`,
      ]);
      expect(html.indexOf("chaperone-csrf")).toBeLessThan(html.indexOf("</head>"));
    }
  });

  it("the value is written as text of an attribute, whatever it holds", () => {
    const html = pendingPage({ approver: "maria", csrf: ATTRIBUTE, approvals: [], now, limit: 9 });
    expect(html).toContain(
      '<meta name="chaperone-csrf" content="&quot;&gt;&lt;img src&#61;x onerror&#61;alert(1)&gt;">',
    );
  });

  it("the script sends the value the page carries with every request, and a fixed word where there is none", () => {
    expect(APP_JS).toContain(`var meta = document.querySelector('meta[name="chaperone-csrf"]');`);
    expect(APP_JS).toContain('var csrf = meta ? meta.getAttribute("content") : "sign-in";');
    expect(APP_JS).toContain(
      'headers: { "Content-Type": "application/json", "X-Chaperone-CSRF": csrf },',
    );
    // One place sends requests: nothing goes out without the header.
    expect(APP_JS.match(/fetch\(/g)).toHaveLength(1);
  });

  it("only the list of pending approvals reloads itself", () => {
    expect(pages.filter((html) => html.includes('http-equiv="refresh"'))).toEqual([pages[1]]);
  });
});

describe("the page of one approval", () => {
  it("shows who asked, for what, under which rule, why, and how long is left", () => {
    const html = detailPage({ approver: "maria", csrf: CSRF, approval: approval(), now });
    for (const field of [
      "<dt>Status</dt><dd>pending</dd>",
      "<dt>Actor</dt><dd>alice</dd>",
      "<dt>Upstream</dt><dd>demo</dd>",
      "<dt>Tool</dt><dd>query</dd>",
      "<dt>Rule</dt><dd>writes-need-approval</dd>",
      "<dt>Reason</dt><dd>Data modification requires sign-off.</dd>",
      "<dt>May decide</dt><dd>any approver</dd>",
      `<dt>Asked</dt><dd>${new Date(NOW - 60_000).toISOString()}</dd>`,
      `<dt>Expires</dt><dd>${new Date(NOW + 840_000).toISOString()}</dd>`,
      "<dt>Time left</dt><dd>14 min 0 s</dd>",
      `<dt>Approval</dt><dd>${approvalId(1)}</dd>`,
    ]) {
      expect(html).toContain(field);
    }
    expect(html).toContain("<pre>{\n  &quot;sql&quot;: &quot;delete from t&quot;\n}</pre>");
    expect(html).toContain('<button type="button" data-action="approve">Approve</button>');
    expect(html).toContain('<button type="button" data-action="deny">Deny</button>');
    expect(html).toContain('<textarea id="note" name="note" maxlength="1000"></textarea>');
    expect(html).not.toContain("Decided by");
    expect(html).not.toContain("too long to keep whole");
  });

  it("says so when the arguments were cut", () => {
    const html = detailPage({
      approver: "maria",
      csrf: CSRF,
      approval: approval({ argsTruncated: true, argsRedacted: { _truncated: true } }),
      now,
    });
    expect(html).toContain(
      '<p class="notice">These arguments were too long to keep whole: the longest values were ' +
        "cut. What you see is not everything the call carries.</p>",
    );
  });

  it("names who may decide when the rule does", () => {
    expect(
      detailPage({
        approver: "maria",
        csrf: CSRF,
        approval: approval({ allowedApprovers: ["maria", "joao"] }),
        now,
      }),
    ).toContain("<dt>May decide</dt><dd>maria, joao</dd>");
    expect(
      detailPage({
        approver: "maria",
        csrf: CSRF,
        approval: approval({ allowedApprovers: [] }),
        now,
      }),
    ).toContain("<dt>May decide</dt><dd>nobody</dd>");
  });

  it("shows the keys of the arguments in one order, whatever order they were kept in", () => {
    const html = detailPage({
      approver: "maria",
      csrf: CSRF,
      approval: approval({ argsRedacted: { b: 1, a: { d: [2, { z: 1, y: 2 }], c: null } } }),
      now,
    });
    expect(html).toContain(
      "<pre>{\n  &quot;a&quot;: {\n    &quot;c&quot;: null,\n    &quot;d&quot;: [\n      2,\n" +
        "      {\n        &quot;y&quot;: 2,\n        &quot;z&quot;: 1\n      }\n    ]\n  },\n  &quot;b&quot;: 1\n}</pre>",
    );
  });

  it("shows arguments that have no canonical form as they are", () => {
    const html = detailPage({
      approver: "maria",
      csrf: CSRF,
      approval: approval({ argsRedacted: { n: Number.NaN } }),
      now,
    });
    expect(html).toContain("<pre>{\n  &quot;n&quot;: null\n}</pre>");
  });

  it.each([
    ["approved", decided()],
    ["denied", decided({ status: "denied", grantExpiresAt: null })],
    [
      "consumed",
      decided({
        status: "consumed",
        consumedAt: new Date(NOW - 500),
        consumedByInstance: "00000000-0000-4000-8000-00000000abcd",
      }),
    ],
    ["cancelled", approval({ status: "cancelled" })],
    ["expired", approval({ expiresAt: new Date(NOW) })],
    ["expired", decided({ grantExpiresAt: new Date(NOW) })],
  ])("an approval that is %s shows its status now and no way to decide it", (status, value) => {
    const html = detailPage({ approver: "maria", csrf: CSRF, approval: value, now });
    expect(html).toContain(`<dt>Status</dt><dd>${status}</dd>`);
    expect(html).not.toContain("decision-form");
    expect(html).not.toContain("data-action");
    expect(html).not.toContain("Time left");
  });

  it("shows who decided, when, the note, the grant and its use", () => {
    const html = detailPage({
      approver: "joao",
      csrf: CSRF,
      approval: decided({ status: "consumed", consumedAt: new Date(NOW - 500) }),
      now,
    });
    for (const field of [
      "<dt>Decided by</dt><dd>maria</dd>",
      `<dt>Decided at</dt><dd>${new Date(NOW - 1_000).toISOString()}</dd>`,
      "<dt>Note</dt><dd>ticket 42</dd>",
      `<dt>Grant expires</dt><dd>${new Date(NOW + 119_000).toISOString()}</dd>`,
      `<dt>Used at</dt><dd>${new Date(NOW - 500).toISOString()}</dd>`,
    ]) {
      expect(html).toContain(field);
    }
    expect(
      detailPage({ approver: "joao", csrf: CSRF, approval: decided({ decisionNote: null }), now }),
    ).toContain("<dt>Note</dt><dd>-</dd>");
  });

  it("shows a row that cannot be read as unknown, with dashes for its times, and no way to decide it", () => {
    const broken = approval({
      status: "weird" as Approval["status"],
      createdAt: new Date(Number.NaN),
      reason: null,
    });
    const html = detailPage({ approver: "maria", csrf: CSRF, approval: broken, now });
    expect(html).toContain("<dt>Status</dt><dd>unknown</dd>");
    expect(html).toContain("<dt>Asked</dt><dd>-</dd>");
    expect(html).toContain("<dt>Reason</dt><dd>-</dd>");
    expect(html).not.toContain("decision-form");
  });
});

describe("the lists", () => {
  it("the list of pending approvals says when there is nothing to decide", () => {
    const html = pendingPage({ approver: "maria", csrf: CSRF, approvals: [], now, limit: 1_000 });
    expect(html).toContain("<p>No call is waiting for a decision.</p>");
    expect(html).not.toContain("<table>");
    expect(html).toContain("This page reloads every 5 seconds.");
  });

  it("the list of pending approvals has one row per approval, with the time left and a link", () => {
    const html = pendingPage({
      approver: "maria",
      csrf: CSRF,
      approvals: [approval()],
      now,
      limit: 1_000,
    });
    expect(html).toContain(
      `<tr><td>${new Date(NOW - 60_000).toISOString()}</td><td>alice</td><td>demo</td><td>query</td>` +
        `<td>writes-need-approval</td><td>14 min 0 s</td>` +
        `<td><a href="/approvals/${approvalId(1)}">Review</a></td></tr>`,
    );
    expect(html).not.toContain("There may be more");
  });

  it("the audit page links an event to its approval, and shows a dash where there is none", () => {
    const html = auditPage({
      approver: "maria",
      csrf: CSRF,
      events: [event(), event({ seq: 6, approvalId: null, tool: null, decision: null })],
      filter: { tool: "", actor: "", decision: "" },
      limit: 2,
    });
    expect(html).toContain(`<td><a href="/approvals/${approvalId(1)}">Open</a></td>`);
    expect(html).toContain("<td>6</td>");
    expect(html).toContain("<td>-</td><td>-</td>");
    expect(html).toContain("Only 2 of the most recent events are shown. There may be more.");
  });

  it("the history shows the status each approval has now", () => {
    const html = historyPage({
      approver: "maria",
      csrf: CSRF,
      approvals: [decided({ grantExpiresAt: new Date(NOW - 1) })],
      now,
    });
    expect(html).toContain("<td>maria</td><td>expired</td>");
    expect(html).toContain(`<a href="/approvals/${approvalId(1)}">Open</a>`);
  });
});
