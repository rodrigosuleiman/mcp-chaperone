import type { InjectOptions, LightMyRequestResponse } from "fastify";
import { describe, expect, it } from "vitest";

import {
  CSRF_HEADER,
  LOGIN_ATTEMPTS_PER_WINDOW,
  LOGIN_WINDOW_MS,
  SECURITY_HEADERS,
  SIGN_IN_CSRF,
} from "../../../src/ui/index.js";
import {
  approvalId,
  auditEvent,
  cookieOf,
  NOW,
  pending,
  testServer,
  token,
  UNKNOWN_ID,
  withMethods,
} from "./support.js";
import type { TestServer } from "./support.js";

const CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const CSRF_FAILED = {
  error: "csrf_check_failed",
  message:
    "The request does not carry the X-Chaperone-CSRF header this session expects. " +
    "Reload the page and try again. Nothing was changed.",
};
const FOREIGN_ORIGIN = {
  error: "foreign_origin",
  message: "The request was made by a page of another site. Nothing was changed.",
};
const UNKNOWN_HOST = {
  error: "unknown_host",
  message:
    "The request names a host this server does not answer to. Open the interface by its " +
    "IP address, as localhost, or under the name of approval.notify.ui_base_url.",
};
const TOO_MANY = {
  error: "too_many_attempts",
  message: "Too many attempts to sign in from this address. Wait a minute and try again.",
};

const SCRIPT = "<script>alert(1)</script>";
const ATTRIBUTE = '"><img src=x onerror=alert(1)>';
const CLOSING = "</script><script>alert(2)</script>";
const ADDRESS = "javascript:alert(3)";

/** The four headers every answer carries. */
function expectSecurityHeaders(response: LightMyRequestResponse): void {
  expect(response.headers["content-security-policy"]).toBe(CSP);
  expect(response.headers["x-content-type-options"]).toBe("nosniff");
  expect(response.headers["referrer-policy"]).toBe("no-referrer");
  expect(response.headers["cache-control"]).toBe("no-store");
}

/** The pages somebody who is signed in can open, with one approval decided and one pending. */
const PAGES = [
  "/",
  `/approvals/${approvalId(1)}`,
  `/approvals/${approvalId(2)}`,
  "/history",
  "/audit",
];

/**
 * A server whose store holds the text in every place a caller, a policy or
 * an approver can put text: the arguments, the tool, the actor, the upstream,
 * the rule, the reason and the note of a decision.
 */
async function hostileServer(text: string): Promise<{ t: TestServer; cookie: string }> {
  const t = await testServer();
  const fields = {
    actor: text,
    upstream: text,
    tool: text,
    ruleId: text,
    reason: text,
    argsRedacted: { [text]: text, nested: [text, { deep: text }] },
  };
  await t.store.createApproval(pending(1, fields));
  await t.store.createApproval(pending(2, fields));
  await t.store.appendAudit(
    auditEvent(1, { actor: text, upstream: text, tool: text, ruleId: text }),
  );
  const cookie = await t.signIn();
  const decided = await t.post(`/api/approvals/${approvalId(1)}/deny`, { note: text }, cookie);
  expect(decided.statusCode).toBe(200);
  return { t, cookie };
}

/** The pages of {@link PAGES} as the server sends them. */
async function hostilePages(text: string): Promise<string[]> {
  const { t, cookie } = await hostileServer(text);
  const pages: string[] = [];
  for (const url of PAGES) {
    const response = await t.get(url, cookie);
    expect(response.statusCode).toBe(200);
    expect(response.headers["content-type"]).toBe("text/html; charset=utf-8");
    pages.push(response.body);
  }
  return pages;
}

/** Every element a page opens, by name. */
function elementsOf(html: string): string[] {
  return [...html.matchAll(/<([a-zA-Z][a-zA-Z0-9]*)/g)].map((match) => String(match[1]));
}

describe("recorded values in the pages the server sends", () => {
  it("UI-31: an argument that is a script element is shown as text", async () => {
    for (const html of await hostilePages(SCRIPT)) {
      expect(html).not.toContain(SCRIPT);
      expect(html).not.toContain("<script>");
      expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
      expect(html.match(/<script/g)).toHaveLength(1);
    }
  });

  it("UI-32: an argument that closes an attribute and opens an element is shown as text", async () => {
    for (const html of await hostilePages(ATTRIBUTE)) {
      expect(html).not.toContain(ATTRIBUTE);
      expect(elementsOf(html)).not.toContain("img");
      expect(html).not.toMatch(/\sonerror\s*=/i);
      expect(html).toContain("&quot;&gt;&lt;img src&#61;x onerror&#61;alert(1)&gt;");
    }
  });

  it("UI-33: tool, actor, upstream, rule, reason and note with HTML in them are shown as text", async () => {
    const { t, cookie } = await hostileServer(SCRIPT);
    const escaped = "&lt;script&gt;alert(1)&lt;/script&gt;";
    const decided = (await t.get(`/approvals/${approvalId(1)}`, cookie)).body;
    for (const field of ["Actor", "Upstream", "Tool", "Rule", "Reason", "Note"]) {
      expect(decided).toContain(`<dt>${field}</dt><dd>${escaped}</dd>`);
    }
    // The list of pending approvals: actor, upstream, tool and rule.
    const pendingList = (await t.get("/", cookie)).body;
    expect(pendingList.split(escaped)).toHaveLength(5);
    // The history: actor, upstream, tool and the note.
    const history = (await t.get("/history", cookie)).body;
    expect(history.split(escaped).length).toBeGreaterThanOrEqual(5);
    // The audit trail: the call's event and the decision's.
    const audit = (await t.get("/audit", cookie)).body;
    expect(audit.split(escaped).length).toBeGreaterThanOrEqual(7);
    for (const html of [decided, pendingList, history, audit]) {
      expect(html).not.toContain(SCRIPT);
    }
  });

  it("UI-34: an argument that closes a script element closes nothing in a page", async () => {
    for (const html of await hostilePages(CLOSING)) {
      expect(html).not.toContain(CLOSING);
      // The one script element of a page is closed where the page closes it, and has no content.
      expect(html.match(/<\/script/g)).toHaveLength(1);
      expect(html).toContain('<script src="/static/app.js" defer></script></head>');
      expect(html).toContain("&lt;/script&gt;&lt;script&gt;alert(2)&lt;/script&gt;");
    }
  });

  it("UI-35: an argument that is a javascript: address never becomes the address of a link", async () => {
    for (const html of await hostilePages(ADDRESS)) {
      const addresses = [...html.matchAll(/\s(?:href|src|action|formaction)\s*=\s*"([^"]*)"/g)].map(
        (match) => String(match[1]),
      );
      expect(addresses.length).toBeGreaterThan(0);
      for (const address of addresses) {
        expect(address).toMatch(/^\/[a-z0-9/.-]*$/);
      }
      // Every attribute that holds an address is quoted: none slips past the check above.
      expect(html).not.toMatch(/\s(?:href|src|action|formaction)\s*=\s*[^"\s]/);
      expect(html).toContain("javascript:alert(3)");
    }
  });

  it("the same values in the API are JSON text, with a JSON content type the browser may not guess at", async () => {
    const { t, cookie } = await hostileServer(SCRIPT);
    for (const url of ["/api/approvals", `/api/approvals/${approvalId(1)}`, "/api/audit"]) {
      const response = await t.get(url, cookie);
      expect(response.statusCode).toBe(200);
      expect(response.headers["content-type"]).toBe("application/json; charset=utf-8");
      expect(response.headers["x-content-type-options"]).toBe("nosniff");
      expect(response.body).toContain(SCRIPT);
    }
  });
});

describe("what the pages the server sends load and run", () => {
  it.each([
    ["plain values", "query"],
    ["hostile values", `${SCRIPT}${ATTRIBUTE}`],
  ])("UI-38: no page loads anything from another server (%s)", async (_what, text) => {
    const { t, cookie } = await hostileServer(text);
    const pages = [(await t.get("/login")).body];
    for (const url of PAGES) {
      pages.push((await t.get(url, cookie)).body);
    }
    for (const html of pages) {
      // Whatever a page loads is one of the two files of this server.
      const loaded = [
        ...html.matchAll(/<(script|link|img|iframe|object|embed|video|audio|source)\b[^>]*>/g),
      ];
      expect(loaded.map((match) => match[0])).toEqual([
        '<link rel="stylesheet" href="/static/style.css">',
        '<script src="/static/app.js" defer>',
      ]);
      // No address in an attribute leaves this server, and nothing names a scheme or a host.
      const addresses = [...html.matchAll(/\s(?:href|src|action)="([^"]*)"/g)].map((match) =>
        String(match[1]),
      );
      for (const address of addresses) {
        expect(address).toMatch(/^\/[a-z0-9/.-]*$/);
        expect(address.startsWith("//")).toBe(false);
      }
      expect(html).not.toMatch(/<base\b/i);
    }
    for (const url of ["/static/app.js", "/static/style.css"]) {
      const file = await t.get(url);
      expect(file.statusCode).toBe(200);
      expect(file.body).not.toMatch(/https?:|\/\/[a-z]|@import|url\(/i);
    }
  });

  it.each([
    ["plain values", "query"],
    ["hostile values", `${SCRIPT}${ATTRIBUTE}`],
  ])(
    "UI-39: no page holds a script, a style or a handler of its own, so the policy it is sent with lets all of it run (%s)",
    async (_what, text) => {
      const { t, cookie } = await hostileServer(text);
      const responses = [await t.get("/login")];
      for (const url of PAGES) {
        responses.push(await t.get(url, cookie));
      }
      for (const response of responses) {
        const html = response.body;
        // The policy has no 'unsafe-inline' and no nonce: nothing written in a page runs.
        expect(response.headers["content-security-policy"]).toBe(CSP);
        expect(html.match(/<script[^>]*>[^<]*<\/script>/g)).toEqual([
          '<script src="/static/app.js" defer></script>',
        ]);
        expect(html).not.toMatch(/<style\b/i);
        expect(html).not.toMatch(/\sstyle\s*=/i);
        expect(html).not.toMatch(/\son[a-z]+\s*=/i);
        expect(html).not.toMatch(/javascript:\S*"/i);
      }
      // The files the pages load are what the policy allows: the server's own, typed as what they are.
      const script = await t.get("/static/app.js");
      expect(script.headers["content-type"]).toBe("text/javascript; charset=utf-8");
      const style = await t.get("/static/style.css");
      expect(style.headers["content-type"]).toBe("text/css; charset=utf-8");
    },
  );
});

describe("the headers of every answer", () => {
  it("UI-36: every page carries the content security policy, nosniff and no-referrer", async () => {
    const { t, cookie } = await hostileServer("query");
    const login = await t.get("/login");
    expect(login.headers["content-type"]).toBe("text/html; charset=utf-8");
    expectSecurityHeaders(login);
    for (const url of PAGES) {
      const response = await t.get(url, cookie);
      expect(response.headers["content-type"]).toBe("text/html; charset=utf-8");
      expectSecurityHeaders(response);
    }
  });

  it("UI-37: every page for somebody who is signed in says it is not to be stored", async () => {
    const { t, cookie } = await hostileServer("query");
    for (const url of PAGES) {
      const response = await t.get(url, cookie);
      expect(response.statusCode).toBe(200);
      expect(response.headers["cache-control"]).toBe("no-store");
    }
  });

  it("the headers are the ones the server names, and nothing else may be loaded, framed or posted to", () => {
    expect(SECURITY_HEADERS).toEqual({
      "content-security-policy": CSP,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
    });
    expect(Object.isFrozen(SECURITY_HEADERS)).toBe(true);
  });

  it.each<[string, number, InjectOptions]>([
    ["the API without a session", 401, { method: "GET", url: "/api/approvals" }],
    ["a page without a session", 302, { method: "GET", url: "/" }],
    ["the health check", 200, { method: "GET", url: "/healthz" }],
    ["the script", 200, { method: "GET", url: "/static/app.js" }],
    ["the style sheet", 200, { method: "GET", url: "/static/style.css" }],
    ["an address that is not there", 404, { method: "GET", url: "/nothing" }],
    ["a method an address does not take", 405, { method: "DELETE", url: "/login" }],
    ["an address that cannot be decoded", 400, { method: "GET", url: "/approvals/%zz" }],
    [
      "a body that is too large",
      413,
      {
        method: "POST",
        url: "/api/login",
        headers: { "content-type": "application/json" },
        payload: JSON.stringify({ token: "x".repeat(20_000) }),
      },
    ],
    [
      "a body that is not JSON",
      422,
      {
        method: "POST",
        url: "/api/login",
        headers: { "content-type": "application/json" },
        payload: "{",
      },
    ],
    [
      "a request to sign in that is refused",
      401,
      {
        method: "POST",
        url: "/api/login",
        headers: { [CSRF_HEADER]: SIGN_IN_CSRF },
        payload: { token: token(9) },
      },
    ],
    [
      "a request to sign in that is accepted",
      200,
      {
        method: "POST",
        url: "/api/login",
        headers: { [CSRF_HEADER]: SIGN_IN_CSRF },
        payload: { token: token(1) },
      },
    ],
    ["a request without the CSRF header", 403, { method: "POST", url: "/api/login", payload: {} }],
    [
      "a request for a host the server does not know",
      421,
      { method: "GET", url: "/login", headers: { host: "attacker.example" } },
    ],
    [
      "a request from a page of another site",
      403,
      { method: "POST", url: "/api/login", headers: { origin: "https://attacker.example" } },
    ],
    ["a HEAD request", 200, { method: "HEAD", url: "/login" }],
  ])("%s carries them too", async (_what, status, request) => {
    const { server } = await testServer();
    const response = await server.app.inject(request);
    expect(response.statusCode).toBe(status);
    expectSecurityHeaders(response);
  });

  it("an answer to an error inside the server carries them too", async () => {
    const { get, signIn } = await testServer({}, (store) =>
      withMethods(store, {
        listApprovals: () => Promise.reject(new Error("boom")),
      }),
    );
    const response = await get("/", await signIn());
    expect(response.statusCode).toBe(500);
    expectSecurityHeaders(response);
  });
});

describe("the CSRF header", () => {
  it("the pages of a session carry the value tied to it, and the sign-in page carries none", async () => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    const value = t.csrfOf(cookie);
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // Not the session id: the cookie alone does not give it away.
    expect(cookie).not.toContain(value);
    for (const url of ["/", `/approvals/${approvalId(1)}`, "/history", "/audit"]) {
      const html = (await t.get(url, cookie)).body;
      expect(/<meta name="chaperone-csrf" content="([^"]*)">/.exec(html)?.[1]).toBe(value);
    }
    expect((await t.get("/login")).body).not.toContain("chaperone-csrf");
    expect((await t.get("/login", cookie)).body).not.toContain("chaperone-csrf");
    // The script sends what the page carries, and the fixed word where the page carries nothing.
    const script = (await t.get("/static/app.js")).body;
    expect(script).toContain(`document.querySelector('meta[name="chaperone-csrf"]')`);
    expect(script).toContain(`meta.getAttribute("content") : "${SIGN_IN_CSRF}"`);
    expect(script).toContain('"X-Chaperone-CSRF": csrf');
  });

  it("each session has a value of its own, and signing in again gives a new one", async () => {
    const t = await testServer();
    const first = await t.signIn();
    const second = await t.signIn(token(2));
    const again = await t.signIn();
    expect(new Set([t.csrfOf(first), t.csrfOf(second), t.csrfOf(again)]).size).toBe(3);
  });

  it.each([
    ["approve", `/api/approvals/${approvalId(1)}/approve`],
    ["deny", `/api/approvals/${approvalId(1)}/deny`],
    ["sign out", "/api/logout"],
  ])(
    "UI-13: a request to %s without the header is answered 403 and changes nothing",
    async (_what, url) => {
      const t = await testServer();
      await t.store.createApproval(pending(1));
      const cookie = await t.signIn();
      const response = await t.server.app.inject({
        method: "POST",
        url,
        headers: { cookie },
        payload: {},
      });
      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual(CSRF_FAILED);
      expect(response.headers["set-cookie"]).toBeUndefined();
      expect(await t.store.getApproval(approvalId(1))).toMatchObject({ status: "pending" });
      expect(await t.store.listAudit({})).toEqual([]);
      // The session is still one, and the same request with the header goes through.
      expect((await t.get("/api/approvals", cookie)).statusCode).toBe(200);
      expect((await t.post(url, {}, cookie)).statusCode).toBe(200);
    },
  );

  it("UI-13: a request to sign in without the header is answered 403 and begins no session", async () => {
    const t = await testServer();
    const response = await t.server.app.inject({
      method: "POST",
      url: "/api/login",
      payload: { token: token(1) },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual(CSRF_FAILED);
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(t.server.sessions.size()).toBe(0);
  });

  it("UI-14: the value of another session is answered 403 and changes nothing", async () => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const maria = await t.signIn();
    const joao = await t.signIn(token(2));
    for (const url of [`/api/approvals/${approvalId(1)}/approve`, "/api/logout"]) {
      const response = await t.post(url, {}, maria, { [CSRF_HEADER]: t.csrfOf(joao) });
      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual(CSRF_FAILED);
    }
    expect(await t.store.getApproval(approvalId(1))).toMatchObject({ status: "pending" });
    expect((await t.get("/api/approvals", maria)).statusCode).toBe(200);
  });

  it.each([
    ["an empty value", () => ""],
    ["the word a request to sign in carries", () => SIGN_IN_CSRF],
    ["the session id", (_t: TestServer, cookie: string) => cookie.split("=")[1] ?? ""],
    [
      "the value with one more character",
      (t: TestServer, cookie: string) => `${t.csrfOf(cookie)}A`,
    ],
    [
      "the value without its last character",
      (t: TestServer, cookie: string) => t.csrfOf(cookie).slice(0, -1),
    ],
    ["the value with a space after it", (t: TestServer, cookie: string) => `${t.csrfOf(cookie)} `],
    [
      "the value twice",
      (t: TestServer, cookie: string) => `${t.csrfOf(cookie)}, ${t.csrfOf(cookie)}`,
    ],
    ["the value in another case", (t: TestServer, cookie: string) => swapCase(t.csrfOf(cookie))],
    ["a value from before the session began", () => "A".repeat(43)],
  ])("UI-14: %s is answered 403", async (_what, value) => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    const response = await t.post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie, {
      [CSRF_HEADER]: value(t, cookie),
    });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual(CSRF_FAILED);
    expect(await t.store.getApproval(approvalId(1))).toMatchObject({ status: "pending" });
  });

  it("UI-14: a request to sign in with a session's value in place of the fixed word is answered 403", async () => {
    const t = await testServer();
    const cookie = await t.signIn();
    const response = await t.post("/api/login", { token: token(2) }, cookie, {
      [CSRF_HEADER]: t.csrfOf(cookie),
    });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual(CSRF_FAILED);
    expect(t.server.sessions.size()).toBe(1);
  });

  it("the value of a session that is over opens nothing: who is not signed in is told so first", async () => {
    const t = await testServer();
    const cookie = await t.signIn();
    expect((await t.post("/api/logout", {}, cookie)).statusCode).toBe(200);
    const response = await t.post("/api/logout", {}, cookie);
    expect(response.statusCode).toBe(401);
  });

  it("the header is checked before the address or the body is looked at", async () => {
    const t = await testServer();
    const cookie = await t.signIn();
    for (const [url, payload] of [
      [`/api/approvals/${UNKNOWN_ID}/approve`, {}],
      ["/api/approvals/not-an-id/deny", {}],
      [`/api/approvals/${approvalId(1)}/approve`, { note: 7 }],
    ] as const) {
      const response = await t.server.app.inject({
        method: "POST",
        url,
        headers: { cookie },
        payload,
      });
      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual(CSRF_FAILED);
    }
  });

  it("reading needs no header", async () => {
    const t = await testServer();
    const cookie = await t.signIn();
    for (const url of ["/api/approvals", "/api/audit", "/", "/history", "/audit"]) {
      expect((await t.get(url, cookie)).statusCode).toBe(200);
    }
  });
});

function swapCase(text: string): string {
  return text.replace(/[A-Za-z]/g, (letter) =>
    letter === letter.toLowerCase() ? letter.toUpperCase() : letter.toLowerCase(),
  );
}

describe("the limit on attempts to sign in", () => {
  /** A request to sign in as the interface's script sends it, from an address. */
  const attempt = (
    t: TestServer,
    tokenText: unknown,
    remoteAddress = "127.0.0.1",
  ): Promise<LightMyRequestResponse> =>
    t.server.app.inject({
      method: "POST",
      url: "/api/login",
      remoteAddress,
      headers: { [CSRF_HEADER]: SIGN_IN_CSRF },
      payload: { token: tokenText } as object,
    });

  it("UI-12: the sixth attempt within a minute is answered 429, whatever token it carries", async () => {
    const t = await testServer();
    for (let n = 0; n < LOGIN_ATTEMPTS_PER_WINDOW; n += 1) {
      t.time = NOW + n * 1_000;
      expect((await attempt(t, token(9))).statusCode).toBe(401);
    }
    t.time = NOW + 59_999;
    const sixth = await attempt(t, token(1));
    expect(sixth.statusCode).toBe(429);
    expect(sixth.json()).toEqual(TOO_MANY);
    expect(sixth.headers["retry-after"]).toBe("1");
    expect(sixth.headers["set-cookie"]).toBeUndefined();
    expect(t.server.sessions.size()).toBe(0);
    expect(LOGIN_ATTEMPTS_PER_WINDOW).toBe(5);
    expect(LOGIN_WINDOW_MS).toBe(60_000);
  });

  it("UI-12: an attempt that is refused does not reach the store", async () => {
    const hashes: string[] = [];
    const t = await testServer({}, (store) =>
      withMethods(store, {
        findApproverByTokenHash: (hash: string) => {
          hashes.push(hash);
          return store.findApproverByTokenHash(hash);
        },
      }),
    );
    for (let n = 0; n < 5; n += 1) {
      await attempt(t, token(9));
    }
    expect(hashes).toHaveLength(5);
    expect((await attempt(t, token(1))).statusCode).toBe(429);
    expect(hashes).toHaveLength(5);
  });

  it("UI-12: attempts that succeed count like the others", async () => {
    const t = await testServer();
    for (let n = 0; n < 5; n += 1) {
      expect((await attempt(t, token(1))).statusCode).toBe(200);
    }
    expect((await attempt(t, token(1))).statusCode).toBe(429);
  });

  it("an attempt whose body is not one counts too", async () => {
    const t = await testServer();
    for (let n = 0; n < 5; n += 1) {
      expect((await attempt(t, 7)).statusCode).toBe(422);
    }
    expect((await attempt(t, token(1))).statusCode).toBe(429);
  });

  it("an address may try again once its first attempt is a minute old, and attempts that were refused do not put that off", async () => {
    const t = await testServer();
    for (let n = 0; n < 5; n += 1) {
      t.time = NOW + n * 10_000;
      await attempt(t, token(9));
    }
    for (const [after, wait] of [
      [40_000, "20"],
      [50_000, "10"],
      [59_001, "1"],
    ] as const) {
      t.time = NOW + after;
      const refused = await attempt(t, token(1));
      expect(refused.statusCode).toBe(429);
      expect(refused.headers["retry-after"]).toBe(wait);
    }
    t.time = NOW + 60_000;
    expect((await attempt(t, token(1))).statusCode).toBe(200);
    // That was the fifth of the last minute again: the next waits for the second one to age.
    const next = await attempt(t, token(1));
    expect(next.statusCode).toBe(429);
    expect(next.headers["retry-after"]).toBe("10");
  });

  it("each address is counted by itself", async () => {
    const t = await testServer();
    for (let n = 0; n < 5; n += 1) {
      await attempt(t, token(9), "192.0.2.1");
    }
    expect((await attempt(t, token(1), "192.0.2.1")).statusCode).toBe(429);
    expect((await attempt(t, token(1), "192.0.2.2")).statusCode).toBe(200);
    expect((await attempt(t, token(1))).statusCode).toBe(200);
  });

  it("requests that never get to be attempts are not counted", async () => {
    const t = await testServer();
    for (let n = 0; n < 10; n += 1) {
      const noHeader = await t.server.app.inject({
        method: "POST",
        url: "/api/login",
        payload: { token: token(9) },
      });
      expect(noHeader.statusCode).toBe(403);
      const foreign = await t.post("/api/login", { token: token(9) }, undefined, {
        origin: "https://attacker.example",
      });
      expect(foreign.statusCode).toBe(403);
      const unknownHost = await t.post("/api/login", { token: token(9) }, undefined, {
        host: "attacker.example",
      });
      expect(unknownHost.statusCode).toBe(421);
    }
    expect((await attempt(t, token(1))).statusCode).toBe(200);
  });

  it("with no room left for another address, a new one waits and the ones being counted stay", async () => {
    const t = await testServer({ maxLoginClients: 2 });
    expect((await attempt(t, token(9), "192.0.2.1")).statusCode).toBe(401);
    t.time = NOW + 30_000;
    expect((await attempt(t, token(9), "192.0.2.2")).statusCode).toBe(401);
    const refused = await attempt(t, token(1), "192.0.2.3");
    expect(refused.statusCode).toBe(429);
    expect(refused.headers["retry-after"]).toBe("60");
    // The first address was last seen a minute ago: it makes room.
    t.time = NOW + 60_000;
    expect((await attempt(t, token(1), "192.0.2.3")).statusCode).toBe(200);
    expect((await attempt(t, token(1), "192.0.2.1")).statusCode).toBe(429);
  });

  it("signing out and deciding are not counted", async () => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    for (let n = 0; n < 10; n += 1) {
      await t.post(`/api/approvals/${approvalId(1)}/approve`, { note: 7 }, cookie);
    }
    expect((await t.post("/api/logout", {}, cookie)).statusCode).toBe(200);
    expect(cookieOf(await attempt(t, token(1)))).toMatch(/=[A-Za-z0-9_-]{43}$/);
  });
});

describe("the Host header", () => {
  const URLS: readonly (readonly ["GET" | "POST", string])[] = [
    ["GET", "/login"],
    ["GET", "/"],
    ["GET", "/healthz"],
    ["GET", "/static/app.js"],
    ["GET", "/api/approvals"],
    ["GET", "/nothing"],
    ["POST", "/api/login"],
    ["POST", `/api/approvals/${approvalId(1)}/approve`],
  ];

  it.each([
    ["a name of another site", "attacker.example"],
    ["a name of another site with the server's port", "attacker.example:8787"],
    ["a name that ends like localhost", "evil-localhost"],
    ["a name that begins like localhost", "localhost.attacker.example"],
    ["localhost with a dot after it", "localhost."],
    ["a name that begins like an address", "127.0.0.1.attacker.example"],
    ["an address that is not written as four numbers", "2130706433"],
    ["an address in hexadecimal", "0x7f.0.0.1"],
    ["two hosts", "localhost, attacker.example"],
    ["a host with a path", "localhost/x"],
    ["a host with a user", "localhost@attacker.example"],
    ["a port that is not a number", "localhost:http"],
    ["brackets around something that is not an address", "[localhost]"],
    ["an IPv6 address without brackets", "::1"],
    ["a header that is too long", `${"a".repeat(300)}.example`],
  ])("UI-49: %s is refused on every address, before anything is looked up", async (_what, host) => {
    let lookups = 0;
    const t = await testServer({}, (store) =>
      withMethods(store, {
        findApproverByTokenHash: (hash: string) => {
          lookups += 1;
          return store.findApproverByTokenHash(hash);
        },
        schemaVersion: () => {
          lookups += 1;
          return store.schemaVersion();
        },
      }),
    );
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    lookups = 0;
    for (const [method, url] of URLS) {
      const response = await t.server.app.inject({
        method,
        url,
        headers: { host, cookie, [CSRF_HEADER]: t.csrfOf(cookie) },
        ...(method === "POST" ? { payload: {} } : {}),
      });
      expect(response.statusCode).toBe(421);
      const api = url.startsWith("/api/") || url === "/healthz";
      if (api) {
        expect(response.json()).toEqual(UNKNOWN_HOST);
      } else {
        expect(response.body).toBe(`${UNKNOWN_HOST.message}\n`);
        expect(response.headers["content-type"]).toBe("text/plain; charset=utf-8");
      }
      expect(response.body).not.toContain(host);
    }
    expect(lookups).toBe(0);
    expect(await t.store.getApproval(approvalId(1))).toMatchObject({ status: "pending" });
    expect(t.logs).toEqual([]);
  });

  it.each([
    "localhost",
    "localhost:8787",
    "LOCALHOST:8787",
    "127.0.0.1",
    "127.0.0.1:8787",
    "192.0.2.7:443",
    "[::1]",
    "[::1]:8787",
    "[2001:DB8::7]:8787",
  ])("UI-49: %s is this server", async (host) => {
    const t = await testServer();
    const response = await t.server.app.inject({ method: "GET", url: "/login", headers: { host } });
    expect(response.statusCode).toBe(200);
    const health = await t.server.app.inject({ method: "GET", url: "/healthz", headers: { host } });
    expect(health.statusCode).toBe(200);
  });

  it("UI-49: the name of the base address the server was told is this server, and no other name is", async () => {
    const t = await testServer({ baseUrl: "https://Approvals.Example.com/ui" });
    for (const [host, status] of [
      ["approvals.example.com", 200],
      ["APPROVALS.example.com:8443", 200],
      ["localhost", 200],
      ["example.com", 421],
      ["x.approvals.example.com", 421],
      ["approvals.example.com.attacker.example", 421],
    ] as const) {
      const response = await t.server.app.inject({
        method: "GET",
        url: "/login",
        headers: { host },
      });
      expect(response.statusCode).toBe(status);
    }
  });

  it.each(["not an address", "ftp://approvals.example.com", "//approvals.example.com", ""])(
    "a base address that cannot be used (%s) adds no name",
    async (baseUrl) => {
      const t = await testServer({ baseUrl });
      const known = await t.server.app.inject({
        method: "GET",
        url: "/login",
        headers: { host: "localhost" },
      });
      expect(known.statusCode).toBe(200);
      const other = await t.server.app.inject({
        method: "GET",
        url: "/login",
        headers: { host: "approvals.example.com" },
      });
      expect(other.statusCode).toBe(421);
    },
  );
});

describe("the Origin header", () => {
  it.each([
    ["another site", "https://attacker.example"],
    ["another site without TLS", "http://attacker.example"],
    ["this host on another port", "http://localhost:9999"],
    ["a site whose name begins with this host", "http://localhost:80.attacker.example"],
    ["a site whose name ends with this host", "http://attacker-localhost:80"],
    ["a page with no origin of its own", "null"],
    ["an empty header", ""],
    ["this host under another scheme", "ftp://localhost:80"],
    ["this origin with a path", "http://localhost:80/"],
    ["this origin twice", "http://localhost:80, http://localhost:80"],
    ["an origin that is too long", `http://${"a".repeat(300)}`],
  ])("UI-50: a POST from %s is refused and changes nothing", async (_what, origin) => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    for (const url of [
      "/api/login",
      "/api/logout",
      `/api/approvals/${approvalId(1)}/approve`,
      `/api/approvals/${approvalId(1)}/deny`,
    ]) {
      const response = await t.post(url, url === "/api/login" ? { token: token(2) } : {}, cookie, {
        origin,
      });
      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual(FOREIGN_ORIGIN);
      expect(response.headers["set-cookie"]).toBeUndefined();
      expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    }
    expect(await t.store.getApproval(approvalId(1))).toMatchObject({ status: "pending" });
    expect(await t.store.listAudit({})).toEqual([]);
    expect(t.server.sessions.size()).toBe(1);
    expect((await t.get("/api/approvals", cookie)).statusCode).toBe(200);
  });

  it.each([
    ["the address the request was sent to", "http://localhost:80", {}],
    ["the same address behind TLS", "https://localhost:80", {}],
    ["the same address in another case", "HTTP://LOCALHOST:80", {}],
    ["an IP address the request was sent to", "http://127.0.0.1:8787", { host: "127.0.0.1:8787" }],
    ["an IPv6 address the request was sent to", "http://[::1]:8787", { host: "[::1]:8787" }],
  ])("UI-50: a POST from %s goes through", async (_what, origin, headers) => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    const response = await t.post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie, {
      origin,
      ...headers,
    });
    expect(response.statusCode).toBe(200);
  });

  it("UI-50: a POST from the base address the server was told goes through, whatever host it was sent to", async () => {
    const t = await testServer({ baseUrl: "https://approvals.example.com:8443/ui/" });
    await t.store.createApproval(pending(1));
    await t.store.createApproval(pending(2));
    const cookie = await t.signIn();
    const behindProxy = await t.post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie, {
      origin: "https://approvals.example.com:8443",
      host: "127.0.0.1:8787",
    });
    expect(behindProxy.statusCode).toBe(200);
    for (const origin of ["https://approvals.example.com", "http://approvals.example.com:8443"]) {
      const response = await t.post(`/api/approvals/${approvalId(2)}/approve`, {}, cookie, {
        origin,
        host: "127.0.0.1:8787",
      });
      expect(response.statusCode).toBe(403);
    }
  });

  it("a request no browser made carries no Origin header and is not refused for it", async () => {
    const t = await testServer();
    await t.store.createApproval(pending(1));
    const cookie = await t.signIn();
    expect((await t.post(`/api/approvals/${approvalId(1)}/deny`, {}, cookie)).statusCode).toBe(200);
  });

  it("reading is not refused for its origin, and no answer lets another site read it", async () => {
    const t = await testServer();
    const cookie = await t.signIn();
    for (const url of ["/api/approvals", "/", "/healthz"]) {
      const response = await t.server.app.inject({
        method: "GET",
        url,
        headers: { cookie, origin: "https://attacker.example" },
      });
      expect(response.statusCode).toBe(200);
      expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    }
  });

  it("a request that asks whether another site may send the header is not told yes", async () => {
    const t = await testServer();
    const response = await t.server.app.inject({
      method: "OPTIONS",
      url: "/api/login",
      headers: {
        origin: "https://attacker.example",
        "access-control-request-method": "POST",
        "access-control-request-headers": "x-chaperone-csrf,content-type",
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    expect(response.headers["access-control-allow-headers"]).toBeUndefined();
    const sameSite = await t.server.app.inject({ method: "OPTIONS", url: "/api/login" });
    expect(sameSite.statusCode).toBe(405);
    expect(sameSite.headers["access-control-allow-origin"]).toBeUndefined();
  });
});
