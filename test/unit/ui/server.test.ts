import type { LightMyRequestResponse } from "fastify";
import { describe, expect, it } from "vitest";

import { approverTokenHash, MAX_DECISION_NOTE_LENGTH } from "../../../src/approval/index.js";
import { MAX_APPROVAL_LIST_LIMIT, StoreError } from "../../../src/store/index.js";
import type { AuditFilter } from "../../../src/store/index.js";
import {
  DEFAULT_UI_AUDIT_LIMIT,
  EXPIRY_SWEEP_INTERVAL_MS,
  MAX_BODY_BYTES,
  MAX_FILTER_LENGTH,
  MAX_UI_AUDIT_LIMIT,
  SESSION_TTL_MS,
} from "../../../src/ui/index.js";
import {
  approvalId,
  auditEvent,
  cookieOf,
  eventId,
  NOW,
  pending,
  testServer,
  token,
  UNKNOWN_ID,
  withMethods,
} from "./support.js";

const UNAUTHORIZED = {
  error: "unauthorized",
  message: "You are not signed in, or your session is over. Sign in again.",
};
const INVALID_TOKEN = {
  error: "invalid_token",
  message: "This is not the token of an approver who may sign in.",
};
const INVALID = {
  error: "invalid_request",
  message: "The request is not one this address takes. Nothing was changed.",
};
const NOT_FOUND = { error: "not_found", message: "There is nothing here." };
const INTERNAL = {
  error: "internal_error",
  message: "Something went wrong on the server. It was logged.",
};

describe("health", () => {
  it("UI-01: /healthz answers 200 to anybody while the database answers", async () => {
    const { get } = await testServer();
    const response = await get("/healthz");
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ok" });
  });

  it("UI-02: /healthz answers 503 when the database does not, and says nothing about why", async () => {
    const { get } = await testServer({}, (store) =>
      withMethods(store, {
        schemaVersion: () => Promise.reject(new StoreError("unavailable")),
      }),
    );
    const response = await get("/healthz");
    expect(response.statusCode).toBe(503);
    expect(response.json()).toEqual({ status: "unavailable" });
  });
});

describe("without a session", () => {
  it.each(["/", `/approvals/${approvalId(1)}`, "/approvals/x", "/history", "/audit", "/audit?x=1"])(
    "UI-03: the page %s sends the browser to the sign-in form",
    async (url) => {
      const { get, store } = await testServer();
      await store.createApproval(pending(1));
      const response = await get(url);
      expect(response.statusCode).toBe(302);
      expect(response.headers.location).toBe("/login");
      expect(response.body).toBe("");
    },
  );

  it.each([
    ["GET", "/api/approvals"],
    ["GET", "/api/approvals?status=bogus"],
    ["GET", `/api/approvals/${approvalId(1)}`],
    ["GET", "/api/approvals/x"],
    ["POST", `/api/approvals/${approvalId(1)}/approve`],
    ["POST", `/api/approvals/${approvalId(1)}/deny`],
    ["GET", "/api/audit"],
    ["POST", "/api/logout"],
  ] as const)("UI-04: %s %s answers 401 and does nothing", async (method, url) => {
    const { server, store } = await testServer();
    await store.createApproval(pending(1));
    const response = await server.app.inject({ method, url });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual(UNAUTHORIZED);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(await store.listAudit({})).toEqual([]);
  });

  it("answers the same to a cookie that is not a session", async () => {
    const { get } = await testServer();
    const response = await get("/api/approvals", `chaperone_session=${token(9)}`);
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual(UNAUTHORIZED);
  });

  it("serves the sign-in form, the style sheet and the script", async () => {
    const { get } = await testServer();
    const login = await get("/login");
    expect(login.statusCode).toBe(200);
    expect(login.headers["content-type"]).toBe("text/html; charset=utf-8");
    expect(login.body).toContain('<form id="login-form">');
    const style = await get("/static/style.css");
    expect(style.statusCode).toBe(200);
    expect(style.headers["content-type"]).toBe("text/css; charset=utf-8");
    const script = await get("/static/app.js");
    expect(script.statusCode).toBe(200);
    expect(script.headers["content-type"]).toBe("text/javascript; charset=utf-8");
    expect(script.body).toContain('"/api/login"');
  });
});

describe("signing in", () => {
  it("UI-05, UI-08: a valid token begins a session and hands its id over in a cookie", async () => {
    const { post, get, server } = await testServer();
    const response = await post("/api/login", { token: token(1) });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      approver: "maria",
      csrf: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) as string,
    });
    const header = String(response.headers["set-cookie"]);
    expect(header).toMatch(
      /^chaperone_session=[A-Za-z0-9_-]{43}; Max-Age=28800; Path=\/; HttpOnly; SameSite=Strict$/,
    );
    expect(server.sessions.size()).toBe(1);
    const page = await get("/", cookieOf(response));
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain("Signed in as maria");
  });

  it.each([
    ["a token nobody was given", token(9)],
    ["text that is not a token", "password"],
    ["an empty token", ""],
    ["a token with a space after it", `${token(1)} `],
    ["UI-07: the token of a disabled approver", token(3)],
  ])("UI-06: %s is answered 401 in the same words", async (_what, text) => {
    const { post, server } = await testServer();
    const response = await post("/api/login", { token: text });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual(INVALID_TOKEN);
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(server.sessions.size()).toBe(0);
  });

  it("never looks up anything but the hash of a token, and nothing for text that is not one", async () => {
    const asked: string[] = [];
    const { post } = await testServer({}, (store) =>
      withMethods(store, {
        findApproverByTokenHash: (hash) => {
          asked.push(hash);
          return store.findApproverByTokenHash(hash);
        },
      }),
    );
    await post("/api/login", { token: "password" });
    await post("/api/login", { token: token(1) });
    expect(asked).toEqual([approverTokenHash(token(1))]);
  });

  it.each([
    ["no body", undefined],
    ["no token", {}],
    ["a token that is not text", { token: 1 }],
    ["a key that is not expected", { token: token(1), remember: true }],
    ["an array", [token(1)]],
    ["text", JSON.stringify(token(1))],
  ])("answers 422 to %s", async (_what, body) => {
    const { post, server } = await testServer();
    const response = await post("/api/login", body);
    expect(response.statusCode).toBe(422);
    expect(response.json()).toEqual(INVALID);
    expect(server.sessions.size()).toBe(0);
  });

  it("UI-09: every sign-in gets a new session id, and the one the browser had is over", async () => {
    const { post, get, server } = await testServer();
    const first = cookieOf(await post("/api/login", { token: token(1) }));
    const second = cookieOf(await post("/api/login", { token: token(1) }, first));
    expect(second).not.toBe(first);
    expect((await get("/api/approvals", first)).statusCode).toBe(401);
    expect((await get("/api/approvals", second)).statusCode).toBe(200);
    expect(server.sessions.size()).toBe(1);
    // Signing in from somewhere else ends nobody's session.
    const third = cookieOf(await post("/api/login", { token: token(1) }));
    expect(third).not.toBe(second);
    expect((await get("/api/approvals", second)).statusCode).toBe(200);
    expect(server.sessions.size()).toBe(2);
  });

  it("UI-10: a session is over after eight hours", async () => {
    const context = await testServer();
    const cookie = await context.signIn();
    context.time = NOW + SESSION_TTL_MS - 1;
    expect((await context.get("/api/approvals", cookie)).statusCode).toBe(200);
    context.time = NOW + SESSION_TTL_MS;
    expect((await context.get("/api/approvals", cookie)).statusCode).toBe(401);
    expect((await context.get("/", cookie)).statusCode).toBe(302);
  });

  it("UI-11: signing out ends the session and takes the cookie back", async () => {
    const { signIn, post, get, server } = await testServer();
    const cookie = await signIn();
    const other = await signIn(token(2));
    const response = await post("/api/logout", {}, cookie);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({});
    expect(response.headers["set-cookie"]).toBe(
      "chaperone_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict",
    );
    expect((await get("/api/approvals", cookie)).statusCode).toBe(401);
    expect((await post("/api/logout", {}, cookie)).statusCode).toBe(401);
    expect((await get("/api/approvals", other)).statusCode).toBe(200);
    expect(server.sessions.size()).toBe(1);
  });

  it("a session is over the moment its approver is disabled", async () => {
    const { signIn, get, post, store, server } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    expect((await get("/api/approvals", cookie)).statusCode).toBe(200);
    await store.disableApprover("maria");
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie);
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual(UNAUTHORIZED);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(server.sessions.size()).toBe(0);
    expect((await get("/", cookie)).statusCode).toBe(302);
  });
});

describe("deciding", () => {
  it("UI-15: approving records the decision, the grant and the audit event", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie);
    expect(response.statusCode).toBe(200);
    const body = response.json<{ approval: Record<string, unknown> }>();
    expect(body.approval).toMatchObject({
      id: approvalId(1),
      status: "approved",
      decided_by: "maria",
      decided_at: new Date(NOW).toISOString(),
      decision_note: null,
      // approval.grant_ttl_seconds of this server is 120.
      grant_expires_at: new Date(NOW + 120_000).toISOString(),
      args_redacted: { sql: "delete from t", password: "[REDACTED]" },
    });
    expect(await store.getApproval(approvalId(1))).toMatchObject({
      status: "approved",
      decidedBy: "maria",
    });
    const trail = await store.listAudit({});
    expect(trail).toHaveLength(1);
    expect(trail[0]).toMatchObject({
      id: eventId(901),
      ts: new Date(NOW),
      eventType: "approval_decision",
      decision: "approval_granted",
      decidedBy: "maria",
      approvalId: approvalId(1),
      actor: "alice",
      osUser: "ops",
      upstream: "demo",
      tool: "query",
      ruleId: "writes-need-approval",
      argsRedacted: { sql: "delete from t", password: "[REDACTED]" },
      detail: {
        source: "ui",
        note: null,
        decided_at: new Date(NOW).toISOString(),
        grant_expires_at: new Date(NOW + 120_000).toISOString(),
      },
    });
  });

  it("UI-16: denying records the decision and the audit event, and gives no grant", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn(token(2));
    const response = await post(`/api/approvals/${approvalId(1)}/deny`, undefined, cookie);
    expect(response.statusCode).toBe(200);
    expect(response.json<{ approval: unknown }>().approval).toMatchObject({
      status: "denied",
      decided_by: "joao",
      grant_expires_at: null,
    });
    const trail = await store.listAudit({});
    expect(trail).toHaveLength(1);
    expect(trail[0]).toMatchObject({
      eventType: "approval_decision",
      decision: "approval_denied",
      decidedBy: "joao",
      approvalId: approvalId(1),
      detail: { source: "ui", note: null, grant_expires_at: null },
    });
  });

  it.each(["approve", "deny"] as const)(
    "UI-17: a note given with %s is kept in the approval and in the audit event",
    async (action) => {
      const { signIn, post, store } = await testServer();
      await store.createApproval(pending(1));
      const note = "ticket 42 <b>ok</b>";
      const response = await post(
        `/api/approvals/${approvalId(1)}/${action}`,
        { note },
        await signIn(),
      );
      expect(response.statusCode).toBe(200);
      expect(response.json<{ approval: unknown }>().approval).toMatchObject({
        decision_note: note,
      });
      expect((await store.getApproval(approvalId(1)))?.decisionNote).toBe(note);
      expect((await store.listAudit({}))[0]?.detail).toMatchObject({ note });
    },
  );

  it("UI-18: a note of 1,000 characters is taken and one of 1,001 is answered 422", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    const long = await post(
      `/api/approvals/${approvalId(1)}/approve`,
      { note: "n".repeat(MAX_DECISION_NOTE_LENGTH + 1) },
      cookie,
    );
    expect(long.statusCode).toBe(422);
    expect(long.json()).toEqual(INVALID);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(await store.listAudit({})).toEqual([]);
    const exact = await post(
      `/api/approvals/${approvalId(1)}/approve`,
      { note: "n".repeat(MAX_DECISION_NOTE_LENGTH) },
      cookie,
    );
    expect(exact.statusCode).toBe(200);
  });

  it.each([
    ["a note that is not text", { note: 7 }],
    ["a key that is not expected", { note: "ok", approver: "joao" }],
    ["an array", ["ok"]],
    ["text", JSON.stringify("ok")],
    ["a number", "7"],
  ])("answers 422 to %s and decides nothing", async (_what, body) => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    const response = await post(`/api/approvals/${approvalId(1)}/deny`, body, await signIn());
    expect(response.statusCode).toBe(422);
    expect(response.json()).toEqual(INVALID);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
  });

  it("answers 422 to a body that is not JSON, and to an empty one that claims to be", async () => {
    const { signIn, server, store } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    for (const payload of ['{"note": "ok"', ""]) {
      const response = await server.app.inject({
        method: "POST",
        url: `/api/approvals/${approvalId(1)}/approve`,
        headers: { cookie, "content-type": "application/json" },
        payload,
      });
      expect(response.statusCode).toBe(422);
      expect(response.json()).toEqual(INVALID);
    }
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
  });

  it("answers 415 to a body of a kind it does not read", async () => {
    const { signIn, server, store } = await testServer();
    await store.createApproval(pending(1));
    const response = await server.app.inject({
      method: "POST",
      url: `/api/approvals/${approvalId(1)}/approve`,
      headers: { cookie: await signIn(), "content-type": "application/xml" },
      payload: "<note>ok</note>",
    });
    expect(response.statusCode).toBe(415);
    expect(response.json()).toEqual({
      error: "unsupported_media_type",
      message: "The request body must be JSON.",
    });
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
  });

  it("UI-19: a body above 16 KB is answered 413 and decides nothing", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    const response = await post(
      `/api/approvals/${approvalId(1)}/approve`,
      { note: "n".repeat(MAX_BODY_BYTES) },
      await signIn(),
    );
    expect(MAX_BODY_BYTES).toBe(16_384);
    expect(response.statusCode).toBe(413);
    expect(response.json()).toEqual({
      error: "too_large",
      message: "The request is too large.",
    });
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
  });

  it.each([
    ["approved", "approve"],
    ["denied", "deny"],
  ] as const)(
    "UI-20: an approval that is already %s is answered 409 with its status",
    async (status, first) => {
      const { signIn, post, store } = await testServer();
      await store.createApproval(pending(1));
      const cookie = await signIn();
      expect((await post(`/api/approvals/${approvalId(1)}/${first}`, {}, cookie)).statusCode).toBe(
        200,
      );
      for (const action of ["approve", "deny"]) {
        const response = await post(
          `/api/approvals/${approvalId(1)}/${action}`,
          {},
          await signIn(token(2)),
        );
        expect(response.statusCode).toBe(409);
        expect(response.json()).toEqual({
          error: "conflict",
          message: "This approval can no longer be decided. Nothing was changed.",
          status,
        });
      }
      expect((await store.getApproval(approvalId(1)))?.decidedBy).toBe("maria");
      expect(await store.listAudit({})).toHaveLength(1);
    },
  );

  it("UI-21: an approval whose time ran out is answered 409, recorded as expired or not", async () => {
    const context = await testServer();
    await context.store.createApproval(pending(1, { ttlSeconds: 60 }));
    const cookie = await context.signIn();
    // Asked one minute before NOW and open for one minute: it expires at NOW + 1 ms.
    context.time = NOW + 1;
    const response = await context.post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie);
    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: "conflict", status: "expired" });
    expect((await context.store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(await context.server.sweep()).toBe(1);
    const again = await context.post(`/api/approvals/${approvalId(1)}/deny`, {}, cookie);
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ error: "conflict", status: "expired" });
    expect(await context.store.listAudit({})).toEqual([]);
  });

  it("an approval that was cancelled is answered 409", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1));
    await store.cancelApproval(approvalId(1), new Date(NOW));
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, await signIn());
    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: "conflict", status: "cancelled" });
  });

  it.each(["approve", "deny"])("UI-22: %s of an id nobody has is answered 404", async (action) => {
    const { signIn, post, store } = await testServer();
    const response = await post(`/api/approvals/${UNKNOWN_ID}/${action}`, {}, await signIn());
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual(NOT_FOUND);
    expect(await store.listAudit({})).toEqual([]);
  });

  it.each([
    "x",
    "1",
    approvalId(1).toUpperCase().replace("0000-4000", "ABCD-4000"),
    `${approvalId(1)}0`,
    "__proto__",
    "%00",
    "..%2F..%2Fetc",
    "%3Cscript%3E",
    "'%20OR%201=1--",
  ])("UI-23: the malformed id %s is answered 404, never 500", async (id) => {
    const { signIn, get, post, store, logs } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    for (const response of [
      await post(`/api/approvals/${id}/approve`, {}, cookie),
      await post(`/api/approvals/${id}/deny`, {}, cookie),
      await get(`/api/approvals/${id}`, cookie),
    ]) {
      expect(response.statusCode).toBe(404);
      expect(response.json()).toEqual(NOT_FOUND);
    }
    const page = await get(`/approvals/${id}`, cookie);
    expect(page.statusCode).toBe(404);
    expect(page.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(page.body).toBe("There is nothing here.\n");
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(logs).toEqual([]);
  });

  it("UI-24: an approver named like the actor may not approve its call", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1, { actor: "maria" }));
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, await signIn());
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({
      error: "self_approval",
      message:
        "This call was made on behalf of an actor with your name, and an approver may not " +
        "approve its own calls. You may deny it. Nothing was changed.",
    });
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
    expect(await store.listAudit({})).toEqual([]);
  });

  it("an approver named like the actor may approve where the configuration lets it", async () => {
    const { signIn, post, store } = await testServer({ forbidSelfApproval: false });
    await store.createApproval(pending(1, { actor: "maria" }));
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, await signIn());
    expect(response.statusCode).toBe(200);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("approved");
  });

  it("UI-25: an approver named like the actor may deny its call", async () => {
    const { signIn, post, store } = await testServer();
    await store.createApproval(pending(1, { actor: "maria" }));
    const response = await post(`/api/approvals/${approvalId(1)}/deny`, {}, await signIn());
    expect(response.statusCode).toBe(200);
    expect(await store.getApproval(approvalId(1))).toMatchObject({
      status: "denied",
      decidedBy: "maria",
    });
  });

  it.each(["approve", "deny"])(
    "UI-26: an approver the rule does not name may not %s",
    async (action) => {
      const { signIn, post, store } = await testServer();
      await store.createApproval(pending(1, { allowedApprovers: ["joao"] }));
      const response = await post(`/api/approvals/${approvalId(1)}/${action}`, {}, await signIn());
      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual({
        error: "approver_not_allowed",
        message:
          "The rule that holds this call back names who may decide it, and you are not among " +
          "them. Nothing was changed.",
      });
      expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
      const allowed = await post(
        `/api/approvals/${approvalId(1)}/${action}`,
        {},
        await signIn(token(2)),
      );
      expect(allowed.statusCode).toBe(200);
    },
  );

  it("says that the decision stands when its audit event cannot be written, and logs the event", async () => {
    const { signIn, post, store, logs } = await testServer({}, (memory) =>
      withMethods(memory, {
        appendAudit: () => Promise.reject(new StoreError("unavailable")),
      }),
    );
    await store.createApproval(pending(1));
    const response = await post(
      `/api/approvals/${approvalId(1)}/approve`,
      { note: "ok" },
      await signIn(),
    );
    expect(response.statusCode).toBe(500);
    const body = response.json<Record<string, unknown>>();
    expect(body).toMatchObject({
      error: "decision_not_audited",
      message:
        "The decision was recorded in the approval, and the audit event that says who made it " +
        "could NOT be written. The decision stands. The server's log holds the missing event.",
      approval: { id: approvalId(1), status: "approved", decided_by: "maria" },
    });
    expect((await store.getApproval(approvalId(1)))?.status).toBe("approved");
    expect(logs).toEqual([
      [
        "error",
        {
          approval: approvalId(1),
          event: expect.objectContaining({
            id: eventId(901),
            event_type: "approval_decision",
            decision: "approval_granted",
            decided_by: "maria",
            approval_id: approvalId(1),
          }) as unknown,
        },
        "a decision was recorded and its audit event could not be written",
      ],
    ]);
  });

  it("says the same when the event cannot even be built", async () => {
    const { signIn, post, store, logs } = await testServer({
      newAuditId: () => {
        throw new Error("no ids");
      },
    });
    await store.createApproval(pending(1));
    const response = await post(`/api/approvals/${approvalId(1)}/deny`, {}, await signIn());
    expect(response.statusCode).toBe(500);
    expect(response.json()).toMatchObject({ error: "decision_not_audited" });
    expect(logs).toEqual([
      [
        "error",
        { approval: approvalId(1), event: null },
        "a decision was recorded and its audit event could not be written",
      ],
    ]);
  });
});

describe("reading approvals", () => {
  it("lists approvals newest first with the status each has now, and by status", async () => {
    const context = await testServer();
    const { store } = context;
    await store.createApproval(pending(1, { ttlSeconds: 60 }));
    await store.createApproval(pending(2));
    await store.createApproval(pending(3));
    const cookie = await context.signIn();
    await context.post(`/api/approvals/${approvalId(3)}/deny`, {}, cookie);
    context.time = NOW + 1;
    const all = await context.get("/api/approvals", cookie);
    expect(all.statusCode).toBe(200);
    const listed = all.json<{ approvals: { id: string; status: string }[]; cut: boolean }>();
    expect(listed.cut).toBe(false);
    expect(listed.approvals.map(({ id, status }) => [id, status])).toEqual([
      [approvalId(3), "denied"],
      [approvalId(2), "pending"],
      [approvalId(1), "expired"],
    ]);
    for (const [query, ids] of [
      ["?status=pending", [approvalId(2)]],
      ["?status=expired", [approvalId(1)]],
      ["?status=denied", [approvalId(3)]],
      ["?status=consumed", []],
      ["?status=", [approvalId(3), approvalId(2), approvalId(1)]],
    ] as const) {
      const response = await context.get(`/api/approvals${query}`, cookie);
      expect(response.statusCode).toBe(200);
      expect(
        response.json<{ approvals: { id: string }[] }>().approvals.map(({ id }) => id),
      ).toEqual(ids);
    }
  });

  it.each(["?status=bogus", "?status=pending&status=denied", "?state=pending", "?status=PENDING"])(
    "answers 422 to the query %s",
    async (query) => {
      const { signIn, get } = await testServer();
      const response = await get(`/api/approvals${query}`, await signIn());
      expect(response.statusCode).toBe(422);
      expect(response.json()).toEqual(INVALID);
    },
  );

  it("asks the store for no more approvals than it lists, and says when there may be more", async () => {
    const limits: (number | undefined)[] = [];
    const { signIn, get, store } = await testServer({}, (memory) =>
      withMethods(memory, {
        listApprovals: async (filter) => {
          limits.push(filter.limit);
          const [one] = await memory.listApprovals(filter);
          return one === undefined
            ? []
            : Array.from({ length: MAX_APPROVAL_LIST_LIMIT }, () => one);
        },
      }),
    );
    await store.createApproval(pending(1));
    const cookie = await signIn();
    const response = await get("/api/approvals", cookie);
    expect(response.json<{ cut: boolean }>().cut).toBe(true);
    const page = await get("/", cookie);
    expect(page.body).toContain(
      "Only 1000 of the most recent pending approvals are shown. There may be more.",
    );
    await get("/history", cookie);
    expect(limits).toEqual([1_000, 1_000, 1_000]);
  });

  it("UI-29: the detail of an approval carries the arguments as they are kept, redacted", async () => {
    const { signIn, get, store } = await testServer();
    await store.createApproval(pending(1));
    const cookie = await signIn();
    const response = await get(`/api/approvals/${approvalId(1)}`, cookie);
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      approval: {
        id: approvalId(1),
        created_at: new Date(NOW - 60_000 + 1).toISOString(),
        expires_at: new Date(NOW + 840_000 + 1).toISOString(),
        status: "pending",
        actor: "alice",
        upstream: "demo",
        tool: "query",
        fingerprint: "f".repeat(64),
        args_redacted: { sql: "delete from t", password: "[REDACTED]" },
        args_truncated: false,
        rule_id: "writes-need-approval",
        policy_hash: "a".repeat(64),
        reason: "Data modification requires sign-off.",
        allowed_approvers: null,
        decided_by: null,
        decided_at: null,
        decision_note: null,
        grant_expires_at: null,
        consumed_at: null,
        consumed_by_instance: null,
      },
    });
    const page = await get(`/approvals/${approvalId(1)}`, cookie);
    expect(page.statusCode).toBe(200);
    expect(page.headers["content-type"]).toBe("text/html; charset=utf-8");
    expect(page.body).toContain(
      "<pre>{\n  &quot;password&quot;: &quot;[REDACTED]&quot;,\n  &quot;sql&quot;: &quot;delete from t&quot;\n}</pre>",
    );
    expect(page.body).toContain(`<form id="decision-form" data-approval="${approvalId(1)}">`);
  });

  it("answers 404 for the detail of an id nobody has", async () => {
    const { signIn, get } = await testServer();
    const cookie = await signIn();
    const response = await get(`/api/approvals/${UNKNOWN_ID}`, cookie);
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual(NOT_FOUND);
    const page = await get(`/approvals/${UNKNOWN_ID}`, cookie);
    expect(page.statusCode).toBe(404);
    expect(page.body).toBe("There is nothing here.\n");
  });

  it("UI-28: the page of pending approvals lists them oldest first, and only the pending ones", async () => {
    const context = await testServer();
    const { store } = context;
    await store.createApproval(pending(3, { tool: "third" }));
    await store.createApproval(pending(1, { tool: "first" }));
    await store.createApproval(pending(2, { tool: "second" }));
    await store.createApproval(pending(4, { tool: "decided" }));
    await store.createApproval(pending(0, { tool: "expired", ttlSeconds: 60 }));
    const cookie = await context.signIn();
    await context.post(`/api/approvals/${approvalId(4)}/deny`, {}, cookie);
    context.time = NOW + 1;
    const page = await context.get("/", cookie);
    expect(page.statusCode).toBe(200);
    const tools = [...page.body.matchAll(/<td>(first|second|third|decided|expired)<\/td>/g)].map(
      (match) => match[1],
    );
    expect(tools).toEqual(["first", "second", "third"]);
    expect(page.body).toContain(`<a href="/approvals/${approvalId(1)}">Review</a>`);
    expect(page.body).toContain('<meta http-equiv="refresh" content="5">');
  });

  it("the history page lists decisions, the most recent first, at most 200 of them", async () => {
    const context = await testServer();
    const { store } = context;
    for (let n = 1; n <= 203; n += 1) {
      await store.createApproval(pending(n, { tool: `tool-${String(n)}` }));
    }
    await store.createApproval(pending(300, { tool: "never-decided" }));
    const cookie = await context.signIn();
    expect((await context.get("/history", cookie)).body).toContain(
      "Nobody has decided anything yet.",
    );
    // Decided in an order that is not the order they were asked in.
    const order = [...Array.from({ length: 203 }, (_, index) => index + 1)].reverse();
    for (const n of order) {
      context.time += 1_000;
      const action = n % 2 === 0 ? "approve" : "deny";
      await context.post(
        `/api/approvals/${approvalId(n)}/${action}`,
        { note: `n${String(n)}` },
        cookie,
      );
    }
    const page = await context.get("/history", cookie);
    expect(page.statusCode).toBe(200);
    const tools = [...page.body.matchAll(/<td>(tool-[0-9]+|never-decided)<\/td>/g)].map(
      (match) => match[1],
    );
    expect(tools).toHaveLength(200);
    expect(tools.slice(0, 3)).toEqual(["tool-1", "tool-2", "tool-3"]);
    expect(tools.at(-1)).toBe("tool-200");
    expect(page.body).toContain("<td>maria</td><td>denied</td>");
    expect(page.body).toContain("<td>n1</td>");
  });
});

describe("the history page and decisions that cannot be dated", () => {
  it("puts a decision whose time cannot be read after the ones that can", async () => {
    const context = await testServer({}, (memory) =>
      withMethods(memory, {
        listApprovals: async (filter) =>
          (await memory.listApprovals(filter)).map((approval) =>
            approval.tool === "undated"
              ? { ...approval, decidedAt: null }
              : approval.tool === "misdated"
                ? { ...approval, decidedAt: new Date(Number.NaN) }
                : approval,
          ),
      }),
    );
    const cookie = await context.signIn();
    for (const [n, tool] of [
      [1, "undated"],
      [2, "dated-first"],
      [3, "misdated"],
      [4, "dated-last"],
    ] as const) {
      await context.store.createApproval(pending(n, { tool }));
      context.time += 1_000;
      await context.post(`/api/approvals/${approvalId(n)}/deny`, {}, cookie);
    }
    const page = await context.get("/history", cookie);
    const tools = [
      ...page.body.matchAll(/<td>(undated|misdated|dated-first|dated-last)<\/td>/g),
    ].map((match) => match[1]);
    expect(tools.slice(0, 2)).toEqual(["dated-last", "dated-first"]);
    expect([...tools.slice(2)].sort()).toEqual(["misdated", "undated"]);
    expect(page.body).toContain("<td>-</td><td>maria</td>");
  });
});

describe("reading the audit trail", () => {
  async function trail(): Promise<Awaited<ReturnType<typeof testServer>> & { cookie: string }> {
    const context = await testServer();
    const { store } = context;
    await store.appendAudit(auditEvent(1, { tool: "query", actor: "alice", decision: "allow" }));
    await store.appendAudit(auditEvent(2, { tool: "query", actor: "bob", decision: "deny" }));
    await store.appendAudit(
      auditEvent(3, { tool: "write_file", actor: "alice", decision: "deny" }),
    );
    await store.appendAudit(
      auditEvent(4, { tool: "it's 100% <b>_\\", actor: "o'brien; drop table x --" }),
    );
    return { ...context, cookie: await context.signIn() };
  }

  function idsOf(response: LightMyRequestResponse): string[] {
    return response.json<{ events: { id: string }[] }>().events.map(({ id }) => id);
  }

  it("UI-46: lists the most recent events first, and filters by tool, actor and decision", async () => {
    const { get, cookie } = await trail();
    const all = await get("/api/audit", cookie);
    expect(all.statusCode).toBe(200);
    expect(idsOf(all)).toEqual([eventId(4), eventId(3), eventId(2), eventId(1)]);
    expect(all.json<{ events: Record<string, unknown>[] }>().events[3]).toMatchObject({
      seq: 1,
      event_type: "call_decision",
      tool: "query",
      actor: "alice",
      decision: "allow",
    });
    for (const [query, ids] of [
      ["?tool=query", [eventId(2), eventId(1)]],
      ["?actor=alice", [eventId(3), eventId(1)]],
      ["?decision=deny", [eventId(3), eventId(2)]],
      ["?tool=query&actor=alice&decision=allow", [eventId(1)]],
      ["?tool=query&actor=alice&decision=deny", []],
      ["?tool=&actor=&decision=", [eventId(4), eventId(3), eventId(2), eventId(1)]],
      ["?limit=2", [eventId(4), eventId(3)]],
      ["?tool=QUERY", []],
    ] as const) {
      const response = await get(`/api/audit${query}`, cookie);
      expect(response.statusCode).toBe(200);
      expect(idsOf(response)).toEqual(ids);
    }
  });

  it("UI-46: the audit page shows the same events and keeps the filter in its form", async () => {
    const { get, cookie } = await trail();
    const page = await get("/audit?tool=query&decision=deny", cookie);
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain("<td>bob</td>");
    expect(page.body).not.toContain("<td>alice</td>");
    expect(page.body).toContain('<input id="tool" name="tool" value="query">');
    expect(page.body).toContain('<option value="deny" selected>deny</option>');
    const none = await get("/audit?actor=nobody", cookie);
    expect(none.body).toContain("No event matches.");
    const all = await get("/audit", cookie);
    expect(all.body).toContain('<option value="" selected>any</option>');
    expect(all.body.indexOf("<td>4</td>")).toBeLessThan(all.body.indexOf("<td>1</td>"));
  });

  it("UI-47: a filter with special characters finds what it names and breaks nothing", async () => {
    const { get, cookie, logs } = await trail();
    const tool = encodeURIComponent("it's 100% <b>_\\");
    const actor = encodeURIComponent("o'brien; drop table x --");
    const found = await get(`/api/audit?tool=${tool}&actor=${actor}`, cookie);
    expect(found.statusCode).toBe(200);
    expect(idsOf(found)).toEqual([eventId(4)]);
    for (const text of ["%", "_", "' OR '1'='1", "\\", "*", "quer_", "%25"]) {
      const response = await get(`/api/audit?tool=${encodeURIComponent(text)}`, cookie);
      expect(response.statusCode).toBe(200);
      expect(idsOf(response)).toEqual([]);
    }
    const page = await get(`/audit?tool=${tool}`, cookie);
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain('value="it&#39;s 100% &lt;b&gt;_\\"');
    expect(page.body).toContain("<td>it&#39;s 100% &lt;b&gt;_\\</td>");
    expect(page.body).not.toContain("<b>");
    expect(logs).toEqual([]);
  });

  it("UI-48: a limit above the most the interface lists is read as that most", async () => {
    const filters: AuditFilter[] = [];
    const { signIn, get } = await testServer({}, (memory) =>
      withMethods(memory, {
        listAudit: (filter) => {
          filters.push(filter);
          return memory.listAudit(filter);
        },
      }),
    );
    const cookie = await signIn();
    for (const query of ["", "?limit=1", "?limit=500", "?limit=501", "?limit=999999999999999"]) {
      expect((await get(`/api/audit${query}`, cookie)).statusCode).toBe(200);
    }
    expect((await get("/audit?limit=100000", cookie)).statusCode).toBe(200);
    expect(filters.map((filter) => filter.limit)).toEqual([100, 1, 500, 500, 500, 500]);
    expect([DEFAULT_UI_AUDIT_LIMIT, MAX_UI_AUDIT_LIMIT]).toEqual([100, 500]);
  });

  it.each([
    "?limit=0",
    "?limit=-1",
    "?limit=1.5",
    "?limit=ten",
    "?limit=1e3",
    "?limit=1234567890123456",
    "?limit=1&limit=2",
    "?decision=maybe",
    "?decision=allow&decision=deny",
    "?tool=a&tool=b",
    "?event=call_decision",
    `?tool=${"t".repeat(MAX_FILTER_LENGTH + 1)}`,
    `?actor=${"a".repeat(MAX_FILTER_LENGTH + 1)}`,
  ])("answers 422 to the query %s, as JSON and as a page", async (query) => {
    const { signIn, get } = await testServer();
    const cookie = await signIn();
    const response = await get(`/api/audit${query}`, cookie);
    expect(response.statusCode).toBe(422);
    expect(response.json()).toEqual(INVALID);
    const page = await get(`/audit${query}`, cookie);
    expect(page.statusCode).toBe(422);
    expect(page.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(page.body).toBe(`${INVALID.message}\n`);
  });

  it("takes a filter as long as the longest it reads", async () => {
    const { signIn, get } = await testServer();
    const response = await get(`/api/audit?tool=${"t".repeat(MAX_FILTER_LENGTH)}`, await signIn());
    expect(response.statusCode).toBe(200);
  });

  it("answers 422 to a filter the store cannot use", async () => {
    const { signIn, get, logs } = await testServer({}, (memory) =>
      withMethods(memory, {
        listAudit: () => Promise.reject(new StoreError("invalid_input", { field: "tool" })),
      }),
    );
    const response = await get("/api/audit?tool=%00", await signIn());
    expect(response.statusCode).toBe(422);
    expect(response.json()).toEqual(INVALID);
    expect(logs).toEqual([]);
  });
});

describe("what the server makes up", () => {
  it.each([
    ["POST", "/healthz", "GET, HEAD"],
    ["DELETE", "/api/approvals", "GET, HEAD"],
    ["GET", "/api/login", "POST"],
    ["GET", "/api/logout", "POST"],
    ["PUT", `/api/approvals/${approvalId(1)}`, "GET, HEAD"],
    ["GET", `/api/approvals/${approvalId(1)}/approve`, "POST"],
    ["PATCH", `/api/approvals/${approvalId(1)}/deny`, "POST"],
    ["POST", "/api/audit", "GET, HEAD"],
  ] as const)(
    "UI-42: %s %s is answered 405 with the methods it takes",
    async (method, url, allow) => {
      const { server, signIn } = await testServer();
      const response = await server.app.inject({
        method,
        url,
        headers: { cookie: await signIn() },
      });
      expect(response.statusCode).toBe(405);
      expect(response.headers.allow).toBe(allow);
      expect(response.json()).toEqual({
        error: "method_not_allowed",
        message: "This address does not take this method.",
      });
    },
  );

  it.each([
    ["POST", "/"],
    ["POST", "/login"],
    ["DELETE", "/history"],
    ["POST", "/audit?tool=x"],
    ["POST", `/approvals/${approvalId(1)}`],
    ["PUT", "/static/app.js"],
  ] as const)("UI-42: %s %s is answered 405 in plain text", async (method, url) => {
    const { server } = await testServer();
    const response = await server.app.inject({ method, url });
    expect(response.statusCode).toBe(405);
    expect(response.headers.allow).toBe("GET, HEAD");
    expect(response.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(response.body).toBe("This address does not take this method.\n");
  });

  it.each([
    "/nope",
    "/api/nope",
    "/api/approvals/1/2/3",
    "/approvals",
    "/static/",
    "/static/other.js",
    "/LOGIN",
    "/%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/api/%3Cscript%3Ealert(1)%3C%2Fscript%3E?q=%3Cb%3E",
    "/..%2F..%2Fetc%2Fpasswd",
  ])("UI-43: the address %s is answered 404 without repeating it", async (url) => {
    const { server, signIn } = await testServer();
    for (const method of ["GET", "POST"] as const) {
      const response = await server.app.inject({
        method,
        url,
        headers: { cookie: await signIn() },
      });
      expect(response.statusCode).toBe(404);
      expect(response.body).toBe(
        url.startsWith("/api/") ? JSON.stringify(NOT_FOUND) : "There is nothing here.\n",
      );
    }
  });

  it.each(["/%E0%A4%A", "/api/approvals/%ZZ", "/audit/%"])(
    "an address that cannot be decoded (%s) is answered 400 without repeating it",
    async (url) => {
      const { get } = await testServer();
      const response = await get(url);
      expect(response.statusCode).toBe(400);
      expect(response.body).toBe(
        url.startsWith("/api/")
          ? JSON.stringify({ error: "bad_request", message: "The request cannot be read." })
          : "The request cannot be read.\n",
      );
    },
  );

  it("UI-44: an error of the server is answered 500 in fixed words and logged without its message", async () => {
    const secret = "postgres://gateway:hunter2@db.internal/audit";
    const { signIn, get, logs } = await testServer({}, (memory) =>
      withMethods(memory, {
        listApprovals: () => Promise.reject(new TypeError(`cannot reach ${secret}`)),
        getApproval: () => Promise.reject(new StoreError("unavailable")),
        // Something that is not an error at all.
        // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
        listAudit: () => Promise.reject(secret),
      }),
    );
    const cookie = await signIn();
    const api = await get("/api/approvals", cookie);
    expect(api.statusCode).toBe(500);
    expect(api.json()).toEqual(INTERNAL);
    const page = await get("/", cookie);
    expect(page.statusCode).toBe(500);
    expect(page.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(page.body).toBe(`${INTERNAL.message}\n`);
    const detail = await get(`/api/approvals/${approvalId(1)}`, cookie);
    expect(detail.statusCode).toBe(500);
    expect(detail.json()).toEqual(INTERNAL);
    const audit = await get("/api/audit", cookie);
    expect(audit.statusCode).toBe(500);
    expect(audit.json()).toEqual(INTERNAL);

    expect(logs.map(([level, , message]) => [level, message])).toEqual([
      ["error", "a request failed"],
      ["error", "a request failed"],
      ["error", "a request failed"],
      ["error", "a request failed"],
    ]);
    const [first, , third, fourth] = logs.map(([, fields]) => fields as Record<string, unknown>);
    expect(first).toMatchObject({ error: "TypeError" });
    expect(third).toMatchObject({ error: "StoreError", problem: "unavailable" });
    expect(fourth).toEqual({ error: "string", stack: [] });
    expect((first?.["stack"] as string[]).length).toBeGreaterThan(0);
    const everything = JSON.stringify(logs) + api.body + page.body + detail.body + audit.body;
    expect(everything).not.toContain("hunter2");
    expect(everything).not.toContain("cannot reach");
  });

  it("a session lookup that fails is answered 500, not treated as a session", async () => {
    let fail = false;
    const { signIn, get, post, store } = await testServer({}, (memory) =>
      withMethods(memory, {
        findApproverByTokenHash: (hash) =>
          fail ? Promise.reject(new StoreError("timeout")) : memory.findApproverByTokenHash(hash),
      }),
    );
    await store.createApproval(pending(1));
    const cookie = await signIn();
    fail = true;
    expect((await get("/", cookie)).statusCode).toBe(500);
    const response = await post(`/api/approvals/${approvalId(1)}/approve`, {}, cookie);
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual(INTERNAL);
    expect((await post("/api/login", { token: token(1) })).statusCode).toBe(500);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("pending");
  });
});

describe("the sweep for approvals that ran out", () => {
  it("UI-45: records pending approvals past their time, and grants past theirs, as expired", async () => {
    const context = await testServer();
    const { store } = context;
    await store.createApproval(pending(1, { ttlSeconds: 60 }));
    await store.createApproval(pending(2));
    await store.createApproval(pending(3));
    await context.post(`/api/approvals/${approvalId(3)}/approve`, {}, await context.signIn());
    expect(await context.server.sweep()).toBe(0);
    expect(context.logs).toEqual([]);

    context.time = NOW + 1;
    expect(await context.server.sweep()).toBe(1);
    expect((await store.getApproval(approvalId(1)))?.status).toBe("expired");
    expect((await store.getApproval(approvalId(2)))?.status).toBe("pending");
    expect((await store.getApproval(approvalId(3)))?.status).toBe("approved");

    // The grant of this server lasts 120 seconds.
    context.time = NOW + 120_000;
    expect(await context.server.sweep()).toBe(1);
    expect((await store.getApproval(approvalId(3)))?.status).toBe("expired");
    expect(await context.server.sweep()).toBe(0);
    expect(context.logs).toEqual([
      ["info", { expired: 1 }, "approvals that ran out were recorded as expired"],
      ["info", { expired: 1 }, "approvals that ran out were recorded as expired"],
    ]);
    expect(EXPIRY_SWEEP_INTERVAL_MS).toBe(30_000);
  });

  it("never rejects: a store that cannot do it is logged, and the next sweep tries again", async () => {
    let failure: unknown = new StoreError("unavailable");
    const context = await testServer({}, (memory) =>
      withMethods(memory, {
        expireDue: (now) =>
          failure === undefined
            ? memory.expireDue(now)
            : // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
              Promise.reject(failure),
      }),
    );
    await context.store.createApproval(pending(1, { ttlSeconds: 60 }));
    context.time = NOW + 1;
    expect(await context.server.sweep()).toBeUndefined();
    failure = "postgres://gateway:hunter2@db.internal/audit";
    expect(await context.server.sweep()).toBeUndefined();
    failure = undefined;
    expect(await context.server.sweep()).toBe(1);
    expect(context.logs).toEqual([
      [
        "warn",
        { problem: "unavailable" },
        "approvals that ran out could not be recorded as expired",
      ],
      ["warn", { problem: "unknown" }, "approvals that ran out could not be recorded as expired"],
      ["info", { expired: 1 }, "approvals that ran out were recorded as expired"],
    ]);
  });
});

describe("the defaults of a server", () => {
  it("reads the system clock and makes its own event ids", async () => {
    const context = await testServer({ now: undefined, newAuditId: undefined });
    const { store } = context;
    await store.createApproval(pending(1, { createdAt: new Date(), ttlSeconds: 600 }));
    const response = await context.post(
      `/api/approvals/${approvalId(1)}/deny`,
      {},
      await context.signIn(),
    );
    expect(response.statusCode).toBe(200);
    const [event] = await store.listAudit({});
    expect(event?.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    // The time of the system, not the one the other tests set.
    expect(Number.isNaN(event?.ts.getTime())).toBe(false);
    expect(event?.ts.getTime()).not.toBe(NOW);
    expect(event?.osUser).toBe("ops");
  });
});
