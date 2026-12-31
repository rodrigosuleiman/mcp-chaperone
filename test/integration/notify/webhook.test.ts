import { afterEach, describe, expect, it } from "vitest";

import { createNotifier } from "../../../src/notify/index.js";
import type { NotificationOutcome, Notifier } from "../../../src/notify/index.js";
import type { Approval } from "../../../src/store/index.js";
import type { WebhookRequest, WebhookServer } from "../../fixtures/webhook.js";
import { startWebhook, unusedWebhookUrl } from "../../fixtures/webhook.js";

const WAIT_MS = 10_000;
const ID = "00000000-0000-4000-8000-000000000011";
const BASE = "http://127.0.0.1:8787";

function approvalOf(overrides: Partial<Approval> = {}): Approval {
  return {
    id: ID,
    createdAt: new Date("2026-12-31T12:00:00.000Z"),
    expiresAt: new Date("2026-12-31T12:15:00.000Z"),
    status: "pending",
    actor: "alice",
    upstream: "postgres",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from users" },
    argsTruncated: false,
    ruleId: "writes-need-approval",
    policyHash: "a".repeat(64),
    reason: null,
    allowedApprovers: null,
    decidedBy: null,
    decidedAt: null,
    decisionNote: null,
    grantExpiresAt: null,
    consumedAt: null,
    consumedByInstance: null,
    ...overrides,
  };
}

async function until<T>(probe: () => T | undefined | false, what: string): Promise<T> {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const found = probe();
    if (found !== undefined && found !== false) {
      return found;
    }
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const servers: WebhookServer[] = [];

async function webhook(respond?: (request: WebhookRequest) => void): Promise<WebhookServer> {
  const server = await startWebhook(respond);
  servers.push(server);
  return server;
}

/** A notifier that uses the platform's own `fetch`, and what it reported. */
function notifierTo(
  webhookUrl: string,
  timeoutMs = 60_000,
): { notifier: Notifier; outcomes: NotificationOutcome[] } {
  const outcomes: NotificationOutcome[] = [];
  const notifier = createNotifier({
    webhookUrl,
    format: "slack",
    uiBaseUrl: BASE,
    includeArgs: false,
    timeoutMs,
    onOutcome: (outcome) => {
      outcomes.push(outcome);
    },
  });
  return { notifier, outcomes };
}

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await server.close();
  }
});

describe("createNotifier over HTTP", () => {
  it("posts the notification as JSON in UTF-8 to the path and query of the webhook", async () => {
    const server = await webhook();
    const { notifier, outcomes } = notifierTo(`${server.url}?room=ops`);
    notifier.notify(approvalOf({ tool: "relatório_ação" }));
    await until(() => outcomes.length === 1, "the notification to end");
    expect(outcomes).toEqual([{ approvalId: ID, outcome: "sent", status: 200 }]);
    expect(server.requests).toHaveLength(1);
    const [request] = server.requests;
    expect(request?.method).toBe("POST");
    expect(request?.path).toBe("/hook?room=ops");
    expect(request?.headers["content-type"]).toBe("application/json; charset=utf-8");
    expect(request?.headers["content-length"]).toBe(String(Buffer.byteLength(request?.body ?? "")));
    expect(JSON.parse(request?.body ?? "")).toEqual({
      text:
        "Approval needed: `relatório_ação` on `postgres` requested by `alice` " +
        `(rule \`writes-need-approval\`). ${BASE}/approvals/${ID}`,
    });
    // Nothing but the notification: no cookie, no credential, no trace of where it came from.
    expect(request?.headers.cookie).toBeUndefined();
    expect(request?.headers.authorization).toBeUndefined();
    expect(request?.headers.referer).toBeUndefined();
    await notifier.close(WAIT_MS);
  });

  it("an answer other than 2xx is a failure with its status, and is not tried again", async () => {
    const server = await webhook((request) => {
      request.answer(503);
    });
    const { notifier, outcomes } = notifierTo(server.url);
    notifier.notify(approvalOf());
    await until(() => outcomes.length === 1, "the notification to end");
    expect(outcomes).toEqual([
      { approvalId: ID, outcome: "failed", reason: "status", status: 503 },
    ]);
    await notifier.close(WAIT_MS);
    expect(server.requests).toHaveLength(1);
  });

  it.each([301, 302, 303, 307, 308])(
    "a redirection (%i) is not followed: the notification goes nowhere else",
    async (status) => {
      const elsewhere = await webhook();
      const server = await webhook((request) => {
        request.answer(status, { location: elsewhere.url });
      });
      const { notifier, outcomes } = notifierTo(server.url);
      notifier.notify(approvalOf());
      await until(() => outcomes.length === 1, "the notification to end");
      expect(outcomes).toEqual([{ approvalId: ID, outcome: "failed", reason: "network" }]);
      await notifier.close(WAIT_MS);
      expect(server.requests).toHaveLength(1);
      expect(elsewhere.requests).toEqual([]);
    },
  );

  it("AW-30 a webhook that is not there is a failure, reported without its address", async () => {
    const { notifier, outcomes } = notifierTo(await unusedWebhookUrl());
    notifier.notify(approvalOf());
    await until(() => outcomes.length === 1, "the notification to end");
    expect(outcomes).toEqual([{ approvalId: ID, outcome: "failed", reason: "network" }]);
    expect(JSON.stringify(outcomes)).not.toContain("127.0.0.1");
    await notifier.close(WAIT_MS);
  });

  it("AW-30 a webhook that takes the request and never answers is given up at the time limit", async () => {
    const server = await webhook(() => undefined);
    const { notifier, outcomes } = notifierTo(server.url, 300);
    notifier.notify(approvalOf());
    await until(() => outcomes.length === 1, "the notification to end");
    expect(outcomes).toEqual([{ approvalId: ID, outcome: "failed", reason: "timeout" }]);
    // On a slow machine the limit may pass before the request has arrived: never more than one.
    expect(server.requests.length).toBeLessThanOrEqual(1);
    expect(server.requests.every((request) => !request.answered())).toBe(true);
    await notifier.close(WAIT_MS);
  });

  it("closing gives up a request the webhook holds, and the connection goes with it", async () => {
    const server = await webhook(() => undefined);
    const { notifier, outcomes } = notifierTo(server.url);
    notifier.notify(approvalOf());
    await until(() => server.requests.length === 1, "the request to arrive");
    await notifier.close(0);
    expect(outcomes).toEqual([{ approvalId: ID, outcome: "failed", reason: "stopped" }]);
  });

  it("twenty notifications at once are twenty requests, each answered", async () => {
    const server = await webhook();
    const { notifier, outcomes } = notifierTo(server.url);
    for (let n = 0; n < 20; n += 1) {
      notifier.notify(approvalOf());
    }
    await until(() => outcomes.length === 20, "the notifications to end");
    expect(outcomes.every((outcome) => outcome.outcome === "sent")).toBe(true);
    expect(server.requests).toHaveLength(20);
    await notifier.close(WAIT_MS);
  });
});
