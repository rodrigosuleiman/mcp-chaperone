import { describe, expect, it, vi } from "vitest";

import {
  createNotifier,
  DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT,
  MAX_NOTIFICATION_TIMEOUT_MS,
} from "../../../src/notify/index.js";
import type {
  NotificationOutcome,
  Notifier,
  NotifierOptions,
  WebhookFetch,
} from "../../../src/notify/index.js";
import type { Approval } from "../../../src/store/index.js";

const WEBHOOK = "https://hooks.example.test/services/T000/B000/not-a-real-credential";
const BASE = "http://127.0.0.1:8787";
const WAIT_MS = 3000;

function idOf(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function approvalOf(n = 11, overrides: Partial<Approval> = {}): Approval {
  return {
    id: idOf(n),
    createdAt: new Date("2026-12-31T12:00:00.000Z"),
    expiresAt: new Date("2026-12-31T12:15:00.000Z"),
    status: "pending",
    actor: "alice",
    upstream: "postgres",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from users", marker: "xyzzy" },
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
    await new Promise((resolve) => setImmediate(resolve));
  }
}

type FetchInit = Parameters<WebhookFetch>[1];
type FetchResult = Awaited<ReturnType<WebhookFetch>>;

interface Request {
  readonly url: string;
  readonly init: FetchInit;
  answer(status: number, body?: FetchResult["body"]): void;
  fail(error: unknown): void;
}

interface Setup {
  readonly notifier: Notifier;
  readonly requests: Request[];
  readonly outcomes: NotificationOutcome[];
  /** Resolves with request number `n` (from 1), once it was made. */
  request(n?: number): Promise<Request>;
  /** Resolves once `count` notifications have ended. */
  ended(count?: number): Promise<NotificationOutcome[]>;
}

/** A notifier whose requests are answered by the test, when the test says so. */
function setup(
  options: Partial<NotifierOptions> = {},
  heedsSignal: boolean | "throws" = true,
): Setup {
  const requests: Request[] = [];
  const outcomes: NotificationOutcome[] = [];
  const notifier = createNotifier({
    webhookUrl: WEBHOOK,
    format: "slack",
    uiBaseUrl: BASE,
    includeArgs: false,
    timeoutMs: 60_000,
    onOutcome: (outcome) => {
      outcomes.push(outcome);
    },
    fetch: (url, init) => {
      if (heedsSignal === "throws") {
        throw new Error(`cannot reach ${url}`);
      }
      return new Promise((resolve, reject) => {
        requests.push({
          url,
          init,
          answer: (status, body) => {
            resolve(body === undefined ? { status } : { status, body });
          },
          fail: reject,
        });
        if (heedsSignal) {
          init.signal.addEventListener("abort", () => {
            reject(new DOMException("This operation was aborted", "AbortError"));
          });
        }
      });
    },
    ...options,
  });
  return {
    notifier,
    requests,
    outcomes,
    request: (n = 1) => until(() => requests[n - 1], `request ${String(n)}`),
    ended: (count = 1) =>
      until(() => outcomes.length >= count && outcomes, `${String(count)} outcomes`),
  };
}

describe("createNotifier, options", () => {
  it.each([
    [{ webhookUrl: "" }, "webhookUrl must be an http or https address"],
    [{ webhookUrl: "hooks.example.test/x" }, "webhookUrl must be an http or https address"],
    [{ webhookUrl: "file:///etc/passwd" }, "webhookUrl must be an http or https address"],
    [{ webhookUrl: undefined as unknown as string }, "webhookUrl must be an http or https address"],
    [
      { uiBaseUrl: "ops.example.test" },
      "uiBaseUrl must be an http or https address without a query or a fragment",
    ],
    [
      { uiBaseUrl: "https://ops.example.test/?a=1" },
      "uiBaseUrl must be an http or https address without a query or a fragment",
    ],
    [
      { uiBaseUrl: 7 as unknown as string },
      "uiBaseUrl must be an http or https address without a query or a fragment",
    ],
  ])("refuses %o without repeating the address", (options, message) => {
    expect(() => setup(options)).toThrow(new TypeError(message));
  });

  it.each([
    [{ timeoutMs: 0 }, "timeoutMs must be a positive integer a timer accepts"],
    [{ timeoutMs: 1.5 }, "timeoutMs must be a positive integer a timer accepts"],
    [{ timeoutMs: Number.NaN }, "timeoutMs must be a positive integer a timer accepts"],
    [
      { timeoutMs: MAX_NOTIFICATION_TIMEOUT_MS + 1 },
      "timeoutMs must be a positive integer a timer accepts",
    ],
    [{ maxInFlight: 0 }, "maxInFlight must be a positive integer"],
    [{ maxInFlight: Infinity }, "maxInFlight must be a positive integer"],
  ])("refuses %o", (options, message) => {
    expect(() => setup(options)).toThrow(new RangeError(message));
  });

  it("takes the longest time a timer accepts", () => {
    expect(() => setup({ timeoutMs: MAX_NOTIFICATION_TIMEOUT_MS })).not.toThrow();
  });
});

describe("createNotifier, sending", () => {
  it("posts one JSON body to the webhook, and never follows a redirection", async () => {
    const s = setup();
    s.notifier.notify(approvalOf());
    const request = await s.request();
    expect(request.url).toBe(WEBHOOK);
    expect(request.init.method).toBe("POST");
    expect(request.init.headers).toEqual({ "content-type": "application/json; charset=utf-8" });
    expect(request.init.redirect).toBe("error");
    expect(request.init.signal.aborted).toBe(false);
    expect(JSON.parse(request.init.body)).toEqual({
      text:
        "Approval needed: `query` on `postgres` requested by `alice` " +
        `(rule \`writes-need-approval\`). ${BASE}/approvals/${idOf(11)}`,
    });
    request.answer(200);
    expect(await s.ended()).toEqual([{ approvalId: idOf(11), outcome: "sent", status: 200 }]);
    expect(s.requests).toHaveLength(1);
  });

  it("returns before the webhook has answered", () => {
    const s = setup();
    // Nothing answers: a notifier that waited would never come back.
    s.notifier.notify(approvalOf());
    expect(s.requests).toHaveLength(1);
    expect(s.outcomes).toEqual([]);
  });

  it("sends the fields in the json format, with the arguments only when asked to", async () => {
    const without = setup({ format: "json" });
    without.notifier.notify(approvalOf());
    const first = await without.request();
    expect(JSON.parse(first.init.body)).toEqual({
      id: idOf(11),
      actor: "alice",
      upstream: "postgres",
      tool: "query",
      rule_id: "writes-need-approval",
      reason: null,
      expires_at: "2026-12-31T12:15:00.000Z",
      url: `${BASE}/approvals/${idOf(11)}`,
    });
    expect(first.init.body).not.toContain("xyzzy");

    const withArgs = setup({ format: "json", includeArgs: true });
    withArgs.notifier.notify(approvalOf());
    const second = await withArgs.request();
    expect(JSON.parse(second.init.body)).toMatchObject({
      args: { sql: "delete from users", marker: "xyzzy" },
      args_truncated: false,
    });
  });

  it("sends nothing of the arguments in the slack format unless asked to", async () => {
    const s = setup();
    s.notifier.notify(approvalOf());
    expect((await s.request()).init.body).not.toContain("xyzzy");
    const withArgs = setup({ includeArgs: true });
    withArgs.notifier.notify(approvalOf());
    expect((await withArgs.request()).init.body).toContain("xyzzy");
  });

  it.each([200, 201, 204, 299])("a status of %i is delivered", async (status) => {
    const s = setup();
    s.notifier.notify(approvalOf());
    (await s.request()).answer(status);
    expect(await s.ended()).toEqual([{ approvalId: idOf(11), outcome: "sent", status }]);
  });

  it.each([199, 300, 301, 302, 400, 403, 404, 429, 500, 503])(
    "a status of %i is a failure, and nothing is sent again",
    async (status) => {
      const s = setup();
      s.notifier.notify(approvalOf());
      (await s.request()).answer(status);
      expect(await s.ended()).toEqual([
        { approvalId: idOf(11), outcome: "failed", reason: "status", status },
      ]);
      expect(s.requests).toHaveLength(1);
    },
  );

  it("does not read what the webhook wrote back", async () => {
    const s = setup();
    let cancelled = 0;
    s.notifier.notify(approvalOf());
    (await s.request()).answer(200, {
      cancel: () => {
        cancelled += 1;
        return Promise.resolve();
      },
    });
    await s.ended();
    await until(() => cancelled === 1, "the body to be let go");
  });

  it.each([
    ["rejects", () => Promise.reject(new Error("stuck"))],
    [
      "throws",
      () => {
        throw new Error("broken");
      },
    ],
  ])("a body that %s when it is let go changes nothing", async (_name, cancel) => {
    const s = setup();
    s.notifier.notify(approvalOf());
    (await s.request()).answer(204, { cancel });
    expect(await s.ended()).toEqual([{ approvalId: idOf(11), outcome: "sent", status: 204 }]);
    s.notifier.notify(approvalOf(12));
    (await s.request(2)).answer(204, null);
    expect(await s.ended(2)).toHaveLength(2);
  });

  it("a request that cannot be made is a failure that says nothing of the address or the error", async () => {
    const s = setup();
    s.notifier.notify(approvalOf());
    (await s.request()).fail(new TypeError(`fetch failed: ${WEBHOOK} ECONNREFUSED`));
    const outcomes = await s.ended();
    expect(outcomes).toEqual([{ approvalId: idOf(11), outcome: "failed", reason: "network" }]);
    expect(JSON.stringify(outcomes)).not.toContain("hooks.example.test");
    expect(s.requests).toHaveLength(1);
  });

  it("a fetch that throws at once is a failure too, and the caller never sees it", async () => {
    const s = setup({}, "throws");
    expect(() => {
      s.notifier.notify(approvalOf());
    }).not.toThrow();
    expect(await s.ended()).toEqual([
      { approvalId: idOf(11), outcome: "failed", reason: "network" },
    ]);
  });

  it("a webhook that does not answer within the time limit is given up", async () => {
    const s = setup({ timeoutMs: 1 });
    s.notifier.notify(approvalOf());
    const request = await s.request();
    expect(await s.ended()).toEqual([
      { approvalId: idOf(11), outcome: "failed", reason: "timeout" },
    ]);
    expect(request.init.signal.aborted).toBe(true);
    expect(s.requests).toHaveLength(1);
  });

  it("the time limit ends the wait even for a fetch that does not heed its signal", async () => {
    const s = setup({ timeoutMs: 1 }, false);
    s.notifier.notify(approvalOf());
    expect(await s.ended()).toEqual([
      { approvalId: idOf(11), outcome: "failed", reason: "timeout" },
    ]);
    // What such a fetch does later is nobody's business any more.
    (await s.request()).fail(new Error("late"));
    (await s.request()).answer(200);
    await new Promise((resolve) => setImmediate(resolve));
    expect(s.outcomes).toHaveLength(1);
  });

  it("an answer in time stops the clock, and a request is given up exactly at the limit", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const s = setup({ timeoutMs: 1000 });
      s.notifier.notify(approvalOf());
      const first = await s.request();
      first.answer(200);
      await s.ended();
      // Nothing is left to fire: however long one waits, the answered request is not aborted.
      expect(vi.getTimerCount()).toBe(0);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(first.init.signal.aborted).toBe(false);

      s.notifier.notify(approvalOf(12));
      const second = await s.request(2);
      await vi.advanceTimersByTimeAsync(999);
      expect(second.init.signal.aborted).toBe(false);
      expect(s.outcomes).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(second.init.signal.aborted).toBe(true);
      expect(await s.ended(2)).toEqual([
        { approvalId: idOf(11), outcome: "sent", status: 200 },
        { approvalId: idOf(12), outcome: "failed", reason: "timeout" },
      ]);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("closing waits out the grace and not a moment less", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const s = setup();
      s.notifier.notify(approvalOf());
      const request = await s.request();
      let closed = false;
      const closing = s.notifier.close(3000).then(() => {
        closed = true;
      });
      await vi.advanceTimersByTimeAsync(2999);
      expect(closed).toBe(false);
      expect(request.init.signal.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await closing;
      expect(s.outcomes).toEqual([{ approvalId: idOf(11), outcome: "failed", reason: "stopped" }]);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("closing leaves no timer behind when everything was answered before the grace was over", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const s = setup();
      s.notifier.notify(approvalOf());
      const request = await s.request();
      const closing = s.notifier.close(3000);
      request.answer(200);
      await closing;
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an approval a link cannot be built for is not sent", async () => {
    const s = setup();
    s.notifier.notify(approvalOf(11, { id: "../../login" }));
    expect(await s.ended()).toEqual([
      { approvalId: "../../login", outcome: "failed", reason: "unbuildable" },
    ]);
    expect(s.requests).toEqual([]);
  });

  it.each([
    ["null", null],
    ["a number", 7],
    ["an approval without a date", { ...approvalOf(), expiresAt: "soon" }],
  ])("what is not an approval (%s) is not sent and does not throw", async (_name, value) => {
    const s = setup({ format: "json" });
    expect(() => {
      s.notifier.notify(value as unknown as Approval);
    }).not.toThrow();
    expect(await s.ended()).toMatchObject([{ outcome: "failed", reason: "unbuildable" }]);
    expect(s.requests).toEqual([]);
  });

  it("arguments that cannot be written as JSON are not sent", async () => {
    const cycle: Record<string, unknown> = {};
    cycle["self"] = cycle;
    const s = setup({ format: "json", includeArgs: true });
    s.notifier.notify(approvalOf(11, { argsRedacted: cycle as Approval["argsRedacted"] }));
    expect(await s.ended()).toEqual([
      { approvalId: idOf(11), outcome: "failed", reason: "unbuildable" },
    ]);
  });

  it("works without anybody listening to how it ended, and ignores a listener that throws", async () => {
    const requests: Request[] = [];
    const fetch: WebhookFetch = (url, init) =>
      new Promise((resolve, reject) => {
        requests.push({
          url,
          init,
          answer: (status) => {
            resolve({ status });
          },
          fail: reject,
        });
      });
    const options = {
      webhookUrl: WEBHOOK,
      format: "slack",
      uiBaseUrl: BASE,
      includeArgs: false,
      timeoutMs: 60_000,
      fetch,
    } as const;
    const silent = createNotifier(options);
    silent.notify(approvalOf());
    (await until(() => requests[0], "the request")).answer(500);
    await silent.close(WAIT_MS);

    let told = 0;
    const loud = createNotifier({
      ...options,
      onOutcome: () => {
        told += 1;
        throw new Error("the listener broke");
      },
    });
    loud.notify(approvalOf());
    loud.notify(approvalOf(12, { id: "not-a-uuid" }));
    (await until(() => requests[1], "the second request")).answer(200);
    await loud.close(WAIT_MS);
    expect(told).toBe(2);
  });

  it("the outcome it reports cannot be changed by whoever is told", async () => {
    const s = setup();
    s.notifier.notify(approvalOf());
    (await s.request()).answer(200);
    const [outcome] = await s.ended();
    expect(Object.isFrozen(outcome)).toBe(true);
  });
});

describe("createNotifier, limits", () => {
  it("has at most 100 notifications on their way by default", () => {
    expect(DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT).toBe(100);
    const s = setup();
    for (let n = 1; n <= DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT + 1; n += 1) {
      s.notifier.notify(approvalOf(n));
    }
    expect(s.requests).toHaveLength(DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT);
    expect(s.outcomes).toEqual([{ approvalId: idOf(101), outcome: "failed", reason: "busy" }]);
  });

  it("one more than may be on their way is not sent; when one has ended there is room again", async () => {
    const s = setup({ maxInFlight: 2 });
    s.notifier.notify(approvalOf(1));
    s.notifier.notify(approvalOf(2));
    s.notifier.notify(approvalOf(3));
    expect(s.requests).toHaveLength(2);
    expect(s.outcomes).toEqual([{ approvalId: idOf(3), outcome: "failed", reason: "busy" }]);

    (await s.request(1)).answer(200);
    await s.ended(2);
    // Room is made when the request has ended, which is right after it was reported.
    await until(() => {
      s.notifier.notify(approvalOf(4));
      return s.requests.length === 3;
    }, "room for another notification");
    expect(JSON.parse((await s.request(3)).init.body)).toMatchObject({
      text: expect.stringContaining(idOf(4)) as unknown,
    });
  });

  it("a webhook that never answers holds no more than the limit, whatever is asked", () => {
    const s = setup({ maxInFlight: 3 });
    for (let n = 1; n <= 1000; n += 1) {
      s.notifier.notify(approvalOf(n));
    }
    expect(s.requests).toHaveLength(3);
    expect(s.outcomes).toHaveLength(997);
    expect(s.outcomes.every((o) => o.outcome === "failed" && o.reason === "busy")).toBe(true);
  });
});

describe("createNotifier, closing", () => {
  it("with nothing on its way, closes at once", async () => {
    const s = setup();
    await s.notifier.close(60_000);
    expect(s.outcomes).toEqual([]);
  });

  it("waits for what is on its way", async () => {
    const s = setup();
    s.notifier.notify(approvalOf());
    const request = await s.request();
    let closed = false;
    const closing = s.notifier.close(60_000).then(() => {
      closed = true;
    });
    await new Promise((resolve) => setImmediate(resolve));
    expect(closed).toBe(false);
    request.answer(200);
    await closing;
    expect(s.outcomes).toEqual([{ approvalId: idOf(11), outcome: "sent", status: 200 }]);
    expect(request.init.signal.aborted).toBe(false);
  });

  it.each([0, 1, -5, Number.NaN, Infinity])(
    "gives up what is still unanswered after a grace of %d ms",
    async (grace) => {
      const s = setup();
      s.notifier.notify(approvalOf(1));
      s.notifier.notify(approvalOf(2));
      const request = await s.request(2);
      await s.notifier.close(grace);
      expect(s.outcomes).toEqual([
        { approvalId: idOf(1), outcome: "failed", reason: "stopped" },
        { approvalId: idOf(2), outcome: "failed", reason: "stopped" },
      ]);
      expect(request.init.signal.aborted).toBe(true);
    },
  );

  it("gives up a fetch that does not heed its signal too", async () => {
    const s = setup({}, false);
    s.notifier.notify(approvalOf());
    await s.request();
    await s.notifier.close(1);
    expect(s.outcomes).toEqual([{ approvalId: idOf(11), outcome: "failed", reason: "stopped" }]);
  });

  it("sends nothing once it was closed", async () => {
    const s = setup();
    await s.notifier.close(0);
    s.notifier.notify(approvalOf());
    expect(s.requests).toEqual([]);
    expect(s.outcomes).toEqual([{ approvalId: idOf(11), outcome: "failed", reason: "stopped" }]);
    await s.notifier.close(0);
  });
});
