import { describe, expect, it } from "vitest";

import {
  APPROVAL_LIMIT_TEXT,
  APPROVAL_STORE_UNAVAILABLE_TEXT,
  approvalClosedText,
  approvalDeniedText,
  approvalPendingText,
  createApprovalGate,
  MAX_GATE_WAIT_SECONDS,
} from "../../../src/approval/index.js";
import type {
  ApprovalAnswer,
  ApprovalAsk,
  ApprovalGate,
  ApprovalGateOptions,
} from "../../../src/approval/index.js";
import { fingerprint } from "../../../src/canonical/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import type { Redactor } from "../../../src/redaction/index.js";
import { createMemoryStore, StoreError } from "../../../src/store/index.js";
import type { Approval, Store } from "../../../src/store/index.js";

const INSTANCE = "00000000-0000-4000-8000-000000000001";
const POLICY_HASH = "a".repeat(64);
const START = Date.UTC(2026, 11, 29, 12, 0, 0);
const WAIT_MS = 3000;

function redactorOf(maxArgBytes = 8192): Redactor {
  const created = createRedactor({ maxArgBytes });
  if (!created.ok) {
    throw new Error("the redactor of the tests could not be created");
  }
  return created.redactor;
}

/** Ids `00000000-0000-4000-8000-0000000000NN`, counting from 10. */
function counter(): () => string {
  let next = 10;
  return () => {
    next += 1;
    return `00000000-0000-4000-8000-${String(next).padStart(12, "0")}`;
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

type GateStore = ApprovalGateOptions["store"];

interface Setup {
  readonly gate: ApprovalGate;
  readonly store: Store;
  /** The approvals `onRequested` was told about. */
  readonly requested: Approval[];
  /** How many waits the store was asked for, with how long each could take. */
  readonly waits: number[];
  now(): Date;
  advance(ms: number): void;
  /** Asks with `onRequested` saying yes, unless told otherwise. */
  ask(
    overrides?: Partial<ApprovalAsk>,
    options?: { signal?: AbortSignal; onRequested?: (approval: Approval) => Promise<boolean> },
  ): Promise<ApprovalAnswer>;
  /** Resolves with the approval the gate created, once `onRequested` was told. */
  created(): Promise<Approval>;
  approve(id: string, approver?: string): Promise<void>;
  deny(id: string): Promise<void>;
}

function setup(
  options: Partial<ApprovalGateOptions> = {},
  wrap: (store: Store) => Partial<GateStore> = () => ({}),
): Setup {
  let time = START;
  const now = (): Date => new Date(time);
  const store = createMemoryStore({ now, newId: counter() });
  const requested: Approval[] = [];
  const waits: number[] = [];
  const gate = createApprovalGate({
    store: {
      countPending: (actor, at) => store.countPending(actor, at),
      createApproval: (input) => store.createApproval(input),
      getApproval: (id) => store.getApproval(id),
      waitForChange: (id, timeoutMs, signal) => {
        waits.push(timeoutMs);
        return store.waitForChange(id, timeoutMs, signal);
      },
      consumeGrant: (id, instance, at) => store.consumeGrant(id, instance, at),
      cancelApproval: (id, at) => store.cancelApproval(id, at),
      expireDue: (at) => store.expireDue(at),
      ...wrap(store),
    },
    redactor: redactorOf(),
    actor: "alice",
    upstream: "files",
    instance: INSTANCE,
    ttlSeconds: 900,
    maxPending: 3,
    now,
    newId: counter(),
    ...options,
  });
  return {
    gate,
    store,
    requested,
    waits,
    now,
    advance: (ms) => {
      time += ms;
    },
    ask: (overrides = {}, askOptions = {}) =>
      gate.ask(
        {
          tool: "write_file",
          arguments: { path: "/tmp/report.txt", password: "hunter2" },
          ruleId: "reviewed",
          policyHash: POLICY_HASH,
          reason: "Writes are reviewed.",
          waitSeconds: 60,
          approvers: undefined,
          ...overrides,
        },
        {
          signal: askOptions.signal ?? new AbortController().signal,
          onRequested: async (approval) => {
            requested.push(approval);
            return (await askOptions.onRequested?.(approval)) ?? true;
          },
        },
      ),
    created: () => until(() => requested.at(-1), "the approval to be created"),
    approve: async (id, approver = "bob") => {
      const decided = await store.decideApproval(
        id,
        { action: "approve", approver, grantTtlSeconds: 300, forbidSelfApproval: true },
        now(),
      );
      expect(decided.ok).toBe(true);
    },
    deny: async (id) => {
      const decided = await store.decideApproval(id, { action: "deny", approver: "bob" }, now());
      expect(decided.ok).toBe(true);
    },
  };
}

describe("the answers of the gateway about an approval", () => {
  it("are fixed wording around the id of the approval", () => {
    const id = "00000000-0000-4000-8000-000000000011";
    expect(approvalDeniedText(id)).toBe(`A human reviewer denied this action (approval: ${id}).`);
    expect(approvalPendingText(id)).toBe(
      `This action requires human approval and is still pending (approval: ${id}). ` +
        "Do not change the arguments. Retry the exact same call after it has been approved.",
    );
    expect(approvalClosedText(id)).toBe(
      `The approval request for this action ended without a decision (approval: ${id}). ` +
        "Retry the exact same call to ask again.",
    );
    expect(APPROVAL_LIMIT_TEXT).toBe(
      "Too many actions are already waiting for approval. Try again later.",
    );
    expect(APPROVAL_STORE_UNAVAILABLE_TEXT).toBe(
      "Blocked: this action requires human approval and the approval store is unavailable.",
    );
  });
});

describe("createApprovalGate, options", () => {
  it.each([
    [{ ttlSeconds: 0 }, "ttlSeconds must be a positive integer"],
    [{ ttlSeconds: 1.5 }, "ttlSeconds must be a positive integer"],
    [{ maxPending: 0 }, "maxPending must be a positive integer"],
    [{ maxPending: Infinity }, "maxPending must be a positive integer"],
  ])("rejects %o", (options, message) => {
    expect(() => setup(options)).toThrow(new RangeError(message));
  });

  it("uses the system clock and random ids unless it is given others", async () => {
    const store = createMemoryStore();
    const gate = createApprovalGate({
      store,
      redactor: redactorOf(),
      actor: "alice",
      upstream: "files",
      instance: INSTANCE,
      ttlSeconds: 900,
      maxPending: 3,
    });
    const before = Date.now();
    const answer = await gate.ask(
      {
        tool: "write_file",
        arguments: {},
        ruleId: "reviewed",
        policyHash: POLICY_HASH,
        reason: undefined,
        waitSeconds: 0,
        approvers: undefined,
      },
      { signal: new AbortController().signal, onRequested: () => Promise.resolve(true) },
    );
    expect(answer.outcome).toBe("pending");
    expect(answer.approvalId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-/);
    const [approval] = await store.listApprovals({});
    expect(approval?.createdAt.getTime()).toBeGreaterThanOrEqual(before);
    expect(approval?.createdAt.getTime()).toBeLessThanOrEqual(Date.now());
    await store.close();
  });
});

describe("createApprovalGate, asking", () => {
  it("AW-01 creates one pending approval for the call: its fingerprint, its redacted arguments, the rule and who may decide", async () => {
    const s = setup();
    const asking = s.ask({ approvers: ["bob", "carol"] });
    const approval = await s.created();
    expect(approval).toMatchObject({
      id: "00000000-0000-4000-8000-000000000011",
      status: "pending",
      actor: "alice",
      upstream: "files",
      tool: "write_file",
      // Of the arguments as they were evaluated, the secret included.
      fingerprint: fingerprint({
        upstream: "files",
        tool: "write_file",
        arguments: { path: "/tmp/report.txt", password: "hunter2" },
      }),
      // What is kept never holds the secret.
      argsRedacted: { path: "/tmp/report.txt", password: "[REDACTED]" },
      argsTruncated: false,
      ruleId: "reviewed",
      policyHash: POLICY_HASH,
      reason: "Writes are reviewed.",
      allowedApprovers: ["bob", "carol"],
      createdAt: new Date(START),
      expiresAt: new Date(START + 900_000),
    });
    expect(JSON.stringify(await s.store.listApprovals({}))).not.toContain("hunter2");
    // Nothing is answered while nobody has decided.
    expect(await s.store.countPending("alice", s.now())).toBe(1);
    await s.deny(approval.id);
    await asking;
  });

  it("counts absent and null arguments as an empty object, and says when what it keeps was cut", async () => {
    const s = setup({ redactor: redactorOf(64) });
    expect(await s.ask({ arguments: undefined, waitSeconds: 0 })).toMatchObject({
      outcome: "pending",
    });
    expect(await s.ask({ arguments: null, waitSeconds: 0 })).toMatchObject({ outcome: "pending" });
    expect(await s.ask({ arguments: { text: "x".repeat(500) }, waitSeconds: 0 })).toMatchObject({
      outcome: "pending",
    });
    const [none, nothing, cut] = s.requested;
    const empty = fingerprint({ upstream: "files", tool: "write_file", arguments: {} });
    expect(none).toMatchObject({ fingerprint: empty, argsRedacted: {}, argsTruncated: false });
    expect(nothing).toMatchObject({ fingerprint: empty, argsRedacted: {}, argsTruncated: false });
    expect(cut).toMatchObject({ argsTruncated: true, reason: "Writes are reviewed." });
    expect(JSON.stringify(cut?.argsRedacted).length).toBeLessThanOrEqual(64);
  });

  it("records no reason and no list of approvers when the rule has none", async () => {
    const s = setup();
    await s.ask({ reason: undefined, waitSeconds: 0 });
    expect(s.requested[0]).toMatchObject({ reason: null, allowedApprovers: null });
  });

  it("AW-02 approved during the wait: the grant is used, once, by this gateway", async () => {
    const s = setup();
    const asking = s.ask();
    const approval = await s.created();
    await s.approve(approval.id);
    const answer = await asking;
    expect(answer).toEqual({ outcome: "granted", approvalId: approval.id });
    expect(Object.isFrozen(answer)).toBe(true);
    expect(await s.store.getApproval(approval.id)).toMatchObject({
      status: "consumed",
      decidedBy: "bob",
      consumedAt: new Date(START),
      consumedByInstance: INSTANCE,
    });
    // Used: nobody gets it a second time.
    expect(await s.store.consumeGrant(approval.id, INSTANCE, s.now())).toBe(false);
  });

  it("AW-03 denied during the wait: nothing is granted", async () => {
    const s = setup();
    const asking = s.ask();
    const approval = await s.created();
    await s.deny(approval.id);
    expect(await asking).toEqual({ outcome: "denied", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "denied" });
  });

  it("AW-04 nobody decided within the wait: the answer is pending and the approval stays open", async () => {
    // The store's wait ends for the time, as it does when nobody decides.
    const s = setup({}, () => ({
      waitForChange: (_id, timeoutMs) => {
        s.waits.push(timeoutMs);
        return Promise.resolve(null);
      },
    }));
    const answer = await s.ask({ waitSeconds: 45 });
    expect(answer).toEqual({ outcome: "pending", approvalId: s.requested[0]?.id });
    // One wait, for as long as the rule says.
    expect(s.waits).toEqual([45_000]);
    const approval = await s.store.getApproval(answer.approvalId ?? "");
    expect(approval).toMatchObject({ status: "pending" });
    // It can still be decided, by whoever looks at it later.
    await s.approve(answer.approvalId ?? "");
  });

  it("AW-14 with a wait of zero it asks and answers at once, without waiting", async () => {
    const s = setup();
    const answer = await s.ask({ waitSeconds: 0 });
    expect(answer).toEqual({ outcome: "pending", approvalId: s.requested[0]?.id });
    expect(s.waits).toEqual([]);
    expect(await s.store.countPending("alice", s.now())).toBe(1);
  });

  it("never waits past the time the approval expires, and records the expiry it sees", async () => {
    // Expires in two seconds, while the rule would have the call wait for an hour.
    const s = setup({ ttlSeconds: 2 }, (store) => ({
      waitForChange: async (id, timeoutMs, signal) => {
        s.waits.push(timeoutMs);
        // The clock is the gate's: the time the wait takes passes on it.
        s.advance(timeoutMs);
        return store.waitForChange(id, 0, signal);
      },
    }));
    const answer = await s.ask({ waitSeconds: 3600 });
    expect(s.waits).toEqual([2000]);
    expect(answer).toEqual({ outcome: "closed", approvalId: s.requested[0]?.id });
    // Nothing else would have recorded it while only the gateway runs.
    expect(await s.store.getApproval(answer.approvalId ?? "")).toMatchObject({ status: "expired" });
  });

  it("an approval that expired by the time it is looked at is closed, even when the expiry cannot be recorded", async () => {
    const s = setup({ ttlSeconds: 2 }, () => ({
      waitForChange: (_id, timeoutMs) => {
        s.advance(timeoutMs);
        return Promise.resolve(null);
      },
      expireDue: () => Promise.reject(new StoreError("unavailable")),
    }));
    expect(await s.ask({ waitSeconds: 5 })).toMatchObject({ outcome: "closed" });
    expect(await s.store.getApproval(s.requested[0]?.id ?? "")).toMatchObject({
      status: "pending",
    });
  });

  it("a grant that ran out before it could be used is closed, not granted", async () => {
    const s = setup({}, (store) => ({
      waitForChange: async (id, _timeoutMs, signal) => {
        await s.approve(id);
        // The grant lasts 300 seconds: the gateway gets to it later than that.
        s.advance(301_000);
        return store.waitForChange(id, 0, signal);
      },
    }));
    expect(await s.ask()).toEqual({ outcome: "closed", approvalId: s.requested[0]?.id });
  });

  it("a grant somebody else used first is closed, not granted", async () => {
    const s = setup({}, (store) => ({
      consumeGrant: async (id, _instance, at) => {
        expect(await store.consumeGrant(id, "00000000-0000-4000-8000-0000000000ff", at)).toBe(true);
        return store.consumeGrant(id, INSTANCE, at);
      },
    }));
    const asking = s.ask();
    await s.approve((await s.created()).id);
    expect(await asking).toMatchObject({ outcome: "closed" });
  });

  it("an approval cancelled by somebody else is closed", async () => {
    const s = setup();
    const asking = s.ask();
    const approval = await s.created();
    expect(await s.store.cancelApproval(approval.id, s.now())).toBe(true);
    expect(await asking).toEqual({ outcome: "closed", approvalId: approval.id });
  });

  it("AW-16 an actor with as many pending approvals as it may gets the limit, and nothing is created", async () => {
    const s = setup({ maxPending: 2 });
    await s.ask({ waitSeconds: 0, arguments: { n: 1 } });
    await s.ask({ waitSeconds: 0, arguments: { n: 2 } });
    const answer = await s.ask({ waitSeconds: 0, arguments: { n: 3 } });
    expect(answer).toEqual({ outcome: "limit", approvalId: undefined });
    expect(s.requested).toHaveLength(2);
    expect(await s.store.listApprovals({})).toHaveLength(2);
    // An approval that is no longer pending makes room.
    await s.deny(s.requested[0]?.id ?? "");
    expect(await s.ask({ waitSeconds: 0, arguments: { n: 3 } })).toMatchObject({
      outcome: "pending",
    });
    // And so does one that expired, recorded or not.
    s.advance(900_000);
    expect(await s.ask({ waitSeconds: 0, arguments: { n: 4 } })).toMatchObject({
      outcome: "pending",
    });
  });

  it("AW-17 a call withdrawn during the wait: the wait ends at once and the approval is cancelled", async () => {
    const s = setup();
    const controller = new AbortController();
    const asking = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    const approval = await s.created();
    controller.abort();
    expect(await asking).toEqual({ outcome: "cancelled", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "cancelled" });
    // Cancelled is final: nobody can approve it afterwards.
    const late = await s.store.decideApproval(
      approval.id,
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      s.now(),
    );
    expect(late).toMatchObject({ ok: false, reason: "conflict", status: "cancelled" });
  });

  it("a call withdrawn before anybody was asked creates nothing", async () => {
    const s = setup();
    const controller = new AbortController();
    controller.abort();
    expect(await s.ask({}, { signal: controller.signal })).toEqual({
      outcome: "cancelled",
      approvalId: undefined,
    });
    expect(await s.store.listApprovals({})).toEqual([]);
  });

  it("a call withdrawn while the approval was being put on record is cancelled without a wait", async () => {
    const s = setup();
    const controller = new AbortController();
    const answer = await s.ask(
      {},
      {
        signal: controller.signal,
        onRequested: () => {
          controller.abort();
          return Promise.resolve(true);
        },
      },
    );
    expect(answer).toEqual({ outcome: "cancelled", approvalId: s.requested[0]?.id });
    expect(s.waits).toEqual([]);
    expect(await s.store.getApproval(answer.approvalId ?? "")).toMatchObject({
      status: "cancelled",
    });
  });

  it("a call withdrawn after it was approved leaves the grant unused", async () => {
    const controller = new AbortController();
    const s = setup({}, (store) => ({
      waitForChange: async (id, _timeoutMs, signal) => {
        await s.approve(id);
        controller.abort();
        return store.waitForChange(id, 0, signal);
      },
      getApproval: (id) => store.getApproval(id),
    }));
    const answer = await s.ask({}, { signal: controller.signal });
    expect(answer).toEqual({ outcome: "cancelled", approvalId: s.requested[0]?.id });
    // An approved approval cannot be cancelled: its grant runs out by itself.
    expect(await s.store.getApproval(answer.approvalId ?? "")).toMatchObject({
      status: "approved",
    });
  });

  it("a withdrawn call whose approval cannot be cancelled is still cancelled for the caller", async () => {
    const s = setup({}, () => ({
      cancelApproval: () => Promise.reject(new StoreError("unavailable")),
    }));
    const controller = new AbortController();
    const asking = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    const approval = await s.created();
    controller.abort();
    expect(await asking).toEqual({ outcome: "cancelled", approvalId: approval.id });
    // It stays pending until it expires: nothing waits for it any more.
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "pending" });
  });

  it.each([
    ["says no", () => Promise.resolve(false)],
    ["rejects", () => Promise.reject(new Error("the trail is gone"))],
  ])(
    "an approval whose request could not be put on record (%s) is withdrawn",
    async (_name, onRequested) => {
      const s = setup();
      const answer = await s.ask({}, { onRequested });
      expect(answer).toEqual({ outcome: "unavailable", approvalId: s.requested[0]?.id });
      expect(s.waits).toEqual([]);
      expect(await s.store.getApproval(answer.approvalId ?? "")).toMatchObject({
        status: "cancelled",
      });
    },
  );
});

describe("createApprovalGate, failing closed", () => {
  it.each([-1, 1.5, NaN, MAX_GATE_WAIT_SECONDS + 1])(
    "a wait of %d seconds asks nobody",
    async (waitSeconds) => {
      const s = setup();
      expect(await s.ask({ waitSeconds })).toEqual({
        outcome: "unavailable",
        approvalId: undefined,
      });
      expect(await s.store.listApprovals({})).toEqual([]);
    },
  );

  it("takes the longest wait there is", async () => {
    const s = setup({ ttlSeconds: 2 * MAX_GATE_WAIT_SECONDS }, () => ({
      waitForChange: (_id, timeoutMs) => {
        s.waits.push(timeoutMs);
        return Promise.resolve(null);
      },
    }));
    expect(await s.ask({ waitSeconds: MAX_GATE_WAIT_SECONDS })).toMatchObject({
      outcome: "pending",
    });
    expect(s.waits).toEqual([MAX_GATE_WAIT_SECONDS * 1000]);
  });

  it.each(["countPending", "createApproval"] as const)(
    "AW-32 a store that fails at %s: unavailable, and nothing was created",
    async (method) => {
      const s = setup({}, () => ({
        [method]: () => Promise.reject(new StoreError("unavailable")),
      }));
      expect(await s.ask()).toEqual({ outcome: "unavailable", approvalId: undefined });
      expect(s.requested).toEqual([]);
    },
  );

  it.each(["waitForChange", "getApproval", "consumeGrant"] as const)(
    "AW-32 a store that fails at %s during the wait: unavailable, never granted",
    async (method) => {
      const s = setup({}, (store) => ({
        // The first wait ends for the time, so that the approval is read again.
        waitForChange: (id, timeoutMs, signal) =>
          method === "getApproval"
            ? Promise.resolve(null)
            : store.waitForChange(id, timeoutMs, signal),
        [method]: () => Promise.reject(new StoreError("unavailable")),
      }));
      const asking = s.ask();
      const approval = await s.created();
      if (method === "consumeGrant") {
        await s.approve(approval.id);
      }
      expect(await asking).toEqual({ outcome: "unavailable", approvalId: approval.id });
    },
  );

  it("an approval that is gone when the wait is over is unavailable", async () => {
    const s = setup({}, () => ({
      waitForChange: () => Promise.resolve(null),
      getApproval: () => Promise.resolve(null),
    }));
    expect(await s.ask()).toMatchObject({ outcome: "unavailable" });
  });

  it("an approval that cannot be read is closed, not granted", async () => {
    const s = setup({}, (store) => ({
      waitForChange: async (id) => {
        const approval = await store.getApproval(id);
        return { ...approval, status: "approved", grantExpiresAt: null } as unknown as Approval;
      },
    }));
    expect(await s.ask()).toMatchObject({ outcome: "closed" });
  });

  it("arguments that have no canonical form ask nobody", async () => {
    const s = setup();
    const cycle: Record<string, unknown> = {};
    cycle["self"] = cycle;
    expect(await s.ask({ arguments: cycle })).toEqual({
      outcome: "unavailable",
      approvalId: undefined,
    });
    expect(await s.ask({ arguments: ["not", "an", "object"] })).toEqual({
      outcome: "unavailable",
      approvalId: undefined,
    });
    expect(await s.store.listApprovals({})).toEqual([]);
  });

  it("a store that throws instead of rejecting is unavailable too", async () => {
    const s = setup({}, () => ({
      countPending: () => {
        throw new Error("broken");
      },
    }));
    expect(await s.ask()).toEqual({ outcome: "unavailable", approvalId: undefined });
  });
});
