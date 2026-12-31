import { describe, expect, it } from "vitest";

import {
  APPROVAL_LIMIT_TEXT,
  APPROVAL_STORE_UNAVAILABLE_TEXT,
  approvalClosedText,
  approvalDeniedText,
  approvalPendingText,
  createApprovalGate,
  MAX_APPROVALS_PER_ASK,
  MAX_GATE_WAIT_SECONDS,
  MAX_REMEMBERED_APPROVALS,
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
const OTHER_INSTANCE = "00000000-0000-4000-8000-0000000000ff";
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
      findGrant: (print, actor, at) => store.findGrant(print, actor, at),
      openApproval: (input, most) => store.openApproval(input, most),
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
    const absent = await s.ask({ arguments: undefined, waitSeconds: 0 });
    expect(absent).toMatchObject({ outcome: "pending" });
    // The same call as far as anybody can tell: it shares the approval.
    expect(await s.ask({ arguments: null, waitSeconds: 0 })).toEqual(absent);
    expect(await s.ask({ arguments: {}, waitSeconds: 0 })).toEqual(absent);
    expect(await s.ask({ arguments: { text: "x".repeat(500) }, waitSeconds: 0 })).toMatchObject({
      outcome: "pending",
    });
    expect(s.requested).toHaveLength(2);
    const [none, cut] = s.requested;
    const empty = fingerprint({ upstream: "files", tool: "write_file", arguments: {} });
    expect(none).toMatchObject({ fingerprint: empty, argsRedacted: {}, argsTruncated: false });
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

  it("a grant that is gone when the call gets to it makes the call ask again, within the same wait", async () => {
    const s = setup({}, (store) => ({
      waitForChange: async (id, timeoutMs, signal) => {
        s.waits.push(timeoutMs);
        if (s.waits.length > 1) {
          // Nobody decides the second approval.
          return null;
        }
        await s.approve(id);
        s.advance(20_000);
        return store.waitForChange(id, 0, signal);
      },
      consumeGrant: async (id, _instance, at) => {
        expect(await store.consumeGrant(id, OTHER_INSTANCE, at)).toBe(true);
        return store.consumeGrant(id, INSTANCE, at);
      },
    }));
    const answer = await s.ask({ waitSeconds: 60 });
    expect(s.requested).toHaveLength(2);
    expect(answer).toEqual({ outcome: "pending", approvalId: s.requested[1]?.id });
    // The second wait is what was left of the first.
    expect(s.waits).toEqual([60_000, 40_000]);
    expect(await s.store.getApproval(s.requested[0]?.id ?? "")).toMatchObject({
      status: "consumed",
      consumedByInstance: OTHER_INSTANCE,
    });
    expect(await s.store.getApproval(s.requested[1]?.id ?? "")).toMatchObject({
      status: "pending",
    });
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

describe("createApprovalGate, grants", () => {
  /** Asks without waiting, has the approval approved, and returns its id. */
  async function approvedBefore(s: Setup, overrides: Partial<ApprovalAsk> = {}): Promise<string> {
    const answer = await s.ask({ waitSeconds: 0, ...overrides });
    expect(answer.outcome).toBe("pending");
    await s.approve(answer.approvalId ?? "");
    return answer.approvalId ?? "";
  }

  it("AW-05 approved after the wait was over: the identical call uses the grant and asks nobody", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    s.advance(10_000);
    const answer = await s.ask();
    expect(answer).toEqual({ outcome: "granted", approvalId });
    expect(Object.isFrozen(answer)).toBe(true);
    // Nothing was created, nobody was told and nothing was waited for.
    expect(s.requested).toHaveLength(1);
    expect(s.waits).toEqual([]);
    expect(await s.store.listApprovals({})).toHaveLength(1);
    expect(await s.store.getApproval(approvalId)).toMatchObject({
      status: "consumed",
      consumedAt: new Date(START + 10_000),
      consumedByInstance: INSTANCE,
    });
  });

  it("AW-06 a third identical call, after the grant was used, asks again", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    expect(await s.ask()).toEqual({ outcome: "granted", approvalId });
    const third = await s.ask({ waitSeconds: 0 });
    expect(third.outcome).toBe("pending");
    expect(third.approvalId).not.toBe(approvalId);
    expect(s.requested.map((approval) => approval.id)).toEqual([approvalId, third.approvalId]);
  });

  it.each([
    ["another value", { path: "/tmp/other.txt", password: "hunter2" }],
    ["one more key", { path: "/tmp/report.txt", password: "hunter2", mode: "w" }],
    ["one more space", { path: "/tmp/report.txt ", password: "hunter2" }],
    ["one key less", { path: "/tmp/report.txt" }],
  ])("AW-07 a call with %s does not use the grant", async (_name, changed) => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    const answer = await s.ask({ waitSeconds: 0, arguments: changed });
    expect(answer.outcome).toBe("pending");
    expect(answer.approvalId).not.toBe(approvalId);
    // The grant is still there for the call it was given to.
    expect(await s.store.getApproval(approvalId)).toMatchObject({ status: "approved" });
  });

  it("AW-07 a call of another tool with the same arguments does not use the grant", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    const answer = await s.ask({ waitSeconds: 0, tool: "delete_file" });
    expect(answer.outcome).toBe("pending");
    expect(await s.store.getApproval(approvalId)).toMatchObject({ status: "approved" });
  });

  it("AW-08 the same arguments with their keys in another order use the grant", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s, {
      arguments: { path: "/tmp/report.txt", options: { append: true, mode: "w" } },
    });
    const answer = await s.ask({
      arguments: { options: { mode: "w", append: true }, path: "/tmp/report.txt" },
    });
    expect(answer).toEqual({ outcome: "granted", approvalId });
  });

  it.each([
    ["actor", { actor: "carol" }],
    ["upstream", { upstream: "other-files" }],
  ])("AW-09 the identical call of another %s does not use the grant", async (_name, other) => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    const told: Approval[] = [];
    const gate = createApprovalGate({
      store: s.store,
      redactor: redactorOf(),
      actor: "alice",
      upstream: "files",
      instance: OTHER_INSTANCE,
      ttlSeconds: 900,
      maxPending: 3,
      now: () => s.now(),
      ...other,
    });
    const answer = await gate.ask(
      {
        tool: "write_file",
        arguments: { path: "/tmp/report.txt", password: "hunter2" },
        ruleId: "reviewed",
        policyHash: POLICY_HASH,
        reason: undefined,
        waitSeconds: 0,
        approvers: undefined,
      },
      {
        signal: new AbortController().signal,
        onRequested: (approval) => {
          told.push(approval);
          return Promise.resolve(true);
        },
      },
    );
    expect(answer).toEqual({ outcome: "pending", approvalId: told[0]?.id });
    expect(answer.approvalId).not.toBe(approvalId);
    expect(await s.store.getApproval(approvalId)).toMatchObject({ status: "approved" });
  });

  it("AW-10 a grant that ran out is not used: the call asks again", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    // Approved with a grant of 300 seconds.
    s.advance(300_000);
    const answer = await s.ask({ waitSeconds: 0 });
    expect(answer.outcome).toBe("pending");
    expect(answer.approvalId).not.toBe(approvalId);
    expect(await s.store.getApproval(approvalId)).toMatchObject({
      status: "approved",
      consumedAt: null,
    });
  });

  it("a grant is used one second before it runs out", async () => {
    const s = setup();
    const approvalId = await approvedBefore(s);
    s.advance(299_000);
    expect(await s.ask()).toEqual({ outcome: "granted", approvalId });
  });

  it("of two identical calls that find one grant, one uses it and the other asks", async () => {
    const s = setup({}, () => ({ waitForChange: () => Promise.resolve(null) }));
    const approvalId = await approvedBefore(s);
    const answers = await Promise.all([s.ask(), s.ask()]);
    expect(answers.map((answer) => answer.outcome).sort()).toEqual(["granted", "pending"]);
    const asked = answers.find((answer) => answer.outcome === "pending");
    expect(asked?.approvalId).not.toBe(approvalId);
    expect(s.requested).toHaveLength(2);
  });

  it("a call withdrawn while its grant was being looked up leaves the grant unused", async () => {
    const controller = new AbortController();
    let withdraw = false;
    const s = setup({}, (store) => ({
      findGrant: async (print, actor, at) => {
        if (withdraw) {
          controller.abort();
        }
        return store.findGrant(print, actor, at);
      },
    }));
    const approvalId = await approvedBefore(s);
    withdraw = true;
    expect(await s.ask({}, { signal: controller.signal })).toEqual({
      outcome: "cancelled",
      approvalId: undefined,
    });
    expect(await s.store.getApproval(approvalId)).toMatchObject({ status: "approved" });
  });

  it("AW-32 a store that fails at using a grant it found: unavailable, never granted", async () => {
    const s = setup({}, () => ({
      consumeGrant: () => Promise.reject(new StoreError("unavailable")),
    }));
    await approvedBefore(s);
    expect(await s.ask()).toEqual({ outcome: "unavailable", approvalId: undefined });
    expect(s.requested).toHaveLength(1);
  });
});

describe("createApprovalGate, calls that share an approval", () => {
  it("AW-12 two identical calls at the same time create one approval, and one is told about it", async () => {
    const s = setup({}, () => ({ waitForChange: () => Promise.resolve(null) }));
    const answers = await Promise.all([s.ask(), s.ask()]);
    expect(s.requested).toHaveLength(1);
    const approvalId = s.requested[0]?.id;
    expect(answers).toEqual([
      { outcome: "pending", approvalId },
      { outcome: "pending", approvalId },
    ]);
    expect(await s.store.listApprovals({})).toHaveLength(1);
  });

  it("AW-12 a call that comes while an identical one waits joins its approval", async () => {
    const s = setup();
    const first = s.ask();
    const approval = await s.created();
    const second = s.ask({ ruleId: "another-rule", reason: "Asked later." });
    await until(() => s.waits.length === 2, "the second call to wait");
    await s.deny(approval.id);
    expect(await Promise.all([first, second])).toEqual([
      { outcome: "denied", approvalId: approval.id },
      { outcome: "denied", approvalId: approval.id },
    ]);
    // The approval is the one the first call asked for, as it asked for it.
    expect(s.requested).toHaveLength(1);
    expect(await s.store.getApproval(approval.id)).toMatchObject({
      ruleId: "reviewed",
      reason: "Writes are reviewed.",
    });
  });

  it("a call that joins an approval waits no longer than its own wait and the approval's expiry", async () => {
    const s = setup({ ttlSeconds: 100 }, () => ({
      waitForChange: (_id, timeoutMs) => {
        s.waits.push(timeoutMs);
        return Promise.resolve(null);
      },
    }));
    await s.ask({ waitSeconds: 0 });
    s.advance(70_000);
    expect(await s.ask({ waitSeconds: 10 })).toMatchObject({ outcome: "pending" });
    expect(await s.ask({ waitSeconds: 60 })).toMatchObject({ outcome: "pending" });
    expect(s.waits).toEqual([10_000, 30_000]);
    expect(s.requested).toHaveLength(1);
  });

  it("AW-13 the shared approval is approved: one call goes on, the other asks again", async () => {
    const s = setup({}, (store) => ({
      waitForChange: (id, timeoutMs, signal) => {
        s.waits.push(timeoutMs);
        // Nobody decides the approval the second call asks for.
        return id === s.requested[0]?.id
          ? store.waitForChange(id, timeoutMs, signal)
          : Promise.resolve(null);
      },
    }));
    const first = s.ask();
    const approval = await s.created();
    const second = s.ask();
    await until(() => s.waits.length === 2, "the second call to wait");
    await s.approve(approval.id);
    const answers = await Promise.all([first, second]);
    expect(answers.map((answer) => answer.outcome).sort()).toEqual(["granted", "pending"]);
    expect(answers.find((answer) => answer.outcome === "granted")?.approvalId).toBe(approval.id);
    expect(s.requested).toHaveLength(2);
    expect(answers.find((answer) => answer.outcome === "pending")?.approvalId).toBe(
      s.requested[1]?.id,
    );
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "consumed" });
    expect(await s.store.getApproval(s.requested[1]?.id ?? "")).toMatchObject({
      status: "pending",
    });
  });

  it("AW-13 a call that finds the approval it waited for used already asks again", async () => {
    const s = setup({}, (store) => ({
      waitForChange: async (id, _timeoutMs, signal) => {
        if (id !== s.requested[0]?.id) {
          return null;
        }
        await s.approve(id);
        expect(await store.consumeGrant(id, OTHER_INSTANCE, s.now())).toBe(true);
        return store.waitForChange(id, 0, signal);
      },
    }));
    const answer = await s.ask();
    expect(s.requested).toHaveLength(2);
    expect(answer).toEqual({ outcome: "pending", approvalId: s.requested[1]?.id });
  });

  it("a call that loses every grant to an identical call stops asking", async () => {
    const s = setup({ maxPending: 1 }, (store) => ({
      waitForChange: async (id, _timeoutMs, signal) => {
        await s.approve(id);
        expect(await store.consumeGrant(id, OTHER_INSTANCE, s.now())).toBe(true);
        return store.waitForChange(id, 0, signal);
      },
    }));
    const answer = await s.ask();
    expect(s.requested).toHaveLength(MAX_APPROVALS_PER_ASK);
    expect(answer).toEqual({ outcome: "closed", approvalId: s.requested.at(-1)?.id });
    expect(await s.store.countPending("alice", s.now())).toBe(0);
  });

  it("a call withdrawn between two approvals asks for no other", async () => {
    const controller = new AbortController();
    const s = setup({}, (store) => ({
      waitForChange: async (id, _timeoutMs, signal) => {
        await s.approve(id);
        expect(await store.consumeGrant(id, OTHER_INSTANCE, s.now())).toBe(true);
        const used = await store.waitForChange(id, 0, signal);
        controller.abort();
        return used;
      },
    }));
    const answer = await s.ask({}, { signal: controller.signal });
    expect(s.requested).toHaveLength(1);
    expect(answer).toEqual({ outcome: "cancelled", approvalId: s.requested[0]?.id });
  });

  it("AW-18 one of two calls that wait for an approval is withdrawn: the approval stays for the other", async () => {
    const s = setup();
    const controller = new AbortController();
    const first = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    const approval = await s.created();
    const second = s.ask({ waitSeconds: 3600 });
    await until(() => s.waits.length === 2, "the second call to wait");
    // The call that asked for it is the one withdrawn.
    controller.abort();
    expect(await first).toEqual({ outcome: "cancelled", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "pending" });
    await s.approve(approval.id);
    expect(await second).toEqual({ outcome: "granted", approvalId: approval.id });
  });

  it("AW-18 a call is withdrawn while an identical one is still on its way to the approval: the approval stays", async () => {
    let release: () => void = () => undefined;
    let lookups = 0;
    const s = setup({}, (store) => ({
      findGrant: async (print, actor, at) => {
        lookups += 1;
        if (lookups === 2) {
          // The second call is held before it knows of any approval.
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        }
        return store.findGrant(print, actor, at);
      },
    }));
    const controller = new AbortController();
    const first = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    const approval = await s.created();
    const second = s.ask({ waitSeconds: 3600 });
    await until(() => lookups === 2, "the second call to look for a grant");
    controller.abort();
    expect(await first).toEqual({ outcome: "cancelled", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "pending" });
    release();
    await until(() => s.waits.length === 2, "the second call to wait");
    await s.approve(approval.id);
    expect(await second).toEqual({ outcome: "granted", approvalId: approval.id });
    expect(s.requested).toHaveLength(1);
  });

  it("AW-18 the last call that waits for an approval of this gate is withdrawn: it is cancelled", async () => {
    const s = setup();
    const controllers = [new AbortController(), new AbortController()] as const;
    const first = s.ask({ waitSeconds: 3600 }, { signal: controllers[0].signal });
    const approval = await s.created();
    const second = s.ask({ waitSeconds: 3600 }, { signal: controllers[1].signal });
    await until(() => s.waits.length === 2, "the second call to wait");
    controllers[1].abort();
    expect(await second).toEqual({ outcome: "cancelled", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "pending" });
    controllers[0].abort();
    expect(await first).toEqual({ outcome: "cancelled", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "cancelled" });
  });

  it("a call that repeats one whose wait is over is withdrawn: the approval this gate asked for is cancelled", async () => {
    const s = setup();
    const earlier = await s.ask({ waitSeconds: 0 });
    const controller = new AbortController();
    const asking = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    await until(() => s.waits.length === 1, "the repeated call to wait");
    controller.abort();
    expect(await asking).toEqual({ outcome: "cancelled", approvalId: earlier.approvalId });
    expect(await s.store.getApproval(earlier.approvalId ?? "")).toMatchObject({
      status: "cancelled",
    });
  });

  it("a withdrawn call leaves an approval somebody else asked for as it is", async () => {
    const s = setup();
    // Asked for by another gateway that runs for the same actor.
    const theirs = await s.store.createApproval({
      id: "00000000-0000-4000-8000-00000000aaaa",
      createdAt: s.now(),
      ttlSeconds: 900,
      actor: "alice",
      upstream: "files",
      tool: "write_file",
      fingerprint: fingerprint({
        upstream: "files",
        tool: "write_file",
        arguments: { path: "/tmp/report.txt", password: "hunter2" },
      }),
      argsRedacted: {},
      ruleId: "reviewed",
      policyHash: POLICY_HASH,
    });
    const controller = new AbortController();
    const asking = s.ask({ waitSeconds: 3600 }, { signal: controller.signal });
    await until(() => s.waits.length === 1, "the call to wait");
    controller.abort();
    expect(await asking).toEqual({ outcome: "cancelled", approvalId: theirs.id });
    expect(s.requested).toEqual([]);
    expect(await s.store.getApproval(theirs.id)).toMatchObject({ status: "pending" });
  });

  it("an approval whose request could not be put on record is cancelled, whoever else found it", async () => {
    let release: (recorded: boolean) => void = () => undefined;
    const s = setup({}, () => ({ waitForChange: () => new Promise(() => undefined) }));
    const first = s.ask(
      {},
      {
        onRequested: () =>
          new Promise<boolean>((resolve) => {
            release = resolve;
          }),
      },
    );
    const approval = await s.created();
    const second = s.ask();
    await until(
      () => s.store.listApprovals({}).then(() => true),
      "the second call to have looked the approval up",
    );
    release(false);
    expect(await first).toEqual({ outcome: "unavailable", approvalId: approval.id });
    expect(await s.store.getApproval(approval.id)).toMatchObject({ status: "cancelled" });
    void second;
  });

  it(`remembers the last ${String(MAX_REMEMBERED_APPROVALS)} approvals it asked for: an older one is no longer cancelled`, async () => {
    const most = MAX_REMEMBERED_APPROVALS + 1;
    const s = setup({ maxPending: most });
    const ids: (string | undefined)[] = [];
    for (let n = 0; n < most; n += 1) {
      ids.push((await s.ask({ waitSeconds: 0, arguments: { n } })).approvalId);
    }
    for (const [n, status] of [
      [0, "pending"],
      [1, "cancelled"],
    ] as const) {
      const controller = new AbortController();
      const waited = s.waits.length;
      const asking = s.ask({ waitSeconds: 3600, arguments: { n } }, { signal: controller.signal });
      await until(() => s.waits.length > waited, "the repeated call to wait");
      controller.abort();
      expect(await asking).toEqual({ outcome: "cancelled", approvalId: ids[n] });
      expect(await s.store.getApproval(ids[n] ?? "")).toMatchObject({ status });
    }
  });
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

  it.each(["findGrant", "openApproval"] as const)(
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
      findGrant: () => {
        throw new Error("broken");
      },
    }));
    expect(await s.ask()).toEqual({ outcome: "unavailable", approvalId: undefined });
  });
});

describe("createApprovalGate, telling approvers", () => {
  function told(options: Partial<ApprovalGateOptions> = {}): { s: Setup; created: Approval[] } {
    const created: Approval[] = [];
    const s = setup({
      onCreated: (approval) => {
        created.push(approval);
      },
      ...options,
    });
    return { s, created };
  }

  it("AW-29 tells about an approval it created, once, after the request was put on record", async () => {
    const order: string[] = [];
    const created: Approval[] = [];
    const s = setup({
      onCreated: (approval) => {
        order.push("created");
        created.push(approval);
      },
    });
    const answer = await s.ask(
      { waitSeconds: 0 },
      {
        onRequested: async () => {
          order.push("requested");
          await Promise.resolve();
          order.push("recorded");
          return true;
        },
      },
    );
    expect(answer.outcome).toBe("pending");
    expect(order).toEqual(["requested", "recorded", "created"]);
    expect(created).toHaveLength(1);
    expect(created[0]).toBe(s.requested[0]);
    // What it is told about is the approval as it is kept: the arguments are the redacted ones.
    expect(created[0]).toMatchObject({
      id: answer.approvalId,
      status: "pending",
      tool: "write_file",
      argsRedacted: { path: "/tmp/report.txt", password: "[REDACTED]" },
    });
  });

  it("AW-29 tells before anything waits for the decision", async () => {
    const { s, created } = told();
    const asking = s.ask();
    const approval = await s.created();
    await until(() => s.waits.length === 1, "the wait to start");
    expect(created).toEqual([approval]);
    await s.approve(approval.id);
    expect((await asking).outcome).toBe("granted");
    expect(created).toHaveLength(1);
  });

  it("AW-30 goes on whatever telling does: one that throws changes nothing", async () => {
    const s = setup({
      onCreated: () => {
        throw new Error("the webhook is gone");
      },
    });
    const asking = s.ask();
    const approval = await s.created();
    await until(() => s.waits.length === 1, "the wait to start");
    await s.approve(approval.id);
    expect(await asking).toEqual({ outcome: "granted", approvalId: approval.id });
  });

  it("AW-30 does not wait for what telling starts", async () => {
    let started = 0;
    const s = setup({
      onCreated: () => {
        started += 1;
        // Never settles: a gate that waited for it would never answer.
        return new Promise(() => undefined) as unknown as undefined;
      },
    });
    expect((await s.ask({ waitSeconds: 0 })).outcome).toBe("pending");
    expect(started).toBe(1);
  });

  it("AW-31 does not tell about an approval that was pending already", async () => {
    const { s, created } = told();
    const first = await s.ask({ waitSeconds: 0 });
    const second = await s.ask({ waitSeconds: 0 });
    expect(second).toEqual(first);
    expect(created.map((approval) => approval.id)).toEqual([first.approvalId]);
  });

  it("AW-31 two identical calls at once are told about once", async () => {
    const { s, created } = told();
    const answers = await Promise.all([s.ask({ waitSeconds: 0 }), s.ask({ waitSeconds: 0 })]);
    expect(answers[0]).toEqual(answers[1]);
    expect(created).toHaveLength(1);
  });

  it("AW-31 does not tell about a grant that is used", async () => {
    const { s, created } = told();
    const first = await s.ask({ waitSeconds: 0 });
    await s.approve(first.approvalId ?? "");
    expect(await s.ask({ waitSeconds: 0 })).toEqual({
      outcome: "granted",
      approvalId: first.approvalId,
    });
    expect(created).toHaveLength(1);
  });

  it("tells again about the approval a call has to ask for a second time", async () => {
    const { s, created } = told();
    const first = await s.ask({ waitSeconds: 0 });
    await s.approve(first.approvalId ?? "");
    expect((await s.ask({ waitSeconds: 0 })).outcome).toBe("granted");
    const third = await s.ask({ waitSeconds: 0 });
    expect(third.outcome).toBe("pending");
    expect(created.map((approval) => approval.id)).toEqual([first.approvalId, third.approvalId]);
  });

  it.each([
    ["says no", () => Promise.resolve(false)],
    ["rejects", () => Promise.reject(new Error("the trail is gone"))],
  ])(
    "does not tell about an approval whose request could not be put on record (%s)",
    async (_name, onRequested) => {
      const { s, created } = told();
      expect((await s.ask({}, { onRequested })).outcome).toBe("unavailable");
      expect(created).toEqual([]);
    },
  );

  it("does not tell when the actor is at its limit or the call is already withdrawn", async () => {
    const { s, created } = told({ maxPending: 1 });
    await s.ask({ waitSeconds: 0 });
    expect((await s.ask({ arguments: { other: true }, waitSeconds: 0 })).outcome).toBe("limit");
    const controller = new AbortController();
    controller.abort();
    expect(
      (await s.ask({ arguments: { third: true } }, { signal: controller.signal })).outcome,
    ).toBe("cancelled");
    expect(created).toHaveLength(1);
  });
});
