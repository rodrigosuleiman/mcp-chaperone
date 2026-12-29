import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { transition } from "../../../src/approval/index.js";
import {
  checkMaxWaiters,
  copyApproval,
  createWaiters,
  decisionRefusal,
  MAX_WAIT_MS,
  prepareApproval,
  prepareDecision,
} from "../../../src/store/approval.js";
import {
  createMemoryStore,
  DEFAULT_MAX_APPROVAL_WAITERS,
  DEFAULT_MEMORY_APPROVALS,
  StoreError,
} from "../../../src/store/index.js";
import type { Approval, ApprovalDecision, NewApproval } from "../../../src/store/index.js";

const NOW = new Date("2026-12-27T12:00:00.000Z");
const at = (seconds: number): Date => new Date(NOW.getTime() + seconds * 1000);

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function input(n: number, extra: Partial<NewApproval> = {}): NewApproval {
  return {
    id: uuid(n),
    createdAt: NOW,
    ttlSeconds: 600,
    actor: "alice",
    upstream: "files",
    tool: "write_file",
    fingerprint: "f".repeat(64),
    argsRedacted: { path: "/tmp/x" },
    ruleId: "writes",
    policyHash: "a".repeat(64),
    ...extra,
  };
}

function pending(n: number, extra: Partial<NewApproval> = {}): Approval {
  return prepareApproval(input(n, extra)).approval;
}

const APPROVE: ApprovalDecision = {
  action: "approve",
  approver: "bob",
  grantTtlSeconds: 300,
  forbidSelfApproval: true,
};

async function problemOf(action: Promise<unknown>): Promise<string> {
  try {
    await action;
    return "resolved";
  } catch (error) {
    if (error instanceof StoreError) {
      return `${error.problem}:${String(error.field)}`;
    }
    throw error;
  }
}

describe("preparing an approval", () => {
  it("gives a pending approval that the state machine reads, with copies of what it was given", () => {
    const createdAt = new Date(NOW.getTime());
    const allowedApprovers = ["bob"];
    const argsRedacted = { b: 1, a: [1.0, "x"] };
    const { approval, argsRedactedText } = prepareApproval(
      input(1, { createdAt, allowedApprovers, argsRedacted, ttlSeconds: 1 }),
    );
    createdAt.setTime(0);
    allowedApprovers.push("mallory");
    argsRedacted.a.push("y");

    expect(approval).toMatchObject({
      status: "pending",
      createdAt: NOW,
      expiresAt: at(1),
      allowedApprovers: ["bob"],
      argsRedacted: { a: [1, "x"], b: 1 },
    });
    // The arguments are recorded in one spelling only.
    expect(argsRedactedText).toBe('{"a":[1,"x"],"b":1}');
    expect(transition(approval, { type: "cancel", at: NOW })).toMatchObject({ ok: true });
  });

  it("copies an approval field by field, down to its times and its lists", () => {
    const decided = transition(pending(1, { allowedApprovers: ["bob"] }), {
      type: "approve",
      at: at(1),
      approver: "bob",
      note: "ok",
      grantTtlSeconds: 60,
      forbidSelfApproval: true,
    });
    const consumed = transition(decided.ok ? decided.approval : pending(1), {
      type: "consume",
      at: at(2),
      instance: uuid(9),
    });
    const original = consumed.ok ? consumed.approval : pending(1);
    const copy = copyApproval(original);

    expect(copy).toEqual(original);
    expect(copy.status).toBe("consumed");
    for (const field of [
      "createdAt",
      "expiresAt",
      "decidedAt",
      "grantExpiresAt",
      "consumedAt",
      "allowedApprovers",
      "argsRedacted",
    ] as const) {
      expect(copy[field]).not.toBe(original[field]);
    }
    // A copy is not frozen, and changing it changes nothing in the original.
    copy.expiresAt.setTime(0);
    expect(original.expiresAt).toEqual(at(600));
  });
});

describe("preparing a decision", () => {
  it("gives the step of the state machine the decision is, dated with a copy of the time", () => {
    const now = at(5);
    const approve = prepareDecision({ ...APPROVE, note: "fine" }, now);
    now.setTime(0);
    expect(approve).toEqual({
      type: "approve",
      at: at(5),
      approver: "bob",
      note: "fine",
      grantTtlSeconds: 300,
      forbidSelfApproval: true,
    });
    expect(prepareDecision({ action: "deny", approver: "bob" }, at(5))).toEqual({
      type: "deny",
      at: at(5),
      approver: "bob",
      note: null,
    });
  });

  it("takes a decision at the last moment a time can be, where every approval has expired", () => {
    const last = new Date("9999-12-31T23:59:59.999Z");
    expect(prepareDecision({ action: "deny", approver: "bob" }, last).at).toEqual(last);
    // An approval then would have a grant that ends past the year 9999.
    expect(() => prepareDecision(APPROVE, last)).toThrow(StoreError);
  });

  it("gives the reasons of a refusal in the order the state machine does", () => {
    const listed = pending(1, { actor: "carol", allowedApprovers: ["carol"] });
    const steps = [
      prepareDecision(APPROVE, at(1)),
      prepareDecision({ ...APPROVE, approver: "carol" }, at(1)),
      prepareDecision({ ...APPROVE, approver: "carol" }, at(600)),
      prepareDecision({ action: "deny", approver: "carol" }, at(600)),
    ];
    expect(steps.map((step) => decisionRefusal(listed, step))).toEqual([
      { ok: false, reason: "approver_not_allowed", status: "pending" },
      { ok: false, reason: "self_approval", status: "pending" },
      { ok: false, reason: "self_approval", status: "expired" },
      { ok: false, reason: "conflict", status: "expired" },
    ]);
    for (const step of steps) {
      const machine = transition(listed, step);
      const store = decisionRefusal(listed, step);
      expect(machine.ok).toBe(false);
      expect(!machine.ok && machine.reason.replace("wrong_status", "conflict")).toBe(
        !store.ok && store.reason,
      );
    }
  });
});

describe("waiting for an approval", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const settled = pending(1);

  it("ends a wait with a copy of the approval, and leaves no timer and no listener behind", async () => {
    const waiters = createWaiters(10);
    const controller = new AbortController();
    const added = vi.spyOn(controller.signal, "addEventListener");
    const removed = vi.spyOn(controller.signal, "removeEventListener");
    const first = waiters.wait(uuid(1), 1000, controller.signal);
    const second = waiters.wait(uuid(1), 1000, controller.signal);
    const other = waiters.wait(uuid(2), 1000, controller.signal);
    expect(waiters.size).toBe(3);
    expect(waiters.has(uuid(1))).toBe(true);
    expect(waiters.ids()).toEqual([uuid(1), uuid(2)]);
    expect(vi.getTimerCount()).toBe(3);

    waiters.settle(settled);
    const [a, b] = await Promise.all([first, second]);
    expect(a).toEqual(settled);
    expect(b).toEqual(settled);
    expect(a).not.toBe(settled);
    expect(a).not.toBe(b);
    expect(waiters.size).toBe(1);
    expect(waiters.has(uuid(1))).toBe(false);
    expect(waiters.ids()).toEqual([uuid(2)]);
    expect(vi.getTimerCount()).toBe(1);

    // Settling what nobody waits for does nothing.
    waiters.settle(settled);
    waiters.giveUp(uuid(2));
    expect(await other).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
    expect(removed).toHaveBeenCalledTimes(added.mock.calls.length);
    expect(removed.mock.calls.map(([type]) => type)).toEqual(["abort", "abort", "abort"]);
  });

  it("ends a wait with null at its time limit, not a millisecond before", async () => {
    const waiters = createWaiters(10);
    let ended: unknown = "waiting";
    const waiting = waiters.wait(uuid(1), 1000, new AbortController().signal).then((result) => {
      ended = result;
    });
    await vi.advanceTimersByTimeAsync(999);
    expect(ended).toBe("waiting");
    await vi.advanceTimersByTimeAsync(1);
    await waiting;
    expect(ended).toBeNull();
    expect(waiters.size).toBe(0);

    // The longest wait a timer takes is taken as it is.
    const longest = waiters.wait(uuid(1), MAX_WAIT_MS, new AbortController().signal);
    await vi.advanceTimersByTimeAsync(MAX_WAIT_MS - 1);
    expect(waiters.size).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(await longest).toBeNull();
  });

  it("ends a wait with null when its signal aborts, and never starts one on an aborted signal", async () => {
    const waiters = createWaiters(1);
    expect(await waiters.wait(uuid(1), 1000, AbortSignal.abort())).toBeNull();
    expect(waiters.size).toBe(0);
    expect(vi.getTimerCount()).toBe(0);

    const controller = new AbortController();
    const waiting = waiters.wait(uuid(1), 1000, controller.signal);
    controller.abort();
    expect(await waiting).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
    // Ending it again, by time or by a second abort, does nothing.
    controller.abort();
    await vi.advanceTimersByTimeAsync(5000);
    expect(waiters.size).toBe(0);
  });

  it("lets only so many calls wait, whatever they wait for", async () => {
    const waiters = createWaiters(2);
    const signal = new AbortController().signal;
    const first = waiters.wait(uuid(1), 1000, signal);
    const second = waiters.wait(uuid(2), 1000, signal);
    expect(await problemOf(waiters.wait(uuid(1), 1000, signal))).toBe("busy:undefined");
    expect(await problemOf(waiters.wait(uuid(3), 1000, signal))).toBe("busy:undefined");
    expect(waiters.size).toBe(2);
    expect(vi.getTimerCount()).toBe(2);
    // An aborted signal is answered before the count is looked at.
    expect(await waiters.wait(uuid(3), 1000, AbortSignal.abort())).toBeNull();

    waiters.giveUp(uuid(1));
    expect(await first).toBeNull();
    const third = waiters.wait(uuid(3), 1000, signal);
    expect(waiters.size).toBe(2);
    await vi.advanceTimersByTimeAsync(1000);
    expect(await Promise.all([second, third])).toEqual([null, null]);

    expect(DEFAULT_MAX_APPROVAL_WAITERS).toBe(1000);
    expect(checkMaxWaiters(1)).toBe(1);
    for (const count of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => checkMaxWaiters(count)).toThrow(StoreError);
    }
  });

  it("ends the waits for the approvals it is told with an error, and only those", async () => {
    const waiters = createWaiters(10);
    const signal = new AbortController().signal;
    const failing = [
      problemOf(waiters.wait(uuid(1), 1000, signal)),
      problemOf(waiters.wait(uuid(1), 1000, signal)),
      problemOf(waiters.wait(uuid(2), 1000, signal)),
    ];
    const staying = waiters.wait(uuid(3), 1000, signal);
    waiters.fail([uuid(1), uuid(2), uuid(9)], new StoreError("corrupt"));
    expect(await Promise.all(failing)).toEqual([
      "corrupt:undefined",
      "corrupt:undefined",
      "corrupt:undefined",
    ]);
    expect(waiters.ids()).toEqual([uuid(3)]);
    waiters.settle({ ...settled, id: uuid(3) });
    expect(await staying).toMatchObject({ id: uuid(3) });
  });

  it("says when the last wait has ended, every time", async () => {
    const idle = vi.fn();
    const waiters = createWaiters(10, idle);
    const signal = new AbortController().signal;
    const first = waiters.wait(uuid(1), 1000, signal);
    const second = waiters.wait(uuid(2), 2000, signal);
    waiters.settle(settled);
    await first;
    expect(idle).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(2000);
    await second;
    expect(idle).toHaveBeenCalledTimes(1);

    const third = waiters.wait(uuid(1), 1000, signal);
    waiters.giveUp(uuid(1));
    await third;
    expect(idle).toHaveBeenCalledTimes(2);
    // A wait that never started ends nothing.
    await waiters.wait(uuid(1), 1000, AbortSignal.abort());
    expect(idle).toHaveBeenCalledTimes(2);
  });

  it("ends every wait when closed, and takes no other", async () => {
    const idle = vi.fn();
    const waiters = createWaiters(10, idle);
    const signal = new AbortController().signal;
    const waiting = [
      problemOf(waiters.wait(uuid(1), 1000, signal)),
      problemOf(waiters.wait(uuid(2), 1000, signal)),
    ];
    waiters.close();
    waiters.close();
    expect(await Promise.all(waiting)).toEqual(["closed:undefined", "closed:undefined"]);
    expect(waiters.size).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(idle).toHaveBeenCalledTimes(1);
    expect(await problemOf(waiters.wait(uuid(1), 1000, signal))).toBe("closed:undefined");
    // Closed comes first, also for a signal that is aborted.
    expect(await problemOf(waiters.wait(uuid(1), 1000, AbortSignal.abort()))).toBe(
      "closed:undefined",
    );
  });
});

describe("approvals in the memory store", () => {
  const signal = new AbortController().signal;

  it("keeps ten thousand approvals by default", () => {
    expect(DEFAULT_MEMORY_APPROVALS).toBe(10_000);
  });

  it("at its limit, forgets the oldest approval that is settled or expired to take a new one", async () => {
    const store = createMemoryStore({ maxApprovals: 3 });
    await store.createApproval(input(1));
    await store.createApproval(input(2));
    await store.createApproval(input(3));
    // Every one is pending: none can be forgotten.
    expect(await problemOf(store.createApproval(input(4)))).toBe("full:approvals");
    expect((await store.listApprovals({})).map((found) => found.id)).toEqual([
      uuid(1),
      uuid(2),
      uuid(3),
    ]);
    // An approved one is still worth a call, and is kept as well.
    await store.decideApproval(uuid(1), APPROVE, at(1));
    expect(await problemOf(store.createApproval(input(4, { createdAt: at(2) })))).toBe(
      "full:approvals",
    );

    // 2 is denied: it goes, although 1 is older.
    await store.decideApproval(uuid(2), { action: "deny", approver: "bob" }, at(1));
    await store.createApproval(input(4, { createdAt: at(2) }));
    expect((await store.listApprovals({})).map((found) => found.id)).toEqual([
      uuid(4),
      uuid(1),
      uuid(3),
    ]);
    expect(await store.getApproval(uuid(2))).toBeNull();
    // The id of a forgotten approval can be used again.
    await store.consumeGrant(uuid(1), uuid(9), at(3));
    await store.createApproval(input(2, { createdAt: at(4) }));
    expect(await store.getApproval(uuid(1))).toBeNull();

    // Expired by the time the new one is created, though nobody recorded it: 3 goes.
    expect(await problemOf(store.createApproval(input(5, { createdAt: at(599) })))).toBe(
      "full:approvals",
    );
    await store.createApproval(input(5, { createdAt: at(600) }));
    expect(await store.getApproval(uuid(3))).toBeNull();
    expect(await store.listApprovals({})).toHaveLength(3);
  });

  it("refuses a limit that is not a count", () => {
    for (const maxApprovals of [0, -1, 1.5, Number.NaN]) {
      expect(() => createMemoryStore({ maxApprovals })).toThrow(
        expect.objectContaining({ problem: "invalid_input", field: "maxApprovals" }),
      );
    }
    expect(() => createMemoryStore({ maxWaiters: 0 })).toThrow(
      expect.objectContaining({ problem: "invalid_input", field: "maxWaiters" }),
    );
  });

  it("lets only so many calls wait at once", async () => {
    const store = createMemoryStore({ maxWaiters: 1 });
    await store.createApproval(input(1));
    const waiting = store.waitForChange(uuid(1), 60_000, signal);
    expect(await problemOf(store.waitForChange(uuid(1), 60_000, signal))).toBe("busy:undefined");
    // What needs no waiting is answered all the same.
    expect(await store.waitForChange(uuid(1), 0, signal)).toBeNull();
    expect(await store.waitForChange(uuid(2), 60_000, signal)).toBeNull();
    await store.cancelApproval(uuid(1), at(1));
    expect(await waiting).toMatchObject({ status: "cancelled" });
    expect(await store.waitForChange(uuid(1), 60_000, signal)).toMatchObject({
      status: "cancelled",
    });
  });

  it("does not miss a step taken right after the wait began", async () => {
    const store = createMemoryStore();
    await store.createApproval(input(1));
    // Neither call is awaited before the other is made.
    const waiting = store.waitForChange(uuid(1), 60_000, signal);
    const cancelling = store.cancelApproval(uuid(1), at(1));
    expect(await cancelling).toBe(true);
    expect(await waiting).toMatchObject({ status: "cancelled" });

    await store.createApproval(input(2));
    const deciding = store.decideApproval(uuid(2), APPROVE, at(1));
    const late = store.waitForChange(uuid(2), 60_000, signal);
    expect(await deciding).toMatchObject({ ok: true });
    expect(await late).toMatchObject({ status: "approved" });
  });

  it("never hands out the approval it holds, and never keeps the one it was handed", async () => {
    const store = createMemoryStore();
    const created = await store.createApproval(input(1, { allowedApprovers: ["bob"] }));
    const read = await store.getApproval(uuid(1));
    const [listed] = await store.listApprovals({});
    const found = await store.findPending("f".repeat(64), "alice", at(1));
    for (const handed of [created, read, listed, found]) {
      (handed?.allowedApprovers as string[]).push("mallory");
      handed?.expiresAt.setTime(0);
    }
    expect(await store.getApproval(uuid(1))).toMatchObject({
      allowedApprovers: ["bob"],
      expiresAt: at(600),
    });

    const decided = await store.decideApproval(uuid(1), APPROVE, at(1));
    const grant = await store.findGrant("f".repeat(64), "alice", at(2));
    const waited = await store.waitForChange(uuid(1), 0, signal);
    for (const handed of [decided.ok ? decided.approval : null, grant, waited]) {
      handed?.grantExpiresAt?.setTime(0);
    }
    expect(await store.consumeGrant(uuid(1), uuid(9), at(300))).toBe(true);
  });
});
