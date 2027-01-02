import { describe, expect, it } from "vitest";

import {
  APPROVAL_STATUSES,
  canTransition,
  grantExpiresAt,
  isFinalStatus,
  MAX_ALLOWED_APPROVERS,
  MAX_DECISION_NOTE_LENGTH,
  pendingExpiresAt,
  statusAt,
  transition,
} from "../../../src/approval/index.js";
import type {
  ApprovalEvent,
  ApprovalState,
  ApprovalStatus,
  TransitionResult,
} from "../../../src/approval/index.js";

const CREATED = Date.UTC(2026, 11, 28, 12, 0, 0);
const TTL_SECONDS = 900;
const GRANT_TTL_SECONDS = 300;
const INSTANCE = "00000000-0000-4000-8000-000000000001";
const FINAL: readonly ApprovalStatus[] = ["denied", "expired", "cancelled", "consumed"];

/** A time, in seconds after the approval was created. */
function at(seconds: number): Date {
  return new Date(CREATED + seconds * 1_000);
}

/** A record as a store keeps it: what the state machine reads, and more. */
interface Row extends ApprovalState {
  readonly id: string;
  readonly tool: string;
}

function pending(overrides: Partial<Row> = {}): Row {
  return {
    id: "00000000-0000-4000-8000-0000000000aa",
    tool: "query",
    status: "pending",
    actor: "alice",
    expiresAt: at(TTL_SECONDS),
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

function approve(
  overrides: Partial<Extract<ApprovalEvent, { type: "approve" }>> = {},
): ApprovalEvent {
  return {
    type: "approve",
    at: at(60),
    approver: "bob",
    grantTtlSeconds: GRANT_TTL_SECONDS,
    forbidSelfApproval: true,
    ...overrides,
  };
}

function deny(overrides: Partial<Extract<ApprovalEvent, { type: "deny" }>> = {}): ApprovalEvent {
  return { type: "deny", at: at(60), approver: "bob", ...overrides };
}

function accepted<A extends ApprovalState>(result: TransitionResult<A>): A {
  if (!result.ok) {
    throw new Error(`refused: ${result.reason}`);
  }
  return result.approval;
}

/** An approval in each status, reached the way a real one gets there. */
function inStatus(status: ApprovalStatus): Row {
  const approved = accepted(transition(pending(), approve()));
  switch (status) {
    case "pending":
      return pending();
    case "approved":
      return approved;
    case "denied":
      return accepted(transition(pending(), deny()));
    case "cancelled":
      return accepted(transition(pending(), { type: "cancel", at: at(60) }));
    case "expired":
      return accepted(transition(pending(), { type: "expire", at: at(TTL_SECONDS) }));
    case "consumed":
      return accepted(transition(approved, { type: "consume", at: at(90), instance: INSTANCE }));
  }
}

/** Every kind of step, at a time when a pending or approved approval is still alive. */
function everyEvent(time: Date): readonly ApprovalEvent[] {
  return [
    approve({ at: time }),
    deny({ at: time }),
    { type: "cancel", at: time },
    { type: "expire", at: time },
    { type: "consume", at: time, instance: INSTANCE },
  ];
}

describe("the transitions of an approval", () => {
  it("AS-01 a pending approval can be approved, which records who, when, the note and the end of the grant", () => {
    const before = pending();
    const result = transition(before, approve({ note: "ok for this once" }));

    expect(result).toEqual({
      ok: true,
      approval: {
        ...before,
        status: "approved",
        decidedBy: "bob",
        decidedAt: at(60),
        decisionNote: "ok for this once",
        grantExpiresAt: at(60 + GRANT_TTL_SECONDS),
      },
    });
  });

  it("AS-02 a pending approval can be denied, which records who, when and the note, and grants nothing", () => {
    const before = pending();
    const result = transition(before, deny({ note: "not on a Friday" }));

    expect(result).toEqual({
      ok: true,
      approval: {
        ...before,
        status: "denied",
        decidedBy: "bob",
        decidedAt: at(60),
        decisionNote: "not on a Friday",
        grantExpiresAt: null,
      },
    });
  });

  it("AS-03 a pending approval expires from its expiry on, and not a millisecond before", () => {
    const before = pending();

    expect(transition(before, { type: "expire", at: new Date(CREATED + 899_999) })).toEqual({
      ok: false,
      reason: "not_due",
      status: "pending",
    });
    expect(transition(before, { type: "expire", at: at(TTL_SECONDS) })).toEqual({
      ok: true,
      approval: { ...before, status: "expired" },
    });
    expect(transition(before, { type: "expire", at: at(TTL_SECONDS + 3_600) })).toEqual({
      ok: true,
      approval: { ...before, status: "expired" },
    });
  });

  it("AS-04 a pending approval can be cancelled", () => {
    const before = pending();

    expect(transition(before, { type: "cancel", at: at(60) })).toEqual({
      ok: true,
      approval: { ...before, status: "cancelled" },
    });
  });

  it("AS-05 an approved approval can be consumed, which records when and by which gateway instance", () => {
    const approved = inStatus("approved");
    const result = transition(approved, { type: "consume", at: at(90), instance: INSTANCE });

    expect(result).toEqual({
      ok: true,
      approval: {
        ...approved,
        status: "consumed",
        consumedAt: at(90),
        consumedByInstance: INSTANCE,
      },
    });
  });

  it("AS-06 an approved approval expires when its grant runs out, and not a millisecond before", () => {
    const approved = inStatus("approved");
    const end = 60 + GRANT_TTL_SECONDS;

    expect(
      transition(approved, { type: "expire", at: new Date(CREATED + end * 1_000 - 1) }),
    ).toEqual({ ok: false, reason: "not_due", status: "approved" });
    expect(transition(approved, { type: "expire", at: at(end) })).toEqual({
      ok: true,
      approval: { ...approved, status: "expired" },
    });
  });

  it("an approved approval does not expire with the pending approval it came from", () => {
    // Approved one second before the pending approval would have expired.
    const approved = accepted(transition(pending(), approve({ at: at(TTL_SECONDS - 1) })));

    expect(statusAt(approved, at(TTL_SECONDS + 60))).toBe("approved");
    expect(transition(approved, { type: "expire", at: at(TTL_SECONDS + 60) })).toEqual({
      ok: false,
      reason: "not_due",
      status: "approved",
    });
    expect(
      transition(approved, { type: "consume", at: at(TTL_SECONDS + 60), instance: INSTANCE }).ok,
    ).toBe(true);
  });

  it("AS-07 every step from every final status is refused, and says which status it found", () => {
    for (const status of FINAL) {
      const before = inStatus(status);
      for (const time of [at(61), at(TTL_SECONDS + GRANT_TTL_SECONDS + 3_600)]) {
        for (const event of everyEvent(time)) {
          expect(transition(before, event), `${status}, ${event.type}`).toEqual({
            ok: false,
            reason: "wrong_status",
            status,
          });
        }
      }
    }
  });

  it("AS-07 the diagram has exactly six arrows, and none leaves a final status", () => {
    const arrows = APPROVAL_STATUSES.flatMap((from) =>
      APPROVAL_STATUSES.filter((to) => canTransition(from, to)).map((to) => `${from} -> ${to}`),
    );

    expect(arrows).toEqual([
      "pending -> approved",
      "pending -> denied",
      "pending -> expired",
      "pending -> cancelled",
      "approved -> expired",
      "approved -> consumed",
    ]);
    expect(APPROVAL_STATUSES.filter(isFinalStatus)).toEqual(FINAL);
  });

  it("treats a status that does not exist as final, with no arrow from it or to it", () => {
    for (const unknown of ["", "Pending", "__proto__", "constructor", "toString"]) {
      const status = unknown as ApprovalStatus;
      expect(isFinalStatus(status), unknown).toBe(true);
      for (const known of APPROVAL_STATUSES) {
        expect(canTransition(status, known), unknown).toBe(false);
        expect(canTransition(known, status), unknown).toBe(false);
      }
    }
  });

  it("AS-08 a pending approval cannot be consumed", () => {
    expect(transition(pending(), { type: "consume", at: at(60), instance: INSTANCE })).toEqual({
      ok: false,
      reason: "wrong_status",
      status: "pending",
    });
  });

  it("AS-09 an approved approval cannot be denied, approved again or cancelled", () => {
    const approved = inStatus("approved");

    for (const event of [
      deny({ at: at(61) }),
      approve({ at: at(61) }),
      { type: "cancel", at: at(61) },
    ] as const) {
      expect(transition(approved, event), event.type).toEqual({
        ok: false,
        reason: "wrong_status",
        status: "approved",
      });
    }
  });

  it("AS-10 a pending approval past its expiry cannot be approved, denied or cancelled, even though nobody recorded the expiry", () => {
    const before = pending();

    for (const time of [at(TTL_SECONDS), at(TTL_SECONDS + 1)]) {
      for (const event of [
        approve({ at: time }),
        deny({ at: time }),
        { type: "cancel", at: time },
      ] as const) {
        expect(transition(before, event), event.type).toEqual({
          ok: false,
          reason: "wrong_status",
          status: "expired",
        });
      }
    }
    // One millisecond earlier it still can.
    expect(transition(before, approve({ at: new Date(CREATED + 899_999) })).ok).toBe(true);
  });

  it("an approved approval cannot be consumed once its grant has run out, even though nobody recorded the expiry", () => {
    const approved = inStatus("approved");
    const end = CREATED + (60 + GRANT_TTL_SECONDS) * 1_000;

    expect(
      transition(approved, { type: "consume", at: new Date(end), instance: INSTANCE }),
    ).toEqual({
      ok: false,
      reason: "wrong_status",
      status: "expired",
    });
    expect(
      transition(approved, { type: "consume", at: new Date(end - 1), instance: INSTANCE }).ok,
    ).toBe(true);
  });

  it("gives a frozen copy that keeps what the record carries beyond the state, and leaves the record and the event as they were", () => {
    const before = Object.freeze(pending({ allowedApprovers: Object.freeze(["bob"]) }));
    const time = at(60);
    const event = Object.freeze(approve({ at: time }));
    const snapshot = structuredClone(before);

    const result = transition(before, event);
    const after = accepted(result);

    expect(Object.isFrozen(result)).toBe(true);
    expect(Object.isFrozen(after)).toBe(true);
    expect(after).not.toBe(before);
    expect(after.id).toBe(before.id);
    expect(after.tool).toBe("query");
    expect(before).toEqual(snapshot);
    // The time recorded is a copy: changing the caller's date later changes nothing.
    time.setTime(0);
    expect(after.decidedAt).toEqual(at(60));
    expect(after.grantExpiresAt).toEqual(at(60 + GRANT_TTL_SECONDS));
  });

  it("gives a frozen refusal", () => {
    expect(Object.isFrozen(transition(inStatus("denied"), approve()))).toBe(true);
  });
});

describe("the times an approval ends at", () => {
  it("AS-11 the grant ends the grant's duration after the decision", () => {
    expect(grantExpiresAt(at(60), GRANT_TTL_SECONDS)).toEqual(at(360));
    expect(grantExpiresAt(at(0), 1)).toEqual(at(1));
    expect(
      accepted(transition(pending(), approve({ at: at(7), grantTtlSeconds: 11 }))).grantExpiresAt,
    ).toEqual(at(18));
  });

  it("AS-12 a pending approval expires its time to live after it was created", () => {
    expect(pendingExpiresAt(at(0), TTL_SECONDS)).toEqual(at(900));
    expect(pendingExpiresAt(at(0), 1)).toEqual(at(1));
    expect(pendingExpiresAt(at(0), 86_400 * 365)).toEqual(at(86_400 * 365));
  });

  it("gives no time for a duration that is not a whole number of at least one second", () => {
    for (const seconds of [
      0,
      -1,
      0.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      2 ** 53,
      "60" as unknown as number,
    ]) {
      expect(pendingExpiresAt(at(0), seconds), String(seconds)).toBeNull();
      expect(grantExpiresAt(at(0), seconds), String(seconds)).toBeNull();
    }
  });

  it("gives no time for a start that is not a time in the years 1 to 9999", () => {
    const starts = [
      new Date(Number.NaN),
      new Date("0000-12-31T23:59:59.999Z"),
      new Date(Date.UTC(9999, 11, 31, 23, 59, 59, 999) + 1),
      CREATED as unknown as Date,
      "2026-12-28T12:00:00.000Z" as unknown as Date,
      null as unknown as Date,
    ];
    for (const start of starts) {
      expect(pendingExpiresAt(start, 60), String(start)).toBeNull();
    }
    expect(pendingExpiresAt(new Date("0001-01-01T00:00:00.000Z"), 1)).toEqual(
      new Date("0001-01-01T00:00:01.000Z"),
    );
  });

  it("gives no time past the year 9999, however large the duration", () => {
    const lastSecond = new Date("9999-12-31T23:59:58.999Z");

    expect(pendingExpiresAt(lastSecond, 1)).toEqual(new Date("9999-12-31T23:59:59.999Z"));
    expect(pendingExpiresAt(lastSecond, 2)).toBeNull();
    expect(pendingExpiresAt(at(0), Number.MAX_SAFE_INTEGER)).toBeNull();
    expect(transition(pending(), approve({ grantTtlSeconds: Number.MAX_SAFE_INTEGER }))).toEqual({
      ok: false,
      reason: "invalid_input",
      status: "pending",
    });
  });
});

describe("the status of an approval at a given time", () => {
  it("is expired from the expiry of a pending approval on, whatever is stored", () => {
    expect(statusAt(pending(), at(0))).toBe("pending");
    expect(statusAt(pending(), new Date(CREATED + 899_999))).toBe("pending");
    expect(statusAt(pending(), at(TTL_SECONDS))).toBe("expired");
  });

  it("is expired from the end of the grant of an approved approval on", () => {
    const approved = inStatus("approved");

    expect(statusAt(approved, new Date(CREATED + 359_999))).toBe("approved");
    expect(statusAt(approved, at(360))).toBe("expired");
  });

  it("takes the first and the last millisecond of the years 1 to 9999 as times", () => {
    expect(statusAt(pending(), new Date("0001-01-01T00:00:00.000Z"))).toBe("pending");
    expect(statusAt(pending(), new Date("9999-12-31T23:59:59.999Z"))).toBe("expired");
    expect(statusAt(pending(), new Date("0000-12-31T23:59:59.999Z"))).toBeNull();
    expect(statusAt(pending(), new Date(Date.UTC(9999, 11, 31, 23, 59, 59, 999) + 1))).toBeNull();
  });

  it("is the stored status of a final approval at any time", () => {
    for (const status of FINAL) {
      expect(statusAt(inStatus(status), at(0))).toBe(status);
      expect(statusAt(inStatus(status), at(10 * TTL_SECONDS))).toBe(status);
    }
  });

  it("is unknown for an approval or a time that cannot be read, and never throws", () => {
    const throwing = Object.defineProperty(pending(), "status", {
      get: () => {
        throw new Error("no");
      },
    });

    expect(statusAt(pending(), new Date(Number.NaN))).toBeNull();
    expect(statusAt(pending({ status: "open" as ApprovalStatus }), at(0))).toBeNull();
    expect(statusAt(pending({ status: "approved" }), at(0))).toBeNull();
    expect(statusAt(throwing, at(0))).toBeNull();
    expect(statusAt(null as unknown as ApprovalState, at(0))).toBeNull();
  });
});

describe("who may decide", () => {
  it("AS-13 the approver named like the actor cannot approve when that is forbidden", () => {
    expect(transition(pending({ actor: "bob" }), approve({ forbidSelfApproval: true }))).toEqual({
      ok: false,
      reason: "self_approval",
      status: "pending",
    });
  });

  it("AS-14 the approver named like the actor can approve when that is not forbidden", () => {
    const approved = accepted(
      transition(pending({ actor: "bob" }), approve({ forbidSelfApproval: false })),
    );

    expect(approved.status).toBe("approved");
    expect(approved.decidedBy).toBe("bob");
  });

  it("AS-15 the approver named like the actor can deny, whether approving is forbidden or not", () => {
    const denied = accepted(transition(pending({ actor: "bob" }), deny()));

    expect(denied.status).toBe("denied");
    expect(denied.decidedBy).toBe("bob");
  });

  it("AS-16 an approver the approval does not list can neither approve nor deny", () => {
    const before = pending({ allowedApprovers: ["maria", "joao"] });

    for (const event of [approve(), deny()]) {
      expect(transition(before, event), event.type).toEqual({
        ok: false,
        reason: "approver_not_allowed",
        status: "pending",
      });
    }
    expect(transition(before, approve({ approver: "joao" })).ok).toBe(true);
    expect(transition(before, deny({ approver: "maria" })).ok).toBe(true);
  });

  it("an approval that lists nobody is decided by nobody", () => {
    const before = pending({ allowedApprovers: [] });

    expect(transition(before, approve())).toEqual({
      ok: false,
      reason: "approver_not_allowed",
      status: "pending",
    });
    expect(transition(before, deny())).toEqual({
      ok: false,
      reason: "approver_not_allowed",
      status: "pending",
    });
  });

  it("a listed approver named like the actor still cannot approve, and can deny", () => {
    const before = pending({ actor: "bob", allowedApprovers: ["bob"] });

    expect(transition(before, approve())).toEqual({
      ok: false,
      reason: "self_approval",
      status: "pending",
    });
    expect(transition(before, deny()).ok).toBe(true);
  });

  it("an actor the approval does not list cannot deny its own call", () => {
    expect(transition(pending({ actor: "bob", allowedApprovers: ["maria"] }), deny())).toEqual({
      ok: false,
      reason: "approver_not_allowed",
      status: "pending",
    });
  });

  it("AS-17 an approval that lists no approvers is decided by any approver", () => {
    for (const approver of ["bob", "maria", "x", "a-1", "0".repeat(64)]) {
      expect(transition(pending(), approve({ approver })).ok, approver).toBe(true);
      expect(transition(pending(), deny({ approver })).ok, approver).toBe(true);
    }
  });

  it("AS-18 names are compared exactly: an actor whose name only resembles the approver's is someone else", () => {
    // None of these is the approver "bob" character for character.
    const lookAlikes = [
      "Bob",
      "BOB",
      " bob",
      "bob ",
      "bob\u200b",
      "b\u043eb",
      "\uff42\uff4f\uff42",
      "bob\0",
      "",
    ];
    for (const actor of lookAlikes) {
      const result = transition(pending({ actor }), approve({ forbidSelfApproval: true }));
      expect(result.ok, JSON.stringify(actor)).toBe(true);
    }
  });

  it("AS-18 names are compared exactly: a listed name that only resembles the approver's does not let it decide", () => {
    const before = pending({ allowedApprovers: ["Bob", "bob ", " bob", "b\u043eb", "bo", "bobb"] });

    expect(transition(before, approve())).toEqual({
      ok: false,
      reason: "approver_not_allowed",
      status: "pending",
    });
    expect(transition(pending({ allowedApprovers: ["Bob", "bob"] }), approve()).ok).toBe(true);
  });

  it("tells an approver who may not decide so, whatever the status of the approval", () => {
    for (const status of APPROVAL_STATUSES) {
      const before = { ...inStatus(status), allowedApprovers: ["maria"] };

      expect(transition(before, approve({ at: at(61) })).ok ? null : "refused").toBe("refused");
      expect(transition(before, approve({ at: at(61) }))).toMatchObject({
        reason: "approver_not_allowed",
        status,
      });
      expect(transition(before, deny({ at: at(61) }))).toMatchObject({
        reason: "approver_not_allowed",
        status,
      });
    }
    for (const status of APPROVAL_STATUSES) {
      const before = { ...inStatus(status), actor: "bob" };

      expect(transition(before, approve({ at: at(61) })), status).toMatchObject({
        ok: false,
        reason: "self_approval",
        status,
      });
    }
  });
});

describe("a step that cannot be read", () => {
  const junkTimes = [
    new Date(Number.NaN),
    new Date("0000-12-31T23:59:59.999Z"),
    new Date(8.64e15),
    CREATED as unknown as Date,
    undefined as unknown as Date,
  ];

  it("is refused for a time that is not a time in the years 1 to 9999, whatever the step", () => {
    for (const time of junkTimes) {
      for (const event of everyEvent(time)) {
        expect(transition(pending(), event), event.type).toEqual({
          ok: false,
          reason: "invalid_input",
          status: null,
        });
      }
    }
  });

  it("is refused for a kind of step that does not exist", () => {
    for (const type of ["", "Approve", "reopen", "__proto__", "toString"]) {
      const event = { ...approve(), type } as unknown as ApprovalEvent;
      expect(transition(pending(), event), type).toEqual({
        ok: false,
        reason: "invalid_input",
        status: null,
      });
    }
  });

  it("is refused for an approver's name that no approver can have", () => {
    const names = [
      "",
      "Bob",
      "bob smith",
      "bob\n",
      "b".repeat(65),
      "bob_1",
      "b\u043eb",
      7,
      null,
      undefined,
      ["bob"],
    ];
    for (const name of names) {
      const approver = name as string;
      // Listed and all: a name like that is not looked up anywhere.
      const before = pending({ allowedApprovers: typeof name === "string" ? [name] : null });
      for (const event of [approve({ approver }), deny({ approver })]) {
        expect(transition(before, event), JSON.stringify(name)).toEqual({
          ok: false,
          reason: "invalid_input",
          status: "pending",
        });
      }
    }
  });

  it("is refused for a note longer than the limit or that is not text, and takes one at the limit", () => {
    const longest = "n".repeat(MAX_DECISION_NOTE_LENGTH);

    expect(MAX_DECISION_NOTE_LENGTH).toBe(1_000);
    expect(accepted(transition(pending(), approve({ note: longest }))).decisionNote).toBe(longest);
    expect(accepted(transition(pending(), deny({ note: longest }))).decisionNote).toBe(longest);
    for (const note of [`${longest}n`, 7, {}, ["n"], true]) {
      for (const event of [approve({ note: note as string }), deny({ note: note as string })]) {
        expect(transition(pending(), event), event.type).toEqual({
          ok: false,
          reason: "invalid_input",
          status: "pending",
        });
      }
    }
  });

  it("records no note as null, whether it was left out, undefined or null", () => {
    expect(accepted(transition(pending(), approve())).decisionNote).toBeNull();
    expect(accepted(transition(pending(), approve({ note: undefined }))).decisionNote).toBeNull();
    expect(accepted(transition(pending(), deny({ note: null }))).decisionNote).toBeNull();
    expect(accepted(transition(pending(), deny({ note: "" }))).decisionNote).toBe("");
  });

  it("is refused for a grant duration that is not a whole number of at least one second", () => {
    for (const grantTtlSeconds of [
      0,
      -300,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      "300" as unknown as number,
    ]) {
      expect(transition(pending(), approve({ grantTtlSeconds })), String(grantTtlSeconds)).toEqual({
        ok: false,
        reason: "invalid_input",
        status: "pending",
      });
    }
  });

  it("is refused when it does not say, as a boolean, whether approving one's own call is forbidden", () => {
    for (const value of [undefined, null, 0, 1, "", "false", "true"]) {
      const event = approve({ forbidSelfApproval: value as unknown as boolean });
      // Refused for the actor and for anyone else: nothing is read into a value like that.
      for (const actor of ["bob", "alice"]) {
        expect(transition(pending({ actor }), event), String(value)).toEqual({
          ok: false,
          reason: "invalid_input",
          status: "pending",
        });
      }
    }
  });

  it("is refused for a gateway instance that is not a lower-case UUID", () => {
    const approved = inStatus("approved");
    const instances = [
      "",
      "gateway-1",
      "ABCDEF00-0000-4000-8000-000000000001",
      `${INSTANCE}\n`,
      `{${INSTANCE}}`,
      `x${INSTANCE}`,
      `${INSTANCE}x`,
      [INSTANCE],
      7,
      null,
      undefined,
    ];
    for (const instance of instances) {
      const event = { type: "consume", at: at(90), instance: instance as string } as const;
      expect(transition(approved, event), JSON.stringify(instance)).toEqual({
        ok: false,
        reason: "invalid_input",
        status: "approved",
      });
    }
  });

  it("is refused, and nothing is thrown, when the step is not data at all", () => {
    for (const event of [null, undefined, 7, "approve"]) {
      expect(transition(pending(), event as unknown as ApprovalEvent)).toMatchObject({ ok: false });
    }
    const throwing = Object.defineProperty({ ...approve() }, "approver", {
      get: () => {
        throw new Error("no");
      },
    });
    expect(transition(pending(), throwing)).toEqual({
      ok: false,
      reason: "invalid_state",
      status: null,
    });
  });
});

describe("an approval that cannot be read", () => {
  const broken: readonly (readonly [string, Partial<Row>])[] = [
    ["a status that does not exist", { status: "open" as ApprovalStatus }],
    ["a status in other letters", { status: "Pending" as ApprovalStatus }],
    ["a status named like an inherited property", { status: "constructor" as ApprovalStatus }],
    ["no status", { status: undefined as unknown as ApprovalStatus }],
    ["a status inside a list", { status: ["pending"] as unknown as ApprovalStatus }],
    ["an actor that is not text", { actor: null as unknown as string }],
    ["an expiry that is not a time", { expiresAt: new Date(Number.NaN) }],
    ["an expiry that is text", { expiresAt: "2026-12-28T12:15:00.000Z" as unknown as Date }],
    ["no expiry", { expiresAt: null as unknown as Date }],
    ["approvers left undefined", { allowedApprovers: undefined as unknown as null }],
    ["approvers as one name", { allowedApprovers: "bob" as unknown as string[] }],
    ["an approver that is not text", { allowedApprovers: ["bob", 7 as unknown as string] }],
    ["approved without the end of its grant", { status: "approved" }],
    [
      "approved with an end that is not a time",
      { status: "approved", grantExpiresAt: new Date(Number.NaN) },
    ],
  ];

  it("is left alone: every step is refused, the valid ones included", () => {
    for (const [name, overrides] of broken) {
      for (const event of everyEvent(at(60))) {
        expect(transition(pending(overrides), event), `${name}, ${event.type}`).toEqual({
          ok: false,
          reason: "invalid_state",
          status: null,
        });
      }
    }
  });

  it("is left alone when it lists more approvers than the limit, and read when it lists as many", () => {
    const names = Array.from(
      { length: MAX_ALLOWED_APPROVERS + 1 },
      (_, n) => `approver-${String(n)}`,
    );
    const last = `approver-${String(MAX_ALLOWED_APPROVERS - 1)}`;

    expect(MAX_ALLOWED_APPROVERS).toBe(1_000);
    expect(
      transition(pending({ allowedApprovers: names }), approve({ approver: "approver-0" })),
    ).toEqual({
      ok: false,
      reason: "invalid_state",
      status: null,
    });
    expect(statusAt(pending({ allowedApprovers: names }), at(0))).toBeNull();
    expect(
      transition(pending({ allowedApprovers: names.slice(0, -1) }), approve({ approver: last })).ok,
    ).toBe(true);
  });

  it("is refused, and nothing is thrown, when it is not data at all", () => {
    const throwing = Object.defineProperty(pending(), "actor", {
      get: () => {
        throw new Error("no");
      },
    });

    for (const approval of [null, undefined, 7, "pending", throwing]) {
      expect(transition(approval as unknown as ApprovalState, approve())).toEqual({
        ok: false,
        reason: "invalid_state",
        status: null,
      });
    }
  });

  it("does not need the fields a final approval no longer uses", () => {
    // A denied approval has no grant, and what it had as expiry no longer matters as long as it is a time.
    const denied = { ...inStatus("denied"), grantExpiresAt: null };

    expect(statusAt(denied, at(0))).toBe("denied");
    expect(transition(denied, approve({ at: at(61) }))).toEqual({
      ok: false,
      reason: "wrong_status",
      status: "denied",
    });
  });
});
