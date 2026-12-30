import { describe, expect, it } from "vitest";

import { approvalDecisionEvent } from "../../../src/audit/index.js";
import type { Approval } from "../../../src/store/index.js";

const T0 = Date.parse("2026-12-01T00:00:00.000Z");
const EVENT_ID = "00000000-0000-4000-8000-0000000000e1";

function approval(changes: Partial<Approval> = {}): Approval {
  return {
    id: "00000000-0000-4000-8000-0000000000a1",
    createdAt: new Date(T0),
    expiresAt: new Date(T0 + 900_000),
    status: "approved",
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from t", password: "[REDACTED]" },
    argsTruncated: true,
    ruleId: "writes-need-approval",
    policyHash: "a".repeat(64),
    reason: "Data modification requires sign-off.",
    allowedApprovers: ["maria"],
    decidedBy: "maria",
    decidedAt: new Date(T0 + 60_000),
    decisionNote: "ticket 42",
    grantExpiresAt: new Date(T0 + 360_000),
    consumedAt: null,
    consumedByInstance: null,
    ...changes,
  };
}

describe("approvalDecisionEvent", () => {
  it("says who approved what, with the note, as the approval records it", () => {
    expect(
      approvalDecisionEvent({
        id: EVENT_ID,
        ts: new Date(T0 + 61_000),
        approval: approval(),
        source: "cli",
        osUser: "ops",
      }),
    ).toEqual({
      id: EVENT_ID,
      ts: new Date(T0 + 61_000),
      eventType: "approval_decision",
      actor: "alice",
      osUser: "ops",
      upstream: "demo",
      tool: "query",
      argsRedacted: { sql: "delete from t", password: "[REDACTED]" },
      argsTruncated: true,
      argsFingerprint: "f".repeat(64),
      decision: "approval_granted",
      ruleId: "writes-need-approval",
      policyHash: "a".repeat(64),
      approvalId: "00000000-0000-4000-8000-0000000000a1",
      decidedBy: "maria",
      detail: {
        source: "cli",
        note: "ticket 42",
        decided_at: "2026-12-01T00:01:00.000Z",
        grant_expires_at: "2026-12-01T00:06:00.000Z",
      },
    });
  });

  it("says who denied, without a grant, a note or a user when there is none", () => {
    const event = approvalDecisionEvent({
      id: EVENT_ID,
      ts: new Date(T0 + 61_000),
      approval: approval({ status: "denied", decisionNote: null, grantExpiresAt: null }),
      source: "ui",
    });
    expect(event).toMatchObject({
      decision: "approval_denied",
      decidedBy: "maria",
      osUser: null,
      detail: {
        source: "ui",
        note: null,
        decided_at: "2026-12-01T00:01:00.000Z",
        grant_expires_at: null,
      },
    });
  });

  it("belongs to no gateway process and to no single call", () => {
    const event = approvalDecisionEvent({
      id: EVENT_ID,
      ts: new Date(T0),
      approval: approval(),
      source: "cli",
    });
    expect(event.gatewayInstance).toBeUndefined();
    expect(event.callId).toBeUndefined();
    expect(event.requestId).toBeUndefined();
  });

  it("writes a time that is not one as no time", () => {
    const event = approvalDecisionEvent({
      id: EVENT_ID,
      ts: new Date(T0),
      approval: approval({ decidedAt: new Date(Number.NaN), grantExpiresAt: null }),
      source: "cli",
    });
    expect(event.detail).toMatchObject({ decided_at: null, grant_expires_at: null });
  });

  it.each<[string, Partial<Approval>]>([
    ["is pending", { status: "pending", decidedBy: null }],
    ["is pending although somebody is named", { status: "pending" }],
    ["was cancelled", { status: "cancelled", decidedBy: null }],
    ["expired", { status: "expired" }],
    ["was used", { status: "consumed" }],
    ["names nobody", { decidedBy: null }],
    ["names something that is not a name", { decidedBy: 7 as never }],
  ])("writes nothing about an approval that %s", (_label, changes) => {
    expect(() =>
      approvalDecisionEvent({
        id: EVENT_ID,
        ts: new Date(T0),
        approval: approval(changes),
        source: "cli",
      }),
    ).toThrow(new TypeError("the approval is not approved or denied by somebody"));
  });
});
