import { describe, expect, it, vi } from "vitest";

import type * as PolicyModule from "../../../src/policy/index.js";
import { enforcerFor } from "../../fixtures/enforcement.js";

// The evaluator is replaced by one that answers what the real one never does: the enforcer
// must not let a call through on a decision it does not understand.
const answer = vi.hoisted((): { decision: unknown } => ({ decision: undefined }));
vi.mock("../../../src/policy/index.js", async (original) => {
  const policy = await original<typeof PolicyModule>();
  return {
    ...policy,
    evaluate: (...args: Parameters<typeof policy.evaluate>) =>
      answer.decision === undefined ? policy.evaluate(...args) : answer.decision,
  };
});

const POLICY = `version: 1
default: deny
rules:
  - id: echo
    tool: echo
    action: allow
`;
const CALL = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo" } };
const HASH = "a".repeat(64);

describe("createEnforcer, a decision the evaluator should never give", () => {
  it("is the real evaluator's when nothing replaces it", () => {
    answer.decision = undefined;
    expect(enforcerFor(POLICY)(CALL)).toMatchObject({ outcome: "forward", ruleId: "echo" });
  });

  it("asks a human when approval is required without saying how: the configured wait, anybody may decide", () => {
    answer.decision = {
      action: "require_approval",
      ruleId: "odd",
      message: undefined,
      approval: undefined,
      policyHash: HASH,
    };
    expect(enforcerFor(POLICY, { store: "postgres", approvalWaitSeconds: 12 })(CALL)).toMatchObject(
      {
        outcome: "approval",
        ruleId: "odd",
        approval: { reason: undefined, waitSeconds: 12, approvers: undefined },
      },
    );
    // And with nowhere to keep an approval, it is a denial like any other such call.
    expect(enforcerFor(POLICY)(CALL)).toMatchObject({
      outcome: "deny",
      cause: "approval_unavailable",
    });
  });

  it("treats an action it does not know as one that needs a human, never as allowed", () => {
    answer.decision = {
      action: "permit",
      ruleId: "odd",
      message: undefined,
      approval: { reason: "Odd.", waitSeconds: undefined, approvers: ["bob"] },
      policyHash: HASH,
    };
    expect(enforcerFor(POLICY, { store: "postgres" })(CALL)).toMatchObject({
      outcome: "approval",
      approval: { reason: "Odd.", waitSeconds: 45, approvers: ["bob"] },
    });
    expect(enforcerFor(POLICY)(CALL)).toMatchObject({ outcome: "deny" });
  });
});
