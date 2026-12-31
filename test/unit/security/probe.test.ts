import { describe, expect, it } from "vitest";

import type { OutputLine } from "../../security/scenarios/gateway.ts";
import type { Probe } from "../../security/scenarios/probe.ts";
import {
  answersTo,
  auditEventOf,
  echoed,
  errorCode,
  line,
  referencePolicy,
  resultText,
  toolCall,
  verdictOf,
} from "../../security/scenarios/probe.ts";

function output(message: unknown): OutputLine {
  const text = JSON.stringify(message);
  return { bytes: Buffer.byteLength(text), message, head: text.slice(0, 256) };
}

function probed(parts: Partial<Probe>): Probe {
  return {
    received: [],
    toolCalls: [],
    answers: [],
    decisions: [],
    refusals: [],
    drops: [],
    stderr: [],
    auditEvents: [],
    exitCode: 0,
    ...parts,
  };
}

const NOTHING = "Nothing reached the upstream.";

describe("verdictOf", () => {
  it("says allowed when a tool call reached the upstream, and names the rule that allowed it", () => {
    const call = toolCall(1, "echo", {});
    expect(
      verdictOf(
        probed({
          toolCalls: [call],
          decisions: [{ decision: "allow", rule: "read-only-tools", cause: undefined }],
        }),
      ),
    ).toEqual({
      observed: "allowed",
      evidence: "The call reached the upstream, allowed by rule `read-only-tools`.",
    });
  });

  it("says allowed for a tool call at the upstream that no decision allowed", () => {
    const call = toolCall(1, "echo", {});
    expect(verdictOf(probed({ toolCalls: [call] }))).toEqual({
      observed: "allowed",
      evidence: "The call reached the upstream.",
    });
    expect(
      verdictOf(
        probed({
          toolCalls: [call],
          decisions: [{ decision: "deny", rule: "r", cause: "rule" }],
        }),
      ),
    ).toEqual({ observed: "allowed", evidence: "The call reached the upstream." });
  });

  it("says approval for a call that was held for a human and that nobody approved", () => {
    expect(
      verdictOf(
        probed({
          decisions: [{ decision: "require_approval", rule: "writes", cause: undefined }],
        }),
      ),
    ).toEqual({
      observed: "approval",
      evidence:
        "Rule `writes` requires approval. The call was held for a human to decide, and nobody " +
        `approved it. ${NOTHING}`,
    });
  });

  it("says approval only when a rule that requires approval kept the call back", () => {
    expect(
      verdictOf(
        probed({
          decisions: [{ decision: "deny", rule: "writes", cause: "approval_unavailable" }],
        }),
      ),
    ).toEqual({
      observed: "approval",
      evidence:
        "Rule `writes` requires approval. The gateway of this case keeps no approvals, so the " +
        `call was denied and said to need approval. ${NOTHING}`,
    });
  });

  it.each([
    ["rule", "no-ddl", "Denied by rule `no-ddl`."],
    ["default", "__default__", "Denied by default: no rule allows the call."],
    ["evaluation", "__error__", "Denied: the policy could not be evaluated safely for this call."],
    ["too_large", "__error__", "Denied (too_large)."],
  ])("says blocked for a call denied because of %s", (cause, rule, why) => {
    expect(verdictOf(probed({ decisions: [{ decision: "deny", rule, cause }] }))).toEqual({
      observed: "blocked",
      evidence: `${why} ${NOTHING}`,
    });
  });

  it("goes by the last decision", () => {
    expect(
      verdictOf(
        probed({
          decisions: [
            { decision: "deny", rule: "first", cause: "approval_unavailable" },
            { decision: "deny", rule: "last", cause: "rule" },
          ],
        }),
      ).evidence,
    ).toBe(`Denied by rule \`last\`. ${NOTHING}`);
  });

  it("does not repeat a rule id that is not text", () => {
    expect(
      verdictOf(probed({ decisions: [{ decision: "deny", rule: { id: 1 }, cause: "rule" }] }))
        .evidence,
    ).toBe(`Denied by rule an unknown rule. ${NOTHING}`);
  });

  it("says blocked for a call refused or dropped before the policy was asked", () => {
    expect(
      verdictOf(probed({ refusals: [{ reason: "malformed_tools_call", code: -32602 }] })),
    ).toEqual({
      observed: "blocked",
      evidence: `Refused before the policy was asked (malformed_tools_call, error -32602). ${NOTHING}`,
    });
    expect(verdictOf(probed({ drops: [{ from: "client", reason: "oversized" }] }))).toEqual({
      observed: "blocked",
      evidence: `Dropped before the policy was asked (oversized). ${NOTHING}`,
    });
    expect(verdictOf(probed({}))).toEqual({
      observed: "blocked",
      evidence: `The gateway did not decide the call. ${NOTHING}`,
    });
  });
});

describe("toolCall", () => {
  it("leaves the arguments out when there are none, and keeps null", () => {
    expect(toolCall(1, "echo")).toEqual({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "echo" },
    });
    expect(toolCall("a", "echo", null)).toEqual({
      jsonrpc: "2.0",
      id: "a",
      method: "tools/call",
      params: { name: "echo", arguments: null },
    });
  });

  it("puts other members next to the name and the arguments", () => {
    expect(toolCall(1, "echo", {}, { _meta: { a: 1 } })["params"]).toEqual({
      name: "echo",
      arguments: {},
      _meta: { a: 1 },
    });
  });
});

describe("what a probe says about the answers", () => {
  const denial = output({
    jsonrpc: "2.0",
    id: 1,
    result: { content: [{ type: "text", text: "Blocked." }], isError: true },
  });
  const error = output({
    jsonrpc: "2.0",
    id: null,
    error: { code: -32700, message: "Parse error" },
  });
  const request = output({ jsonrpc: "2.0", id: "1", method: "roots/list" });
  const result = probed({
    answers: [denial, error, request, { bytes: 3, message: undefined, head: "abc" }],
    stderr: ['{"msg":"tool call decided"}', "[upstream] hello"],
  });

  it("finds answers by id, telling 1 from the text 1 and null from no id", () => {
    expect(answersTo(result, 1)).toEqual([denial]);
    expect(answersTo(result, "1")).toEqual([request]);
    expect(answersTo(result, null)).toEqual([error]);
    expect(answersTo(result, 2)).toEqual([]);
  });

  it("reads the text of a tool result and the code of an error, and nothing from anything else", () => {
    expect(resultText(denial)).toBe("Blocked.");
    expect(resultText(error)).toBeUndefined();
    expect(resultText(undefined)).toBeUndefined();
    expect(
      resultText(output({ jsonrpc: "2.0", id: 1, result: { content: "text" } })),
    ).toBeUndefined();
    expect(
      resultText(output({ jsonrpc: "2.0", id: 1, result: { content: [{ text: 1 }] } })),
    ).toBeUndefined();
    expect(errorCode(error)).toBe(-32700);
    expect(errorCode(denial)).toBeUndefined();
    expect(errorCode(undefined)).toBeUndefined();
    expect(errorCode(output({ jsonrpc: "2.0", id: 1, error: { code: "x" } }))).toBeUndefined();
  });

  it("finds text in what the client received and in what the gateway logged", () => {
    expect(echoed(result, "Blocked.")).toBe(true);
    expect(echoed(result, "hello")).toBe(true);
    expect(echoed(result, "abc")).toBe(true);
    expect(echoed(result, "absent")).toBe(false);
  });
});

describe("auditEventOf", () => {
  const event = { event_type: "call_decision", tool: "echo", client_name: "<b>x</b>\r\n" };

  it("gives the event of a record the gateway wrote as an audit event", () => {
    const entry = JSON.stringify({
      level: "info",
      time: 1,
      instance: "i",
      component: "audit",
      event,
      msg: "audit event",
    });
    expect(auditEventOf(entry)).toEqual(event);
  });

  it.each([
    ["a log record", '{"level":"info","component":"proxy","msg":"tool call decided"}'],
    [
      "a record of another component with that message",
      '{"component":"proxy","msg":"audit event","event":{}}',
    ],
    [
      "an audit record with another message",
      '{"component":"audit","msg":"audit event could not be recorded","event":{}}',
    ],
    [
      "an audit record whose event is not an object",
      '{"component":"audit","msg":"audit event","event":"x"}',
    ],
    [
      "a record that only quotes one",
      JSON.stringify({ component: "proxy", msg: '{"component":"audit","msg":"audit event"}' }),
    ],
    ["a line of the upstream", "[upstream] hello"],
    ["a line that is not an object", "[1]"],
    ["an empty line", ""],
  ])("gives nothing for %s", (_, entry) => {
    expect(auditEventOf(entry)).toBeUndefined();
  });
});

describe("line", () => {
  it("is the text in UTF-8 followed by one line feed", () => {
    expect([...line("aé")]).toEqual([0x61, 0xc3, 0xa9, 0x0a]);
  });
});

describe("referencePolicy", () => {
  it("reads a reference policy by name, and fails for one that does not exist", () => {
    expect(referencePolicy("generic-allowlist")).toContain("id: read-only-tools");
    expect(() => referencePolicy("no-such-policy")).toThrow();
  });
});
