import { describe, expect, it } from "vitest";

import {
  createEnforcer,
  DEFAULT_DENIAL_TEXT,
  ERROR_DENIAL_TEXT,
  ERROR_RULE_ID,
  MALFORMED_RULE_ID,
  MEMORY_STORE_APPROVAL_TEXT,
  ruleDenialText,
} from "../../../src/enforcement/index.js";
import type { Enforcement } from "../../../src/enforcement/index.js";
import type { Policy } from "../../../src/policy/index.js";
import { ALLOW_ALL_POLICY, enforcerFor, policyOf } from "../../fixtures/enforcement.js";

const POLICY = `version: 1
default: deny
rules:
  - id: no-drop
    tool: query
    when:
      arg: sql
      matches: "(?i)drop"
    action: deny
    message: "Dropping tables is not allowed."
  - id: no-shell
    tool: shell
    action: deny
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: "Writes are reviewed."
  - id: read-only
    tool: query
    when:
      arg: sql
      matches: "^select "
    action: allow
  - id: echo
    tool: echo
    action: allow
`;
const HASH = policyOf(POLICY).hash;
const decoder = new TextDecoder();

function call(params?: unknown, id: number | string = 1): Record<string, unknown> {
  return params === undefined
    ? { jsonrpc: "2.0", id, method: "tools/call" }
    : { jsonrpc: "2.0", id, method: "tools/call", params };
}

/** Parses a line the way the gateway does, so that repeated keys and odd numbers are possible. */
function parsed(line: string): unknown {
  return JSON.parse(line);
}

function forwarded(verdict: Enforcement): string {
  if (verdict.outcome !== "forward") {
    throw new Error(`expected a forward, got ${verdict.outcome}`);
  }
  return decoder.decode(verdict.line);
}

/** A verdict without what it carries for the audit trail alone: what an answer or a log record is made from. */
function answerOf(verdict: Enforcement): Record<string, unknown> {
  return { ...verdict, call: undefined, tool: undefined };
}

function deny(
  cause: string,
  ruleId: string,
  text: string,
  ...hash: [string | undefined] | []
): Record<string, unknown> {
  return { outcome: "deny", cause, ruleId, text, policyHash: hash.length === 0 ? HASH : hash[0] };
}

describe("createEnforcer, options", () => {
  const policy = policyOf(POLICY);

  it.each([
    [{ maxToolNameLength: 0 }, "maxToolNameLength must be a positive integer"],
    [{ maxToolNameLength: 1.5 }, "maxToolNameLength must be a positive integer"],
    [{ maxToolNameLength: Infinity }, "maxToolNameLength must be a positive integer"],
    [{ maxMessageBytes: 0 }, "maxMessageBytes must be a positive integer"],
    [{ maxMessageBytes: -1 }, "maxMessageBytes must be a positive integer"],
    [{ maxMessageBytes: NaN }, "maxMessageBytes must be a positive integer"],
    [{ approvalWaitSeconds: -1 }, "approvalWaitSeconds must be an integer from 0 to 86400"],
    [{ approvalWaitSeconds: 1.5 }, "approvalWaitSeconds must be an integer from 0 to 86400"],
    [{ approvalWaitSeconds: 86_401 }, "approvalWaitSeconds must be an integer from 0 to 86400"],
  ])("rejects %o", (options, message) => {
    expect(() =>
      createEnforcer({
        policy: () => policy,
        maxToolNameLength: 256,
        maxMessageBytes: 1024,
        store: "memory",
        ...options,
      }),
    ).toThrow(new RangeError(message));
  });

  it("does not ask for the policy before there is a call", () => {
    let asked = 0;
    createEnforcer({
      policy: () => {
        asked += 1;
        return policy;
      },
      maxToolNameLength: 256,
      maxMessageBytes: 1024,
      store: "memory",
    });
    expect(asked).toBe(0);
  });
});

describe("createEnforcer, the shape of a tool call", () => {
  const enforce = enforcerFor(POLICY);
  const malformed = (problem: string): Record<string, unknown> => ({
    outcome: "malformed",
    ruleId: MALFORMED_RULE_ID,
    problem,
  });

  it("names the reserved rule id", () => {
    expect(MALFORMED_RULE_ID).toBe("__malformed__");
    expect(ERROR_RULE_ID).toBe("__error__");
  });

  it.each([
    ["absent", undefined],
    ["null", null],
    ["an array", [{ name: "echo" }]],
    ["a string", "echo"],
    ["a number", 7],
    ["a boolean", true],
  ])("EN-08 params %s is malformed", (_, params) => {
    const message = params === undefined ? call() : { ...call(), params };
    expect(enforce(message)).toMatchObject(malformed("params"));
  });

  it.each([
    ["absent", {}],
    ["null", { name: null }],
    ["a number", { name: 7 }],
    ["an array", { name: ["echo"] }],
    ["an object", { name: { toString: "echo" } }],
    ["a boolean", { name: true }],
    ["empty", { name: "" }],
  ])("EN-09 params.name %s is malformed", (_, params) => {
    expect(enforce(call(params))).toMatchObject(malformed("name"));
  });

  it("EN-10 a name of 257 characters is malformed and one of 256 is evaluated", () => {
    expect(enforce(call({ name: "a".repeat(257) }))).toMatchObject(malformed("name_too_long"));
    expect(enforce(call({ name: "a".repeat(256) }))).toMatchObject(
      deny("default", "__default__", DEFAULT_DENIAL_TEXT),
    );
  });

  it("counts the name in UTF-16 code units, and takes the limit from the options", () => {
    const strict = enforcerFor(ALLOW_ALL_POLICY, { maxToolNameLength: 4 });
    expect(strict(call({ name: "abcd" })).outcome).toBe("forward");
    expect(strict(call({ name: "abcde" }))).toMatchObject(malformed("name_too_long"));
    // Two astral characters are four code units; three are six.
    expect(strict(call({ name: "\u{1F600}\u{1F600}" })).outcome).toBe("forward");
    expect(strict(call({ name: "\u{1F600}\u{1F600}\u{1F600}" }))).toMatchObject(
      malformed("name_too_long"),
    );
  });

  it.each([
    ["an array", []],
    ["a string", "{}"],
    ["a number", 0],
    ["a boolean", false],
  ])("EN-11 params.arguments %s is malformed", (_, args) => {
    expect(enforce(call({ name: "echo", arguments: args }))).toMatchObject(malformed("arguments"));
  });

  it.each([
    ["Params next to params", '"params":{"name":"echo"},"Params":{"name":"shell"}'],
    ["PARAMS before params", '"PARAMS":{"name":"shell"},"params":{"name":"echo"}'],
    ["Method next to method", '"Method":"ping","params":{"name":"echo"}'],
    ["Id next to id", '"Id":2,"params":{"name":"echo"}'],
    ["JSONRPC next to jsonrpc", '"JSONRPC":"1.0","params":{"name":"echo"}'],
    [
      "params in full-width letters",
      '"params":{"name":"echo"},"\uff50\uff41\uff52\uff41\uff4d\uff53":{}',
    ],
    ["params with a zero-width space", '"params":{"name":"echo"},"par\u200bams":{}'],
    ["method with a space at the end", '"method ":"ping","params":{"name":"echo"}'],
    ["Name next to name", '"params":{"name":"echo","Name":"shell"}'],
    ["NAME before name", '"params":{"NAME":"shell","name":"echo"}'],
    ["name with a zero-width space", '"params":{"name":"echo","n\u200bame":"shell"}'],
    ["Arguments next to arguments", '"params":{"name":"echo","arguments":{},"Arguments":{"a":1}}'],
    ["ARGUMENTS without arguments", '"params":{"name":"echo","ARGUMENTS":{"a":1}}'],
    ["arguments with a soft hyphen", '"params":{"name":"echo","argu\u00adments":{"a":1}}'],
  ])("a call with %s is malformed: a server could read the other member", (_, members) => {
    expect(
      enforce(parsed(`{"jsonrpc":"2.0","id":1,"method":"tools/call",${members}}`)),
    ).toMatchObject(malformed("lookalike_key"));
  });

  it("a look-alike key is malformed whatever the policy would say, and before the name is looked at", () => {
    expect(
      enforce(
        parsed(
          '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","Name":"echo"}}',
        ),
      ),
    ).toMatchObject(malformed("lookalike_key"));
    expect(
      enforce(parsed('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"echo"}}')),
    ).toMatchObject(malformed("lookalike_key"));
    expect(enforcerFor(ALLOW_ALL_POLICY)(call({ name: "echo", Name: "shell" }))).toMatchObject(
      malformed("lookalike_key"),
    );
  });

  it("members that only resemble the interpreted ones in part are forwarded as they are", () => {
    const request = {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "echo",
        arguments: { Name: "a", name: "b", NAME: "c", Arguments: {}, params: 1, Params: 2 },
        names: 1,
        argument: 2,
        _meta: { Name: "x", Params: {} },
        "n\u0430me": 3,
      },
      param: 1,
      methods: 2,
      "i\u0434": 3,
    };
    expect(forwarded(enforce(request))).toBe(JSON.stringify(request));
  });

  it("checks the shape before the policy: a malformed call to a denied tool is malformed", () => {
    expect(enforce(call({ name: "shell", arguments: [] }))).toMatchObject(malformed("arguments"));
  });

  it("reads own properties only", () => {
    // Members named like those of Object.prototype are data, and their absence is absence.
    expect(
      enforce(parsed('{"jsonrpc":"2.0","id":1,"method":"tools/call","__proto__":{}}')),
    ).toMatchObject(malformed("params"));
    expect(
      enforce(
        parsed(
          '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"__proto__":{"name":"echo"}}}',
        ),
      ),
    ).toMatchObject(malformed("name"));
  });

  it("does not take a member from a prototype, even one that was tampered with", () => {
    const prototype = Object.prototype as Record<string, unknown>;
    try {
      prototype["params"] = { name: "echo" };
      prototype["name"] = "echo";
      prototype["arguments"] = { sql: "select 1" };
      expect(enforce(parsed('{"jsonrpc":"2.0","id":1,"method":"tools/call"}'))).toMatchObject(
        malformed("params"),
      );
      expect(
        enforce(parsed('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}')),
      ).toMatchObject(malformed("name"));
      // The inherited arguments are not the call's: the rule that needs `sql` does not match.
      expect(
        enforce(parsed('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query"}}')),
      ).toMatchObject({ outcome: "deny", ruleId: "__default__" });
    } finally {
      delete prototype["params"];
      delete prototype["name"];
      delete prototype["arguments"];
    }
  });

  it("a message that is not an object is malformed", () => {
    expect(enforce(parsed("[1]"))).toMatchObject(malformed("params"));
    expect(enforce(parsed("7"))).toMatchObject(malformed("params"));
    expect(enforce(null)).toMatchObject(malformed("params"));
  });

  it("results are frozen", () => {
    expect(Object.isFrozen(enforce(call()))).toBe(true);
    expect(Object.isFrozen(enforce(call({ name: "shell" })))).toBe(true);
    expect(Object.isFrozen(enforce(call({ name: "echo" })))).toBe(true);
  });
});

describe("createEnforcer, decisions", () => {
  const enforce = enforcerFor(POLICY);

  it("EN-01 an allowed call is forwarded, with the rule and the policy that allowed it", () => {
    const message = call({ name: "echo", arguments: { text: "hi" } });
    const verdict = enforce(message);
    expect(verdict).toEqual({
      outcome: "forward",
      line: expect.any(Uint8Array) as Uint8Array,
      ruleId: "echo",
      policyHash: HASH,
      call: { tool: "echo", arguments: { text: "hi" } },
    });
    expect(forwarded(verdict)).toBe(JSON.stringify(message));
  });

  it("EN-03 EN-05 a call denied by a rule is answered with the rule id and the rule's message", () => {
    expect(enforce(call({ name: "query", arguments: { sql: "DROP TABLE users" } }))).toMatchObject(
      deny("rule", "no-drop", "Blocked by policy (rule: no-drop). Dropping tables is not allowed."),
    );
  });

  it("a rule without a message is answered with the rule id alone", () => {
    expect(enforce(call({ name: "shell", arguments: { command: "id" } }))).toMatchObject(
      deny("rule", "no-shell", "Blocked by policy (rule: no-shell)."),
    );
    expect(ruleDenialText("r", undefined)).toBe("Blocked by policy (rule: r).");
    expect(ruleDenialText("r", "Why.")).toBe("Blocked by policy (rule: r). Why.");
  });

  it("EN-04 EN-26 a call no rule matches, such as a tool nobody listed, gets the default answer", () => {
    expect(DEFAULT_DENIAL_TEXT).toBe("Blocked by policy: no rule allows this tool call.");
    expect(enforce(call({ name: "never_listed", arguments: {} }))).toMatchObject(
      deny("default", "__default__", DEFAULT_DENIAL_TEXT),
    );
    expect(
      enforce(call({ name: "query", arguments: { sql: "update t set a = 1" } })),
    ).toMatchObject(deny("default", "__default__", DEFAULT_DENIAL_TEXT));
  });

  it("EN-20 a call that cannot be evaluated is denied, and the rules after it are not tried", () => {
    expect(ERROR_DENIAL_TEXT).toBe("Blocked by policy: the call could not be evaluated safely.");
    // Longer than a pattern is matched against: the deny rule is indeterminate, and the allow
    // rule after it, which would match, is never reached.
    const sql = `select ${"a".repeat(262_144)}`;
    expect(enforce(call({ name: "query", arguments: { sql } }))).toMatchObject(
      deny("evaluation", "__error__", ERROR_DENIAL_TEXT),
    );
  });

  it("a call that requires approval is denied: with the memory store, in the words of that store", () => {
    expect(MEMORY_STORE_APPROVAL_TEXT).toBe("approvals require the postgres store");
    expect(enforce(call({ name: "write_file", arguments: { path: "/tmp/x" } }))).toMatchObject(
      deny("approval_unavailable", "reviewed", MEMORY_STORE_APPROVAL_TEXT),
    );
  });

  it("with the postgres store, a call that requires approval is to be asked about, with the line that may follow", () => {
    const postgres = enforcerFor(POLICY, { store: "postgres" });
    const request = call({ name: "write_file", arguments: { path: "/tmp/x" } });
    const verdict = postgres(request);
    expect(verdict).toMatchObject({
      outcome: "approval",
      ruleId: "reviewed",
      policyHash: HASH,
      call: { tool: "write_file", arguments: { path: "/tmp/x" } },
      // The rule gives a reason and nothing else: the default wait, anybody may decide.
      approval: { reason: "Writes are reviewed.", waitSeconds: 45, approvers: undefined },
    });
    expect(Object.isFrozen(verdict)).toBe(true);
    if (verdict.outcome !== "approval") {
      throw new Error("expected an approval");
    }
    expect(Object.isFrozen(verdict.approval)).toBe(true);
    // The line is the request as it was evaluated, exactly as a forward would carry it.
    expect(new TextDecoder().decode(verdict.line)).toBe(JSON.stringify(request));
  });

  it("AW-15 the wait, the reason and the approvers of the rule are what is asked for; the configured wait fills in", () => {
    const policy = `version: 1
default: deny
rules:
  - id: quick
    tool: quick
    action: require_approval
    approval:
      reason: Writes outside the sandbox.
      wait_seconds: 7
      approvers: [alice, bob]
  - id: unhurried
    tool: unhurried
    action: require_approval
    approval:
      reason: Just checking.
  - id: at-once
    tool: at_once
    action: require_approval
    approval:
      wait_seconds: 0
`;
    const enforce = enforcerFor(policy, { store: "postgres", approvalWaitSeconds: 120 });
    expect(enforce(call({ name: "quick", arguments: {} }))).toMatchObject({
      outcome: "approval",
      approval: {
        reason: "Writes outside the sandbox.",
        waitSeconds: 7,
        approvers: ["alice", "bob"],
      },
    });
    expect(enforce(call({ name: "unhurried", arguments: {} }))).toMatchObject({
      outcome: "approval",
      approval: { reason: "Just checking.", waitSeconds: 120, approvers: undefined },
    });
    // Zero is a wait like any other: it is not replaced by the configured one.
    expect(enforce(call({ name: "at_once", arguments: {} }))).toMatchObject({
      outcome: "approval",
      approval: { waitSeconds: 0 },
    });
  });

  it("a call that requires approval and could not be sent afterwards is denied before anybody is asked", () => {
    const request = call({ name: "write_file", arguments: { path: "/tmp/x" } });
    const exact = Buffer.byteLength(JSON.stringify(request));
    expect(
      enforcerFor(POLICY, { store: "postgres", maxMessageBytes: exact })(request),
    ).toMatchObject({ outcome: "approval" });
    expect(
      enforcerFor(POLICY, { store: "postgres", maxMessageBytes: exact - 1 })(request),
    ).toMatchObject(deny("too_large", "__error__", ERROR_DENIAL_TEXT));
  });

  it("EN-06 EN-07 no answer repeats the tool name or any part of the arguments", () => {
    const marker = "MARKER-7f3a9c";
    const calls = [
      call({ name: "shell", arguments: { command: marker } }),
      call({ name: "query", arguments: { sql: `drop ${marker}`, [marker]: marker } }),
      call({ name: marker, arguments: { [marker]: [marker] } }),
      call({ name: `write_file`, arguments: { path: marker }, _meta: { [marker]: marker } }),
      call({ name: "query", arguments: { sql: marker.repeat(40_000) } }),
      call({ name: marker.repeat(30), arguments: {} }),
      call({ name: marker, arguments: [marker] }),
      call({ name: [marker] }),
      call(marker),
    ];
    for (const message of calls) {
      const verdict = enforce({ ...message, id: marker });
      expect(verdict.outcome).not.toBe("forward");
      expect(JSON.stringify(answerOf(verdict))).not.toContain(marker);
    }
    // The tool name written in the policy is not repeated either: only the rule id is.
    expect(JSON.stringify(answerOf(enforce(call({ name: "write_file" }))))).not.toContain(
      "write_file",
    );
  });

  it("says which call was evaluated, for the audit trail, whatever was decided", () => {
    const args = { sql: "DROP TABLE users" };
    expect(enforce(call({ name: "query", arguments: args }))).toEqual({
      ...deny(
        "rule",
        "no-drop",
        "Blocked by policy (rule: no-drop). Dropping tables is not allowed.",
      ),
      call: { tool: "query", arguments: args },
    });
    expect(enforce(call({ name: "other", arguments: null }))).toEqual({
      ...deny("default", "__default__", DEFAULT_DENIAL_TEXT),
      call: { tool: "other", arguments: null },
    });
    // Absent arguments stay absent: what is recorded is what the request had.
    const reviewed = enforce(call({ name: "write_file" }));
    expect(reviewed).toMatchObject({ outcome: "deny", cause: "approval_unavailable" });
    expect(reviewed).toHaveProperty("call", { tool: "write_file", arguments: undefined });
    const allowed = enforce(call({ name: "echo", arguments: null }));
    expect(allowed).toMatchObject({ outcome: "forward", call: { tool: "echo", arguments: null } });
    for (const verdict of [reviewed, allowed]) {
      expect(Object.isFrozen(verdict)).toBe(true);
      expect(Object.isFrozen((verdict as { call: unknown }).call)).toBe(true);
    }
  });

  it("a call that was never evaluated has none to report", () => {
    const circular: Record<string, unknown> = call({ name: "echo" });
    circular["self"] = circular;
    expect(enforce(circular)).toEqual({
      ...deny("not_serializable", "__error__", ERROR_DENIAL_TEXT),
      call: undefined,
    });
  });

  it("a malformed call names the policy in force, and the tool only when the name is in order", () => {
    expect(enforce(call({ name: "echo", arguments: [] }))).toEqual({
      outcome: "malformed",
      ruleId: "__malformed__",
      problem: "arguments",
      tool: "echo",
      policyHash: HASH,
    });
    for (const params of [undefined, { name: 7 }, { name: "a".repeat(257) }, { NAME: "echo" }]) {
      expect(enforce(call(params))).toMatchObject({
        outcome: "malformed",
        tool: undefined,
        policyHash: HASH,
      });
    }
  });

  it("uses the policy in force at each call, and one policy per call", () => {
    let current: Policy = policyOf(POLICY);
    let asked = 0;
    const enforceCurrent = createEnforcer({
      policy: () => {
        asked += 1;
        return current;
      },
      maxToolNameLength: 256,
      maxMessageBytes: 1024,
      store: "memory",
    });
    const message = call({ name: "shell", arguments: {} });
    expect(enforceCurrent(message)).toMatchObject(
      deny("rule", "no-shell", "Blocked by policy (rule: no-shell)."),
    );
    expect(asked).toBe(1);
    current = policyOf(ALLOW_ALL_POLICY);
    const verdict = enforceCurrent(message);
    expect(verdict).toMatchObject({
      outcome: "forward",
      ruleId: "everything",
      policyHash: current.hash,
    });
    expect(asked).toBe(2);
  });

  it("EN-20 denies when the policy cannot be obtained, without a policy hash", () => {
    const broken = createEnforcer({
      policy: () => {
        throw new Error("no policy");
      },
      maxToolNameLength: 256,
      maxMessageBytes: 1024,
      store: "memory",
    });
    expect(broken(call({ name: "echo" }))).toMatchObject(
      deny("failure", "__error__", ERROR_DENIAL_TEXT, undefined),
    );
  });

  it("EN-20 denies when the policy is not a policy", () => {
    const broken = createEnforcer({
      policy: () => null as unknown as Policy,
      maxToolNameLength: 256,
      maxMessageBytes: 1024,
      store: "memory",
    });
    expect(broken(call({ name: "echo" }))).toMatchObject(
      deny("failure", "__error__", ERROR_DENIAL_TEXT, undefined),
    );
  });
});

describe("createEnforcer, what is forwarded", () => {
  const enforce = enforcerFor(POLICY);
  const everything = enforcerFor(ALLOW_ALL_POLICY);

  it("EN-12 absent arguments are evaluated as an empty object and forwarded absent", () => {
    const line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}';
    expect(forwarded(enforce(parsed(line)))).toBe(line);
    // Evaluated as {}: a test on an argument is false, so the rule that needs one does not match.
    expect(enforce(call({ name: "query" }))).toMatchObject(
      deny("default", "__default__", DEFAULT_DENIAL_TEXT),
    );
  });

  it("EN-13 null arguments are evaluated as an empty object and forwarded as null", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":null}}';
    expect(forwarded(enforce(parsed(line)))).toBe(line);
    expect(enforce(call({ name: "query", arguments: null }))).toMatchObject(
      deny("default", "__default__", DEFAULT_DENIAL_TEXT),
    );
  });

  it("EN-14 of a repeated key only the last value is evaluated, and only it is forwarded", () => {
    const hidden =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"select 1","sql":"drop table users"}}}';
    expect(enforce(parsed(hidden))).toMatchObject(
      deny("rule", "no-drop", "Blocked by policy (rule: no-drop). Dropping tables is not allowed."),
    );
    const shown =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"drop table users","sql":"select 1"}}}';
    const line = forwarded(enforce(parsed(shown)));
    expect(line).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"select 1"}}}',
    );
    expect(line).not.toContain("drop");
  });

  it("EN-14 a repeated name, params or arguments key collapses the same way", () => {
    const line = forwarded(
      enforce(
        parsed(
          '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"},"params":{"name":"shell","name":"echo","arguments":{"a":1},"arguments":{"b":2}}}',
        ),
      ),
    );
    expect(line).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"b":2}}}',
    );
  });

  it("EN-15 what is forwarded is the request written back, whatever the line looked like", () => {
    const line =
      ' { "params" : {"arguments":{"te\\u0078t":"\\u0068\\u0069","n":1.50,"big":1E2,"u":"\\u00e9\\ud83d\\ude00","s":"a\\/b"} , "name":"ec\\u0068o"},\t"method":"tools\\/call","id":1e0,"jsonrpc":"2.0" } ';
    const value = parsed(line);
    const written = forwarded(enforce(value));
    expect(written).toBe(
      '{"params":{"arguments":{"text":"hi","n":1.5,"big":100,"u":"é😀","s":"a/b"},"name":"echo"},"method":"tools/call","id":1,"jsonrpc":"2.0"}',
    );
    expect(written).toBe(JSON.stringify(value));
    // Writing it back again changes nothing: the upstream reads what was evaluated.
    expect(JSON.stringify(JSON.parse(written))).toBe(written);
  });

  it("EN-16 other members of params and of the request are forwarded as they are", () => {
    const message = {
      jsonrpc: "2.0",
      id: "abc",
      method: "tools/call",
      params: {
        name: "echo",
        arguments: { text: "hi" },
        _meta: {
          progressToken: 42,
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          traceparent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        },
        task: { ttl: 1000 },
      },
      extra: [1, null, { deep: true }],
    };
    expect(JSON.parse(forwarded(enforce(message)))).toEqual(message);
    expect(forwarded(enforce(message))).toBe(JSON.stringify(message));
  });

  it("a number too large for a double is evaluated and forwarded as what it is written back as", () => {
    // 1e999 parses to Infinity, which JSON writes as null: the policy is asked about null.
    const line =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"limit","arguments":{"n":1e999}}}';
    const policy = `version: 1
default: deny
rules:
  - id: numbers-only
    tool: limit
    when:
      arg: n
      type: number
    action: allow
  - id: nulls
    tool: limit
    when:
      arg: n
      type: "null"
    action: deny
`;
    expect(enforcerFor(policy)(parsed(line))).toMatchObject({ outcome: "deny", ruleId: "nulls" });
    expect(forwarded(everything(parsed(line)))).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"limit","arguments":{"n":null}}}',
    );
    // As the arguments themselves, it is null: valid, evaluated as {} and forwarded as null.
    const bare =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"limit","arguments":-1e999}}';
    expect(forwarded(everything(parsed(bare)))).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"limit","arguments":null}}',
    );
  });

  it("an integer beyond the safe range reaches the upstream as the policy saw it", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"n":9007199254740993}}}';
    expect(forwarded(enforce(parsed(line)))).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"n":9007199254740992}}}',
    );
  });

  it("a lone surrogate is forwarded escaped, so the line is valid UTF-8", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"t":"\\ud800"}}}';
    const verdict = enforce(parsed(line));
    expect(forwarded(verdict)).toBe(line);
    expect(() =>
      new TextDecoder("utf-8", { fatal: true }).decode(
        verdict.outcome === "forward" ? verdict.line : undefined,
      ),
    ).not.toThrow();
  });

  it("a __proto__ member of the arguments is data: evaluated as such and forwarded", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"__proto__":{"admin":true},"constructor":1}}}';
    expect(forwarded(enforce(parsed(line)))).toBe(line);
    expect(({} as Record<string, unknown>)["admin"]).toBeUndefined();
  });

  it("the line has no line feed or carriage return, whatever the strings hold", () => {
    const verdict = enforce(call({ name: "echo", arguments: { text: "a\nb\r\nc\u2028d" } }));
    const text = forwarded(verdict);
    expect(text).not.toMatch(/[\n\r]/);
    expect(JSON.parse(text)).toEqual(
      call({ name: "echo", arguments: { text: "a\nb\r\nc\u2028d" } }),
    );
  });

  it("denies an allowed call that, written back, is longer than a message may be", () => {
    const small = enforcerFor(ALLOW_ALL_POLICY, { maxMessageBytes: 100 });
    const prefix =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"t":"';
    const suffix = '"}}}';
    const fits = `${prefix}${"a".repeat(100 - prefix.length - suffix.length)}${suffix}`;
    expect(fits).toHaveLength(100);
    expect(forwarded(small(parsed(fits)))).toBe(fits);
    const over = `${prefix}${"a".repeat(101 - prefix.length - suffix.length)}${suffix}`;
    expect(small(parsed(over))).toMatchObject(
      deny("too_large", "__error__", ERROR_DENIAL_TEXT, policyOf(ALLOW_ALL_POLICY).hash),
    );
    // Counted in bytes, not characters.
    const wide = `${prefix}${"é".repeat(100 - prefix.length - suffix.length)}${suffix}`;
    expect(wide).toHaveLength(100);
    expect(small(parsed(wide)).outcome).toBe("deny");
  });

  it("denies a call that grows past the limit when it is written back", () => {
    // 1e20 is four bytes on the way in and twenty-one on the way out.
    const numbers = Array.from({ length: 40 }, () => "1e20").join(",");
    const line = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"n":[${numbers}]}}}`;
    const limit = line.length + 50;
    const small = enforcerFor(ALLOW_ALL_POLICY, { maxMessageBytes: limit });
    expect(JSON.stringify(parsed(line)).length).toBeGreaterThan(limit);
    expect(small(parsed(line))).toMatchObject({ outcome: "deny", cause: "too_large" });
  });

  it("the size limit does not turn a denied call into anything else", () => {
    const small = enforcerFor(POLICY, { maxMessageBytes: 10 });
    expect(small(call({ name: "shell" }))).toMatchObject({ outcome: "deny", cause: "rule" });
    expect(small(call())).toMatchObject({ outcome: "malformed" });
  });

  it("EN-20 denies a request that cannot be written back", () => {
    const cyclic: Record<string, unknown> = call({ name: "echo", arguments: {} });
    cyclic["self"] = cyclic;
    expect(everything(cyclic)).toMatchObject(
      deny("not_serializable", "__error__", ERROR_DENIAL_TEXT, policyOf(ALLOW_ALL_POLICY).hash),
    );
    expect(everything(undefined)).toMatchObject({ outcome: "deny", cause: "not_serializable" });
    expect(everything(call({ name: "echo", arguments: { n: 1n } }))).toMatchObject({
      outcome: "deny",
      cause: "not_serializable",
    });
  });

  it("never throws, however deep the request is", () => {
    let nested: unknown = "leaf";
    for (let depth = 0; depth < 200_000; depth += 1) {
      nested = [nested];
    }
    const verdict = everything(call({ name: "echo", arguments: { nested } }));
    expect(["deny", "forward"]).toContain(verdict.outcome);
    if (verdict.outcome === "deny") {
      expect(verdict.text).toBe(ERROR_DENIAL_TEXT);
    }
  });

  it("does not change the message it is given", () => {
    const message = call({ name: "echo", arguments: { list: [1, { a: null }] } });
    const before = JSON.stringify(message);
    Object.freeze(message);
    enforce(message);
    expect(JSON.stringify(message)).toBe(before);
  });
});
