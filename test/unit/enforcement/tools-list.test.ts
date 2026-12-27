import { describe, expect, it } from "vitest";

import {
  createToolsListFilter,
  MAX_FILTERED_TOOLS,
  TOOLS_LIST_METHOD,
} from "../../../src/enforcement/index.js";
import type { ToolsListFilter, ToolsListFiltering } from "../../../src/enforcement/index.js";
import type { Policy } from "../../../src/policy/index.js";
import { policyOf } from "../../fixtures/enforcement.js";

const RULES = `rules:
  - id: no-shell
    tool: shell
    action: deny
    message: "No shell here."
  - id: no-drop
    tool: query
    when:
      arg: sql
      contains: drop
    action: deny
  - id: query
    tool: query
    action: allow
  - id: reviewed
    tool: write_file
    action: require_approval
  - id: echo
    tool: echo
    action: allow
`;
const POLICY_TEXT = `version: 1\ndefault: deny\n${RULES}`;
const POLICY = policyOf(POLICY_TEXT);
const SHOW_ALL = policyOf(
  `version: 1\ndefault: deny\nsettings:\n  hide_denied_tools: false\n${RULES}`,
);
const LIMIT = 4 * 1024 * 1024;
const decoder = new TextDecoder();

function filterFor(policy: Policy = POLICY, maxMessageBytes = LIMIT): ToolsListFilter {
  return createToolsListFilter({ policy: () => policy, maxMessageBytes });
}

function tool(name: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name,
    description: `the ${String(name)} tool`,
    inputSchema: { type: "object" },
    ...extra,
  };
}

function response(tools: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { jsonrpc: "2.0", id: 1, result: { tools, ...extra } };
}

/** The text of the line a filtering replaces the upstream's with. */
function lineOf(filtering: ToolsListFiltering): string {
  if (filtering.outcome !== "replace") {
    throw new Error(`expected a replacement, got ${filtering.outcome}: ${filtering.reason}`);
  }
  return decoder.decode(filtering.line);
}

/** The names left in the list a filtering sends to the client. */
function namesOf(filtering: ToolsListFiltering): unknown[] {
  const { result } = JSON.parse(lineOf(filtering)) as { result: { tools: { name: unknown }[] } };
  return result.tools.map((entry) => entry.name);
}

describe("createToolsListFilter", () => {
  it("names the method whose result it is for", () => {
    expect(TOOLS_LIST_METHOD).toBe("tools/list");
  });

  it("refuses a limit that is not a positive integer", () => {
    for (const maxMessageBytes of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => createToolsListFilter({ policy: () => POLICY, maxMessageBytes })).toThrow(
        new RangeError("maxMessageBytes must be a positive integer"),
      );
    }
  });

  it("TL-01 takes a tool with an unconditional deny out of the list", () => {
    const filtering = filterFor()(response([tool("echo"), tool("shell")]));
    expect(namesOf(filtering)).toEqual(["echo"]);
    expect(filtering).toMatchObject({ hidden: 1, shown: 1, unchecked: 0, policyHash: POLICY.hash });
  });

  it("TL-02 takes a tool no rule is about out of the list", () => {
    const filtering = filterFor()(response([tool("mystery"), tool("echo"), tool("Echo")]));
    expect(namesOf(filtering)).toEqual(["echo"]);
    expect(filtering).toMatchObject({ hidden: 2, shown: 1 });
  });

  it("TL-03 TL-04 TL-05 keeps a tool that is allowed, that requires approval, or whose deny has a condition", () => {
    const filtering = filterFor()(response([tool("echo"), tool("write_file"), tool("query")]));
    expect(namesOf(filtering)).toEqual(["echo", "write_file", "query"]);
    expect(filtering).toMatchObject({ hidden: 0, shown: 3, unchecked: 0 });
  });

  it("TL-06 keeps the order and the content of the tools that stay", () => {
    const tools = [
      tool("write_file", { annotations: { destructiveHint: true } }),
      tool("shell"),
      tool("query", { inputSchema: { type: "object", properties: { sql: { type: "string" } } } }),
      tool("mystery"),
      tool("echo", { title: 'Echo "é" 🚀', _meta: { a: [1, null, true] } }),
      tool("echo"),
    ];
    const filtering = filterFor()(response(tools));
    expect(JSON.parse(lineOf(filtering))).toEqual(
      response([tools[0], tools[2], tools[4], tools[5]]),
    );
    expect(filtering).toMatchObject({ hidden: 2, shown: 4 });
  });

  it("TL-07 keeps every other member of the result and of the response, each in its place", () => {
    const line =
      '{"jsonrpc":"2.0","id":"list-1","result":{"_meta":{"trace":"t"},"tools":[{"name":"shell"},{"name":"echo"}],' +
      '"nextCursor":"page-2","ttlMs":60000,"cacheScope":"session","resultType":"complete","extra":[1,{"a":null}]},"note":"kept"}';
    const filtering = filterFor()(JSON.parse(line));
    expect(lineOf(filtering)).toBe(
      '{"jsonrpc":"2.0","id":"list-1","result":{"_meta":{"trace":"t"},"tools":[{"name":"echo"}],' +
        '"nextCursor":"page-2","ttlMs":60000,"cacheScope":"session","resultType":"complete","extra":[1,{"a":null}]},"note":"kept"}',
    );
  });

  it("TL-08 hides nothing when the policy says hide_denied_tools: false", () => {
    const filtering = filterFor(SHOW_ALL)(response([tool("shell"), tool("mystery"), tool("echo")]));
    expect(filtering).toEqual({ outcome: "relay", reason: "disabled", policyHash: SHOW_ALL.hash });
    // Not even a result that makes no sense is looked at.
    expect(filterFor(SHOW_ALL)({ jsonrpc: "2.0", id: 1, result: 7 })).toMatchObject({
      reason: "disabled",
    });
  });

  it("hides by default: a policy without settings hides denied tools", () => {
    expect(POLICY.settings.hideDeniedTools).toBe(true);
    const explicit = policyOf(
      `version: 1\ndefault: deny\nsettings:\n  hide_denied_tools: true\n${RULES}`,
    );
    expect(namesOf(filterFor(explicit)(response([tool("shell"), tool("echo")])))).toEqual(["echo"]);
  });

  it("TL-09 leaves alone a result that is not a list of tools", () => {
    const unexpected: unknown[] = [
      { jsonrpc: "2.0", id: 1, result: null },
      { jsonrpc: "2.0", id: 1, result: "tools" },
      { jsonrpc: "2.0", id: 1, result: [{ name: "shell" }] },
      { jsonrpc: "2.0", id: 1, result: {} },
      { jsonrpc: "2.0", id: 1, result: { tools: null } },
      { jsonrpc: "2.0", id: 1, result: { tools: { shell: {} } } },
      { jsonrpc: "2.0", id: 1, result: { tools: "shell" } },
      { jsonrpc: "2.0", id: 1, result: { Tools: [{ name: "shell" }] } },
      { jsonrpc: "2.0", id: 1, result: { resultType: "input_required", inputRequests: {} } },
      { jsonrpc: "2.0", id: 1 },
      [{ jsonrpc: "2.0", id: 1, result: { tools: [] } }],
      "tools",
      null,
      undefined,
      7,
    ];
    for (const message of unexpected) {
      expect(filterFor()(message)).toEqual({
        outcome: "relay",
        reason: "unexpected_shape",
        policyHash: POLICY.hash,
      });
    }
  });

  it("TL-11 filters each page by itself", () => {
    const filter = filterFor();
    const first = filter(response([tool("echo"), tool("shell")], { nextCursor: "2" }));
    const second = filter(response([tool("mystery"), tool("query")], { nextCursor: "3" }));
    const last = filter(response([tool("shell")]));
    expect(JSON.parse(lineOf(first))).toEqual(response([tool("echo")], { nextCursor: "2" }));
    expect(JSON.parse(lineOf(second))).toEqual(response([tool("query")], { nextCursor: "3" }));
    // A page left with nothing is still a page, and still says there is no further one.
    expect(lineOf(last)).toBe('{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}');
    expect(last).toMatchObject({ hidden: 1, shown: 0 });
  });

  it("TL-12 asks for the policy once per response, so the next list follows a new policy", () => {
    let current = POLICY;
    let asked = 0;
    const filter = createToolsListFilter({
      policy: () => {
        asked += 1;
        return current;
      },
      maxMessageBytes: LIMIT,
    });
    const list = response([tool("echo"), tool("shell"), tool("query")]);
    expect(namesOf(filter(list))).toEqual(["echo", "query"]);
    expect(asked).toBe(1);

    current = policyOf(
      "version: 1\ndefault: deny\nrules:\n  - id: shell-now\n    tool: shell\n    action: allow\n",
    );
    const after = filter(list);
    expect(namesOf(after)).toEqual(["shell"]);
    expect(after).toMatchObject({ policyHash: current.hash });
    expect(asked).toBe(2);

    current = SHOW_ALL;
    expect(filter(list)).toMatchObject({ outcome: "relay", reason: "disabled" });
    expect(asked).toBe(3);
  });

  it("TL-14 leaves an item without a name that is a string where it is, and counts it", () => {
    const odd: unknown[] = [
      { name: 7 },
      { name: null },
      { name: ["shell"] },
      { name: { toString: "shell" } },
      { description: "nameless" },
      { Name: "shell" },
      "shell",
      ["shell"],
      null,
      7,
      true,
    ];
    const tools = [tool("shell"), ...odd, tool("echo"), tool("mystery")];
    const filtering = filterFor()(response(tools));
    expect(JSON.parse(lineOf(filtering))).toEqual(response([...odd, tool("echo")]));
    expect(filtering).toMatchObject({
      hidden: 2,
      shown: odd.length + 1,
      unchecked: odd.length,
    });
  });

  it("reads the name from the item's own properties only", () => {
    const inherited = Object.create({ name: "echo" }) as Record<string, unknown>;
    inherited["description"] = "inherits a name";
    Object.defineProperty(Object.prototype, "name", { value: "echo", configurable: true });
    try {
      const filtering = filterFor()(response([inherited, {}, tool("shell")]));
      expect(filtering).toMatchObject({ hidden: 1, shown: 2, unchecked: 2 });
    } finally {
      delete (Object.prototype as { name?: unknown }).name;
    }
  });

  it("reads result and tools from own properties only", () => {
    Object.defineProperty(Object.prototype, "tools", {
      value: [{ name: "echo" }],
      configurable: true,
    });
    Object.defineProperty(Object.prototype, "result", {
      value: { tools: [{ name: "echo" }] },
      configurable: true,
    });
    try {
      expect(filterFor()({ jsonrpc: "2.0", id: 1, result: {} })).toMatchObject({
        outcome: "relay",
        reason: "unexpected_shape",
      });
      expect(filterFor()({ jsonrpc: "2.0", id: 1 })).toMatchObject({
        outcome: "relay",
        reason: "unexpected_shape",
      });
    } finally {
      delete (Object.prototype as { tools?: unknown }).tools;
      delete (Object.prototype as { result?: unknown }).result;
    }
  });

  it("keeps __proto__ and constructor as plain data, in the response, the result and the tools", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"__proto__":{"result":{"tools":[]}},"result":{"__proto__":{"tools":[{"name":"shell"}]},' +
      '"constructor":"c","tools":[{"name":"echo","__proto__":{"name":"shell"}},{"__proto__":{"name":"echo"}},{"name":"shell"}]}}';
    const filtering = filterFor()(JSON.parse(line));
    expect(lineOf(filtering)).toBe(
      '{"jsonrpc":"2.0","id":1,"__proto__":{"result":{"tools":[]}},"result":{"__proto__":{"tools":[{"name":"shell"}]},' +
        '"constructor":"c","tools":[{"name":"echo","__proto__":{"name":"shell"}},{"__proto__":{"name":"echo"}}]}}',
    );
    expect(filtering).toMatchObject({ hidden: 1, shown: 2, unchecked: 1 });
    expect(({} as Record<string, unknown>)["tools"]).toBeUndefined();
  });

  it("filters what the client will read: of a key written twice, only the last is left", () => {
    const line =
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"shell"}]},' +
      '"result":{"tools":[{"name":"shell"}],"tools":[{"name":"echo","name":"shell"},{"name":"shell","name":"echo"}]}}';
    const filtering = filterFor()(JSON.parse(line));
    expect(lineOf(filtering)).toBe('{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"}]}}');
  });

  it("writes the response back even when nothing is hidden", () => {
    const line =
      '{ "jsonrpc" : "2.0", "id" : 1, "result" : { "tools" : [ { "name" : "ech\\u006f", "n" : 1.0 } ] } }';
    const filtering = filterFor()(JSON.parse(line));
    expect(lineOf(filtering)).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","n":1}]}}',
    );
    expect(filtering).toMatchObject({ hidden: 0, shown: 1, unchecked: 0 });
  });

  it("compares the name exactly: no trimming, no case folding, no normalization", () => {
    const names = [
      "echo",
      "echo ",
      " echo",
      "Echo",
      "ｅｃｈｏ",
      "echo\u200b",
      "ech\u043e",
      "echo\u0000",
      "",
    ];
    expect(namesOf(filterFor()(response(names.map((name) => tool(name)))))).toEqual(["echo"]);
  });

  it("hides a name longer than the policy is ever asked about", () => {
    const allowAll = policyOf(
      'version: 1\ndefault: deny\nrules:\n  - id: all\n    tool: "*"\n    action: allow\n',
    );
    const filtering = filterFor(allowAll)(
      response([tool("a".repeat(1024)), tool("a".repeat(1025)), tool("a".repeat(100_000))]),
    );
    expect(namesOf(filtering)).toEqual(["a".repeat(1024)]);
  });

  it("writes one line without a line feed, whatever the names and descriptions hold", () => {
    const filtering = filterFor()(
      response([tool("echo", { description: "line 1\nline 2\r\n\u2028\u2029 end" })]),
    );
    if (filtering.outcome !== "replace") {
      throw new Error("expected a replacement");
    }
    expect(filtering.line.includes(0x0a)).toBe(false);
    expect(filtering.line.includes(0x0d)).toBe(false);
    expect(JSON.parse(lineOf(filtering))).toEqual(
      response([tool("echo", { description: "line 1\nline 2\r\n\u2028\u2029 end" })]),
    );
  });

  it("filters a list of exactly the most tools it takes, and leaves a longer one alone", () => {
    const most = Array.from({ length: MAX_FILTERED_TOOLS }, (_, index) =>
      index % 2 === 0 ? { name: "echo" } : { name: "shell" },
    );
    const atLimit = filterFor()(response(most));
    expect(atLimit).toMatchObject({
      outcome: "replace",
      hidden: MAX_FILTERED_TOOLS / 2,
      shown: MAX_FILTERED_TOOLS / 2,
    });
    expect(filterFor()(response([...most, { name: "shell" }]))).toEqual({
      outcome: "relay",
      reason: "too_many_tools",
      policyHash: POLICY.hash,
    });
  });

  it("leaves the list alone when, written back, it is longer than a message may be", () => {
    // `1e20` is 4 bytes as the upstream wrote it and 21 once written back.
    const line = '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","n":1e20}]}}';
    const written =
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","n":100000000000000000000}]}}';
    expect(written.length).toBeGreaterThan(line.length);
    const atLimit = filterFor(POLICY, written.length)(JSON.parse(line));
    expect(lineOf(atLimit)).toBe(written);
    expect(filterFor(POLICY, written.length - 1)(JSON.parse(line))).toEqual({
      outcome: "relay",
      reason: "too_large",
      policyHash: POLICY.hash,
    });
  });

  it("counts the limit in bytes, not in characters", () => {
    const list = response([{ name: "echo", description: "é" }]);
    const bytes = Buffer.byteLength(JSON.stringify(list), "utf8");
    expect(bytes).toBe(JSON.stringify(list).length + 1);
    expect(filterFor(POLICY, bytes)(list)).toMatchObject({ outcome: "replace" });
    expect(filterFor(POLICY, bytes - 1)(list)).toMatchObject({
      outcome: "relay",
      reason: "too_large",
    });
  });

  it("leaves the list alone when it cannot be written back", () => {
    let deep: unknown = "bottom";
    for (let level = 0; level < 200_000; level += 1) {
      deep = { deeper: deep };
    }
    expect(filterFor()(response([tool("echo", { inputSchema: deep }), tool("shell")]))).toEqual({
      outcome: "relay",
      reason: "not_serializable",
      policyHash: POLICY.hash,
    });
    const cyclic: Record<string, unknown> = { name: "echo" };
    cyclic["self"] = cyclic;
    expect(filterFor()(response([cyclic]))).toMatchObject({ reason: "not_serializable" });
    expect(filterFor()(response([{ name: "echo", big: 10n }]))).toMatchObject({
      reason: "not_serializable",
    });
  });

  it("leaves the list alone when the policy cannot be obtained or anything else throws", () => {
    const broken = createToolsListFilter({
      policy: () => {
        throw new Error("no policy");
      },
      maxMessageBytes: LIMIT,
    });
    expect(broken(response([tool("shell")]))).toEqual({
      outcome: "relay",
      reason: "failure",
      policyHash: undefined,
    });
    const hostile = {
      jsonrpc: "2.0",
      id: 1,
      get result(): unknown {
        throw new Error("boom");
      },
    };
    expect(filterFor()(hostile)).toEqual({
      outcome: "relay",
      reason: "failure",
      policyHash: undefined,
    });
  });

  it("returns frozen answers, changes nothing it was given and keeps nothing between responses", () => {
    const list = response([tool("shell"), tool("echo")]);
    const before = JSON.stringify(list);
    const filter = filterFor();
    const first = filter(list);
    const second = filter(list);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(filter({}))).toBe(true);
    expect(JSON.stringify(list)).toBe(before);
    expect(second).toEqual(first);
    expect(second).not.toBe(first);
  });
});
