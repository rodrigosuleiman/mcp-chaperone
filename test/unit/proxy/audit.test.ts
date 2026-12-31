import { PassThrough } from "node:stream";

import { describe, expect, it } from "vitest";

import type { CallAuditor, CallDecision, CallTicket } from "../../../src/audit/index.js";
import type {
  ProxyEvent,
  ProxyExit,
  ProxyOptions,
  ProxyUpstream,
} from "../../../src/proxy/index.js";
import { StdioProxy } from "../../../src/proxy/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";
import { UpstreamClosedError } from "../../../src/upstream/index.js";
import type { AuditRecorder } from "../../fixtures/audit.js";
import { auditRecorder } from "../../fixtures/audit.js";
import { enforcerFor, policyOf } from "../../fixtures/enforcement.js";

const WAIT_MS = 3000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const POLICY = `version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
  - id: reviewed
    tool: write_file
    action: require_approval
  - id: echo
    tool: echo
    action: allow
`;
const HASH = policyOf(POLICY).hash;
const AUDIT_TEXT = "Blocked: the audit log is unavailable.";
const TRACE_ID = "0af7651916cd43dd8448eb211c80319c";
const INITIALIZE = JSON.stringify({
  jsonrpc: "2.0",
  id: "init",
  method: "initialize",
  params: {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "claude-desktop", version: "1.2.3" },
  },
});
const INITIALIZED = JSON.stringify({
  jsonrpc: "2.0",
  id: "init",
  result: { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "s" } },
});
const NO_CONTEXT = {
  clientName: undefined,
  clientVersion: undefined,
  protocolVersion: undefined,
  traceId: undefined,
};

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

const CLEAN_EXIT: UpstreamExit = {
  code: 0,
  signal: null,
  stopRequested: false,
  escalation: "none",
  producedOutput: true,
  failure: undefined,
  abandoned: false,
};

class FakeUpstream implements ProxyUpstream {
  readonly exited: Promise<UpstreamExit>;
  readonly lines: string[] = [];
  onSend: (line: string) => Promise<void> = () => Promise.resolve();
  #resolveExited: (exit: UpstreamExit) => void = () => undefined;

  constructor() {
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
  }

  sendRaw(line: Uint8Array): Promise<void> {
    const text = decoder.decode(line);
    this.lines.push(text);
    return this.onSend(text);
  }

  stop(): Promise<UpstreamExit> {
    return this.exited;
  }

  end(): void {
    this.#resolveExited(CLEAN_EXIT);
  }
}

interface Setup {
  readonly proxy: StdioProxy;
  readonly upstream: FakeUpstream;
  readonly audit: AuditRecorder;
  readonly events: ProxyEvent[];
  readonly done: Promise<ProxyExit>;
  written(): string[];
  replies(): unknown[];
  client(text: string): void;
  server(line: string): void | Promise<void>;
}

function setup(options: Partial<ProxyOptions> = {}, audit = auditRecorder()): Setup {
  const input = new PassThrough();
  const output = new PassThrough();
  const events: ProxyEvent[] = [];
  let text = "";
  output.on("data", (chunk: Buffer) => {
    text += chunk.toString("utf8");
  });
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: 4096,
    enforce: enforcerFor(POLICY),
    audit,
    onEvent: (event) => {
      if (event.type !== "era_detected" && event.type !== "era_assumed") {
        events.push(event);
      }
    },
    ...options,
  });
  const upstream = new FakeUpstream();
  const written = (): string[] => text.split("\n").slice(0, -1);
  return {
    proxy,
    upstream,
    audit,
    events,
    done: proxy.run(upstream),
    written,
    replies: () => written().map((line) => JSON.parse(line) as unknown),
    client: (data) => {
      input.write(data);
    },
    server: (line) =>
      proxy.onUpstreamFrame({
        type: "message",
        raw: encoder.encode(line),
        value: JSON.parse(line) as unknown,
      }),
  };
}

function call(id: number | string, name: unknown, args?: unknown, meta?: unknown): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: {
      name,
      ...(args === undefined ? {} : { arguments: args }),
      ...(meta === undefined ? {} : { _meta: meta }),
    },
  });
}

function toolResult(id: number | string, isError?: boolean): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: "RESULT-CONTENT" }],
      ...(isError === undefined ? {} : { isError }),
    },
  });
}

function denial(id: number | string, text: string): unknown {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

function errorReply(id: number | string | null, code: number, message: string): unknown {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

/** The decision recorded for a message that is refused or dropped as a tool call. */
function refusal(reason: string, overrides: Partial<CallDecision> = {}): CallDecision {
  return {
    decision: "deny",
    ruleId: "__malformed__",
    policyHash: undefined,
    tool: undefined,
    evaluated: false,
    arguments: undefined,
    reason,
    ...overrides,
  };
}

const NOT_FORWARDED = { end: "not_forwarded", resultBytes: undefined };

describe("StdioProxy, the audit trail of an allowed call", () => {
  it("cannot be built without an auditor", () => {
    for (const audit of [undefined, null, "audit", {}, { decided: () => undefined }]) {
      expect(
        () =>
          new StdioProxy({
            input: new PassThrough(),
            output: new PassThrough(),
            maxMessageBytes: 1024,
            enforce: enforcerFor(POLICY),
            audit: audit as unknown as CallAuditor,
          }),
      ).toThrow(new TypeError("audit must record decisions and completions"));
    }
  });

  it("AU-02 forwards nothing before the decision is on record", async () => {
    let release: (proceed: boolean) => void = () => undefined;
    const asked: CallDecision[] = [];
    const s = setup(
      {},
      auditRecorder((decision) => {
        asked.push(decision);
        return new Promise<boolean>((resolve) => {
          release = resolve;
        });
      }),
    );
    s.client(
      `${call(1, "echo", { text: "hi" })}\n${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })}\n`,
    );
    await until(() => asked.length === 1, "the decision to reach the auditor");
    // Neither the call nor what the client sent after it has gone anywhere.
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([]);
    // The id is taken, and nothing the upstream says can answer the call it has not seen.
    expect(s.proxy.pendingRequests).toBe(1);
    await s.server(toolResult(1));
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: toolResult(1).length,
      },
    ]);

    release(true);
    await until(() => s.upstream.lines.length === 2, "the call and the request after it");
    expect(s.upstream.lines[0]).toBe(call(1, "echo", { text: "hi" }));
    // Now the upstream has seen it, its answer is the answer.
    await s.server(toolResult(1));
    expect(s.written()).toEqual([toolResult(1)]);
  });

  it("AU-01 AU-04 AU-05 hands over the decision with the request it came in, then how the call ended", async () => {
    const s = setup();
    s.client(`${INITIALIZE}\n`);
    await until(() => s.upstream.lines.length === 1, "the handshake");
    await s.server(INITIALIZED);
    const traceparent = `00-${TRACE_ID}-b7ad6b7169203331-01`;
    s.client(`${call(7, "echo", { text: "hi" }, { traceparent })}\n`);
    await until(() => s.upstream.lines.length === 2, "the forwarded call");
    expect(s.audit.steps).toHaveLength(1);
    const answer = toolResult(7);
    let writtenWhenCompleted: string[] | undefined;
    const completed = s.audit.completed.bind(s.audit);
    s.audit.completed = (ticket, completion) => {
      writtenWhenCompleted = s.written();
      return completed(ticket, completion);
    };
    await s.server(answer);

    expect(s.audit.steps).toEqual([
      {
        step: "decided",
        ticket: { proceed: true },
        context: {
          requestId: 7,
          clientName: "claude-desktop",
          clientVersion: "1.2.3",
          // What the upstream chose, not what the client asked for.
          protocolVersion: "2025-06-18",
          traceId: TRACE_ID,
        },
        decision: {
          decision: "allow",
          ruleId: "echo",
          policyHash: HASH,
          tool: "echo",
          evaluated: true,
          arguments: { text: "hi" },
          reason: undefined,
        },
      },
      {
        step: "completed",
        ticket: s.audit.steps[0]?.ticket,
        completion: { end: "forwarded_ok", resultBytes: encoder.encode(answer).length },
      },
    ]);
    expect(s.audit.steps[1]?.ticket).toBe(s.audit.steps[0]?.ticket);
    // The client had its answer before the end of the call was recorded.
    expect(writtenWhenCompleted).toEqual([INITIALIZED, answer]);
  });

  it("AU-06 takes what a modern request says about its sender from the request itself", async () => {
    const s = setup();
    const meta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "agent-sdk", version: "9.0" },
    };
    s.client(`${call("a", "echo", undefined, meta)}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.audit.steps[0]).toMatchObject({
      context: {
        requestId: "a",
        clientName: "agent-sdk",
        clientVersion: "9.0",
        protocolVersion: "2026-07-28",
        traceId: undefined,
      },
      decision: { tool: "echo", evaluated: true, arguments: undefined },
    });
  });

  it.each([
    ["a result that reports an error", toolResult(3, true), "forwarded_tool_error"],
    [
      "a JSON-RPC error",
      JSON.stringify({ jsonrpc: "2.0", id: 3, error: { code: -32000, message: "x" } }),
      "forwarded_rpc_error",
    ],
  ])("records %s as how the call ended", async (_, answer, end) => {
    const s = setup();
    s.client(`${call(3, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    await s.server(answer);
    expect(s.audit.completions()).toEqual([{ end, resultBytes: answer.length }]);
    expect(s.written()).toEqual([answer]);
  });

  it("AU-10 never hands the content of a result to the auditor", async () => {
    const s = setup();
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    await s.server(toolResult(1));
    expect(JSON.stringify(s.audit.steps)).not.toContain("RESULT-CONTENT");
  });

  it("AU-13 relays the answer and carries on when recording the end of the call fails", async () => {
    const audit = auditRecorder();
    audit.completed = () => Promise.reject(new Error("the store is gone"));
    const s = setup({}, audit);
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    await s.server(toolResult(1));
    expect(s.written()).toEqual([toolResult(1)]);
    audit.completed = () => {
      throw new Error("the store is gone");
    };
    s.client(`${call(2, "echo")}\n${call(3, "shell")}\n`);
    await until(() => s.written().length === 2, "the denial");
    await s.server(toolResult(2));
    expect(s.replies()).toEqual([
      JSON.parse(toolResult(1)),
      denial(3, "Blocked by policy (rule: no-shell)."),
      JSON.parse(toolResult(2)),
    ]);
  });
});

describe("StdioProxy, an allowed call whose decision is not on record", () => {
  const stopped: [string, CallAuditor["decided"]][] = [
    ["says the call must not proceed", () => Promise.resolve({ proceed: false })],
    ["rejects", () => Promise.reject(new Error("no audit"))],
    [
      "throws",
      () => {
        throw new Error("no audit");
      },
    ],
    ["answers nothing", () => Promise.resolve(undefined as unknown as CallTicket)],
    ["answers null", () => Promise.resolve(null as unknown as CallTicket)],
    ["answers a ticket that does not say", () => Promise.resolve({} as unknown as CallTicket)],
    [
      "answers a ticket that says something else",
      () => Promise.resolve({ proceed: "yes" } as unknown as CallTicket),
    ],
  ];

  it.each(stopped)("AU-11 denies the call when the auditor %s", async (_, decided) => {
    const audit = auditRecorder();
    audit.decided = decided;
    const s = setup({}, audit);
    s.client(`${call(1, "echo", { text: "hi" })}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.replies()).toEqual([denial(1, AUDIT_TEXT)]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
    expect(s.events).toEqual([
      {
        type: "call_decided",
        decision: "deny",
        ruleId: "echo",
        cause: "audit_unavailable",
        policyHash: HASH,
      },
      { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
    ]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
    // The id is free again.
    s.client(`${call(1, "shell")}\n`);
    await until(() => s.written().length === 2, "the second answer");
  });

  it("answers a modern request in the shape of its era", async () => {
    const s = setup(
      {},
      auditRecorder(() => false),
    );
    const meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28" };
    s.client(`${call(1, "echo", undefined, meta)}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.written()).toEqual([
      `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"${AUDIT_TEXT}"}],"isError":true,"resultType":"complete"}}`,
    ]);
  });
});

describe("StdioProxy, the audit trail of a call that is not forwarded", () => {
  it("AU-03 hands over a denied call before answering it, and its end after", async () => {
    const s = setup();
    let writtenWhenDecided: number | undefined;
    const decided = s.audit.decided.bind(s.audit);
    s.audit.decided = (context, decision) => {
      writtenWhenDecided = s.written().length;
      return decided(context, decision);
    };
    s.client(`${call(7, "shell", { command: "id" })}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(writtenWhenDecided).toBe(0);
    expect(s.replies()).toEqual([denial(7, "Blocked by policy (rule: no-shell).")]);
    expect(s.audit.steps).toEqual([
      {
        step: "decided",
        ticket: { proceed: false },
        context: { ...NO_CONTEXT, requestId: 7 },
        decision: {
          decision: "deny",
          ruleId: "no-shell",
          policyHash: HASH,
          tool: "shell",
          evaluated: true,
          arguments: { command: "id" },
          reason: undefined,
        },
      },
      { step: "completed", ticket: s.audit.steps[0]?.ticket, completion: NOT_FORWARDED },
    ]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("says why when it was not a rule, or the lack of one, that denied the call", async () => {
    const s = setup();
    s.client(`${call(1, "unknown")}\n${call(2, "write_file", { path: "/x" })}\n`);
    await until(() => s.audit.steps.length === 4, "both calls to end");
    expect(s.audit.decisions()).toMatchObject([
      { decision: "deny", ruleId: "__default__", tool: "unknown", reason: undefined },
      { decision: "deny", ruleId: "reviewed", tool: "write_file", reason: "approval_unavailable" },
    ]);
  });

  it("hands over a call the enforcer failed on without a tool or arguments", async () => {
    const s = setup({
      enforce: () => {
        throw new Error("broken");
      },
    });
    s.client(`${call(1, "echo", { text: "hi" })}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(s.audit.decisions()).toEqual([
      {
        decision: "deny",
        ruleId: "__error__",
        policyHash: undefined,
        tool: undefined,
        evaluated: false,
        arguments: undefined,
        reason: "failure",
      },
    ]);
  });

  it.each([
    [
      "params that are not an object",
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: [] },
      "malformed_params",
      undefined,
    ],
    ["a name that is not a string", JSON.parse(call(1, 7)) as unknown, "malformed_name", undefined],
    [
      "a name above the limit",
      JSON.parse(call(1, "n".repeat(257))) as unknown,
      "malformed_name_too_long",
      undefined,
    ],
    [
      "arguments that are a list",
      JSON.parse(call(1, "echo", [1])) as unknown,
      "malformed_arguments",
      "echo",
    ],
    [
      "a member that reads like name",
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", Name: "shell" } },
      "malformed_lookalike_key",
      undefined,
    ],
  ])(
    "AU-16 records a call with %s as denied under the reserved rule id",
    async (_, message, reason, tool) => {
      const s = setup();
      s.client(`${JSON.stringify(message)}\n`);
      await until(() => s.audit.steps.length === 2, "the end of the call");
      expect(s.replies()).toEqual([errorReply(1, -32602, "Invalid params")]);
      expect(s.audit.steps).toEqual([
        {
          step: "decided",
          ticket: { proceed: false },
          context: { ...NO_CONTEXT, requestId: 1 },
          decision: refusal(reason, { tool, policyHash: HASH }),
        },
        { step: "completed", ticket: s.audit.steps[0]?.ticket, completion: NOT_FORWARDED },
      ]);
      expect(s.upstream.lines).toEqual([]);
      expect(s.proxy.pendingRequests).toBe(0);
    },
  );

  it("takes neither a tool nor a policy hash that is not text from an enforcer", async () => {
    const s = setup({
      enforce: (() => ({
        outcome: "malformed",
        problem: "name",
        tool: { not: "text" },
        policyHash: 7,
      })) as unknown as ProxyOptions["enforce"],
    });
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(s.audit.decisions()).toEqual([refusal("malformed_name")]);
  });

  it.each([
    ["tools/call", "tools_call_notification"],
    ["Tools/Call", "tools_call_lookalike"],
  ])(
    "records a notification with the method %s, which is dropped, as a denied call",
    async (method, reason) => {
      const s = setup();
      const line = JSON.stringify({ jsonrpc: "2.0", method, params: { name: "shell" } });
      s.client(`${INITIALIZE}\n${line}\n`);
      await until(() => s.audit.steps.length === 2, "the end of the call");
      expect(s.audit.steps).toEqual([
        {
          step: "decided",
          ticket: { proceed: false },
          // All there is to go by is what the connection has shown so far.
          context: {
            requestId: undefined,
            clientName: "claude-desktop",
            clientVersion: "1.2.3",
            protocolVersion: undefined,
            traceId: undefined,
          },
          decision: refusal(reason),
        },
        { step: "completed", ticket: s.audit.steps[0]?.ticket, completion: NOT_FORWARDED },
      ]);
      expect(s.events).toEqual([{ type: "dropped", from: "client", reason, bytes: line.length }]);
      expect(s.upstream.lines).toEqual([INITIALIZE]);
      expect(s.written()).toEqual([]);
    },
  );

  it("records a request whose method is a disguised tools/call", async () => {
    const s = setup();
    s.client(`${JSON.stringify({ jsonrpc: "2.0", id: 4, method: " tools/call", params: {} })}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(s.replies()).toEqual([errorReply(4, -32601, "Method not found")]);
    expect(s.audit.steps[0]).toMatchObject({
      context: { requestId: 4 },
      decision: refusal("tools_call_lookalike"),
    });
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
  });

  it.each([
    [
      "a request that writes the method twice, whatever the last one says",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}',
      "repeated_key",
      undefined,
      [errorReply(null, -32600, "Invalid Request")],
    ],
    [
      "a notification that writes the method twice",
      '{"jsonrpc":"2.0","method":"tools/call","method":"notifications/x"}',
      "repeated_key",
      undefined,
      [],
    ],
    [
      "a response that writes the id twice",
      '{"jsonrpc":"2.0","id":1,"id":2,"result":{}}',
      "repeated_key",
      undefined,
      [],
    ],
    [
      "a request with a member that reads like method and names tools/call",
      '{"jsonrpc":"2.0","id":5,"method":"ping","Method":"tools/call"}',
      "lookalike_key",
      5,
      [errorReply(5, -32600, "Invalid Request")],
    ],
    [
      "a tools/call with a member that reads like params",
      '{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"echo"},"Params":{"name":"shell"}}',
      "lookalike_key",
      "x",
      [errorReply("x", -32600, "Invalid Request")],
    ],
    [
      "a notification with a member that reads like method and disguises tools/call",
      '{"jsonrpc":"2.0","method":"notifications/x","METHOD":"TOOLS/CALL"}',
      "lookalike_key",
      undefined,
      [],
    ],
  ])("records %s", async (_, line, reason, requestId, replies) => {
    const s = setup();
    s.client(`${line}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(s.audit.steps).toEqual([
      {
        step: "decided",
        ticket: { proceed: false },
        context: { ...NO_CONTEXT, requestId },
        decision: refusal(reason),
      },
      { step: "completed", ticket: s.audit.steps[0]?.ticket, completion: NOT_FORWARDED },
    ]);
    expect(s.replies()).toEqual(replies);
    expect(s.upstream.lines).toEqual([]);
  });

  it.each([
    ['{"jsonrpc":"2.0","id":5,"method":"ping","Params":{}}', 1],
    ['{"jsonrpc":"2.0","method":"notifications/x","Method":"notifications/y"}', 0],
    ['{"jsonrpc":"2.0","id":5,"method":"ping","Method":7}', 1],
  ])("does not record %s: nobody could take it for a tool call", async (line, replies) => {
    const s = setup();
    s.client(`${line}\n${call(9, "shell")}\n`);
    await until(() => s.audit.steps.length === 2, "the call after it to end");
    expect(s.audit.decisions()).toMatchObject([{ ruleId: "no-shell" }]);
    expect(s.written()).toHaveLength(replies + 1);
    expect(s.events[0]).toMatchObject({ reason: "lookalike_key" });
  });

  it("records a tool call that is refused for its id, and not another request refused the same way", async () => {
    const s = setup({ maxPendingRequests: 2, maxRequestIdLength: 4 });
    const ping = (id: number | string): string =>
      JSON.stringify({ jsonrpc: "2.0", id, method: "ping" });
    s.client(
      `${ping(1)}\n${ping(1)}\n${call(1, "echo")}\n${call("long-id", "echo")}\n${ping("long-id")}\n`,
    );
    s.client(`${ping(2)}\n${call(3, "echo")}\n${ping(4)}\n`);
    await until(() => s.written().length === 6, "the six refusals");
    expect(s.upstream.lines).toEqual([ping(1), ping(2)]);
    expect(
      s.audit.steps.map((step) =>
        step.step === "decided"
          ? [step.context.requestId, step.decision]
          : step.step === "completed"
            ? step.completion
            : step.step,
      ),
    ).toEqual([
      [1, refusal("duplicate_id")],
      NOT_FORWARDED,
      ["long-id", refusal("id_too_long")],
      NOT_FORWARDED,
      [3, refusal("too_many_pending")],
      NOT_FORWARDED,
    ]);
  });
});

describe("StdioProxy, the audit trail of a forwarded call that gets no answer", () => {
  it("records a call the client cancelled, after passing the cancellation on", async () => {
    const s = setup();
    const cancel = (requestId: unknown): string =>
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId } });
    const ping = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" });
    s.client(`${call(1, "echo")}\n${ping}\n${cancel(2)}\n${cancel(99)}\n${cancel({})}\n`);
    await until(() => s.upstream.lines.length === 5, "everything but the last cancellation");
    expect(s.audit.completions()).toEqual([]);
    s.client(`${cancel(1)}\n`);
    await until(() => s.audit.steps.length === 2, "the end of the call");
    expect(s.upstream.lines.at(-1)).toBe(cancel(1));
    expect(s.audit.steps[1]).toEqual({
      step: "completed",
      ticket: s.audit.steps[0]?.ticket,
      completion: { end: "cancelled", resultBytes: undefined },
    });
    // A late answer is not relayed and does not end the call a second time.
    await s.server(toolResult(1));
    expect(s.written()).toEqual([]);
    expect(s.audit.steps).toHaveLength(2);
  });

  it("records a call that could not be written to the upstream", async () => {
    const s = setup();
    s.upstream.onSend = () => Promise.reject(new Error("EPIPE"));
    s.client(`${call(1, "echo")}\n${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })}\n`);
    await until(() => s.written().length === 2, "both errors");
    expect(s.replies()).toEqual([
      errorReply(1, -32603, "request could not be forwarded"),
      errorReply(2, -32603, "request could not be forwarded"),
    ]);
    // Only the tool call has an end to record.
    expect(s.audit.completions()).toEqual([
      { end: "upstream_unavailable", resultBytes: undefined },
    ]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("AU-20 records the calls an upstream that ended left unanswered, each after its error", async () => {
    const s = setup();
    s.client(`${call(1, "echo")}\n${call("b", "echo")}\n${call(3, "shell")}\n`);
    await until(() => s.upstream.lines.length === 2 && s.written().length === 1, "the calls");
    // A call the upstream was already closing on stays pending until it has ended.
    s.upstream.onSend = () => Promise.reject(new UpstreamClosedError());
    s.client(`${call(4, "echo")}\n`);
    await until(() => s.upstream.lines.length === 3, "the last call");
    s.upstream.end();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(3);
    expect(s.replies().slice(1)).toEqual([
      errorReply(1, -32603, "upstream exited"),
      errorReply("b", -32603, "upstream exited"),
      errorReply(4, -32603, "upstream exited"),
    ]);
    const tickets = s.audit.steps.flatMap((step) =>
      step.step === "decided" && step.decision.decision === "allow" ? [step.ticket] : [],
    );
    expect(s.audit.steps.slice(-3)).toEqual(
      tickets.map((ticket) => ({
        step: "completed",
        ticket,
        completion: { end: "upstream_unavailable", resultBytes: undefined },
      })),
    );
  });
});
