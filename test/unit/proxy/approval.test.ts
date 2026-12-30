import { PassThrough } from "node:stream";

import { describe, expect, it } from "vitest";

import { createApprovalGate } from "../../../src/approval/index.js";
import type {
  ApprovalAnswer,
  ApprovalAsk,
  ApprovalAskOptions,
  ApprovalGate,
} from "../../../src/approval/index.js";
import type { CallDecision } from "../../../src/audit/index.js";
import type { ToolCallEnforcer } from "../../../src/enforcement/index.js";
import type {
  ProxyEvent,
  ProxyExit,
  ProxyOptions,
  ProxyUpstream,
} from "../../../src/proxy/index.js";
import {
  APPROVAL_PROGRESS_MESSAGE,
  DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS,
  MAX_PROGRESS_TOKEN_LENGTH,
  PROGRESS_METHOD,
  StdioProxy,
} from "../../../src/proxy/index.js";
import { createRedactor } from "../../../src/redaction/index.js";
import { createMemoryStore } from "../../../src/store/index.js";
import type { Approval } from "../../../src/store/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";
import type { AuditRecorder, AuditRecorderOptions } from "../../fixtures/audit.js";
import { auditRecorder } from "../../fixtures/audit.js";
import { enforcerFor, policyOf } from "../../fixtures/enforcement.js";

const WAIT_MS = 3000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const POLICY = `version: 1
default: deny
rules:
  - id: reviewed
    tool: write_file
    action: require_approval
    approval:
      reason: Writes are reviewed.
      wait_seconds: 30
      approvers: [bob]
  - id: echo
    tool: echo
    action: allow
`;
const HASH = policyOf(POLICY).hash;
/** The same tools, with writes denied outright. */
const DENYING_POLICY = `version: 1
default: deny
rules:
  - id: no-writes
    tool: write_file
    action: deny
    message: Writes are closed for today.
  - id: echo
    tool: echo
    action: allow
`;
/** The same tools, with writes allowed. */
const ALLOWING_POLICY = `version: 1
default: deny
rules:
  - id: writes
    tool: write_file
    action: allow
`;
const APPROVAL_ID = "00000000-0000-4000-8000-0000000000a1";
const AUDIT_TEXT = "Blocked: the audit log is unavailable.";
const STORE_TEXT =
  "Blocked: this action requires human approval and the approval store is unavailable.";
const NOT_FORWARDED = { end: "not_forwarded", resultBytes: undefined };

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

/** Lets everything that is ready to run, run: what has not happened by then was not about to. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 20; turn += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

/**
 * Resolves once a one-millisecond timer has fired this many times: by then a
 * proxy that reports progress every millisecond had as many chances to.
 */
function intervals(count: number): Promise<void> {
  return new Promise((resolve) => {
    let fired = 0;
    const timer = setInterval(() => {
      fired += 1;
      if (fired >= count) {
        clearInterval(timer);
        resolve();
      }
    }, 1);
  });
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
  stops = 0;
  #resolveExited: (exit: UpstreamExit) => void = () => undefined;

  constructor() {
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
  }

  sendRaw(line: Uint8Array): Promise<void> {
    this.lines.push(decoder.decode(line));
    return Promise.resolve();
  }

  stop(): Promise<UpstreamExit> {
    this.stops += 1;
    return this.exited;
  }

  end(): void {
    this.#resolveExited(CLEAN_EXIT);
  }
}

/** One call of `ask`, held until the test answers it. */
interface Asked {
  readonly ask: ApprovalAsk;
  readonly signal: AbortSignal;
  /** Tells the proxy the approval was created. Resolves with what the proxy says to that. */
  requested(id?: string): Promise<boolean>;
  answer(answer: ApprovalAnswer): void;
}

interface FakeGate extends ApprovalGate {
  readonly asked: Asked[];
}

/**
 * A gate the test answers by hand. Like the real one, it ends a wait whose
 * call was withdrawn: `cancelled`, with the id of the approval if there is
 * one. A `deaf` one does not, and waits for the test whatever happens.
 */
function fakeGate(deaf = false): FakeGate {
  const asked: Asked[] = [];
  return {
    asked,
    ask: (ask: ApprovalAsk, options: ApprovalAskOptions) =>
      new Promise<ApprovalAnswer>((resolve) => {
        let approvalId: string | undefined;
        const withdrawn = (): void => {
          if (!deaf) {
            resolve({ outcome: "cancelled", approvalId });
          }
        };
        options.signal.addEventListener("abort", withdrawn);
        if (options.signal.aborted) {
          withdrawn();
        }
        asked.push({
          ask,
          signal: options.signal,
          requested: (id = APPROVAL_ID) => {
            approvalId = id;
            return options.onRequested({ id } as Approval);
          },
          answer: resolve,
        });
      }),
  };
}

interface Setup {
  readonly proxy: StdioProxy;
  readonly upstream: FakeUpstream;
  readonly audit: AuditRecorder;
  readonly gate: FakeGate;
  readonly events: ProxyEvent[];
  readonly done: Promise<ProxyExit>;
  readonly input: PassThrough;
  written(): string[];
  replies(): unknown[];
  client(text: string): void;
  server(line: string): void | Promise<void>;
  /** The ask of the next call that requires approval, once the proxy made it. */
  nextAsk(): Promise<Asked>;
  /** The same, with the approval created and on record. */
  waiting(): Promise<Asked>;
}

function setup(
  options: Partial<ProxyOptions> = {},
  recorder: AuditRecorderOptions & { decide?: (decision: CallDecision) => boolean } = {},
): Setup {
  const input = new PassThrough();
  const output = new PassThrough();
  const events: ProxyEvent[] = [];
  let text = "";
  output.on("data", (chunk: Buffer) => {
    text += chunk.toString("utf8");
  });
  const audit = auditRecorder(recorder.decide, recorder);
  const gate = (options.approvals as FakeGate | undefined) ?? fakeGate();
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: 4096,
    enforce: enforcerFor(POLICY, { store: "postgres" }),
    audit,
    approvals: gate,
    onEvent: (event) => {
      if (event.type !== "era_detected" && event.type !== "era_assumed") {
        events.push(event);
      }
    },
    ...options,
  });
  const upstream = new FakeUpstream();
  const written = (): string[] => text.split("\n").slice(0, -1);
  let taken = 0;
  const nextAsk = async (): Promise<Asked> => {
    const index = taken;
    taken += 1;
    return until(() => gate.asked[index], "the gate to be asked");
  };
  return {
    proxy,
    upstream,
    audit,
    gate,
    events,
    input,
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
    nextAsk,
    waiting: async () => {
      const asked = await nextAsk();
      expect(await asked.requested()).toBe(true);
      return asked;
    },
  };
}

function call(id: number | string, name: string, args?: unknown, meta?: unknown): string {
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

function toolResult(id: number | string): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text: "RESULT-CONTENT" }] },
  });
}

function cancellation(requestId: number | string): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    method: "notifications/cancelled",
    params: { requestId, reason: "the user gave up" },
  });
}

function denial(id: number | string, text: string): unknown {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

function errorReply(id: number | string | null, code: number, message: string): unknown {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

const WRITE = { path: "/tmp/report.txt", content: "hello" };

describe("StdioProxy, options about approvals", () => {
  const base = {
    input: new PassThrough(),
    output: new PassThrough(),
    maxMessageBytes: 4096,
    enforce: enforcerFor(POLICY),
    audit: auditRecorder(),
  };

  it("takes nothing that is not an approval gate", () => {
    expect(() => new StdioProxy({ ...base, approvals: {} as unknown as ApprovalGate })).toThrow(
      new TypeError("approvals must be an approval gate"),
    );
  });

  it.each([0, -1, 1.5, NaN, 2_147_483_648])(
    "takes no progress interval of %d milliseconds",
    (approvalProgressIntervalMs) => {
      expect(() => new StdioProxy({ ...base, approvalProgressIntervalMs })).toThrow(
        new RangeError("approvalProgressIntervalMs must be a positive integer"),
      );
    },
  );

  it("reports progress every ten seconds unless told otherwise", () => {
    expect(DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS).toBe(10_000);
    expect(PROGRESS_METHOD).toBe("notifications/progress");
  });
});

describe("StdioProxy, a call that requires approval", () => {
  it("AW-01 asks a human about the call as it was evaluated, forwards nothing and keeps the id taken", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    expect(asked.ask).toEqual({
      tool: "write_file",
      arguments: WRITE,
      ruleId: "reviewed",
      policyHash: HASH,
      reason: "Writes are reviewed.",
      waitSeconds: 30,
      approvers: ["bob"],
    });
    expect(s.proxy.waitingForApproval).toBe(1);
    expect(s.proxy.pendingRequests).toBe(1);
    expect(s.events).toEqual([
      {
        type: "call_decided",
        decision: "require_approval",
        ruleId: "reviewed",
        cause: undefined,
        policyHash: HASH,
      },
      { type: "approval_requested", approvalId: APPROVAL_ID },
    ]);
    // Asking was put on record before anybody was asked, and then that somebody was.
    expect(s.audit.steps.map((step) => step.step)).toEqual(["decided", "approval_requested"]);
    expect(s.audit.decisions()).toEqual([
      {
        decision: "require_approval",
        ruleId: "reviewed",
        policyHash: HASH,
        tool: "write_file",
        evaluated: true,
        arguments: WRITE,
        reason: undefined,
      },
    ]);
    expect(s.audit.steps[1]).toMatchObject({ approval: { id: APPROVAL_ID } });

    // The id is taken: a second request with it is refused, and the upstream cannot answer it.
    s.client(`${call(1, "echo", {})}\n`);
    await until(() => s.replies().length === 1, "the refusal");
    expect(s.replies()).toEqual([errorReply(1, -32600, "Invalid Request")]);
    await s.server(toolResult(1));
    expect(s.events.at(-1)).toMatchObject({ type: "dropped", reason: "unsolicited_response" });
    expect(s.upstream.lines).toEqual([]);
    expect(s.replies()).toHaveLength(1);
  });

  it("AW-02 AW-27 approved during the wait: what is forwarded is the request as it was evaluated, and the answer goes back", async () => {
    const s = setup();
    // Keys repeated and in an odd order: what goes out is what the policy read.
    s.client(
      '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"path":"/etc/passwd","path":"/tmp/report.txt"},"name":"write_file"}}\n',
    );
    const asked = await s.waiting();
    expect(asked.ask.arguments).toEqual({ path: "/tmp/report.txt" });
    expect(s.upstream.lines).toEqual([]);
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.upstream.lines.length === 1, "the call to be forwarded");
    expect(s.upstream.lines).toEqual([
      '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"path":"/tmp/report.txt"},"name":"write_file"}}',
    ]);
    expect(s.proxy.waitingForApproval).toBe(0);
    expect(s.written()).toEqual([]);
    await s.server(toolResult(7));
    expect(s.written()).toEqual([toolResult(7)]);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    // The grant is on record before the call is sent, and the call ends as a forwarded one.
    expect(s.audit.steps.map((step) => step.step)).toEqual([
      "decided",
      "approval_requested",
      "approval_settled",
      "completed",
    ]);
    expect(s.audit.settlements()).toEqual([{ status: "granted", approvalId: APPROVAL_ID }]);
    expect(s.audit.completions()).toEqual([
      { end: "forwarded_ok", resultBytes: toolResult(7).length },
    ]);
    const tickets = new Set(s.audit.steps.map((step) => step.ticket));
    expect(tickets.size).toBe(1);
    expect(s.events.slice(2)).toEqual([
      { type: "approval_settled", outcome: "granted", approvalId: APPROVAL_ID },
      { type: "call_completed", outcome: "forwarded_ok", resultBytes: toolResult(7).length },
    ]);
  });

  it.each([
    [
      "AW-03 denied",
      { outcome: "denied", approvalId: APPROVAL_ID },
      `A human reviewer denied this action (approval: ${APPROVAL_ID}).`,
      { status: "denied", approvalId: APPROVAL_ID },
    ],
    [
      "AW-04 still pending when the wait is over",
      { outcome: "pending", approvalId: APPROVAL_ID },
      `This action requires human approval and is still pending (approval: ${APPROVAL_ID}). ` +
        "Do not change the arguments. Retry the exact same call after it has been approved.",
      { status: "pending", approvalId: APPROVAL_ID },
    ],
    [
      "closed without a decision",
      { outcome: "closed", approvalId: APPROVAL_ID },
      `The approval request for this action ended without a decision (approval: ${APPROVAL_ID}). ` +
        "Retry the exact same call to ask again.",
      { status: "expired", approvalId: APPROVAL_ID },
    ],
    [
      "AW-32 lost to a store that cannot be reached",
      { outcome: "unavailable", approvalId: APPROVAL_ID },
      STORE_TEXT,
      { status: "refused", reason: "approval_unavailable", approvalId: APPROVAL_ID },
    ],
  ] as const)(
    "%s: the client is told so, nothing is forwarded and the id is free again",
    async (_name, answer, text, settlement) => {
      const s = setup();
      s.client(`${call(1, "write_file", WRITE)}\n`);
      const asked = await s.waiting();
      asked.answer(answer);
      await until(() => s.replies().length === 1, "the answer");
      expect(s.replies()).toEqual([denial(1, text)]);
      await until(() => s.audit.completions().length === 1, "the call to be completed");
      expect(s.audit.settlements()).toEqual([settlement]);
      expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
      expect(s.upstream.lines).toEqual([]);
      expect(s.proxy.waitingForApproval).toBe(0);
      expect(s.proxy.pendingRequests).toBe(0);
      expect(s.events.slice(2)).toEqual([
        { type: "approval_settled", outcome: answer.outcome, approvalId: APPROVAL_ID },
        { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
      ]);
      // Nothing the client sent is repeated to it.
      expect(JSON.stringify(s.replies())).not.toMatch(/write_file|report|hello/);
      // The id can be used again.
      s.client(`${call(1, "echo", {})}\n`);
      await until(() => s.upstream.lines.length === 1, "the next call with the id");
    },
  );

  it("a call that waits counts as a pending request: with the table full, the next request is refused", async () => {
    const s = setup({ maxPendingRequests: 2 });
    s.client(`${call(1, "write_file", WRITE)}\n${call(2, "write_file", { n: 2 })}\n`);
    await s.waiting();
    await s.waiting();
    expect(s.proxy.pendingRequests).toBe(2);
    s.client(`${call(3, "write_file", { n: 3 })}\n`);
    await until(() => s.replies().length === 1, "the refusal");
    expect(s.replies()).toEqual([errorReply(3, -32603, "too many pending requests")]);
    expect(s.gate.asked).toHaveLength(2);
    expect(s.proxy.waitingForApproval).toBe(2);
  });

  it("AW-16 too many approvals pending: the client is told to try later, and nobody was asked", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n`);
    (await s.nextAsk()).answer({ outcome: "limit", approvalId: undefined });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([
      denial(1, "Too many actions are already waiting for approval. Try again later."),
    ]);
    expect(s.audit.settlements()).toEqual([
      { status: "refused", reason: "approval_limit", approvalId: undefined },
    ]);
    expect(s.audit.steps.map((step) => step.step)).toEqual([
      "decided",
      "approval_settled",
      "completed",
    ]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("answers in the shape of the request's era", async () => {
    const s = setup();
    s.client(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "write_file",
          arguments: {},
          _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
        },
      })}\n`,
    );
    (await s.waiting()).answer({ outcome: "denied", approvalId: APPROVAL_ID });
    await until(() => s.replies().length === 1, "the answer");
    expect(s.replies()[0]).toMatchObject({ result: { isError: true, resultType: "complete" } });
  });

  it("AW-22 a call that waits holds nothing else back, in either direction, and calls wait side by side", async () => {
    const s = setup();
    const ping = JSON.stringify({ jsonrpc: "2.0", id: "p", method: "ping" });
    const note = JSON.stringify({ jsonrpc: "2.0", method: "notifications/message", params: {} });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const first = await s.waiting();
    s.client(`${call(2, "echo", { text: "hi" })}\n${ping}\n${call(3, "write_file", { n: 3 })}\n`);
    const second = await s.waiting();
    expect(s.upstream.lines).toEqual([call(2, "echo", { text: "hi" }), ping]);
    await s.server(toolResult(2));
    await s.server(note);
    await s.server(JSON.stringify({ jsonrpc: "2.0", id: "p", result: {} }));
    expect(s.written()).toEqual([
      toolResult(2),
      note,
      JSON.stringify({ jsonrpc: "2.0", id: "p", result: {} }),
    ]);
    expect(s.proxy.waitingForApproval).toBe(2);
    // The one asked last is answered first: neither waits for the other.
    second.answer({ outcome: "granted", approvalId: "00000000-0000-4000-8000-0000000000a3" });
    await until(() => s.upstream.lines.length === 3, "the approved call");
    expect(s.upstream.lines[2]).toBe(call(3, "write_file", { n: 3 }));
    expect(s.proxy.waitingForApproval).toBe(1);
    first.answer({ outcome: "denied", approvalId: APPROVAL_ID });
    await until(() => s.replies().length === 4, "the denial");
    expect(s.upstream.lines).toHaveLength(3);
  });

  it("AW-17 a cancellation during the wait ends it: nothing reaches the upstream, not even the cancellation, and the client gets no answer", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    s.client(`${cancellation(1)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(asked.signal.aborted).toBe(true);
    expect(s.upstream.lines).toEqual([]);
    expect(s.written()).toEqual([]);
    expect(s.audit.settlements()).toEqual([{ status: "cancelled", approvalId: APPROVAL_ID }]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
    expect(s.events.slice(2)).toEqual([
      { type: "approval_settled", outcome: "withdrawn", approvalId: APPROVAL_ID },
      { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
    ]);
    expect(s.proxy.waitingForApproval).toBe(0);
    expect(s.proxy.pendingRequests).toBe(0);
    // An approval that arrives afterwards changes nothing: the wait is over.
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await settle();
    expect(s.upstream.lines).toEqual([]);
    expect(s.written()).toEqual([]);
    // A second cancellation is one for an id nobody knows: it is relayed.
    s.client(`${cancellation(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the relayed cancellation");
    expect(s.upstream.lines).toEqual([cancellation(1)]);
  });

  it("a cancellation ends the wait even when the gate says the call was approved in the same moment", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    // The grant was used, and the cancellation arrives before the proxy hears of it.
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    s.client(`${cancellation(1)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.upstream.lines).toEqual([]);
    expect(s.written()).toEqual([]);
    // The grant stays on record as used, and the call as one that was not forwarded.
    expect(s.audit.settlements()).toEqual([{ status: "granted", approvalId: APPROVAL_ID }]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
  });

  it("a cancellation that arrives while the grant is being put on record still stops the call", async () => {
    let release: (granted: boolean) => void = () => undefined;
    const s = setup(
      {},
      {
        granted: () =>
          new Promise<boolean>((resolve) => {
            release = resolve;
          }),
      },
    );
    s.client(`${call(1, "write_file", WRITE)}\n`);
    (await s.waiting()).answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.audit.settlements().length === 1, "the grant to be handed over");
    s.client(`${cancellation(1)}\n`);
    await settle();
    release(true);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.upstream.lines).toEqual([]);
    expect(s.written()).toEqual([]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("a cancellation that arrives while a denial is being put on record leaves the call unanswered", async () => {
    const s = setup({ enforce: enforcerFor(POLICY, { store: "postgres" }) });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    // Withdrawn and answered in one turn: the gate's own answer comes second.
    s.client(`${cancellation(1)}\n`);
    await until(() => asked.signal.aborted, "the wait to be ended");
    asked.answer({ outcome: "denied", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.written()).toEqual([]);
    expect(s.audit.settlements()).toEqual([{ status: "cancelled", approvalId: APPROVAL_ID }]);
  });

  it("once an approved call was forwarded, a cancellation of it is relayed to the upstream", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n`);
    (await s.waiting()).answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.upstream.lines.length === 1, "the call to be forwarded");
    s.client(`${cancellation(1)}\n`);
    await until(() => s.upstream.lines.length === 2, "the cancellation");
    expect(s.upstream.lines[1]).toBe(cancellation(1));
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.audit.completions()).toEqual([{ end: "cancelled", resultBytes: undefined }]);
  });

  it("AW-19 the client closes its end during the wait: every waiting call is withdrawn and put on record before the proxy ends", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n${call(2, "write_file", { n: 2 })}\n`);
    const first = await s.waiting();
    const second = await s.nextAsk();
    await second.requested("00000000-0000-4000-8000-0000000000a2");
    s.input.end();
    await until(() => s.upstream.stops > 0, "the upstream to be stopped");
    // Withdrawn as soon as the client is gone, not only once the upstream has ended.
    expect(first.signal.aborted).toBe(true);
    expect(second.signal.aborted).toBe(true);
    await until(() => s.audit.completions().length === 2, "both calls to be completed");
    s.upstream.end();
    const exit = await s.done;
    expect(exit).toMatchObject({ reason: "client_closed", failedCalls: 0 });
    expect(s.upstream.lines).toEqual([]);
    expect(s.audit.settlements()).toEqual([
      { status: "cancelled", approvalId: APPROVAL_ID },
      { status: "cancelled", approvalId: "00000000-0000-4000-8000-0000000000a2" },
    ]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED, NOT_FORWARDED]);
    // Whoever still reads is told the calls will never be answered by the upstream.
    expect(s.replies()).toEqual([
      errorReply(1, -32603, "upstream exited"),
      errorReply(2, -32603, "upstream exited"),
    ]);
    expect(s.proxy.waitingForApproval).toBe(0);
  });

  it("the upstream ends during the wait: the waiting call is withdrawn, answered and on record when the proxy ends", async () => {
    const s = setup();
    s.client(`${call(1, "write_file", WRITE)}\n${call(2, "echo", {})}\n`);
    const asked = await s.waiting();
    await until(() => s.upstream.lines.length === 1, "the other call to be forwarded");
    s.upstream.end();
    const exit = await s.done;
    expect(asked.signal.aborted).toBe(true);
    // Only the call the upstream had counts as one it left unanswered.
    expect(exit).toMatchObject({ reason: "upstream_exited", failedCalls: 1 });
    expect(s.replies()).toEqual([
      errorReply(1, -32603, "upstream exited"),
      errorReply(2, -32603, "upstream exited"),
    ]);
    expect(s.audit.settlements()).toEqual([{ status: "cancelled", approvalId: APPROVAL_ID }]);
    expect(s.audit.completions()).toEqual([
      NOT_FORWARDED,
      { end: "upstream_unavailable", resultBytes: undefined },
    ]);
  });

  it("a call approved while the proxy is ending is not forwarded", async () => {
    const s = setup({ approvals: fakeGate(true) });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    s.proxy.stop();
    // A gate that does not notice the withdrawal and says the call was approved.
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    s.upstream.end();
    await s.done;
    expect(s.upstream.lines).toEqual([]);
    expect(s.audit.settlements()).toEqual([{ status: "granted", approvalId: APPROVAL_ID }]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
  });

  it("a call that was being decided when the proxy began to end asks nobody", async () => {
    let release: (proceed: boolean) => void = () => undefined;
    const s = setup(
      {},
      {
        decide: () =>
          new Promise<boolean>((resolve) => {
            release = resolve;
          }) as unknown as boolean,
      },
    );
    s.client(`${call(1, "write_file", WRITE)}\n`);
    await settle();
    s.proxy.stop();
    release(true);
    const asked = await s.nextAsk();
    // Withdrawn before the gate could create anything.
    expect(asked.signal.aborted).toBe(true);
    s.upstream.end();
    await s.done;
    expect(s.audit.settlements()).toEqual([{ status: "cancelled", approvalId: undefined }]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
    expect(s.upstream.lines).toEqual([]);
  });
});

describe("StdioProxy, the policy at the time of the approval", () => {
  function changing(): { enforce: ToolCallEnforcer; use(policy: string): void } {
    let current = enforcerFor(POLICY, { store: "postgres" });
    return {
      enforce: (message) => current(message),
      use: (policy) => {
        current = enforcerFor(policy, { store: "postgres" });
      },
    };
  }

  it("AW-20 a call approved under a policy that denies it by then is denied in the words of that policy, and the grant stays used", async () => {
    const policy = changing();
    const s = setup({ enforce: policy.enforce });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    policy.use(DENYING_POLICY);
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy (rule: no-writes). Writes are closed for today."),
    ]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.audit.settlements()).toEqual([
      {
        status: "refused",
        reason: "policy_denied",
        approvalId: APPROVAL_ID,
        ruleId: "no-writes",
        policyHash: policyOf(DENYING_POLICY).hash,
      },
    ]);
    expect(s.audit.completions()).toEqual([NOT_FORWARDED]);
    expect(s.events.slice(2)).toEqual([
      { type: "approval_settled", outcome: "policy_denied", approvalId: APPROVAL_ID },
      { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
    ]);
  });

  it("AW-21 a call approved under a policy that allows it by then is forwarded", async () => {
    const policy = changing();
    const s = setup({ enforce: policy.enforce });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    policy.use(ALLOWING_POLICY);
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.upstream.lines.length === 1, "the call to be forwarded");
    expect(s.upstream.lines).toEqual([call(1, "write_file", WRITE)]);
    expect(s.audit.settlements()).toEqual([{ status: "granted", approvalId: APPROVAL_ID }]);
  });

  it("a call approved while the policy cannot be asked any more is denied", async () => {
    let broken = false;
    const enforce = enforcerFor(POLICY, { store: "postgres" });
    const s = setup({
      enforce: (message) => {
        if (broken) {
          throw new Error("no policy");
        }
        return enforce(message);
      },
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    broken = true;
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    ]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.audit.settlements()).toEqual([
      {
        status: "refused",
        reason: "policy_denied",
        approvalId: APPROVAL_ID,
        ruleId: "__error__",
        policyHash: undefined,
      },
    ]);
  });
});

describe("StdioProxy, approvals that cannot be asked for or recorded", () => {
  it("shuts down, forwarding nothing, when an approved call cannot be handled", async () => {
    let approved = false;
    const real = enforcerFor(POLICY, { store: "postgres" });
    const s = setup({
      enforce: (message) =>
        approved
          ? ({
              outcome: "deny",
              text: "no",
              // An enforcer that breaks in the middle of answering.
              get ruleId(): string {
                throw new Error("broken");
              },
            } as never)
          : real(message),
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.waiting();
    approved = true;
    asked.answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.upstream.stops > 0, "the upstream to be stopped");
    s.upstream.end();
    const exit = await s.done;
    expect(exit.reason).toBe("failed");
    expect(exit.failure?.message).toBe("the client's input could not be handled");
    expect(s.upstream.lines).toEqual([]);
    // The client is told its call will not be answered by the upstream.
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
  });

  it("without a gate, a call that requires approval is denied and nobody is asked", async () => {
    const s = setup({ approvals: undefined as unknown as ApprovalGate });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    ]);
    expect(s.audit.decisions()).toMatchObject([{ decision: "deny", reason: "failure" }]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("a call whose waiting cannot be put on record is stopped before anybody is asked", async () => {
    const s = setup({}, { decide: () => false });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([denial(1, AUDIT_TEXT)]);
    expect(s.gate.asked).toEqual([]);
    expect(s.events[0]).toMatchObject({
      type: "call_decided",
      decision: "deny",
      cause: "audit_unavailable",
    });
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("an approval whose request cannot be put on record is given up, and the client is told the audit log is unavailable", async () => {
    const s = setup({}, { requested: () => false });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const asked = await s.nextAsk();
    expect(await asked.requested()).toBe(false);
    asked.answer({ outcome: "unavailable", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([denial(1, AUDIT_TEXT)]);
    expect(s.audit.settlements()).toEqual([
      { status: "refused", reason: "audit_unavailable", approvalId: APPROVAL_ID },
    ]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("a grant that cannot be put on record stops the call: nothing is forwarded", async () => {
    const s = setup({}, { granted: () => false });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    (await s.waiting()).answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([denial(1, AUDIT_TEXT)]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.events.slice(2)).toEqual([
      { type: "approval_settled", outcome: "unavailable", approvalId: APPROVAL_ID },
      { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
    ]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it.each([
    ["rejects", () => Promise.reject(new Error("broken"))],
    [
      "throws",
      () => {
        throw new Error("broken");
      },
    ],
    ["answers nothing", () => Promise.resolve(undefined)],
    ["answers something else", () => Promise.resolve({ outcome: "approved" })],
    ["grants without naming the approval", () => Promise.resolve({ outcome: "granted" })],
    ["denies without naming the approval", () => Promise.resolve({ outcome: "denied" })],
    [
      "names an approval that is not text",
      () => Promise.resolve({ outcome: "granted", approvalId: 7 }),
    ],
  ])("a gate that %s leaves the call unapproved", async (_name, ask) => {
    const s = setup({ approvals: { ask: ask as unknown as ApprovalGate["ask"] } });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([denial(1, STORE_TEXT)]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.audit.settlements()).toEqual([
      { status: "refused", reason: "approval_unavailable", approvalId: undefined },
    ]);
  });

  it.each([
    ["rejects", () => Promise.reject(new Error("broken"))],
    ["says something that is not yes", () => Promise.resolve("yes")],
  ])("an auditor that %s when told of the grant stops the call", async (_name, approvalSettled) => {
    const audit = auditRecorder();
    const s = setup({
      audit: { ...audit, approvalSettled: approvalSettled as never },
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    (await s.waiting()).answer({ outcome: "granted", approvalId: APPROVAL_ID });
    await until(() => s.replies().length === 1, "the answer");
    expect(s.replies()).toEqual([denial(1, AUDIT_TEXT)]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("an auditor that does not say yes when told of the request has the approval given up", async () => {
    const audit = auditRecorder();
    const s = setup({
      audit: { ...audit, approvalRequested: (() => Promise.resolve(1)) as never },
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    expect(await (await s.nextAsk()).requested()).toBe(false);
  });

  it("an enforcer that asks for an approval without saying what for denies the call", async () => {
    const real = enforcerFor(POLICY, { store: "postgres" });
    const s = setup({
      enforce: (message) => ({ ...real(message), approval: undefined }) as never,
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    ]);
    expect(s.gate.asked).toEqual([]);
  });
});

describe("StdioProxy, progress while a call waits", () => {
  function progress(progressToken: string | number, count: number): unknown {
    return {
      jsonrpc: "2.0",
      method: "notifications/progress",
      params: { progressToken, progress: count, message: "Waiting for human approval." },
    };
  }

  it.each(["tok-1", 42, ""])(
    "AW-23 a client that sent the progress token %o gets a notification per interval, counting up, and none once the call is answered",
    async (token) => {
      expect(APPROVAL_PROGRESS_MESSAGE).toBe("Waiting for human approval.");
      const s = setup({ approvalProgressIntervalMs: 1 });
      s.client(`${call(1, "write_file", WRITE, { progressToken: token })}\n`);
      const asked = await s.waiting();
      await until(() => s.replies().length >= 3, "three notifications");
      asked.answer({ outcome: "denied", approvalId: APPROVAL_ID });
      await until(() => s.audit.completions().length === 1, "the call to be completed");
      const replies = s.replies();
      const notifications = replies.slice(0, -1);
      expect(notifications.length).toBeGreaterThanOrEqual(3);
      expect(notifications).toEqual(
        notifications.map((_notification, index) => progress(token, index + 1)),
      );
      expect(replies.at(-1)).toMatchObject({ id: 1, result: { isError: true } });
      // The answer is the last thing said about the call.
      const count = replies.length;
      await intervals(20);
      expect(s.replies()).toHaveLength(count);
      // Nothing of it went to the upstream.
      expect(s.upstream.lines).toEqual([]);
    },
  );

  it.each([
    ["no metadata", undefined],
    ["no token", { other: 1 }],
    ["a token that is not a string or an integer", { progressToken: 1.5 }],
    ["a token that is an object", { progressToken: { a: 1 } }],
    ["a token no double holds exactly", { progressToken: 2 ** 60 }],
    [
      "a token longer than the gateway repeats",
      { progressToken: "t".repeat(MAX_PROGRESS_TOKEN_LENGTH + 1) },
    ],
    ["metadata that is not an object", ["progressToken"]],
  ])("AW-24 with %s, no notification is sent", async (_name, meta) => {
    const s = setup({ approvalProgressIntervalMs: 1 });
    s.client(`${call(1, "write_file", WRITE, meta)}\n`);
    const asked = await s.waiting();
    await intervals(20);
    expect(s.written()).toEqual([]);
    asked.answer({ outcome: "denied", approvalId: APPROVAL_ID });
    await until(() => s.replies().length === 1, "the answer");
  });

  it("repeats a token of the longest size", async () => {
    const token = "t".repeat(MAX_PROGRESS_TOKEN_LENGTH);
    const s = setup({ approvalProgressIntervalMs: 1, maxMessageBytes: 8192 });
    s.client(`${call(1, "write_file", {}, { progressToken: token })}\n`);
    const asked = await s.waiting();
    await until(() => s.replies().length >= 1, "a notification");
    expect(s.replies()[0]).toEqual(progress(token, 1));
    asked.answer({ outcome: "denied", approvalId: APPROVAL_ID });
    await until(() => s.audit.completions().length === 1, "the call to be completed");
  });

  it("sends none once the call was cancelled", async () => {
    const s = setup({ approvalProgressIntervalMs: 1 });
    s.client(`${call(1, "write_file", WRITE, { progressToken: "tok" })}\n`);
    await s.waiting();
    await until(() => s.replies().length >= 1, "a notification");
    s.client(`${cancellation(1)}\n`);
    await until(() => s.audit.completions().length === 1, "the call to be completed");
    const count = s.replies().length;
    await intervals(20);
    expect(s.replies()).toHaveLength(count);
    expect(
      s.replies().every((reply) => (reply as { method?: string }).method === PROGRESS_METHOD),
    ).toBe(true);
  });

  it("queues nothing for a client that does not read: one notification waits, the rest are skipped", async () => {
    const input = new PassThrough();
    // Takes nothing: every write stays pending.
    const output = new PassThrough({ highWaterMark: 1 });
    const gate = fakeGate();
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 4096,
      enforce: enforcerFor(POLICY, { store: "postgres" }),
      audit: auditRecorder(),
      approvals: gate,
      approvalProgressIntervalMs: 1,
    });
    const upstream = new FakeUpstream();
    const done = proxy.run(upstream);
    input.write(`${call(1, "write_file", WRITE, { progressToken: "tok" })}\n`);
    const asked = await until(() => gate.asked[0], "the gate to be asked");
    await asked.requested();
    await intervals(20);
    // Thirty intervals went by: what waits to be read is two notifications at the most.
    const queued = output.readableLength + output.writableLength;
    expect(queued).toBeGreaterThan(0);
    expect(queued).toBeLessThanOrEqual(2 * JSON.stringify(progress("tok", 10)).length + 2);
    input.end();
    upstream.end();
    output.resume();
    await done;
  });
});

describe("StdioProxy with the real approval gate", () => {
  it("AW-02 AW-25 AW-26 holds the call, lets it through when it is approved, and leaves the approval used", async () => {
    const store = createMemoryStore();
    const redactor = createRedactor({ maxArgBytes: 8192 });
    if (!redactor.ok) {
      throw new Error("the redactor of the tests could not be created");
    }
    const s = setup({
      approvals: createApprovalGate({
        store,
        redactor: redactor.redactor,
        actor: "alice",
        upstream: "files",
        instance: "00000000-0000-4000-8000-000000000001",
        ttlSeconds: 900,
        maxPending: 2,
      }),
    });
    s.client(`${call(1, "write_file", WRITE)}\n`);
    const id = await until(
      () =>
        s.audit.steps.flatMap((step) =>
          step.step === "approval_requested" ? [step.approval.id] : [],
        )[0],
      "the approval to be asked for",
    );
    expect(await store.getApproval(id)).toMatchObject({
      status: "pending",
      tool: "write_file",
      ruleId: "reviewed",
      allowedApprovers: ["bob"],
      reason: "Writes are reviewed.",
    });
    expect(s.upstream.lines).toEqual([]);
    const decided = await store.decideApproval(
      id,
      { action: "approve", approver: "bob", grantTtlSeconds: 300, forbidSelfApproval: true },
      new Date(),
    );
    expect(decided.ok).toBe(true);
    await until(() => s.upstream.lines.length === 1, "the call to be forwarded");
    expect(s.upstream.lines).toEqual([call(1, "write_file", WRITE)]);
    expect(await store.getApproval(id)).toMatchObject({ status: "consumed" });
    expect(s.audit.settlements()).toEqual([{ status: "granted", approvalId: id }]);
    await store.close();
  });
});
