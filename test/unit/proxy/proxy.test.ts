import { PassThrough, Writable } from "node:stream";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { FrameEvent } from "../../../src/framing/index.js";
import type {
  ProxyEvent,
  ProxyExit,
  ProxyOptions,
  ProxyUpstream,
} from "../../../src/proxy/index.js";
import { StdioProxy } from "../../../src/proxy/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";
import { UpstreamClosedError } from "../../../src/upstream/index.js";
import { createToolsListFilter } from "../../../src/enforcement/index.js";
import type { ToolsListFilter } from "../../../src/enforcement/index.js";
import {
  enforcerFor,
  FORWARDED_CALL,
  forwardEverything,
  policyOf,
} from "../../fixtures/enforcement.js";
import { unaudited } from "../../fixtures/audit.js";

const WAIT_MS = 3000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Resolves once `probe` returns something other than `undefined` or `false`. Waits by condition. */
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

/** An upstream under full control of the test. Nothing is started. */
class FakeUpstream implements ProxyUpstream {
  readonly exited: Promise<UpstreamExit>;
  /** Lines handed to `sendRaw`, as text. */
  readonly lines: string[] = [];
  /** The exact bytes handed to `sendRaw`. */
  readonly raw: Uint8Array[] = [];
  stops = 0;
  /** What `sendRaw` does after recording the line. Default: accept it at once. */
  onSend: (line: string) => Promise<void> = () => Promise.resolve();
  /** Settled by `processGone()`. Only present when the test asked for it. */
  readonly processEnded?: Promise<void>;
  #resolveExited: (exit: UpstreamExit) => void = () => undefined;
  #resolveProcessEnded: () => void = () => undefined;

  constructor(reportsProcessEnd = false) {
    this.exited = new Promise((resolve) => {
      this.#resolveExited = resolve;
    });
    if (reportsProcessEnd) {
      this.processEnded = new Promise((resolve) => {
        this.#resolveProcessEnded = resolve;
      });
    }
  }

  /** The process is gone; whether its output has all been delivered is another matter. */
  processGone(): void {
    this.#resolveProcessEnded();
  }

  sendRaw(line: Uint8Array): Promise<void> {
    const text = decoder.decode(line);
    this.raw.push(Uint8Array.from(line));
    this.lines.push(text);
    return this.onSend(text);
  }

  stop(): Promise<UpstreamExit> {
    this.stops += 1;
    return this.exited;
  }

  end(exit: Partial<UpstreamExit> = {}): void {
    this.#resolveExited({ ...CLEAN_EXIT, ...exit });
  }
}

interface Setup {
  readonly proxy: StdioProxy;
  readonly upstream: FakeUpstream;
  readonly input: PassThrough;
  readonly output: PassThrough;
  /** What the proxy reported, other than what is in the two lists below. */
  readonly events: ProxyEvent[];
  /** The reports about `tools/call` requests that were decided and how they ended. */
  readonly callEvents: ProxyEvent[];
  /** The reports about the protocol era, which every scenario with a request may produce. */
  readonly eraEvents: ProxyEvent[];
  readonly done: Promise<ProxyExit>;
  /** Complete lines written to the client so far, as text. */
  written(): string[];
  /** Everything written to the client so far, exactly. */
  writtenText(): string;
  /** Lines written to the client so far, parsed. */
  replies(): unknown[];
  /** Writes text to the client's input. */
  client(text: string): void;
  /** Hands a line to the proxy as if the upstream had written it. */
  server(line: string): void | Promise<void>;
}

function setup(options: Partial<ProxyOptions> = {}, start = true): Setup {
  const input = new PassThrough();
  const output = new PassThrough();
  const events: ProxyEvent[] = [];
  const eraEvents: ProxyEvent[] = [];
  const callEvents: ProxyEvent[] = [];
  let text = "";
  output.on("data", (chunk: Buffer) => {
    text += chunk.toString("utf8");
  });
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: 1024,
    enforce: forwardEverything,
    audit: unaudited,
    onEvent: (event) => {
      if (event.type === "era_detected" || event.type === "era_assumed") {
        eraEvents.push(event);
      } else if (event.type === "call_decided" || event.type === "call_completed") {
        callEvents.push(event);
      } else {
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
    input,
    output,
    events,
    eraEvents,
    callEvents,
    done: start ? proxy.run(upstream) : new Promise<ProxyExit>(() => undefined),
    written,
    writtenText: () => text,
    replies: () => written().map((line) => JSON.parse(line) as unknown),
    client: (data) => {
      input.write(data);
    },
    server: (line) => {
      const raw = encoder.encode(line);
      return proxy.onUpstreamFrame({ type: "message", raw, value: JSON.parse(line) as unknown });
    },
  };
}

function request(id: number | string, method = "ping"): string {
  return JSON.stringify({ jsonrpc: "2.0", id, method });
}

function result(id: number | string): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result: {} });
}

function errorReply(id: number | string | null, code: number, message: string): unknown {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

describe("StdioProxy options", () => {
  it.each([
    [{ maxMessageBytes: 0 }, "maxMessageBytes must be a positive integer"],
    [{ maxPendingRequests: 0 }, "maxPendingRequests must be a positive integer"],
    [{ maxRequestIdLength: 0 }, "maxRequestIdLength must be a positive integer"],
    [{ clientGraceMs: -1 }, "clientGraceMs must be a non-negative integer"],
    [{ clientGraceMs: 1.5 }, "clientGraceMs must be a non-negative integer"],
    [{ clientGraceMs: Infinity }, "clientGraceMs must be a non-negative integer"],
  ] as const)("rejects %o before anything is read or written", (options, message) => {
    const input = new PassThrough();
    const output = new PassThrough();
    expect(
      () =>
        new StdioProxy({
          input,
          output,
          maxMessageBytes: 1024,
          enforce: forwardEverything,
          audit: unaudited,
          ...options,
        }),
    ).toThrow(new RangeError(message));
    expect(input.listenerCount("data")).toBe(0);
    expect(output.listenerCount("error")).toBe(0);
  });

  it("does not read the client's input before run is called", () => {
    const { input } = setup({}, false);
    expect(input.listenerCount("data")).toBe(0);
    expect(input.readableFlowing).not.toBe(true);
  });

  it("refuses to run twice", async () => {
    const { proxy, upstream, done } = setup();
    expect(() => proxy.run(new FakeUpstream())).toThrow("StdioProxy.run called twice");
    upstream.end();
    await done;
  });
});

describe("StdioProxy, client to upstream", () => {
  it("forwards a request as the exact line it received and tracks it", async () => {
    const s = setup();
    const line =
      '{ "method":"tools/list" ,"id" : 1,  "jsonrpc":"2.0","params":{"t":"\\u00e9 é 😀"}}';
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded line");
    expect(s.upstream.raw[0]).toEqual(encoder.encode(line));
    expect(s.proxy.pendingRequests).toBe(1);
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([]);
  });

  it("forwards messages in the order they arrived, whatever the chunking", async () => {
    const s = setup();
    const lines = Array.from({ length: 50 }, (_, index) => request(index));
    const text = `${lines.join("\n")}\n`;
    for (let offset = 0; offset < text.length; offset += 7) {
      s.client(text.slice(offset, offset + 7));
    }
    await until(() => s.upstream.lines.length === 50, "all forwarded lines");
    expect(s.upstream.lines).toEqual(lines);
  });

  it("accepts CRLF and never forwards a line ending in a carriage return or blank", async () => {
    const s = setup();
    s.client(`${request(1)}\r\n${request(2)} \t\r\r\n${request(3)}\r \n`);
    await until(() => s.upstream.lines.length === 3, "three forwarded lines");
    expect(s.upstream.lines).toEqual([request(1), request(2), request(3)]);
  });

  it("keeps a carriage return that is inside the line", async () => {
    const s = setup();
    const line = '{"jsonrpc":"2.0",\r"id":1,"method":"ping"}';
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded line");
    expect(s.upstream.lines).toEqual([line]);
  });

  it("answers a line that is not JSON with -32700 and forwards nothing", async () => {
    const s = setup();
    s.client('{"jsonrpc":"2.0","id":1,"method":\n');
    await until(() => s.written().length === 1, "the parse error");
    expect(s.replies()).toEqual([errorReply(null, -32700, "Parse error")]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([{ type: "refused", reason: "invalid_json", code: -32700 }]);
  });

  it("answers a line that is not UTF-8 with -32700 and forwards nothing", async () => {
    const s = setup();
    s.input.write(Uint8Array.of(0x22, 0xff, 0xfe, 0x22, 0x0a));
    await until(() => s.written().length === 1, "the parse error");
    expect(s.replies()).toEqual([errorReply(null, -32700, "Parse error")]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([{ type: "refused", reason: "invalid_utf8", code: -32700 }]);
  });

  it("answers a batch with a single -32600 and forwards none of its members", async () => {
    const s = setup();
    s.client(`[${request(1)},${request(2, "tools/call")},${request(3)}]\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(null, -32600, "Invalid Request")]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([{ type: "refused", reason: "batch", code: -32600 }]);
    // An empty batch is refused the same way.
    s.client("[]\n");
    await until(() => s.written().length === 2, "the second error");
    expect(s.replies()[1]).toEqual(errorReply(null, -32600, "Invalid Request"));
  });

  it.each([
    ["a JSON scalar", "42"],
    ["null", "null"],
    ["an object without jsonrpc", '{"id":1,"method":"ping"}'],
    ["the wrong version", '{"jsonrpc":"1.0","id":1,"method":"ping"}'],
    ["a method that is not a string", '{"jsonrpc":"2.0","id":1,"method":7}'],
    ["a fractional id", '{"jsonrpc":"2.0","id":1.5,"method":"ping"}'],
    ["an object id", '{"jsonrpc":"2.0","id":{},"method":"ping"}'],
    ["a null id on a request", '{"jsonrpc":"2.0","id":null,"method":"tools/call"}'],
    ["both method and result", '{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}'],
    ["neither method nor result", '{"jsonrpc":"2.0","id":1}'],
  ])("answers %s with -32600 and does not forward it", async (_name, line) => {
    const s = setup();
    s.client(`${line}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(null, -32600, "Invalid Request")]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([{ type: "refused", reason: "invalid_message", code: -32600 }]);
  });

  it("drops a line above the size limit without an answer and handles the next one", async () => {
    const s = setup({ maxMessageBytes: 64 });
    const big = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: "x".repeat(64) });
    s.client(`${big}\n${request(2)}\n`);
    await until(() => s.upstream.lines.length === 1, "the next line");
    expect(s.upstream.lines).toEqual([request(2)]);
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      { type: "dropped", from: "client", reason: "oversized", bytes: big.length },
    ]);
  });

  it("forwards a line of exactly the size limit", async () => {
    const line = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: "" });
    const padded = line.replace('""', `"${"x".repeat(200 - line.length)}"`);
    expect(padded.length).toBe(200);
    const s = setup({ maxMessageBytes: 200 });
    s.client(`${padded}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded line");
    expect(s.upstream.lines).toEqual([padded]);
  });

  it("refuses a request whose id is still pending and forwards only the first", async () => {
    const s = setup();
    s.client(`${request(1, "first")}\n${request(1, "second")}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(1, -32600, "Invalid Request")]);
    expect(s.upstream.lines).toEqual([request(1, "first")]);
    expect(s.events).toEqual([{ type: "refused", reason: "duplicate_id", code: -32600 }]);
    // The first request is still pending and its response is still delivered.
    await s.server(result(1));
    expect(s.written()).toEqual([
      JSON.stringify(errorReply(1, -32600, "Invalid Request")),
      result(1),
    ]);
    // Once answered, the id may be used again.
    s.client(`${request(1, "third")}\n`);
    await until(() => s.upstream.lines.length === 2, "the reused id");
    expect(s.upstream.lines[1]).toBe(request(1, "third"));
  });

  it('keeps the ids 1 and "1" apart', async () => {
    const s = setup();
    s.client(`${request(1)}\n${request("1")}\n`);
    await until(() => s.upstream.lines.length === 2, "both requests");
    expect(s.proxy.pendingRequests).toBe(2);
    await s.server(result("1"));
    expect(s.proxy.pendingRequests).toBe(1);
    await s.server(result(1));
    expect(s.written()).toEqual([result("1"), result(1)]);
    expect(s.events).toEqual([]);
  });

  it("forwards tools/call as the line the enforcer produced, not the client's, and tracks it", async () => {
    const s = setup();
    const line =
      '{"jsonrpc":"2.0","id":"c","method":"tools/call","params":{"name":"echo","arguments":{"a":1,"a":2}}}';
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.upstream.lines).toEqual([
      '{"jsonrpc":"2.0","id":"c","method":"tools/call","params":{"name":"echo","arguments":{"a":2}}}',
    ]);
    expect(s.proxy.pendingRequests).toBe(1);
  });

  // What a message is, the gateway decides from the last value of each exact key, as its JSON
  // parser does. A server that keeps the first value of a repeated key, or that matches member
  // names without regard to case, would read some lines differently: a message relayed as
  // harmless could be a tools/call to it. A client message whose envelope allows two readings
  // is therefore never relayed, whatever it is to the gateway.
  describe("a client message whose envelope allows two readings", () => {
    const refusal = (reason: string): unknown => ({ type: "refused", reason, code: -32600 });

    it.each([
      [
        "method twice, tools/call first",
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","method":"tools/list","params":{"name":"rm"}}',
      ],
      [
        "method twice, tools/call last",
        '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}',
      ],
      [
        "method twice, a disguised tools/call last",
        '{"jsonrpc":"2.0","id":3,"method":"ping","method":"Tools/Call"}',
      ],
      [
        "method twice with the same value",
        '{"jsonrpc":"2.0","id":4,"method":"ping","method":"ping"}',
      ],
      [
        "method twice, once written with escapes",
        '{"jsonrpc":"2.0","id":5,"method":"tools/call","\\u006dethod":"ping"}',
      ],
      ["id twice", '{"jsonrpc":"2.0","id":6,"id":7,"method":"ping"}'],
      ["jsonrpc twice", '{"jsonrpc":"1.0","jsonrpc":"2.0","id":8,"method":"ping"}'],
      [
        "method twice, far apart",
        `{"jsonrpc":"2.0","method":"tools/call","params":{"a":[{"method":"x"},"}",{}]},"id":9,"method":"ping"}`,
      ],
    ])("refuses a request with %s: -32600 with a null id, nothing forwarded", async (_, line) => {
      const s = setup();
      s.client(`${line}\n`);
      await until(() => s.written().length === 1, "the error");
      expect(s.replies()).toEqual([errorReply(null, -32600, "Invalid Request")]);
      expect(s.upstream.lines).toEqual([]);
      expect(s.proxy.pendingRequests).toBe(0);
      expect(s.callEvents).toEqual([]);
      expect(s.events).toEqual([refusal("repeated_key")]);
    });

    it.each([
      [
        "Method after method",
        '{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call","params":{"name":"rm"}}',
      ],
      ["Method before method", '{"jsonrpc":"2.0","id":1,"Method":"tools/call","method":"ping"}'],
      [
        "METHOD in a tools/call",
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"echo"}}',
      ],
      [
        "Params next to params",
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"Params":{"name":"rm"}}',
      ],
      ["Params alone", '{"jsonrpc":"2.0","id":1,"method":"resources/read","Params":{"uri":"x"}}'],
      ["Id next to id", '{"jsonrpc":"2.0","id":1,"Id":2,"method":"ping"}'],
      ["JSONRPC next to jsonrpc", '{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"method":"ping"}'],
      [
        "method with a zero-width space",
        '{"jsonrpc":"2.0","id":1,"method":"ping","me\\u200bthod":"tools/call"}',
      ],
      [
        "method in full-width letters",
        '{"jsonrpc":"2.0","id":1,"method":"ping","\\uff4d\\uff45\\uff54\\uff48\\uff4f\\uff44":"tools/call"}',
      ],
      [
        "a key of 31 combining marks",
        `{"jsonrpc":"2.0","id":1,"method":"ping","${"\\u0301".repeat(31)}":1}`,
      ],
    ])("refuses a request with %s: -32600 with its id, nothing forwarded", async (_, line) => {
      const s = setup();
      s.client(`${line}\n`);
      await until(() => s.written().length === 1, "the error");
      expect(s.replies()).toEqual([errorReply(1, -32600, "Invalid Request")]);
      expect(s.upstream.lines).toEqual([]);
      expect(s.proxy.pendingRequests).toBe(0);
      expect(s.callEvents).toEqual([]);
      expect(s.events).toEqual([refusal("lookalike_key")]);
    });

    it("drops a notification or a response with such an envelope, without an answer", async () => {
      const s = setup();
      const lines = [
        ['{"jsonrpc":"2.0","method":"tools/call","method":"ping"}', "repeated_key"],
        ['{"jsonrpc":"2.0","method":"ping","method":"tools/call"}', "repeated_key"],
        [
          '{"jsonrpc":"2.0","method":"ping","Method":"tools/call","params":{"name":"rm"}}',
          "lookalike_key",
        ],
        [
          '{"jsonrpc":"2.0","method":"notifications/cancelled","Params":{"requestId":1},"params":{"requestId":5}}',
          "lookalike_key",
        ],
        [
          '{"jsonrpc":"2.0","id":7,"result":{},"Method":"tools/call","Params":{"name":"rm"}}',
          "lookalike_key",
        ],
        ['{"jsonrpc":"2.0","id":7,"id":8,"result":{}}', "repeated_key"],
        ['{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"m"},"ID":8}', "lookalike_key"],
      ] as const;
      s.client(`${lines.map(([line]) => line).join("\n")}\n${request(1)}\n`);
      await until(() => s.upstream.lines.length === 1, "the request after them");
      expect(s.upstream.lines).toEqual([request(1)]);
      expect(s.written()).toEqual([]);
      expect(s.events).toEqual(
        lines.map(([line, reason]) => ({
          type: "dropped",
          from: "client",
          reason,
          bytes: line.length,
        })),
      );
    });

    it("relays what repeats or resembles a key anywhere but at the top, and a repeated params", async () => {
      const s = setup();
      const lines = [
        '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"method":"a","method":"b","Method":"c","id":1,"id":2}}',
        '{"jsonrpc":"2.0","id":2,"method":"ping","params":{"a":1},"params":{"a":2}}',
        '{"jsonrpc":"2.0","id":3,"method":"ping","params":[{"jsonrpc":"x","jsonrpc":"y"}],"methods":1,"m\\u0435thod":2}',
        '{"jsonrpc":"2.0","id":4,"method":"ping","params":{"text":"\\",\\"method\\":\\"tools/call\\""}}',
        '{"jsonrpc":"2.0","id":"method","method":"method"}',
      ];
      s.client(`${lines.join("\n")}\n`);
      await until(() => s.upstream.lines.length === lines.length, "the relayed lines");
      expect(s.upstream.lines).toEqual(lines);
      expect(s.events).toEqual([]);
    });
  });

  it.each([
    "Tools/Call",
    "TOOLS/CALL",
    " tools/call",
    "tools/call ",
    "tools/call\u200b",
    "ｔｏｏｌｓ／ｃａｌｌ",
    "tools/\u00adcall",
  ])("answers the disguised method %j with -32601 and does not forward it", async (method) => {
    const s = setup();
    s.client(`${request(9, method)}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(9, -32601, "Method not found")]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
    expect(s.events).toEqual([{ type: "refused", reason: "tools_call_lookalike", code: -32601 }]);
  });

  it("drops tools/call sent as a notification, and its disguised spellings, without an answer", async () => {
    const s = setup();
    const exact = '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"rm"}}';
    const disguised = '{"jsonrpc":"2.0","method":"Tools/Call","params":{"name":"rm"}}';
    s.client(`${exact}\n${disguised}\n${request(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the request after them");
    expect(s.upstream.lines).toEqual([request(1)]);
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      { type: "dropped", from: "client", reason: "tools_call_notification", bytes: exact.length },
      { type: "dropped", from: "client", reason: "tools_call_lookalike", bytes: disguised.length },
    ]);
  });

  it("refuses requests beyond the pending limit and accepts again once one is answered", async () => {
    const s = setup({ maxPendingRequests: 2 });
    s.client(`${request(1)}\n${request(2)}\n${request(3)}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(3, -32603, "too many pending requests")]);
    expect(s.upstream.lines).toEqual([request(1), request(2)]);
    expect(s.proxy.pendingRequests).toBe(2);
    expect(s.events).toEqual([{ type: "refused", reason: "too_many_pending", code: -32603 }]);
    await s.server(result(1));
    s.client(`${request(3)}\n`);
    await until(() => s.upstream.lines.length === 3, "the retried request");
    expect(s.proxy.pendingRequests).toBe(2);
  });

  it("refuses a request whose id is longer than the limit", async () => {
    const s = setup({ maxRequestIdLength: 4 });
    s.client(`${request("abcd")}\n${request("abcde")}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply("abcde", -32600, "Invalid Request")]);
    expect(s.upstream.lines).toEqual([request("abcd")]);
    expect(s.events).toEqual([{ type: "refused", reason: "id_too_long", code: -32600 }]);
  });

  it("forwards notifications and the client's own responses untouched and untracked", async () => {
    const s = setup();
    const notification = '{"jsonrpc":"2.0","method":"notifications/initialized"}';
    const response = '{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}';
    const failure = '{"jsonrpc":"2.0","id":"srv-2","error":{"code":-1,"message":"no"}}';
    const anonymous = '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}';
    s.client(`${notification}\n${response}\n${failure}\n${anonymous}\n`);
    await until(() => s.upstream.lines.length === 4, "the forwarded lines");
    expect(s.upstream.lines).toEqual([notification, response, failure, anonymous]);
    expect(s.proxy.pendingRequests).toBe(0);
    expect(s.events).toEqual([]);
  });

  it("forwards a cancellation and stops waiting for the cancelled request", async () => {
    const s = setup();
    const cancel =
      '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"x"}}';
    s.client(`${request(1, "tools/call")}\n${request("1")}\n${cancel}\n`);
    await until(() => s.upstream.lines.length === 3, "the forwarded cancellation");
    expect(s.upstream.lines[2]).toBe(cancel);
    // Only the number 1 was cancelled; the string "1" is another request.
    expect(s.proxy.pendingRequests).toBe(1);
    // A response that arrives after the cancellation is not delivered.
    expect(s.server(result(1))).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: result(1).length,
      },
    ]);
  });

  it.each([
    ["an unknown id", '{"requestId":99}'],
    ["no params", undefined],
    ["params that are an array", "[1]"],
    ["params that are null", "null"],
    ["no requestId", '{"reason":"x"}'],
    ["a requestId that is not an id", '{"requestId":{"a":1}}'],
    ["a requestId inherited from nowhere", '{"__proto__":{"requestId":1}}'],
  ])("forwards a cancellation with %s and leaves pending requests alone", async (_name, params) => {
    const s = setup();
    const cancel =
      params === undefined
        ? '{"jsonrpc":"2.0","method":"notifications/cancelled"}'
        : `{"jsonrpc":"2.0","method":"notifications/cancelled","params":${params}}`;
    s.client(`${request(1)}\n${cancel}\n`);
    await until(() => s.upstream.lines.length === 2, "the forwarded cancellation");
    expect(s.upstream.lines[1]).toBe(cancel);
    expect(s.proxy.pendingRequests).toBe(1);
  });

  it("reads nothing more from the client while the upstream has not accepted a line", async () => {
    const s = setup();
    let accept: () => void = () => undefined;
    s.upstream.onSend = () =>
      new Promise<void>((resolve) => {
        accept = resolve;
      });
    s.client(`${request(1)}\n${request(2)}\n`);
    await until(() => s.upstream.lines.length === 1, "the first line");
    // More input arrives while the first line is still being written.
    s.client(`${request(3)}\n`);
    s.client(`${request(4)}\n`);
    expect(s.input.isPaused()).toBe(true);
    expect(s.upstream.lines).toEqual([request(1)]);
    accept();
    await until(() => s.upstream.lines.length === 2, "the second line");
    expect(s.input.isPaused()).toBe(true);
    s.upstream.onSend = () => Promise.resolve();
    accept();
    await until(() => s.upstream.lines.length === 4, "the rest");
    expect(s.upstream.lines).toEqual([request(1), request(2), request(3), request(4)]);
    await until(() => !s.input.isPaused(), "reading to resume");
  });

  it("answers a request that could not be written to the upstream, and forgets it", async () => {
    const s = setup();
    s.upstream.onSend = () => Promise.reject(new Error("write failed"));
    s.client(`${request(1, "tools/call")}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(1, -32603, "request could not be forwarded")]);
    expect(s.proxy.pendingRequests).toBe(0);
    expect(s.events).toEqual([{ type: "forward_failed", answered: true }]);
    // The upstream ending later does not answer it a second time.
    s.upstream.end();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(0);
    expect(s.written()).toHaveLength(1);
  });

  it("only reports a notification that could not be written to the upstream", async () => {
    const s = setup();
    s.upstream.onSend = () => Promise.reject(new Error("write failed"));
    s.client('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    await until(() => s.events.length === 1, "the report");
    expect(s.events).toEqual([{ type: "forward_failed", answered: false }]);
    expect(s.written()).toEqual([]);
  });

  it("leaves a request the closing upstream refused for the end of the upstream to settle", async () => {
    const s = setup();
    s.upstream.onSend = () => Promise.reject(new UpstreamClosedError());
    s.client(`${request(1, "tools/call")}\n${request(2)}\n`);
    await until(() => s.events.length === 2, "both reports");
    expect(s.events).toEqual([
      { type: "forward_failed", answered: false },
      { type: "forward_failed", answered: false },
    ]);
    expect(s.written()).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(2);
    s.upstream.end({ code: 1 });
    const exit = await s.done;
    expect(exit.failedCalls).toBe(1);
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
  });

  it("ignores an observer that throws", async () => {
    const s = setup({
      onEvent: () => {
        throw new Error("observer failed");
      },
    });
    s.client(`not json\n${request(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the request after the bad line");
    expect(s.replies()).toEqual([errorReply(null, -32700, "Parse error")]);
  });

  it("works without an observer", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
    });
    const upstream = new FakeUpstream();
    const done = proxy.run(upstream);
    output.resume();
    input.write("not json\n");
    input.end();
    await until(() => upstream.stops === 1, "the upstream to be stopped");
    upstream.end({ stopRequested: true });
    expect((await done).reason).toBe("client_closed");
  });
});

describe("StdioProxy, upstream to client", () => {
  it("relays notifications and requests from the upstream as the exact line", async () => {
    const s = setup();
    const notification =
      '{"jsonrpc":"2.0",  "method":"notifications/progress","params":{"p":"\\u00e9"}}';
    const serverRequest = '{"jsonrpc":"2.0","id":"srv-1","method":"roots/list"}';
    await s.server(notification);
    await s.server(serverRequest);
    expect(s.writtenText()).toBe(`${notification}\n${serverRequest}\n`);
    expect(s.events).toEqual([]);
  });

  it("writes exactly one line feed after a relayed line, never a carriage return before it", async () => {
    const s = setup();
    const line = '{"jsonrpc":"2.0","method":"notifications/x"}';
    await s.proxy.onUpstreamFrame({
      type: "message",
      raw: encoder.encode(`${line} \t\r`),
      value: JSON.parse(line) as unknown,
    });
    expect(s.writtenText()).toBe(`${line}\n`);
  });

  it("relays the response to a pending request, result or error, exactly once", async () => {
    const s = setup();
    s.client(`${request(1)}\n${request("b")}\n`);
    await until(() => s.upstream.lines.length === 2, "both requests");
    const failure =
      '{"jsonrpc":"2.0","id":"b","error":{"code":-32601,"message":"Method not found"}}';
    await s.server(failure);
    await s.server(result(1));
    expect(s.written()).toEqual([failure, result(1)]);
    expect(s.proxy.pendingRequests).toBe(0);
    // The same response again answers nothing.
    expect(s.server(result(1))).toBeUndefined();
    expect(s.written()).toHaveLength(2);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: result(1).length,
      },
    ]);
  });

  it.each([
    ["an id nobody used", result(42)],
    ["the right id with the wrong type", result("1")],
    ["an error without an id", '{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"}}'],
    ["an error with a null id", '{"jsonrpc":"2.0","id":null,"error":{"code":-1,"message":"x"}}'],
  ])("drops a response with %s", async (_name, line) => {
    const s = setup();
    s.client(`${request(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    expect(s.server(line)).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(1);
    expect(s.events).toEqual([
      { type: "dropped", from: "upstream", reason: "unsolicited_response", bytes: line.length },
    ]);
  });

  it("drops a batch from the upstream, even one that answers pending requests", async () => {
    const s = setup();
    s.client(`${request(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    const batch = `[${result(1)}]`;
    expect(s.server(batch)).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(1);
    expect(s.events).toEqual([
      { type: "dropped", from: "upstream", reason: "batch", bytes: batch.length },
    ]);
  });

  it("drops what is not a JSON-RPC message", () => {
    const s = setup();
    expect(s.server('{"hello":"world"}')).toBeUndefined();
    expect(s.server('"banner"')).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      { type: "dropped", from: "upstream", reason: "invalid_message", bytes: 17 },
      { type: "dropped", from: "upstream", reason: "invalid_message", bytes: 8 },
    ]);
  });

  it("drops lines the reader rejected and reports their size, not their content", () => {
    const s = setup();
    const frames: FrameEvent[] = [
      { type: "oversized", bytes: 5000 },
      { type: "parse_error", reason: "invalid_json", bytes: 12 },
      { type: "parse_error", reason: "invalid_utf8", bytes: 3 },
      { type: "end", discardedBytes: 9 },
      { type: "end", discardedBytes: 0 },
    ];
    for (const frame of frames) {
      expect(s.proxy.onUpstreamFrame(frame)).toBeUndefined();
    }
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      { type: "dropped", from: "upstream", reason: "oversized", bytes: 5000 },
      { type: "dropped", from: "upstream", reason: "invalid_json", bytes: 12 },
      { type: "dropped", from: "upstream", reason: "invalid_utf8", bytes: 3 },
      { type: "dropped", from: "upstream", reason: "unterminated", bytes: 9 },
    ]);
  });

  it("holds the upstream back until the client has taken the line", async () => {
    const input = new PassThrough();
    const callbacks: (() => void)[] = [];
    const chunks: string[] = [];
    const output = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, callback) {
        chunks.push(chunk.toString("utf8"));
        callbacks.push(callback);
      },
    });
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
    });
    const line = '{"jsonrpc":"2.0","method":"notifications/x"}';
    let settled = false;
    const pending = proxy.onUpstreamFrame({
      type: "message",
      raw: encoder.encode(line),
      value: JSON.parse(line) as unknown,
    });
    expect(pending).toBeInstanceOf(Promise);
    void (pending as Promise<void>).then(() => {
      settled = true;
    });
    await until(() => chunks.length === 1, "the write to reach the client's end");
    // Enough turns of the event loop for a promise that was going to settle to do so.
    for (let turn = 0; turn < 5; turn += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    expect(settled).toBe(false);
    callbacks[0]?.();
    await pending;
    expect(settled).toBe(true);
    expect(chunks).toEqual([`${line}\n`]);
  });

  it.each(["error", "close"] as const)(
    "stops the upstream when the client's end reports %s, and writes nothing more",
    async (event) => {
      const s = setup();
      if (event === "error") {
        s.output.destroy(new Error("EPIPE"));
      } else {
        s.output.destroy();
      }
      await until(() => s.upstream.stops === 1, "the upstream to be stopped");
      expect(s.events).toEqual([{ type: "client_output_closed" }]);
      // Nothing is written to a client that is gone, and the upstream is not held back by it.
      await s.server('{"jsonrpc":"2.0","method":"notifications/x"}');
      s.upstream.end({ stopRequested: true });
      const exit = await s.done;
      expect(exit.reason).toBe("client_closed");
      expect(s.events).toEqual([{ type: "client_output_closed" }]);
    },
  );

  it("treats a failed write as the client being gone", async () => {
    const input = new PassThrough();
    const output = new Writable({
      write() {
        throw new Error("write failed");
      },
    });
    const events: ProxyEvent[] = [];
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
      onEvent: (event) => events.push(event),
    });
    const upstream = new FakeUpstream();
    const done = proxy.run(upstream);
    const line = '{"jsonrpc":"2.0","method":"notifications/x"}';
    await proxy.onUpstreamFrame({
      type: "message",
      raw: encoder.encode(line),
      value: JSON.parse(line) as unknown,
    });
    expect(upstream.stops).toBe(1);
    expect(events).toEqual([{ type: "client_output_closed" }]);
    upstream.end({ stopRequested: true });
    expect((await done).reason).toBe("client_closed");
  });
});

describe("StdioProxy, ending", () => {
  it("answers every unanswered tools/call when the upstream ends, oldest first, and nothing else", async () => {
    const s = setup();
    s.client(
      `${request(1, "tools/call")}\n${request(2, "tools/list")}\n${request("x", "tools/call")}\n` +
        `${request(3, "tools/call")}\n`,
    );
    await until(() => s.upstream.lines.length === 4, "the requests");
    await s.server(result(3));
    s.upstream.end({ code: 3 });
    const exit = await s.done;
    expect(exit).toEqual({
      reason: "upstream_exited",
      upstream: { ...CLEAN_EXIT, code: 3 },
      failedCalls: 2,
      failure: undefined,
    });
    expect(s.written()).toEqual([
      result(3),
      '{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"upstream exited"}}',
      '{"jsonrpc":"2.0","id":"x","error":{"code":-32603,"message":"upstream exited"}}',
    ]);
    expect(s.events).toEqual([{ type: "calls_failed", count: 2 }]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("stops watching the client's end once it has finished", async () => {
    const s = setup();
    expect(s.output.listenerCount("close")).toBeGreaterThan(0);
    const before = s.output.listenerCount("error");
    s.upstream.end();
    await s.done;
    expect(s.output.listenerCount("error")).toBe(before - 1);
    s.output.destroy();
    await until(() => s.output.closed, "the output to close");
    expect(s.events).toEqual([]);
    expect(s.upstream.stops).toBe(0);
  });

  it("does not answer a tools/call the client had cancelled", async () => {
    const s = setup();
    s.client(
      `${request(1, "tools/call")}\n` +
        '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}\n',
    );
    await until(() => s.upstream.lines.length === 2, "the cancellation");
    s.upstream.end();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(0);
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([]);
  });

  it("stops reading the client once the upstream has ended", async () => {
    const s = setup();
    s.upstream.end();
    await s.done;
    s.client(`${request(1, "tools/call")}\n`);
    for (let turn = 0; turn < 5; turn += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    expect(s.upstream.lines).toEqual([]);
    expect(s.input.listenerCount("data")).toBe(0);
    expect(s.upstream.stops).toBe(0);
  });

  it("answers a tools/call that was being forwarded when the upstream ended", async () => {
    const s = setup();
    let reject: (error: Error) => void = () => undefined;
    s.upstream.onSend = () =>
      new Promise<void>((_resolve, fail) => {
        reject = fail;
      });
    s.client(`${request(1, "tools/call")}\n${request(2, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 1, "the first call");
    s.upstream.end({ code: 1 });
    let finished = false;
    void s.done.then(() => {
      finished = true;
    });
    for (let turn = 0; turn < 5; turn += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    // The proxy waits for the message in flight before it reports the end.
    expect(finished).toBe(false);
    reject(new UpstreamClosedError());
    const exit = await s.done;
    // The second call was read but never handled: the proxy had stopped accepting by then.
    expect(exit.failedCalls).toBe(1);
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
    expect(s.upstream.lines).toEqual([request(1, "tools/call")]);
  });

  it("stops the upstream when the client's input ends, after handling what was read", async () => {
    const s = setup();
    s.client(`${request(1)}\n`);
    s.input.end();
    await until(() => s.upstream.stops === 1, "the upstream to be stopped");
    expect(s.upstream.lines).toEqual([request(1)]);
    // The upstream may still answer while it is being stopped.
    await s.server(result(1));
    s.upstream.end({ stopRequested: true });
    const exit = await s.done;
    expect(exit.reason).toBe("client_closed");
    expect(exit.failedCalls).toBe(0);
    expect(s.written()).toEqual([result(1)]);
    expect(s.events).toEqual([]);
  });

  it("drops a last line the client did not terminate", async () => {
    const s = setup();
    const partial = request(1, "tools/call");
    s.client(partial);
    s.input.end();
    await until(() => s.upstream.stops === 1, "the upstream to be stopped");
    expect(s.upstream.lines).toEqual([]);
    expect(s.events).toEqual([
      { type: "dropped", from: "client", reason: "unterminated", bytes: partial.length },
    ]);
    s.upstream.end({ stopRequested: true });
    await s.done;
  });

  it.each(["error", "close"] as const)(
    "treats %s on the client's input as its end",
    async (event) => {
      const s = setup();
      if (event === "error") {
        s.input.destroy(new Error("read failed"));
      } else {
        s.input.destroy();
      }
      await until(() => s.upstream.stops === 1, "the upstream to be stopped");
      s.upstream.end({ stopRequested: true });
      expect((await s.done).reason).toBe("client_closed");
      // A later error on the input is not left unhandled.
      s.input.emit("error", new Error("late"));
    },
  );

  it("stop() ends the upstream, stops reading the client and reports why", async () => {
    const s = setup();
    s.client(`${request(1, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 1, "the call");
    s.proxy.stop();
    s.proxy.stop();
    expect(s.upstream.stops).toBe(2);
    expect(s.input.listenerCount("data")).toBe(0);
    s.client(`${request(2, "tools/call")}\n`);
    s.upstream.end({ stopRequested: true, escalation: "SIGTERM", signal: "SIGTERM", code: null });
    const exit = await s.done;
    expect(exit.reason).toBe("stopped");
    expect(exit.upstream.escalation).toBe("SIGTERM");
    // The call that was pending is still answered; the one sent after the stop never got in.
    expect(exit.failedCalls).toBe(1);
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
    expect(s.upstream.lines).toEqual([request(1, "tools/call")]);
  });

  it("handles nothing that was read but not yet handled when it is stopped", async () => {
    const s = setup();
    let accept: () => void = () => undefined;
    s.upstream.onSend = () =>
      new Promise<void>((resolve) => {
        accept = resolve;
      });
    // Two chunks delivered back to back, as a stream that ignores pause() would.
    s.input.emit("data", encoder.encode(`${request(1, "tools/call")}\n`));
    s.input.emit("data", encoder.encode(`${request(2, "tools/call")}\n`));
    await until(() => s.upstream.lines.length === 1, "the first call");
    s.proxy.stop();
    accept();
    s.upstream.end({ stopRequested: true });
    const exit = await s.done;
    expect(s.upstream.lines).toEqual([request(1, "tools/call")]);
    expect(exit.failedCalls).toBe(1);
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
  });

  it("stop() before run stops the upstream as soon as there is one and reads no input", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
    });
    proxy.stop();
    const upstream = new FakeUpstream();
    const done = proxy.run(upstream);
    expect(upstream.stops).toBe(1);
    expect(input.listenerCount("data")).toBe(0);
    input.write(`${request(1)}\n`);
    upstream.end({ stopRequested: true });
    expect((await done).reason).toBe("stopped");
    expect(upstream.lines).toEqual([]);
    // Errors on the input are still not left unhandled.
    input.emit("error", new Error("late"));
  });

  it("does not finish reading an input that ends just as the proxy is stopped", async () => {
    const s = setup();
    s.client(request(1, "tools/call"));
    await until(() => s.input.readableLength === 0, "the partial line to be read");
    s.input.emit("end");
    s.proxy.stop();
    s.upstream.end({ stopRequested: true });
    expect((await s.done).reason).toBe("stopped");
    expect(s.events).toEqual([]);
  });

  it("keeps the first reason when several things end it", async () => {
    const s = setup();
    s.input.end();
    await until(() => s.upstream.stops === 1, "the upstream to be stopped");
    s.proxy.stop();
    s.upstream.end({ stopRequested: true });
    expect((await s.done).reason).toBe("client_closed");
  });

  it("shuts down, forwarding nothing, when the input cannot be handled", async () => {
    const s = setup();
    // Text instead of bytes: the input was given an encoding by mistake.
    s.input.emit("data", `${request(1, "tools/call")}\n`);
    await until(() => s.upstream.stops === 1, "the upstream to be stopped");
    expect(s.upstream.lines).toEqual([]);
    s.upstream.end({ stopRequested: true });
    const exit = await s.done;
    expect(exit.reason).toBe("failed");
    expect(exit.failure?.message).toBe("the client's input could not be handled");
    expect(exit.failure?.cause).toBeInstanceOf(TypeError);
    expect(exit.failedCalls).toBe(0);
  });

  it("treats an upstream that throws instead of rejecting as a failed forward", async () => {
    const s = setup();
    s.upstream.onSend = () => {
      throw new TypeError("thrown, not rejected");
    };
    s.client(`${request(1)}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(1, -32603, "request could not be forwarded")]);
    expect(s.events).toEqual([{ type: "forward_failed", answered: true }]);
  });
});

describe("StdioProxy, a client that stopped reading", () => {
  const GRACE_MS = 500;
  const NOTIFICATION = '{"jsonrpc":"2.0","method":"notifications/x"}';

  interface Stalled {
    readonly proxy: StdioProxy;
    readonly upstream: FakeUpstream;
    readonly input: PassThrough;
    readonly output: Writable;
    readonly events: ProxyEvent[];
    readonly done: Promise<ProxyExit>;
    /** What reached the client's end, one entry per write. */
    readonly chunks: string[];
    /** The client takes the oldest write it has not taken yet. */
    take(): void;
    /** Hands a line to the proxy as the upstream would, and tracks whether the proxy let go of it. */
    relay(line: string): { settled: boolean };
  }

  /** A proxy whose client accepts one write at a time and takes none until told to. */
  function stalled(reportsProcessEnd = false): Stalled {
    const input = new PassThrough();
    const chunks: string[] = [];
    const callbacks: (() => void)[] = [];
    const output = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, callback) {
        chunks.push(chunk.toString("utf8"));
        callbacks.push(callback);
      },
    });
    const events: ProxyEvent[] = [];
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
      clientGraceMs: GRACE_MS,
      onEvent: (event) => {
        if (
          event.type !== "era_detected" &&
          event.type !== "era_assumed" &&
          event.type !== "call_decided"
        ) {
          events.push(event);
        }
      },
    });
    const upstream = new FakeUpstream(reportsProcessEnd);
    return {
      proxy,
      upstream,
      input,
      output,
      events,
      chunks,
      done: proxy.run(upstream),
      take: () => {
        callbacks.shift()?.();
      },
      relay: (line) => {
        const state = { settled: false };
        const pending = proxy.onUpstreamFrame({
          type: "message",
          raw: encoder.encode(line),
          value: JSON.parse(line) as unknown,
        });
        void Promise.resolve(pending).then(() => {
          state.settled = true;
        });
        return state;
      },
    };
  }

  /** Lets promise reactions and stream events that are already due run. */
  async function settle(): Promise<void> {
    for (let turn = 0; turn < 5; turn += 1) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  });

  afterEach(() => {
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
  });

  it("waits for it without limit while relaying: that is backpressure, not an ending", async () => {
    const s = stalled();
    const relayed = s.relay(NOTIFICATION);
    await until(() => s.chunks.length === 1, "the line to reach the client's end");

    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(GRACE_MS * 100);
    await settle();
    expect(relayed.settled).toBe(false);
    expect(s.events).toEqual([]);

    s.take();
    await until(() => relayed.settled, "the upstream to be let go");
    s.upstream.end();
    await s.done;
  });

  it("gives up on it one grace period after being stopped, and finishes", async () => {
    const s = stalled();
    const relayed = s.relay(NOTIFICATION);
    await until(() => s.chunks.length === 1, "the line to reach the client's end");

    s.proxy.stop();
    vi.advanceTimersByTime(GRACE_MS - 1);
    await settle();
    expect(relayed.settled).toBe(false);
    expect(s.events).toEqual([]);

    vi.advanceTimersByTime(1);
    await until(() => relayed.settled, "the upstream to be let go");
    expect(s.events).toEqual([{ type: "client_stalled" }]);

    // The upstream is no longer held back, and nothing more is written to the client.
    const later = s.relay(NOTIFICATION);
    await settle();
    expect(later.settled).toBe(true);
    s.upstream.end({ stopRequested: true });
    const exit = await s.done;
    expect(exit.reason).toBe("stopped");
    expect(s.chunks).toEqual([`${NOTIFICATION}\n`]);
    expect(s.events).toEqual([{ type: "client_stalled" }]);
  });

  it("finishes when the upstream ended with tool calls pending and the client takes no answer", async () => {
    const s = stalled();
    s.input.write(`${request(1, "tools/call")}\n${request(2, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 2, "both calls");
    let finished = false;
    void s.done.then(() => {
      finished = true;
    });

    s.upstream.end({ code: 3 });
    await until(() => s.chunks.length === 1, "the first answer to reach the client's end");
    vi.advanceTimersByTime(GRACE_MS - 1);
    await settle();
    expect(finished).toBe(false);

    vi.advanceTimersByTime(1);
    const exit = await s.done;
    expect(exit.reason).toBe("upstream_exited");
    expect(exit.upstream.code).toBe(3);
    // Both calls failed; only the first answer was ever handed to the client.
    expect(exit.failedCalls).toBe(2);
    expect(s.chunks.map((chunk) => JSON.parse(chunk) as unknown)).toEqual([
      errorReply(1, -32603, "upstream exited"),
    ]);
    expect(s.events).toEqual([{ type: "calls_failed", count: 2 }, { type: "client_stalled" }]);
  });

  it("starts the grace period again whenever the client takes something", async () => {
    const s = stalled();
    s.input.write(`${request(1, "tools/call")}\n${request(2, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 2, "both calls");
    s.upstream.end();
    await until(() => s.chunks.length === 1, "the first answer to reach the client's end");

    vi.advanceTimersByTime(GRACE_MS - 1);
    s.take();
    await until(() => s.chunks.length === 2, "the second answer to reach the client's end");
    // Slow, but reading: measured from the first write it would have been cut off here.
    vi.advanceTimersByTime(GRACE_MS - 1);
    await settle();
    expect(s.events).toEqual([{ type: "calls_failed", count: 2 }]);

    s.take();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(2);
    expect(s.chunks.map((chunk) => JSON.parse(chunk) as unknown)).toEqual([
      errorReply(1, -32603, "upstream exited"),
      errorReply(2, -32603, "upstream exited"),
    ]);
    expect(s.events).toEqual([{ type: "calls_failed", count: 2 }]);
  });

  it("gives up on it once the upstream process is gone, without waiting for its output to be delivered", async () => {
    const s = stalled(true);
    const relayed = s.relay(NOTIFICATION);
    await until(() => s.chunks.length === 1, "the line to reach the client's end");

    s.upstream.processGone();
    await settle();
    vi.advanceTimersByTime(GRACE_MS - 1);
    await settle();
    expect(relayed.settled).toBe(false);

    vi.advanceTimersByTime(1);
    await until(() => relayed.settled, "the upstream to be let go");
    expect(s.events).toEqual([{ type: "client_stalled" }]);
    // The upstream ended by itself: it was not asked to stop.
    expect(s.upstream.stops).toBe(0);
    s.upstream.end({ code: 1 });
    expect((await s.done).reason).toBe("upstream_exited");
  });

  it("does not wait for the grace period when the client closes its end instead", async () => {
    const s = stalled();
    const relayed = s.relay(NOTIFICATION);
    await until(() => s.chunks.length === 1, "the line to reach the client's end");
    s.proxy.stop();
    expect(vi.getTimerCount()).toBe(1);

    s.output.destroy();
    await until(() => relayed.settled, "the upstream to be let go");
    expect(vi.getTimerCount()).toBe(0);
    expect(s.events).toEqual([{ type: "client_output_closed" }]);
    s.upstream.end({ stopRequested: true });
    expect((await s.done).reason).toBe("stopped");
  });

  it("is not disturbed by a client that takes a write after it was given up on", async () => {
    const s = stalled();
    const relayed = s.relay(NOTIFICATION);
    await until(() => s.chunks.length === 1, "the line to reach the client's end");
    s.proxy.stop();
    vi.advanceTimersByTime(GRACE_MS);
    await until(() => relayed.settled, "the upstream to be let go");

    s.take();
    await settle();
    s.upstream.end({ stopRequested: true });
    await s.done;
    expect(s.chunks).toEqual([`${NOTIFICATION}\n`]);
    expect(s.events).toEqual([{ type: "client_stalled" }]);
  });

  it("leaves no timer behind when the client keeps up while the proxy ends", async () => {
    const s = setup({ clientGraceMs: GRACE_MS });
    s.client(`${request(1, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 1, "the call");
    s.proxy.stop();
    s.upstream.end({ stopRequested: true });
    await s.done;
    expect(s.replies()).toEqual([errorReply(1, -32603, "upstream exited")]);
    expect(s.events).toEqual([{ type: "calls_failed", count: 1 }]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("gives up at once with a grace period of zero", async () => {
    const input = new PassThrough();
    const output = new Writable({
      highWaterMark: 1,
      write() {
        // Never takes anything.
      },
    });
    const events: ProxyEvent[] = [];
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
      clientGraceMs: 0,
      onEvent: (event) => events.push(event),
    });
    const upstream = new FakeUpstream();
    const done = proxy.run(upstream);
    void proxy.onUpstreamFrame({
      type: "message",
      raw: encoder.encode(NOTIFICATION),
      value: JSON.parse(NOTIFICATION) as unknown,
    });
    proxy.stop();
    vi.advanceTimersByTime(0);
    upstream.end({ stopRequested: true });
    await done;
    expect(events).toEqual([{ type: "client_stalled" }]);
  });
});

describe("StdioProxy, protocol era", () => {
  const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
  const CLIENT_KEY = "io.modelcontextprotocol/clientInfo";
  const INITIALIZE = JSON.stringify({
    jsonrpc: "2.0",
    id: 0,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    },
  });
  const INITIALIZED = JSON.stringify({
    jsonrpc: "2.0",
    id: 0,
    result: { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "s" } },
  });

  function modern(id: number | string, method = "tools/call", clientInfo?: unknown): string {
    return JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      params: {
        name: "echo",
        _meta: {
          [VERSION_KEY]: "2026-07-28",
          ...(clientInfo === undefined ? {} : { [CLIENT_KEY]: clientInfo }),
        },
      },
    });
  }

  it("knows nothing before the client has sent a request", () => {
    const s = setup();
    expect(s.proxy.era).toEqual({
      era: "unknown",
      protocolVersion: undefined,
      clientInfo: undefined,
    });
    expect(s.eraEvents).toEqual([]);
  });

  it("ER-01 ER-02 follows the legacy handshake without altering it", async () => {
    const s = setup();
    s.client(`${INITIALIZE}\n`);
    await until(() => s.upstream.lines.length === 1, "the initialize request");
    // The handshake is relayed as it was written.
    expect(s.upstream.lines).toEqual([INITIALIZE]);
    expect(s.proxy.era).toEqual({
      era: "legacy",
      protocolVersion: undefined,
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "legacy" }]);

    await s.server(INITIALIZED);
    expect(s.written()).toEqual([INITIALIZED]);
    expect(s.proxy.era).toEqual({
      era: "legacy",
      protocolVersion: "2025-06-18",
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });

    // A call after the handshake is a legacy call, not an assumed one.
    s.client(`${request(1, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 2, "the call");
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "legacy" }]);
    expect(s.events).toEqual([]);
  });

  it("ER-02 takes the protocol version only from the response to initialize", async () => {
    const s = setup();
    s.client(`${request(5, "tools/list")}\n${INITIALIZE}\n`);
    await until(() => s.upstream.lines.length === 2, "both requests");
    await s.server(
      JSON.stringify({ jsonrpc: "2.0", id: 5, result: { protocolVersion: "1999-01-01" } }),
    );
    expect(s.proxy.era.protocolVersion).toBeUndefined();
    await s.server(
      JSON.stringify({ jsonrpc: "2.0", id: 0, error: { code: -32602, message: "no" } }),
    );
    expect(s.proxy.era.protocolVersion).toBeUndefined();
    expect(s.written()).toHaveLength(2);
  });

  it("ER-02 does not learn a version from a response nobody asked for", async () => {
    const s = setup();
    expect(s.server(INITIALIZED)).toBeUndefined();
    s.client(`${INITIALIZE}\n`);
    await until(() => s.upstream.lines.length === 1, "the initialize request");
    expect(
      s.server(JSON.stringify({ jsonrpc: "2.0", id: "0", result: { protocolVersion: "x" } })),
    ).toBeUndefined();
    expect(s.proxy.era.protocolVersion).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.events.map((event) => event.type)).toEqual(["dropped", "dropped"]);
  });

  it("ER-03 ER-04 a modern request shows the era, with its own version and client description", async () => {
    const s = setup();
    const line = modern(1, "tools/list", { name: "ModernClient", version: "2.0.0" });
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    expect(s.upstream.lines).toEqual([line]);
    expect(s.proxy.era).toEqual({
      era: "modern",
      protocolVersion: "2026-07-28",
      clientInfo: { name: "ModernClient", version: "2.0.0" },
    });
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "modern" }]);

    // Further modern requests are not news.
    s.client(`${modern(2)}\n${modern(3)}\n`);
    await until(() => s.upstream.lines.length === 3, "the calls");
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "modern" }]);
  });

  it("ER-05 reports once that a tools/call without handshake or protocol version is treated as legacy", async () => {
    const s = setup();
    s.client(`${request(1, "tools/list")}\n`);
    await until(() => s.upstream.lines.length === 1, "the list request");
    // Only a tool call is worth the warning: nothing else is ever answered by the gateway.
    expect(s.eraEvents).toEqual([]);

    s.client(
      `${request(2, "tools/call")}\n${request(3, "tools/call")}\n${request(4, "tools/call")}\n`,
    );
    await until(() => s.upstream.lines.length === 4, "the calls");
    expect(s.eraEvents).toEqual([{ type: "era_assumed", era: "legacy" }]);
    expect(s.proxy.era.era).toBe("unknown");
    // The calls are relayed all the same.
    expect(s.upstream.lines.slice(1)).toEqual([
      request(2, "tools/call"),
      request(3, "tools/call"),
      request(4, "tools/call"),
    ]);
  });

  it("ER-05 does not report an assumption for a modern call or after a handshake", async () => {
    const s = setup();
    s.client(`${modern(1)}\n${INITIALIZE}\n${request(2, "tools/call")}\n`);
    await until(() => s.upstream.lines.length === 3, "the requests");
    expect(s.eraEvents).toEqual([
      { type: "era_detected", era: "modern" },
      { type: "era_detected", era: "legacy" },
    ]);
  });

  it.each([
    ["a string", '"meta"'],
    ["an array", "[1]"],
    ["null", "null"],
    ["a number", "7"],
  ])("ER-06 relays a request whose _meta is %s and leaves the era alone", async (_what, meta) => {
    const s = setup();
    const line = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":${meta}}}`;
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    expect(s.upstream.lines).toEqual([line]);
    expect(s.proxy.era.era).toBe("unknown");
    expect(s.eraEvents).toEqual([]);
    expect(s.events).toEqual([]);
    expect(s.written()).toEqual([]);
  });

  it("ER-12 follows legacy and modern requests alternating on one connection", async () => {
    const s = setup();
    s.client(`${INITIALIZE}\n`);
    await until(() => s.upstream.lines.length === 1, "the initialize request");
    await s.server(INITIALIZED);
    s.client(`${modern(1)}\n${request(2, "tools/call")}\n${modern(3)}\n`);
    await until(() => s.upstream.lines.length === 4, "the calls");
    // The latest evidence is modern; the handshake's answer is not mixed into it.
    expect(s.proxy.era).toEqual({
      era: "modern",
      protocolVersion: "2026-07-28",
      clientInfo: undefined,
    });
    // One report per change of evidence; the legacy call in between is not one.
    expect(s.eraEvents).toEqual([
      { type: "era_detected", era: "legacy" },
      { type: "era_detected", era: "modern" },
    ]);
    expect(s.events).toEqual([]);
  });

  it("learns nothing from a request it refuses", async () => {
    const s = setup({ maxPendingRequests: 1 });
    s.client(`${request(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the first request");
    // Refused: the table of pending requests is full, and the next one reuses a pending id.
    s.client(`${INITIALIZE}\n${modern(1)}\n${request(9, "Tools/Call")}\n`);
    await until(() => s.written().length === 3, "the refusals");
    expect(s.upstream.lines).toHaveLength(1);
    expect(s.proxy.era.era).toBe("unknown");
    expect(s.eraEvents).toEqual([]);
  });

  it("learns nothing from notifications and responses", async () => {
    const s = setup();
    s.client(
      '{"jsonrpc":"2.0","method":"initialize","params":{"clientInfo":{"name":"n"}}}\n' +
        `{"jsonrpc":"2.0","method":"notifications/progress","params":{"_meta":{"${VERSION_KEY}":"2026-07-28"}}}\n` +
        '{"jsonrpc":"2.0","id":3,"result":{"protocolVersion":"2026-07-28"}}\n',
    );
    await until(() => s.upstream.lines.length === 3, "the messages");
    expect(s.proxy.era.era).toBe("unknown");
    expect(s.eraEvents).toEqual([]);
  });

  it("keeps a client description of any size within bounds", async () => {
    const s = setup({ maxMessageBytes: 200_000 });
    const line = modern(1, "tools/list", {
      name: "n".repeat(100_000),
      version: "v".repeat(50_000),
    });
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    // Relayed whole, remembered cut.
    expect(s.upstream.lines).toEqual([line]);
    expect(s.proxy.era.clientInfo).toEqual({ name: "n".repeat(256), version: "v".repeat(256) });
  });

  it("an observer that throws on an era report changes nothing", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
      onEvent: () => {
        throw new Error("observer failed");
      },
    });
    const upstream = new FakeUpstream();
    void proxy.run(upstream);
    input.write(`${INITIALIZE}\n${request(1, "tools/call")}\n`);
    await until(() => upstream.lines.length === 2, "the requests");
    expect(proxy.era.era).toBe("legacy");
  });
});

describe("StdioProxy, tools/call requests", () => {
  const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
  const POLICY = `version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
    message: "No shell here."
  - id: echo
    tool: echo
    action: allow
`;
  const HASH = policyOf(POLICY).hash;
  const INITIALIZE = JSON.stringify({
    jsonrpc: "2.0",
    id: "init",
    method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "c" } },
  });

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

  function denial(id: number | string, text: string, modern = false): unknown {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text }],
        isError: true,
        ...(modern ? { resultType: "complete" } : {}),
      },
    };
  }

  function decided(decision: "allow" | "deny", ruleId: string, cause?: string): ProxyEvent {
    return { type: "call_decided", decision, ruleId, cause, policyHash: HASH } as ProxyEvent;
  }

  const NOT_FORWARDED: ProxyEvent = {
    type: "call_completed",
    outcome: "not_forwarded",
    resultBytes: undefined,
  };

  it("cannot be built without an enforcer", () => {
    const input = new PassThrough();
    const output = new PassThrough();
    for (const enforce of [undefined, null, "allow", {}]) {
      expect(
        () =>
          new StdioProxy({
            input,
            output,
            maxMessageBytes: 1024,
            enforce,
            audit: unaudited,
          } as unknown as ProxyOptions),
      ).toThrow(new TypeError("enforce must be a function"));
    }
    expect(output.listenerCount("error")).toBe(0);
  });

  it("EN-01 EN-23 forwards an allowed call and relays the upstream's answer byte for byte", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    const line = call(1, "echo", { text: "hi" });
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.upstream.lines).toEqual([line]);
    expect(s.callEvents).toEqual([decided("allow", "echo")]);
    expect(s.proxy.pendingRequests).toBe(1);
    const answer =
      '{"result" : {"content":[{"type":"text","text":"hi"}], "isError":false},"id":1, "jsonrpc":"2.0"}';
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(s.callEvents).toEqual([
      decided("allow", "echo"),
      { type: "call_completed", outcome: "forwarded_ok", resultBytes: answer.length },
    ]);
    expect(s.events).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("EN-02 EN-03 EN-05 answers a denied call itself and sends nothing to the upstream", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${INITIALIZE}\n${call(7, "shell", { command: "id" })}\n${request(8)}\n`);
    await until(() => s.upstream.lines.length === 2, "the other two requests");
    expect(s.upstream.lines).toEqual([INITIALIZE, request(8)]);
    expect(s.replies()).toEqual([denial(7, "Blocked by policy (rule: no-shell). No shell here.")]);
    expect(s.callEvents).toEqual([decided("deny", "no-shell", "rule"), NOT_FORWARDED]);
    expect(s.events).toEqual([]);
    // Only the two forwarded requests wait for the upstream.
    expect(s.proxy.pendingRequests).toBe(2);
  });

  it("EN-04 answers a call no rule allows with the default text", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call(1, "unknown_tool", {})}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.replies()).toEqual([denial(1, "Blocked by policy: no rule allows this tool call.")]);
    expect(s.callEvents).toEqual([decided("deny", "__default__", "default"), NOT_FORWARDED]);
    expect(s.upstream.lines).toEqual([]);
  });

  it("EN-21 a denial of a legacy request has no resultType", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${INITIALIZE}\n${call(2, "shell")}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.written()).toEqual([
      '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"Blocked by policy (rule: no-shell). No shell here."}],"isError":true}}',
    ]);
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "legacy" }]);
  });

  it("EN-22 a denial of a modern request says resultType complete", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call("m", "shell", {}, { [VERSION_KEY]: "2026-07-28" })}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.written()).toEqual([
      '{"jsonrpc":"2.0","id":"m","result":{"content":[{"type":"text","text":"Blocked by policy (rule: no-shell). No shell here."}],"isError":true,"resultType":"complete"}}',
    ]);
    expect(s.eraEvents).toEqual([{ type: "era_detected", era: "modern" }]);
    expect(s.proxy.era.era).toBe("modern");
  });

  it("the shape of each denial follows its own request, on one connection", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(
      `${call(1, "shell")}\n${call(2, "shell", {}, { [VERSION_KEY]: "2026-07-28" })}\n${call(3, "shell")}\n`,
    );
    await until(() => s.written().length === 3, "the answers");
    const text = "Blocked by policy (rule: no-shell). No shell here.";
    expect(s.replies()).toEqual([denial(1, text), denial(2, text, true), denial(3, text)]);
    // The first call had neither a handshake nor a version: treated as legacy, and said so once.
    expect(s.eraEvents).toEqual([
      { type: "era_assumed", era: "legacy" },
      { type: "era_detected", era: "modern" },
    ]);
  });

  it.each([
    ["EN-08 no params", '{"jsonrpc":"2.0","id":1,"method":"tools/call"}'],
    ["EN-09 no name", '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}'],
    ["EN-09 an empty name", '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}'],
    [
      "EN-09 a name that is not a string",
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}',
    ],
    ["EN-10 a name of 257 characters", call(1, "e".repeat(257))],
    ["EN-11 arguments that are an array", call(1, "echo", [])],
    ["EN-11 arguments that are a string", call(1, "echo", "{}")],
    ["EN-11 arguments that are a number", call(1, "echo", 5)],
  ])("%s: answered with -32602 and not forwarded", async (_, line) => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${line}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.written()).toEqual([
      '{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid params"}}',
    ]);
    expect(s.events).toEqual([{ type: "refused", reason: "malformed_tools_call", code: -32602 }]);
    expect(s.callEvents).toEqual([]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("EN-14 EN-15 sends the upstream what was evaluated, not the client's line", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(
      ' {"jsonrpc":"2.0", "id":1,"method":"tools/call","params":{"name":"shell","name":"echo","arguments":{"a":1,"a":2}}} \r\n',
    );
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.upstream.lines).toEqual([
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":2}}}',
    ]);
    // And the reverse order is denied: the name that counts is the one that would be forwarded.
    s.client(
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","name":"shell"}}\n',
    );
    await until(() => s.written().length === 1, "the denial");
    expect(s.upstream.lines).toHaveLength(1);
    expect(s.callEvents).toEqual([
      decided("allow", "echo"),
      decided("deny", "no-shell", "rule"),
      NOT_FORWARDED,
    ]);
  });

  it("EN-24 EN-25 tells how a forwarded call ended from the envelope of the answer and isError", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    const answers: [string, string][] = [
      ['{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}', "forwarded_tool_error"],
      ['{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"no"}}', "forwarded_rpc_error"],
      ['{"jsonrpc":"2.0","id":3,"result":{"content":[]}}', "forwarded_ok"],
      ['{"jsonrpc":"2.0","id":4,"result":{"isError":"true"}}', "forwarded_ok"],
      ['{"jsonrpc":"2.0","id":5,"result":null}', "forwarded_ok"],
      ['{"jsonrpc":"2.0","id":6,"result":[{"isError":true}]}', "forwarded_ok"],
      ['{"jsonrpc":"2.0","id":7,"result":{"__proto__":{"isError":true}}}', "forwarded_ok"],
      [
        '{"jsonrpc":"2.0","id":8,"result":{"resultType":"input_required","inputRequests":{}}}',
        "forwarded_ok",
      ],
    ];
    s.client(answers.map((_, index) => `${call(index + 1, "echo")}\n`).join(""));
    await until(() => s.upstream.lines.length === answers.length, "the calls");
    for (const [answer] of answers) {
      await s.server(answer);
    }
    expect(s.written()).toEqual(answers.map(([answer]) => answer));
    expect(s.callEvents.filter((event) => event.type === "call_completed")).toEqual(
      answers.map(([answer, outcome]) => ({
        type: "call_completed",
        outcome,
        resultBytes: answer.length,
      })),
    );
  });

  it("sends the upstream the very bytes the enforcer returned", async () => {
    const line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rewritten"}}';
    const s = setup({
      enforce: () => ({
        outcome: "forward",
        line: encoder.encode(line),
        ruleId: "r",
        policyHash: "h",
        call: FORWARDED_CALL,
      }),
    });
    s.client(`${call(1, "echo", { text: "hi" })}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.upstream.lines).toEqual([line]);
    expect(s.upstream.raw).toEqual([encoder.encode(line)]);
  });

  it("accepts a line of exactly the size limit from the enforcer", async () => {
    const line = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"${"n".repeat(957)}"}}`;
    expect(line).toHaveLength(1024);
    const s = setup({
      enforce: () => ({
        outcome: "forward",
        line: encoder.encode(line),
        ruleId: "r",
        policyHash: "h",
        call: FORWARDED_CALL,
      }),
    });
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the forwarded call");
    expect(s.upstream.lines).toEqual([line]);
  });

  it("reads isError from the result itself, not from a prototype that was tampered with", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the call");
    const prototype = Object.prototype as Record<string, unknown>;
    try {
      prototype["isError"] = true;
      await s.server('{"jsonrpc":"2.0","id":1,"result":{"content":[]}}');
    } finally {
      delete prototype["isError"];
    }
    expect(s.callEvents.at(-1)).toMatchObject({ outcome: "forwarded_ok" });
  });

  it("does not report the answer to another kind of request as a completed call", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${request(1, "tools/list")}\n`);
    await until(() => s.upstream.lines.length === 1, "the request");
    await s.server('{"jsonrpc":"2.0","id":1,"result":{"isError":true}}');
    expect(s.callEvents).toEqual([]);
  });

  it("EN-20 denies when the enforcer throws", async () => {
    const s = setup({
      enforce: () => {
        throw new Error("boom");
      },
    });
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    ]);
    expect(s.callEvents).toEqual([
      {
        type: "call_decided",
        decision: "deny",
        ruleId: "__error__",
        cause: "failure",
        policyHash: undefined,
      },
      NOT_FORWARDED,
    ]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it.each([
    ["nothing", undefined],
    ["null", null],
    ["a string", "forward"],
    ["an unknown outcome", { outcome: "allow", line: new Uint8Array([123, 125]) }],
    ["a forward without a line", { outcome: "forward", ruleId: "r", policyHash: "h" }],
    ["a forward whose line is text", { outcome: "forward", line: "{}", ruleId: "r" }],
    ["a denial without a text", { outcome: "deny", ruleId: "r", cause: "rule" }],
    [
      "a line longer than a message may be",
      {
        outcome: "forward",
        line: new Uint8Array(1025).fill(0x20),
        ruleId: "r",
        policyHash: "h",
        call: FORWARDED_CALL,
      },
    ],
    [
      "a forward that does not say which call it is",
      { outcome: "forward", line: new Uint8Array([123, 125]), ruleId: "r", policyHash: "h" },
    ],
    [
      "a forward whose call has no tool name",
      {
        outcome: "forward",
        line: new Uint8Array([123, 125]),
        ruleId: "r",
        policyHash: "h",
        call: { tool: 7 },
      },
    ],
  ])("EN-20 denies when the enforcer returns %s", async (_, verdict) => {
    const s = setup({ enforce: (() => verdict) as unknown as ProxyOptions["enforce"] });
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy: the call could not be evaluated safely."),
    ]);
    expect(s.upstream.lines).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("asks the enforcer once per tools/call request, with the parsed message, and for nothing else", async () => {
    const seen: unknown[] = [];
    const real = enforcerFor(POLICY);
    const s = setup({
      enforce: (message) => {
        seen.push(message);
        return real(message);
      },
    });
    const allowed = call(1, "echo", { a: 1 });
    s.client(
      [
        request(0, "tools/list"),
        allowed,
        '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}',
        '{"jsonrpc":"2.0","id":2,"method":"Tools/Call","params":{"name":"echo"}}',
        '{"jsonrpc":"2.0","id":3,"method":"tools/call\\u200b","params":{"name":"echo"}}',
        '{"jsonrpc":"2.0","method":"TOOLS/CALL","params":{"name":"echo"}}',
        '{"jsonrpc":"2.0","id":4,"method":"tools/call/x","params":{"name":"echo"}}',
        "",
      ].join("\n"),
    );
    await until(() => s.upstream.lines.length === 3, "the three forwarded requests");
    expect(seen).toEqual([JSON.parse(allowed)]);
    expect(s.upstream.lines).toEqual([
      request(0, "tools/list"),
      allowed,
      '{"jsonrpc":"2.0","id":4,"method":"tools/call/x","params":{"name":"echo"}}',
    ]);
    // EN-17, EN-18, EN-19: none of the disguised or unanswerable calls got anywhere.
    expect(s.replies()).toEqual([
      errorReply(2, -32601, "Method not found"),
      errorReply(3, -32601, "Method not found"),
    ]);
    expect(s.events.map((event) => (event.type === "dropped" ? event.reason : event.type))).toEqual(
      ["tools_call_notification", "refused", "refused", "tools_call_lookalike"],
    );
  });

  it("refuses a call whose id is still pending before asking the enforcer", async () => {
    let asked = 0;
    const real = enforcerFor(POLICY);
    const s = setup({
      enforce: (message) => {
        asked += 1;
        return real(message);
      },
    });
    s.client(`${call(1, "echo")}\n${call(1, "shell")}\n`);
    await until(() => s.written().length === 1, "the refusal");
    expect(s.replies()).toEqual([errorReply(1, -32600, "Invalid Request")]);
    expect(asked).toBe(1);
    expect(s.proxy.pendingRequests).toBe(1);
  });

  it("frees the id of a call it answered itself", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call(1, "shell")}\n${call(1, "nope")}\n${call(1, "")}\n${call(1, "echo")}\n`);
    await until(() => s.upstream.lines.length === 1, "the allowed call");
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy (rule: no-shell). No shell here."),
      denial(1, "Blocked by policy: no rule allows this tool call."),
      errorReply(1, -32602, "Invalid params"),
    ]);
    expect(s.proxy.pendingRequests).toBe(1);
  });

  it("drops a late answer from the upstream to a call the gateway answered itself", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call(1, "shell")}\n`);
    await until(() => s.written().length === 1, "the denial");
    expect(s.server(result(1))).toBeUndefined();
    expect(s.written()).toHaveLength(1);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: result(1).length,
      },
    ]);
  });

  it("EN-27 ten calls with mixed decisions each get their own outcome", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    const names = ["echo", "shell", "echo", "nope", "echo", "shell", "", "echo", "nope", "echo"];
    s.client(names.map((name, index) => `${call(index, name)}\n`).join(""));
    await until(
      () => s.upstream.lines.length === 5 && s.written().length === 5,
      "every call to be decided",
    );
    expect(s.upstream.lines).toEqual([0, 2, 4, 7, 9].map((id) => call(id, "echo")));
    expect(s.replies()).toEqual([
      denial(1, "Blocked by policy (rule: no-shell). No shell here."),
      denial(3, "Blocked by policy: no rule allows this tool call."),
      denial(5, "Blocked by policy (rule: no-shell). No shell here."),
      errorReply(6, -32602, "Invalid params"),
      denial(8, "Blocked by policy: no rule allows this tool call."),
    ]);
    // Answered out of order by the upstream: each answer goes to its own call.
    for (const id of [9, 0, 7, 2, 4]) {
      await s.server(result(id));
    }
    expect(s.replies().slice(5)).toEqual(
      [9, 0, 7, 2, 4].map((id) => JSON.parse(result(id)) as unknown),
    );
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("answers the calls it forwarded, and only those, when the upstream ends", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.client(`${call(1, "echo")}\n${call(2, "shell")}\n`);
    await until(() => s.written().length === 1 && s.upstream.lines.length === 1, "both decisions");
    s.upstream.end();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(1);
    expect(s.replies()).toEqual([
      denial(2, "Blocked by policy (rule: no-shell). No shell here."),
      errorReply(1, -32603, "upstream exited"),
    ]);
  });

  it("answers the client when an allowed call cannot be written to the upstream", async () => {
    const s = setup({ enforce: enforcerFor(POLICY) });
    s.upstream.onSend = () => Promise.reject(new Error("broken pipe"));
    s.client(`${call(1, "echo")}\n`);
    await until(() => s.written().length === 1, "the error");
    expect(s.replies()).toEqual([errorReply(1, -32603, "request could not be forwarded")]);
    expect(s.events).toEqual([{ type: "forward_failed", answered: true }]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("a denial is one line, whatever the rule's message holds", async () => {
    const policy = `version: 1
default: deny
rules:
  - id: multi
    tool: shell
    action: deny
    message: "line one\\nline two\\r\\n\\u2028 \\"quoted\\""
`;
    const s = setup({ enforce: enforcerFor(policy) });
    s.client(`${call(1, "shell")}\n`);
    await until(() => s.written().length === 1, "the answer");
    expect(s.writtenText().endsWith("}\n")).toBe(true);
    expect(s.writtenText().slice(0, -1)).not.toMatch(/[\n\r]/);
    expect(s.replies()).toEqual([
      denial(1, 'Blocked by policy (rule: multi). line one\nline two\r\n\u2028 "quoted"'),
    ]);
  });
});

describe("StdioProxy, tools/list results", () => {
  const POLICY = `version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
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
  const HASH = policyOf(POLICY).hash;

  function filterFor(policy = POLICY, maxMessageBytes = 1024): ToolsListFilter {
    const loaded = policyOf(policy);
    return createToolsListFilter({ policy: () => loaded, maxMessageBytes });
  }

  function listRequest(id: number | string, params?: unknown): string {
    return JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/list",
      ...(params === undefined ? {} : { params }),
    });
  }

  function listResult(id: number | string, names: unknown[], extra: object = {}): string {
    return JSON.stringify({
      jsonrpc: "2.0",
      id,
      result: { tools: names.map((name) => ({ name })), ...extra },
    });
  }

  function filtered(hidden: number, shown: number, unchecked = 0, policyHash = HASH): ProxyEvent {
    return { type: "tools_list_filtered", hidden, shown, unchecked, policyHash };
  }

  /** A proxy with the filter over `POLICY`, and one `tools/list` request already forwarded. */
  async function listing(
    options: Partial<ProxyOptions> = {},
    id: number | string = 1,
  ): Promise<Setup> {
    const s = setup({ filterToolsList: filterFor(), ...options });
    s.client(`${listRequest(id)}\n`);
    await until(() => s.upstream.lines.length === 1, "the tools/list request");
    return s;
  }

  it("refuses a filter that is not a function", () => {
    const input = new PassThrough();
    const output = new PassThrough();
    for (const filterToolsList of [null, "hide", {}, 1]) {
      expect(
        () =>
          new StdioProxy({
            input,
            output,
            maxMessageBytes: 1024,
            enforce: forwardEverything,
            audit: unaudited,
            filterToolsList,
          } as unknown as ProxyOptions),
      ).toThrow(new TypeError("filterToolsList must be a function"));
    }
    expect(output.listenerCount("error")).toBe(0);
  });

  it("forwards the tools/list request as the exact line", async () => {
    const line = '{"jsonrpc":"2.0", "id":1,"method":"tools/list","params":{"cursor":"p\\u0032"}}';
    const s = setup({ filterToolsList: filterFor() });
    s.client(`${line}\n`);
    await until(() => s.upstream.lines.length === 1, "the tools/list request");
    expect(s.upstream.lines).toEqual([line]);
    expect(s.proxy.pendingRequests).toBe(1);
    expect(s.events).toEqual([]);
  });

  it("TL-01 TL-02 TL-03 TL-04 TL-05 TL-06 sends the client the list without the tools denied outright, in order", async () => {
    const s = await listing();
    await s.server(listResult(1, ["write_file", "shell", "query", "mystery", "echo"]));
    expect(s.written()).toEqual([listResult(1, ["write_file", "query", "echo"])]);
    expect(s.events).toEqual([filtered(2, 3)]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("TL-07 keeps the other members of the result, and writes exactly one line feed", async () => {
    const s = await listing({}, "list-1");
    const extra = {
      nextCursor: "page-2",
      ttlMs: 60000,
      cacheScope: "session",
      _meta: { note: "line 1\nline 2" },
      resultType: "complete",
    };
    const answer = `${listResult("list-1", ["shell", "echo"], extra)} \t\r`;
    await s.proxy.onUpstreamFrame({
      type: "message",
      raw: encoder.encode(answer),
      value: JSON.parse(answer) as unknown,
    });
    expect(s.writtenText()).toBe(`${listResult("list-1", ["echo"], extra)}\n`);
  });

  it("TL-08 relays the upstream's own line when the policy does not hide denied tools", async () => {
    const showAll = POLICY.replace("rules:", "settings:\n  hide_denied_tools: false\nrules:");
    const s = await listing({ filterToolsList: filterFor(showAll) });
    const answer =
      '{"jsonrpc":"2.0","id":1, "result":{"tools":[{"name":"shell"},{"name":"ech\\u006f"}]}}';
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(s.events).toEqual([]);
  });

  it("relays the upstream's own line when the proxy was given no filter", async () => {
    const s = setup();
    s.client(`${listRequest(1)}\n`);
    await until(() => s.upstream.lines.length === 1, "the tools/list request");
    const answer = '{"jsonrpc":"2.0","id":1, "result":{"tools":[{"name":"shell"}]}}';
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(s.events).toEqual([]);
  });

  it("TL-09 relays a result that is not a list of tools as it is, and says so", async () => {
    const s = await listing();
    const answer = '{"jsonrpc":"2.0","id":1, "result":{"tools":{"shell":{}}}}';
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(s.events).toEqual([
      { type: "tools_list_unfiltered", reason: "unexpected_shape", policyHash: HASH },
    ]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("TL-10 relays an error response to tools/list as it is, without asking the filter", async () => {
    let asked = 0;
    const s = await listing({
      filterToolsList: (message) => {
        asked += 1;
        return filterFor()(message);
      },
    });
    const answer =
      '{"jsonrpc":"2.0","id":1, "error":{"code":-32603,"message":"boom","data":{"tools":[{"name":"shell"}]}}}';
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(asked).toBe(0);
    expect(s.events).toEqual([]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("TL-11 filters every page, each matched to its own request", async () => {
    const s = setup({ filterToolsList: filterFor() });
    s.client(
      `${listRequest(1)}\n${listRequest("1", { cursor: "2" })}\n${listRequest(3, { cursor: "3" })}\n`,
    );
    await until(() => s.upstream.lines.length === 3, "the three requests");
    await s.server(listResult(3, ["shell"]));
    await s.server(listResult("1", ["mystery", "query"], { nextCursor: "3" }));
    await s.server(listResult(1, ["echo", "shell"], { nextCursor: "2" }));
    expect(s.written()).toEqual([
      listResult(3, []),
      listResult("1", ["query"], { nextCursor: "3" }),
      listResult(1, ["echo"], { nextCursor: "2" }),
    ]);
    expect(s.events).toEqual([filtered(1, 0), filtered(1, 1), filtered(1, 1)]);
  });

  it("TL-12 asks the filter once per result, so the next list follows the policy then in force", async () => {
    let policy = policyOf(POLICY);
    const s = await listing({
      filterToolsList: createToolsListFilter({ policy: () => policy, maxMessageBytes: 1024 }),
    });
    await s.server(listResult(1, ["shell", "echo"]));
    policy = policyOf(
      "version: 1\ndefault: deny\nrules:\n  - id: shell-now\n    tool: shell\n    action: allow\n",
    );
    s.client(`${listRequest(2)}\n`);
    await until(() => s.upstream.lines.length === 2, "the second request");
    await s.server(listResult(2, ["shell", "echo"]));
    expect(s.written()).toEqual([listResult(1, ["echo"]), listResult(2, ["shell"])]);
    expect(s.events).toEqual([filtered(1, 1), filtered(1, 1, 0, policy.hash)]);
  });

  it("TL-13 denies a call of a hidden tool, and of one the list never had", async () => {
    const s = await listing({ enforce: enforcerFor(POLICY) });
    await s.server(listResult(1, ["shell", "echo"]));
    s.client(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "shell" } })}\n` +
        `${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "mystery" } })}\n`,
    );
    await until(() => s.written().length === 3, "the two denials");
    expect(s.replies().slice(1)).toEqual([
      {
        jsonrpc: "2.0",
        id: 2,
        result: {
          content: [{ type: "text", text: "Blocked by policy (rule: no-shell)." }],
          isError: true,
        },
      },
      {
        jsonrpc: "2.0",
        id: 3,
        result: {
          content: [{ type: "text", text: "Blocked by policy: no rule allows this tool call." }],
          isError: true,
        },
      },
    ]);
    expect(s.upstream.lines).toEqual([listRequest(1)]);
  });

  it("TL-14 leaves an item without a name that is a string in the list, and reports how many", async () => {
    const s = await listing();
    await s.server(listResult(1, ["shell", 7, null, "echo"]));
    expect(s.written()).toEqual([listResult(1, [7, null, "echo"])]);
    expect(s.events).toEqual([filtered(1, 3, 2)]);
  });

  it("only filters the answer to a request whose method is exactly tools/list", async () => {
    const s = setup({ filterToolsList: filterFor() });
    const methods = [
      "Tools/List",
      "tools/list ",
      "tools/list\u200b",
      "tools/lists",
      "resources/list",
    ];
    s.client(
      methods
        .map((method, index) => `${JSON.stringify({ jsonrpc: "2.0", id: index, method })}\n`)
        .join(""),
    );
    await until(() => s.upstream.lines.length === methods.length, "the requests");
    const answers = methods.map((_, index) => listResult(index, ["shell"]));
    for (const answer of answers) {
      await s.server(answer);
    }
    expect(s.written()).toEqual(answers);
    expect(s.events).toEqual([]);
  });

  it("does not filter a list the upstream sends as a request, a notification or an unsolicited response", async () => {
    const s = setup({ filterToolsList: filterFor() });
    const notification =
      '{"jsonrpc":"2.0","method":"tools/list","params":{"tools":[{"name":"shell"}]}}';
    const serverRequest = '{"jsonrpc":"2.0","id":9,"method":"tools/list"}';
    await s.server(notification);
    await s.server(serverRequest);
    expect(s.server(listResult(1, ["shell"]))).toBeUndefined();
    expect(s.written()).toEqual([notification, serverRequest]);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: listResult(1, ["shell"]).length,
      },
    ]);
  });

  it("does not track a tools/list notification, and relays the client's own tools/list result as it is", async () => {
    const s = setup({ filterToolsList: filterFor() });
    const notification = '{"jsonrpc":"2.0","method":"tools/list"}';
    const clientResult = listResult(9, ["shell"]);
    s.client(`${notification}\n${clientResult}\n`);
    await until(() => s.upstream.lines.length === 2, "both lines");
    expect(s.upstream.lines).toEqual([notification, clientResult]);
    expect(s.proxy.pendingRequests).toBe(0);
  });

  it("drops the result of a tools/list request the client cancelled", async () => {
    const s = await listing();
    s.client('{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}\n');
    await until(() => s.upstream.lines.length === 2, "the cancellation");
    expect(s.server(listResult(1, ["echo"]))).toBeUndefined();
    expect(s.written()).toEqual([]);
    expect(s.events).toEqual([
      {
        type: "dropped",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: listResult(1, ["echo"]).length,
      },
    ]);
  });

  it("answers a second result for the same tools/list request with nothing", async () => {
    const s = await listing();
    await s.server(listResult(1, ["echo"]));
    expect(s.server(listResult(1, ["shell", "echo"]))).toBeUndefined();
    expect(s.written()).toEqual([listResult(1, ["echo"])]);
  });

  it("refuses a tools/list request whose id is still pending, and does not ask the upstream twice", async () => {
    const s = await listing();
    s.client(`${listRequest(1)}\n`);
    await until(() => s.written().length === 1, "the refusal");
    expect(s.replies()).toEqual([errorReply(1, -32600, "Invalid Request")]);
    expect(s.upstream.lines).toHaveLength(1);
  });

  it("does not answer a tools/list request the upstream never answered when the upstream ends", async () => {
    const s = await listing();
    s.upstream.end();
    const exit = await s.done;
    expect(exit.failedCalls).toBe(0);
    expect(s.written()).toEqual([]);
  });

  it("relays the upstream's own line when the filtered one would be longer than a message may be", async () => {
    // `1e20` is 4 bytes as the upstream wrote it and 21 once written back.
    const answer = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","n":1e20,"pad":"${"x".repeat(930)}"}]}}`;
    expect(answer.length).toBeLessThanOrEqual(1024);
    expect(JSON.stringify(JSON.parse(answer)).length).toBeGreaterThan(1024);
    const s = await listing();
    await s.server(answer);
    expect(s.written()).toEqual([answer]);
    expect(s.events).toEqual([
      { type: "tools_list_unfiltered", reason: "too_large", policyHash: HASH },
    ]);
  });

  it("holds a line the filter produced to the limit of a message, whoever produced it", async () => {
    const line = encoder.encode(listResult(1, ["echo"]).padEnd(1024, " "));
    const atLimit = await listing({
      filterToolsList: () => ({
        outcome: "replace",
        line,
        hidden: 1,
        shown: 1,
        unchecked: 0,
        policyHash: HASH,
      }),
    });
    const answer = listResult(1, ["shell", "echo"]);
    await atLimit.server(answer);
    expect(atLimit.written()).toEqual([listResult(1, ["echo"])]);
    expect(atLimit.events).toEqual([filtered(1, 1)]);

    const over = encoder.encode(listResult(1, ["echo"]).padEnd(1025, " "));
    const above = await listing({
      filterToolsList: () => ({
        outcome: "replace",
        line: over,
        hidden: 1,
        shown: 1,
        unchecked: 0,
        policyHash: HASH,
      }),
    });
    await above.server(answer);
    expect(above.written()).toEqual([answer]);
    expect(above.events).toEqual([
      { type: "tools_list_unfiltered", reason: "failure", policyHash: undefined },
    ]);
  });

  it("relays the upstream's own line when the filter throws or answers with something that makes no sense", async () => {
    const line = encoder.encode(listResult(1, ["echo"]));
    const nonsense: unknown[] = [
      undefined,
      null,
      "replace",
      {},
      { outcome: "hide" },
      { outcome: "relay" },
      { outcome: "relay", reason: 7 },
      { outcome: "replace" },
      { outcome: "replace", line: listResult(1, ["echo"]) },
      { outcome: "replace", line: Array.from(line) },
      // Two lines in one: the client would read a message nobody relayed.
      { outcome: "replace", line: encoder.encode(`${listResult(1, ["echo"])}\n${result(7)}`) },
    ];
    const filters: ToolsListFilter[] = [
      () => {
        throw new Error("boom");
      },
      ...nonsense.map((answer) => (() => answer) as unknown as ToolsListFilter),
    ];
    for (const filterToolsList of filters) {
      const s = await listing({ filterToolsList });
      const answer = listResult(1, ["shell", "echo"]);
      await s.server(answer);
      expect(s.written()).toEqual([answer]);
      expect(s.writtenText()).toBe(`${answer}\n`);
      expect(s.events).toEqual([
        { type: "tools_list_unfiltered", reason: "failure", policyHash: undefined },
      ]);
    }
  });

  it("holds the upstream back while the client is not taking the filtered list", async () => {
    const input = new PassThrough();
    let release: (() => void) | undefined;
    const chunks: string[] = [];
    const output = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, callback) {
        chunks.push(chunk.toString("utf8"));
        release = callback;
      },
    });
    const proxy = new StdioProxy({
      input,
      output,
      maxMessageBytes: 1024,
      enforce: forwardEverything,
      audit: unaudited,
      filterToolsList: filterFor(),
    });
    const upstream = new FakeUpstream();
    void proxy.run(upstream);
    input.write(`${listRequest(1)}\n${listRequest(2)}\n`);
    await until(() => upstream.lines.length === 2, "the requests");
    const server = (line: string): void | Promise<void> =>
      proxy.onUpstreamFrame({
        type: "message",
        raw: encoder.encode(line),
        value: JSON.parse(line) as unknown,
      });

    const settled: number[] = [];
    void Promise.resolve(server(listResult(1, ["shell", "echo"]))).then(() => {
      settled.push(1);
    });
    void Promise.resolve(server(listResult(2, ["shell", "query"]))).then(() => {
      settled.push(2);
    });
    await until(() => chunks.length === 1, "the first write");
    // The upstream is told to wait: neither line counts as delivered yet.
    expect(settled).toEqual([]);
    release?.();
    await until(() => chunks.length === 2, "the second write");
    release?.();
    await until(() => settled.length === 2, "both writes to settle");
    expect(chunks.join("")).toBe(`${listResult(1, ["echo"])}\n${listResult(2, ["query"])}\n`);
  });
});
