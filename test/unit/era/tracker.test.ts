import { describe, expect, it } from "vitest";

import {
  CLIENT_INFO_META_KEY,
  EraTracker,
  INITIALIZE_METHOD,
  PROTOCOL_VERSION_META_KEY,
  toolErrorResponse,
} from "../../../src/era/index.js";

const TRACE_ID = "0af7651916cd43dd8448eb211c80319c";
const TRACEPARENT = `00-${TRACE_ID}-b7ad6b7169203331-01`;
const UNKNOWN = { era: "unknown", protocolVersion: undefined, clientInfo: undefined };

type Message = Record<string, unknown>;

function initialize(clientInfo: unknown = { name: "LegacyClient", version: "1.0.0" }): Message {
  return {
    jsonrpc: "2.0",
    id: 0,
    method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo },
  };
}

function initialized(protocolVersion: unknown = "2025-06-18"): Message {
  return { jsonrpc: "2.0", id: 0, result: { protocolVersion, capabilities: {} } };
}

function legacyCall(meta?: unknown): Message {
  const params = meta === undefined ? { name: "echo" } : { name: "echo", _meta: meta };
  return { jsonrpc: "2.0", id: 1, method: "tools/call", params };
}

function modernCall(extra: Message = {}, version: unknown = "2026-07-28"): Message {
  return {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "echo", _meta: { [PROTOCOL_VERSION_META_KEY]: version, ...extra } },
  };
}

describe("EraTracker", () => {
  it("knows nothing about a connection before any request", () => {
    expect(INITIALIZE_METHOD).toBe("initialize");
    expect(new EraTracker().connection).toEqual(UNKNOWN);
  });

  it("ER-01 an initialize request makes the connection legacy and captures the client description", () => {
    const tracker = new EraTracker();
    const context = tracker.observeRequest("initialize", initialize());
    expect(context).toEqual({
      era: "legacy",
      assumed: false,
      protocolVersion: undefined,
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
      traceId: undefined,
    });
    expect(tracker.connection).toEqual({
      era: "legacy",
      protocolVersion: undefined,
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });
  });

  it("ER-02 the protocol version is the one in the upstream's response, not the one the client asked for", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("initialize", initialize());
    expect(tracker.connection.protocolVersion).toBeUndefined();
    tracker.observeInitializeResponse(initialized("2025-06-18"));
    expect(tracker.connection).toEqual({
      era: "legacy",
      protocolVersion: "2025-06-18",
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });
    expect(tracker.observeRequest("tools/call", legacyCall())).toEqual({
      era: "legacy",
      assumed: false,
      protocolVersion: "2025-06-18",
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
      traceId: undefined,
    });
  });

  it.each([
    ["an error", { jsonrpc: "2.0", id: 0, error: { code: -32602, message: "Unsupported" } }],
    ["a result without a version", { jsonrpc: "2.0", id: 0, result: { capabilities: {} } }],
    ["a version that is not a string", initialized(20250618)],
  ])("ER-02 %s in answer to initialize leaves the version unknown", (_what, response) => {
    const tracker = new EraTracker();
    tracker.observeRequest("initialize", initialize());
    tracker.observeInitializeResponse(response);
    expect(tracker.connection).toEqual({
      era: "legacy",
      protocolVersion: undefined,
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });
  });

  it("ER-02 an unusable answer does not erase a version already known", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("initialize", initialize());
    tracker.observeInitializeResponse(initialized("2025-06-18"));
    tracker.observeInitializeResponse({ jsonrpc: "2.0", id: 0, result: {} });
    expect(tracker.connection.protocolVersion).toBe("2025-06-18");
  });

  it("ER-02 ignores an initialize response when the client never sent initialize", () => {
    const tracker = new EraTracker();
    tracker.observeInitializeResponse(initialized("2025-06-18"));
    expect(tracker.connection).toEqual(UNKNOWN);
    expect(tracker.observeRequest("tools/call", legacyCall()).protocolVersion).toBeUndefined();
  });

  it("a second initialize replaces what the first one established", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("initialize", initialize());
    tracker.observeInitializeResponse(initialized("2025-06-18"));
    tracker.observeRequest("initialize", initialize({ name: "OtherClient" }));
    expect(tracker.connection).toEqual({
      era: "legacy",
      protocolVersion: undefined,
      clientInfo: { name: "OtherClient" },
    });
    tracker.observeInitializeResponse(initialized("2025-11-25"));
    expect(tracker.connection.protocolVersion).toBe("2025-11-25");
  });

  it("ER-03 a request whose metadata names a protocol version is modern", () => {
    const tracker = new EraTracker();
    const context = tracker.observeRequest("tools/call", modernCall());
    expect(context).toEqual({
      era: "modern",
      assumed: false,
      protocolVersion: "2026-07-28",
      clientInfo: undefined,
      traceId: undefined,
    });
    expect(tracker.connection).toEqual({
      era: "modern",
      protocolVersion: "2026-07-28",
      clientInfo: undefined,
    });
  });

  it("ER-03 any method can be the modern request that shows the era", () => {
    const tracker = new EraTracker();
    const context = tracker.observeRequest("server/discover", {
      jsonrpc: "2.0",
      id: "d",
      method: "server/discover",
      params: { _meta: { [PROTOCOL_VERSION_META_KEY]: "2026-07-28" } },
    });
    expect(context.era).toBe("modern");
    expect(tracker.connection.era).toBe("modern");
  });

  it("ER-04 the client description is captured from each modern request", () => {
    const tracker = new EraTracker();
    const first = tracker.observeRequest(
      "tools/call",
      modernCall({ [CLIENT_INFO_META_KEY]: { name: "ModernClient", version: "2.0.0" } }),
    );
    expect(first.clientInfo).toEqual({ name: "ModernClient", version: "2.0.0" });
    expect(tracker.connection.clientInfo).toEqual({ name: "ModernClient", version: "2.0.0" });

    const second = tracker.observeRequest(
      "tools/call",
      modernCall(
        { [CLIENT_INFO_META_KEY]: { name: "ModernClient", version: "2.0.1" } },
        "2026-09-01",
      ),
    );
    expect(second).toMatchObject({
      protocolVersion: "2026-09-01",
      clientInfo: { name: "ModernClient", version: "2.0.1" },
    });

    // A request that does not describe its client does not inherit the previous description.
    const third = tracker.observeRequest("tools/call", modernCall());
    expect(third.clientInfo).toBeUndefined();
    expect(tracker.connection.clientInfo).toBeUndefined();
  });

  it("ER-05 a tools/call with no handshake and no protocol version is treated as legacy, and says it is an assumption", () => {
    const tracker = new EraTracker();
    const context = tracker.observeRequest("tools/call", legacyCall());
    expect(context).toEqual({
      era: "legacy",
      assumed: true,
      protocolVersion: undefined,
      clientInfo: undefined,
      traceId: undefined,
    });
    // An assumption is not evidence: the connection is still unknown.
    expect(tracker.connection).toEqual(UNKNOWN);
  });

  it("ER-05 the assumption ends with the handshake, and not before", () => {
    const tracker = new EraTracker();
    expect(tracker.observeRequest("tools/list", { method: "tools/list" }).assumed).toBe(true);
    expect(tracker.observeRequest("tools/call", legacyCall()).assumed).toBe(true);
    tracker.observeRequest("initialize", initialize());
    expect(tracker.observeRequest("tools/call", legacyCall()).assumed).toBe(false);
  });

  it("ER-05 a request without a protocol version is still an assumed legacy one after modern requests", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("tools/call", modernCall());
    expect(tracker.observeRequest("tools/call", legacyCall())).toMatchObject({
      era: "legacy",
      assumed: true,
      protocolVersion: undefined,
    });
    // The latest evidence is still the modern request.
    expect(tracker.connection.era).toBe("modern");
  });

  it.each([
    ["a string", "io.modelcontextprotocol/protocolVersion"],
    ["an array", [PROTOCOL_VERSION_META_KEY, "2026-07-28"]],
    ["a number", 20260728],
    ["null", null],
  ])("ER-06 _meta that is %s neither fails nor changes the era", (_what, meta) => {
    const fresh = new EraTracker();
    expect(fresh.observeRequest("tools/call", legacyCall(meta))).toMatchObject({
      era: "legacy",
      assumed: true,
    });
    expect(fresh.connection).toEqual(UNKNOWN);

    const legacy = new EraTracker();
    legacy.observeRequest("initialize", initialize());
    legacy.observeInitializeResponse(initialized());
    const before = legacy.connection;
    expect(legacy.observeRequest("tools/call", legacyCall(meta))).toMatchObject({
      era: "legacy",
      assumed: false,
    });
    expect(legacy.connection).toEqual(before);

    const modern = new EraTracker();
    modern.observeRequest("tools/call", modernCall());
    const seen = modern.connection;
    modern.observeRequest("tools/call", legacyCall(meta));
    expect(modern.connection).toEqual(seen);
  });

  it("ER-06 a protocol version of the wrong type does not make a request modern", () => {
    const tracker = new EraTracker();
    expect(tracker.observeRequest("tools/call", modernCall({}, 20260728))).toMatchObject({
      era: "legacy",
      assumed: true,
    });
    expect(tracker.observeRequest("tools/call", modernCall({}, ""))).toMatchObject({
      era: "legacy",
    });
    expect(tracker.connection).toEqual(UNKNOWN);
  });

  it("ER-07 a client description with fields of the wrong type is ignored, in both eras", () => {
    const legacy = new EraTracker();
    expect(
      legacy.observeRequest("initialize", initialize({ name: { text: "x" }, version: 1 }))
        .clientInfo,
    ).toBeUndefined();
    expect(
      legacy.observeRequest("initialize", initialize("LegacyClient")).clientInfo,
    ).toBeUndefined();
    expect(
      legacy.observeRequest("initialize", initialize({ name: 1, version: "3" })).clientInfo,
    ).toEqual({ version: "3" });

    const modern = new EraTracker();
    const context = modern.observeRequest(
      "tools/call",
      modernCall({ [CLIENT_INFO_META_KEY]: { name: ["x"], version: false } }),
    );
    expect(context).toMatchObject({ era: "modern", clientInfo: undefined });
  });

  it("ER-08 a client name longer than 256 characters is cut, in both eras", () => {
    const long = "A".repeat(10_000);
    const legacy = new EraTracker();
    legacy.observeRequest("initialize", initialize({ name: long, version: long }));
    expect(legacy.connection.clientInfo).toEqual({
      name: "A".repeat(256),
      version: "A".repeat(256),
    });

    const modern = new EraTracker();
    const context = modern.observeRequest(
      "tools/call",
      modernCall({ [CLIENT_INFO_META_KEY]: { name: long } }),
    );
    expect(context.clientInfo).toEqual({ name: "A".repeat(256) });
  });

  it("ER-09 a well-formed traceparent yields the trace id of the request, in both eras", () => {
    const tracker = new EraTracker();
    expect(
      tracker.observeRequest("tools/call", modernCall({ traceparent: TRACEPARENT })).traceId,
    ).toBe(TRACE_ID);
    expect(
      tracker.observeRequest("tools/call", legacyCall({ traceparent: TRACEPARENT })),
    ).toMatchObject({ era: "legacy", traceId: TRACE_ID });
    const withTrace = initialize();
    (withTrace["params"] as Message)["_meta"] = { traceparent: TRACEPARENT };
    expect(tracker.observeRequest("initialize", withTrace).traceId).toBe(TRACE_ID);
    // The trace belongs to its request: the next one has none.
    expect(tracker.observeRequest("tools/call", legacyCall()).traceId).toBeUndefined();
  });

  it.each([
    ["an upper-case one", TRACEPARENT.toUpperCase()],
    ["a trace id of zeros", `00-${"0".repeat(32)}-b7ad6b7169203331-01`],
    ["a number", 7],
    ["an object", { "trace-id": TRACE_ID }],
  ])("ER-10 a malformed traceparent (%s) is ignored", (_what, traceparent) => {
    const tracker = new EraTracker();
    expect(tracker.observeRequest("tools/call", modernCall({ traceparent }))).toMatchObject({
      era: "modern",
      traceId: undefined,
    });
    expect(
      tracker.observeRequest("tools/call", legacyCall({ traceparent })).traceId,
    ).toBeUndefined();
  });

  it("ER-12 legacy and modern requests alternating on one connection each get their own shape", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("initialize", initialize());
    tracker.observeInitializeResponse(initialized("2025-11-25"));

    const requests: [Message, "legacy" | "modern"][] = [
      [legacyCall(), "legacy"],
      [modernCall({ [CLIENT_INFO_META_KEY]: { name: "ModernClient" } }), "modern"],
      [legacyCall(), "legacy"],
      [modernCall(), "modern"],
      [legacyCall({ progressToken: 1 }), "legacy"],
    ];
    const contexts = requests.map(([message]) => tracker.observeRequest("tools/call", message));
    expect(contexts.map((context) => context.era)).toEqual(requests.map(([, era]) => era));
    expect(contexts.map((context) => context.assumed)).toEqual([false, false, false, false, false]);

    // Each request is described by its own era's source, not by whatever came last.
    expect(contexts[1]).toMatchObject({
      protocolVersion: "2026-07-28",
      clientInfo: { name: "ModernClient" },
    });
    expect(contexts[2]).toMatchObject({
      protocolVersion: "2025-11-25",
      clientInfo: { name: "LegacyClient", version: "1.0.0" },
    });
    expect(contexts[3]).toMatchObject({ protocolVersion: "2026-07-28", clientInfo: undefined });

    const answers = contexts.map((context, index) =>
      toolErrorResponse(index, context.era, "Blocked by policy: no rule allows this tool call."),
    );
    expect(answers.map((answer) => Object.hasOwn(answer.result, "resultType"))).toEqual([
      false,
      true,
      false,
      true,
      false,
    ]);
    expect(answers[1]?.result.resultType).toBe("complete");
  });

  it("ER-12 the connection reports the latest evidence", () => {
    const tracker = new EraTracker();
    tracker.observeRequest("tools/call", modernCall());
    expect(tracker.connection.era).toBe("modern");
    tracker.observeRequest("initialize", initialize());
    expect(tracker.connection.era).toBe("legacy");
    tracker.observeRequest("tools/call", modernCall({}, "2026-09-01"));
    expect(tracker.connection).toEqual({
      era: "modern",
      protocolVersion: "2026-09-01",
      clientInfo: undefined,
    });
  });

  it("an initialize request is a handshake even when its metadata names a protocol version", () => {
    const tracker = new EraTracker();
    const message = initialize();
    (message["params"] as Message)["_meta"] = { [PROTOCOL_VERSION_META_KEY]: "2026-07-28" };
    expect(tracker.observeRequest("initialize", message)).toMatchObject({
      era: "legacy",
      assumed: false,
      protocolVersion: undefined,
    });
    expect(tracker.connection.era).toBe("legacy");
  });

  it("only the exact method name is a handshake", () => {
    const tracker = new EraTracker();
    for (const method of ["Initialize", "initialize ", "INITIALIZE", "notifications/initialized"]) {
      expect(tracker.observeRequest(method, { ...initialize(), method }).assumed).toBe(true);
    }
    expect(tracker.connection).toEqual(UNKNOWN);
  });
});
