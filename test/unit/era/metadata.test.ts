import { describe, expect, it } from "vitest";

import {
  boundedText,
  CLIENT_INFO_META_KEY,
  MAX_METADATA_LENGTH,
  parseTraceparent,
  PROTOCOL_VERSION_META_KEY,
  readClientInfo,
  readInitializeClientInfo,
  readNegotiatedVersion,
  readRequestMetadata,
  TRACEPARENT_META_KEY,
} from "../../../src/era/index.js";

const TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
const TRACEPARENT = `00-${TRACE_ID}-00f067aa0ba902b7-01`;
const NOTHING = { protocolVersion: undefined, clientInfo: undefined, traceId: undefined };

/** A value parsed from JSON text, as the gateway receives it. */
function parsed(text: string): Record<string, unknown> {
  return JSON.parse(text) as Record<string, unknown>;
}

function requestWithMeta(meta: unknown): Record<string, unknown> {
  return { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", _meta: meta } };
}

describe("metadata keys", () => {
  it("are the names the protocol defines", () => {
    expect(PROTOCOL_VERSION_META_KEY).toBe("io.modelcontextprotocol/protocolVersion");
    expect(CLIENT_INFO_META_KEY).toBe("io.modelcontextprotocol/clientInfo");
    expect(TRACEPARENT_META_KEY).toBe("traceparent");
    expect(MAX_METADATA_LENGTH).toBe(256);
  });
});

describe("boundedText", () => {
  it("keeps a string within the limit as it is", () => {
    expect(boundedText("2026-07-28")).toBe("2026-07-28");
    expect(boundedText("x".repeat(256))).toBe("x".repeat(256));
  });

  it("cuts a longer string at the limit", () => {
    expect(boundedText("x".repeat(257))).toBe("x".repeat(256));
    expect(boundedText("ab".repeat(100_000))).toHaveLength(256);
  });

  it.each([[""], [undefined], [null], [7], [true], [["a"]], [{ a: 1 }]])(
    "yields nothing for %j",
    (value) => {
      expect(boundedText(value)).toBeUndefined();
    },
  );

  it("replaces a surrogate the cut left without its pair", () => {
    // U+1F600 is two code units; the cut falls between them.
    const text = "x".repeat(255) + "\u{1F600}";
    const cut = boundedText(text);
    expect(cut).toBe("x".repeat(255) + "\uFFFD");
    expect(cut?.isWellFormed()).toBe(true);
  });

  it("replaces a lone surrogate that was already in the input", () => {
    expect(boundedText(parsed('{"v":"a\\ud800b"}')["v"])).toBe("a\uFFFDb");
  });
});

describe("readClientInfo", () => {
  it("reads name and version and nothing else", () => {
    expect(
      readClientInfo({ name: "ExampleClient", version: "1.2.3", title: "Example", extra: {} }),
    ).toEqual({ name: "ExampleClient", version: "1.2.3" });
  });

  it("ER-07 ignores a field of the wrong type and keeps the other", () => {
    expect(readClientInfo({ name: 42, version: "1.0" })).toEqual({ version: "1.0" });
    expect(readClientInfo({ name: "client", version: { major: 1 } })).toEqual({ name: "client" });
    expect(readClientInfo({ name: ["client"], version: null })).toBeUndefined();
    expect(readClientInfo({ name: "", version: "" })).toBeUndefined();
  });

  it.each([[undefined], [null], ["client"], [7], [true], [[{ name: "client" }]], [{}]])(
    "ER-07 yields nothing for %j",
    (value) => {
      expect(readClientInfo(value)).toBeUndefined();
    },
  );

  it("ER-08 cuts a name or a version longer than 256 characters", () => {
    const info = readClientInfo({ name: "n".repeat(100_000), version: "v".repeat(300) });
    expect(info).toEqual({ name: "n".repeat(256), version: "v".repeat(256) });
  });

  it("reads own properties only", () => {
    const inherited = Object.create({ name: "inherited", version: "9" }) as Record<string, unknown>;
    expect(readClientInfo(inherited)).toBeUndefined();
    // Keys that would reach the prototype are plain data in parsed JSON.
    expect(readClientInfo(parsed('{"__proto__":{"name":"x"},"constructor":"y"}'))).toBeUndefined();
  });
});

describe("parseTraceparent", () => {
  it("ER-09 yields the trace id of a well-formed value", () => {
    expect(parseTraceparent(TRACEPARENT)).toBe(TRACE_ID);
    expect(parseTraceparent(`00-${TRACE_ID}-00f067aa0ba902b7-00`)).toBe(TRACE_ID);
  });

  it("ER-09 accepts a later version, with or without further fields", () => {
    expect(parseTraceparent(`01-${TRACE_ID}-00f067aa0ba902b7-01`)).toBe(TRACE_ID);
    expect(parseTraceparent(`cc-${TRACE_ID}-00f067aa0ba902b7-01-what-the-future-holds`)).toBe(
      TRACE_ID,
    );
  });

  it.each([
    ["not a string", 7],
    ["null", null],
    ["an object", { traceparent: TRACEPARENT }],
    ["empty", ""],
    ["too short", `00-${TRACE_ID}-00f067aa0ba902b7-0`],
    ["three fields", `00-${TRACE_ID}-00f067aa0ba902b7`],
    ["upper-case hexadecimal", `00-${TRACE_ID.toUpperCase()}-00f067aa0ba902b7-01`],
    ["a letter that is not hexadecimal", `00-${TRACE_ID.slice(0, 31)}g-00f067aa0ba902b7-01`],
    ["a version that is not hexadecimal", `0x-${TRACE_ID}-00f067aa0ba902b7-01`],
    ["a parent id that is not hexadecimal", `00-${TRACE_ID}-00f067aa0ba902bz-01`],
    ["flags that are not hexadecimal", `00-${TRACE_ID}-00f067aa0ba902b7-0z`],
    ["version ff", `ff-${TRACE_ID}-00f067aa0ba902b7-01`],
    ["a trace id of zeros", `00-${"0".repeat(32)}-00f067aa0ba902b7-01`],
    ["a parent id of zeros", `00-${TRACE_ID}-${"0".repeat(16)}-01`],
    ["a wrong first separator", `00_${TRACE_ID}-00f067aa0ba902b7-01`],
    ["a wrong second separator", `00-${TRACE_ID}_00f067aa0ba902b7-01`],
    ["a wrong third separator", `00-${TRACE_ID}-00f067aa0ba902b7_01`],
    ["a short trace id", `00-${TRACE_ID.slice(1)}-00f067aa0ba902b7-011`],
    ["version 00 with a further field", `${TRACEPARENT}-extra`],
    ["version 00 followed by anything", `${TRACEPARENT}0`],
    [
      "a later version followed by something other than a field",
      `01-${TRACE_ID}-00f067aa0ba902b7-01x`,
    ],
    ["leading space", ` ${TRACEPARENT}`],
    ["trailing line feed", `${TRACEPARENT}\n`],
    [
      "a later version longer than the limit",
      `01-${TRACE_ID}-00f067aa0ba902b7-01-${"a".repeat(600)}`,
    ],
  ])("ER-10 ignores %s", (_what, value) => {
    expect(parseTraceparent(value)).toBeUndefined();
  });
});

describe("readRequestMetadata", () => {
  it("ER-03 ER-04 ER-09 reads protocol version, client description and trace id from params._meta", () => {
    expect(
      readRequestMetadata(
        requestWithMeta({
          [PROTOCOL_VERSION_META_KEY]: "2026-07-28",
          [CLIENT_INFO_META_KEY]: { name: "ExampleClient", version: "2.0.0" },
          "io.modelcontextprotocol/clientCapabilities": {},
          traceparent: TRACEPARENT,
          tracestate: "vendor=value",
          progressToken: "abc",
        }),
      ),
    ).toEqual({
      protocolVersion: "2026-07-28",
      clientInfo: { name: "ExampleClient", version: "2.0.0" },
      traceId: TRACE_ID,
    });
  });

  it("reads each field on its own", () => {
    expect(readRequestMetadata(requestWithMeta({ traceparent: TRACEPARENT }))).toEqual({
      ...NOTHING,
      traceId: TRACE_ID,
    });
    expect(readRequestMetadata(requestWithMeta({ [CLIENT_INFO_META_KEY]: { name: "c" } }))).toEqual(
      { ...NOTHING, clientInfo: { name: "c" } },
    );
  });

  it.each([
    ["a string", "meta"],
    ["a number", 1],
    ["null", null],
    ["an array", [{ [PROTOCOL_VERSION_META_KEY]: "2026-07-28" }]],
    ["true", true],
  ])("ER-06 yields nothing when _meta is %s", (_what, meta) => {
    expect(readRequestMetadata(requestWithMeta(meta))).toEqual(NOTHING);
  });

  it.each([
    ["missing", { jsonrpc: "2.0", id: 1, method: "tools/call" }],
    ["null", { jsonrpc: "2.0", id: 1, method: "tools/call", params: null }],
    ["an array", { jsonrpc: "2.0", id: 1, method: "tools/call", params: [{ _meta: {} }] }],
    ["a string", { jsonrpc: "2.0", id: 1, method: "tools/call", params: "_meta" }],
    ["without _meta", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo" } }],
  ])("ER-06 yields nothing when params is %s", (_what, message) => {
    expect(readRequestMetadata(message)).toEqual(NOTHING);
  });

  it.each([[7], [null], [true], [""], [["2026-07-28"]], [{ version: "2026-07-28" }]])(
    "ER-06 does not take %j for a protocol version",
    (version) => {
      expect(
        readRequestMetadata(requestWithMeta({ [PROTOCOL_VERSION_META_KEY]: version })),
      ).toEqual(NOTHING);
    },
  );

  it("ER-07 ER-10 ignores a malformed field without losing the others", () => {
    expect(
      readRequestMetadata(
        requestWithMeta({
          [PROTOCOL_VERSION_META_KEY]: "2026-07-28",
          [CLIENT_INFO_META_KEY]: "ExampleClient",
          traceparent: "00-not-a-trace-01",
        }),
      ),
    ).toEqual({ ...NOTHING, protocolVersion: "2026-07-28" });
  });

  it("cuts a protocol version longer than 256 characters", () => {
    const metadata = readRequestMetadata(
      requestWithMeta({ [PROTOCOL_VERSION_META_KEY]: "9".repeat(5000) }),
    );
    expect(metadata.protocolVersion).toBe("9".repeat(256));
  });

  it("does not look for metadata anywhere but params._meta", () => {
    const meta = { [PROTOCOL_VERSION_META_KEY]: "2026-07-28", traceparent: TRACEPARENT };
    expect(readRequestMetadata({ jsonrpc: "2.0", id: 1, method: "m", _meta: meta })).toEqual(
      NOTHING,
    );
    expect(
      readRequestMetadata({
        jsonrpc: "2.0",
        id: 1,
        method: "m",
        params: { arguments: { _meta: meta } },
      }),
    ).toEqual(NOTHING);
    expect(
      readRequestMetadata({ jsonrpc: "2.0", id: 1, method: "m", params: { ...meta } }),
    ).toEqual(NOTHING);
  });

  it("reads own properties only", () => {
    const params = Object.create({
      _meta: { [PROTOCOL_VERSION_META_KEY]: "2026-07-28" },
    }) as Record<string, unknown>;
    expect(readRequestMetadata({ jsonrpc: "2.0", id: 1, method: "m", params })).toEqual(NOTHING);
    const meta = Object.create({ [PROTOCOL_VERSION_META_KEY]: "2026-07-28" }) as unknown;
    expect(readRequestMetadata(requestWithMeta(meta))).toEqual(NOTHING);
    expect(
      readRequestMetadata(
        parsed('{"params":{"_meta":{"__proto__":{"traceparent":"' + TRACEPARENT + '"}}}}'),
      ),
    ).toEqual(NOTHING);
  });
});

describe("readInitializeClientInfo", () => {
  it("ER-01 reads the client description of an initialize request", () => {
    expect(
      readInitializeClientInfo({
        jsonrpc: "2.0",
        id: 0,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "ExampleClient", version: "1.0.0" },
        },
      }),
    ).toEqual({ name: "ExampleClient", version: "1.0.0" });
  });

  it.each([
    ["no params", { method: "initialize" }],
    ["params that are not an object", { method: "initialize", params: ["clientInfo"] }],
    ["no clientInfo", { method: "initialize", params: { protocolVersion: "2025-11-25" } }],
    ["a clientInfo that is not an object", { method: "initialize", params: { clientInfo: "c" } }],
  ])("ER-07 yields nothing for %s", (_what, message) => {
    expect(readInitializeClientInfo(message)).toBeUndefined();
  });
});

describe("readNegotiatedVersion", () => {
  it("ER-02 reads the protocol version of a result", () => {
    expect(
      readNegotiatedVersion({
        jsonrpc: "2.0",
        id: 0,
        result: { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "s" } },
      }),
    ).toBe("2025-06-18");
  });

  it.each([
    ["an error response", { jsonrpc: "2.0", id: 0, error: { code: -32602, message: "no" } }],
    ["a result that is not an object", { jsonrpc: "2.0", id: 0, result: "2025-06-18" }],
    ["a null result", { jsonrpc: "2.0", id: 0, result: null }],
    ["a result without a version", { jsonrpc: "2.0", id: 0, result: { capabilities: {} } }],
    [
      "a version that is not a string",
      { jsonrpc: "2.0", id: 0, result: { protocolVersion: 2025 } },
    ],
    ["an empty version", { jsonrpc: "2.0", id: 0, result: { protocolVersion: "" } }],
  ])("yields nothing for %s", (_what, response) => {
    expect(readNegotiatedVersion(response)).toBeUndefined();
  });

  it("cuts a version longer than 256 characters", () => {
    expect(readNegotiatedVersion({ result: { protocolVersion: "v".repeat(1000) } })).toBe(
      "v".repeat(256),
    );
  });
});
