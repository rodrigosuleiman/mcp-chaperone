import { describe, expect, it } from "vitest";

import { FrameReader } from "../../../src/framing/index.js";
import type { FrameEvent } from "../../../src/framing/index.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytes(text: string): Uint8Array {
  return encoder.encode(text);
}

function collect(maxMessageBytes = 1024): { reader: FrameReader; events: FrameEvent[] } {
  const events: FrameEvent[] = [];
  const reader = new FrameReader({ maxMessageBytes, onEvent: (event) => events.push(event) });
  return { reader, events };
}

/** Feeds the chunks and returns every event, with raw lines decoded for readable assertions. */
function read(chunks: readonly (string | Uint8Array)[], maxMessageBytes = 1024): unknown[] {
  const { reader, events } = collect(maxMessageBytes);
  for (const chunk of chunks) {
    reader.push(typeof chunk === "string" ? bytes(chunk) : chunk);
  }
  reader.end();
  return events.map((event) =>
    event.type === "message" ? { ...event, raw: decoder.decode(event.raw) } : event,
  );
}

function message(raw: string): unknown {
  return { type: "message", raw, value: JSON.parse(raw) as unknown };
}

const END = { type: "end", discardedBytes: 0 };

/** A JSON string literal that is exactly `size` bytes long. */
function jsonOfSize(size: number): string {
  return `"${"a".repeat(size - 2)}"`;
}

describe("FrameReader", () => {
  it("FR-01 one complete line produces one message", () => {
    const line = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
    expect(read([`${line}\n`])).toEqual([message(line), END]);
  });

  it("FR-02 two messages in the same chunk produce two messages, in order", () => {
    expect(read(['{"id":1}\n{"id":2}\n'])).toEqual([message('{"id":1}'), message('{"id":2}'), END]);
  });

  it("FR-03 a message split across several chunks is reassembled", () => {
    expect(read(['{"jsonrpc":', '"2.0",', '"id"', ":7}", "\n"])).toEqual([
      message('{"jsonrpc":"2.0","id":7}'),
      END,
    ]);
  });

  it("FR-04 a multibyte UTF-8 character split between chunks is reassembled intact", () => {
    const line = '{"text":"aç€😀z"}';
    const whole = bytes(`${line}\n`);
    for (let cut = 1; cut < whole.length; cut += 1) {
      expect(read([whole.subarray(0, cut), whole.subarray(cut)])).toEqual([message(line), END]);
    }
  });

  it("FR-05 CRLF is accepted as a terminator", () => {
    expect(read(['{"id":1}\r\n{"id":2}\r\n'])).toEqual([
      message('{"id":1}'),
      message('{"id":2}'),
      END,
    ]);
  });

  it("FR-05 CRLF split between chunks is still one terminator", () => {
    expect(read(['{"id":1}\r', '\n{"id":2}', "\r", "\n"])).toEqual([
      message('{"id":1}'),
      message('{"id":2}'),
      END,
    ]);
  });

  it("FR-05 a carriage return that is not followed by a line feed stays in the line", () => {
    expect(read(['{"id":\r', "1}\n", "[1,\r", "\r", "2]\n"])).toEqual([
      message('{"id":\r1}'),
      message("[1,\r\r2]"),
      END,
    ]);
  });

  it("FR-06 empty and whitespace-only lines are ignored", () => {
    expect(read(["\n", "\r\n", "   \n", " \t \r\n", '{"id":1}\n', "\n"])).toEqual([
      message('{"id":1}'),
      END,
    ]);
  });

  it("FR-07 a line exactly at the limit is accepted", () => {
    const line = jsonOfSize(64);
    expect(read([`${line}\n`], 64)).toEqual([message(line), END]);
    expect(read([`${line}\r\n`], 64)).toEqual([message(line), END]);
    expect(read([`${line}\r`, "\n"], 64)).toEqual([message(line), END]);
    expect(read([line.slice(0, 40), line.slice(40), "\r", "\n"], 64)).toEqual([message(line), END]);
  });

  it("FR-08 a line one byte over the limit is dropped and reported", () => {
    const line = jsonOfSize(65);
    const dropped = [{ type: "oversized", bytes: 65 }, END];
    expect(read([`${line}\n`], 64)).toEqual(dropped);
    expect(read([`${line}\r\n`], 64)).toEqual(dropped);
    expect(read([line, "\n"], 64)).toEqual(dropped);
    expect(read([line, "\r", "\n"], 64)).toEqual(dropped);
    expect(read([line.slice(0, 30), line.slice(30), "\r\n"], 64)).toEqual(dropped);
    expect(read([line.slice(0, 64), line.slice(64), "\n"], 64)).toEqual(dropped);
  });

  it("FR-08 a carriage return inside the line counts toward the limit", () => {
    const line = `[${" ".repeat(62)}\r]`;
    expect(read([line.slice(0, 64), line.slice(64), "\n"], 64)).toEqual([
      { type: "oversized", bytes: 65 },
      END,
    ]);
    expect(read([line.slice(0, 63), "\r", "]\r", "\n"], 64)).toEqual([
      { type: "oversized", bytes: 65 },
      END,
    ]);
  });

  it("FR-09 the line after an oversized line is read normally", () => {
    const big = "x".repeat(500);
    expect(read([`${big}\n{"id":1}\n`], 64)).toEqual([
      { type: "oversized", bytes: 500 },
      message('{"id":1}'),
      END,
    ]);
    expect(read([big.slice(0, 100), big.slice(100), '\r\n{"id":2}\n'], 64)).toEqual([
      { type: "oversized", bytes: 500 },
      message('{"id":2}'),
      END,
    ]);
  });

  it("FR-10 a huge line without a line feed never grows the buffer past the limit", () => {
    const limit = 1024 * 1024;
    const chunk = new Uint8Array(64 * 1024).fill(0x61);
    const chunkCount = 4096; // 256 MiB in total
    const { reader, events } = collect(limit);

    // The unit project runs with --expose-gc, so the baseline is taken after a
    // full collection instead of depending on what earlier tests left behind.
    const collectGarbage = globalThis.gc;
    if (collectGarbage === undefined) {
      throw new Error("this test needs --expose-gc (set for the unit project in vitest.config.ts)");
    }
    collectGarbage();
    const before = process.memoryUsage().arrayBuffers;
    let peakBuffered = 0;
    let peakGrowth = 0;
    for (let index = 0; index < chunkCount; index += 1) {
      reader.push(chunk);
      peakBuffered = Math.max(peakBuffered, reader.bufferedBytes);
      peakGrowth = Math.max(peakGrowth, process.memoryUsage().arrayBuffers - before);
    }

    expect(peakBuffered).toBeLessThanOrEqual(limit);
    expect(reader.bufferedBytes).toBe(0);
    // Buffer memory held by the process grew by a few times the limit at most,
    // against 256 MiB of input.
    expect(peakGrowth).toBeLessThan(8 * limit);
    expect(events).toEqual([]);

    reader.push(bytes('\n{"id":1}\n'));
    expect(events).toHaveLength(2);
    expect(events[0]).toEqual({ type: "oversized", bytes: chunk.length * chunkCount });
    expect(events[1]).toMatchObject({ type: "message", value: { id: 1 } });
  });

  it("FR-10 the buffer holds at most the limit while a line is still within it", () => {
    const { reader } = collect(64);
    reader.push(bytes("a".repeat(64)));
    expect(reader.bufferedBytes).toBe(64);
    reader.push(bytes("\r"));
    expect(reader.bufferedBytes).toBe(64);
    reader.push(bytes("b"));
    expect(reader.bufferedBytes).toBe(0);
  });

  it("FR-11 end of input with a partial line drops it and signals the end", () => {
    expect(read(['{"id":1}\n{"id":'])).toEqual([
      message('{"id":1}'),
      { type: "end", discardedBytes: 6 },
    ]);
    expect(read(['{"id":2}'])).toEqual([{ type: "end", discardedBytes: 8 }]);
    expect(read(['{"id":2}\r'])).toEqual([{ type: "end", discardedBytes: 9 }]);
    expect(read(["x".repeat(100)], 64)).toEqual([{ type: "end", discardedBytes: 100 }]);
    expect(read([])).toEqual([END]);
  });

  it("FR-11 nothing can be pushed after the end, and ending twice reports once", () => {
    const { reader, events } = collect();
    reader.end();
    reader.end();
    expect(events).toEqual([END]);
    expect(() => {
      reader.push(bytes("{}\n"));
    }).toThrow("FrameReader.push called after end");
  });

  it("FR-12 invalid JSON is reported as a parse error and the reader keeps going", () => {
    expect(read(['{"id":1\n', "not json\n", '{"id":2}\n', "{'a':1}\n", '{"a":1}}\n'])).toEqual([
      { type: "parse_error", reason: "invalid_json", bytes: 7 },
      { type: "parse_error", reason: "invalid_json", bytes: 8 },
      message('{"id":2}'),
      { type: "parse_error", reason: "invalid_json", bytes: 7 },
      { type: "parse_error", reason: "invalid_json", bytes: 8 },
      END,
    ]);
  });

  it("FR-12 events for rejected lines never carry the line content", () => {
    const { reader, events } = collect(16);
    reader.push(bytes('secret-token\n"secret-token-that-is-too-long"\n'));
    expect(JSON.stringify(events)).not.toContain("secret");
    expect(events.map((event) => Object.keys(event).sort())).toEqual([
      ["bytes", "reason", "type"],
      ["bytes", "type"],
    ]);
  });

  it("FR-13 a byte order mark at the start of the stream is tolerated", () => {
    const bom = Uint8Array.of(0xef, 0xbb, 0xbf);
    expect(read([bom, '{"id":1}\n{"id":2}\n'])).toEqual([
      message('{"id":1}'),
      message('{"id":2}'),
      END,
    ]);
    expect(read([bom.subarray(0, 1), bom.subarray(1), '{"id":1}\r\n'])).toEqual([
      message('{"id":1}'),
      END,
    ]);
    expect(read([bom, '\n{"id":1}\n'])).toEqual([message('{"id":1}'), END]);
  });

  it("FR-13 a byte order mark anywhere else is a parse error", () => {
    expect(read(['{"id":1}\n\uFEFF{"id":2}\n'])).toEqual([
      message('{"id":1}'),
      { type: "parse_error", reason: "invalid_json", bytes: 11 },
      END,
    ]);
    expect(read(['\n\uFEFF{"id":2}\n'])).toEqual([
      { type: "parse_error", reason: "invalid_json", bytes: 11 },
      END,
    ]);
  });

  it("FR-14 an escaped null byte inside a JSON string is preserved", () => {
    const line = '{"text":"a\\u0000b"}';
    const { reader, events } = collect();
    reader.push(bytes(`${line}\n`));
    expect(events).toHaveLength(1);
    const [event] = events;
    expect(event).toMatchObject({ type: "message", value: { text: "a\u0000b" } });
    expect(event?.type === "message" && decoder.decode(event.raw)).toBe(line);
  });

  it("FR-14 a raw null byte is not valid JSON", () => {
    expect(read([Uint8Array.of(0x22, 0x00, 0x22, 0x0a)])).toEqual([
      { type: "parse_error", reason: "invalid_json", bytes: 3 },
      END,
    ]);
  });

  it("FR-19 an invalid UTF-8 sequence is reported as a parse error", () => {
    const cases: number[][] = [
      [0x22, 0xff, 0x22], // byte that never appears in UTF-8
      [0x22, 0xc3, 0x22], // truncated two-byte sequence
      [0x22, 0xc0, 0xaf, 0x22], // overlong encoding
      [0x22, 0xed, 0xa0, 0x80, 0x22], // encoded surrogate
      [0x22, 0x80, 0x22], // stray continuation byte
    ];
    for (const invalid of cases) {
      expect(read([Uint8Array.of(...invalid, 0x0a), '{"id":1}\n'])).toEqual([
        { type: "parse_error", reason: "invalid_utf8", bytes: invalid.length },
        message('{"id":1}'),
        END,
      ]);
    }
  });

  it("FR-20 a thousand small messages in one chunk all come out, in order", () => {
    const lines = Array.from({ length: 1000 }, (_, index) => `{"id":${String(index)}}`);
    expect(read([`${lines.join("\n")}\n`])).toEqual([...lines.map(message), END]);
  });

  it("accepts any JSON value and leaves JSON-RPC validation to the caller", () => {
    expect(read(['1\n"a"\nnull\n[1,2]\ntrue\n'])).toEqual([
      message("1"),
      message('"a"'),
      message("null"),
      message("[1,2]"),
      message("true"),
      END,
    ]);
  });

  it("keeps a __proto__ key as plain data", () => {
    const { reader, events } = collect();
    reader.push(bytes('{"__proto__":{"polluted":true}}\n'));
    const [event] = events;
    const value = event?.type === "message" ? event.value : undefined;
    expect(Object.hasOwn(value as object, "__proto__")).toBe(true);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("does not retain the chunk it was given", () => {
    const { reader, events } = collect();
    const chunk = bytes('{"id":1');
    reader.push(chunk);
    chunk.fill(0x78);
    reader.push(bytes("}\n"));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: "message", value: { id: 1 } });
  });

  it("ignores empty chunks", () => {
    expect(read(["", '{"id":1}', "", "\r", "", "\n", ""])).toEqual([message('{"id":1}'), END]);
  });

  it("rejects a limit that is not a positive integer", () => {
    for (const maxMessageBytes of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new FrameReader({ maxMessageBytes, onEvent: () => undefined })).toThrow(
        new RangeError("maxMessageBytes must be a positive integer"),
      );
    }
  });
});
