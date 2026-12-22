import { EventEmitter } from "node:events";
import { PassThrough, Writable } from "node:stream";

import { describe, expect, it } from "vitest";

import { FrameWriter } from "../../../src/framing/index.js";
import type { FrameSink } from "../../../src/framing/index.js";

const decoder = new TextDecoder();

/** A sink under full control of the test: it records chunks and applies backpressure on demand. */
class ManualSink extends EventEmitter implements FrameSink {
  readonly chunks: string[] = [];
  ready = true;
  failNextWrite: unknown = undefined;

  write(chunk: Uint8Array): boolean {
    if (this.failNextWrite !== undefined) {
      const failure = this.failNextWrite;
      this.failNextWrite = undefined;
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- a sink may throw anything
      throw failure;
    }
    this.chunks.push(decoder.decode(chunk));
    return this.ready;
  }

  waiters(): number {
    return this.listenerCount("drain") + this.listenerCount("error") + this.listenerCount("close");
  }
}

/** Lets every promise callback that is already runnable run. */
async function settle(): Promise<void> {
  await new Promise<void>((resolve) => {
    setImmediate(resolve);
  });
}

function track(promise: Promise<void>): { state: () => string } {
  let state = "pending";
  promise.then(
    () => (state = "fulfilled"),
    () => (state = "rejected"),
  );
  return { state: () => state };
}

describe("FrameWriter", () => {
  it("FR-15 every message ends with exactly one line feed", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    await writer.write({ jsonrpc: "2.0", id: 1, result: {} });
    await writer.write([1, 2]);
    await writer.write("text");
    await writer.write(null);
    expect(sink.chunks).toEqual([
      '{"jsonrpc":"2.0","id":1,"result":{}}\n',
      "[1,2]\n",
      '"text"\n',
      "null\n",
    ]);
  });

  it("FR-15 a raw line is written byte for byte with one line feed", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    const line = '{ "id" : 1,  "a":"\\u00e7", "a": 2 }';
    await writer.writeRaw(new TextEncoder().encode(line));
    await writer.writeRaw(new Uint8Array(0));
    expect(sink.chunks).toEqual([`${line}\n`, "\n"]);
  });

  it("FR-16 a line feed inside a message is escaped, never emitted", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    await writer.write({ text: "line one\nline two\r\n", "key\n": ["\n"] });
    expect(sink.chunks).toHaveLength(1);
    const [chunk = ""] = sink.chunks;
    expect(chunk.indexOf("\n")).toBe(chunk.length - 1);
    expect(chunk).toBe('{"text":"line one\\nline two\\r\\n","key\\n":["\\n"]}\n');
  });

  it("FR-16 a raw line containing a line feed is refused and nothing is written", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    await expect(writer.writeRaw(new TextEncoder().encode('{"a":1}\n{"b":2}'))).rejects.toThrow(
      new RangeError("a raw line must not contain a line feed"),
    );
    expect(sink.chunks).toEqual([]);
    expect(writer.pending).toBe(0);
  });

  it("FR-17 concurrent writes do not interleave and keep their order", async () => {
    const stream = new PassThrough({ highWaterMark: 16 });
    const received: Buffer[] = [];
    stream.on("data", (chunk: Buffer) => received.push(chunk));
    const writer = new FrameWriter(stream);

    const messages = Array.from({ length: 200 }, (_, index) => ({
      id: index,
      payload: String(index).repeat(50),
    }));
    await Promise.all(
      messages.map((message, index) =>
        index % 2 === 0
          ? writer.write(message)
          : writer.writeRaw(Buffer.from(JSON.stringify(message))),
      ),
    );

    const lines = Buffer.concat(received).toString("utf8").split("\n");
    expect(lines.pop()).toBe("");
    expect(lines.map((line) => JSON.parse(line) as unknown)).toEqual(messages);
    // Each message reached the sink as one whole chunk.
    expect(received).toHaveLength(messages.length);
  });

  it("FR-18 nothing is handed to the sink until it drains", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);

    sink.ready = false;
    const first = track(writer.write({ id: 1 }));
    const second = track(writer.write({ id: 2 }));
    const third = track(writer.write({ id: 3 }));
    await settle();

    expect(sink.chunks).toEqual(['{"id":1}\n']);
    expect([first.state(), second.state(), third.state()]).toEqual([
      "pending",
      "pending",
      "pending",
    ]);
    expect(writer.pending).toBe(3);

    sink.emit("drain");
    await settle();
    expect(sink.chunks).toEqual(['{"id":1}\n', '{"id":2}\n']);
    expect([first.state(), second.state(), third.state()]).toEqual([
      "fulfilled",
      "pending",
      "pending",
    ]);

    sink.ready = true;
    sink.emit("drain");
    await settle();
    expect(sink.chunks).toEqual(['{"id":1}\n', '{"id":2}\n', '{"id":3}\n']);
    expect([first.state(), second.state(), third.state()]).toEqual([
      "fulfilled",
      "fulfilled",
      "fulfilled",
    ]);
    expect(writer.pending).toBe(0);
    expect(sink.waiters()).toBe(0);
  });

  it("FR-18 a slow real stream receives everything, in order", async () => {
    const received: string[] = [];
    let maxInFlight = 0;
    let inFlight = 0;
    const slow = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, callback) {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        received.push(chunk.toString("utf8"));
        setImmediate(() => {
          inFlight -= 1;
          callback();
        });
      },
    });
    const writer = new FrameWriter(slow);
    await Promise.all(Array.from({ length: 50 }, (_, index) => writer.write({ id: index })));
    expect(received).toEqual(Array.from({ length: 50 }, (_, index) => `{"id":${String(index)}}\n`));
    expect(maxInFlight).toBe(1);
    expect(slow.writableLength).toBe(0);
  });

  it("FR-18 a sink that fails while draining rejects that write and every later one", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    sink.ready = false;
    const first = writer.write({ id: 1 });
    const second = writer.write({ id: 2 });
    await settle();

    const failure = new Error("EPIPE");
    sink.emit("error", failure);
    await expect(first).rejects.toBe(failure);
    await expect(second).rejects.toBe(failure);
    await expect(writer.write({ id: 3 })).rejects.toBe(failure);
    expect(sink.chunks).toEqual(['{"id":1}\n']);
    expect(sink.waiters()).toBe(0);
    expect(writer.pending).toBe(0);
  });

  it("FR-18 an error event without an error object still fails the write", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    sink.ready = false;
    const first = writer.write({ id: 1 });
    await settle();
    sink.emit("error");
    await expect(first).rejects.toThrow("sink failed");
  });

  it("FR-18 a sink that closes while draining rejects that write and every later one", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    sink.ready = false;
    const first = writer.write({ id: 1 });
    await settle();

    sink.emit("close");
    await expect(first).rejects.toThrow("sink closed before draining");
    await expect(writer.writeRaw(Uint8Array.of(0x7b, 0x7d))).rejects.toThrow(
      "sink closed before draining",
    );
    expect(sink.chunks).toEqual(['{"id":1}\n']);
    expect(sink.waiters()).toBe(0);
  });

  it("a sink that throws on write rejects that write and every later one", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    const failure = new Error("write after end");
    sink.failNextWrite = failure;
    await expect(writer.write({ id: 1 })).rejects.toBe(failure);
    await expect(writer.write({ id: 2 })).rejects.toBe(failure);
    expect(sink.chunks).toEqual([]);
  });

  it("a sink that throws something that is not an error is still reported as an error", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    sink.failNextWrite = "nope";
    await expect(writer.write({ id: 1 })).rejects.toThrow(new Error("sink write failed"));
  });

  it("refuses values that JSON cannot represent, without writing or breaking the writer", async () => {
    const sink = new ManualSink();
    const writer = new FrameWriter(sink);
    const cyclic: Record<string, unknown> = {};
    cyclic["self"] = cyclic;

    for (const value of [undefined, () => undefined, Symbol("s"), 10n, cyclic]) {
      await expect(writer.write(value)).rejects.toThrow(
        new TypeError("message is not serializable as JSON"),
      );
    }
    expect(sink.chunks).toEqual([]);
    expect(writer.pending).toBe(0);

    await writer.write({ id: 1 });
    expect(sink.chunks).toEqual(['{"id":1}\n']);
  });
});
