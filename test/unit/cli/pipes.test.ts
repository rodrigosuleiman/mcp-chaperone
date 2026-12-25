import { EventEmitter } from "node:events";

import { describe, expect, it } from "vitest";

import { exitOnBrokenPipe } from "../../../src/cli/pipes.js";

function errorWithCode(code: string): Error {
  return Object.assign(new Error(`write ${code}`), { code });
}

function watch(): { stream: EventEmitter; exits: number[]; stop: () => void } {
  const stream = new EventEmitter();
  const exits: number[] = [];
  const stop = exitOnBrokenPipe(stream, (code) => exits.push(code));
  return { stream, exits, stop };
}

describe("exitOnBrokenPipe", () => {
  it("exits with code 0 when the reader has closed the pipe", () => {
    const { stream, exits } = watch();
    stream.emit("error", errorWithCode("EPIPE"));
    expect(exits).toEqual([0]);
  });

  it("rethrows any other stream error instead of swallowing it", () => {
    const { stream, exits } = watch();
    const failure = errorWithCode("EIO");
    expect(() => stream.emit("error", failure)).toThrow(failure);
    expect(exits).toEqual([]);
  });

  it("rethrows an error that carries no code", () => {
    const { stream, exits } = watch();
    const failure = new Error("boom");
    expect(() => stream.emit("error", failure)).toThrow(failure);
    expect(exits).toEqual([]);
  });

  it("does not exit when no error is emitted", () => {
    const { stream, exits } = watch();
    stream.emit("drain");
    expect(exits).toEqual([]);
  });

  it("stops watching when asked to", () => {
    const { stream, exits, stop } = watch();
    stop();
    expect(stream.listenerCount("error")).toBe(0);
    stream.on("error", () => undefined);
    stream.emit("error", errorWithCode("EPIPE"));
    expect(exits).toEqual([]);
  });
});
