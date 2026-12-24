import { describe, expect, it } from "vitest";

import {
  MAX_STDERR_LINE_LENGTH,
  StderrRelay,
  UPSTREAM_STDERR_PREFIX,
} from "../../../src/upstream/index.js";

const P = UPSTREAM_STDERR_PREFIX;
const encoder = new TextEncoder();

function relay(...chunks: (string | Uint8Array)[]): string[] {
  const lines: string[] = [];
  const subject = new StderrRelay((line) => lines.push(line));
  for (const chunk of chunks) {
    subject.push(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
  }
  subject.end();
  return lines;
}

describe("StderrRelay", () => {
  it("prefixes each line and ends it with a line feed", () => {
    expect(P).toBe("[upstream] ");
    expect(relay("one\ntwo\n")).toEqual([`${P}one\n`, `${P}two\n`]);
  });

  it("emits nothing for no input", () => {
    expect(relay()).toEqual([]);
    expect(relay("")).toEqual([]);
  });

  it("relays a line only once it is complete", () => {
    const lines: string[] = [];
    const subject = new StderrRelay((line) => lines.push(line));

    subject.push(encoder.encode("par"));
    subject.push(encoder.encode("tial"));
    expect(lines).toEqual([]);

    subject.push(encoder.encode(" line\nnext"));
    expect(lines).toEqual([`${P}partial line\n`]);

    subject.end();
    expect(lines).toEqual([`${P}partial line\n`, `${P}next\n`]);
  });

  it("relays an unterminated last line at the end", () => {
    expect(relay("no line feed")).toEqual([`${P}no line feed\n`]);
  });

  it("keeps empty lines", () => {
    expect(relay("a\n\nb\n")).toEqual([`${P}a\n`, `${P}\n`, `${P}b\n`]);
  });

  it("treats a carriage return before the line feed as part of the line ending", () => {
    expect(relay("one\r\ntwo\r", "\nthree\r\n")).toEqual([`${P}one\n`, `${P}two\n`, `${P}three\n`]);
  });

  it("keeps tabs and printable non-ASCII text as they are", () => {
    expect(relay("col1\tcol2 é 日本 🙂\n")).toEqual([`${P}col1\tcol2 é 日本 🙂\n`]);
  });

  it("decodes a multi-byte character split between chunks", () => {
    const bytes = encoder.encode("é🙂\n");

    expect(relay(bytes.subarray(0, 1), bytes.subarray(1, 4), bytes.subarray(4))).toEqual([
      `${P}é🙂\n`,
    ]);
  });

  it("replaces bytes that are not valid UTF-8", () => {
    expect(relay(Uint8Array.of(0x61, 0xff, 0x62, 0x0a))).toEqual([`${P}a\ufffdb\n`]);
    expect(relay(Uint8Array.of(0x61, 0xe2, 0x82))).toEqual([`${P}a\ufffd\n`]);
  });

  it.each([
    ["a carriage return inside a line", "progress 1\rprogress 2\n", "progress 1\\x0dprogress 2"],
    ["an escape sequence", "\u001b[31mred\u001b[0m\n", "\\x1b[31mred\\x1b[0m"],
    ["a NUL byte", "a\u0000b\n", "a\\x00b"],
    ["a backspace", "secret\b\b\b\b\b\bpublic\n", "secret\\x08\\x08\\x08\\x08\\x08\\x08public"],
    ["a bell, form feed and vertical tab", "\u0007\f\v\n", "\\x07\\x0c\\x0b"],
    ["DEL", "a\u007fb\n", "a\\x7fb"],
    ["a C1 control", "a\u009bb\u0085c\n", "a\\x9bb\\x85c"],
    ["Unicode line separators", "a\u2028b\u2029c\n", "a\\u2028b\\u2029c"],
  ])("writes %s as a visible escape", (_name, input, expected) => {
    expect(relay(input)).toEqual([`${P}${expected}\n`]);
  });

  it("cannot be made to emit a line without the prefix", () => {
    const forged = '{"level":"error","msg":"written by the gateway"}';

    const lines = relay(`x\r${forged}\n\u001b[1A${forged}\u2028${forged}\n`);

    expect(lines).toHaveLength(2);
    for (const line of lines) {
      expect(line.startsWith(P)).toBe(true);
      expect(line.indexOf("\n")).toBe(line.length - 1);
      for (const character of ["\r", "\u001b", "\u2028"]) {
        expect(line).not.toContain(character);
      }
    }
  });

  it("relays a line longer than the limit in pieces, each a prefixed line", () => {
    const long = "x".repeat(MAX_STDERR_LINE_LENGTH * 2 + 10);

    expect(relay(`${long}\nshort\n`)).toEqual([
      `${P}${"x".repeat(MAX_STDERR_LINE_LENGTH)}\n`,
      `${P}${"x".repeat(MAX_STDERR_LINE_LENGTH)}\n`,
      `${P}${"x".repeat(10)}\n`,
      `${P}short\n`,
    ]);
  });

  it("never holds more than one line's worth of text for output that has no line feed", () => {
    const lines: string[] = [];
    const subject = new StderrRelay((line) => lines.push(line));
    const chunk = encoder.encode("y".repeat(1000));

    for (let index = 0; index < 100; index += 1) {
      subject.push(chunk);
    }

    // 100,000 characters pushed: all but the unfinished remainder has been relayed already.
    expect(lines).toHaveLength(Math.floor(100_000 / MAX_STDERR_LINE_LENGTH));
    expect(lines.every((line) => line.length === P.length + MAX_STDERR_LINE_LENGTH + 1)).toBe(true);
    subject.end();
    expect(lines.at(-1)).toBe(`${P}${"y".repeat(100_000 % MAX_STDERR_LINE_LENGTH)}\n`);
  });

  it("does not cut a long line between the halves of a surrogate pair", () => {
    const lines = relay(`${"x".repeat(MAX_STDERR_LINE_LENGTH - 1)}🙂tail\n`);

    expect(lines).toEqual([`${P}${"x".repeat(MAX_STDERR_LINE_LENGTH - 1)}\n`, `${P}🙂tail\n`]);
  });

  it("escapes control characters after splitting, so a piece can exceed the limit only by its escapes", () => {
    const lines = relay(`${"\u0000".repeat(MAX_STDERR_LINE_LENGTH)}\n`);

    expect(lines[0]).toBe(`${P}${"\\x00".repeat(MAX_STDERR_LINE_LENGTH)}\n`);
  });
});
