const LF = 0x0a;
const CR = 0x0d;
const SPACE = 0x20;
const TAB = 0x09;
const CR_BYTE = Uint8Array.of(CR);
const BOM = [0xef, 0xbb, 0xbf] as const;

/** Why a complete line was rejected before it became a message. */
export type ParseErrorReason = "invalid_utf8" | "invalid_json";

/**
 * What the reader reports. Events carry sizes and reasons only, never the
 * content of a rejected line, so that they are safe to log.
 */
export type FrameEvent =
  /** A complete line holding valid JSON. `raw` is the line as received, without its terminator. */
  | { readonly type: "message"; readonly raw: Uint8Array; readonly value: unknown }
  /** A line longer than the limit was dropped. `bytes` is its length without the terminator. */
  | { readonly type: "oversized"; readonly bytes: number }
  /** A complete line within the limit was not valid UTF-8 or not valid JSON. */
  | { readonly type: "parse_error"; readonly reason: ParseErrorReason; readonly bytes: number }
  /** The input ended. `discardedBytes` is the size of an unterminated last line, which is dropped. */
  | { readonly type: "end"; readonly discardedBytes: number };

export interface FrameReaderOptions {
  /** Longest accepted line in bytes, not counting its `\n` or `\r\n` terminator. */
  readonly maxMessageBytes: number;
  /** Called synchronously, in input order, for every event. */
  readonly onEvent: (event: FrameEvent) => void;
}

function isBlank(line: Uint8Array): boolean {
  return line.every((byte) => byte === SPACE || byte === TAB || byte === CR);
}

function startsWithBom(line: Uint8Array): boolean {
  return BOM.every((byte, index) => line[index] === byte);
}

/**
 * Splits a byte stream into newline-delimited JSON messages.
 *
 * The reader is push-based and does no I/O: the owner feeds it chunks and
 * calls {@link FrameReader.end} when the input closes. It never buffers more
 * than `maxMessageBytes`. Once a line exceeds the limit its bytes are counted
 * and dropped as they arrive, so a peer that never sends a line feed cannot
 * make memory grow.
 *
 * Rules:
 * - a line ends with `\n`; a `\r` right before it is part of the terminator;
 * - lines that are empty or hold only spaces, tabs and carriage returns are ignored;
 * - a UTF-8 byte order mark at the very start of the input is skipped (it
 *   still counts toward the length of the first line);
 * - JSON is parsed with `JSON.parse`, so any JSON value is a message. Deciding
 *   whether it is a well-formed JSON-RPC message is the caller's job.
 */
export class FrameReader {
  readonly #max: number;
  readonly #emit: (event: FrameEvent) => void;
  readonly #decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

  #parts: Uint8Array[] = [];
  #size = 0;
  /** A `\r` at the end of the data seen so far: a terminator if `\n` comes next, content otherwise. */
  #heldCr = false;
  #discarding = false;
  #discarded = 0;
  #discardedEndsWithCr = false;
  #atStart = true;
  #ended = false;

  constructor(options: FrameReaderOptions) {
    if (!Number.isSafeInteger(options.maxMessageBytes) || options.maxMessageBytes < 1) {
      throw new RangeError("maxMessageBytes must be a positive integer");
    }
    this.#max = options.maxMessageBytes;
    this.#emit = options.onEvent;
  }

  /** Bytes currently held for an unfinished line. Never greater than `maxMessageBytes`. */
  get bufferedBytes(): number {
    return this.#size;
  }

  /** Feeds the next chunk of input. The chunk is not retained and may be reused by the caller. */
  push(chunk: Uint8Array): void {
    if (this.#ended) {
      throw new Error("FrameReader.push called after end");
    }
    let position = 0;
    while (position < chunk.length) {
      const lineFeed = chunk.indexOf(LF, position);
      if (lineFeed === -1) {
        this.#extend(chunk.subarray(position));
        return;
      }
      this.#finish(chunk.subarray(position, lineFeed));
      position = lineFeed + 1;
    }
  }

  /** Signals the end of the input. An unterminated last line is dropped. Calling it again does nothing. */
  end(): void {
    if (this.#ended) {
      return;
    }
    this.#ended = true;
    const discardedBytes = this.#discarding ? this.#discarded : this.#size + (this.#heldCr ? 1 : 0);
    this.#reset();
    this.#emit({ type: "end", discardedBytes });
  }

  /** Adds bytes that are not yet followed by a line feed. `segment` is never empty. */
  #extend(segment: Uint8Array): void {
    const endsWithCr = segment[segment.length - 1] === CR;
    if (this.#discarding) {
      this.#discarded += segment.length;
      this.#discardedEndsWithCr = endsWithCr;
      return;
    }
    // More data arrived after a held `\r`, so that `\r` was content after all.
    const carried = this.#heldCr ? 1 : 0;
    const body = endsWithCr ? segment.subarray(0, -1) : segment;
    if (this.#size + carried + body.length > this.#max) {
      const seen = this.#size + carried + segment.length;
      this.#reset();
      this.#discarding = true;
      this.#discarded = seen;
      this.#discardedEndsWithCr = endsWithCr;
      return;
    }
    if (carried === 1) {
      this.#append(CR_BYTE);
    }
    if (body.length > 0) {
      // Copy: the caller may reuse the chunk, and a view would pin the whole chunk in memory.
      this.#append(Uint8Array.from(body));
    }
    this.#heldCr = endsWithCr;
  }

  /** Handles the bytes right before a line feed, completing the current line. */
  #finish(segment: Uint8Array): void {
    const first = this.#atStart;
    this.#atStart = false;

    if (this.#discarding) {
      const endsWithCr =
        segment.length > 0 ? segment[segment.length - 1] === CR : this.#discardedEndsWithCr;
      const bytes = this.#discarded + segment.length - (endsWithCr ? 1 : 0);
      this.#reset();
      this.#emit({ type: "oversized", bytes });
      return;
    }

    // With an empty segment a held `\r` belongs to the terminator and is dropped.
    const carried = segment.length > 0 && this.#heldCr ? 1 : 0;
    const body =
      segment.length > 0 && segment[segment.length - 1] === CR ? segment.subarray(0, -1) : segment;
    const length = this.#size + carried + body.length;
    if (length > this.#max) {
      this.#reset();
      this.#emit({ type: "oversized", bytes: length });
      return;
    }

    const line = new Uint8Array(length);
    let offset = 0;
    for (const part of this.#parts) {
      line.set(part, offset);
      offset += part.length;
    }
    if (carried === 1) {
      line[offset] = CR;
      offset += 1;
    }
    line.set(body, offset);
    this.#reset();
    this.#deliver(first && startsWithBom(line) ? line.subarray(BOM.length) : line);
  }

  #deliver(line: Uint8Array): void {
    if (isBlank(line)) {
      return;
    }
    let text: string;
    try {
      text = this.#decoder.decode(line);
    } catch {
      this.#emit({ type: "parse_error", reason: "invalid_utf8", bytes: line.length });
      return;
    }
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      this.#emit({ type: "parse_error", reason: "invalid_json", bytes: line.length });
      return;
    }
    this.#emit({ type: "message", raw: line, value });
  }

  #append(part: Uint8Array): void {
    this.#parts.push(part);
    this.#size += part.length;
  }

  #reset(): void {
    this.#parts = [];
    this.#size = 0;
    this.#heldCr = false;
    this.#discarding = false;
    this.#discarded = 0;
    this.#discardedEndsWithCr = false;
  }
}
