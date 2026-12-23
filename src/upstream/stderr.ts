/** Put in front of every line the upstream writes to stderr. */
export const UPSTREAM_STDERR_PREFIX = "[upstream] ";

/** Longest piece of an upstream stderr line relayed as one line, in UTF-16 code units. */
export const MAX_STDERR_LINE_LENGTH = 8192;

// Control characters (C0 except tab, DEL, C1) and the Unicode line and paragraph separators.
const UNSAFE = /(?!\t)[\p{Cc}\u2028\u2029]/gu;

function escapeUnsafe(character: string): string {
  const code = character.charCodeAt(0);
  return code <= 0xff
    ? `\\x${code.toString(16).padStart(2, "0")}`
    : `\\u${code.toString(16).padStart(4, "0")}`;
}

/**
 * Turns the upstream's stderr bytes into complete, prefixed lines.
 *
 * The upstream is not trusted, and its stderr ends up in the gateway's own
 * stderr next to the gateway's log lines. So:
 *
 * - every relayed line starts with {@link UPSTREAM_STDERR_PREFIX}; nothing
 *   the upstream writes can pass for a line written by the gateway;
 * - control characters, including carriage returns and terminal escape
 *   sequences, are written as visible escapes (`\x1b`) and cannot move the
 *   cursor, hide the prefix or recolor the terminal;
 * - bytes that are not valid UTF-8 become U+FFFD;
 * - a line longer than {@link MAX_STDERR_LINE_LENGTH} is relayed in pieces as
 *   it arrives, so an upstream that never ends a line cannot grow memory.
 *
 * Does no I/O: each finished line is handed to `emit`, with its prefix and a
 * final line feed.
 */
export class StderrRelay {
  readonly #emit: (line: string) => void;
  readonly #decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
  #partial = "";

  constructor(emit: (line: string) => void) {
    this.#emit = emit;
  }

  /** Feeds the next chunk of stderr output. */
  push(chunk: Uint8Array): void {
    this.#accept(this.#decoder.decode(chunk, { stream: true }));
  }

  /** Signals the end of the output. An unterminated last line is relayed as a line. */
  end(): void {
    this.#accept(this.#decoder.decode());
    if (this.#partial.length > 0) {
      this.#flush(this.#partial);
    }
    this.#partial = "";
  }

  #accept(text: string): void {
    let start = 0;
    for (;;) {
      const lineFeed = text.indexOf("\n", start);
      const segment = lineFeed === -1 ? text.slice(start) : text.slice(start, lineFeed);
      this.#extend(segment);
      if (lineFeed === -1) {
        return;
      }
      this.#flush(this.#partial);
      this.#partial = "";
      start = lineFeed + 1;
    }
  }

  /** Adds text to the unfinished line, relaying full pieces so that it never exceeds the limit. */
  #extend(segment: string): void {
    let rest = segment;
    while (this.#partial.length + rest.length > MAX_STDERR_LINE_LENGTH) {
      let room = MAX_STDERR_LINE_LENGTH - this.#partial.length;
      const last = rest.charCodeAt(room - 1);
      if (room > 1 && last >= 0xd800 && last <= 0xdbff) {
        // Do not cut between the two halves of a surrogate pair.
        room -= 1;
      }
      this.#flush(this.#partial + rest.slice(0, room));
      this.#partial = "";
      rest = rest.slice(room);
    }
    this.#partial += rest;
  }

  #flush(line: string): void {
    // A carriage return right before the line feed is part of the line ending.
    const body = line.endsWith("\r") ? line.slice(0, -1) : line;
    this.#emit(`${UPSTREAM_STDERR_PREFIX}${body.replace(UNSAFE, escapeUnsafe)}\n`);
  }
}
