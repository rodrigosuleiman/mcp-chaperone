const LF = 0x0a;
const CR = 0x0d;

/** Default for {@link FrameWriterOptions.maxPending}. */
export const DEFAULT_MAX_PENDING_WRITES = 1024;

/**
 * The part of a writable stream the writer needs. Node.js `Writable` streams
 * such as `process.stdout` and a child process's `stdin` satisfy it.
 */
export interface FrameSink {
  /** Returns `false` when the caller should wait for `drain` before writing more. */
  write(chunk: Uint8Array): boolean;
  once(event: "drain" | "error" | "close", listener: (error?: Error) => void): unknown;
  removeListener(event: "drain" | "error" | "close", listener: (error?: Error) => void): unknown;
}

export interface FrameWriterOptions {
  /**
   * Most writes that may be requested and not yet settled. A write requested
   * beyond it is refused with {@link WriteQueueFullError} and never reaches
   * the sink. Defaults to {@link DEFAULT_MAX_PENDING_WRITES}.
   */
  readonly maxPending?: number;
}

/**
 * A write was refused because too many earlier writes are still waiting for
 * the sink. The writer itself is still usable: writes are accepted again once
 * the queue has drained below the limit.
 */
export class WriteQueueFullError extends Error {
  override readonly name = "WriteQueueFullError";

  constructor(readonly maxPending: number) {
    super(`write refused: ${String(maxPending)} writes are already pending`);
  }
}

/**
 * Writes newline-delimited JSON messages to a sink, one line per message.
 *
 * - Every message is handed to the sink as a single chunk ending in exactly
 *   one `\n`, so lines can never interleave.
 * - Writes are delivered in the order they were requested.
 * - When the sink reports backpressure, nothing more is handed to it until it
 *   emits `drain`. Each call returns a promise that settles once its line has
 *   been accepted and the sink is ready for more. Callers are expected to
 *   await it before producing the next message.
 * - The queue of lines waiting for the sink is bounded. A caller that keeps
 *   writing without awaiting gets {@link WriteQueueFullError} once
 *   `maxPending` writes are outstanding, instead of growing memory without
 *   limit. Nothing is dropped silently: the refused write rejects.
 * - Once the sink fails or closes, that write and every later one reject.
 *
 * The writer only listens to the sink while it waits for `drain`. Handling
 * `error` events at other times remains the owner's responsibility.
 */
export class FrameWriter {
  readonly #sink: FrameSink;
  #tail: Promise<void> = Promise.resolve();
  #failure: Error | undefined;
  #pending = 0;
  readonly #maxPending: number;

  constructor(sink: FrameSink, options: FrameWriterOptions = {}) {
    const maxPending = options.maxPending ?? DEFAULT_MAX_PENDING_WRITES;
    if (!Number.isSafeInteger(maxPending) || maxPending < 1) {
      throw new RangeError("maxPending must be a positive integer");
    }
    this.#sink = sink;
    this.#maxPending = maxPending;
  }

  /** Writes requested and not yet settled. */
  get pending(): number {
    return this.#pending;
  }

  /** Serializes `message` with `JSON.stringify` and writes it as one line. */
  write(message: unknown): Promise<void> {
    // Typed as unknown because JSON.stringify returns undefined for values
    // such as undefined or a function, which its declared type does not say.
    let text: unknown;
    try {
      text = JSON.stringify(message);
    } catch (error) {
      return Promise.reject(new TypeError("message is not serializable as JSON", { cause: error }));
    }
    if (typeof text !== "string") {
      return Promise.reject(new TypeError("message is not serializable as JSON"));
    }
    return this.#enqueue(Buffer.from(`${text}\n`, "utf8"));
  }

  /**
   * Writes a line that is already serialized, byte for byte, followed by `\n`.
   *
   * Rejects if the line contains a line feed, which would split it in two, or
   * ends with a carriage return, which would turn the terminator into `\r\n`:
   * output is always delimited by a bare line feed. A carriage return anywhere
   * else in the line is content and is written as is.
   */
  writeRaw(line: Uint8Array): Promise<void> {
    if (line.includes(LF)) {
      return Promise.reject(new RangeError("a raw line must not contain a line feed"));
    }
    if (line[line.length - 1] === CR) {
      return Promise.reject(new RangeError("a raw line must not end with a carriage return"));
    }
    const framed = new Uint8Array(line.length + 1);
    framed.set(line, 0);
    framed[line.length] = LF;
    return this.#enqueue(framed);
  }

  #enqueue(bytes: Uint8Array): Promise<void> {
    if (this.#pending >= this.#maxPending) {
      return Promise.reject(new WriteQueueFullError(this.#maxPending));
    }
    this.#pending += 1;
    const result = this.#tail
      .then(() => this.#deliver(bytes))
      .finally(() => {
        this.#pending -= 1;
      });
    // The chain itself never rejects: each caller sees its own failure, and a
    // failed sink is remembered in #failure for the writes that follow.
    this.#tail = result.catch(() => undefined);
    return result;
  }

  #deliver(bytes: Uint8Array): Promise<void> {
    if (this.#failure !== undefined) {
      return Promise.reject(this.#failure);
    }
    let ready: boolean;
    try {
      ready = this.#sink.write(bytes);
    } catch (error) {
      this.#failure = error instanceof Error ? error : new Error("sink write failed");
      return Promise.reject(this.#failure);
    }
    return ready ? Promise.resolve() : this.#waitForDrain();
  }

  #waitForDrain(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const sink = this.#sink;
      const settle = (): void => {
        sink.removeListener("drain", onDrain);
        sink.removeListener("error", onError);
        sink.removeListener("close", onClose);
      };
      const onDrain = (): void => {
        settle();
        resolve();
      };
      const onError = (error?: Error): void => {
        settle();
        this.#failure = error ?? new Error("sink failed");
        reject(this.#failure);
      };
      const onClose = (): void => {
        settle();
        this.#failure = new Error("sink closed before draining");
        reject(this.#failure);
      };
      sink.once("drain", onDrain);
      sink.once("error", onError);
      sink.once("close", onClose);
    });
  }
}
