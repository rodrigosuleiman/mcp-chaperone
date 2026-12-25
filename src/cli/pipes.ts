/**
 * Longest the executable waits, once its work is done, for stdout and stderr
 * to take what was written to them before it exits anyway, in milliseconds.
 */
export const FLUSH_TIMEOUT_MS = 2000;

/** The part of an output stream needed to watch for write errors. */
export interface ErrorSource {
  on(event: "error", listener: (error: Error) => void): unknown;
  removeListener(event: "error", listener: (error: Error) => void): unknown;
}

function isBrokenPipe(error: Error): boolean {
  return (error as NodeJS.ErrnoException).code === "EPIPE";
}

/**
 * Ends the process quietly when the reader of `stream` has gone away.
 *
 * Writing to a closed pipe (`chaperone --help | head -1`) surfaces as an
 * `EPIPE` error event. Left unhandled it becomes an uncaught exception with a
 * stack trace. There is nobody left to read the output, so the only useful
 * reaction is to stop. Any other stream error is rethrown, never swallowed.
 *
 * Returns a function that stops watching the stream.
 */
export function exitOnBrokenPipe(stream: ErrorSource, exit: (code: number) => void): () => void {
  const listener = (error: Error): void => {
    if (isBrokenPipe(error)) {
      exit(0);
      return;
    }
    throw error;
  };
  stream.on("error", listener);
  return () => {
    stream.removeListener("error", listener);
  };
}
