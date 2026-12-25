/**
 * What the two SDK test servers have in common: the names, the texts and the behavior of their
 * tools, their resource and their prompt. `sdk-server-legacy.ts` and `sdk-server-modern.ts`
 * register these with the official SDK of their era and nothing else, so a test can expect the
 * same answers from both.
 *
 * No tool touches anything outside the process: `query` runs no SQL and `write_file` writes no
 * file. They exist so that calls with realistic arguments can travel through the gateway.
 *
 * Like the other fixtures, this file uses only erasable TypeScript syntax, so Node.js runs it
 * without a build step.
 */

import { writeFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Environment variable naming a directory. A server started with it leaves a file there, named
 * after its own process id and holding the id of the process that started it, so that a test
 * can check afterwards that neither is still running.
 */
export const SDK_SERVER_PID_DIR_ENV = "SDK_SERVER_PID_DIR";

/** Records this process in the directory named by {@link SDK_SERVER_PID_DIR_ENV}, if there is one. */
export function announceProcess(): void {
  const directory = process.env[SDK_SERVER_PID_DIR_ENV];
  if (directory !== undefined && directory !== "") {
    writeFileSync(join(directory, String(process.pid)), String(process.ppid));
  }
}

/** The tools both servers offer, in the order they are registered. */
export const SDK_TOOL_NAMES = ["echo", "query", "write_file", "slow", "fail"] as const;

/** Name and version each server reports about itself. */
export const SDK_SERVER_VERSION = "1.0.0";
export const SDK_LEGACY_SERVER_NAME = "sdk-server-legacy";
export const SDK_MODERN_SERVER_NAME = "sdk-server-modern";

/** The one resource both servers offer. */
export const SDK_RESOURCE_NAME = "readme";
export const SDK_RESOURCE_URI = "fixture://notes/readme";
export const SDK_RESOURCE_MIME_TYPE = "text/plain";
export const SDK_RESOURCE_TEXT = "Notes kept by the SDK test server.";

/** The one prompt both servers offer. It takes a `name` argument. */
export const SDK_PROMPT_NAME = "greeting";

/** Text of the result of `fail`, which is always a tool error. */
export const SDK_FAIL_TEXT = "the fail tool always fails";

/** Written to stderr by `slow` when the request it is serving is cancelled. */
export const SDK_SLOW_CANCELLED_TEXT = "sdk-server: slow call cancelled";

/** A tool result with a single text block, in the shape both SDKs accept. */
export interface TextToolResult {
  /** Both SDKs type a result as open to further members. */
  [key: string]: unknown;
  content: { type: "text"; text: string }[];
  isError?: boolean;
}

function text(value: string): TextToolResult {
  return { content: [{ type: "text", text: value }] };
}

export function echoResult(args: { text: string }): TextToolResult {
  return text(args.text);
}

/** The rows `query` answers with, whatever the statement. */
export const SDK_QUERY_ROWS = [
  { id: 1, name: "ada" },
  { id: 2, name: "grace" },
];

export function queryResult(args: { sql: string }): TextToolResult {
  return text(JSON.stringify({ sql: args.sql, rows: SDK_QUERY_ROWS }));
}

export function writeFileResult(args: { path: string; content: string }): TextToolResult {
  const bytes = Buffer.byteLength(args.content, "utf8");
  return text(`would write ${String(bytes)} bytes to ${args.path}`);
}

export function failResult(): TextToolResult {
  return { ...text(SDK_FAIL_TEXT), isError: true };
}

export function slowFinishedText(steps: number): string {
  return `slow finished after ${String(steps)} steps`;
}

export function promptText(name: string): string {
  return `Write a short greeting for ${name}.`;
}

/** One progress notification of `slow`. */
export interface SlowProgress {
  /** Both SDKs type notification parameters as open to further members. */
  [key: string]: unknown;
  progressToken: string | number;
  progress: number;
  total: number;
  message: string;
}

/** What `slow` needs from the request it is serving. */
export interface SlowRequest {
  /** Aborted when the client cancels the request. */
  signal: AbortSignal;
  /** The token the client sent to ask for progress, if it did. */
  progressToken: string | number | undefined;
  /** Sends one progress notification that belongs to the request. */
  notify: (progress: SlowProgress) => Promise<void>;
}

/**
 * Reports `steps` steps of progress, when the client asked for progress, and then either
 * finishes or, with `hold`, waits until the request is cancelled. A cancellation is written to
 * stderr, which is how a test learns that it reached the server: a cancelled request gets no
 * response.
 */
export async function runSlow(
  args: { steps: number; hold: boolean },
  request: SlowRequest,
): Promise<TextToolResult> {
  for (let step = 1; step <= args.steps; step += 1) {
    if (request.progressToken !== undefined) {
      await request.notify({
        progressToken: request.progressToken,
        progress: step,
        total: args.steps,
        message: `step ${String(step)} of ${String(args.steps)}`,
      });
    }
  }
  if (args.hold) {
    await new Promise<void>((resolve) => {
      if (request.signal.aborted) {
        resolve();
        return;
      }
      request.signal.addEventListener(
        "abort",
        () => {
          resolve();
        },
        { once: true },
      );
    });
    process.stderr.write(`${SDK_SLOW_CANCELLED_TEXT}\n`);
  }
  return text(slowFinishedText(args.steps));
}
