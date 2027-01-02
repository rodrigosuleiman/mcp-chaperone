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

import { createHash } from "node:crypto";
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
export const SDK_TOOL_NAMES = [
  "echo",
  "query",
  "write_file",
  "slow",
  "fail",
  "inventory",
  "snapshot",
] as const;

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

/** What `inventory` answers with as structured content, for a warehouse. */
export interface Inventory {
  /** Both SDKs type structured content as open to further members. */
  [key: string]: unknown;
  warehouse: string;
  total: number;
  ratio: number;
  audited: boolean;
  note: string | null;
  items: { sku: string; quantity: number; tags: string[] }[];
}

/**
 * The structured content of `inventory`: every JSON type, nesting, an empty array, a number
 * with a fraction, a negative one, and text that needs escaping on the wire.
 */
export function inventoryOf(warehouse: string): Inventory {
  return {
    warehouse,
    total: 3,
    ratio: 0.125,
    audited: false,
    note: null,
    items: [
      { sku: "bolt-m4", quantity: 1200, tags: ["steel", 'quoted "tag"'] },
      { sku: "caf\u00e9 \u{1f680} line\nbreak", quantity: -3, tags: [] },
      { sku: "a\\b/c\u2028d", quantity: 0, tags: ["<script>"] },
    ],
  };
}

/** A tool result that carries structured content next to its text. */
export interface StructuredToolResult extends TextToolResult {
  structuredContent: Inventory;
}

/** The result of `inventory`: the structured content, and the same as text for older clients. */
export function inventoryResult(args: { warehouse: string }): StructuredToolResult {
  const structuredContent = inventoryOf(args.warehouse);
  return { ...text(JSON.stringify(structuredContent)), structuredContent };
}

/** Media type and size of the picture `snapshot` answers with. */
export const SDK_SNAPSHOT_MIME_TYPE = "image/png";
export const SDK_SNAPSHOT_BYTES = 1024 * 1024;

/**
 * The bytes of the picture `snapshot` answers with for a seed: the signature of a PNG file and
 * then bytes that follow from the seed alone, every value among them, so that a test can build
 * the same picture and compare. It is not a picture anything could show.
 */
export function snapshotBytes(seed: number): Buffer {
  const bytes = Buffer.alloc(SDK_SNAPSHOT_BYTES);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(bytes);
  let state = seed >>> 0;
  for (let index = 8; index < bytes.length; index += 1) {
    // A linear congruential generator: the same bytes on every machine.
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    bytes[index] = state >>> 24;
  }
  return bytes;
}

/** SHA-256 of the picture `snapshot` answers with for a seed, in hexadecimal. */
export function snapshotDigest(seed: number): string {
  return createHash("sha256").update(snapshotBytes(seed)).digest("hex");
}

/** A tool result with a single picture, in the shape both SDKs accept. */
export interface ImageToolResult {
  /** Both SDKs type a result as open to further members. */
  [key: string]: unknown;
  content: { type: "image"; data: string; mimeType: string }[];
}

/** The result of `snapshot`: one picture of {@link SDK_SNAPSHOT_BYTES} bytes, in base64. */
export function snapshotResult(args: { seed: number }): ImageToolResult {
  return {
    content: [
      {
        type: "image",
        data: snapshotBytes(args.seed).toString("base64"),
        mimeType: SDK_SNAPSHOT_MIME_TYPE,
      },
    ],
  };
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
