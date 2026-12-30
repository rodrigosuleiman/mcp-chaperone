import type { Readable, Writable } from "node:stream";

import {
  APPROVAL_LIMIT_TEXT,
  APPROVAL_STORE_UNAVAILABLE_TEXT,
  approvalClosedText,
  approvalDeniedText,
  approvalPendingText,
} from "../approval/index.js";
import type { ApprovalAnswer, ApprovalGate } from "../approval/index.js";
import type {
  ApprovalSettlement,
  CallAuditor,
  CallContext,
  CallDecision,
  CallEnd,
  CallTicket,
} from "../audit/index.js";
import { FrameReader, FrameWriter } from "../framing/index.js";
import type { FrameEvent } from "../framing/index.js";
import type {
  DenialCause,
  Enforcement,
  ToolCallEnforcer,
  ToolsListFilter,
  ToolsListFiltering,
  ToolsListRelayReason,
} from "../enforcement/index.js";
import {
  AUDIT_UNAVAILABLE_TEXT,
  ERROR_DENIAL_TEXT,
  ERROR_RULE_ID,
  MALFORMED_RULE_ID,
  TOOLS_LIST_METHOD,
} from "../enforcement/index.js";
import { EraTracker, INITIALIZE_METHOD, toolErrorResponse } from "../era/index.js";
import type { ConnectionEra, Era, RequestContext } from "../era/index.js";
import {
  classify,
  envelopeProblem,
  isLookalikeKey,
  isRequestId,
  matchToolsCall,
  requestIdKey,
} from "../jsonrpc/index.js";
import type { Classification, JsonObject, RequestId, RequestIdKey } from "../jsonrpc/index.js";
import { startUpstream, UpstreamClosedError } from "../upstream/index.js";
import type { UpstreamExit, UpstreamOptions } from "../upstream/index.js";
import {
  errorResponse,
  INVALID_PARAMS,
  INVALID_REQUEST,
  METHOD_NOT_FOUND,
  NOT_FORWARDED,
  PARSE_ERROR,
  TOO_MANY_PENDING,
  UPSTREAM_EXITED,
} from "./errors.js";
import type { GatewayError } from "./errors.js";
import type { PendingKind } from "./pending.js";
import {
  DEFAULT_MAX_PENDING_REQUESTS,
  DEFAULT_MAX_REQUEST_ID_LENGTH,
  PendingRequests,
} from "./pending.js";

/** Method of the notification that cancels a request, in every protocol revision. */
export const CANCELLED_METHOD = "notifications/cancelled";

const SPACE = 0x20;
const TAB = 0x09;
const CR = 0x0d;
const LF = 0x0a;

/** Default for {@link ProxyOptions.clientGraceMs}, in milliseconds. */
export const DEFAULT_CLIENT_GRACE_MS = 3000;

/** Method of the notification that reports progress on a request, in every protocol revision. */
export const PROGRESS_METHOD = "notifications/progress";
/** Default for {@link ProxyOptions.approvalProgressIntervalMs}, in milliseconds. */
export const DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS = 10_000;
/** What a progress notification says while a call waits for a human. */
export const APPROVAL_PROGRESS_MESSAGE = "Waiting for human approval.";
/**
 * Longest progress token, in UTF-16 code units, the gateway repeats in a
 * notification. A request with a longer one gets no progress.
 */
export const MAX_PROGRESS_TOKEN_LENGTH = 1024;
/** Longest delay a timer takes, in milliseconds. */
const MAX_TIMER_MS = 2_147_483_647;

/** Why a line was discarded without an answer. */
export type DropReason =
  /** Longer than the message size limit. */
  | "oversized"
  | "invalid_utf8"
  | "invalid_json"
  /** The input ended in the middle of a line. */
  | "unterminated"
  /** A JSON array at the root. */
  | "batch"
  /** Valid JSON that is not a JSON-RPC message. */
  | "invalid_message"
  /** A response from the upstream to a request the gateway did not forward. */
  | "unsolicited_response"
  /** `tools/call` sent as a notification: a call nobody could answer or account for. */
  | "tools_call_notification"
  /** A notification whose method is a disguised spelling of `tools/call`. */
  | "tools_call_lookalike"
  /** A notification or a response from the client that writes `jsonrpc`, `id` or `method` twice. */
  | "repeated_key"
  /** A notification or a response from the client with a member that reads like an envelope key. */
  | "lookalike_key";

/** Why a message from the client was answered with an error instead of being forwarded. */
export type RefusalReason =
  | "invalid_utf8"
  | "invalid_json"
  | "batch"
  | "invalid_message"
  | "tools_call_lookalike"
  /** A request that writes `jsonrpc`, `id` or `method` twice. */
  | "repeated_key"
  /** A request with a member that reads like an envelope key without being it. */
  | "lookalike_key"
  /** A `tools/call` request whose parameters are not those of a tool call. */
  | "malformed_tools_call"
  | "duplicate_id"
  | "id_too_long"
  | "too_many_pending";

/**
 * How a `tools/call` that was decided ended.
 *
 * - `forwarded_ok`: the upstream answered with a result.
 * - `forwarded_tool_error`: the upstream answered with a result that says `isError: true`.
 * - `forwarded_rpc_error`: the upstream answered with a JSON-RPC error.
 * - `not_forwarded`: the gateway answered the call itself.
 */
export type CallOutcome =
  "forwarded_ok" | "forwarded_tool_error" | "forwarded_rpc_error" | "not_forwarded";

/**
 * Something the proxy did other than relaying a message. Events carry
 * reasons, sizes, counts and identifiers from the policy file only, never
 * anything a message contained, so they are safe to log.
 */
export type ProxyEvent =
  | {
      readonly type: "dropped";
      readonly from: "client" | "upstream";
      readonly reason: DropReason;
      /** Size of the discarded line, when it is known. */
      readonly bytes?: number;
    }
  | { readonly type: "refused"; readonly reason: RefusalReason; readonly code: number }
  /**
   * A `tools/call` request was decided, before anything was sent anywhere.
   * `ruleId` is the rule that decided, or one of the reserved ids.
   */
  | {
      readonly type: "call_decided";
      /** `require_approval`: the call is held until a human decides, or the wait is over. */
      readonly decision: "allow" | "deny" | "require_approval";
      readonly ruleId: string;
      /** Why the call was denied. `undefined` when it was not. */
      readonly cause: DenialCause | undefined;
      /** `undefined` when the policy could not be obtained. */
      readonly policyHash: string | undefined;
    }
  /** An approval was created for a call that requires one. The id is the gateway's own. */
  | { readonly type: "approval_requested"; readonly approvalId: string }
  /**
   * Asking a human about a call ended. Only `granted` lets the call go on,
   * and only when the policy in force by then does not deny it
   * (`policy_denied`) and the grant could be recorded. `withdrawn`: the
   * client cancelled the call, or the gateway is ending.
   */
  | {
      readonly type: "approval_settled";
      readonly outcome: ApprovalAnswer["outcome"] | "policy_denied" | "withdrawn";
      readonly approvalId: string | undefined;
    }
  /** A decided `tools/call` ended. `resultBytes`: size of the upstream's answer, when there was one. */
  | {
      readonly type: "call_completed";
      readonly outcome: CallOutcome;
      readonly resultBytes: number | undefined;
    }
  /**
   * The result of a `tools/list` request went to the client without the
   * tools the policy denies outright. `unchecked`: items left in the list
   * because they have no name to ask the policy about.
   */
  | {
      readonly type: "tools_list_filtered";
      readonly hidden: number;
      readonly shown: number;
      readonly unchecked: number;
      readonly policyHash: string;
    }
  /**
   * The result of a `tools/list` request went to the client as the upstream
   * wrote it, although the policy asks for denied tools to be hidden.
   */
  | {
      readonly type: "tools_list_unfiltered";
      readonly reason: Exclude<ToolsListRelayReason, "disabled">;
      /** `undefined` when the policy could not be obtained. */
      readonly policyHash: string | undefined;
    }
  /** A message could not be written to the upstream. `answered`: the client got an error for it. */
  | { readonly type: "forward_failed"; readonly answered: boolean }
  /** The client stopped reading: its end of the output is closed or broken. */
  | { readonly type: "client_output_closed" }
  /**
   * The proxy was ending and the client took nothing of what was being
   * written to it for the whole grace period. What was still owed to it was
   * discarded and the client is treated as gone.
   */
  | { readonly type: "client_stalled" }
  /**
   * The upstream ended with this many `tools/call` requests unanswered. Each
   * got an error, unless the client was gone by then.
   */
  | { readonly type: "calls_failed"; readonly count: number }
  /** The client showed which protocol era it speaks, and it is not the one last seen on the connection. */
  | { readonly type: "era_detected"; readonly era: Era }
  /**
   * A `tools/call` arrived with no handshake before it and no protocol
   * revision in its metadata. It is treated as a legacy request. Reported
   * once per connection.
   */
  | { readonly type: "era_assumed"; readonly era: "legacy" };

/** The part of a running upstream the proxy uses. `Upstream` satisfies it. */
export interface ProxyUpstream {
  readonly exited: Promise<UpstreamExit>;
  /**
   * Resolves as soon as the process is gone, which may be before the last of
   * its output has been delivered. Without it, the proxy only learns that the
   * upstream ended from `exited`.
   */
  readonly processEnded?: Promise<void>;
  sendRaw(line: Uint8Array): Promise<void>;
  stop(): Promise<UpstreamExit>;
}

export interface ProxyOptions {
  /** Where the client's messages are read from. Must deliver bytes, not text. */
  readonly input: Readable;
  /** Where messages for the client are written. Nothing but JSON-RPC lines is ever written to it. */
  readonly output: Writable;
  /** Longest line accepted from the client. Longer ones are dropped without being buffered. */
  readonly maxMessageBytes: number;
  /**
   * Decides what happens to each `tools/call` request. There is no default:
   * a proxy cannot be built that forwards tool calls nobody decided on.
   */
  readonly enforce: ToolCallEnforcer;
  /**
   * Records what was decided about each tool call, and how the call ended.
   * There is no default either: a call is forwarded only once this has
   * recorded the decision and says the call may proceed.
   */
  readonly audit: CallAuditor;
  /**
   * Decides what the client gets for each result of a `tools/list` request.
   * Without it, every such result is relayed as the upstream wrote it.
   * Nothing depends on it for protection: a tool it would have hidden is
   * still decided by the enforcer when it is called.
   */
  readonly filterToolsList?: ToolsListFilter;
  /**
   * Asks a human about each call the enforcer says requires approval.
   * Without it nobody can be asked, and such a call is denied.
   */
  readonly approvals?: ApprovalGate;
  /**
   * How often a call that waits for approval reports progress to a client
   * that sent a progress token, in milliseconds. Defaults to
   * {@link DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS}.
   */
  readonly approvalProgressIntervalMs?: number;
  /** Most requests that may be waiting for the upstream or for approval. Further ones are refused. */
  readonly maxPendingRequests?: number;
  /** Longest string id, in UTF-16 code units, a request may have. Longer ones are refused. */
  readonly maxRequestIdLength?: number;
  /**
   * How long, once the proxy is ending, the client may take nothing of what
   * is being written to it before it is treated as gone. Counted from the
   * last write it accepted, so a client that is slow but still reading is
   * never cut off. It does not apply while the proxy is relaying normally:
   * there, a client that stops reading holds the upstream back for as long as
   * it likes. Defaults to {@link DEFAULT_CLIENT_GRACE_MS}.
   */
  readonly clientGraceMs?: number;
  /** Told about everything that is not a plain relay. An observer that throws is ignored. */
  readonly onEvent?: (event: ProxyEvent) => void;
}

/** Why the proxy ended. The first cause wins. */
export type ProxyEndReason =
  /** The upstream ended by itself. */
  | "upstream_exited"
  /** The client closed its end: its input ended or its output broke. */
  | "client_closed"
  /** `stop()` was called. */
  | "stopped"
  /** The proxy hit an error of its own and shut down rather than carry on. */
  | "failed";

export interface ProxyExit {
  readonly reason: ProxyEndReason;
  /** How the upstream process ended. */
  readonly upstream: UpstreamExit;
  /** How many forwarded `tools/call` requests were unanswered when the upstream ended. */
  readonly failedCalls: number;
  /** The error behind the reason `failed`. */
  readonly failure: Error | undefined;
}

type ClientRequest = Extract<Classification, { kind: "request" }>;
type ApprovalVerdict = Extract<Enforcement, { outcome: "approval" }>;

/** A `tools/call` request that is held while a human is asked about it. */
interface ApprovalWait {
  /** Ends the wait. */
  readonly controller: AbortController;
  /**
   * Set once the call is not to be answered with a tool result any more:
   * the client cancelled it, or the gateway is ending.
   */
  withdrawn: "client" | "ending" | undefined;
  /** Whether asking could not be put on record. */
  unrecorded: boolean;
  /** Settles once the call has been forwarded or answered and put on record. Never rejects. */
  done: Promise<void>;
}

const ANSWER_OUTCOMES: readonly string[] = [
  "granted",
  "denied",
  "pending",
  "closed",
  "cancelled",
  "limit",
  "unavailable",
];

const UNAVAILABLE: ApprovalAnswer = Object.freeze({
  outcome: "unavailable",
  approvalId: undefined,
});

function ignore(): void {
  // Stream errors are handled through the events that follow them.
}

/**
 * The line without spaces, tabs and carriage returns at its end. They are
 * insignificant in JSON, and a carriage return left there would turn the
 * line feed the writer adds into `\r\n`.
 */
function withoutTrailingWhitespace(line: Uint8Array): Uint8Array {
  let end = line.length;
  while (end > 0) {
    const byte = line[end - 1];
    if (byte !== SPACE && byte !== TAB && byte !== CR) {
      break;
    }
    end -= 1;
  }
  return end === line.length ? line : line.subarray(0, end);
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** How the upstream's answer to a forwarded `tools/call` counts. Only the envelope and `isError` are read. */
function outcomeOf(response: Extract<Classification, { kind: "response" }>): CallOutcome {
  if (response.outcome === "error") {
    return "forwarded_rpc_error";
  }
  const result = response.message["result"];
  return isObject(result) && Object.hasOwn(result, "isError") && result["isError"] === true
    ? "forwarded_tool_error"
    : "forwarded_ok";
}

const METHOD_KEY: readonly string[] = ["method"];

/**
 * Whether some reader could take the message for a tool call: its `method`,
 * or a member that reads like `method`, names `tools/call` in any spelling.
 */
function readsAsToolsCall(message: JsonObject): boolean {
  return Object.keys(message).some((key) => {
    if (key !== "method" && !isLookalikeKey(key, METHOD_KEY)) {
      return false;
    }
    const value = message[key];
    return typeof value === "string" && matchToolsCall(value) !== "none";
  });
}

/**
 * The progress token of a request, when it has one the gateway repeats: a
 * string within the limit or an integer, as the protocol defines it.
 */
function progressTokenOf(message: JsonObject): string | number | undefined {
  const params = message["params"];
  if (!isObject(params) || !Object.hasOwn(params, "_meta")) {
    return undefined;
  }
  const meta = params["_meta"];
  if (!isObject(meta) || !Object.hasOwn(meta, "progressToken")) {
    return undefined;
  }
  const token = meta["progressToken"];
  if (typeof token === "string") {
    return token.length <= MAX_PROGRESS_TOKEN_LENGTH ? token : undefined;
  }
  return typeof token === "number" && Number.isSafeInteger(token) ? token : undefined;
}

/** Stands in for the ticket of a decision that the auditor failed to hand out. Nothing proceeds with it. */
const NO_TICKET: CallTicket = Object.freeze({ proceed: false });

/** The id named by a cancellation notification, when it names one. */
function cancelledRequestId(message: JsonObject): RequestId | undefined {
  const params = message["params"];
  if (!isObject(params) || !Object.hasOwn(params, "requestId")) {
    return undefined;
  }
  const id = params["requestId"];
  return isRequestId(id) ? id : undefined;
}

/**
 * Relays JSON-RPC messages between an MCP client and an upstream MCP server
 * over stdio, without taking part in the protocol.
 *
 * What is relayed is relayed as the original line, byte for byte, in the
 * order it arrived, with two exceptions. The first is a `tools/call` request.
 * It is handed to the enforcer given in the options, and only what the
 * enforcer returns happens to it:
 *
 * - `forward`: the line the enforcer produced is sent to the upstream in
 *   place of the client's. It is the request as it was evaluated.
 * - `deny`: the client is answered with a tool result that reports an error,
 *   in the shape of the request's protocol era. Nothing reaches the upstream.
 * - `malformed`: the client is answered with `-32602`. Nothing reaches the
 *   upstream.
 * - `approval`: the request is held, with its id taken, while the approval
 *   gate given in the options asks a human. Only an approval that was
 *   granted sends the line to the upstream, and only when the enforcer,
 *   asked again at that moment, does not deny the call under the policy in
 *   force by then. A denial, a wait that ran out, an approval that ended
 *   without a decision, a limit and anything that fails all answer the
 *   client with a tool result that reports an error. Without a gate the call
 *   is denied.
 *
 * A call that waits for approval holds nothing else back: messages keep
 * being read and relayed in both directions, and any number of calls may
 * wait at once, up to the limit of pending requests. While it waits, a
 * client that sent a progress token with the request gets a progress
 * notification at a fixed interval, and none once the call is answered or
 * cancelled. A cancellation of a waiting call ends the wait and cancels the
 * approval: nothing is sent to the upstream, which never saw the call, and
 * the client gets no answer. When the proxy ends, every waiting call is
 * withdrawn the same way and answered like a call the upstream left
 * unanswered.
 *
 * Whatever the enforcer says, the decision is handed to the auditor given in
 * the options before anything else happens, and the proxy waits for it. A
 * call the enforcer allows is forwarded only when the auditor says it may
 * proceed; otherwise the client is told the audit log is unavailable and
 * nothing reaches the upstream. While the proxy waits, the request's id is
 * taken, and nothing the upstream writes can answer it. How each decided
 * call ended is handed to the auditor too: answered by the upstream (after
 * the answer went to the client), answered by the gateway, cancelled by the
 * client, or left unanswered by an upstream that ended or could not be
 * written to. A message that is refused or dropped because it is, or could
 * be read as, a tool call the gateway will not carry is recorded as a denied
 * call under the reserved rule id for malformed calls.
 *
 * An enforcer that throws, or that returns something else or a line longer
 * than a message may be, denies the call. An auditor that throws or rejects
 * stops the call. A line with a line feed in it is
 * not written, and the client is told the request could not be forwarded.
 * There is no path on which a `tools/call` request reaches the upstream
 * without a `forward` from the enforcer.
 *
 * The second is the upstream's result of a `tools/list` request, when a
 * filter is given in the options. The filter either leaves it alone, and the
 * upstream's line is relayed, or produces the line the client gets in its
 * place: the same response without the tools the policy denies outright. A
 * filter that throws, or that returns something else, a line longer than a
 * message may be or one with a line feed in it, leaves the upstream's line
 * as it is. An error response to `tools/list` is never touched.
 *
 * Besides that, in both directions, some messages must not get through:
 *
 * - From the client: a line that is not JSON is answered with `-32700`; a
 *   batch or anything that is not a JSON-RPC message with `-32600`; a request
 *   whose id is still pending with `-32600`; a request whose method is a
 *   disguised spelling of `tools/call` with `-32601`. A notification with
 *   such a method, or with `tools/call` itself, is dropped, and so is a line
 *   above the size limit. None of these reaches the upstream.
 * - From the upstream: a response is relayed only when it answers a request
 *   the gateway forwarded and that is still pending. Any other response, a
 *   batch, a line that is not a JSON-RPC message, not JSON or too long is
 *   dropped. None of these reaches the client.
 *
 * Requests forwarded to the upstream are tracked until they are answered or
 * cancelled, in a table bounded in entries and in id size; a request beyond
 * the limits is refused with an error.
 *
 * Backpressure is end to end and nothing is queued without limit: while a
 * line is being written to one side, no further input is read from the
 * other. A client that stops reading stops the upstream's output, and an
 * upstream that stops reading stops the client's input.
 *
 * When the upstream ends, every forwarded `tools/call` still unanswered gets
 * the error `-32603` with the message `upstream exited`. When the client
 * closes its end, or {@link StdioProxy.stop} is called, the upstream is ended
 * in stages and the proxy finishes once it is gone.
 *
 * Ending never depends on the client. Once the upstream is gone or is being
 * stopped, a client that takes nothing of what is written to it for the grace
 * period is treated as gone: what was still owed to it is discarded, so that
 * a client that stopped reading without closing its end cannot keep the proxy
 * from finishing.
 */
export class StdioProxy {
  readonly #input: Readable;
  readonly #output: Writable;
  readonly #writer: FrameWriter;
  readonly #reader: FrameReader;
  readonly #pending: PendingRequests<CallTicket>;
  readonly #era = new EraTracker();
  readonly #enforce: ToolCallEnforcer;
  readonly #audit: CallAuditor;
  readonly #filterToolsList: ToolsListFilter | undefined;
  readonly #approvals: ApprovalGate | undefined;
  readonly #progressIntervalMs: number;
  /**
   * The calls that are waiting for a human, by request id. Each one is also
   * a held entry of the pending requests, which bounds how many there are.
   */
  readonly #waits = new Map<RequestIdKey, ApprovalWait>();
  readonly #maxMessageBytes: number;
  readonly #observer: ((event: ProxyEvent) => void) | undefined;
  readonly #clientGraceMs: number;

  /** Set by `run`. No input is read, and so nothing is forwarded, before that. */
  #upstream: ProxyUpstream | undefined;
  /** Frames read from the client by the current `push`, not yet handled. */
  #frames: FrameEvent[] = [];
  /** Everything already read from the client is handled once this settles. It never rejects. */
  #work: Promise<void> = Promise.resolve();
  /** Chunks read from the client and not yet completely handled. */
  #chunks = 0;
  #accepting = false;
  #inputEnded = false;
  #clientGone = false;
  /** Whether the upstream is gone or being stopped: from then on the client's patience is bounded. */
  #ending = false;
  /**
   * Releases each write to the client that has not settled yet. Each side
   * writes one line at a time, so this holds a handful of entries at most,
   * and never more than the writer's own queue accepts.
   */
  readonly #clientWrites = new Set<() => void>();
  /** Runs while the proxy is ending and a write to the client has not settled. */
  #stallTimer: NodeJS.Timeout | undefined;
  #eraAssumptionReported = false;
  #reason: ProxyEndReason | undefined;
  #failure: Error | undefined;

  constructor(options: ProxyOptions) {
    this.#input = options.input;
    this.#output = options.output;
    this.#observer = options.onEvent;
    if (typeof options.enforce !== "function") {
      throw new TypeError("enforce must be a function");
    }
    this.#enforce = options.enforce;
    const audit = options.audit as Partial<CallAuditor> | null | undefined;
    if (typeof audit?.decided !== "function" || typeof audit.completed !== "function") {
      throw new TypeError("audit must record decisions and completions");
    }
    this.#audit = options.audit;
    if (options.filterToolsList !== undefined && typeof options.filterToolsList !== "function") {
      throw new TypeError("filterToolsList must be a function");
    }
    this.#filterToolsList = options.filterToolsList;
    if (options.approvals !== undefined && typeof options.approvals.ask !== "function") {
      throw new TypeError("approvals must be an approval gate");
    }
    this.#approvals = options.approvals;
    const progressIntervalMs =
      options.approvalProgressIntervalMs ?? DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS;
    if (
      !Number.isSafeInteger(progressIntervalMs) ||
      progressIntervalMs < 1 ||
      progressIntervalMs > MAX_TIMER_MS
    ) {
      throw new RangeError("approvalProgressIntervalMs must be a positive integer");
    }
    this.#progressIntervalMs = progressIntervalMs;
    this.#maxMessageBytes = options.maxMessageBytes;
    const clientGraceMs = options.clientGraceMs ?? DEFAULT_CLIENT_GRACE_MS;
    if (!Number.isSafeInteger(clientGraceMs) || clientGraceMs < 0) {
      throw new RangeError("clientGraceMs must be a non-negative integer");
    }
    this.#clientGraceMs = clientGraceMs;
    // Created first: they validate the limits, so that invalid ones start nothing.
    this.#reader = new FrameReader({
      maxMessageBytes: options.maxMessageBytes,
      onEvent: (event) => {
        this.#frames.push(event);
      },
    });
    this.#pending = new PendingRequests({
      maxPendingRequests: options.maxPendingRequests ?? DEFAULT_MAX_PENDING_REQUESTS,
      maxRequestIdLength: options.maxRequestIdLength ?? DEFAULT_MAX_REQUEST_ID_LENGTH,
    });
    this.#writer = new FrameWriter(options.output);
    this.#output.on("error", this.#onOutputGone);
    this.#output.on("close", this.#onOutputGone);
  }

  /** Requests forwarded to the upstream and not answered yet, and calls waiting for approval. */
  get pendingRequests(): number {
    return this.#pending.size;
  }

  /** Calls that are waiting for a human to decide. */
  get waitingForApproval(): number {
    return this.#waits.size;
  }

  /**
   * Which protocol era the client speaks, as far as the messages relayed so
   * far have shown. The proxy only observes: it never answers or alters the
   * handshake.
   */
  get era(): ConnectionEra {
    return this.#era.connection;
  }

  /**
   * Handles one frame read from the upstream's stdout. Pass it as `onFrame`
   * when starting the upstream. The returned promise settles when the line
   * has been accepted by the client's end, which is what makes a client that
   * stops reading hold the upstream back. It never rejects.
   */
  readonly onUpstreamFrame = (event: FrameEvent): void | Promise<void> => {
    switch (event.type) {
      case "message":
        return this.#fromUpstream(event.raw, event.value);
      case "oversized":
        this.#report({
          type: "dropped",
          from: "upstream",
          reason: "oversized",
          bytes: event.bytes,
        });
        return undefined;
      case "parse_error":
        this.#report({
          type: "dropped",
          from: "upstream",
          reason: event.reason,
          bytes: event.bytes,
        });
        return undefined;
      case "end":
        if (event.discardedBytes > 0) {
          this.#report({
            type: "dropped",
            from: "upstream",
            reason: "unterminated",
            bytes: event.discardedBytes,
          });
        }
        return undefined;
    }
  };

  /**
   * Starts reading the client's input and relays until the upstream has
   * ended. Resolves with how it ended; it never rejects.
   */
  run(upstream: ProxyUpstream): Promise<ProxyExit> {
    if (this.#upstream !== undefined) {
      throw new Error("StdioProxy.run called twice");
    }
    this.#upstream = upstream;
    this.#input.on("error", ignore);
    if (this.#reason === undefined) {
      this.#accepting = true;
      this.#input.on("data", this.#onData);
      this.#input.once("end", this.#onInputEnd);
      this.#input.once("close", this.#onInputEnd);
      this.#input.once("error", this.#onInputEnd);
    } else {
      // Stopped, or the client went away, before there was an upstream to stop.
      void upstream.stop();
    }
    void upstream.processEnded?.then(() => {
      this.#beginEnding();
    });
    return upstream.exited.then((exit) => this.#finish(exit));
  }

  /**
   * Stops accepting messages from the client and ends the upstream in
   * stages. The promise returned by {@link StdioProxy.run} resolves once the
   * upstream is gone. Calling it again changes nothing.
   */
  stop(): void {
    this.#shutDown("stopped");
  }

  // --- upstream to client ------------------------------------------------------

  #fromUpstream(raw: Uint8Array, value: unknown): void | Promise<void> {
    const classification = classify(value);
    switch (classification.kind) {
      case "request":
      case "notification":
        return this.#relayToClient(raw);
      case "response": {
        const request =
          classification.id === null ? undefined : this.#pending.answer(classification.id);
        if (request === undefined) {
          this.#dropped("upstream", "unsolicited_response", raw);
          return undefined;
        }
        if (request.kind === "initialize") {
          this.#era.observeInitializeResponse(classification.message);
        }
        if (request.kind === "tools_call") {
          const outcome = outcomeOf(classification);
          this.#report({ type: "call_completed", outcome, resultBytes: raw.length });
          // The client gets the answer first: recording how the call ended never holds it back.
          return this.#relayToClient(raw).then(() =>
            this.#conclude(request.attachment, outcome, raw.length),
          );
        }
        if (request.kind === "tools_list" && classification.outcome === "result") {
          return this.#toolsListResult(raw, classification.message);
        }
        return this.#relayToClient(raw);
      }
      case "batch":
        this.#dropped("upstream", "batch", raw);
        return undefined;
      case "invalid":
        this.#dropped("upstream", "invalid_message", raw);
        return undefined;
    }
  }

  /**
   * Sends the client the result of a `tools/list` request: the line the
   * filter produced, or the upstream's own when the filter leaves it alone.
   */
  #toolsListResult(raw: Uint8Array, message: JsonObject): Promise<void> {
    const filtering = this.#filterTools(message);
    if (filtering === undefined) {
      return this.#relayToClient(raw);
    }
    if (filtering.outcome === "relay") {
      if (filtering.reason !== "disabled") {
        this.#report({
          type: "tools_list_unfiltered",
          reason: filtering.reason,
          policyHash: filtering.policyHash,
        });
      }
      return this.#relayToClient(raw);
    }
    this.#report({
      type: "tools_list_filtered",
      hidden: filtering.hidden,
      shown: filtering.shown,
      unchecked: filtering.unchecked,
      policyHash: filtering.policyHash,
    });
    return this.#relayToClient(filtering.line);
  }

  /** Asks the filter, when there is one. Whatever it does other than answering properly leaves the list alone. */
  #filterTools(message: JsonObject): ToolsListFiltering | undefined {
    if (this.#filterToolsList === undefined) {
      return undefined;
    }
    try {
      const filtering = this.#filterToolsList(message) as
        Partial<ToolsListFiltering> | null | undefined;
      if (
        (filtering?.outcome === "relay" && typeof filtering.reason === "string") ||
        (filtering?.outcome === "replace" &&
          filtering.line instanceof Uint8Array &&
          // What is written is held to the limit of what is read, whoever produced it.
          filtering.line.length <= this.#maxMessageBytes &&
          // One line is one message: a line feed would make the client read two.
          !filtering.line.includes(LF))
      ) {
        return filtering as ToolsListFiltering;
      }
    } catch {
      // Reported below, like an answer that makes no sense.
    }
    return { outcome: "relay", reason: "failure", policyHash: undefined };
  }

  #relayToClient(raw: Uint8Array): Promise<void> {
    return this.#writeToClient(() => this.#writer.writeRaw(withoutTrailingWhitespace(raw)));
  }

  #reply(id: RequestId | null, error: GatewayError): Promise<void> {
    return this.#writeToClient(() => this.#writer.write(errorResponse(id, error)));
  }

  /**
   * Writes to the client's end. A write that fails means the client is gone.
   * The returned promise never rejects, and it also settles when the client
   * is given up on while the write is still waiting for it.
   */
  #writeToClient(write: () => Promise<void>): Promise<void> {
    if (this.#clientGone) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      this.#clientWrites.add(resolve);
      this.#watchClient();
      void write()
        .catch(() => {
          this.#onOutputGone();
        })
        .then(() => {
          this.#clientWrites.delete(resolve);
          // The client took something: its grace period starts again.
          this.#watchClient();
          resolve();
        });
    });
  }

  /** From here on, a client that takes nothing for the grace period is given up on. */
  #beginEnding(): void {
    if (!this.#ending) {
      this.#ending = true;
      this.#watchClient();
    }
  }

  /** Starts, restarts or cancels the grace period of a client that is being waited for. */
  #watchClient(): void {
    clearTimeout(this.#stallTimer);
    this.#stallTimer = undefined;
    if (this.#ending && !this.#clientGone && this.#clientWrites.size > 0) {
      this.#stallTimer = setTimeout(this.#onClientStalled, this.#clientGraceMs);
    }
  }

  /**
   * The client is not reading and the proxy is ending: waiting any longer
   * would keep the gateway alive for as long as the client pleases. Whatever
   * waits on a write to it is let go, and nothing more is written.
   */
  readonly #onClientStalled = (): void => {
    this.#stallTimer = undefined;
    this.#clientGone = true;
    this.#report({ type: "client_stalled" });
    for (const release of this.#clientWrites) {
      release();
    }
    this.#clientWrites.clear();
  };

  readonly #onOutputGone = (): void => {
    if (this.#clientGone) {
      return;
    }
    this.#clientGone = true;
    // Nothing is owed to a client that is gone, so there is nothing left to wait for.
    this.#watchClient();
    this.#report({ type: "client_output_closed" });
    this.#shutDown("client_closed");
  };

  // --- client to upstream ------------------------------------------------------

  readonly #onData = (chunk: Uint8Array): void => {
    // Nothing more is read until this chunk has been dealt with.
    this.#input.pause();
    this.#chunks += 1;
    this.#work = this.#work
      .then(() => this.#consume(chunk))
      .then(() => {
        this.#chunks -= 1;
        if (this.#chunks === 0 && this.#accepting && !this.#inputEnded) {
          this.#input.resume();
        }
      });
  };

  readonly #onInputEnd = (): void => {
    if (this.#inputEnded) {
      return;
    }
    this.#inputEnded = true;
    this.#work = this.#work.then(async () => {
      if (!this.#accepting) {
        return;
      }
      this.#reader.end();
      for (const frame of this.#takeFrames()) {
        await this.#fromClient(frame);
      }
      this.#shutDown("client_closed");
    });
  };

  #isAccepting(): boolean {
    return this.#accepting;
  }

  #takeFrames(): FrameEvent[] {
    const frames = this.#frames;
    this.#frames = [];
    return frames;
  }

  /** Handles one chunk of client input, one frame at a time. It never rejects. */
  async #consume(chunk: Uint8Array): Promise<void> {
    try {
      if (this.#accepting) {
        this.#reader.push(chunk);
      }
      for (const frame of this.#takeFrames()) {
        // Checked for every frame: handling the previous one may have ended the proxy.
        if (this.#isAccepting()) {
          await this.#fromClient(frame);
        }
      }
    } catch (error) {
      // Nothing is forwarded on behalf of input that could not be handled.
      this.#fail(error);
    }
  }

  async #fromClient(frame: FrameEvent): Promise<void> {
    switch (frame.type) {
      case "message":
        await this.#messageFromClient(frame.raw, frame.value);
        return;
      case "oversized":
        this.#report({ type: "dropped", from: "client", reason: "oversized", bytes: frame.bytes });
        return;
      case "parse_error":
        await this.#refuse(null, frame.reason, PARSE_ERROR);
        return;
      case "end":
        if (frame.discardedBytes > 0) {
          this.#report({
            type: "dropped",
            from: "client",
            reason: "unterminated",
            bytes: frame.discardedBytes,
          });
        }
        return;
    }
  }

  async #messageFromClient(raw: Uint8Array, value: unknown): Promise<void> {
    const classification = classify(value);
    if (classification.kind === "batch") {
      await this.#refuse(null, "batch", INVALID_REQUEST);
      return;
    }
    if (classification.kind === "invalid") {
      await this.#refuse(null, "invalid_message", INVALID_REQUEST);
      return;
    }
    // What a message is was decided from the last value of each exact key. A line that another
    // reader could take for something else is not relayed, whatever it is to the gateway.
    const problem = envelopeProblem(raw, classification.message);
    if (problem !== undefined) {
      // With the id written twice, nobody can say which request is being answered.
      const id =
        classification.kind === "request" && problem !== "repeated_key"
          ? classification.id
          : undefined;
      const answer: () => Promise<void> =
        classification.kind === "request"
          ? () => this.#refuse(id ?? null, problem, INVALID_REQUEST)
          : () => {
              this.#dropped("client", problem, raw);
              return Promise.resolve();
            };
      // Which value of a repeated key another reader takes cannot be told from the last one.
      if (problem === "repeated_key" || readsAsToolsCall(classification.message)) {
        await this.#refuseCall(this.#connectionContext(id), problem, answer);
      } else {
        await answer();
      }
      return;
    }
    switch (classification.kind) {
      case "request":
        await this.#requestFromClient(raw, classification);
        return;
      case "notification":
        if (classification.toolsCall !== "none") {
          const reason =
            classification.toolsCall === "exact"
              ? "tools_call_notification"
              : "tools_call_lookalike";
          await this.#refuseCall(this.#connectionContext(undefined), reason, () => {
            this.#dropped("client", reason, raw);
          });
          return;
        }
        if (classification.method === CANCELLED_METHOD) {
          const cancelled = cancelledRequestId(classification.message);
          const wait =
            cancelled === undefined ? undefined : this.#waits.get(requestIdKey(cancelled));
          if (wait !== undefined) {
            // The upstream never saw the call: there is nothing for it to cancel.
            this.#withdraw(wait, "client");
            return;
          }
          // A cancelled request is not answered; a late response to it is dropped.
          const request = cancelled === undefined ? undefined : this.#pending.settle(cancelled);
          await this.#forward(raw, undefined);
          if (request?.attachment !== undefined) {
            await this.#conclude(request.attachment, "cancelled", undefined);
          }
          return;
        }
        await this.#forward(raw, undefined);
        return;
      case "response":
        // The answer to a request the upstream made to the client.
        await this.#forward(raw, undefined);
        return;
    }
  }

  async #requestFromClient(raw: Uint8Array, request: ClientRequest): Promise<void> {
    const { id, method, toolsCall } = request;
    if (toolsCall === "lookalike") {
      await this.#refuseCall(this.#connectionContext(id), "tools_call_lookalike", () =>
        this.#refuse(id, "tools_call_lookalike", METHOD_NOT_FOUND),
      );
      return;
    }
    let kind: PendingKind = "other";
    if (toolsCall === "exact") {
      kind = "tools_call";
    } else if (method === INITIALIZE_METHOD) {
      kind = "initialize";
    } else if (method === TOOLS_LIST_METHOD) {
      kind = "tools_list";
    }
    // A tool call holds its id while it is being decided: the upstream has not seen it yet.
    switch (this.#pending.track(id, kind, toolsCall === "exact")) {
      case "tracked": {
        // Only a request that is forwarded or answered says anything about the connection.
        const context = this.#observeEra(request);
        if (toolsCall === "exact") {
          await this.#toolsCall(request, context);
        } else {
          await this.#forward(raw, id);
        }
        return;
      }
      case "duplicate":
        await this.#refuseRequest(request, "duplicate_id", INVALID_REQUEST);
        return;
      case "id_too_long":
        await this.#refuseRequest(request, "id_too_long", INVALID_REQUEST);
        return;
      case "full":
        await this.#refuseRequest(request, "too_many_pending", TOO_MANY_PENDING);
        return;
    }
  }

  /** Refuses a request that cannot be tracked. A tool call among them goes on record as denied. */
  async #refuseRequest(
    request: ClientRequest,
    reason: "duplicate_id" | "id_too_long" | "too_many_pending",
    error: GatewayError,
  ): Promise<void> {
    const { id } = request;
    if (request.toolsCall === "exact") {
      await this.#refuseCall(this.#connectionContext(id), reason, () =>
        this.#refuse(id, reason, error),
      );
    } else {
      await this.#refuse(id, reason, error);
    }
  }

  /** What is known about where a message came from when all there is to go by is the connection. */
  #connectionContext(id: RequestId | undefined): CallContext {
    const { clientInfo, protocolVersion } = this.#era.connection;
    return {
      requestId: id,
      clientName: clientInfo?.name,
      clientVersion: clientInfo?.version,
      protocolVersion,
      traceId: undefined,
    };
  }

  /**
   * Puts on record, as a denied call, a message that was or could be read as
   * a tool call and is not carried: first the decision, then `answer` (the
   * refusal or the drop), then how it ended.
   */
  async #refuseCall(
    context: CallContext,
    reason: string,
    answer: () => void | Promise<void>,
    details: { readonly tool?: string | undefined; readonly policyHash?: string | undefined } = {},
  ): Promise<void> {
    const ticket = await this.#record(context, {
      decision: "deny",
      ruleId: MALFORMED_RULE_ID,
      policyHash: details.policyHash,
      tool: details.tool,
      evaluated: false,
      arguments: undefined,
      reason,
    });
    await answer();
    await this.#conclude(ticket, "not_forwarded", undefined);
  }

  /** Hands a decision to the auditor. Whatever it does other than answering properly stops the call. */
  async #record(context: CallContext, decision: CallDecision): Promise<CallTicket> {
    try {
      const ticket = (await this.#audit.decided(context, decision)) as
        Partial<CallTicket> | null | undefined;
      if (typeof ticket?.proceed === "boolean") {
        return ticket as CallTicket;
      }
    } catch {
      // Stopped below, like an answer that makes no sense.
    }
    return NO_TICKET;
  }

  /** Tells the auditor how a decided call ended. What it does with that changes nothing here. */
  async #conclude(
    ticket: CallTicket | undefined,
    end: CallEnd,
    resultBytes: number | undefined,
  ): Promise<void> {
    try {
      await this.#audit.completed(ticket ?? NO_TICKET, { end, resultBytes });
    } catch {
      // The call ended the way it ended, recorded or not.
    }
  }

  /**
   * Does to a `tools/call` request what the enforcer says, and nothing else.
   * The request is already tracked: it stays so only when it is forwarded.
   */
  async #toolsCall(request: ClientRequest, requestContext: RequestContext): Promise<void> {
    const { id } = request;
    const { era, clientInfo } = requestContext;
    const context: CallContext = {
      requestId: id,
      clientName: clientInfo?.name,
      clientVersion: clientInfo?.version,
      protocolVersion: requestContext.protocolVersion,
      traceId: requestContext.traceId,
    };
    const verdict = this.#decide(request.message);
    if (verdict.outcome === "malformed") {
      this.#pending.settle(id);
      await this.#refuseCall(
        context,
        `malformed_${verdict.problem}`,
        () => this.#refuse(id, "malformed_tools_call", INVALID_PARAMS),
        {
          tool: typeof verdict.tool === "string" ? verdict.tool : undefined,
          policyHash: typeof verdict.policyHash === "string" ? verdict.policyHash : undefined,
        },
      );
      return;
    }
    if (verdict.outcome === "forward") {
      // Nothing is sent anywhere before the decision is on record.
      const ticket = await this.#record(context, {
        decision: "allow",
        ruleId: verdict.ruleId,
        policyHash: verdict.policyHash,
        tool: verdict.call.tool,
        evaluated: true,
        arguments: verdict.call.arguments,
        reason: undefined,
      });
      if (!ticket.proceed) {
        this.#pending.settle(id);
        this.#report({
          type: "call_decided",
          decision: "deny",
          ruleId: verdict.ruleId,
          cause: "audit_unavailable",
          policyHash: verdict.policyHash,
        });
        await this.#answerDenied(id, era, AUDIT_UNAVAILABLE_TEXT, ticket);
        return;
      }
      this.#report({
        type: "call_decided",
        decision: "allow",
        ruleId: verdict.ruleId,
        cause: undefined,
        policyHash: verdict.policyHash,
      });
      this.#pending.release(id, ticket);
      await this.#forward(verdict.line, id);
      return;
    }
    if (verdict.outcome === "approval") {
      // Asking is put on record first, like every decision.
      const ticket = await this.#record(context, {
        decision: "require_approval",
        ruleId: verdict.ruleId,
        policyHash: verdict.policyHash,
        tool: verdict.call.tool,
        evaluated: true,
        arguments: verdict.call.arguments,
        reason: undefined,
      });
      if (!ticket.proceed) {
        this.#pending.settle(id);
        this.#report({
          type: "call_decided",
          decision: "deny",
          ruleId: verdict.ruleId,
          cause: "audit_unavailable",
          policyHash: verdict.policyHash,
        });
        await this.#answerDenied(id, era, AUDIT_UNAVAILABLE_TEXT, ticket);
        return;
      }
      this.#report({
        type: "call_decided",
        decision: "require_approval",
        ruleId: verdict.ruleId,
        cause: undefined,
        policyHash: verdict.policyHash,
      });
      // Not waited for: the call keeps its id, and everything else goes on.
      this.#holdForApproval(request, era, verdict, ticket);
      return;
    }
    this.#pending.settle(id);
    const { cause } = verdict;
    const ticket = await this.#record(context, {
      decision: "deny",
      ruleId: verdict.ruleId,
      policyHash: verdict.policyHash,
      tool: verdict.call?.tool,
      evaluated: verdict.call !== undefined,
      arguments: verdict.call?.arguments,
      // The rule id already says so when a rule, or the lack of one, denied the call.
      reason: cause === "rule" || cause === "default" ? undefined : cause,
    });
    this.#report({
      type: "call_decided",
      decision: "deny",
      ruleId: verdict.ruleId,
      cause,
      policyHash: verdict.policyHash,
    });
    await this.#answerDenied(id, era, verdict.text, ticket);
  }

  /** Answers a call the gateway does not forward, and puts on record that it ended that way. */
  async #answerDenied(id: RequestId, era: Era, text: string, ticket: CallTicket): Promise<void> {
    this.#report({ type: "call_completed", outcome: "not_forwarded", resultBytes: undefined });
    const response = toolErrorResponse(id, era, text);
    await this.#writeToClient(() => this.#writer.write(response));
    await this.#conclude(ticket, "not_forwarded", undefined);
  }

  // --- approval ----------------------------------------------------------------

  /** Ends the wait of a call that will not be answered with a tool result. The first reason stays. */
  #withdraw(wait: ApprovalWait, reason: "client" | "ending"): void {
    wait.withdrawn ??= reason;
    wait.controller.abort();
  }

  /** Withdraws every call that waits for approval: the proxy is ending. */
  #withdrawWaits(): void {
    for (const wait of this.#waits.values()) {
      this.#withdraw(wait, "ending");
    }
  }

  /**
   * Starts asking a human about a call and returns at once. The request
   * stays tracked and held: its id is taken, and nothing the upstream says
   * can answer it.
   */
  #holdForApproval(
    request: ClientRequest,
    era: Era,
    verdict: ApprovalVerdict,
    ticket: CallTicket,
  ): void {
    const wait: ApprovalWait = {
      controller: new AbortController(),
      withdrawn: undefined,
      unrecorded: false,
      done: Promise.resolve(),
    };
    this.#waits.set(requestIdKey(request.id), wait);
    if (this.#reason !== undefined) {
      // The proxy began to end while the decision was being recorded.
      this.#withdraw(wait, "ending");
    }
    wait.done = this.#awaitApproval(request, era, verdict, ticket, wait).catch((error: unknown) => {
      // Nothing was forwarded on behalf of a wait that could not be handled.
      this.#fail(error);
    });
  }

  /** Asks, then does to the call what the answer says, and puts it on record. */
  async #awaitApproval(
    request: ClientRequest,
    era: Era,
    verdict: ApprovalVerdict,
    ticket: CallTicket,
    wait: ApprovalWait,
  ): Promise<void> {
    const { id } = request;
    const stopProgress = this.#reportProgress(request.message, wait);
    let answer: ApprovalAnswer;
    try {
      answer = await this.#ask(verdict, ticket, wait);
    } finally {
      stopProgress();
    }
    const { approvalId } = answer;
    if (answer.outcome === "granted" && wait.withdrawn === undefined) {
      await this.#approved(request, era, ticket, wait, answer.approvalId);
      return;
    }
    if (wait.withdrawn !== undefined || answer.outcome === "cancelled") {
      await this.#withdrawn(id, ticket, wait, approvalId, {
        // A grant that was used stays on record as one, although nothing was forwarded.
        status: answer.outcome === "granted" ? "granted" : "cancelled",
        approvalId,
      });
      return;
    }
    this.#report({ type: "approval_settled", outcome: answer.outcome, approvalId });
    let settlement: ApprovalSettlement;
    let text: string;
    if (answer.outcome === "denied") {
      settlement = { status: "denied", approvalId };
      text = approvalDeniedText(answer.approvalId);
    } else if (answer.outcome === "pending") {
      settlement = { status: "pending", approvalId };
      text = approvalPendingText(answer.approvalId);
    } else if (answer.outcome === "closed") {
      settlement = { status: "expired", approvalId };
      text = approvalClosedText(answer.approvalId);
    } else if (answer.outcome === "limit") {
      settlement = { status: "refused", reason: "approval_limit", approvalId };
      text = APPROVAL_LIMIT_TEXT;
    } else if (wait.unrecorded) {
      settlement = { status: "refused", reason: "audit_unavailable", approvalId };
      text = AUDIT_UNAVAILABLE_TEXT;
    } else {
      // Unavailable, and everything else a gate could say that is not a grant.
      settlement = { status: "refused", reason: "approval_unavailable", approvalId };
      text = APPROVAL_STORE_UNAVAILABLE_TEXT;
    }
    await this.#answerSettled(request, era, ticket, settlement, text);
  }

  /** Asks the gate. Whatever it does other than answering properly leaves the call unapproved. */
  async #ask(
    verdict: ApprovalVerdict,
    ticket: CallTicket,
    wait: ApprovalWait,
  ): Promise<ApprovalAnswer> {
    try {
      const answer = (await this.#approvals?.ask(
        {
          tool: verdict.call.tool,
          arguments: verdict.call.arguments,
          ruleId: verdict.ruleId,
          policyHash: verdict.policyHash,
          reason: verdict.approval.reason,
          waitSeconds: verdict.approval.waitSeconds,
          approvers: verdict.approval.approvers,
        },
        {
          signal: wait.controller.signal,
          onRequested: async (approval) => {
            this.#report({ type: "approval_requested", approvalId: approval.id });
            const recorded =
              ((await this.#audit.approvalRequested(ticket, approval)) as unknown) === true;
            wait.unrecorded = !recorded;
            return recorded;
          },
        },
      )) as { outcome?: unknown; approvalId?: unknown } | null | undefined;
      const outcome = answer?.outcome;
      const approvalId = answer?.approvalId;
      if (
        typeof outcome === "string" &&
        ANSWER_OUTCOMES.includes(outcome) &&
        (typeof approvalId === "string" ||
          (approvalId === undefined &&
            (outcome === "cancelled" || outcome === "limit" || outcome === "unavailable")))
      ) {
        // Copied: what was checked is what is used, whatever the gate handed over.
        return Object.freeze({ outcome, approvalId }) as ApprovalAnswer;
      }
    } catch {
      // Unapproved below, like an answer that makes no sense.
    }
    return UNAVAILABLE;
  }

  /** Tells the auditor what became of an approval. Whatever it does other than saying yes stops the call. */
  async #settle(ticket: CallTicket, settlement: ApprovalSettlement): Promise<boolean> {
    try {
      return ((await this.#audit.approvalSettled(ticket, settlement)) as unknown) === true;
    } catch {
      return false;
    }
  }

  /**
   * A human approved the call and the grant was used. The call is forwarded
   * when the policy in force now does not deny it and the grant is on record.
   */
  async #approved(
    request: ClientRequest,
    era: Era,
    ticket: CallTicket,
    wait: ApprovalWait,
    approvalId: string,
  ): Promise<void> {
    const { id } = request;
    // The policy may have changed since the call was first decided: it is asked again.
    const now = this.#decide(request.message);
    if (now.outcome !== "forward" && now.outcome !== "approval") {
      this.#report({ type: "approval_settled", outcome: "policy_denied", approvalId });
      await this.#answerSettled(
        request,
        era,
        ticket,
        {
          status: "refused",
          reason: "policy_denied",
          approvalId,
          ruleId: now.ruleId,
          policyHash: typeof now.policyHash === "string" ? now.policyHash : undefined,
        },
        now.outcome === "deny" ? now.text : ERROR_DENIAL_TEXT,
      );
      return;
    }
    // Nothing is sent anywhere before the grant is on record.
    const proceed = await this.#settle(ticket, { status: "granted", approvalId });
    // Nothing is awaited from here to the release: a cancellation is either seen here or relayed.
    if (wait.withdrawn !== undefined) {
      await this.#withdrawn(id, ticket, wait, approvalId, undefined);
      return;
    }
    this.#waits.delete(requestIdKey(id));
    if (!proceed) {
      this.#pending.settle(id);
      this.#report({ type: "approval_settled", outcome: "unavailable", approvalId });
      await this.#answerDenied(id, era, AUDIT_UNAVAILABLE_TEXT, ticket);
      return;
    }
    this.#report({ type: "approval_settled", outcome: "granted", approvalId });
    this.#pending.release(id, ticket);
    await this.#forward(now.line, id);
  }

  /**
   * Answers a call whose approval did not let it through, and puts on record
   * how it ended. Only for a call that was not withdrawn: whoever calls this
   * has just looked, and nothing was awaited since.
   */
  async #answerSettled(
    request: ClientRequest,
    era: Era,
    ticket: CallTicket,
    settlement: ApprovalSettlement,
    text: string,
  ): Promise<void> {
    const { id } = request;
    // From here on the id is free, and a cancellation of it has nothing left to end.
    this.#waits.delete(requestIdKey(id));
    this.#pending.settle(id);
    await this.#settle(ticket, settlement);
    await this.#answerDenied(id, era, text, ticket);
  }

  /**
   * Ends a call that was withdrawn while it waited. The client that
   * cancelled it gets no answer; when the proxy is ending, it gets the
   * error of a call the upstream left unanswered.
   */
  async #withdrawn(
    id: RequestId,
    ticket: CallTicket,
    wait: ApprovalWait,
    approvalId: string | undefined,
    /** What to tell the auditor about the approval; `undefined` when it was told already. */
    settlement: ApprovalSettlement | undefined,
  ): Promise<void> {
    this.#waits.delete(requestIdKey(id));
    this.#pending.settle(id);
    this.#report({ type: "approval_settled", outcome: "withdrawn", approvalId });
    if (settlement !== undefined) {
      await this.#settle(ticket, settlement);
    }
    this.#report({ type: "call_completed", outcome: "not_forwarded", resultBytes: undefined });
    if (wait.withdrawn === "ending") {
      await this.#reply(id, UPSTREAM_EXITED);
    }
    await this.#conclude(ticket, "not_forwarded", undefined);
  }

  /**
   * Reports progress on a waiting call to a client that asked for it, at a
   * fixed interval. Returns what stops it. A notification is skipped while
   * the one before it has not been taken, so nothing queues up for a client
   * that does not read.
   */
  #reportProgress(message: JsonObject, wait: ApprovalWait): () => void {
    const progressToken = progressTokenOf(message);
    if (progressToken === undefined) {
      return ignore;
    }
    let progress = 0;
    let writing = false;
    const timer = setInterval(() => {
      if (writing || wait.withdrawn !== undefined || this.#clientGone) {
        return;
      }
      writing = true;
      progress += 1;
      const notification = {
        jsonrpc: "2.0",
        method: PROGRESS_METHOD,
        params: { progressToken, progress, message: APPROVAL_PROGRESS_MESSAGE },
      };
      void this.#writeToClient(() => this.#writer.write(notification)).then(() => {
        writing = false;
      });
    }, this.#progressIntervalMs);
    return () => {
      clearInterval(timer);
    };
  }

  /** Asks the enforcer. Whatever it does other than answering properly denies the call. */
  #decide(message: JsonObject): Enforcement {
    try {
      const verdict = this.#enforce(message) as Partial<Enforcement> | null | undefined;
      if (
        (verdict?.outcome === "forward" &&
          verdict.line instanceof Uint8Array &&
          // What is written is held to the limit of what is read, whoever produced it.
          verdict.line.length <= this.#maxMessageBytes &&
          // A call nobody can name cannot be put on record.
          isObject(verdict.call) &&
          typeof verdict.call.tool === "string") ||
        (verdict?.outcome === "approval" &&
          // Without somebody to ask, a call that requires approval is not carried.
          this.#approvals !== undefined &&
          verdict.line instanceof Uint8Array &&
          verdict.line.length <= this.#maxMessageBytes &&
          isObject(verdict.call) &&
          typeof verdict.call.tool === "string" &&
          isObject(verdict.approval) &&
          typeof verdict.approval.waitSeconds === "number" &&
          typeof verdict.ruleId === "string" &&
          typeof verdict.policyHash === "string") ||
        (verdict?.outcome === "deny" && typeof verdict.text === "string") ||
        verdict?.outcome === "malformed"
      ) {
        return verdict as Enforcement;
      }
    } catch {
      // Denied below, like an answer that makes no sense.
    }
    return {
      outcome: "deny",
      text: ERROR_DENIAL_TEXT,
      ruleId: ERROR_RULE_ID,
      cause: "failure",
      policyHash: undefined,
      call: undefined,
    };
  }

  /** Follows the protocol era of the connection and tells how to treat this request. */
  #observeEra(request: ClientRequest): RequestContext {
    const before = this.#era.connection.era;
    const context = this.#era.observeRequest(request.method, request.message);
    const after = this.#era.connection.era;
    if (after !== before && after !== "unknown") {
      this.#report({ type: "era_detected", era: after });
    }
    if (context.assumed && request.toolsCall === "exact" && !this.#eraAssumptionReported) {
      this.#eraAssumptionReported = true;
      this.#report({ type: "era_assumed", era: "legacy" });
    }
    return context;
  }

  async #refuse(id: RequestId | null, reason: RefusalReason, error: GatewayError): Promise<void> {
    this.#report({ type: "refused", reason, code: error.code });
    await this.#reply(id, error);
  }

  /** Writes a line to the upstream. `id` is set when the line is a tracked request. */
  async #forward(raw: Uint8Array, id: RequestId | undefined): Promise<void> {
    try {
      await this.#upstream?.sendRaw(withoutTrailingWhitespace(raw));
    } catch (error) {
      // When the upstream is ending, what is still pending is settled once it has ended.
      const request =
        id !== undefined && !(error instanceof UpstreamClosedError)
          ? this.#pending.settle(id)
          : undefined;
      this.#report({ type: "forward_failed", answered: request !== undefined });
      if (request !== undefined) {
        await this.#reply(request.id, NOT_FORWARDED);
        if (request.kind === "tools_call") {
          await this.#conclude(request.attachment, "upstream_unavailable", undefined);
        }
      }
    }
  }

  // --- ending ------------------------------------------------------------------

  #fail(error: unknown): void {
    this.#failure ??= new Error("the client's input could not be handled", { cause: error });
    this.#shutDown("failed");
  }

  #shutDown(reason: ProxyEndReason): void {
    this.#reason ??= reason;
    this.#detachInput();
    this.#beginEnding();
    // Nobody is left to forward an approved call for.
    this.#withdrawWaits();
    void this.#upstream?.stop();
  }

  #detachInput(): void {
    if (!this.#accepting) {
      return;
    }
    this.#accepting = false;
    this.#input.removeListener("data", this.#onData);
    this.#input.removeListener("end", this.#onInputEnd);
    this.#input.removeListener("close", this.#onInputEnd);
    this.#input.removeListener("error", this.#onInputEnd);
    this.#input.pause();
  }

  async #finish(exit: UpstreamExit): Promise<ProxyExit> {
    this.#reason ??= "upstream_exited";
    this.#detachInput();
    this.#beginEnding();
    // Lets the message being handled, if any, finish: it may still be tracked or answered.
    await this.#work;
    // Calls still waiting for a human are withdrawn, answered and put on record first.
    this.#withdrawWaits();
    await Promise.all([...this.#waits.values()].map((wait) => wait.done));
    const calls = this.#pending.drain().filter((request) => request.kind === "tools_call");
    if (calls.length > 0) {
      this.#report({ type: "calls_failed", count: calls.length });
    }
    for (const call of calls) {
      await this.#reply(call.id, UPSTREAM_EXITED);
      await this.#conclude(call.attachment, "upstream_unavailable", undefined);
    }
    // The client's end goes back to its owner, who may close it now.
    this.#output.removeListener("error", this.#onOutputGone);
    this.#output.removeListener("close", this.#onOutputGone);
    return {
      reason: this.#reason,
      upstream: exit,
      failedCalls: calls.length,
      failure: this.#failure,
    };
  }

  #dropped(from: "client" | "upstream", reason: DropReason, raw: Uint8Array): void {
    this.#report({ type: "dropped", from, reason, bytes: raw.length });
  }

  #report(event: ProxyEvent): void {
    try {
      this.#observer?.(event);
    } catch {
      // An observer must not be able to change what is relayed or stop the proxy.
    }
  }
}

export interface StartProxyOptions extends ProxyOptions {
  /** How to start the upstream. Its output goes to the proxy and shares the client's size limit. */
  readonly upstream: Omit<UpstreamOptions, "onFrame" | "maxMessageBytes">;
}

/** A proxy that is relaying. */
export interface RunningProxy {
  /** Process id of the upstream. */
  readonly pid: number | undefined;
  /** See {@link StdioProxy.era}. */
  readonly era: ConnectionEra;
  /** Resolves once the upstream has ended and everything owed to the client was written. Never rejects. */
  readonly exited: Promise<ProxyExit>;
  /** See {@link StdioProxy.stop}. */
  stop(): void;
}

/**
 * Starts the upstream and relays between it and the client. The client's
 * input is not read before the upstream has started. Rejects, with nothing
 * left running, when the upstream cannot be started or an option is invalid.
 */
export async function startProxy(options: StartProxyOptions): Promise<RunningProxy> {
  const proxy = new StdioProxy(options);
  const upstream = await startUpstream({
    ...options.upstream,
    maxMessageBytes: options.maxMessageBytes,
    onFrame: proxy.onUpstreamFrame,
  });
  return {
    pid: upstream.pid,
    get era() {
      return proxy.era;
    },
    exited: proxy.run(upstream),
    stop: () => {
      proxy.stop();
    },
  };
}
