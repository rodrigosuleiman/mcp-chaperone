import { requestIdKey } from "../jsonrpc/index.js";
import type { RequestId, RequestIdKey } from "../jsonrpc/index.js";

/** Default for the most requests that may be waiting for a response from the upstream. */
export const DEFAULT_MAX_PENDING_REQUESTS = 10_000;
/** Default for the longest string id, in UTF-16 code units, a tracked request may have. */
export const DEFAULT_MAX_REQUEST_ID_LENGTH = 1024;

/** What a forwarded request is, as far as its response needs different handling. */
export type PendingKind =
  /** Its method is exactly `tools/call`. */
  | "tools_call"
  /** Its method is exactly `initialize`. */
  | "initialize"
  /** Its method is exactly `tools/list`. */
  | "tools_list"
  | "other";

/** A request that was forwarded to the upstream and has not been answered yet. */
export interface PendingRequest {
  readonly id: RequestId;
  readonly kind: PendingKind;
}

/** What happened to a request that asked to be tracked. Only `tracked` adds an entry. */
export type TrackOutcome =
  | "tracked"
  /** A request with the same id is still waiting for its response. */
  | "duplicate"
  /** The table already holds as many requests as it may. */
  | "full"
  /** The id is a string longer than the table accepts. */
  | "id_too_long";

export interface PendingRequestsOptions {
  /** Most entries held at once. */
  readonly maxPendingRequests: number;
  /** Longest string id accepted, in UTF-16 code units. */
  readonly maxRequestIdLength: number;
}

function requirePositiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer`);
  }
}

/**
 * The requests the client sent that the upstream has not answered yet.
 *
 * Ids are keyed together with their type, so the number `1` and the string
 * `"1"` are two different requests. The table is bounded both in the number
 * of entries and in the size of each id: a client that never gets answers, or
 * that uses enormous ids, cannot make it grow without limit.
 */
export class PendingRequests {
  readonly #entries = new Map<RequestIdKey, PendingRequest>();
  readonly #maxPendingRequests: number;
  readonly #maxRequestIdLength: number;

  constructor(options: PendingRequestsOptions) {
    requirePositiveInteger(options.maxPendingRequests, "maxPendingRequests");
    requirePositiveInteger(options.maxRequestIdLength, "maxRequestIdLength");
    this.#maxPendingRequests = options.maxPendingRequests;
    this.#maxRequestIdLength = options.maxRequestIdLength;
  }

  /** Requests currently waiting for a response. */
  get size(): number {
    return this.#entries.size;
  }

  /** Records a request about to be forwarded, unless one of the limits or a pending duplicate forbids it. */
  track(id: RequestId, kind: PendingKind): TrackOutcome {
    if (typeof id === "string" && id.length > this.#maxRequestIdLength) {
      return "id_too_long";
    }
    const key = requestIdKey(id);
    if (this.#entries.has(key)) {
      return "duplicate";
    }
    if (this.#entries.size >= this.#maxPendingRequests) {
      return "full";
    }
    this.#entries.set(key, { id, kind });
    return "tracked";
  }

  /** Removes and returns the request with this id, or `undefined` when none is waiting. */
  settle(id: RequestId): PendingRequest | undefined {
    const key = requestIdKey(id);
    const entry = this.#entries.get(key);
    if (entry !== undefined) {
      this.#entries.delete(key);
    }
    return entry;
  }

  /** Empties the table and returns what it held, oldest first. */
  drain(): PendingRequest[] {
    const entries = [...this.#entries.values()];
    this.#entries.clear();
    return entries;
  }
}
