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

/**
 * A request the client sent that has not been answered yet. `T` is what the
 * owner of the table attaches to a request once it is forwarded.
 */
export interface PendingRequest<T = never> {
  readonly id: RequestId;
  readonly kind: PendingKind;
  /** What was attached when the request was released to the upstream, if anything. */
  readonly attachment: T | undefined;
}

interface Entry<T> {
  readonly id: RequestId;
  readonly kind: PendingKind;
  /** Not handed to the upstream yet: the upstream cannot have answered it. */
  held: boolean;
  attachment: T | undefined;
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
 * The requests the client sent that have not been answered yet.
 *
 * A request can be tracked before it is handed to the upstream (`held`), so
 * that its id is taken while the gateway is still deciding about it. Until it
 * is released, nothing the upstream says can answer it.
 *
 * Ids are keyed together with their type, so the number `1` and the string
 * `"1"` are two different requests. The table is bounded both in the number
 * of entries and in the size of each id: a client that never gets answers, or
 * that uses enormous ids, cannot make it grow without limit.
 */
export class PendingRequests<T = never> {
  readonly #entries = new Map<RequestIdKey, Entry<T>>();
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

  /**
   * Records a request, unless one of the limits or a pending duplicate
   * forbids it. With `held`, the request is not expected at the upstream
   * until {@link PendingRequests.release} is called for it.
   */
  track(id: RequestId, kind: PendingKind, held = false): TrackOutcome {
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
    this.#entries.set(key, { id, kind, held, attachment: undefined });
    return "tracked";
  }

  /**
   * Marks a held request as handed to the upstream, with something to keep
   * for when it is answered. Returns whether the request is still tracked.
   */
  release(id: RequestId, attachment?: T): boolean {
    const entry = this.#entries.get(requestIdKey(id));
    if (entry === undefined) {
      return false;
    }
    entry.held = false;
    entry.attachment = attachment;
    return true;
  }

  /**
   * Removes and returns the request the upstream answered with this id.
   * `undefined` when none is waiting, and also when the request is held: the
   * upstream never saw it, so what it says is not an answer to it.
   */
  answer(id: RequestId): PendingRequest<T> | undefined {
    const entry = this.#entries.get(requestIdKey(id));
    return entry === undefined || entry.held ? undefined : this.settle(id);
  }

  /** Removes and returns the request with this id, held or not, or `undefined` when none is waiting. */
  settle(id: RequestId): PendingRequest<T> | undefined {
    const key = requestIdKey(id);
    const entry = this.#entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    this.#entries.delete(key);
    return { id: entry.id, kind: entry.kind, attachment: entry.attachment };
  }

  /** Empties the table and returns what it held, oldest first. */
  drain(): PendingRequest<T>[] {
    const entries = [...this.#entries.values()].map((entry) => ({
      id: entry.id,
      kind: entry.kind,
      attachment: entry.attachment,
    }));
    this.#entries.clear();
    return entries;
  }
}
