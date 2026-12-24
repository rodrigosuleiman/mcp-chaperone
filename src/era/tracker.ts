import type { JsonObject } from "../jsonrpc/index.js";
import {
  readInitializeClientInfo,
  readNegotiatedVersion,
  readRequestMetadata,
} from "./metadata.js";
import type { ClientInfo } from "./metadata.js";

/** Method of the request that opens a legacy connection. */
export const INITIALIZE_METHOD = "initialize";

/**
 * A family of protocol revisions. `legacy` connections open with an
 * `initialize` handshake (revisions up to `2025-11-25`); `modern` requests
 * carry their protocol revision in their own metadata instead (`2026-07-28`
 * onwards).
 */
export type Era = "legacy" | "modern";

/** What is known about a connection: the latest evidence of which era its client speaks. */
export interface ConnectionEra {
  /** `unknown` until the client has sent an `initialize` or a request with a protocol revision. */
  readonly era: Era | "unknown";
  /**
   * Legacy: the revision the upstream chose in its answer to `initialize`,
   * once it has answered. Modern: the revision named by the latest modern request.
   */
  readonly protocolVersion: string | undefined;
  /** Legacy: from the `initialize` request. Modern: from the latest modern request. */
  readonly clientInfo: ClientInfo | undefined;
}

/** How the gateway treats one request: the era decides the shape of what it answers itself. */
export interface RequestContext {
  readonly era: Era;
  /**
   * The request gave no protocol revision and the connection had no
   * handshake, so `legacy` is an assumption rather than something the client said.
   */
  readonly assumed: boolean;
  readonly protocolVersion: string | undefined;
  readonly clientInfo: ClientInfo | undefined;
  /** Trace id from the request's `traceparent`, when it has a well-formed one. */
  readonly traceId: string | undefined;
}

/**
 * Follows which protocol era a client speaks, without taking part in the
 * handshake: it only looks at messages on their way through.
 *
 * - An `initialize` request makes the connection legacy. The client's
 *   description comes from that request and the protocol revision from the
 *   upstream's answer to it.
 * - A request whose metadata names a protocol revision is modern, whatever
 *   came before on the connection; revision and client description are that
 *   request's own.
 * - Any other request is legacy. Without a handshake that is an assumption,
 *   and the context says so.
 *
 * The era of each request is decided on its own, so legacy and modern
 * requests can alternate on one connection. The state is a handful of strings
 * of bounded length, however many messages are observed. No method throws,
 * whatever the messages contain.
 */
export class EraTracker {
  #latest: Era | "unknown" = "unknown";
  #handshake = false;
  #legacyClientInfo: ClientInfo | undefined;
  #legacyVersion: string | undefined;
  #modernClientInfo: ClientInfo | undefined;
  #modernVersion: string | undefined;

  /** What is known about the connection so far. */
  get connection(): ConnectionEra {
    switch (this.#latest) {
      case "unknown":
        return { era: "unknown", protocolVersion: undefined, clientInfo: undefined };
      case "legacy":
        return {
          era: "legacy",
          protocolVersion: this.#legacyVersion,
          clientInfo: this.#legacyClientInfo,
        };
      case "modern":
        return {
          era: "modern",
          protocolVersion: this.#modernVersion,
          clientInfo: this.#modernClientInfo,
        };
    }
  }

  /**
   * Takes note of a request from the client and returns how to treat it.
   * Call it for requests that are going to be forwarded or answered, with
   * the method and the parsed message.
   */
  observeRequest(method: string, message: JsonObject): RequestContext {
    const metadata = readRequestMetadata(message);
    if (method === INITIALIZE_METHOD) {
      // A new handshake replaces what the previous one established.
      this.#latest = "legacy";
      this.#handshake = true;
      this.#legacyClientInfo = readInitializeClientInfo(message);
      this.#legacyVersion = undefined;
      return this.#legacyContext(metadata.traceId);
    }
    if (metadata.protocolVersion !== undefined) {
      this.#latest = "modern";
      this.#modernVersion = metadata.protocolVersion;
      this.#modernClientInfo = metadata.clientInfo;
      return {
        era: "modern",
        assumed: false,
        protocolVersion: metadata.protocolVersion,
        clientInfo: metadata.clientInfo,
        traceId: metadata.traceId,
      };
    }
    return this.#legacyContext(metadata.traceId);
  }

  /**
   * Takes note of the upstream's response to the latest `initialize`
   * request. Only a result that names a protocol revision changes anything.
   */
  observeInitializeResponse(response: JsonObject): void {
    const version = readNegotiatedVersion(response);
    if (this.#handshake && version !== undefined) {
      this.#legacyVersion = version;
    }
  }

  #legacyContext(traceId: string | undefined): RequestContext {
    return {
      era: "legacy",
      assumed: !this.#handshake,
      protocolVersion: this.#legacyVersion,
      clientInfo: this.#legacyClientInfo,
      traceId,
    };
  }
}
