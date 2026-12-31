import { randomUUID } from "node:crypto";

import Fastify from "fastify";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import type { Logger } from "../logging/index.js";
import { StoreError } from "../store/index.js";
import type { Store } from "../store/index.js";
import { PROBLEMS, sendPlainProblem, sendProblem } from "./context.js";
import { createLoginLimiter } from "./login-limit.js";
import { isKnownHost, isOwnOrigin, knownAddresses } from "./origin.js";
import type { ApiProblem, UiContext } from "./context.js";
import { registerApiRoutes } from "./routes/api.js";
import { registerPageRoutes } from "./routes/pages.js";
import { createSessions } from "./sessions.js";
import type { Sessions } from "./sessions.js";

/** The largest request body the server reads, in bytes. */
export const MAX_BODY_BYTES = 16_384;

/**
 * What every answer carries, whatever it is. A page may load its script and
 * its style sheet from this server only, runs nothing written in the page
 * itself, cannot be shown inside another page, and cannot send a form
 * anywhere else; the browser does not guess content types, tells no other
 * site where a link came from, and keeps no copy of an answer.
 */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "content-security-policy":
    "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
});

/** How often approvals that ran out are recorded as expired, in milliseconds. */
export const EXPIRY_SWEEP_INTERVAL_MS = 30_000;

export interface UiServerOptions {
  readonly store: Store;
  /** `approval.grant_ttl_seconds` of the configuration. */
  readonly grantTtlSeconds: number;
  /** `approval.forbid_self_approval` of the configuration. */
  readonly forbidSelfApproval: boolean;
  readonly log: Pick<Logger, "info" | "warn" | "error">;
  /** The operating system user the server runs as, when it is known. */
  readonly osUser?: string | undefined;
  /** Milliseconds since the epoch. Default: the system clock. */
  readonly now?: (() => number) | undefined;
  /** Source of the random bytes of session ids. Default: the system's. */
  readonly random?: ((size: number) => Uint8Array) | undefined;
  /** Replaces the random id of the audit event a decision writes. For tests. */
  readonly newAuditId?: (() => string) | undefined;
  /** How many sessions are kept at once. */
  readonly maxSessions?: number | undefined;
  /** How many addresses the limit on attempts to sign in remembers at once. */
  readonly maxLoginClients?: number | undefined;
  /**
   * The address approvers are told to open (`approval.notify.ui_base_url`).
   * Its host name is one the server answers to, and its origin one its pages
   * may be loaded from. Without it the server answers to IP addresses and to
   * `localhost` only.
   */
  readonly baseUrl?: string | undefined;
}

export interface UiServer {
  /** The HTTP server, not listening yet. */
  readonly app: FastifyInstance;
  readonly sessions: Sessions;
  /**
   * Records as expired every approval whose time ran out. Resolves with how
   * many, and with `undefined` when the store could not do it: that is
   * logged, and the next sweep tries again. Never rejects.
   */
  sweep(): Promise<number | undefined>;
}

/** The address of a request without its query. */
function pathOf(request: FastifyRequest): string {
  const end = request.url.indexOf("?");
  return end === -1 ? request.url : request.url.slice(0, end);
}

/** JSON for the API and for programs that ask it; one line of text for a browser. */
function answer(request: FastifyRequest, reply: FastifyReply, problem: ApiProblem): FastifyReply {
  const path = pathOf(request);
  return path.startsWith("/api/") || path === "/healthz"
    ? sendProblem(reply, problem)
    : sendPlainProblem(reply, problem);
}

/** Stack frames only: the first line of a stack holds the message, which may quote input. */
function framesOf(error: unknown): string[] {
  const stack = error instanceof Error ? error.stack : undefined;
  return (stack ?? "")
    .split("\n")
    .filter((line) => /^\s+at /.test(line))
    .map((line) => line.trim());
}

const UNREADABLE_BODY_CODES: readonly string[] = [
  "FST_ERR_CTP_INVALID_JSON_BODY",
  "FST_ERR_CTP_EMPTY_JSON_BODY",
];

/** The fixed answer to an error a request ran into; `undefined` for one that is the server's own. */
function problemOf(error: unknown): ApiProblem | undefined {
  if (error instanceof StoreError) {
    return error.problem === "invalid_input" ? PROBLEMS.invalid : undefined;
  }
  if (typeof error !== "object" || error === null) {
    return undefined;
  }
  const { code, statusCode } = error as { code?: unknown; statusCode?: unknown };
  if (typeof code === "string" && UNREADABLE_BODY_CODES.includes(code)) {
    return PROBLEMS.invalid;
  }
  if (statusCode === 413) {
    return PROBLEMS.tooLarge;
  }
  if (statusCode === 415) {
    return PROBLEMS.unsupportedMediaType;
  }
  return typeof statusCode === "number" && statusCode >= 400 && statusCode < 500
    ? PROBLEMS.badRequest
    : undefined;
}

/**
 * The web interface approvers decide on: pages rendered on the server and a
 * JSON API, in front of the same store the gateways use. It is a process of
 * its own and the only one that listens on a port; a gateway that waits for
 * a decision learns of it through the database.
 *
 * Every answer the server makes up is fixed text: no error repeats the
 * address, a header or the body of the request, and none carries a stack.
 */
export function createUiServer(options: UiServerOptions): UiServer {
  const clock = options.now ?? Date.now;
  const sessions = createSessions({
    now: clock,
    random: options.random,
    maxSessions: options.maxSessions,
  });
  const known = knownAddresses(options.baseUrl);
  const context: UiContext = {
    store: options.store,
    sessions,
    logins: createLoginLimiter({ now: clock, maxClients: options.maxLoginClients }),
    now: () => new Date(clock()),
    grantTtlSeconds: options.grantTtlSeconds,
    forbidSelfApproval: options.forbidSelfApproval,
    newAuditId: options.newAuditId ?? randomUUID,
    osUser: options.osUser,
    log: options.log,
  };

  const app = Fastify({
    logger: false,
    bodyLimit: MAX_BODY_BYTES,
    // An address that cannot be decoded is answered here: the default answer repeats it.
    frameworkErrors: (_error, request, reply) => {
      void answer(request, reply.headers(SECURITY_HEADERS), PROBLEMS.badRequest);
    },
  });

  // Before anything else is looked at: the headers every answer carries, then who the
  // request thinks it is talking to, then which site's page made it.
  app.addHook("onRequest", (request, reply, done) => {
    void reply.headers(SECURITY_HEADERS);
    if (!isKnownHost(request.headers.host, known)) {
      void answer(request, reply, PROBLEMS.unknownHost);
      return;
    }
    if (
      request.method !== "GET" &&
      request.method !== "HEAD" &&
      !isOwnOrigin(request.headers.origin, request.headers.host, known)
    ) {
      void answer(request, reply, PROBLEMS.foreignOrigin);
      return;
    }
    done();
  });

  // Every address the server knows, as a pattern: `:name` stands for one segment.
  const routes = new Map<RegExp, Set<string>>();
  const patterns = new Map<string, RegExp>();
  app.addHook("onRoute", (route) => {
    const source = route.url
      .split("/")
      .map((segment) =>
        segment.startsWith(":") ? "[^/]+" : segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
      )
      .join("/");
    const pattern = patterns.get(source) ?? new RegExp(`^${source}$`);
    patterns.set(source, pattern);
    const methods = routes.get(pattern) ?? new Set<string>();
    routes.set(pattern, methods);
    for (const method of [route.method].flat()) {
      methods.add(method);
    }
  });

  registerApiRoutes(app, context);
  registerPageRoutes(app, context);

  app.setNotFoundHandler((request, reply) => {
    const path = pathOf(request);
    for (const [pattern, methods] of routes) {
      if (pattern.test(path)) {
        void reply.header("allow", [...methods].sort().join(", "));
        return answer(request, reply, PROBLEMS.methodNotAllowed);
      }
    }
    return answer(request, reply, PROBLEMS.notFound);
  });

  app.setErrorHandler((error, request, reply) => {
    const problem = problemOf(error);
    if (problem !== undefined) {
      return answer(request, reply, problem);
    }
    options.log.error(
      {
        error: error instanceof Error ? error.name : typeof error,
        ...(error instanceof StoreError ? { problem: error.problem } : {}),
        stack: framesOf(error),
      },
      "a request failed",
    );
    return answer(request, reply, PROBLEMS.internal);
  });

  return {
    app,
    sessions,
    sweep: async () => {
      try {
        const expired = await options.store.expireDue(new Date(clock()));
        if (expired > 0) {
          options.log.info({ expired }, "approvals that ran out were recorded as expired");
        }
        return expired;
      } catch (error) {
        options.log.warn(
          { problem: error instanceof StoreError ? error.problem : "unknown" },
          "approvals that ran out could not be recorded as expired",
        );
        return undefined;
      }
    },
  };
}
