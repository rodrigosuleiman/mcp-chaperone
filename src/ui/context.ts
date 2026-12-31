import type { FastifyReply, FastifyRequest } from "fastify";

import type { Logger } from "../logging/index.js";
import type { Approver, Store } from "../store/index.js";
import type { LoginLimiter } from "./login-limit.js";
import type { Session, Sessions } from "./sessions.js";
import { sessionIdOf } from "./sessions.js";

/** What every route of the interface works with. */
export interface UiContext {
  readonly store: Store;
  readonly sessions: Sessions;
  /** Counts the attempts to sign in of each address. */
  readonly logins: LoginLimiter;
  /** The time, read once per request. */
  readonly now: () => Date;
  /** How long a call may be forwarded after it is approved: `approval.grant_ttl_seconds`. */
  readonly grantTtlSeconds: number;
  /** Whether an approver named like the actor may not approve: `approval.forbid_self_approval`. */
  readonly forbidSelfApproval: boolean;
  /** A new id for an audit event: a UUID in lower case. */
  readonly newAuditId: () => string;
  /** The operating system user the server runs as, when it is known. */
  readonly osUser: string | undefined;
  readonly log: Pick<Logger, "info" | "warn" | "error">;
}

/** Who a request comes from: a session, and the approver it belongs to as the store knows it now. */
export interface SignedIn {
  readonly session: Session;
  readonly approver: Approver;
}

/**
 * Who the request comes from, or `undefined` for nobody: no cookie, a
 * session that does not exist or is over, or one whose approver has been
 * disabled since. Such a session is ended here.
 */
export async function signedIn(
  context: UiContext,
  request: FastifyRequest,
): Promise<SignedIn | undefined> {
  const session = context.sessions.find(sessionIdOf(request.headers.cookie));
  if (session === undefined) {
    return undefined;
  }
  const approver = await context.store.findApproverByTokenHash(session.tokenHash);
  if (approver === null) {
    context.sessions.end(session.id);
    return undefined;
  }
  return { session, approver };
}

/** A fixed answer of the API: a code for programs and words for people. Nothing of the request is in it. */
export interface ApiProblem {
  readonly status: number;
  readonly error: string;
  readonly message: string;
}

export const PROBLEMS = {
  unauthorized: {
    status: 401,
    error: "unauthorized",
    message: "You are not signed in, or your session is over. Sign in again.",
  },
  invalidToken: {
    status: 401,
    error: "invalid_token",
    message: "This is not the token of an approver who may sign in.",
  },
  csrf: {
    status: 403,
    error: "csrf_check_failed",
    message:
      "The request does not carry the X-Chaperone-CSRF header this session expects. " +
      "Reload the page and try again. Nothing was changed.",
  },
  foreignOrigin: {
    status: 403,
    error: "foreign_origin",
    message: "The request was made by a page of another site. Nothing was changed.",
  },
  approverNotAllowed: {
    status: 403,
    error: "approver_not_allowed",
    message:
      "The rule that holds this call back names who may decide it, and you are not among " +
      "them. Nothing was changed.",
  },
  selfApproval: {
    status: 403,
    error: "self_approval",
    message:
      "This call was made on behalf of an actor with your name, and an approver may not " +
      "approve its own calls. You may deny it. Nothing was changed.",
  },
  notFound: { status: 404, error: "not_found", message: "There is nothing here." },
  methodNotAllowed: {
    status: 405,
    error: "method_not_allowed",
    message: "This address does not take this method.",
  },
  conflict: {
    status: 409,
    error: "conflict",
    message: "This approval can no longer be decided. Nothing was changed.",
  },
  tooLarge: { status: 413, error: "too_large", message: "The request is too large." },
  unsupportedMediaType: {
    status: 415,
    error: "unsupported_media_type",
    message: "The request body must be JSON.",
  },
  unknownHost: {
    status: 421,
    error: "unknown_host",
    message:
      "The request names a host this server does not answer to. Open the interface by its " +
      "IP address, as localhost, or under the name of approval.notify.ui_base_url.",
  },
  tooManyAttempts: {
    status: 429,
    error: "too_many_attempts",
    message: "Too many attempts to sign in from this address. Wait a minute and try again.",
  },
  invalid: {
    status: 422,
    error: "invalid_request",
    message: "The request is not one this address takes. Nothing was changed.",
  },
  badRequest: { status: 400, error: "bad_request", message: "The request cannot be read." },
  notAudited: {
    status: 500,
    error: "decision_not_audited",
    message:
      "The decision was recorded in the approval, and the audit event that says who made it " +
      "could NOT be written. The decision stands. The server's log holds the missing event.",
  },
  internal: {
    status: 500,
    error: "internal_error",
    message: "Something went wrong on the server. It was logged.",
  },
} as const satisfies Readonly<Record<string, ApiProblem>>;

/** Answers with a problem as JSON, and with whatever else is known about it. */
export function sendProblem(
  reply: FastifyReply,
  problem: ApiProblem,
  extra: Readonly<Record<string, unknown>> = {},
): FastifyReply {
  return reply
    .code(problem.status)
    .type("application/json; charset=utf-8")
    .send({ error: problem.error, message: problem.message, ...extra });
}

/** Answers with a problem as one line of plain text: what a browser gets for a page that is not there. */
export function sendPlainProblem(reply: FastifyReply, problem: ApiProblem): FastifyReply {
  return reply.code(problem.status).type("text/plain; charset=utf-8").send(`${problem.message}\n`);
}
