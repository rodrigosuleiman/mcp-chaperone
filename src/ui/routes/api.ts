import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import {
  APPROVAL_STATUSES,
  approverTokenHash,
  isApproverToken,
  MAX_DECISION_NOTE_LENGTH,
} from "../../approval/index.js";
import { approvalDecisionEvent } from "../../audit/index.js";
import { approvalColumns } from "../../cli/approvals.js";
import {
  AUDIT_DECISIONS,
  auditEventColumns,
  auditRecordColumns,
  MAX_APPROVAL_LIST_LIMIT,
} from "../../store/index.js";
import type { AuditEventInput, AuditEventRecord, AuditFilter } from "../../store/index.js";
import { PROBLEMS, sendProblem, signedIn } from "../context.js";
import type { SignedIn, UiContext } from "../context.js";
import {
  clearedSessionCookie,
  CSRF_HEADER,
  csrfMatches,
  sessionCookie,
  sessionIdOf,
  SIGN_IN_CSRF,
} from "../sessions.js";
import { APPROVAL_ID } from "../views/pages.js";

/** How many audit events are listed when the request names no limit. */
export const DEFAULT_UI_AUDIT_LIMIT = 100;
/** The most audit events one request lists. A larger `limit` is read as this. */
export const MAX_UI_AUDIT_LIMIT = 500;
/** The longest filter text taken, in UTF-16 code units. */
export const MAX_FILTER_LENGTH = 1_024;

const LOGIN_BODY = z.strictObject({ token: z.string() });
const DECISION_BODY = z.strictObject({
  note: z.string().max(MAX_DECISION_NOTE_LENGTH).nullish(),
});
const filterText = z.string().max(MAX_FILTER_LENGTH).optional();
const APPROVALS_QUERY = z.strictObject({
  status: z.enum(["", ...APPROVAL_STATUSES]).optional(),
});
const AUDIT_QUERY = z.strictObject({
  tool: filterText,
  actor: filterText,
  decision: z.enum(["", ...AUDIT_DECISIONS]).optional(),
  limit: z
    .string()
    .regex(/^[0-9]{1,15}$/)
    .optional(),
});

/** What the query of an audit listing asks for; `undefined` when it is not a query this interface takes. */
export function auditFilterOf(
  query: unknown,
): (AuditFilter & { readonly limit: number }) | undefined {
  const parsed = AUDIT_QUERY.safeParse(query);
  if (!parsed.success) {
    return undefined;
  }
  const { tool, actor, decision, limit } = parsed.data;
  const asked = limit === undefined ? DEFAULT_UI_AUDIT_LIMIT : Number(limit);
  if (asked < 1) {
    return undefined;
  }
  return {
    ...(tool === undefined || tool === "" ? {} : { tool }),
    ...(actor === undefined || actor === "" ? {} : { actor }),
    ...(decision === undefined || decision === "" ? {} : { decision }),
    limit: Math.min(asked, MAX_UI_AUDIT_LIMIT),
  };
}

/** The events that match, the most recent first. */
export async function listAuditNewestFirst(
  context: UiContext,
  filter: AuditFilter,
): Promise<AuditEventRecord[]> {
  return (await context.store.listAudit(filter)).reverse();
}

type Handler = (request: FastifyRequest, reply: FastifyReply, who: SignedIn) => Promise<unknown>;

/** The API of the interface: JSON in, JSON out. Everything but signing in needs a session. */
export function registerApiRoutes(app: FastifyInstance, context: UiContext): void {
  const withSession =
    (handler: Handler) =>
    async (request: FastifyRequest, reply: FastifyReply): Promise<unknown> => {
      const who = await signedIn(context, request);
      if (who === undefined) {
        return sendProblem(reply, PROBLEMS.unauthorized);
      }
      // Whatever is not a plain read must repeat the value tied to the session.
      if (
        request.method !== "GET" &&
        request.method !== "HEAD" &&
        !csrfMatches(who.session, request.headers[CSRF_HEADER])
      ) {
        return sendProblem(reply, PROBLEMS.csrf);
      }
      return handler(request, reply, who);
    };

  app.get("/healthz", async (_request, reply) => {
    try {
      await context.store.schemaVersion();
    } catch {
      return reply.code(503).send({ status: "unavailable" });
    }
    return reply.code(200).send({ status: "ok" });
  });

  app.post("/api/login", async (request, reply) => {
    if (request.headers[CSRF_HEADER] !== SIGN_IN_CSRF) {
      return sendProblem(reply, PROBLEMS.csrf);
    }
    // Every request that gets this far is an attempt, whatever it holds and however it ends.
    const attempt = context.logins.attempt(request.ip);
    if (!attempt.allowed) {
      return sendProblem(
        reply.header("retry-after", String(attempt.retryAfterSeconds)),
        PROBLEMS.tooManyAttempts,
      );
    }
    const body = LOGIN_BODY.safeParse(request.body);
    if (!body.success) {
      return sendProblem(reply, PROBLEMS.invalid);
    }
    const { token } = body.data;
    // Looked up by the hash alone: no token is ever compared with another as text, and a
    // malformed token, an unknown one and a disabled approver's are told the same.
    const approver = isApproverToken(token)
      ? await context.store.findApproverByTokenHash(approverTokenHash(token))
      : null;
    if (approver === null) {
      return sendProblem(reply, PROBLEMS.invalidToken);
    }
    const before = sessionIdOf(request.headers.cookie);
    if (before !== undefined) {
      context.sessions.end(before);
    }
    const session = context.sessions.begin(approver.name, approver.tokenHash);
    return reply
      .header("set-cookie", sessionCookie(session.id))
      .code(200)
      .send({ approver: approver.name, csrf: session.csrf });
  });

  app.post(
    "/api/logout",
    withSession(async (_request, reply, who) => {
      context.sessions.end(who.session.id);
      return reply.header("set-cookie", clearedSessionCookie()).code(200).send({});
    }),
  );

  app.get(
    "/api/approvals",
    withSession(async (request, reply) => {
      const query = APPROVALS_QUERY.safeParse(request.query);
      if (!query.success) {
        return sendProblem(reply, PROBLEMS.invalid);
      }
      const { status } = query.data;
      const now = context.now();
      const approvals = await context.store.listApprovals({
        ...(status === undefined || status === "" ? {} : { status }),
        at: now,
        limit: MAX_APPROVAL_LIST_LIMIT,
      });
      return reply.code(200).send({
        approvals: approvals.map((approval) => approvalColumns(approval, now)),
        // Whether there may be more approvals than the ones listed.
        cut: approvals.length >= MAX_APPROVAL_LIST_LIMIT,
      });
    }),
  );

  app.get<{ Params: { id: string } }>(
    "/api/approvals/:id",
    withSession(async (request, reply) => {
      const { id } = request.params as { id: string };
      const approval = APPROVAL_ID.test(id) ? await context.store.getApproval(id) : null;
      return approval === null
        ? sendProblem(reply, PROBLEMS.notFound)
        : reply.code(200).send({ approval: approvalColumns(approval, context.now()) });
    }),
  );

  for (const action of ["approve", "deny"] as const) {
    app.post<{ Params: { id: string } }>(
      `/api/approvals/:id/${action}`,
      withSession(async (request, reply, who) => {
        const { id } = request.params as { id: string };
        if (!APPROVAL_ID.test(id)) {
          return sendProblem(reply, PROBLEMS.notFound);
        }
        const body = DECISION_BODY.safeParse(request.body ?? {});
        if (!body.success) {
          return sendProblem(reply, PROBLEMS.invalid);
        }
        const note = body.data.note ?? null;
        const approver = who.approver.name;
        const result = await context.store.decideApproval(
          id,
          action === "approve"
            ? {
                action,
                approver,
                note,
                grantTtlSeconds: context.grantTtlSeconds,
                forbidSelfApproval: context.forbidSelfApproval,
              }
            : { action, approver, note },
          context.now(),
        );
        if (!result.ok) {
          switch (result.reason) {
            case "not_found":
              return sendProblem(reply, PROBLEMS.notFound);
            case "approver_not_allowed":
              return sendProblem(reply, PROBLEMS.approverNotAllowed);
            case "self_approval":
              return sendProblem(reply, PROBLEMS.selfApproval);
            case "conflict":
              return sendProblem(reply, PROBLEMS.conflict, { status: result.status });
          }
        }
        const approval = approvalColumns(result.approval, context.now());
        let event: AuditEventInput | undefined;
        try {
          event = approvalDecisionEvent({
            id: context.newAuditId(),
            ts: context.now(),
            approval: result.approval,
            source: "ui",
            osUser: context.osUser,
          });
          await context.store.appendAudit(event);
        } catch {
          // The decision is in the approval and cannot be taken back: what is missing from
          // the trail is logged in full, and the approver is told.
          context.log.error(
            { approval: id, event: event === undefined ? null : auditEventColumns(event) },
            "a decision was recorded and its audit event could not be written",
          );
          return sendProblem(reply, PROBLEMS.notAudited, { approval });
        }
        return reply.code(200).send({ approval });
      }),
    );
  }

  app.get(
    "/api/audit",
    withSession(async (request, reply) => {
      const filter = auditFilterOf(request.query);
      if (filter === undefined) {
        return sendProblem(reply, PROBLEMS.invalid);
      }
      const events = await listAuditNewestFirst(context, filter);
      return reply.code(200).send({ events: events.map(auditRecordColumns) });
    }),
  );
}
