import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import { MAX_APPROVAL_LIST_LIMIT } from "../../store/index.js";
import type { Approval } from "../../store/index.js";
import { APP_JS, STYLE_CSS } from "../assets.js";
import { PROBLEMS, sendPlainProblem, signedIn } from "../context.js";
import type { SignedIn, UiContext } from "../context.js";
import {
  APPROVAL_ID,
  auditPage,
  detailPage,
  historyPage,
  loginPage,
  pendingPage,
} from "../views/pages.js";
import { auditFilterOf, listAuditNewestFirst } from "./api.js";

/** How many decisions the history page shows. */
export const HISTORY_LENGTH = 200;

const HTML = "text/html; charset=utf-8";

type Handler = (request: FastifyRequest, reply: FastifyReply, who: SignedIn) => Promise<unknown>;

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** The most recent decision first; an approval whose decision time cannot be read goes last. */
function byDecisionTime(a: Approval, b: Approval): number {
  const time = (approval: Approval): number => {
    const value = approval.decidedAt?.getTime() ?? Number.NaN;
    return Number.isNaN(value) ? Number.NEGATIVE_INFINITY : value;
  };
  return time(b) - time(a);
}

/** The pages of the interface. Every page but the sign-in form sends whoever is not signed in to it. */
export function registerPageRoutes(app: FastifyInstance, context: UiContext): void {
  const withSession =
    (handler: Handler) =>
    async (request: FastifyRequest, reply: FastifyReply): Promise<unknown> => {
      const who = await signedIn(context, request);
      return who === undefined ? reply.redirect("/login", 302) : handler(request, reply, who);
    };

  app.get("/static/style.css", (_request, reply) =>
    reply.type("text/css; charset=utf-8").send(STYLE_CSS),
  );
  app.get("/static/app.js", (_request, reply) =>
    reply.type("text/javascript; charset=utf-8").send(APP_JS),
  );

  app.get("/login", (_request, reply) => reply.type(HTML).send(loginPage()));

  app.get(
    "/",
    withSession(async (_request, reply, who) => {
      const now = context.now();
      // The store lists the most recently created first; the page wants the oldest first.
      const approvals = (
        await context.store.listApprovals({
          status: "pending",
          at: now,
          limit: MAX_APPROVAL_LIST_LIMIT,
        })
      ).reverse();
      return reply.type(HTML).send(
        pendingPage({
          approver: who.approver.name,
          csrf: who.session.csrf,
          approvals,
          now,
          limit: MAX_APPROVAL_LIST_LIMIT,
        }),
      );
    }),
  );

  app.get<{ Params: { id: string } }>(
    "/approvals/:id",
    withSession(async (request, reply, who) => {
      const { id } = request.params as { id: string };
      const approval = APPROVAL_ID.test(id) ? await context.store.getApproval(id) : null;
      return approval === null
        ? sendPlainProblem(reply, PROBLEMS.notFound)
        : reply.type(HTML).send(
            detailPage({
              approver: who.approver.name,
              csrf: who.session.csrf,
              approval,
              now: context.now(),
            }),
          );
    }),
  );

  app.get(
    "/history",
    withSession(async (_request, reply, who) => {
      const now = context.now();
      const approvals = (
        await context.store.listApprovals({ at: now, limit: MAX_APPROVAL_LIST_LIMIT })
      )
        .filter((approval) => approval.decidedBy !== null)
        .sort(byDecisionTime)
        .slice(0, HISTORY_LENGTH);
      return reply
        .type(HTML)
        .send(historyPage({ approver: who.approver.name, csrf: who.session.csrf, approvals, now }));
    }),
  );

  app.get(
    "/audit",
    withSession(async (request, reply, who) => {
      const filter = auditFilterOf(request.query);
      if (filter === undefined) {
        return sendPlainProblem(reply, PROBLEMS.invalid);
      }
      const events = await listAuditNewestFirst(context, filter);
      return reply.type(HTML).send(
        auditPage({
          approver: who.approver.name,
          csrf: who.session.csrf,
          events,
          filter: {
            tool: text(filter.tool),
            actor: text(filter.actor),
            decision: text(filter.decision),
          },
          limit: filter.limit,
        }),
      );
    }),
  );
}
