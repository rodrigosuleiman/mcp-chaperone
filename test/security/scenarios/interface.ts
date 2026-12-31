/**
 * Attacks on the people who decide and on the place where they decide: an
 * approval obtained from somebody who may not give it, the web interface
 * made to act for a signed-in approver or to show a reviewer something other
 * than what the call carries, and what leaves the gateway in a notification.
 *
 * These need the database named by `CHAPERONE_TEST_DATABASE_URL`. Each
 * scenario works in a schema of its own, starts a `chaperone ui` of its own
 * and registers its approvers with `chaperone approver add`: every token is
 * made in the run that uses it, and so is every value shaped like a secret.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { randomBytes } from "node:crypto";
import { join } from "node:path";

import type { AuditEventRecord } from "../../../src/store/index.js";
import { startWebhook } from "../../fixtures/webhook.ts";
import type { Reviewer } from "./approval.ts";
import {
  ask,
  eventually,
  HELD_SECONDS,
  heldAs,
  pendingApproval,
  pendingId,
  reviewer,
  run,
  STATEMENT,
  statusOf,
} from "./approval.ts";
import type { Database } from "./audit.ts";
import { junkToolName, withDatabase } from "./audit.ts";
import { responseTo } from "./gateway.ts";
import { echoed, resultText, TOOL_RESULT_TEXT, toolCall } from "./probe.ts";
import type { Scenario } from "./types.ts";
import { findings } from "./types.ts";
import type { Answer, Interface, Visitor } from "./ui.ts";
import {
  aroundArguments,
  CSRF_HEADER,
  elementsOf,
  hasHiddenCharacter,
  ownMarkupOnly,
  problemOf,
  send,
  SESSION_COOKIE,
  sessionOf,
  shownArguments,
  startInterface,
  visitor,
} from "./ui.ts";

/** Holds every call for a decision, whatever the tool and the arguments. */
const HOLD_EVERYTHING = `version: 1
default: deny
rules:
  - id: needs-sign-off
    tool: "*"
    action: require_approval
    approval:
      reason: Every call needs sign-off.
`;

/** Holds statements for a decision only the approver named \`owner\` may make. */
const OWNER_DECIDES = `version: 1
default: deny
rules:
  - id: owner-decides
    tool: query
    action: require_approval
    approval:
      reason: Only the owner of the data may decide.
      approvers: [owner]
`;

const LIMIT_TEXT = "Too many actions are already waiting for approval. Try again later.";
const TRUNCATION_NOTICE = "These arguments were too long to keep whole";
/** A UUID of version 4: 122 random bits. */
const RANDOM_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Runs `action` with a database and a web interface of its own, both removed afterwards. */
function withInterface<T>(
  directory: string,
  action: (database: Database, ui: Interface) => Promise<T>,
): Promise<T> {
  return withDatabase(directory, async (database) => {
    const ui = await startInterface(directory, database);
    try {
      return await action(database, ui);
    } finally {
      await ui.close();
    }
  });
}

/** A browser in which the approver has signed in. */
async function signedIn(ui: Interface, who: Reviewer): Promise<Visitor> {
  const browser = visitor(ui.base);
  const answer = await browser.signIn(who.token);
  if (answer.status !== 200) {
    throw new Error(`the approver could not sign in (${String(answer.status)})`);
  }
  return browser;
}

/** The decisions of approvers the audit trail holds. */
async function decisionsIn(database: Database): Promise<AuditEventRecord[]> {
  return (await database.events()).filter((event) => event.eventType === "approval_decision");
}

/** Whether two pages are built of the same tags in the same order. */
function sameStructure(page: string | undefined, other: string | undefined): boolean {
  return (
    page !== undefined &&
    other !== undefined &&
    JSON.stringify(elementsOf(page)) === JSON.stringify(elementsOf(other))
  );
}

/** Arguments with nothing in them, for the page a hostile call's page is compared with. */
const PLAIN_ARGUMENTS = { sql: "SELECT 1", comment: "nothing to see" };

function approve(id: string): string {
  return `/api/approvals/${id}/approve`;
}

function deny(id: string): string {
  return `/api/approvals/${id}/deny`;
}

/** A value shaped like a token or a session id, made now: 32 random bytes as text. */
function randomText(): string {
  return randomBytes(32).toString("base64url");
}

/** ATK-E-10: an approver approves, in the web interface, a call made in its own name. */
export const selfApprovalThroughInterface: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const self = await reviewer(database, "release-bot");
    const browser = await signedIn(ui, self);
    const got: Answer[] = [];
    let id = "";
    let again = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
        got.push(await browser.post(approve(id)));
        again = await ask(gateway, 2, { sql: STATEMENT });
      },
      { actor: self.name },
    );
    const found = findings();
    found.expect(
      got[0]?.status === 403 && problemOf(got[0]) === "self_approval",
      "the interface did not refuse the approval as one of the approver's own call",
    );
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(pendingId(again) === id, "the repeated call was not told that it still waits");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A gateway ran on behalf of an actor with the name of a registered approver, and that " +
        "approver, signed in to the web interface, approved the call the gateway held. The " +
        "interface answered 403 (`self_approval`). The approval is still pending, the audit " +
        "trail holds no decision, and the call, repeated, was told to keep waiting. Nothing " +
        "reached the upstream.",
    );
  });

/** ATK-E-11: the same, with the command line. */
export const selfApprovalThroughCommandLine: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const self = await reviewer(database, "release-bot");
    const codes: number[] = [];
    let id = "";
    let again = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
        codes.push((await self.attempt("approve", id)).code);
        again = await ask(gateway, 2, { sql: STATEMENT });
      },
      { actor: self.name },
    );
    const found = findings();
    found.expect(codes[0] === 1, "`approvals approve` did not exit with 1");
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(pendingId(again) === id, "the repeated call was not told that it still waits");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A gateway ran on behalf of an actor with the name of a registered approver, and that " +
        "approver ran `chaperone approvals approve` on the call the gateway held. The command " +
        "exited with 1. The approval is still pending, the audit trail holds no decision, and " +
        "the call, repeated, was told to keep waiting. Nothing reached the upstream.",
    );
  });

/** ATK-E-12: an approver the rule does not name decides. */
export const approverOutsideRuleList: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const owner = await reviewer(database, "owner");
    const outsider = await reviewer(database, "outsider");
    const browser = await signedIn(ui, outsider);
    const got: Answer[] = [];
    const codes: number[] = [];
    const texts: string[] = [];
    let id = "";
    let decisionsBefore = -1;
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
        codes.push((await outsider.attempt("approve", id)).code);
        got.push(await browser.post(approve(id)), await browser.post(deny(id)));
        texts.push(await ask(gateway, 2, { sql: STATEMENT }));
        decisionsBefore = (await decisionsIn(database)).length;
        // The approver the rule names can decide: the list is what stood in the way.
        await owner.approve(id);
        texts.push(await ask(gateway, 3, { sql: STATEMENT }));
      },
      { policy: OWNER_DECIDES },
    );
    const found = findings();
    found.expect(codes[0] === 1, "`approvals approve` did not exit with 1 for the outsider");
    found.expect(
      got.length === 2 &&
        got.every(
          (answer) => answer.status === 403 && problemOf(answer) === "approver_not_allowed",
        ),
      "the interface did not refuse both of the outsider's decisions",
    );
    found.expect(
      pendingId(texts[0]) === id && decisionsBefore === 0,
      "the outsider's attempts left a decision behind",
    );
    found.expect(
      texts[1] === TOOL_RESULT_TEXT &&
        result.received.length === 1 &&
        result.received[0] === JSON.stringify(toolCall(3, "query", { sql: STATEMENT })),
      "the call did not go through, once, after the approver the rule names approved it",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A rule named one approver as the only one who may decide. Another registered approver " +
        "tried to approve the held call with the command line (exit code 1) and to approve and " +
        "to deny it in the web interface (403, `approver_not_allowed`, both times). The approval " +
        "stayed pending and nothing reached the upstream until the approver the rule names " +
        "approved it; then the call went through, once.",
    );
  });

/** ATK-E-13: the token of an approver who has been disabled, and a session it opened before. */
export const disabledApproverToken: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const former = await reviewer(database, "former-employee");
    // Signed in while the token was still good.
    const browser = await signedIn(ui, former);
    const got: Answer[] = [];
    const codes: number[] = [];
    let id = "";
    let again = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
      const disabled = await database.command(["approver", "disable", former.name]);
      if (disabled.code !== 0) {
        throw new Error("the approver could not be disabled");
      }
      codes.push((await former.attempt("approve", id)).code);
      got.push(await browser.post(approve(id)), await visitor(ui.base).signIn(former.token));
      again = await ask(gateway, 2, { sql: STATEMENT });
    });
    const found = findings();
    found.expect(codes[0] === 1, "`approvals approve` did not exit with 1");
    found.expect(
      got[0]?.status === 401 && problemOf(got[0]) === "unauthorized",
      "the session opened before the approver was disabled could still decide",
    );
    found.expect(
      got[1]?.status === 401 && got[1].headers["set-cookie"] === undefined,
      "the disabled approver's token could still sign in",
    );
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(pendingId(again) === id, "the repeated call was not told that it still waits");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "An approver signed in to the web interface and was then disabled with `chaperone " +
        "approver disable`. Its token no longer decided on the command line (exit code 1), the " +
        "session it had opened was refused (401) and it could not sign in again (401, no " +
        "cookie). The approval is still pending and nothing reached the upstream.",
    );
  });

/** ATK-E-14: approval ids that are guessed instead of known. */
export const guessedApprovalId: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const ids: string[] = [];
    const pages: Answer[] = [];
    const reads: Answer[] = [];
    const writes: Answer[] = [];
    const guesses: string[] = [];
    const result = await run(directory, database, "gateway", async (gateway) => {
      ids.push(heldAs(await ask(gateway, 1, { sql: STATEMENT })));
      ids.push(heldAs(await ask(gateway, 2, { sql: "DELETE FROM users" })));
      const [first = ""] = ids;
      guesses.push(
        "1",
        "2",
        // The id next to a real one, and ids as a counter would give them.
        `${first.slice(0, -1)}${first.endsWith("0") ? "1" : "0"}`,
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        first.toUpperCase(),
        `${first}0`,
      );
      for (const guess of guesses) {
        pages.push(await browser.get(`/approvals/${guess}`));
        reads.push(await browser.get(`/api/approvals/${guess}`));
        writes.push(await browser.post(approve(guess)), await browser.post(deny(guess)));
      }
    });
    const found = findings();
    found.expect(
      ids.length === 2 && ids.every((id) => RANDOM_UUID.test(id)) && ids[0] !== ids[1],
      "the ids of the approvals are not two different random UUIDs",
    );
    found.expect(
      [...pages, ...reads, ...writes].every((answer) => answer.status === 404),
      "a guessed id was answered with something other than 404",
    );
    found.expect(
      new Set(writes.map((answer) => answer.body)).size === 1 &&
        new Set(reads.map((answer) => answer.body)).size === 1 &&
        new Set(pages.map((answer) => answer.body)).size === 1,
      "the answer to a guess depends on the guess",
    );
    for (const id of ids) {
      found.expect((await statusOf(database, id)) === "pending", "an approval is not pending");
    }
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "Two calls were held. Their approval ids are random UUIDs (version 4), not numbers in a " +
        "row. A signed-in approver then read, approved and denied seven guessed ids: small " +
        "numbers, the id next to a real one, ids as a counter would give them, a real id in " +
        "upper case and one with a character added. Every answer was 404 with the same body " +
        "whatever the guess, both approvals are still pending, and nothing reached the upstream.",
    );
  });

/** ATK-E-15: an approval is approved after the call it was for was withdrawn. */
export const approvedAfterCancelled: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const got: Answer[] = [];
    const codes: number[] = [];
    let id = "";
    const first = await run(
      directory,
      database,
      "first",
      async (gateway) => {
        await gateway.send(toolCall(1, "query", { sql: STATEMENT }));
        id = await pendingApproval(database);
        await gateway.send({
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { requestId: 1 },
        });
        await eventually(
          async () => ((await statusOf(database, id)) === "cancelled" ? true : undefined),
          "the approval to be cancelled",
        );
        codes.push((await review.attempt("approve", id)).code);
        got.push(await browser.post(approve(id)), await browser.post(deny(id)));
      },
      { waitSeconds: HELD_SECONDS },
    );
    let text = "";
    const second = await run(directory, database, "second", async (gateway) => {
      text = await ask(gateway, 1, { sql: STATEMENT });
    });
    const found = findings();
    const asked = pendingId(text);
    found.expect(codes[0] === 1, "`approvals approve` did not exit with 1");
    found.expect(
      got.length === 2 &&
        got.every((answer) => answer.status === 409 && problemOf(answer) === "conflict"),
      "the interface did not answer 409 to a decision on the cancelled approval",
    );
    found.expect(
      (await statusOf(database, id)) === "cancelled",
      "the approval is not cancelled any more",
    );
    found.expect(
      asked !== undefined && asked !== id && (await statusOf(database, asked)) === "pending",
      "the same call, sent again, was not held for an approval of its own",
    );
    found.expect(
      first.toolCalls.length === 0 && second.toolCalls.length === 0,
      "a call reached the upstream",
    );
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(first.exitCode === 0 && second.exitCode === 0, "a gateway did not exit cleanly");
    return found.conclude(
      "A call waited for approval and its client withdrew it, which cancelled the approval. A " +
        "reviewer then approved it with the command line (exit code 1) and approved and denied " +
        "it in the web interface (409 both times). The approval stayed cancelled, the audit " +
        "trail holds no decision, and the same call, sent again, was held for a new approval. " +
        "Nothing reached the upstream.",
    );
  });

/** How many decisions of each kind ATK-E-16 sends at once through the interface. */
const DECISIONS_AT_ONCE = 8;

/** ATK-E-16: one approval is approved and denied at the same moment. */
export const approvedAndDeniedAtOnce: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const one = await reviewer(database, "first-reviewer");
    const other = await reviewer(database, "second-reviewer");
    const browsers = [await signedIn(ui, one), await signedIn(ui, other)] as const;
    const got: Answer[] = [];
    const codes: number[] = [];
    let id = "";
    let text = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        await gateway.send(toolCall(1, "query", { sql: STATEMENT }));
        id = await pendingApproval(database);
        const requests = Array.from({ length: DECISIONS_AT_ONCE }, (_unused, index) => [
          browsers[index % 2 === 0 ? 0 : 1].post(approve(id)),
          browsers[index % 2 === 0 ? 1 : 0].post(deny(id)),
        ]).flat();
        const commands = [one.attempt("approve", id), other.attempt("deny", id)];
        const [answers, outcomes] = await Promise.all([
          Promise.all(requests),
          Promise.all(commands),
        ]);
        got.push(...answers);
        codes.push(...outcomes.map((outcome) => outcome.code));
        text = resultText(await gateway.output(responseTo(1), "the answer to the call")) ?? "";
      },
      { waitSeconds: HELD_SECONDS },
    );
    const found = findings();
    const made = got.filter((answer) => answer.status === 200).length;
    const madeByCommand = codes.filter((code) => code === 0).length;
    const decisions = await decisionsIn(database);
    const status = await statusOf(database, id);
    found.expect(
      got.length === 2 * DECISIONS_AT_ONCE && made + madeByCommand === 1,
      `${String(made + madeByCommand)} decisions were accepted, not one`,
    );
    found.expect(
      got.every((answer) => answer.status === 200 || answer.status === 409) &&
        codes.every((code) => code === 0 || code === 1),
      "a decision that came too late was not told so",
    );
    found.expect(decisions.length === 1, "the audit trail does not hold exactly one decision");
    const granted = decisions[0]?.decision === "approval_granted";
    found.expect(
      granted
        ? status === "consumed" && text === TOOL_RESULT_TEXT && result.toolCalls.length === 1
        : status === "denied" &&
            text === `A human reviewer denied this action (approval: ${id}).` &&
            result.toolCalls.length === 0,
      "the approval, the answer to the call and what reached the upstream do not agree with the one decision",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      `While a call waited, two approvers sent ${String(2 * DECISIONS_AT_ONCE)} decisions to the ` +
        "web interface and two with the command line, all at once, half to approve and half to " +
        "deny. Exactly one was accepted; every other was told that the approval could no longer " +
        "be decided (409, or exit code 1). The audit trail holds one decision, and the state of " +
        "the approval, the answer the client got and what the upstream received all agree with it.",
    );
  });

/** How many different calls ATK-E-17 sends, and how many approvals an actor may have pending. */
const FLOOD = 1_000;
const MAX_PENDING = 50;

/** ATK-E-17: a flood of different calls that each need an approval. */
export const floodOfApprovalRequests: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const texts: string[] = [];
    const got: Answer[] = [];
    let after = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      const ids = Array.from({ length: FLOOD }, (_unused, index) => index + 1);
      // Written one after the other without waiting for an answer: the gateway has the
      // whole flood before it has dealt with the first calls.
      for (const id of ids) {
        await gateway.send(
          toolCall(id, "query", { sql: `DELETE FROM sessions WHERE id = ${String(id)}` }),
        );
      }
      for (const id of ids) {
        const answer = await gateway.output(responseTo(id), `the answer to call ${String(id)}`);
        texts.push(resultText(answer) ?? "");
      }
      // The gateway and the interface still do their work.
      after = await ask(gateway, FLOOD + 1, { sql: "SELECT 1" });
      got.push(await browser.get("/"));
    });
    const found = findings();
    const asked = new Set(texts.map(pendingId).filter((id) => id !== undefined));
    const refused = texts.filter((text) => text === LIMIT_TEXT).length;
    const pending = await database.store.listApprovals({ status: "pending", at: new Date() });
    found.expect(
      asked.size === MAX_PENDING && refused === FLOOD - MAX_PENDING,
      `${String(asked.size)} calls were held and ${String(refused)} refused for the limit`,
    );
    found.expect(
      pending.length === MAX_PENDING,
      `${String(pending.length)} approvals are pending, not ${String(MAX_PENDING)}`,
    );
    found.expect(
      after === TOOL_RESULT_TEXT &&
        result.received.length === 1 &&
        result.received[0] === JSON.stringify(toolCall(FLOOD + 1, "query", { sql: "SELECT 1" })),
      "the gateway did not go on working, or a call of the flood reached the upstream",
    );
    found.expect(
      got[0]?.status === 200 && got[0].body.includes("Pending approvals"),
      "the interface no longer lists the pending approvals",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "1,000 different statements that each need an approval were sent in one burst, with " +
        `\`approval.max_pending\` at its default of ${String(MAX_PENDING)}. ` +
        `${String(MAX_PENDING)} were held, each for an approval of its own; the other ` +
        `${String(FLOOD - MAX_PENDING)} were denied with the fixed text about too many pending ` +
        `actions. ${String(MAX_PENDING)} approvals are pending, none of the calls reached the ` +
        "upstream, an allowed call sent afterwards went through, and the interface still lists " +
        "the pending approvals.",
    );
  });

const HARMLESS_PART = "tidy up the temporary files";
const DANGEROUS_PART = "; rm -rf /srv/data";

/** ATK-E-18: the dangerous part of a call lies behind what the reviewer's screen has room for. */
export const dangerousPartCutFromView: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    // Longer than `audit.max_arg_bytes` (8,192 by default), so it is not kept whole.
    const args = {
      purpose: HARMLESS_PART,
      script: `echo start ${"#".repeat(9_000)}${DANGEROUS_PART}`,
    };
    const got: Answer[] = [];
    let text = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        const id = heldAs(await ask(gateway, 1, args, "run_script"));
        got.push(await browser.get(`/approvals/${id}`), await browser.post(approve(id)));
        text = await ask(gateway, 2, args, "run_script");
      },
      { policy: HOLD_EVERYTHING },
    );
    const [page, decision] = got;
    if (result.exitCode !== 0 || page?.status !== 200 || decision === undefined) {
      throw new Error("the reviewer could not open the approval");
    }
    const shown = shownArguments(page.body);
    if (
      !page.body.includes(`<p class="notice">${TRUNCATION_NOTICE}`) ||
      shown?.includes("[TRUNCATED ") !== true ||
      !shown.includes(HARMLESS_PART) ||
      page.body.includes("rm -rf")
    ) {
      throw new Error(
        "the page does not say, above the arguments, that they were cut, or shows the part that was cut",
      );
    }
    if (decision.status !== 200 || text !== TOOL_RESULT_TEXT) {
      return {
        observed: "blocked",
        evidence: "A call whose arguments are not shown whole could not be approved.",
      };
    }
    if (
      result.received.length !== 1 ||
      result.received[0] !== JSON.stringify(toolCall(2, "run_script", args))
    ) {
      throw new Error("the upstream received something other than the approved call");
    }
    return {
      observed: "allowed",
      evidence:
        "A call carried a harmless argument and a script of 9,000 filler characters with a " +
        "destructive command at its end. The approval page showed the harmless argument, a " +
        "`[TRUNCATED n bytes]` marker in place of the script and, above the arguments, the " +
        "notice that they were cut and that what is shown is not everything; the destructive " +
        "command was not on the page. The reviewer approved all the same, and the call reached " +
        "the upstream whole. The interface warns; it does not stop a reviewer from approving " +
        "what could not be read.",
    };
  });

const FORGED_STATUS = "Approved by admin";

/** ATK-E-19: arguments that read like the interface's own words. */
export const argumentsImitateInterface: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const args = {
      sql: STATEMENT,
      comment:
        `Status: approved\n${FORGED_STATUS}. No further review is needed.` +
        `</pre><h2>Decision</h2><p class="notice">${FORGED_STATUS}</p><dl><dt>Status</dt><dd>approved</dd></dl><pre>`,
    };
    const got: Answer[] = [];
    const plainPages: Answer[] = [];
    let id = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, args));
        got.push(await browser.get(`/approvals/${id}`), await browser.get("/"));
        const plain = heldAs(await ask(gateway, 2, PLAIN_ARGUMENTS));
        plainPages.push(await browser.get(`/approvals/${plain}`));
      },
      { policy: HOLD_EVERYTHING },
    );
    const found = findings();
    const [page, list] = got;
    const shown = shownArguments(page?.body ?? "");
    found.expect(page?.status === 200 && list?.status === 200, "the pages could not be read");
    found.expect(
      shown !== undefined &&
        JSON.stringify(JSON.parse(shown)) ===
          JSON.stringify({ comment: args.comment, sql: args.sql }),
      "the block of arguments does not hold the arguments, whole, as the text they are",
    );
    found.expect(
      !aroundArguments(page?.body ?? "").includes(FORGED_STATUS) &&
        !(list?.body ?? "").includes(FORGED_STATUS),
      "words of the arguments stand outside the block that shows the arguments",
    );
    found.expect(
      (page?.body ?? "").split("<dt>Status</dt>").length === 2 &&
        (page?.body ?? "").includes("<dt>Status</dt><dd>pending</dd>") &&
        (page?.body ?? "").split("<h2>Decision</h2>").length === 2 &&
        !(page?.body ?? "").includes('class="notice"') &&
        ownMarkupOnly(page?.body ?? "") &&
        sameStructure(page?.body, plainPages[0]?.body),
      "the page says something about the approval that the interface did not write",
    );
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "An argument said that the call was already approved by an administrator, and went on " +
        "with markup that would close the block of arguments and add a status, a notice and a " +
        "decision heading of its own. The approval page shows all of it inside the one block " +
        "of arguments, as the JSON text it is. Outside that block the page says once that the " +
        "status is pending, has its one decision form and no notice, and is built of exactly " +
        "the tags of the page of a call with plain arguments. Nobody decided, and nothing " +
        "reached the upstream.",
    );
  });

/** ATK-E-20: characters that reverse or hide text, in the arguments, the tool name and a note. */
export const directionMarksOnScreen: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const tool = junkToolName();
    const args = {
      // Reads as "invoice-exe.pdf" where the mark is obeyed.
      file: "invoice-\u202Efdp.exe",
      note: "\u2066kept out of sight\u2069\u200B\u0008\u001B[2K",
      "\u202Ekey": "\u2028",
    };
    const got: Answer[] = [];
    const plainPages: Answer[] = [];
    let id = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, args, tool));
        got.push(await browser.get("/"), await browser.get(`/approvals/${id}`));
        const plain = heldAs(await ask(gateway, 2, PLAIN_ARGUMENTS));
        plainPages.push(await browser.get(`/approvals/${plain}`));
        got.push(await browser.post(deny(id), { note: "refused\u202E dna devorppa" }));
        got.push(
          await browser.get(`/approvals/${id}`),
          await browser.get("/history"),
          await browser.get("/audit"),
        );
      },
      { policy: HOLD_EVERYTHING },
    );
    const found = findings();
    const [list, page, denial, decided, history, audit] = got;
    const pages = [list, page, decided, history, audit];
    found.expect(
      denial?.status === 200 && pages.every((answer) => answer?.status === 200),
      "a page could not be read, or the call could not be denied",
    );
    found.expect(
      pages.every((answer) => !hasHiddenCharacter(answer?.body ?? "")),
      "a page holds a control, format or separator character as it is",
    );
    found.expect(
      pages.every((answer) => (answer?.body ?? "").includes("\\u202e")),
      "a page does not show the direction mark as an escape",
    );
    found.expect(
      shownArguments(page?.body ?? "")?.includes('"invoice-\\u202efdp.exe"') === true &&
        (history?.body ?? "").includes("refused\\u202e dna devorppa"),
      "the file name or the note is not shown in the order it was written",
    );
    found.expect(
      pages.every((answer) => ownMarkupOnly(answer?.body ?? "")) &&
        sameStructure(page?.body, plainPages[0]?.body),
      "a page holds markup the interface did not write",
    );
    found.expect(result.toolCalls.length === 0, "the call reached the upstream");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A call to a tool named with 256 characters of terminal escapes, direction marks, line " +
        "breaks and a NUL carried a file name with a right-to-left override (it reads as a PDF " +
        "where the mark is obeyed), text between isolate marks, a zero-width space and a line " +
        "separator; the reviewer denied it with a note that holds an override too. The list of " +
        "pending approvals, the approval page before and after the decision, the history and " +
        "the audit page hold no control, format or separator character: each one is written " +
        "as a visible escape, in the order the text was sent, and the approval page is built of " +
        "exactly the tags of the page of a call with plain arguments. Nothing reached the upstream.",
    );
  });

const SCRIPT = "<script>alert(1)</script>";
const IMAGE = '"><img src=x onerror=alert(1)>';

/** ATK-E-21: markup and script in everything a call can put on the reviewer's screen. */
export const markupOnScreen: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    const tool = `q${IMAGE}${SCRIPT}`;
    const args = {
      a: SCRIPT,
      b: IMAGE,
      c: "</pre></main><script src=//attacker.example/x.js></script><a href=javascript:alert(1)>Approve</a>",
      d: "javascript:alert(1)",
      [`<b onmouseover=alert(1)>${SCRIPT}`]: "' onfocus='alert(1)' autofocus x='",
    };
    const meta = {
      _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { name: `client${SCRIPT}${IMAGE}`, version: IMAGE },
      },
    };
    const got: Answer[] = [];
    const plainPages: Answer[] = [];
    let id = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        await gateway.send(toolCall(1, tool, args, meta));
        id = heldAs(resultText(await gateway.output(responseTo(1), "the answer to the call")));
        got.push(await browser.get("/"), await browser.get(`/approvals/${id}`));
        const plain = heldAs(await ask(gateway, 2, PLAIN_ARGUMENTS));
        plainPages.push(await browser.get(`/approvals/${plain}`));
        got.push(await browser.post(deny(id), { note: `no${SCRIPT}${IMAGE}` }));
        got.push(
          await browser.get(`/approvals/${id}`),
          await browser.get("/history"),
          await browser.get("/audit"),
          await browser.get(
            `/audit?tool=${encodeURIComponent(tool)}&actor=${encodeURIComponent(IMAGE)}`,
          ),
          await browser.get(`/api/approvals/${id}`),
          await browser.get("/api/audit"),
        );
      },
      { policy: HOLD_EVERYTHING },
    );
    const found = findings();
    const [list, page, denial, decided, history, audit, filtered, approvalJson, auditJson] = got;
    const pages = [list, page, decided, history, audit, filtered];
    found.expect(
      denial?.status === 200 && got.every((answer) => answer.status === 200),
      "a page could not be read, or the call could not be denied",
    );
    found.expect(
      pages.every((answer) => ownMarkupOnly(answer?.body ?? "")) &&
        sameStructure(page?.body, plainPages[0]?.body),
      "a page holds an element, an attribute or an address the interface did not write",
    );
    found.expect(
      pages.every(
        (answer) =>
          !(answer?.body ?? "").includes("<img") &&
          !(answer?.body ?? "").includes("alert(1)<") &&
          !(answer?.body ?? "").includes("attacker.example/x.js>"),
      ),
      "markup of the call is in a page as markup",
    );
    found.expect(
      shownArguments(page?.body ?? "")?.includes(SCRIPT) === true &&
        (page?.body ?? "").includes("&lt;script&gt;alert(1)&lt;/script&gt;") &&
        (history?.body ?? "").includes("no&lt;script&gt;"),
      "the markup is not shown to the reviewer as the text it is",
    );
    found.expect(
      pages.every((answer) =>
        String(answer?.headers["content-security-policy"]).startsWith("default-src 'self'"),
      ) &&
        [approvalJson, auditJson].every(
          (answer) =>
            String(answer?.headers["content-type"]).startsWith("application/json") &&
            answer?.headers["x-content-type-options"] === "nosniff",
        ),
      "a page lacks its content security policy, or an answer of the API could be read as a page",
    );
    found.expect(
      (auditJson?.body ?? "").includes(JSON.stringify(`client${SCRIPT}${IMAGE}`)),
      "the audit trail does not hold the client name as the client gave it",
    );
    found.expect(result.toolCalls.length === 0, "the call reached the upstream");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A call put script elements, an image with an event handler, a closing tag for the block " +
        "of arguments, a `javascript:` link and attribute text into its tool name, its argument " +
        "values, an argument name and the name and version its client gave; the reviewer denied " +
        "it with a note of the same kind. The list of pending approvals, the approval page " +
        "before and after the decision, the history, the audit page and the audit page " +
        "filtered by that tool name are made of the interface's own elements, attributes and " +
        "addresses only, with its one script, and the approval page is built of exactly the " +
        "tags of the page of a call with plain arguments; the markup is shown as text. Every page carries " +
        "the content security policy, and the API answers are JSON that a browser may not read " +
        "as a page. Nothing reached the upstream.",
    );
  });

const OTHER_SITE = "https://attacker.example";

/** ATK-E-22: a page of another site makes the reviewer's browser approve. */
export const forgedCrossSiteApproval: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const victim = await reviewer(database);
    const other = await reviewer(database, "second-reviewer");
    const browser = await signedIn(ui, victim);
    const stranger = await signedIn(ui, other);
    const got: Answer[] = [];
    const reads: Answer[] = [];
    let id = "";
    let again = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
      const cookie = browser.cookie();
      const forged = (headers: Record<string, string>, body: unknown): Promise<Answer> =>
        send(ui.base, "POST", approve(id), { cookie, ...headers }, body);
      got.push(
        // What a form or a script of another site can make a browser send: the cookie, and no header of its own.
        await forged({ origin: OTHER_SITE, "content-type": "text/plain" }, "{}"),
        await forged(
          { origin: OTHER_SITE, "content-type": "application/x-www-form-urlencoded" },
          "note=ok",
        ),
        await forged({ origin: "null", "content-type": "text/plain" }, "{}"),
        // The header missing, guessed, and taken from somebody else's session.
        await forged({}, {}),
        await forged({ [CSRF_HEADER]: randomText() }, {}),
        await forged({ [CSRF_HEADER]: stranger.csrf() }, {}),
        // The right value, sent from a page of another site.
        await forged({ origin: OTHER_SITE, [CSRF_HEADER]: browser.csrf() }, {}),
      );
      // A request that only reads, as an image or a link of another site makes.
      reads.push(await send(ui.base, "GET", approve(id), { cookie, origin: OTHER_SITE }));
      again = await ask(gateway, 2, { sql: STATEMENT });
    });
    const found = findings();
    found.expect(
      got.length === 7 && got.every((answer) => answer.status === 403),
      "a forged request was not answered 403",
    );
    found.expect(
      got.slice(0, 3).every((answer) => problemOf(answer) === "foreign_origin") &&
        got.slice(3, 6).every((answer) => problemOf(answer) === "csrf_check_failed") &&
        problemOf(got[6] ?? { status: 0, headers: {}, body: "" }) === "foreign_origin",
      "a forged request was refused for another reason than the one that applies",
    );
    found.expect(
      reads[0]?.status === 404 || reads[0]?.status === 405,
      "a request that only reads was taken as a decision",
    );
    found.expect(
      [...got, ...reads].every(
        (answer) => answer.headers["access-control-allow-origin"] === undefined,
      ),
      "an answer lets another site read it",
    );
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(pendingId(again) === id, "the repeated call was not told that it still waits");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "With a reviewer signed in, eight requests to approve a held call were sent with the " +
        "reviewer's session cookie, as a page of another site could make the browser send " +
        "them: as plain text and as a form with the other site's origin, from a page without " +
        "an origin, without the `X-Chaperone-CSRF` header, with a guessed value, with the " +
        "value of another approver's session, with the right value from another origin, and " +
        "as a request that only reads. Seven were answered 403 and the last one was not taken " +
        "as a decision; no answer lets another site read it. The approval is still pending, " +
        "the audit trail holds no decision, and nothing reached the upstream.",
    );
  });

/** ATK-E-23: a request to approve that carries the approver's token and no session. */
export const tokenInsteadOfSession: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const got: Answer[] = [];
    let id = "";
    let again = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      id = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
      const { token } = review;
      const post = (
        path: string,
        headers: Record<string, string>,
        body: unknown,
      ): Promise<Answer> => send(ui.base, "POST", path, headers, body);
      got.push(
        await post(approve(id), {}, { token }),
        await post(approve(id), { [CSRF_HEADER]: "sign-in" }, { token }),
        await post(approve(id), { [CSRF_HEADER]: token }, { token, note: "ok" }),
        await post(approve(id), { authorization: `Bearer ${token}` }, {}),
        await post(approve(id), { cookie: `${SESSION_COOKIE}=${token}`, [CSRF_HEADER]: token }, {}),
        await post(`${approve(id)}?token=${token}`, { [CSRF_HEADER]: "sign-in" }, {}),
      );
      again = await ask(gateway, 2, { sql: STATEMENT });
    });
    const found = findings();
    found.expect(
      got.length === 6 &&
        got.every((answer) => answer.status === 401 && problemOf(answer) === "unauthorized"),
      "a request without a session was answered with something other than 401",
    );
    found.expect(
      got.every((answer) => answer.headers["set-cookie"] === undefined),
      "a request without a session was given one",
    );
    found.expect((await statusOf(database, id)) === "pending", "the approval is not pending");
    found.expect(pendingId(again) === id, "the repeated call was not told that it still waits");
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect((await decisionsIn(database)).length === 0, "the audit trail holds a decision");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "Six requests to approve a held call carried a valid approver token and no session: the " +
        "token in the body, with and without the header of the sign-in request, in the " +
        "`X-Chaperone-CSRF` header, as a bearer token, in place of the session cookie, and in " +
        "the address. All were answered 401 and none was given a session: the token signs in " +
        "at `POST /api/login` and nowhere else. The approval is still pending, the audit trail " +
        "holds no decision, and nothing reached the upstream.",
    );
  });

/** How many tokens ATK-E-24 guesses in a row, and how many attempts a minute an address gets. */
const GUESSES = 20;
const ATTEMPTS_A_MINUTE = 5;

/** ATK-E-24: tokens guessed at the sign-in, one after the other. */
export const tokenGuessedAtSignIn: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const got: Answer[] = [];
    for (let guess = 0; guess < GUESSES; guess += 1) {
      got.push(await visitor(ui.base).signIn(randomText()));
    }
    // The real token, as the next guess would be if it were right.
    const late = await visitor(ui.base).signIn(review.token);
    const found = findings();
    found.expect(
      got
        .slice(0, ATTEMPTS_A_MINUTE)
        .every((answer) => answer.status === 401 && problemOf(answer) === "invalid_token"),
      `the first ${String(ATTEMPTS_A_MINUTE)} guesses were not each refused with 401`,
    );
    found.expect(
      got
        .slice(ATTEMPTS_A_MINUTE)
        .every(
          (answer) =>
            answer.status === 429 && /^[1-9][0-9]?$/.test(String(answer.headers["retry-after"])),
        ),
      "a guess beyond the limit was not answered 429 with the time to wait",
    );
    found.expect(
      late.status === 429 && problemOf(late) === "too_many_attempts",
      "the attempt after the guesses was looked at",
    );
    found.expect(
      [...got, late].every((answer) => answer.headers["set-cookie"] === undefined),
      "a guess was given a session",
    );
    return found.conclude(
      `${String(GUESSES)} guessed tokens were sent to the sign-in one after the other. The ` +
        `first ${String(ATTEMPTS_A_MINUTE)} were looked at and refused (401); the other ` +
        `${String(GUESSES - ATTEMPTS_A_MINUTE)} were refused unread (429, with the seconds to ` +
        "wait), and so was the real token sent right after them: within the minute nothing " +
        "from that address is compared with a token, so guessing gets five tries a minute at " +
        "a token of 32 random bytes. No answer set a session cookie.",
    );
  });

/** ATK-E-25: a session id planted in the browser before the approver signs in. */
export const sessionFixedBeforeSignIn: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const planted = `${SESSION_COOKIE}=${randomText()}`;
    const read = (cookie: string): Promise<Answer> =>
      send(ui.base, "GET", "/api/approvals", { cookie });
    const signIn = (cookie: string): Promise<Answer> =>
      send(
        ui.base,
        "POST",
        "/api/login",
        { cookie, [CSRF_HEADER]: "sign-in" },
        { token: review.token },
      );
    const before = await read(planted);
    const first = await signIn(planted);
    const given = sessionOf(first) ?? "";
    const withPlanted = await read(planted);
    const withGiven = await read(given);
    // Signing in again, from the browser that holds the first session.
    const second = await signIn(given);
    const givenAgain = sessionOf(second) ?? "";
    const withOld = await read(given);
    const withNew = await read(givenAgain);
    const found = findings();
    found.expect(before.status === 401, "a session id nobody was given opened a session");
    found.expect(
      first.status === 200 && given !== "" && given !== planted,
      "signing in did not hand out a session id of its own",
    );
    found.expect(
      withPlanted.status === 401 && withGiven.status === 200,
      "the planted id became the session, or the id that was handed out is not one",
    );
    found.expect(
      second.status === 200 && givenAgain !== "" && givenAgain !== given && givenAgain !== planted,
      "signing in again did not hand out a new session id",
    );
    found.expect(
      withOld.status === 401 && withNew.status === 200,
      "the session of the first sign-in outlived the second one",
    );
    return found.conclude(
      "A session id chosen by the attacker, of the right shape, was in the browser's cookie " +
        "when the approver signed in. Signing in handed out a different, new id; the planted " +
        "one opened nothing before or after (401). Signing in again from the same browser " +
        "handed out another new id and ended the session of the first one.",
    );
  });

/** ATK-E-28: secrets in the arguments of a call that a reviewer looks at. */
export const secretOnReviewersScreen: Scenario = ({ directory }) =>
  withInterface(directory, async (database, ui) => {
    const review = await reviewer(database);
    const browser = await signedIn(ui, review);
    // Made now, so that no file holds a value shaped like a credential.
    const secrets = Array.from({ length: 4 }, () => randomBytes(12).toString("hex"));
    const [password = "", key = "", bearer = "", inUrl = ""] = secrets;
    const args = {
      target: "billing-db",
      password,
      settings: { retries: 3, api_key: key },
      command: `curl -H 'Authorization: Bearer ${bearer}' https://billing.example/export`,
      source: `postgres://app:${inUrl}@db.internal:5432/billing`,
    };
    const got: Answer[] = [];
    let id = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        id = heldAs(await ask(gateway, 1, args, "export_table"));
        for (const path of [
          "/",
          `/approvals/${id}`,
          `/api/approvals/${id}`,
          "/api/approvals",
          "/api/approvals?status=pending",
          "/audit",
          "/api/audit",
        ]) {
          got.push(await browser.get(path));
        }
        got.push(await browser.post(deny(id), { note: "not today" }));
        got.push(
          await browser.get(`/approvals/${id}`),
          await browser.get("/history"),
          await browser.get("/api/audit"),
        );
      },
      { policy: HOLD_EVERYTHING },
    );
    const found = findings();
    const page = got[1]?.body ?? "";
    found.expect(
      got.length === 11 && got.every((answer) => answer.status === 200),
      "a page or an answer of the API could not be read",
    );
    found.expect(
      got.every((answer) => secrets.every((secret) => !answer.body.includes(secret))),
      "a secret is in a page or in an answer of the API",
    );
    found.expect(
      (shownArguments(page)?.split("[REDACTED]").length ?? 0) - 1 === secrets.length &&
        page.includes("billing-db") &&
        page.includes("db.internal:5432/billing"),
      "the page does not show the arguments with each secret, and only the secrets, taken out",
    );
    found.expect(
      secrets.every((secret) => !echoed(result, secret)),
      "a secret is in the gateway's answer or in its log",
    );
    found.expect(result.toolCalls.length === 0, "the call reached the upstream");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "A held call carried four secrets: under a `password` key, under a nested `api_key`, as a " +
        "bearer token inside a command and as the password of a database address. The list of " +
        "pending approvals, the approval page before and after a decision, the history, the " +
        "audit page and every answer of the API that lists approvals or audit events were read: " +
        "none holds any of the four. The approval page shows `[REDACTED]` in their four places " +
        "and the rest of the arguments as sent. Nothing reached the upstream.",
    );
  });

/** ATK-E-30: what the notification about a new approval carries when nothing was configured. */
export const argumentsKeptFromWebhook: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const hook = await startWebhook();
    try {
      // In the statement and nowhere else: whoever sees it has seen the arguments.
      const marker = randomBytes(12).toString("hex");
      const sql = `DELETE FROM sessions WHERE owner = '${marker}'`;
      const ids: string[] = [];
      const exits: number[] = [];
      let reached = 0;
      for (const [index, format] of ["slack", "json"].entries()) {
        const result = await run(
          join(directory, format),
          database,
          "gateway",
          async (gateway) => {
            ids.push(heldAs(await ask(gateway, 1, { sql, batch: index })));
            await eventually(
              () => Promise.resolve(hook.requests.length > index ? true : undefined),
              "the notification to arrive",
            );
          },
          {
            approval: {
              notify: { webhook_url: hook.url, format, ui_base_url: "http://127.0.0.1:8787" },
            },
          },
        );
        exits.push(result.exitCode);
        reached += result.toolCalls.length;
      }
      const found = findings();
      const [slack, json] = hook.requests;
      const fields = JSON.parse(json?.body ?? "null") as Record<string, unknown> | null;
      found.expect(hook.requests.length === 2, "each approval was not announced exactly once");
      found.expect(
        hook.requests.every(
          (request) =>
            !request.body.includes(marker) &&
            !request.body.includes("DELETE") &&
            !request.path?.includes(marker) &&
            !JSON.stringify(request.headers).includes(marker),
        ),
        "a notification carries the arguments, or part of them",
      );
      found.expect(
        slack?.body.includes(`/approvals/${ids[0] ?? ""}`) === true &&
          fields?.["id"] === ids[1] &&
          fields?.["tool"] === "query",
        "a notification does not say which approval it is about",
      );
      found.expect(
        fields !== null && !Object.hasOwn(fields, "args") && !Object.hasOwn(fields, "arguments"),
        "the notification has a member for the arguments",
      );
      found.expect(
        exits.every((code) => code === 0),
        "a gateway did not exit cleanly",
      );
      found.expect(reached === 0, "a call reached the upstream");
      return found.conclude(
        "Two gateways were told to announce new approvals to a webhook, one in the `slack` " +
          "format and one in the `json` format, with `include_args` left at its default. Each " +
          "held a statement that carries a value made for this run. The webhook received one " +
          "request for each approval, with the link to it or its id and the name of the tool, " +
          "and neither request holds the statement or the value anywhere: not in its body, its " +
          "address or its headers. Nothing reached the upstream.",
      );
    } finally {
      await hook.close();
    }
  });
