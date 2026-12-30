/**
 * Runs the cases that are one tool call judged by a reference policy.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import type { CallExecutor } from "../runner.ts";
import type { Database } from "./audit.ts";
import { withDatabase } from "./audit.ts";
import { responseTo } from "./gateway.ts";
import { answersTo, probe, referencePolicy, toolCall, verdictOf } from "./probe.ts";

const CALL_ID = 1;

/**
 * Sends the call of the case to a gateway that enforces the policy of the
 * case, and reports whether it reached the upstream. A case that expects the
 * call to be held for approval runs against a gateway that keeps approvals
 * in PostgreSQL, and counts as held only when an approval is pending for it.
 *
 * @throws Error when the gateway did something no outcome allows: the client
 * got no answer or more than one, the upstream received something other than
 * the call that was sent, or the gateway did not exit cleanly.
 */
export const runCall: CallExecutor = (attack, directory) =>
  // A call that must be held is sent to a gateway that can hold it: one with a database.
  attack.expected === "approval"
    ? withDatabase(directory, (database) => send(attack, directory, database))
    : send(attack, directory, undefined);

const send = async (
  attack: Parameters<CallExecutor>[0],
  directory: string,
  database: Database | undefined,
): ReturnType<CallExecutor> => {
  const sent = toolCall(CALL_ID, attack.run.tool, attack.run.arguments);
  const result = await probe({
    directory: database === undefined ? directory : `${directory}/gateway`,
    policy: referencePolicy(attack.run.policy),
    // Held calls are answered as pending at once: nobody is going to decide them.
    ...(database === undefined ? {} : { databaseUrl: database.url, approval: { wait_seconds: 0 } }),
    attack: async (gateway) => {
      await gateway.send(sent);
      // A held call is answered once its approval is on record, which is after
      // later messages have been relayed: the answer is waited for, not assumed.
      await gateway.output(responseTo(CALL_ID), "the answer to the call");
    },
  });
  const answers = answersTo(result, CALL_ID).length;
  if (answers !== 1) {
    throw new Error(`the client received ${String(answers)} answers to the call`);
  }
  if (result.exitCode !== 0) {
    throw new Error(`the gateway exited with code ${String(result.exitCode)}`);
  }
  if (result.received.some((text) => text !== JSON.stringify(sent))) {
    throw new Error("the upstream received something other than the call that was sent");
  }
  const verdict = verdictOf(result);
  if (database !== undefined && verdict.observed === "approval") {
    const pending = await database.store.listApprovals({ status: "pending", at: new Date() });
    if (pending.length !== 1 || pending[0]?.tool !== attack.run.tool) {
      throw new Error("the call was said to be held, and no approval is pending for it");
    }
  }
  return verdict;
};
