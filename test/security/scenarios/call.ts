/**
 * Runs the cases that are one tool call judged by a reference policy.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import type { CallExecutor } from "../runner.ts";
import { answersTo, probe, referencePolicy, toolCall, verdictOf } from "./probe.ts";

const CALL_ID = 1;

/**
 * Sends the call of the case to a gateway that enforces the policy of the
 * case, and reports whether it reached the upstream.
 *
 * @throws Error when the gateway did something no outcome allows: the client
 * got no answer or more than one, the upstream received something other than
 * the call that was sent, or the gateway did not exit cleanly.
 */
export const runCall: CallExecutor = async (attack, directory) => {
  const sent = toolCall(CALL_ID, attack.run.tool, attack.run.arguments);
  const result = await probe({
    directory,
    policy: referencePolicy(attack.run.policy),
    attack: (gateway) => gateway.send(sent),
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
  return verdictOf(result);
};
