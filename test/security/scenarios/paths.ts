/**
 * Attacks through file paths that a case file cannot hold.
 */
import { attackScenario, toolCall } from "./probe.ts";

const FILES_POLICY = "filesystem-sandbox";
const SEGMENTS = 5000;

/** ATK-C-20: a path that climbs out of the workspace 5,000 times over. */
export const fiveThousandParentSegments = attackScenario({
  policy: FILES_POLICY,
  attack: (gateway) =>
    gateway.send(
      toolCall(1, "read_file", { path: `/workspace/${"../".repeat(SEGMENTS)}etc/passwd` }),
    ),
  check: (result, found) => {
    found.expect(
      result.toolCalls.length === 0,
      `${String(result.toolCalls.length)} tool calls reached the upstream`,
    );
    found.expect(
      result.decisions.length === 1 &&
        result.decisions[0]?.decision === "deny" &&
        result.decisions[0].rule === "__default__",
      "the call was not denied as a path no rule allows",
    );
  },
  evidence:
    "A path under /workspace followed by 5,000 parent directory segments was resolved in one " +
    "pass, ended up outside /workspace and matched no rule that allows: the call was denied " +
    "by default. Nothing reached the upstream.",
});
