import type { CliDeps } from "./deps.js";
import { EXIT_CONFIG, EXIT_OK } from "./exit-codes.js";
import type { ConfigSelection } from "./load.js";
import { loadOrReport } from "./load.js";

export const VALID_TEXT = "chaperone: the configuration is valid.\n";

/**
 * `chaperone validate`: loads the configuration and checks the policy file,
 * without starting anything. Exit code 0 when both can be used, 78 otherwise.
 */
export function validateCommand(
  selection: ConfigSelection,
  deps: Pick<CliDeps, "env" | "cwd" | "stdout" | "stderr">,
): number {
  if (loadOrReport(selection, deps) === undefined) {
    return EXIT_CONFIG;
  }
  deps.stdout.write(VALID_TEXT);
  return EXIT_OK;
}
