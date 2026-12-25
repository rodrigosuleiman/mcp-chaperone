import { ConfigError } from "./errors.js";
import { readTextFile } from "./load.js";
import { parseYaml } from "./yaml.js";

/**
 * Checks that the policy file exists, can be read and is a YAML mapping.
 *
 * This is the part of policy validation that needs no knowledge of what a
 * policy contains: a missing, unreadable or malformed file is caught before
 * anything is started.
 *
 * @throws ConfigError when the file cannot be used.
 */
export function checkPolicyFile(path: string): void {
  const yaml = parseYaml(readTextFile(path, "policy"));
  if (!yaml.ok) {
    throw new ConfigError(path, yaml.issues);
  }
  const { value } = yaml.document;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ConfigError(path, [
      { message: "policy file must contain a mapping", line: 1, column: 1 },
    ]);
  }
}
