/** Variables whose name starts with this prefix belong to the gateway and never reach the upstream. */
export const RESERVED_ENV_PREFIX = "CHAPERONE_";

function isReserved(name: string): boolean {
  // Compared without regard to case: on Windows `chaperone_database_url` and
  // `CHAPERONE_DATABASE_URL` name the same variable.
  return name.toUpperCase().startsWith(RESERVED_ENV_PREFIX);
}

/**
 * Builds the environment of the upstream process.
 *
 * The upstream inherits the gateway's environment without the gateway's own
 * variables (every name starting with `CHAPERONE_`), so that credentials such
 * as the audit database URL cannot reach a server the gateway does not trust.
 * The variables configured for the upstream are then applied on top. Those
 * are written by the administrator, name by name, and are passed as given,
 * whatever their name.
 *
 * Pure: neither argument is modified, and `process.env` is not read.
 */
export function buildUpstreamEnv(
  parent: Readonly<Record<string, string | undefined>>,
  configured: Readonly<Record<string, string>> = {},
): Record<string, string> {
  const entries: [string, string][] = [];
  for (const [name, value] of Object.entries(parent)) {
    if (value !== undefined && !isReserved(name)) {
      entries.push([name, value]);
    }
  }
  entries.push(...Object.entries(configured));
  // Object.fromEntries defines own properties, so a variable named `__proto__` stays plain data.
  return Object.fromEntries(entries);
}
