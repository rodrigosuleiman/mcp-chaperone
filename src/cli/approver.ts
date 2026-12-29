import type { Writable } from "node:stream";

import { approverTokenHash, newApproverToken } from "../approval/index.js";
import { StoreError } from "../store/index.js";
import type { Approver } from "../store/index.js";
import { shown } from "./audit.js";
import { withCurrentDatabase } from "./db.js";
import type { DbDeps } from "./db.js";
import { EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";

export interface ApproverDeps extends DbDeps {
  /** Replaces the making of a new token. For tests. */
  readonly newToken?: () => string;
}

/** What an approver may be called. The database refuses anything else too. */
const APPROVER_NAME = /^[a-z0-9-]{1,64}$/;

export const APPROVER_NAME_TEXT =
  "chaperone: an approver name is 1 to 64 characters from a-z, 0-9 and '-'.\n";
export const APPROVER_EXISTS_TEXT =
  "chaperone: an approver with this name already exists. Nothing was changed: a name is " +
  "never given a second token, not even after its approver was disabled.\n";
export const APPROVER_UNKNOWN_TEXT = "chaperone: there is no approver with this name.\n";
export const NO_APPROVERS_TEXT = "chaperone: no approvers are registered.\n";
export const TOKEN_ONCE_TEXT =
  "This token is shown this once and cannot be shown again: only its SHA-256 hash is kept.\n" +
  "Hand it to the approver over a channel you trust. Whoever holds it decides as this approver.\n";
export const TOKEN_NOT_SHOWN_TEXT =
  "chaperone: the token could not be written to the output, so nobody is known to hold it. " +
  "The approver was registered and then disabled, and its name is taken: register the " +
  "approver again under another name.\n";
export const TOKEN_NOT_SHOWN_ACTIVE_TEXT =
  "chaperone: the token could not be written to the output, and the approver that was " +
  "registered could NOT be disabled. Run 'chaperone approver disable' with this name, " +
  "then register the approver again under another name.\n";

/** Writes `text` and resolves once the stream has taken it. Rejects when it could not. */
function written(stream: Writable, text: string): Promise<void> {
  return new Promise<void>((done, failed) => {
    stream.write(text, (error) => {
      if (error === null || error === undefined) {
        done();
      } else {
        failed(error);
      }
    });
  });
}

function instant(date: Date): string {
  return Number.isNaN(date.getTime()) ? "-" : date.toISOString();
}

/**
 * `chaperone approver add <name>`: registers an approver and prints its
 * token, once. The token is 32 random bytes; the database is given its
 * SHA-256 and nothing else, so the token cannot be read back from anywhere.
 *
 * A token that could not be printed is a token nobody is known to hold: the
 * approver is disabled again and the command exits with 1. The exit code does
 * not depend on a closed pipe being noticed by anything else.
 */
export function approverAddCommand(
  config: string | undefined,
  name: string,
  deps: ApproverDeps,
): Promise<number> {
  if (!APPROVER_NAME.test(name)) {
    deps.stderr.write(APPROVER_NAME_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  // A reader that went away is reported by the write itself. The listeners
  // stay: a stream can report a failed write again after it was answered.
  const ignore = (): void => undefined;
  deps.stdout.on("error", ignore);
  deps.stderr.on("error", ignore);
  return withCurrentDatabase(config, deps, async (store) => {
    const token = (deps.newToken ?? newApproverToken)();
    const tokenHash = approverTokenHash(token);
    try {
      await store.addApprover(name, tokenHash);
    } catch (error) {
      if (error instanceof StoreError && error.problem === "duplicate" && error.field === "name") {
        deps.stderr.write(APPROVER_EXISTS_TEXT);
        return EXIT_ERROR;
      }
      throw error;
    }
    try {
      await written(deps.stdout, `approver: ${name}\ntoken: ${token}\n${TOKEN_ONCE_TEXT}`);
    } catch {
      const disabled = await store.disableApprover(name).then(
        (found) => found,
        () => false,
      );
      deps.stderr.write(disabled ? TOKEN_NOT_SHOWN_TEXT : TOKEN_NOT_SHOWN_ACTIVE_TEXT);
      return EXIT_ERROR;
    }
    return EXIT_OK;
  });
}

/** One approver as one line: name, whether it may decide, and since when. Never its token hash. */
function approverLine(approver: Approver): string {
  const created = `created=${instant(approver.createdAt)}`;
  return approver.disabledAt === null
    ? `${shown(approver.name)} active ${created}\n`
    : `${shown(approver.name)} disabled ${created} disabled=${instant(approver.disabledAt)}\n`;
}

/**
 * `chaperone approver list`: prints every approver, disabled ones included,
 * by name, one per line. The hash of a token is never printed: it is of no
 * use to a person and it is what a guess at a token would be checked against.
 */
export function approverListCommand(
  config: string | undefined,
  deps: ApproverDeps,
): Promise<number> {
  return withCurrentDatabase(config, deps, async (store) => {
    const approvers = await store.listApprovers();
    deps.stdout.write(
      approvers.length === 0 ? NO_APPROVERS_TEXT : approvers.map(approverLine).join(""),
    );
    return EXIT_OK;
  });
}

/**
 * `chaperone approver disable <name>`: from then on the approver's token is
 * the token of nobody. Disabling an approver that is already disabled changes
 * nothing and exits with 0; a name nobody has exits with 1. An approver is
 * never removed and never enabled again, and its name stays taken.
 */
export function approverDisableCommand(
  config: string | undefined,
  name: string,
  deps: ApproverDeps,
): Promise<number> {
  if (!APPROVER_NAME.test(name)) {
    deps.stderr.write(APPROVER_NAME_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  return withCurrentDatabase(config, deps, async (store) => {
    if (!(await store.disableApprover(name))) {
      deps.stderr.write(APPROVER_UNKNOWN_TEXT);
      return EXIT_ERROR;
    }
    deps.stdout.write(
      `chaperone: approver ${name} is disabled. Its token no longer signs in or decides.\n`,
    );
    return EXIT_OK;
  });
}
