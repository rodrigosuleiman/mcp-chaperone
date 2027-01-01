// Checks the license of every package that is installed together with the gateway.
//
// It reads package-lock.json and nothing else: no package is installed and no code of a
// dependency runs. Packages that only development needs are not looked at, because they
// are never part of what a user installs.
//
//   node scripts/check-licenses.ts [path/to/package-lock.json]
//
// Exit code 0 when every license is on the list, 1 otherwise.
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * The licenses a dependency of the gateway may have: permissive ones that an
 * Apache-2.0 project can depend on without conditions of its own. Adding one is
 * a decision, made in a pull request that says why.
 */
export const ALLOWED_LICENSES: readonly string[] = Object.freeze([
  "0BSD",
  "Apache-2.0",
  "BlueOak-1.0.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "MIT",
]);

/** A license expression longer than this is not read. */
export const MAX_LICENSE_LENGTH = 200;

/** How many problems are written out; the count is always the real one. */
export const MAX_REPORTED_PROBLEMS = 50;

/** How much of a name or of a license is written out. */
const MAX_SHOWN_LENGTH = 120;

export interface LicenseProblem {
  /** The package, as the lockfile names it (`node_modules/...`). */
  readonly package: string;
  /** `missing`: the lockfile states no license. `not_allowed`: it states one that is not on the list, or one that cannot be read. */
  readonly reason: "missing" | "not_allowed";
  /** What the lockfile states, when it is a text. */
  readonly license: string | null;
}

export interface LicenseCheck {
  /** How many packages were looked at. */
  readonly checked: number;
  readonly problems: readonly LicenseProblem[];
}

const TOKEN = /\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+-]*)/y;

/** The words of an expression, or `null` when something in it is not a word or a parenthesis. */
function tokens(expression: string): string[] | null {
  const found: string[] = [];
  let at = 0;
  while (at < expression.length) {
    TOKEN.lastIndex = at;
    const match = TOKEN.exec(expression);
    if (match === null) {
      return expression.slice(at).trim() === "" ? found : null;
    }
    found.push(match[1] ?? "");
    at = TOKEN.lastIndex;
  }
  return found;
}

/**
 * Whether an SPDX license expression is satisfied by the allowed licenses alone:
 * `A OR B` when either side is, `A AND B` when both are. An expression that cannot
 * be read, that is too long, or that carries an exception (`WITH`) is not allowed.
 */
export function isAllowedLicense(
  expression: string,
  allowed: readonly string[] = ALLOWED_LICENSES,
): boolean {
  if (expression.length > MAX_LICENSE_LENGTH) {
    return false;
  }
  const words = tokens(expression);
  if (words === null || words.length === 0) {
    return false;
  }
  let at = 0;
  // Each of these answers `null` for an expression that is not well formed.
  const atom = (): boolean | null => {
    const word = words[at];
    if (word === undefined || word === ")" || word === "AND" || word === "OR" || word === "WITH") {
      return null;
    }
    at += 1;
    if (word === "(") {
      const inner = either();
      if (inner === null || words[at] !== ")") {
        return null;
      }
      at += 1;
      return inner;
    }
    return allowed.includes(word);
  };
  const both = (): boolean | null => {
    let result = atom();
    while (result !== null && words[at] === "AND") {
      at += 1;
      const next = atom();
      result = next === null ? null : result && next;
    }
    return result;
  };
  const either = (): boolean | null => {
    let result = both();
    while (result !== null && words[at] === "OR") {
      at += 1;
      const next = both();
      result = next === null ? null : result || next;
    }
    return result;
  };
  const result = either();
  return result === true && at === words.length;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Looks at every package of a version 3 lockfile that is not there for development
 * only. Throws an `Error` with a fixed message for anything that is not such a lockfile.
 */
export function checkLicenses(
  lockfile: unknown,
  allowed: readonly string[] = ALLOWED_LICENSES,
): LicenseCheck {
  if (!isRecord(lockfile) || lockfile["lockfileVersion"] !== 3 || !isRecord(lockfile["packages"])) {
    throw new Error("not a version 3 package-lock.json");
  }
  const problems: LicenseProblem[] = [];
  let checked = 0;
  for (const [name, entry] of Object.entries(lockfile["packages"])) {
    if (name === "") {
      continue; // The project itself.
    }
    if (!isRecord(entry)) {
      throw new Error("not a version 3 package-lock.json");
    }
    if (entry["dev"] === true) {
      continue;
    }
    checked += 1;
    const license = entry["license"];
    if (typeof license !== "string" || license.trim() === "") {
      problems.push({ package: name, reason: "missing", license: null });
    } else if (!isAllowedLicense(license, allowed)) {
      problems.push({ package: name, reason: "not_allowed", license });
    }
  }
  return { checked, problems };
}

/** A name or a license as part of one line: quoted, escaped and cut. */
function shown(text: string): string {
  const cut = text.length > MAX_SHOWN_LENGTH ? `${text.slice(0, MAX_SHOWN_LENGTH)}...` : text;
  return JSON.stringify(cut).replace(/[\u007f-\uffff]/g, (character) => {
    return `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
}

/** What the command prints, and its exit code, for the text of a lockfile. */
export function report(lockfileText: string): { code: 0 | 1; output: string } {
  let check: LicenseCheck;
  try {
    check = checkLicenses(JSON.parse(lockfileText) as unknown);
  } catch {
    return { code: 1, output: "licenses: the file is not a version 3 package-lock.json\n" };
  }
  if (check.checked === 0) {
    // A lockfile without a single package to look at is more likely a mistake than a clean bill.
    return { code: 1, output: "licenses: the lockfile names no package to check\n" };
  }
  if (check.problems.length === 0) {
    return {
      code: 0,
      output: `licenses: ${String(check.checked)} packages installed with the gateway, every license is on the list\n`,
    };
  }
  const lines = check.problems.slice(0, MAX_REPORTED_PROBLEMS).map((problem) => {
    return problem.license === null
      ? `  ${shown(problem.package)} states no license`
      : `  ${shown(problem.package)} has a license that is not on the list: ${shown(problem.license)}`;
  });
  const more = check.problems.length - lines.length;
  return {
    code: 1,
    output: [
      `licenses: ${String(check.problems.length)} of ${String(check.checked)} packages installed with the gateway are not acceptable`,
      ...lines,
      ...(more > 0 ? [`  and ${String(more)} more`] : []),
      `allowed: ${ALLOWED_LICENSES.join(", ")}`,
      "",
    ].join("\n"),
  };
}

if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const path = process.argv[2] ?? fileURLToPath(new URL("../package-lock.json", import.meta.url));
  let text: string | null = null;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    process.stderr.write("licenses: the lockfile could not be read\n");
    process.exitCode = 1;
  }
  if (text !== null) {
    const { code, output } = report(text);
    (code === 0 ? process.stdout : process.stderr).write(output);
    process.exitCode = code;
  }
}
