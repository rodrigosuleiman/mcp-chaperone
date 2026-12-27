/** One thing wrong with a configuration or policy file. */
export interface ConfigIssue {
  /** What is wrong. Fixed wording: it never repeats a value taken from the file or the environment. */
  readonly message: string;
  /** Dotted path of the key the issue is about, when it is about one. */
  readonly path?: string;
  /** 1-based line in the file, when known. */
  readonly line?: number;
  /** 1-based column in the file, when known. */
  readonly column?: number;
  /** Id of the policy rule the issue is in, when it is in one whose id is usable. */
  readonly rule?: string;
}

/**
 * A configuration or policy file could not be used. The command line reports
 * it with exit code 78.
 */
export class ConfigError extends Error {
  /** The file the issues are about, as given by the caller. */
  readonly file: string;
  readonly issues: readonly ConfigIssue[];

  constructor(file: string, issues: readonly ConfigIssue[]) {
    super(formatIssues(file, issues).join("\n"));
    this.name = "ConfigError";
    this.file = file;
    this.issues = issues;
  }

  /**
   * One line per issue: `file:line:column: path: message`, followed by
   * ` (rule <id>)` when the issue is in a policy rule. Each is a single line
   * whatever the file name or the keys contain.
   */
  lines(): string[] {
    return formatIssues(this.file, this.issues);
  }
}

// Control characters (C0, DEL, C1) and the Unicode line and paragraph separators.
const UNSAFE = /[\p{Cc}\u2028\u2029]/gu;

/**
 * Makes text safe to print as part of one line: control characters become
 * visible escapes. A file name or a key taken from a file may contain a line
 * feed or a terminal escape sequence; neither may reach the terminal as such.
 */
export function printable(text: string): string {
  return text.replace(UNSAFE, (character) => {
    const code = character.charCodeAt(0);
    return code <= 0xff
      ? `\\x${code.toString(16).padStart(2, "0")}`
      : `\\u${code.toString(16).padStart(4, "0")}`;
  });
}

function formatIssues(file: string, issues: readonly ConfigIssue[]): string[] {
  return issues.map((issue) => {
    let where = file;
    if (issue.line !== undefined) {
      where += `:${String(issue.line)}`;
      if (issue.column !== undefined) {
        where += `:${String(issue.column)}`;
      }
    }
    const what = issue.path === undefined ? issue.message : `${issue.path}: ${issue.message}`;
    const rule = issue.rule === undefined ? "" : ` (rule ${issue.rule})`;
    return printable(`${where}: ${what}${rule}`);
  });
}
