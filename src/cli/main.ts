import { VERSION } from "../version.js";

/** Process exit codes used by the command line. */
export const EXIT_OK = 0;
export const EXIT_USAGE = 64;

/** Output sinks, injected so the entry point can be tested without a process. */
export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}

export const HELP_TEXT = `Usage: chaperone [options]

Security gateway for MCP tool calls.

Options:
  -V, --version  print the version and exit
  -h, --help     print this help and exit
`;

/**
 * Fixed text on purpose: the rejected argument is never echoed back, so
 * nothing supplied by the caller can end up in the output.
 */
export const USAGE_ERROR_TEXT =
  "chaperone: unknown command or option. Run 'chaperone --help' for usage.\n";

/**
 * Runs the command line and returns the exit code.
 *
 * Only `--version` and `--help` exist so far. Anything else, including no
 * arguments at all, is a usage error: nothing is guessed or ignored.
 */
export function main(argv: readonly string[], io: CliIo): number {
  if (argv.length === 1) {
    const arg = argv[0];
    if (arg === "--version" || arg === "-V") {
      io.stdout(`${VERSION}\n`);
      return EXIT_OK;
    }
    if (arg === "--help" || arg === "-h") {
      io.stdout(HELP_TEXT);
      return EXIT_OK;
    }
  }
  io.stderr(USAGE_ERROR_TEXT);
  return EXIT_USAGE;
}
