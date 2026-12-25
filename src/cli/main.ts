import { Command, CommanderError } from "commander";

import { VERSION } from "../version.js";
import type { CliDeps } from "./deps.js";
import { EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { exitOnBrokenPipe } from "./pipes.js";
import type { RunDeps } from "./run.js";
import { runCommand } from "./run.js";
import { validateCommand } from "./validate.js";

export { EXIT_CONFIG, EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";

/**
 * Fixed text on purpose: the rejected argument is never echoed back, so
 * nothing supplied by the caller can end up in the output.
 */
export const USAGE_ERROR_TEXT =
  "chaperone: unknown command or option. Run 'chaperone --help' for usage.\n";

/** Separates the gateway's own arguments from the upstream command. */
const SEPARATOR = "--";
/** The commands that accept an upstream command after `--`. */
const COMMANDS_WITH_UPSTREAM: readonly string[] = ["run", "validate"];

const CONFIG_OPTION = "--config <path>";
const CONFIG_HELP = "configuration file (default: the CHAPERONE_CONFIG environment variable)";

interface CommandOptions {
  readonly config?: string;
}

/**
 * Runs the command line and resolves with the exit code.
 *
 * Usage errors (an unknown command or option, a missing or extra argument,
 * no command at all) exit with 64 and a fixed message on stderr. Human
 * output goes to stdout and errors go to stderr, except in `run`, where
 * stdout carries nothing but the protocol.
 */
export async function main(argv: readonly string[], deps: RunDeps): Promise<number> {
  const separator = argv.indexOf(SEPARATOR);
  const own = separator === -1 ? argv : argv.slice(0, separator);
  const upstreamCommand = separator === -1 ? undefined : argv.slice(separator + 1);
  if (
    upstreamCommand !== undefined &&
    (!COMMANDS_WITH_UPSTREAM.includes(own[0] ?? "") ||
      upstreamCommand[0] === undefined ||
      upstreamCommand[0] === "")
  ) {
    deps.stderr.write(USAGE_ERROR_TEXT);
    return EXIT_USAGE;
  }

  // A reader that goes away ends the process quietly, except in `run`, where
  // the proxy shuts the upstream down in stages instead.
  const unwatch = [
    exitOnBrokenPipe(deps.stdout, deps.exit),
    exitOnBrokenPipe(deps.stderr, deps.exit),
  ];
  const stopWatching = (): void => {
    for (const stop of unwatch.splice(0)) {
      stop();
    }
  };

  // Set by the action of the command that was named.
  const outcome = { code: Promise.resolve(EXIT_USAGE) };
  const program = new Command("chaperone")
    .description("Security gateway for MCP tool calls.")
    .version(VERSION, "-V, --version", "print the version and exit")
    .helpOption("-h, --help", "print this help and exit")
    .helpCommand(false)
    .exitOverride()
    .configureOutput({
      writeOut: (text) => {
        deps.stdout.write(text);
      },
      // Commander's own error texts repeat the offending argument. They are replaced below.
      writeErr: () => undefined,
    });

  program
    .command("run")
    .description(
      "run the gateway on stdio in front of the upstream MCP server; " +
        "a command given after -- replaces the one in the configuration",
    )
    .usage("[options] [-- <command> [args...]]")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      stopWatching();
      outcome.code = runCommand({ config: options.config, upstreamCommand }, deps);
    });

  program
    .command("validate")
    .description("check the configuration and the policy file without starting anything")
    .usage("[options] [-- <command> [args...]]")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      outcome.code = Promise.resolve(
        validateCommand({ config: options.config, upstreamCommand }, deps),
      );
    });

  try {
    program.parse(own, { from: "user" });
    return await outcome.code;
  } catch (error) {
    if (!(error instanceof CommanderError)) {
      throw error;
    }
    if (error.code === "commander.helpDisplayed" || error.code === "commander.version") {
      return EXIT_OK;
    }
    deps.stderr.write(USAGE_ERROR_TEXT);
    return EXIT_USAGE;
  }
}

export type { CliDeps };
