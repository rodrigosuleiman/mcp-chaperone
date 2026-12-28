import { Command, CommanderError, Option } from "commander";

import { VERSION } from "../version.js";
import { dbMigrateCommand, dbStatusCommand } from "./db.js";
import type { CliDeps } from "./deps.js";
import { EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { exitOnBrokenPipe } from "./pipes.js";
import { EXPECTABLE, policyLintCommand, policyTestCommand } from "./policy.js";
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

/** The policy commands read the policy file they are given and nothing else. */
const CONFIG_UNUSED_HELP = "accepted as by every command; this command does not read it";

interface CommandOptions {
  readonly config?: string;
}

interface PolicyTestCommandOptions extends CommandOptions {
  readonly tool: string;
  readonly args: string;
  readonly explain?: boolean;
  readonly expect?: (typeof EXPECTABLE)[number];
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

  const policy = program
    .command("policy")
    .description("check a policy file, or see what it decides about one call")
    .helpCommand(false);

  policy
    .command("lint")
    .description(
      "print warnings about rules that are valid but probably not what was meant; " +
        "exits 0 with or without warnings",
    )
    .argument("<file>", "policy file")
    .option(CONFIG_OPTION, CONFIG_UNUSED_HELP)
    .action((file: string) => {
      outcome.code = Promise.resolve(policyLintCommand(file, deps));
    });

  policy
    .command("test")
    .description(
      "evaluate one tool call against a policy file, without running anything, " +
        "and print the decision and the rule that made it",
    )
    .argument("<file>", "policy file")
    .requiredOption("--tool <name>", "name of the tool that is called")
    .requiredOption("--args <json>", "arguments of the call, as a JSON object")
    .option("--explain", "also print every rule that was looked at, and why it matched or not")
    .addOption(
      new Option(
        "--expect <action>",
        "exit 0 when the decision is this action and 1 when it is not",
      ).choices(EXPECTABLE),
    )
    .option(CONFIG_OPTION, CONFIG_UNUSED_HELP)
    .action((file: string, options: PolicyTestCommandOptions) => {
      outcome.code = Promise.resolve(
        policyTestCommand(
          file,
          {
            tool: options.tool,
            args: options.args,
            explain: options.explain === true,
            expect: options.expect,
          },
          deps,
        ),
      );
    });

  const db = program
    .command("db")
    .description("bring the schema of the audit database up to date, or see which version it is at")
    .helpCommand(false);

  db.command("migrate")
    .description(
      "apply the migrations the database is missing, each in a transaction of its own; " +
        "nothing else ever changes the schema",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      outcome.code = dbMigrateCommand(options.config, deps);
    });

  db.command("status")
    .description(
      "print the version of the database schema and the version this gateway needs; " +
        "exits 0 when they are the same and 1 when they are not",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      outcome.code = dbStatusCommand(options.config, deps);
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
