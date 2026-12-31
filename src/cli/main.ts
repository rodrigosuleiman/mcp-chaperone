import { Command, CommanderError, Option } from "commander";

import { APPROVAL_STATUSES } from "../approval/index.js";
import type { ApprovalStatus } from "../approval/index.js";
import { VERSION } from "../version.js";
import {
  approvalsDecideCommand,
  approvalsListCommand,
  approvalsShowCommand,
  APPROVER_TOKEN_ENV,
} from "./approvals.js";
import { approverAddCommand, approverDisableCommand, approverListCommand } from "./approver.js";
import type { ApproverDeps } from "./approver.js";
import {
  auditExportCommand,
  auditHeadCommand,
  auditTailCommand,
  auditVerifyCommand,
  DEFAULT_TAIL_EVENTS,
  EXPORT_FORMATS,
} from "./audit.js";
import type { AuditDeps } from "./audit.js";
import { dbMigrateCommand, dbStatusCommand } from "./db.js";
import type { CliDeps } from "./deps.js";
import { EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { exitOnBrokenPipe } from "./pipes.js";
import { EXPECTABLE, policyLintCommand, policyTestCommand } from "./policy.js";
import type { RunDeps } from "./run.js";
import { runCommand } from "./run.js";
import { DEFAULT_UI_HOST, DEFAULT_UI_PORT, uiCommand } from "./ui.js";
import type { UiDeps } from "./ui.js";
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

interface AuditTailCommandOptions extends CommandOptions {
  readonly lines?: string;
  readonly follow?: boolean;
  readonly json?: boolean;
}

interface AuditExportCommandOptions extends CommandOptions {
  readonly format: (typeof EXPORT_FORMATS)[number];
  readonly since?: string;
  readonly until?: string;
  readonly out?: string;
}

interface AuditVerifyCommandOptions extends CommandOptions {
  readonly expectHead?: string;
}

interface ApprovalsListCommandOptions extends CommandOptions {
  readonly status?: ApprovalStatus;
  readonly json?: boolean;
}

interface ApprovalsShowCommandOptions extends CommandOptions {
  readonly json?: boolean;
}

interface ApprovalsDecideCommandOptions extends CommandOptions {
  readonly note?: string;
}

interface UiCommandOptions extends CommandOptions {
  readonly host?: string;
  readonly port?: string;
  readonly iUnderstandNoTls?: boolean;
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
export async function main(
  argv: readonly string[],
  deps: RunDeps &
    Pick<AuditDeps, "followPause"> &
    Pick<ApproverDeps, "newToken"> &
    Pick<UiDeps, "sweepIntervalMs">,
): Promise<number> {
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

  const audit = program
    .command("audit")
    .description("read, export and verify the audit trail in the database")
    .helpCommand(false);

  audit
    .command("tail")
    .description(
      "print the most recent events, oldest first, one per line; " +
        "values that are not plain text are quoted and escaped",
    )
    .option(
      "-n, --lines <count>",
      `how many events to print (default: ${String(DEFAULT_TAIL_EVENTS)})`,
    )
    .option("--follow", "keep running and print each new event as it is recorded")
    .option("--json", "print each event as one JSON object per line, with every field")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: AuditTailCommandOptions) => {
      outcome.code = auditTailCommand(
        {
          config: options.config,
          lines: options.lines,
          follow: options.follow === true,
          json: options.json === true,
        },
        deps,
      );
    });

  audit
    .command("export")
    .description(
      "write every event, in the order they were recorded, as JSON lines or as CSV with a " +
        "header; in CSV, a cell that a spreadsheet would read as a formula gets an apostrophe in front",
    )
    .addOption(
      new Option("--format <format>", "format of the export")
        .choices(EXPORT_FORMATS)
        .makeOptionMandatory(),
    )
    .option(
      "--since <time>",
      "only events recorded at or after this time: a date (UTC) or a time with its zone",
    )
    .option("--until <time>", "only events recorded before this time")
    .option(
      "--out <file>",
      "create this file and write the export to it instead of stdout; an existing file is never replaced",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: AuditExportCommandOptions) => {
      outcome.code = auditExportCommand(
        {
          config: options.config,
          format: options.format,
          since: options.since,
          until: options.until,
          out: options.out,
        },
        deps,
      );
    });

  audit
    .command("verify")
    .description(
      "read the whole trail and check its hash chain; exits 0 when every event fits, " +
        "and 1 when one does not (its position is printed) or the trail could not be read",
    )
    .option(
      "--expect-head <hash>",
      "also require the trail to end at this hash, as 'audit head' printed it earlier: " +
        "without it, events removed from the end are not detected",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: AuditVerifyCommandOptions) => {
      // A closed pipe must not end this command with 0: it answers for itself.
      stopWatching();
      outcome.code = auditVerifyCommand(
        { config: options.config, expectHead: options.expectHead },
        deps,
      );
    });

  audit
    .command("head")
    .description(
      "print the position and the hash of the last event, to be noted outside the database " +
        "and given to 'audit verify --expect-head' later",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      outcome.code = auditHeadCommand(options.config, deps);
    });

  const approver = program
    .command("approver")
    .description("register the people who may decide approvals, list them, or disable one")
    .helpCommand(false);

  approver
    .command("add")
    .description(
      "register an approver and print its token, once: only the SHA-256 hash of the token " +
        "is kept, so it cannot be shown again",
    )
    .argument("<name>", "1 to 64 characters from a-z, 0-9 and '-'")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((name: string, options: CommandOptions) => {
      // A closed pipe must not end this command with 0: a token nobody read is taken back.
      stopWatching();
      outcome.code = approverAddCommand(options.config, name, deps);
    });

  approver
    .command("list")
    .description("print every approver, one per line: name, active or disabled, and since when")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: CommandOptions) => {
      outcome.code = approverListCommand(options.config, deps);
    });

  approver
    .command("disable")
    .description(
      "make an approver's token the token of nobody; an approver is never removed or " +
        "enabled again, and its name stays taken",
    )
    .argument("<name>", "name of the approver")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((name: string, options: CommandOptions) => {
      outcome.code = approverDisableCommand(options.config, name, deps);
    });

  const approvals = program
    .command("approvals")
    .description("list the calls that wait for or got a human decision, look at one, and decide")
    .helpCommand(false);

  approvals
    .command("list")
    .description(
      "print the most recently created approvals, newest first, one per line, with the " +
        "status each has now",
    )
    .addOption(
      new Option("--status <status>", "only the approvals that have this status now").choices(
        APPROVAL_STATUSES,
      ),
    )
    .option("--json", "print each approval as one JSON object per line, with every field")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: ApprovalsListCommandOptions) => {
      outcome.code = approvalsListCommand(
        { config: options.config, status: options.status, json: options.json === true },
        deps,
      );
    });

  approvals
    .command("show")
    .description(
      "print one approval: who asked, for which tool, under which rule, and the arguments " +
        "as they are kept, with secrets redacted",
    )
    .argument("<id>", "id of the approval")
    .option("--json", "print the approval as one JSON object, with every field")
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((id: string, options: ApprovalsShowCommandOptions) => {
      outcome.code = approvalsShowCommand(
        id,
        { config: options.config, json: options.json === true },
        deps,
      );
    });

  for (const action of ["approve", "deny"] as const) {
    approvals
      .command(action)
      .description(
        (action === "approve"
          ? "approve a pending approval: the call it covers is forwarded once"
          : "deny a pending approval: the call it covers is answered as denied") +
          `; the approver's token is read from the ${APPROVER_TOKEN_ENV} environment ` +
          "variable and is never taken from the command line",
      )
      .argument("<id>", "id of the approval")
      .option("--note <text>", "a note kept with the decision, at most 1,000 characters")
      .option(CONFIG_OPTION, CONFIG_HELP)
      .action((id: string, options: ApprovalsDecideCommandOptions) => {
        // A closed pipe must not end this command with 0: it answers for whether it decided.
        stopWatching();
        outcome.code = approvalsDecideCommand(
          action,
          id,
          { config: options.config, note: options.note },
          deps,
        );
      });
  }

  program
    .command("ui")
    .description(
      "serve the web interface approvers decide on, until the process is stopped; by " +
        "default only programs on this machine can reach it",
    )
    .option("--host <address>", `IP address to listen on (default: ${DEFAULT_UI_HOST})`)
    .option("--port <port>", `port to listen on (default: ${String(DEFAULT_UI_PORT)})`)
    .option(
      "--i-understand-no-tls",
      "listen on an address other than this machine's own, although connections are not encrypted",
    )
    .option(CONFIG_OPTION, CONFIG_HELP)
    .action((options: UiCommandOptions) => {
      // A reader that goes away does not end a daemon.
      stopWatching();
      outcome.code = uiCommand(
        {
          config: options.config,
          host: options.host,
          port: options.port,
          understandNoTls: options.iUnderstandNoTls === true,
        },
        deps,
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
