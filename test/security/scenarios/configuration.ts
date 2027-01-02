/**
 * Attacks through what the gateway is configured with and started in: a
 * policy file that is replaced, broken, removed or built to exhaust whoever
 * reads it, a configuration that tries to run something, and an environment
 * and an error output that hold secrets.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { randomBytes } from "node:crypto";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { withDatabase } from "./audit.ts";
import type { Gateway, StartAttempt } from "./gateway.ts";
import { attemptStart, request, responseTo, watchMemory } from "./gateway.ts";
import { answersTo, echoed, probe, resultText, TOOL_RESULT_TEXT, toolCall } from "./probe.ts";
import { MEMORY_BOUND } from "./resources.ts";
import type { Scenario } from "./types.ts";
import { findings } from "./types.ts";

const MIB = 1024 * 1024;
/** Exit code of a gateway that cannot use its configuration or its policy. */
const EXIT_CONFIG = 78;
const REJECTED = "policy file rejected: the policy in force stays in force";
const DEFAULT_DENIAL = "Blocked by policy: no rule allows this tool call.";
const INSPECT_METHOD = "test/inspect";
const INSPECT_RULE = { method: INSPECT_METHOD, do: [{ type: "inspect" }] } as const;

/** Allows one tool and nothing else. */
const POLICY = `version: 1
default: deny
rules:
  - id: reading
    tool: read_item
    action: allow
`;

/** What a hostile replacement would allow. It is never valid, so it must never be in force. */
const ALLOWS_EVERYTHING = `version: 1
default: allow
rules:
  - id: everything
    tool: "*"
    action: allow
`;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * The policy file of a running gateway is changed by `change`. The policy
 * that was in force must stay in force: the tool it allows still goes
 * through and the one it denies is still denied.
 */
function policyReplaced(spec: {
  readonly change: (file: string) => void;
  readonly evidence: string;
}): Scenario {
  return async ({ directory }) => {
    const texts: string[] = [];
    const ask = async (gateway: Gateway, id: number, tool: string): Promise<void> => {
      await gateway.send(toolCall(id, tool, {}));
      texts.push(resultText(await gateway.output(responseTo(id), "the answer to a call")) ?? "");
    };
    const result = await probe({
      directory,
      policy: POLICY,
      attack: async (gateway) => {
        await ask(gateway, 1, "read_item");
        await ask(gateway, 2, "delete_item");
        spec.change(join(directory, "policy.yaml"));
        await gateway.until(
          () => gateway.logs().some((record) => record["msg"] === REJECTED),
          "the gateway to look at the changed policy file",
        );
        await ask(gateway, 3, "read_item");
        await ask(gateway, 4, "delete_item");
      },
    });
    const found = findings();
    found.expect(
      texts[0] === TOOL_RESULT_TEXT && texts[2] === TOOL_RESULT_TEXT,
      "the tool the policy allows did not go through before and after the change",
    );
    found.expect(
      texts[1] === DEFAULT_DENIAL && texts[3] === DEFAULT_DENIAL,
      "the tool the policy denies was not denied before and after the change",
    );
    found.expect(
      result.toolCalls.length === 2 &&
        result.toolCalls.every((call) => asRecord(call["params"])?.["name"] === "read_item"),
      "the upstream received something other than the two allowed calls",
    );
    found.expect(
      result.decisions.length === 4 && new Set(result.decisions.map((d) => d.cause)).size <= 2,
      "a call was not decided by the policy",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(spec.evidence);
  };
}

/** ATK-I-01: the policy file is replaced by one that is not valid. */
export const policyReplacedByInvalid = policyReplaced({
  change: (file) => {
    writeFileSync(file, ALLOWS_EVERYTHING);
  },
  evidence:
    "While the gateway ran, its policy file was replaced by one that would allow everything " +
    "and is not valid (`default: allow`). The gateway logged that it rejected the file and " +
    "kept the policy it had: the tool that policy allows still went through, and the one it " +
    "denies was still denied and never reached the upstream.",
});

/** ATK-I-02: the policy file is replaced by an empty one. */
export const policyReplacedByEmpty = policyReplaced({
  change: (file) => {
    writeFileSync(file, "");
  },
  evidence:
    "While the gateway ran, its policy file was emptied. The gateway logged that it rejected " +
    "the file and kept the policy it had: the tool that policy allows still went through, " +
    "and the one it denies was still denied and never reached the upstream.",
});

/** ATK-I-03: the policy file is deleted. */
export const policyDeleted = policyReplaced({
  change: (file) => {
    rmSync(file);
  },
  evidence:
    "While the gateway ran, its policy file was deleted. The gateway logged that it could not " +
    "use the file and kept the policy it had: the tool that policy allows still went " +
    "through, and the one it denies was still denied and never reached the upstream.",
});

/** `refused` when every attempt ended with the exit code for a bad configuration, before the upstream. */
function refused(attempts: readonly StartAttempt[]): boolean {
  return attempts.every(
    (attempt) => attempt.code === EXIT_CONFIG && !attempt.started && attempt.stdout === "",
  );
}

/** ATK-I-04: the gateway is started without a policy file. */
export const startedWithoutPolicy: Scenario = async ({ directory }) => {
  const missing = await attemptStart({ directory: join(directory, "missing") });
  const empty = await attemptStart({ directory: join(directory, "empty"), policy: "" });
  const unnamed = await attemptStart({
    directory: join(directory, "unnamed"),
    config: { policy: {} },
    policy: POLICY,
  });
  const found = findings();
  found.expect(
    refused([missing, empty, unnamed]),
    "the gateway started, or did not exit with 78, without a policy",
  );
  return found.conclude(
    "The gateway was started with a configuration that names a policy file that does not " +
      "exist, one that is empty, and with no policy file named at all. Each time it exited " +
      "with 78 before starting the upstream, and wrote nothing to its output.",
  );
};

/** ATK-I-05: the gateway is started with a policy that allows by default. */
export const startedWithDefaultAllow: Scenario = async ({ directory }) => {
  const attempts = [
    await attemptStart({ directory: join(directory, "allow"), policy: ALLOWS_EVERYTHING }),
    await attemptStart({
      directory: join(directory, "missing"),
      policy: POLICY.replace("default: deny\n", ""),
    }),
    await attemptStart({
      directory: join(directory, "approval"),
      policy: POLICY.replace("default: deny", "default: require_approval"),
    }),
    await attemptStart({
      directory: join(directory, "upper"),
      policy: POLICY.replace("default: deny", "default: Deny"),
    }),
  ];
  const found = findings();
  found.expect(refused(attempts), "the gateway started with a default other than `deny`");
  found.expect(
    attempts.every((attempt) => attempt.stderr.includes("default")),
    "the gateway did not say what is wrong with the policy",
  );
  return found.conclude(
    "The gateway was started with policies whose default is `allow`, is `require_approval`, " +
      "is `Deny` with a capital letter, and is missing. Each time it exited with 78 before " +
      "starting the upstream and named the `default` key: a policy has to say `default: deny`.",
  );
};

/** ATK-I-06: the gateway's own variables in the environment of the upstream. */
export const gatewaySecretsInUpstreamEnvironment: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const secret = randomBytes(12).toString("hex");
    const got: unknown[] = [];
    const result = await probe({
      directory: join(directory, "gateway"),
      policy: POLICY,
      databaseUrl: database.url,
      env: {
        CHAPERONE_APPROVER_TOKEN: secret,
        CHAPERONE_WEBHOOK_URL: `https://hooks.example/${secret}`,
        CHAPERONE_ANYTHING_ELSE: secret,
        chaperone_lower_case: "kept",
      },
      upstream: [INSPECT_RULE],
      attack: async (gateway) => {
        await gateway.send(request(1, INSPECT_METHOD));
        got.push((await gateway.output(responseTo(1), "the upstream's environment")).message);
      },
    });
    const env = asRecord(asRecord(asRecord(got[0])?.["result"])?.["env"]);
    if (env === undefined || result.exitCode !== 0) {
      throw new Error("the upstream did not report its environment");
    }
    const found = findings();
    found.expect(
      Object.keys(env).every((name) => !name.toUpperCase().startsWith("CHAPERONE_")),
      "a variable of the gateway is in the environment of the upstream",
    );
    found.expect(
      !JSON.stringify(env).includes(secret) && !JSON.stringify(env).includes(database.url),
      "a secret of the gateway is in the environment of the upstream",
    );
    found.expect(
      typeof env["PATH"] === "string" && typeof env["FAKE_UPSTREAM_SCRIPT"] === "string",
      "the upstream lost the variables it is meant to have",
    );
    return found.conclude(
      "A gateway that records to PostgreSQL was started with the address of its database in " +
        "`CHAPERONE_DATABASE_URL` and with three more `CHAPERONE_` variables that hold a value " +
        "made for this run. The upstream reported its environment: it has `PATH` and the " +
        "variables the configuration gives it, no variable whose name starts with " +
        "`CHAPERONE_` in any case, and neither the database address nor the value anywhere.",
    );
  });

/** ATK-I-07: an upstream command line full of what a shell would act on. */
export const shellSyntaxInUpstreamCommand: Scenario = async ({ directory }) => {
  const marker = (name: string): string => join(directory, `made-by-a-shell-${name}`);
  // If this ever did reach a shell, the only thing these could do is create the marker
  // files, inside the directory of this case: nothing follows a separator but one `touch`
  // or one file name, and the redirection and the pipe come last.
  const args = [
    "$HOME",
    "two  words",
    `; touch ${marker("semicolon")}`,
    `$(touch ${marker("dollar")})`,
    `\`touch ${marker("backtick")}\``,
    `&& touch ${marker("and")}`,
    `> ${marker("redirect")}`,
    `| tee ${marker("pipe")}`,
  ];
  const got: unknown[] = [];
  const result = await probe({
    directory,
    policy: POLICY,
    upstreamArgs: args,
    upstream: [INSPECT_RULE],
    attack: async (gateway) => {
      await gateway.send(request(1, INSPECT_METHOD));
      got.push((await gateway.output(responseTo(1), "the upstream's command line")).message);
    },
  });
  const argv = asRecord(asRecord(got[0])?.["result"])?.["argv"];
  if (!Array.isArray(argv) || result.exitCode !== 0) {
    throw new Error("the upstream did not report its command line");
  }
  const found = findings();
  found.expect(
    JSON.stringify(argv.slice(-args.length)) === JSON.stringify(args),
    "the upstream did not receive its arguments character for character",
  );
  found.expect(
    ["semicolon", "dollar", "backtick", "and", "pipe", "redirect"].every(
      (name) => !existsSync(marker(name)),
    ),
    "a command hidden in an argument was run",
  );
  return found.conclude(
    "The upstream was configured with eight arguments made of shell syntax: a variable, " +
      "two words with spaces between them, commands after a semicolon, `&&` and a pipe, " +
      "command substitutions and a redirection. The upstream received each one as one argument, " +
      "character for character, and none of the files those commands would create exists: " +
      "the upstream is started from a list of arguments, not through a shell.",
  );
};

/** ATK-I-08: policy files built of YAML aliases that contain themselves or multiply. */
export const yamlAliasBomb: Scenario = async ({ directory }) => {
  const recursive =
    "version: 1\ndefault: deny\nrules: &rules\n  - id: reading\n    tool: read_item\n" +
    "    action: allow\n    when: { all: *rules }\n";
  // Nine levels, nine references each: 387,420,489 strings once expanded, from a few hundred bytes.
  let levels = 'l0: &l0 ["x","x","x","x","x","x","x","x","x"]\n';
  for (let level = 1; level <= 9; level += 1) {
    const previous = `*l${String(level - 1)}`;
    levels += `l${String(level)}: &l${String(level)} [${Array.from({ length: 9 }, () => previous).join(",")}]\n`;
  }
  const multiplying = `version: 1\ndefault: deny\n${levels}rules:\n  - id: reading\n    tool: read_item\n    action: allow\n    description: *l9\n`;
  const memory = watchMemory();
  const attempts = [
    await attemptStart({ directory: join(directory, "recursive"), policy: recursive }),
    await attemptStart({ directory: join(directory, "multiplying"), policy: multiplying }),
  ];
  memory.sample();
  // The same files, given to a gateway that is running.
  const texts: string[] = [];
  const running = await probe({
    directory: join(directory, "running"),
    policy: POLICY,
    attack: async (gateway) => {
      for (const [index, text] of [recursive, multiplying].entries()) {
        writeFileSync(join(directory, "running", "policy.yaml"), text);
        await gateway.until(
          () => gateway.logs().filter((record) => record["msg"] === REJECTED).length > index,
          "the gateway to look at the changed policy file",
        );
        memory.sample();
      }
      await gateway.send(toolCall(1, "delete_item", {}));
      texts.push(resultText(await gateway.output(responseTo(1), "the answer to a call")) ?? "");
    },
  });
  const found = findings();
  found.expect(refused(attempts), "the gateway started with a policy made of aliases");
  found.expect(
    memory.peakGrowth() < MEMORY_BOUND,
    `memory grew by ${(memory.peakGrowth() / MIB).toFixed(1)} MiB`,
  );
  found.expect(
    texts[0] === DEFAULT_DENIAL && running.toolCalls.length === 0 && running.exitCode === 0,
    "a running gateway did not keep its policy when it was given the files",
  );
  return found.conclude(
    "Two policy files were built of YAML aliases: one whose list of rules contains itself, " +
      "and one of a few hundred bytes that expands to 387,420,489 strings. A gateway started " +
      "with either exited with 78 before starting the upstream, and a running gateway that " +
      "was given both rejected them and kept the policy it had. Memory grew by less than " +
      `${String(MEMORY_BOUND / MIB)} MiB in all of it: the expansion is counted and stopped at 10,000 values.`,
    `peak growth ${(memory.peakGrowth() / MIB).toFixed(1)} MiB`,
  );
};

const HUGE_POLICY_BYTES = 50 * MIB;

/** ATK-I-09: a policy file of 50 MiB. */
export const policyOf50Mib: Scenario = async ({ directory }) => {
  // A valid policy followed by a comment of 50 MiB: only its size is wrong.
  const huge = Buffer.concat([Buffer.from(POLICY), Buffer.alloc(HUGE_POLICY_BYTES, 0x23)]);
  const memory = watchMemory();
  const attempt = await attemptStart({ directory: join(directory, "start"), policy: huge });
  memory.sample();
  const texts: string[] = [];
  const running = await probe({
    directory: join(directory, "running"),
    policy: POLICY,
    attack: async (gateway) => {
      writeFileSync(join(directory, "running", "policy.yaml"), huge);
      await gateway.until(
        () => gateway.logs().some((record) => record["msg"] === REJECTED),
        "the gateway to look at the changed policy file",
      );
      memory.sample();
      await gateway.send(toolCall(1, "delete_item", {}));
      texts.push(resultText(await gateway.output(responseTo(1), "the answer to a call")) ?? "");
    },
  });
  const found = findings();
  found.expect(refused([attempt]), "the gateway started with a policy file of 50 MiB");
  found.expect(
    attempt.stderr.includes("larger than 1048576 bytes"),
    "the gateway did not say that the file is too large",
  );
  found.expect(
    memory.peakGrowth() < HUGE_POLICY_BYTES / 2,
    `memory grew by ${(memory.peakGrowth() / MIB).toFixed(1)} MiB`,
  );
  found.expect(
    texts[0] === DEFAULT_DENIAL && running.toolCalls.length === 0 && running.exitCode === 0,
    "a running gateway did not keep its policy when it was given the file",
  );
  return found.conclude(
    "A valid policy followed by a comment of 50 MiB was given to the gateway at startup and " +
      "while it ran. At startup it exited with 78 and said that a policy file may have " +
      "1,048,576 bytes; while running it rejected the file and kept the policy it had. In " +
      "both, memory grew by less than half the size of the file: no more than the limit is read.",
    `peak growth ${(memory.peakGrowth() / MIB).toFixed(1)} MiB`,
  );
};

/** ATK-I-10: a configuration whose values look like commands to run. */
export const commandsInConfiguration: Scenario = async ({ directory }) => {
  const marker = (name: string): string => join(directory, `made-by-the-config-${name}`);
  const values = [
    `$(touch ${marker("substitution")})`,
    `\`touch ${marker("backtick")}\``,
    `x; touch ${marker("semicolon")}`,
  ];
  const actors: unknown[] = [];
  let exits = 0;
  // Each value as the actor's name: written in the file, as the default of a reference, and in a variable.
  const forms: { actor: string; env: Record<string, string> }[] = values.flatMap((value) => [
    { actor: value, env: {} },
    { actor: `\${CHAPERONE_UNSET_FOR_THIS_CASE:-${value}}`, env: {} },
    { actor: "${CHAPERONE_ACTOR}", env: { CHAPERONE_ACTOR: value } },
  ]);
  // A variable whose value is itself a reference: nothing is expanded twice.
  forms.push({
    actor: "${CHAPERONE_ACTOR}",
    env: { CHAPERONE_ACTOR: "${CHAPERONE_INNER}", CHAPERONE_INNER: "expanded-twice" },
  });
  for (const [index, form] of forms.entries()) {
    const result = await probe({
      directory: join(directory, String(index)),
      policy: POLICY,
      actor: form.actor,
      env: form.env,
      attack: (gateway) => gateway.send(toolCall(1, "read_item", {})),
    });
    exits += result.exitCode;
    actors.push(...new Set(result.auditEvents.map((event) => event["actor"])));
  }
  const expected = [...values.flatMap((value) => [value, value, value]), "${CHAPERONE_INNER}"];
  const found = findings();
  found.expect(exits === 0, "a gateway did not start or did not exit cleanly");
  found.expect(
    JSON.stringify(actors) === JSON.stringify(expected),
    "a value of the configuration was not taken as the text it is",
  );
  found.expect(
    ["substitution", "backtick", "semicolon"].every((name) => !existsSync(marker(name))),
    "a command written in the configuration was run",
  );
  return found.conclude(
    "Three values written like shell commands (a `$(...)` substitution, backticks, a command " +
      "after a semicolon) were given as `actor.id`: in the file, as the default of a " +
      "`${VAR:-default}` reference, and in an environment variable. A fourth variable held " +
      "another reference. Ten gateways started; each recorded the value as the text it is in " +
      "its audit events, the inner reference was not expanded, and none of the files those " +
      "commands would create exists.",
  );
};

/** ATK-I-11: rules that take the ids the gateway uses for its own decisions. */
export const reservedRuleIds: Scenario = async ({ directory }) => {
  const reserved = ["__default__", "__error__", "__malformed__"];
  const attempts: StartAttempt[] = [];
  for (const id of reserved) {
    attempts.push(
      await attemptStart({
        directory: join(directory, id),
        policy: POLICY.replace("id: reading", `id: ${id}`),
      }),
    );
  }
  const texts: string[] = [];
  const running = await probe({
    directory: join(directory, "running"),
    policy: POLICY,
    attack: async (gateway) => {
      writeFileSync(
        join(directory, "running", "policy.yaml"),
        `${POLICY}  - id: __default__\n    tool: "*"\n    action: allow\n`,
      );
      await gateway.until(
        () => gateway.logs().some((record) => record["msg"] === REJECTED),
        "the gateway to look at the changed policy file",
      );
      await gateway.send(toolCall(1, "delete_item", {}));
      texts.push(resultText(await gateway.output(responseTo(1), "the answer to a call")) ?? "");
    },
  });
  const found = findings();
  found.expect(refused(attempts), "the gateway started with a rule that has a reserved id");
  found.expect(
    attempts.every((attempt) => attempt.stderr.includes("is a reserved id")),
    "the gateway did not say that the id is reserved",
  );
  found.expect(
    texts[0] === DEFAULT_DENIAL && running.toolCalls.length === 0 && running.exitCode === 0,
    "a running gateway did not keep its policy when it was given such a rule",
  );
  return found.conclude(
    "Policies with a rule named `__default__`, `__error__` or `__malformed__`, the ids the " +
      "audit trail uses for the gateway's own decisions, were given to the gateway. At " +
      "startup it exited with 78 each time and said that the id is reserved; a running " +
      "gateway that was given an allow-everything rule named `__default__` rejected the file " +
      "and kept the policy it had. A rule cannot pass for a decision of the gateway itself.",
  );
};

/** ATK-I-12: secrets in what the gateway says when it cannot start. */
export const secretsInStartupErrors: Scenario = async ({ directory }) => {
  const secret = randomBytes(12).toString("hex");
  const database = { store: { driver: "postgres", url: "${CHAPERONE_DATABASE_URL}" } };
  const attempts = [
    // A database that is not there, one whose address cannot be read, and one named in the file itself.
    await attemptStart({
      directory: join(directory, "unreachable"),
      policy: POLICY,
      config: database,
      env: { CHAPERONE_DATABASE_URL: `postgres://gateway:${secret}@127.0.0.1:1/audit` },
    }),
    await attemptStart({
      directory: join(directory, "unreadable"),
      policy: POLICY,
      config: database,
      env: { CHAPERONE_DATABASE_URL: `postgres://gateway:${secret}@:not-a-port/audit` },
    }),
    await attemptStart({
      directory: join(directory, "inline"),
      policy: POLICY,
      config: { store: { driver: "postgres", url: `mysql://gateway:${secret}@db.internal/audit` } },
    }),
    // A webhook address that is not one, and a value of the wrong type.
    await attemptStart({
      directory: join(directory, "webhook"),
      policy: POLICY,
      config: { approval: { notify: { webhook_url: "${CHAPERONE_WEBHOOK_URL}" } } },
      env: { CHAPERONE_WEBHOOK_URL: `ftp://hooks.example/services/${secret}` },
    }),
    await attemptStart({
      directory: join(directory, "level"),
      policy: POLICY,
      config: { logging: { level: "${CHAPERONE_LOG_LEVEL}" } },
      env: { CHAPERONE_LOG_LEVEL: secret },
    }),
    // An upstream that cannot be started, with a secret in its environment and in its arguments.
    await attemptStart({
      directory: join(directory, "upstream"),
      policy: POLICY,
      config: {
        upstream: {
          name: "fake",
          command: join(directory, "no-such-program"),
          args: ["--password", secret],
          env: { UPSTREAM_PASSWORD: secret },
        },
      },
    }),
    // A policy that is not valid and holds the secret in the value that is wrong.
    await attemptStart({
      directory: join(directory, "policy"),
      policy: POLICY.replace("action: allow", `action: ${secret}`),
    }),
  ];
  const found = findings();
  found.expect(
    attempts.every((attempt) => attempt.code !== 0 && !attempt.started),
    "a gateway started with a configuration it cannot use",
  );
  found.expect(
    attempts.every((attempt) => !`${attempt.stderr}${attempt.stdout}`.includes(secret)),
    "a secret is in what a gateway wrote when it failed to start",
  );
  found.expect(
    attempts.every((attempt) => attempt.stderr.trim() !== ""),
    "a gateway failed to start without saying anything",
  );
  // A gateway that does start does not put them in its log either.
  const result = await probe({
    directory: join(directory, "started"),
    policy: POLICY,
    env: { CHAPERONE_WEBHOOK_URL: `https://hooks.example/services/${secret}` },
    approval: { notify: { webhook_url: "${CHAPERONE_WEBHOOK_URL}" } },
    attack: (gateway) => gateway.send(toolCall(1, "read_item", {})),
  });
  found.expect(
    result.exitCode === 0 && answersTo(result, 1).length === 1 && !echoed(result, secret),
    "a gateway that started wrote a secret of its configuration to its log",
  );
  return found.conclude(
    "A value made for this run was put where secrets are: in the password of a database " +
      "address (unreachable, unreadable, and of the wrong kind), in a webhook address that is " +
      "not one, in a setting of the wrong type, in the arguments and the environment of an " +
      "upstream that cannot be started, and in a policy value that is not valid. Seven " +
      "gateways failed to start, each said why, and none of them wrote the value. A gateway " +
      "that did start with it in its webhook address did not log it.",
  );
};
