import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { EXIT_CONFIG, EXIT_ERROR, EXIT_OK, EXIT_USAGE, main } from "../../../src/cli/main.js";
import { loadConfig, parseYaml } from "../../../src/config/index.js";
import { configFileSchema } from "../../../src/config/schema.js";
import type { JsonValue } from "../../../src/policy/index.js";
import { evaluate, lintPolicy, loadPolicy } from "../../../src/policy/index.js";
import {
  MAX_MESSAGE_LENGTH,
  MAX_RULES,
  NORMALIZERS,
  OPERATORS,
  policyFileSchema,
} from "../../../src/policy/schema.js";
import { BUILT_IN_KEY_PATTERNS } from "../../../src/redaction/index.js";
import { fakeProcess } from "../cli/support.js";
import { CATEGORIES, loadCases } from "../../security/lib/cases.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";
import { codeBlocks, headingsOf, pathOf, read, section, tableRows } from "./support.ts";

const POLICY = read("docs/policy-reference.md");
const CONFIGURATION = read("docs/configuration.md");
const COMMANDS = read("docs/commands.md");
const TOOL_CALLS = read("docs/tool-calls.md");

const directory = mkdtempSync(join(tmpdir(), "reference-test-"));
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

let counter = 0;
function fileWith(text: string, name?: string): string {
  counter += 1;
  const path = join(directory, name ?? `file-${String(counter)}.yaml`);
  writeFileSync(path, text);
  return path;
}

interface Inner {
  readonly _zod: {
    readonly def: {
      readonly type: string;
      readonly shape?: Record<string, Inner>;
      readonly element?: Inner;
      readonly innerType?: Inner;
    };
  };
}

/** The path of every setting a schema takes: `a.b` for a key of a mapping, `a[]` for its items. */
function settingsOf(schema: Inner, prefix = ""): string[] {
  const { type, shape, element, innerType } = schema._zod.def;
  if (type === "object" && shape !== undefined) {
    return Object.entries(shape).flatMap(([key, value]) =>
      settingsOf(value, prefix === "" ? key : `${prefix}.${key}`),
    );
  }
  if (type === "array" && element?._zod.def.type === "object") {
    return settingsOf(element, `${prefix}[]`);
  }
  return innerType === undefined ? [prefix] : settingsOf(innerType, prefix);
}

/** The path of every value that is not a mapping in a parsed YAML document. */
function leavesOf(value: unknown, prefix = ""): string[] {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const entries = Object.entries(value);
    // An empty mapping is a value of its own (`env: {}`).
    return entries.length === 0
      ? [prefix]
      : entries.flatMap(([key, inner]) =>
          leavesOf(inner, prefix === "" ? key : `${prefix}.${key}`),
        );
  }
  return [prefix];
}

function parsed(text: string): unknown {
  const outcome = parseYaml(text);
  if (!outcome.ok) {
    throw new Error("the block is not YAML");
  }
  return outcome.document.value;
}

describe("the policy reference", () => {
  it("names every operator and every normalizer there is", () => {
    for (const name of [...OPERATORS, ...NORMALIZERS]) {
      expect(POLICY, name).toContain(`\`${name}\``);
    }
    const normalizers = tableRows(section(POLICY, "Policy file"))
      .map((cells) => cells[0] ?? "")
      .filter((cell) => NORMALIZERS.some((name) => cell === `\`${name}\``));
    expect(normalizers.sort()).toEqual(NORMALIZERS.map((name) => `\`${name}\``).sort());
  });

  it("names every warning of the lint, and no other", () => {
    const source = read("src/policy/lint.ts");
    const union = source.slice(
      source.indexOf("export type LintCode ="),
      source.indexOf(";", source.indexOf("export type LintCode =")),
    );
    const codes = [...union.matchAll(/"([a-z_]+)"/g)].map((match) => match[1] ?? "");
    expect(codes.length).toBeGreaterThanOrEqual(8);
    const listed = tableRows(section(POLICY, "Checking a policy"))
      .map((cells) => cells[0] ?? "")
      .filter((cell) => /^`[a-z_]+`$/.test(cell))
      .map((cell) => cell.slice(1, -1));
    expect(listed).toEqual(codes);
  });

  it("lists every key a policy file takes, and no other", () => {
    const keys = tableRows(section(POLICY, "Policy file"))
      .map((cells) => cells[0] ?? "")
      .filter((cell) => /^`(version|default|settings|rules)\b/.test(cell))
      .map((cell) => cell.slice(1, -1));
    expect(keys.filter((key) => key !== "rules").sort()).toEqual(
      settingsOf(policyFileSchema).sort(),
    );
    expect(keys).toContain("rules");
  });

  it("gives the limits the loader has", () => {
    const flat = POLICY.replace(/\s+/g, " ");
    expect(flat).toContain(`at most ${String(MAX_RULES)}`);
    expect(flat).toContain(`at most ${String(MAX_MESSAGE_LENGTH)} characters`);
  });

  it("shows only policies that load", () => {
    const blocks = codeBlocks(POLICY, "yaml");
    const whole = blocks.filter((block) => block.startsWith("version: 1\n"));
    const rules = blocks.filter((block) => block.startsWith("- id: "));
    const settings = blocks.filter((block) => block.startsWith("settings:\n"));
    expect(whole.length + rules.length + settings.length).toBe(blocks.length);
    expect(whole).toHaveLength(1);
    expect(rules).toHaveLength(1);
    expect(settings).toHaveLength(1);
    for (const block of whole) {
      expect(loadPolicy(fileWith(block)).rules.length).toBeGreaterThan(0);
    }
    for (const block of settings) {
      expect(loadPolicy(fileWith(`version: 1\ndefault: deny\n${block}rules: []\n`)).rules).toEqual(
        [],
      );
    }
  });

  it("shows, for what a reviewer has to read, rules that do what the text says", () => {
    const [rules = ""] = codeBlocks(POLICY, "yaml").filter((block) => block.startsWith("- id: "));
    const policy = loadPolicy(
      fileWith(`version: 1\ndefault: deny\nrules:\n${rules.replace(/^/gm, "  ")}`),
    );
    const decide = (sql: string): string =>
      evaluate(policy, { tool: "query", arguments: { sql } }).ruleId;
    expect(decide(`delete from t where id in (${"1,".repeat(100)}1)`)).toBe(
      "short-writes-need-approval",
    );
    expect(decide(`delete from t where id in (${"1,".repeat(600)}1)`)).toBe("nothing-else");
    // A thousand characters, each at its longest in JSON, stay below the default limit.
    const longest = JSON.stringify({ sql: "\u0001".repeat(1000) });
    expect(Buffer.byteLength(longest)).toBeLessThan(8192);
    expect(POLICY.replace(/\s+/g, " ")).toContain("1,000 characters are at most 6,000 bytes");
    expect(lintPolicy(policy).map((warning) => warning.code)).toEqual([]);
  });

  it("names the example policies that exist", () => {
    const examples = readdirSync(pathOf("examples/policies"))
      .filter((name) => name.endsWith(".yaml"))
      .sort();
    expect(examples).toEqual(["filesystem-sandbox.yaml", "github.yaml", "postgres-readonly.yaml"]);
    for (const name of examples) {
      expect(POLICY).toContain(`\`${name}\``);
    }
  });
});

describe("the example policies", () => {
  const EXAMPLES = read("examples/policies/README.md");

  it.each(["postgres-readonly.yaml", "filesystem-sandbox.yaml"])(
    "%s is the reference policy of the security suite, byte for byte",
    (name) => {
      expect(read(`examples/policies/${name}`)).toBe(read(`test/security/policies/${name}`));
    },
  );

  it("are all in the table of their README, which says what was not tried", () => {
    expect(
      tableRows(EXAMPLES)
        .map((cells) => cells[0] ?? "")
        .sort(),
    ).toEqual(["`filesystem-sandbox.yaml`", "`github.yaml`", "`postgres-readonly.yaml`"]);
    expect(EXAMPLES.replace(/\s+/g, " ")).toContain("was not tried against a real server");
    expect(read("examples/policies/github.yaml")).toContain("was not tried against a real one");
  });

  describe("github.yaml", () => {
    const policy = loadPolicy(pathOf("examples/policies/github.yaml"));
    const decide = (tool: string, args: Record<string, JsonValue> = {}): string => {
      const { action, ruleId } = evaluate(policy, { tool, arguments: args });
      return `${action} (${ruleId})`;
    };

    it("draws the one warning it says it draws", () => {
      expect(lintPolicy(policy).map((warning) => `${warning.ruleId}: ${warning.code}`)).toEqual([
        "reading: allow_without_condition",
      ]);
    });

    it("allows reading, holds changes in the one organization and denies the rest", () => {
      expect(decide("get_file_contents", { owner: "anyone" })).toBe("allow (reading)");
      expect(decide("list_issues")).toBe("allow (reading)");
      expect(decide("search_code")).toBe("allow (reading)");
      expect(decide("create_issue", { owner: "example-org", repo: "r" })).toBe(
        "require_approval (changes-in-our-organization)",
      );
      expect(decide("push_files", { owner: "example-org" })).toBe(
        "require_approval (changes-in-our-organization)",
      );
      expect(decide("create_issue", { owner: "Example-Org" })).toBe("deny (__default__)");
      expect(decide("create_issue", { owner: ["example-org"] })).toBe("deny (__default__)");
      expect(decide("create_issue")).toBe("deny (__default__)");
      expect(decide("fork_repository", { owner: "example-org" })).toBe("deny (__default__)");
    });

    it("denies what cannot be undone before any wider rule is asked", () => {
      expect(decide("delete_file", { owner: "example-org" })).toBe(
        "deny (nothing-that-cannot-be-undone)",
      );
      expect(decide("merge_pull_request", { owner: "example-org" })).toBe(
        "deny (nothing-that-cannot-be-undone)",
      );
    });
  });
});

describe("the configuration reference", () => {
  const every = section(CONFIGURATION, "Every setting");
  const [block = ""] = codeBlocks(every, "yaml");
  const env = {
    CHAPERONE_ACTOR: "alice",
    CHAPERONE_DATABASE_URL: "postgres://localhost/chaperone",
    CHAPERONE_WEBHOOK_URL: "https://hooks.example.com/services/x",
  };

  it("shows a file with every setting there is, and no other", () => {
    expect(leavesOf(parsed(block)).sort()).toEqual(settingsOf(configFileSchema).sort());
  });

  it("shows a file the gateway takes", () => {
    fileWith("version: 1\ndefault: deny\nrules: []\n", "policy.yaml");
    const loaded = loadConfig({ path: fileWith(block, "every.yaml"), env });
    expect(loaded.actor.id).toBe("alice");
    expect(loaded.upstream.cwd).toBe(directory);
  });

  it("shows every setting that has a default at its default", () => {
    fileWith("version: 1\ndefault: deny\nrules: []\n", "policy.yaml");
    const shown = loadConfig({ path: fileWith(block, "shown.yaml"), env });
    const minimal = loadConfig({
      path: fileWith(
        [
          "version: 1",
          "upstream: { name: postgres, command: npx }",
          "policy: { path: ./policy.yaml }",
          "actor: { id: alice }",
          "store: { url: postgres://localhost/chaperone }",
          "approval: { notify: { webhook_url: https://hooks.example.com/services/x } }",
          "",
        ].join("\n"),
        "minimal.yaml",
      ),
      env: {},
    });
    // What the file with everything sets and a default does not give: where the upstream starts.
    expect({ ...shown, file: "", upstream: { ...shown.upstream, cwd: undefined } }).toEqual({
      ...minimal,
      file: "",
    });
  });

  it("names the settings that have to be there", () => {
    expect(every.replace(/\s+/g, " ")).toContain(
      "Only `version`, `upstream.name`, `policy.path` and `actor.id` have to be there",
    );
    fileWith("version: 1\ndefault: deny\nrules: []\n", "policy.yaml");
    const required = [
      "version: 1",
      "upstream: { name: postgres, command: npx }",
      "policy: { path: ./policy.yaml }",
      "actor: { id: alice }",
      "store: { driver: memory }",
    ];
    expect(
      loadConfig({ path: fileWith(required.join("\n") + "\n", "required.yaml"), env: {} }).store,
    ).toEqual({ driver: "memory" });
    for (const [index, line] of required.slice(0, 4).entries()) {
      const without = required.filter((other) => other !== line);
      expect(
        () => loadConfig({ path: fileWith(without.join("\n") + "\n", "without.yaml"), env: {} }),
        String(index),
      ).toThrow();
    }
  });

  it("lists the key patterns that are built in, and says how they match", () => {
    const redacted = CONFIGURATION.slice(CONFIGURATION.indexOf("\n### What is redacted\n"));
    for (const pattern of BUILT_IN_KEY_PATTERNS) {
      expect(redacted, pattern).toContain(`\`${pattern}\``);
    }
    const flat = redacted.replace(/\s+/g, " ");
    expect(flat).toContain("A pattern is searched for **anywhere** in the name");
    expect(flat).toContain("without regard to case");
  });

  it("has a section for the database, and one for telling approvers", () => {
    expect(
      headingsOf(CONFIGURATION)
        .filter(({ level }) => level === 2)
        .map(({ text }) => text),
    ).toEqual(["The configuration file", "Every setting", "The database", "Telling approvers"]);
  });
});

interface Help {
  readonly commands: readonly string[];
  readonly options: readonly string[];
}

async function helpOf(path: readonly string[]): Promise<Help> {
  const process = fakeProcess();
  expect(await main([...path, "--help"], process.deps)).toBe(EXIT_OK);
  const text = process.stdout();
  const part = (title: string): string => {
    const start = text.indexOf(`\n${title}:\n`);
    if (start === -1) {
      return "";
    }
    const body = text.slice(start + title.length + 3);
    const end = body.indexOf("\n\n");
    return end === -1 ? body : body.slice(0, end);
  };
  return {
    commands: [...part("Commands").matchAll(/^ {2}([a-z]+)\b/gm)].map((match) => match[1] ?? ""),
    options: [...part("Options").matchAll(/(?<![\w'-])--[a-z][a-z-]*/g)]
      .map((match) => match[0])
      .filter((option) => option !== "--help" && option !== "--version"),
  };
}

/** Every command that does something, as the words after `chaperone`, with its options. */
async function leaves(path: readonly string[] = []): Promise<[string, readonly string[]][]> {
  const help = await helpOf(path);
  if (help.commands.length === 0) {
    return [[path.join(" "), help.options]];
  }
  const below = await Promise.all(help.commands.map((command) => leaves([...path, command])));
  return below.flat();
}

describe("the command reference", () => {
  /** Where each group of commands is described. */
  const describedIn = (command: string): string => {
    if (command.startsWith("policy ")) {
      return section(POLICY, "Checking a policy");
    }
    if (command.startsWith("db ")) {
      return section(CONFIGURATION, "The database") + COMMANDS;
    }
    return COMMANDS;
  };

  it("names every command there is, in its table and where it is described", async () => {
    const all = await leaves();
    expect(all.map(([command]) => command)).toEqual([
      "run",
      "validate",
      "policy lint",
      "policy test",
      "db migrate",
      "db status",
      "audit tail",
      "audit export",
      "audit verify",
      "audit head",
      "approver add",
      "approver list",
      "approver disable",
      "approvals list",
      "approvals show",
      "approvals approve",
      "approvals deny",
      "ui",
    ]);
    const table = tableRows(COMMANDS.slice(0, COMMANDS.indexOf("\n## ")))
      .map((cells) => cells[0] ?? "")
      .join(" ");
    for (const [command] of all) {
      const [group = "", name] = command.split(" ");
      expect(table, command).toContain(`\`chaperone ${group}`);
      if (name !== undefined) {
        expect(table, command).toMatch(new RegExp(`\`(chaperone ${group} )?${name}\\b`));
      }
      const text = describedIn(command);
      expect(
        text.includes(`chaperone ${command}`) || text.includes(`\`${command}\``),
        command,
      ).toBe(true);
    }
  });

  it("names every option of every command where the command is described", async () => {
    const missing: string[] = [];
    for (const [command, options] of await leaves()) {
      for (const option of options) {
        if (!describedIn(command).includes(option)) {
          missing.push(`${command} ${option}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });

  it("gives the exit codes the commands have", () => {
    const codes = tableRows(
      section(`\n## Top\n${COMMANDS.slice(0, COMMANDS.indexOf("\n## "))}`, "Top"),
    )
      .map((cells) => cells[0] ?? "")
      .filter((cell) => /^`\d+`$/.test(cell));
    expect(codes).toEqual(
      [EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_CONFIG].map((code) => `\`${String(code)}\``),
    );
  });

  it("has a section for each thing a person does with the commands", () => {
    expect(
      headingsOf(COMMANDS)
        .filter(({ level }) => level === 2)
        .map(({ text }) => text),
    ).toEqual([
      "Running the gateway",
      "Reading and verifying the trail",
      "Approvers",
      "Deciding an approval",
      "The web interface",
    ]);
  });
});

describe("the account of what happens to a tool call", () => {
  it("has the call, the approval and the trail, in that order", () => {
    expect(headingsOf(TOOL_CALLS).map(({ level, text }) => `${"#".repeat(level)} ${text}`)).toEqual(
      [
        "# What the gateway does with a tool call",
        "## What happens to a tool call",
        "### Messages that could be read in two ways",
        "## Calls that require approval",
        "### The same call again",
        "## The audit trail",
      ],
    );
  });
});

describe("the decision records", () => {
  const INDEX = read("docs/adr/README.md");
  const files = readdirSync(pathOf("docs/adr"))
    .filter((name) => /^\d{4}-.+\.md$/.test(name) && !name.startsWith("0000-"))
    .sort();

  it("are the eight the index lists, all accepted", () => {
    expect(files.map((name) => name.slice(0, 4))).toEqual([
      "0001",
      "0002",
      "0003",
      "0004",
      "0005",
      "0006",
      "0007",
      "0008",
    ]);
    expect(tableRows(INDEX).map((cells) => cells[0])).toEqual(
      files.map((name) => `[${name.slice(0, 4)}](${name})`),
    );
    expect(tableRows(INDEX).map((cells) => cells[2])).toEqual(files.map(() => "Accepted"));
  });

  it.each(files)("%s has a context, a decision, the alternatives and the consequences", (name) => {
    const record = read(`docs/adr/${name}`);
    const headings = headingsOf(record);
    expect(headings[0]?.text).toMatch(new RegExp(`^ADR-${name.slice(0, 4)}: .+`));
    expect(headings.filter(({ level }) => level === 2).map(({ text }) => text)).toEqual([
      "Context",
      "Decision",
      "Alternatives considered",
      "Consequences",
    ]);
    for (const heading of ["Context", "Decision", "Alternatives considered", "Consequences"]) {
      expect(section(record, heading).trim().length, heading).toBeGreaterThan(200);
    }
    expect(record).toMatch(/Status:\*{0,2} Accepted/);
  });
});

describe("the roadmap", () => {
  const ROADMAP = read("docs/roadmap.md");
  const cases = loadCases({
    casesDirectory: pathOf("test/security/cases"),
    policiesDirectory: pathOf("test/security/policies"),
    scenarios: Object.keys(SCENARIOS),
  });

  it("says what comes next, what was found on the way and what is not planned", () => {
    expect(
      headingsOf(ROADMAP)
        .filter(({ level }) => level === 2)
        .map(({ text }) => text),
    ).toEqual(["Next, in order", "Smaller things, found while building", "Not planned"]);
    const next = section(ROADMAP, "Next, in order");
    expect([...next.matchAll(/^\d+\. \*\*/gm)]).toHaveLength(9);
    expect(next).toMatch(/^1\. \*\*Pinning tool definitions\.\*\*/m);
  });

  it("names, as gaps it would close, only cases that are known gaps", () => {
    const named = [...new Set(ROADMAP.match(/ATK-[A-I]-\d{2}/g))];
    expect(named.sort()).toEqual(["ATK-G-04", "ATK-G-05", "ATK-G-06"]);
    for (const id of named) {
      expect(cases.find((attack) => attack.id === id)?.expected, id).toBe("known_gap");
    }
  });

  it("promises nothing that exists and dates nothing", () => {
    expect(ROADMAP.replace(/\s+/g, " ")).toContain(
      "None of it is built, and none of it has a date",
    );
    expect(ROADMAP).not.toMatch(/\b20\d\d-\d\d-\d\d\b(?!`)/);
  });
});

describe("the README of the security suite", () => {
  const SUITE = read("test/security/README.md");
  const cases = loadCases({
    casesDirectory: pathOf("test/security/cases"),
    policiesDirectory: pathOf("test/security/policies"),
    scenarios: Object.keys(SCENARIOS),
  });

  it("gives, for every category, the number of cases it has", () => {
    const counts = [...section(SUITE, "What the cases send").matchAll(/\((\d+) cases\)/g)].map(
      (match) => Number(match[1]),
    );
    expect(counts).toEqual(
      CATEGORIES.map(
        (category) => cases.filter((attack) => attack.category === category.name).length,
      ),
    );
  });

  it("names every reference policy", () => {
    const policies = readdirSync(pathOf("test/security/policies")).filter((name) =>
      name.endsWith(".yaml"),
    );
    expect(policies.length).toBeGreaterThanOrEqual(5);
    for (const name of policies) {
      expect(section(SUITE, "The reference policies"), name).toContain(`\`${name}\``);
    }
  });

  it("says whose results these are", () => {
    expect(SUITE.replace(/\s+/g, " ")).toContain(
      "Results of this project's own test suite against its own reference policies. Not an independent audit.",
    );
  });
});
