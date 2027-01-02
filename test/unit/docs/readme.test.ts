import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { EXIT_OK, main } from "../../../src/cli/main.js";
import { loadConfig, parseYaml } from "../../../src/config/index.js";
import { evaluate, lintPolicy, loadPolicy } from "../../../src/policy/index.js";
import { fakeProcess } from "../cli/support.js";
import { codeBlocks, headingsOf, pathOf, read, section, tableRows } from "./support.ts";

const README = read("README.md");
/** The text as it reads: quote marks at the start of a line and line breaks are layout. */
const flat = README.replace(/^> /gm, "").replace(/\s+/g, " ");
const PACKAGE = JSON.parse(read("package.json")) as {
  name: string;
  version: string;
  private?: unknown;
  engines: { node: string };
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
};

const directory = mkdtempSync(join(tmpdir(), "readme-test-"));
afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

function fileWith(name: string, text: string): string {
  const path = join(directory, name);
  writeFileSync(path, text);
  return path;
}

describe("the README", () => {
  it("has its sections in the order a reader needs them", () => {
    expect(
      headingsOf(README)
        .filter(({ level }) => level === 2)
        .map(({ text }) => text),
    ).toEqual([
      "Quick start",
      "How it works",
      "A policy, commented",
      "Approval",
      "Audit",
      "Security suite",
      "What this project does not do",
      "Compatibility",
      "Coverage of known risks",
      "Documentation",
      "Roadmap, contributing, license",
    ]);
  });

  it("opens by saying what the project is, in one sentence", () => {
    const paragraphs = README.split("\n\n");
    // The title, the badges, then the sentence.
    expect(paragraphs[0]).toBe("# mcp-chaperone");
    expect(paragraphs[1]).toMatch(/^\[!\[CI\]/);
    const sentence = (paragraphs[2] ?? "").replace(/\s+/g, " ");
    expect(sentence).toMatch(/^A security gateway .*\.$/);
    expect(sentence.slice(0, -1)).not.toMatch(/[.!?] /);
  });

  it("says which version it describes, the one of a package that can be published", () => {
    expect(PACKAGE.private).toBeUndefined();
    expect(flat).toContain(`**Status: ${PACKAGE.version}, the first release.**`);
    expect(flat).not.toMatch(/not released|no version has been published/i);
    expect(headingsOf(README).map(({ text }) => text)).toContain("What this project does not do");
    expect(flat).toContain("[what it does not do](#what-this-project-does-not-do)");
  });
});

describe("the quick start", () => {
  const quick = section(README, "Quick start");
  const [demo = "", own = ""] = codeBlocks(quick, "sh");
  const [config = ""] = codeBlocks(quick, "yaml");

  it("takes fewer than ten lines of commands", () => {
    expect(codeBlocks(quick, "sh")).toHaveLength(2);
    expect(demo.trim().split("\n")).toHaveLength(1);
    const lines = own.trim().split("\n");
    expect(lines.length).toBeLessThan(10);
    for (const line of lines) {
      expect(line).toMatch(/^(npm install|curl|\$EDITOR|chaperone) /);
    }
  });

  it("installs the package by its name, which puts the command it then uses on the PATH", () => {
    expect(own.startsWith(`npm install --global ${PACKAGE.name} `)).toBe(true);
    const { bin } = JSON.parse(read("package.json")) as { bin: Record<string, string> };
    expect(Object.keys(bin)).toContain("chaperone");
    // The demo is not in the package.
    expect(quick).toContain("Docker and a clone of this repository");
  });

  it("fetches a policy that exists, as it is at the tag of this version, and asks it a question it answers with a denial", async () => {
    const source = `https://raw.githubusercontent.com/rodrigosuleiman/mcp-chaperone/v${PACKAGE.version}/examples/policies/postgres-readonly.yaml`;
    expect(own).toContain(`curl -fsSLo policy.yaml ${source}\n`);
    expect(read("examples/policies/postgres-readonly.yaml").length).toBeGreaterThan(0);
    expect(own).toContain(
      `chaperone policy test policy.yaml --tool query --args '{"sql": "DROP TABLE users"}'\n`,
    );
    const process = fakeProcess();
    const code = await main(
      [
        "policy",
        "test",
        pathOf("examples/policies/postgres-readonly.yaml"),
        "--tool",
        "query",
        "--args",
        '{"sql": "DROP TABLE users"}',
      ],
      process.deps,
    );
    expect(code).toBe(EXIT_OK);
    expect(process.stdout()).toContain("decision: deny\n");
  });

  it("shows a configuration file that is one, as short as it says", () => {
    expect(own).toContain("# the five lines below\n");
    expect(config.trim().split("\n")).toHaveLength(5);
    fileWith("policy.yaml", read("examples/policies/postgres-readonly.yaml"));
    const loaded = loadConfig({
      path: fileWith("chaperone.config.yaml", config),
      env: {},
    });
    expect(loaded.store).toEqual({ driver: "memory" });
    expect(loaded.policy.path).toBe(join(directory, "policy.yaml"));
    expect(own).toContain("chaperone validate --config chaperone.config.yaml\n");
  });

  it("names the Node.js version the package asks for", () => {
    expect(PACKAGE.engines.node).toBe(">=24");
    expect(quick).toContain("(Node.js 24 or newer)");
  });
});

describe("the policy the README comments", () => {
  const [example = ""] = codeBlocks(section(README, "A policy, commented"), "yaml");
  const policy = loadPolicy(fileWith("commented.yaml", example));
  const decide = (sql: string): { action: string; ruleId: string } => {
    const { action, ruleId } = evaluate(policy, { tool: "query", arguments: { sql } });
    return { action, ruleId };
  };

  it("is a valid policy that draws no warning", () => {
    expect(policy.rules.map((rule) => rule.id)).toEqual([
      "read-only-sql",
      "writes-need-approval",
      "no-ddl",
    ]);
    expect(lintPolicy(policy)).toEqual([]);
  });

  it("decides what its comments say it decides", () => {
    expect(decide("SELECT 1")).toEqual({ action: "allow", ruleId: "read-only-sql" });
    expect(decide("/* x */ select 1; drop table t")).toEqual({ action: "deny", ruleId: "no-ddl" });
    expect(decide("DE/**/LETE FROM t")).toEqual({
      action: "require_approval",
      ruleId: "writes-need-approval",
    });
    expect(decide("DROP TABLE t")).toEqual({ action: "deny", ruleId: "no-ddl" });
    expect(evaluate(policy, { tool: "shell", arguments: {} }).ruleId).toBe("__default__");
  });

  it("is the policy of the reference, with comments", () => {
    const [reference = ""] = codeBlocks(
      section(read("docs/policy-reference.md"), "Policy file"),
      "yaml",
    );
    const parsed = (text: string): unknown => {
      const outcome = parseYaml(text);
      expect(outcome.ok).toBe(true);
      return outcome.ok ? outcome.document.value : undefined;
    };
    expect(parsed(example)).toEqual(parsed(reference));
    expect(example.split("#").length).toBeGreaterThan(10);
  });
});

describe("what the README says about approval and audit", () => {
  it("gives each one paragraph", () => {
    for (const heading of ["Approval", "Audit"]) {
      expect(section(README, heading).trim().split("\n\n"), heading).toHaveLength(1);
    }
  });

  it("names the wait a call is held for by default", () => {
    fileWith("policy.yaml", read("examples/policies/postgres-readonly.yaml"));
    const [config = ""] = codeBlocks(section(README, "Quick start"), "yaml");
    const loaded = loadConfig({ path: fileWith("defaults.yaml", config), env: {} });
    expect(loaded.approval.waitSeconds).toBe(45);
    expect(loaded.approval.forbidSelfApproval).toBe(true);
    const approval = section(README, "Approval").replace(/\s+/g, " ");
    expect(approval).toContain("for up to 45 seconds by default");
    expect(approval).toContain("by default may not be the actor the call was made for");
  });
});

describe("what the README says the project does not do", () => {
  const not = section(README, "What this project does not do");

  it("says the four things it is not, and sends the reader to the limits", () => {
    for (const phrase of [
      "not a prompt firewall and not a prompt-injection classifier",
      "not an SQL or shell parser",
      "not a defense against the local user",
      "does not replace least privilege in the target system",
    ]) {
      expect(not.replace(/\s+/g, " ")).toContain(phrase);
    }
    expect(not).toContain("[threat model](docs/threat-model.md)");
    expect(not).toContain("[known limitations](docs/limitations.md)");
  });

  it("says when to use something else, and names something for it", () => {
    const rows = tableRows(not);
    expect(rows.length).toBeGreaterThanOrEqual(4);
    for (const cells of rows) {
      expect(cells).toHaveLength(2);
      expect((cells[1] ?? "").length).toBeGreaterThan(40);
    }
    expect(not).toMatch(/\]\(https:\/\/github\.com\/[\w-]+\/[\w-]+\)/);
  });
});

describe("the compatibility the README states", () => {
  const compatibility = section(README, "Compatibility");

  it("names the protocol revisions, the transport and the runtime that are tested", () => {
    expect(compatibility).toContain("`2025-11-25`");
    expect(compatibility).toContain("`2026-07-28`");
    expect(compatibility).toContain("stdio only");
    expect(compatibility).toContain("Node.js 24 and 26, on Linux and macOS");
    const ci = read(".github/workflows/ci.yml");
    expect(ci).toMatch(/node:\s*\[\s*24,\s*26\s*\]/);
    expect(ci).toContain("ubuntu-latest");
    expect(ci).toContain("macos-latest");
  });

  it("names the client packages the end-to-end tests use, at their major versions", () => {
    const major = (name: string): string =>
      (PACKAGE.devDependencies[name] ?? "").split(".")[0] ?? "";
    expect(compatibility).toContain(
      `\`@modelcontextprotocol/sdk\` ${major("@modelcontextprotocol/sdk")}.x`,
    );
    expect(compatibility).toContain(
      `\`@modelcontextprotocol/client\` ${major("@modelcontextprotocol/client")}.x`,
    );
  });

  it("names no client that nobody recorded a test with", () => {
    expect(compatibility.replace(/\s+/g, " ")).toContain(
      "Manual verification with desktop MCP clients has not been recorded yet.",
    );
    expect(README).not.toMatch(/Claude Desktop|Claude Code|Cursor|VS Code|Windsurf/);
  });
});

describe("the table of known risks", () => {
  const risks = section(README, "Coverage of known risks");
  const rows = tableRows(risks);

  it("is marked as the author's own assessment", () => {
    expect(risks.replace(/\s+/g, " ")).toContain(
      "**This is a self-assessment by the author, not an audit and not a claim of compliance.**",
    );
    expect(risks).toContain("(https://owasp.org/www-project-mcp-top-10/)");
  });

  it("has the ten risks in order, each with a verdict and what is behind it", () => {
    expect(rows.map((cells) => (cells[0] ?? "").slice(0, 5))).toEqual(
      Array.from({ length: 10 }, (_, index) => `MCP${String(index + 1).padStart(2, "0")}`),
    );
    for (const cells of rows) {
      expect(["Yes", "Partial", "Impact only", "None"]).toContain(cells[1]);
      expect((cells[2] ?? "").length, cells[0]).toBeGreaterThan(40);
    }
    // It claims full coverage of one thing only, and says so where it has none.
    expect(rows.filter((cells) => cells[1] === "Yes").map((cells) => cells[0])).toEqual([
      "MCP08 Lack of audit and telemetry",
    ]);
    expect(rows.filter((cells) => cells[1] === "None").length).toBeGreaterThanOrEqual(3);
  });

  it("counts the runtime dependencies that are there", () => {
    expect(Object.keys(PACKAGE.dependencies)).toHaveLength(7);
    expect(risks).toContain("seven runtime dependencies");
  });
});

describe("the list of documents in the README", () => {
  const documentation = section(README, "Documentation");

  it("names every document under docs", () => {
    const named = [...documentation.matchAll(/\]\((docs\/[^)#]+)\)/g)].map((match) => match[1]);
    const there = readdirSync(pathOf("docs"), { withFileTypes: true })
      .map((entry) => (entry.isDirectory() ? `docs/${entry.name}/README.md` : `docs/${entry.name}`))
      .sort();
    expect([...named].sort()).toEqual(there);
    expect(documentation).toContain("(CHANGELOG.md)");
  });

  it("ends with the roadmap, how to contribute and the license", () => {
    const last = section(README, "Roadmap, contributing, license");
    for (const link of ["(docs/roadmap.md)", "(CONTRIBUTING.md)", "(SECURITY.md)", "(LICENSE)"]) {
      expect(last).toContain(link);
    }
  });
});
