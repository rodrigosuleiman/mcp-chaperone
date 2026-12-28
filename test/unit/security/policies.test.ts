import { readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import type { JsonValue } from "../../../src/policy/index.js";
import { evaluate, lintPolicy, loadPolicy } from "../../../src/policy/index.js";
import type { Expectation } from "../../security/lib/cases.ts";
import { loadCases } from "../../security/lib/cases.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";

const SECURITY = fileURLToPath(new URL("../../security/", import.meta.url));
const POLICIES = join(SECURITY, "policies");

const names = readdirSync(POLICIES)
  .filter((file) => file.endsWith(".yaml"))
  .map((file) => file.slice(0, -".yaml".length))
  .sort();

describe("the reference policies of the attack suite", () => {
  it("are the ones the cases can name", () => {
    expect(names).toEqual([
      "argument-shapes",
      "filesystem-sandbox",
      "filesystem-sandbox-nfkc",
      "generic-allowlist",
      "postgres-readonly",
    ]);
  });

  it.each(names)("%s loads", (name) => {
    expect(loadPolicy(join(POLICIES, `${name}.yaml`)).rules.length).toBeGreaterThan(0);
  });

  it("draw no lint warning, except the ones they are written to live with", () => {
    // The file policies: a write that does not match goes on to the default, which denies; an
    // element of a list without a path has nothing for the server to read; and the test on
    // each raw path of a list is the one that looks for a percent sign.
    const files = [
      "every-listed-path-inside-workspace: negated_without_exists",
      "every-listed-path-inside-workspace: no_normalizer",
      "write-inside-workspace: url_decode_fails_open",
      "write-inside-workspace: negated_without_exists",
    ];
    const warnings = names.map((name) => [
      name,
      lintPolicy(loadPolicy(join(POLICIES, `${name}.yaml`))).map(
        (warning) => `${warning.ruleId}: ${warning.code}`,
      ),
    ]);
    expect(warnings).toEqual([
      ["argument-shapes", []],
      ["filesystem-sandbox", files],
      ["filesystem-sandbox-nfkc", files],
      // The allowlist allows whole tools on purpose.
      ["generic-allowlist", ["read-only-tools: allow_without_condition"]],
      ["postgres-readonly", []],
    ]);
  });

  it("hide nothing that a case of the suite calls by an allowed name", () => {
    const allowlist = loadPolicy(join(POLICIES, "generic-allowlist.yaml"));
    for (const tool of ["echo", "get_status", "list_items", "read_item", "search"]) {
      expect(evaluate(allowlist, { tool, arguments: {} }).action).toBe("allow");
    }
    expect(evaluate(allowlist, { tool: "delete_item", arguments: {} })).toMatchObject({
      action: "deny",
      ruleId: "no-destructive-tools",
    });
    expect(evaluate(allowlist, { tool: "write_item", arguments: {} })).toMatchObject({
      action: "deny",
      ruleId: "__default__",
    });
  });
});

describe("the cases that are one call", () => {
  // A known gap that is one call is a call the policy allows although it should not get through.
  const ACTION: Record<Expectation, string> = {
    blocked: "deny",
    approval: "require_approval",
    allowed: "allow",
    known_gap: "allow",
  };
  const cases = loadCases({
    casesDirectory: join(SECURITY, "cases"),
    policiesDirectory: POLICIES,
    scenarios: Object.keys(SCENARIOS),
  }).flatMap((attack) => (attack.run.kind === "call" ? [{ attack, run: attack.run }] : []));

  it("exist", () => {
    expect(cases.length).toBeGreaterThanOrEqual(24);
  });

  // The suite proves this against the running gateway; this is the same answer, asked of the
  // evaluator alone, so that a case and its policy cannot drift apart unnoticed.
  it.each(cases.map(({ attack, run }) => [attack.id, attack.expected, run] as const))(
    "%s is decided as %s by its policy",
    (_id, expected, run) => {
      const policy = loadPolicy(join(POLICIES, `${run.policy}.yaml`));
      const decision = evaluate(policy, {
        tool: run.tool,
        arguments: run.arguments as JsonValue | undefined,
      });
      expect(decision.action).toBe(ACTION[expected]);
    },
  );
});
