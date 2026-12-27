import { describe, expect, it } from "vitest";

import {
  evaluate,
  isStaticallyDenied,
  MAX_EVALUATED_TOOL_NAME_LENGTH,
} from "../../../src/policy/index.js";
import { policyOf } from "../../fixtures/enforcement.js";

const POLICY = policyOf(`version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
  - id: no-drop
    tool: query
    when:
      arg: sql
      contains: drop
    action: deny
  - id: no-query-at-all
    tool: query
    action: deny
  - id: reviewed
    tool: [write_file, delete_file]
    action: require_approval
  - id: read
    tool: "read_*"
    action: allow
  - id: no-admin
    tool: ["admin_*", "sudo?"]
    action: deny
  - id: admin-status
    tool: admin_status
    action: allow
  - id: one-letter
    tool: "?"
    when:
      arg: x
      exists: true
    action: allow
`);

describe("isStaticallyDenied", () => {
  it("is true of a tool whose first rule is a deny without a condition", () => {
    expect(isStaticallyDenied(POLICY, "shell")).toBe(true);
  });

  it("is true of a tool no rule is about", () => {
    expect(isStaticallyDenied(POLICY, "unknown")).toBe(true);
    expect(isStaticallyDenied(POLICY, "")).toBe(true);
    expect(isStaticallyDenied(policyOf("version: 1\ndefault: deny\nrules: []\n"), "shell")).toBe(
      true,
    );
  });

  it("is false of a tool whose first rule allows or requires approval", () => {
    expect(isStaticallyDenied(POLICY, "read_file")).toBe(false);
    expect(isStaticallyDenied(POLICY, "read_")).toBe(false);
    expect(isStaticallyDenied(POLICY, "write_file")).toBe(false);
    expect(isStaticallyDenied(POLICY, "delete_file")).toBe(false);
  });

  it("is false of a tool whose first rule has a condition, whatever that rule and the later ones do", () => {
    // Every call of `query` is denied by one of the two rules, but telling that takes the conditions.
    expect(isStaticallyDenied(POLICY, "query")).toBe(false);
    expect(evaluate(POLICY, { tool: "query", arguments: { sql: "select 1" } }).action).toBe("deny");
    expect(isStaticallyDenied(POLICY, "x")).toBe(false);
  });

  it("looks at the first rule about the name only: a later allow does not show the tool", () => {
    expect(isStaticallyDenied(POLICY, "admin_status")).toBe(true);
    expect(evaluate(POLICY, { tool: "admin_status", arguments: {} }).ruleId).toBe("no-admin");
  });

  it("matches names as the evaluator does: globs, any item of a list, exact case", () => {
    expect(isStaticallyDenied(POLICY, "admin_")).toBe(true);
    expect(isStaticallyDenied(POLICY, "sudo1")).toBe(true);
    // `sudo` and `sudo12` are not `sudo?`, and no other rule is about them either.
    expect(isStaticallyDenied(POLICY, "sudo")).toBe(true);
    expect(isStaticallyDenied(POLICY, "Read_file")).toBe(true);
    expect(isStaticallyDenied(POLICY, "read_file ")).toBe(false);
    expect(isStaticallyDenied(POLICY, " read_file")).toBe(true);
  });

  it("is true of a name longer than the evaluator takes, even when a rule would allow it", () => {
    const allowAll = policyOf(
      'version: 1\ndefault: deny\nrules:\n  - id: all\n    tool: "*"\n    action: allow\n',
    );
    const longest = "a".repeat(MAX_EVALUATED_TOOL_NAME_LENGTH);
    expect(isStaticallyDenied(allowAll, longest)).toBe(false);
    expect(evaluate(allowAll, { tool: longest, arguments: {} }).action).toBe("allow");
    expect(isStaticallyDenied(allowAll, `${longest}a`)).toBe(true);
    expect(evaluate(allowAll, { tool: `${longest}a`, arguments: {} })).toMatchObject({
      action: "deny",
      ruleId: "__error__",
    });
  });

  it("does not look at prototype names as anything but names", () => {
    for (const name of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
      expect(isStaticallyDenied(POLICY, name)).toBe(true);
    }
  });
});
