import { describe, expect, it } from "vitest";

import { ConfigError } from "../../../src/config/index.js";

describe("ConfigError", () => {
  it("formats one line per issue, with as much of the position and key as is known", () => {
    const error = new ConfigError("/etc/chaperone.yaml", [
      { message: "configuration file not found" },
      { message: "invalid YAML", line: 3 },
      { message: "invalid YAML", line: 3, column: 7 },
      { message: "unknown key", path: "upstream.shell", line: 5, column: 3 },
      { message: "is required", path: "policy" },
    ]);

    expect(error.lines()).toEqual([
      "/etc/chaperone.yaml: configuration file not found",
      "/etc/chaperone.yaml:3: invalid YAML",
      "/etc/chaperone.yaml:3:7: invalid YAML",
      "/etc/chaperone.yaml:5:3: upstream.shell: unknown key",
      "/etc/chaperone.yaml: policy: is required",
    ]);
    expect(error.message).toBe(error.lines().join("\n"));
    expect(error.file).toBe("/etc/chaperone.yaml");
    expect(error.issues).toHaveLength(5);
    expect(error).toBeInstanceOf(Error);
  });

  it("keeps every issue on one line, with control characters made visible", () => {
    const error = new ConfigError("/tmp/odd\nname\u001b[31m.yaml", [
      { message: "unknown key", path: "a\r\nb.\u2028c\u0085\t", line: 1, column: 1 },
    ]);

    expect(error.lines()).toEqual([
      "/tmp/odd\\x0aname\\x1b[31m.yaml:1:1: a\\x0d\\x0ab.\\u2028c\\x85\\x09: unknown key",
    ]);
    for (const character of ["\r", "\n", "\u001b", "\u2028", "\u0085", "\t"]) {
      expect(error.message).not.toContain(character);
    }
    // The issues themselves are data and stay as they are.
    expect(error.issues[0]?.path).toBe("a\r\nb.\u2028c\u0085\t");
  });

  it("names the policy rule an issue is in, after the message", () => {
    const error = new ConfigError("policy.yaml", [
      { message: "must be a list", path: "rules[2].when.in", line: 9, column: 7, rule: "no-ddl" },
      { message: "is required", path: "rules[3].id", line: 12, column: 5 },
      { message: "odd", rule: "a\nb" },
    ]);
    expect(error.lines()).toEqual([
      "policy.yaml:9:7: rules[2].when.in: must be a list (rule no-ddl)",
      "policy.yaml:12:5: rules[3].id: is required",
      "policy.yaml: odd (rule a\\x0ab)",
    ]);
  });

  it("ignores a column without a line", () => {
    expect(new ConfigError("f", [{ message: "m", column: 4 }]).lines()).toEqual(["f: m"]);
  });
});
