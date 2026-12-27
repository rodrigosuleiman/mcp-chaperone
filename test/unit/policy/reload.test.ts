import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { ConfigError } from "../../../src/config/index.js";
import {
  createPolicyHolder,
  loadPolicy,
  MAX_PROBLEM_LENGTH,
  MAX_REPORTED_PROBLEMS,
  reloadPolicy,
} from "../../../src/policy/index.js";
import { policyOf } from "../../fixtures/enforcement.js";

const DENY_ALL = "version: 1\ndefault: deny\nrules: []\n";
const ALLOW_ECHO = `version: 1
default: deny
rules:
  - id: echo
    tool: echo
    action: allow
`;

const scratch = mkdtempSync(join(tmpdir(), "policy-reload-test-"));

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("the policy in force", () => {
  it("is the policy it was created with until a reload replaces it", () => {
    const first = policyOf(DENY_ALL);
    const holder = createPolicyHolder(first);
    expect(holder.current()).toBe(first);
    expect(holder.current()).toBe(first);
  });

  it("HR-01 HR-04 a valid candidate replaces it at once, and the reload names both hashes", () => {
    const first = policyOf(DENY_ALL);
    const second = policyOf(ALLOW_ECHO);
    const holder = createPolicyHolder(first);

    const reload = holder.reload(() => second);

    expect(reload).toEqual({ outcome: "accepted", previousHash: first.hash, hash: second.hash });
    expect(Object.isFrozen(reload)).toBe(true);
    expect(holder.current()).toBe(second);
  });

  it("can be replaced any number of times, each reload naming the policy it replaced", () => {
    const first = policyOf(DENY_ALL);
    const second = policyOf(ALLOW_ECHO);
    const holder = createPolicyHolder(first);
    holder.reload(() => second);

    expect(holder.reload(() => first)).toEqual({
      outcome: "accepted",
      previousHash: second.hash,
      hash: first.hash,
    });
    expect(holder.current()).toBe(first);
  });

  it("stays as it is when the candidate has the same bytes", () => {
    const first = policyOf(DENY_ALL);
    const holder = createPolicyHolder(first);

    const reload = holder.reload(() => policyOf(DENY_ALL));

    expect(reload).toEqual({ outcome: "unchanged", hash: first.hash });
    expect(Object.isFrozen(reload)).toBe(true);
    // Not even the object is swapped.
    expect(holder.current()).toBe(first);
  });

  it("HR-02 HR-03 stays in force when the candidate is not a valid policy, and the reload says what is wrong", () => {
    const first = policyOf(ALLOW_ECHO);
    const holder = createPolicyHolder(first);

    const reload = holder.reload(() =>
      policyOf("version: 1\ndefault: deny\nrules: [{id: r, action: deny}]\n"),
    );

    expect(reload).toEqual({
      outcome: "rejected",
      hash: first.hash,
      reason: "invalid",
      problems: ["policy.yaml:3:9: rules[0].tool: is required (rule r)"],
      problemCount: 1,
    });
    expect(Object.isFrozen(reload)).toBe(true);
    expect(Object.isFrozen((reload as { problems: unknown }).problems)).toBe(true);
    expect(holder.current()).toBe(first);
  });

  it("keeps at most the first problems of a file with many, and says how many there are", () => {
    const first = policyOf(DENY_ALL);
    const holder = createPolicyHolder(first);
    const count = MAX_REPORTED_PROBLEMS + 5;
    const rules = Array.from(
      { length: count },
      (_, index) => `  - id: r${String(index)}\n    action: deny\n`,
    );

    const reload = holder.reload(() =>
      policyOf(`version: 1\ndefault: deny\nrules:\n${rules.join("")}`),
    );

    expect(reload).toMatchObject({ outcome: "rejected", reason: "invalid", problemCount: count });
    const { problems } = reload as { problems: readonly string[] };
    expect(problems).toHaveLength(MAX_REPORTED_PROBLEMS);
    expect(problems[0]).toBe("policy.yaml:4:5: rules[0].tool: is required (rule r0)");
    expect(holder.current()).toBe(first);
  });

  it("cuts a problem line that is longer than the limit, and never through a surrogate pair", () => {
    const holder = createPolicyHolder(policyOf(DENY_ALL));
    const prefix = "policy.yaml:1:40: ";
    const problemOf = (key: string): string => {
      const reload = holder.reload(() =>
        policyOf(`{version: 1, default: deny, rules: [], "${key}": 1}\n`),
      );
      return (reload as { problems: readonly string[] }).problems[0] ?? "";
    };
    const room = MAX_PROBLEM_LENGTH - prefix.length;

    // What follows the key in the line, whatever its wording.
    const suffix = problemOf("k").slice(prefix.length + 1);
    expect(suffix.length).toBeGreaterThan(0);

    // Exactly at the limit: kept whole.
    const whole = problemOf("k".repeat(room - suffix.length));
    expect(whole).toBe(`${prefix}${"k".repeat(room - suffix.length)}${suffix}`);
    expect(whole).toHaveLength(MAX_PROBLEM_LENGTH);

    // One over the limit: cut at the limit and marked.
    expect(problemOf("k".repeat(room - suffix.length + 1))).toBe(
      `${prefix}${"k".repeat(room - suffix.length + 1)}${suffix}`.slice(0, MAX_PROBLEM_LENGTH) +
        "...",
    );

    // Far over.
    const cut = problemOf("k".repeat(100_000));
    expect(cut).toBe(`${prefix}${"k".repeat(room)}...`);

    // A pair that straddles the limit is dropped whole.
    const paired = problemOf(`${"k".repeat(room - 1)}\u{1F680}${"k".repeat(50)}`);
    expect(paired).toBe(`${prefix}${"k".repeat(room - 1)}...`);
    // A pair that ends exactly at the limit is kept.
    const fitting = problemOf(`${"k".repeat(room - 2)}\u{1F680}${"k".repeat(50)}`);
    expect(fitting).toBe(`${prefix}${"k".repeat(room - 2)}\u{1F680}...`);
  });

  it.each([
    ["an error", new Error("secret-marker")],
    ["a string", "secret-marker"],
    ["undefined", undefined],
    ["an object that claims to be a ConfigError", { name: "ConfigError", lines: () => ["x"] }],
  ])("stays in force when loading throws %s, and repeats nothing of it", (_, thrown) => {
    const first = policyOf(ALLOW_ECHO);
    const holder = createPolicyHolder(first);

    const reload = holder.reload(() => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- anything can be thrown
      throw thrown;
    });

    expect(reload).toEqual({
      outcome: "rejected",
      hash: first.hash,
      reason: "failure",
      problems: [],
      problemCount: 0,
    });
    expect(Object.isFrozen(reload)).toBe(true);
    expect(JSON.stringify(reload)).not.toContain("secret-marker");
    expect(holder.current()).toBe(first);
  });

  it("accepts a valid candidate after any number of rejected ones", () => {
    const first = policyOf(DENY_ALL);
    const second = policyOf(ALLOW_ECHO);
    const holder = createPolicyHolder(first);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      holder.reload(() => {
        throw new ConfigError("policy.yaml", [{ message: "policy file not found" }]);
      });
    }
    expect(holder.reload(() => second)).toEqual({
      outcome: "accepted",
      previousHash: first.hash,
      hash: second.hash,
    });
  });
});

describe("reading the policy file again", () => {
  it("returns the very policy it was given when the file still holds the same bytes, without parsing", () => {
    const file = join(scratch, "same.yaml");
    writeFileSync(file, ALLOW_ECHO);
    const current = loadPolicy(file);

    expect(reloadPolicy(file, current)).toBe(current);
  });

  it("returns the new policy when the bytes differ, even by a trailing space", () => {
    const file = join(scratch, "changed.yaml");
    writeFileSync(file, ALLOW_ECHO);
    const current = loadPolicy(file);
    writeFileSync(file, `${ALLOW_ECHO} `);

    const next = reloadPolicy(file, current);

    expect(next).not.toBe(current);
    expect(next.hash).not.toBe(current.hash);
    expect(next.hash).toBe(policyOf(`${ALLOW_ECHO} `).hash);
    expect(next.file).toBe(file);
    expect(next.rules.map((rule) => rule.id)).toEqual(["echo"]);
  });

  it("HR-07 throws what loading throws when the file is gone or invalid", () => {
    const current = policyOf(ALLOW_ECHO);
    const missing = join(scratch, "missing.yaml");
    expect(() => reloadPolicy(missing, current)).toThrow(ConfigError);
    expect(() => reloadPolicy(missing, current)).toThrow("policy file not found");

    const invalid = join(scratch, "invalid.yaml");
    writeFileSync(invalid, "version: 1\ndefault: allow\nrules: []\n");
    expect(() => reloadPolicy(invalid, current)).toThrow(ConfigError);
  });

  it("reads through the file reader it is given", () => {
    const current = policyOf(DENY_ALL);
    const bytes = new TextEncoder().encode(ALLOW_ECHO);
    let offset = 0;
    const next = reloadPolicy("elsewhere.yaml", current, {
      openSync: () => 7,
      fstatSync: () => ({ isFile: () => true }),
      readSync: (_descriptor, buffer, at) => {
        const chunk = bytes.subarray(offset);
        buffer.set(chunk, at);
        offset += chunk.length;
        return chunk.length;
      },
      closeSync: () => undefined,
    });
    expect(next.hash).toBe(policyOf(ALLOW_ECHO).hash);
    expect(next.file).toBe("elsewhere.yaml");
  });
});
