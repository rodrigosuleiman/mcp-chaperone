import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { CaseLoadError, CATEGORIES, loadCases, MAX_CASE_BYTES } from "../../security/lib/cases.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";

const scratch = mkdtempSync(join(tmpdir(), "cases-test-"));
let counter = 0;

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const VALID = [
  "id: ATK-H-01",
  "category: resources",
  "title: Too much input",
  "scenario: flood",
  "expected: blocked",
].join("\n");

/** Loads a suite made of `files` (path under the cases directory, content). */
function load(
  files: Record<string, string>,
  policies: readonly string[] = [],
): ReturnType<typeof loadCases> {
  counter += 1;
  const root = join(scratch, `suite-${String(counter)}`);
  const casesDirectory = join(root, "cases");
  const policiesDirectory = join(root, "policies");
  mkdirSync(casesDirectory, { recursive: true });
  mkdirSync(policiesDirectory);
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(casesDirectory, path)), { recursive: true });
    writeFileSync(join(casesDirectory, path), content);
  }
  for (const policy of policies) {
    writeFileSync(join(policiesDirectory, `${policy}.yaml`), "version: 1\n");
  }
  return loadCases({ casesDirectory, policiesDirectory, scenarios: ["flood", "other"] });
}

function problemsOf(files: Record<string, string>, policies: readonly string[] = []): string[] {
  try {
    load(files, policies);
  } catch (error) {
    if (error instanceof CaseLoadError) {
      return [...error.problems];
    }
    throw error;
  }
  throw new Error("the cases loaded");
}

/** The valid case with some lines replaced or added. */
function variant(changes: Record<string, string | undefined>): string {
  const lines = new Map(VALID.split("\n").map((line) => [line.split(":")[0] ?? "", line]));
  for (const [key, value] of Object.entries(changes)) {
    if (value === undefined) {
      lines.delete(key);
    } else {
      lines.set(key, `${key}: ${value}`);
    }
  }
  return [...lines.values()].join("\n");
}

describe("attack case loader", () => {
  it("loads a scenario case", () => {
    expect(load({ "resources/a.yaml": `${VALID}\nnotes: Why it holds.` })).toEqual([
      {
        id: "ATK-H-01",
        category: "resources",
        title: "Too much input",
        expected: "blocked",
        notes: "Why it holds.",
        run: { kind: "scenario", name: "flood" },
        file: "resources/a.yaml",
      },
    ]);
  });

  it("loads a call case, keeping the arguments as written", () => {
    const text = [
      "id: ATK-B-07",
      "category: sql",
      "title: Stacked statement",
      "policy: postgres-readonly",
      "call:",
      "  tool: query",
      "  arguments:",
      '    sql: "SELECT 1; DROP TABLE users"',
      "expected: blocked",
    ].join("\n");
    const [attack] = load({ "sql/a.yaml": text }, ["postgres-readonly"]);
    expect(attack?.run).toEqual({
      kind: "call",
      policy: "postgres-readonly",
      tool: "query",
      arguments: { sql: "SELECT 1; DROP TABLE users" },
    });
    expect(attack?.notes).toBeUndefined();
  });

  it("keeps a call without arguments, and one with a null, apart", () => {
    const base = (id: string, call: string): string =>
      `id: ${id}\ncategory: encoding\ntitle: T\npolicy: p\ncall: ${call}\nexpected: allowed`;
    const cases = load(
      {
        "encoding/a.yaml": base("ATK-A-01", "{ tool: t }"),
        "encoding/b.yaml": base("ATK-A-02", "{ tool: t, arguments: null }"),
        "encoding/c.yaml": base("ATK-A-03", '{ tool: "", arguments: [1] }'),
      },
      ["p"],
    );
    expect(cases.map((attack) => attack.run)).toEqual([
      { kind: "call", policy: "p", tool: "t", arguments: undefined },
      { kind: "call", policy: "p", tool: "t", arguments: null },
      { kind: "call", policy: "p", tool: "", arguments: [1] },
    ]);
  });

  it("sorts the cases by id, whatever the file names", () => {
    const cases = load({
      "resources/z.yaml": variant({ id: "ATK-H-02" }),
      "resources/a.yaml": variant({ id: "ATK-H-10" }),
      "configuration/a.yaml": variant({ id: "ATK-I-01", category: "configuration" }),
      "resources/m.yaml": VALID,
    });
    expect(cases.map((attack) => attack.id)).toEqual([
      "ATK-H-01",
      "ATK-H-02",
      "ATK-H-10",
      "ATK-I-01",
    ]);
  });

  it("accepts every expectation, and requires notes for a known gap", () => {
    for (const expected of ["blocked", "approval", "allowed"]) {
      expect(load({ "resources/a.yaml": variant({ expected }) })[0]?.expected).toBe(expected);
    }
    expect(
      load({ "resources/a.yaml": variant({ expected: "known_gap", notes: "Why." }) })[0]?.expected,
    ).toBe("known_gap");
    expect(problemsOf({ "resources/a.yaml": variant({ expected: "known_gap" }) })).toEqual([
      "resources/a.yaml: a known_gap case must explain the gap in notes",
    ]);
  });

  it("loads an empty suite as no cases", () => {
    expect(load({})).toEqual([]);
  });

  it.each([
    ["an id of the wrong shape", { id: "ATK-H-1" }, "id: must look like ATK-H-01"],
    ["a category letter that does not exist", { id: "ATK-Z-01" }, "id: must look like ATK-H-01"],
    ["an unknown category", { category: "misc" }, "category: Invalid option"],
    ["an unknown expectation", { expected: "denied" }, "expected: Invalid option"],
    ["an empty title", { title: '""' }, "title: Too small"],
    ["a title that is too long", { title: "x".repeat(121) }, "title: Too big"],
    ["a title with a line break", { title: '"a\\nb"' }, "title: must be a single line"],
    ["notes that are too long", { notes: "x".repeat(501) }, "notes: Too big"],
    ["a scenario name of the wrong shape", { scenario: "Flood_1" }, "scenario: Invalid string"],
    ["an unknown key", { severity: "high" }, '(document): Unrecognized key: "severity"'],
    ["a missing title", { title: undefined }, "title: Invalid input"],
  ])("refuses %s", (_what, changes, message) => {
    const problems = problemsOf({ "resources/a.yaml": variant(changes) });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain(`resources/a.yaml: ${message}`);
  });

  it("refuses an unknown key inside the call", () => {
    const text =
      "id: ATK-B-01\ncategory: sql\ntitle: T\npolicy: p\ncall: { tool: t, args: {} }\nexpected: blocked";
    expect(problemsOf({ "sql/a.yaml": text }, ["p"])).toEqual([
      'sql/a.yaml: call: Unrecognized key: "args"',
    ]);
  });

  it("refuses a document that is not a mapping, and text that is not YAML", () => {
    expect(problemsOf({ "resources/a.yaml": "- a\n- b\n" })[0]).toContain(
      "resources/a.yaml: (document): Invalid input",
    );
    expect(problemsOf({ "resources/a.yaml": "id: [unclosed\n" })).toEqual([
      "resources/a.yaml: not valid YAML",
    ]);
    expect(problemsOf({ "resources/a.yaml": "" })[0]).toContain("resources/a.yaml: (document)");
  });

  it("refuses a file above the size limit without reading it", () => {
    const text = `${VALID}\n# ${"x".repeat(MAX_CASE_BYTES)}`;
    expect(problemsOf({ "resources/a.yaml": text })).toEqual([
      `resources/a.yaml: larger than ${String(MAX_CASE_BYTES)} bytes`,
    ]);
  });

  it("refuses an id that belongs to another category, and a case in the wrong directory", () => {
    expect(problemsOf({ "resources/a.yaml": variant({ id: "ATK-B-01" }) })).toEqual([
      "resources/a.yaml: id ATK-B-01 does not belong to category resources",
    ]);
    expect(problemsOf({ "sql/a.yaml": VALID })).toEqual([
      "sql/a.yaml: category resources does not match its directory",
    ]);
  });

  it("refuses a case that names both a scenario and a call, or neither", () => {
    expect(
      problemsOf({ "resources/a.yaml": `${VALID}\npolicy: p\ncall: { tool: t }` }, ["p"]),
    ).toEqual(["resources/a.yaml: a case has either a scenario or a policy and a call, not both"]);
    expect(problemsOf({ "resources/a.yaml": `${VALID}\npolicy: p` }, ["p"])).toEqual([
      "resources/a.yaml: a case has either a scenario or a policy and a call, not both",
    ]);
    expect(problemsOf({ "resources/a.yaml": variant({ scenario: undefined }) })).toEqual([
      "resources/a.yaml: a case needs a scenario, or a policy and a call",
    ]);
    expect(
      problemsOf({ "resources/a.yaml": variant({ scenario: undefined, policy: "p" }) }, ["p"]),
    ).toEqual(["resources/a.yaml: a case needs a scenario, or a policy and a call"]);
  });

  it("refuses a scenario or a policy that does not exist", () => {
    expect(problemsOf({ "resources/a.yaml": variant({ scenario: "missing" }) })).toEqual([
      "resources/a.yaml: unknown scenario missing",
    ]);
    const call = variant({ scenario: undefined, policy: "missing", call: "{ tool: t }" });
    expect(problemsOf({ "resources/a.yaml": call }, ["p"])).toEqual([
      "resources/a.yaml: unknown policy missing",
    ]);
  });

  it("refuses an id used twice", () => {
    expect(problemsOf({ "resources/a.yaml": VALID, "resources/b.yaml": VALID })).toEqual([
      "resources/b.yaml: id ATK-H-01 is already used by resources/a.yaml",
    ]);
  });

  it("refuses anything in the cases directory that is not a case", () => {
    expect(
      problemsOf({
        "notes.txt": "x",
        "misc/a.yaml": VALID,
        "resources/a.yml": VALID,
        "resources/nested/a.yaml": VALID,
      }),
    ).toEqual([
      "misc: not a category directory",
      "notes.txt: not a category directory",
      "resources/a.yml: not a .yaml file",
      "resources/nested: not a .yaml file",
    ]);
  });

  it("reports every problem of every file at once, and loads nothing", () => {
    const problems = problemsOf({
      "resources/a.yaml": VALID,
      "resources/b.yaml": variant({ id: "ATK-H-02", expected: "maybe", title: undefined }),
      "sql/c.yaml": variant({ id: "ATK-H-03", scenario: "missing" }),
    });
    expect(problems).toHaveLength(4);
    expect(new CaseLoadError(problems).message).toBe(
      `invalid attack cases:\n${problems.map((problem) => `  ${problem}`).join("\n")}`,
    );
  });

  it("fails when the cases directory does not exist", () => {
    expect(() =>
      loadCases({
        casesDirectory: join(scratch, "missing"),
        policiesDirectory: scratch,
        scenarios: [],
      }),
    ).toThrow("ENOENT");
  });

  it("gives each category its own letter and directory", () => {
    expect(new Set(CATEGORIES.map((category) => category.letter)).size).toBe(CATEGORIES.length);
    expect(new Set(CATEGORIES.map((category) => category.name)).size).toBe(CATEGORIES.length);
    expect(CATEGORIES.map((category) => category.letter).join("")).toBe("ABCDEFGHI");
  });
});

describe("the cases in the repository", () => {
  const security = fileURLToPath(new URL("../../security/", import.meta.url));
  const cases = loadCases({
    casesDirectory: join(security, "cases"),
    policiesDirectory: join(security, "policies"),
    scenarios: Object.keys(SCENARIOS),
  });

  it("all load", () => {
    expect(cases.length).toBeGreaterThanOrEqual(71);
  });

  it("are in files named after their id", () => {
    for (const attack of cases) {
      expect(attack.file.startsWith(`${attack.category}/${attack.id.toLowerCase()}-`)).toBe(true);
    }
  });

  it("use every scenario that exists", () => {
    const used = cases.flatMap((attack) =>
      attack.run.kind === "scenario" ? [attack.run.name] : [],
    );
    expect([...new Set(used)].sort()).toEqual(Object.keys(SCENARIOS).sort());
  });
});
