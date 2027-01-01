import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { CATEGORIES, loadCases, type Expectation } from "../../security/lib/cases.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string): string => readFileSync(fileURLToPath(new URL(path, ROOT)), "utf8");

const LIMITATIONS = read("docs/limitations.md");
const README = read("README.md");
const PERFORMANCE = read("docs/performance.md");

const cases = loadCases({
  casesDirectory: fileURLToPath(new URL("test/security/cases", ROOT)),
  policiesDirectory: fileURLToPath(new URL("test/security/policies", ROOT)),
  scenarios: Object.keys(SCENARIOS),
});
const expected = new Map(cases.map((attack) => [attack.id, attack.expected]));

/** The fewest cases the suite may have. */
const MIN_CASES = 200;

const NUMBER_WORDS = [
  "zero",
  "one",
  "two",
  "three",
  "four",
  "five",
  "six",
  "seven",
  "eight",
  "nine",
  "ten",
  "eleven",
  "twelve",
  "thirteen",
  "fourteen",
  "fifteen",
  "sixteen",
  "seventeen",
  "eighteen",
  "nineteen",
  "twenty",
];

/** The anchor GitHub gives a heading. */
function anchorOf(heading: string): string {
  return heading
    .toLowerCase()
    .replace(/[^a-z0-9 -]/g, "")
    .replaceAll(" ", "-");
}

function anchorsOf(text: string): string[] {
  return [...text.matchAll(/^#{1,6} (.+)$/gm)].map((match) => anchorOf(match[1] ?? ""));
}

/** The text of a second-level section of a document, without its heading. */
function section(document: string, heading: string): string {
  const start = document.indexOf(`\n## ${heading}\n`);
  expect(start, heading).toBeGreaterThanOrEqual(0);
  const body = document.slice(start + heading.length + 5);
  const end = body.indexOf("\n## ");
  return end === -1 ? body : body.slice(0, end);
}

/** The cells of every row of the tables in a text, without the header and the rule under it. */
function tableRows(text: string): string[][] {
  return text
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .map((line) =>
      line
        .slice(1, line.lastIndexOf("|"))
        .split(/(?<!\\)\|/)
        .map((cell) => cell.trim()),
    )
    .filter((cells, index) => index > 0 && !cells.every((cell) => /^:?-+:?$/.test(cell)));
}

function idsIn(text: string): string[] {
  return [...new Set(text.match(/ATK-[A-I]-\d{2}/g))];
}

function expectationsOf(ids: readonly string[]): (Expectation | undefined)[] {
  return [...new Set(ids.map((id) => expected.get(id)))];
}

describe("the security suite", () => {
  it(`has at least ${String(MIN_CASES)} cases, and some in every category`, () => {
    expect(cases.length).toBeGreaterThanOrEqual(MIN_CASES);
    for (const category of CATEGORIES) {
      expect(
        cases.filter((attack) => attack.category === category.name).length,
        category.title,
      ).toBeGreaterThan(0);
    }
  });

  it("has control cases next to the attacks, so that false positives are measured", () => {
    expect(cases.filter((attack) => attack.expected === "allowed").length).toBeGreaterThan(0);
  });
});

describe("the results the README publishes", () => {
  const suite = section(README, "Security suite");

  it("gives, for every category, the numbers of the cases in the repository", () => {
    const count = (inCategory: (category: string) => boolean, expectation?: Expectation): string =>
      String(
        cases.filter(
          (attack) =>
            inCategory(attack.category) &&
            (expectation === undefined || attack.expected === expectation),
        ).length,
      );
    const row = (title: string, inCategory: (category: string) => boolean): string[] => [
      title,
      count(inCategory),
      count(inCategory, "blocked"),
      count(inCategory, "approval"),
      count(inCategory, "allowed"),
      count(inCategory, "known_gap"),
    ];

    expect(tableRows(suite)).toEqual([
      ...CATEGORIES.map((category) =>
        row(`${category.letter}. ${category.title}`, (name) => name === category.name),
      ),
      row("**Total**", () => true),
    ]);
  });

  it("has the same table of categories as the report, but for the column of failures", () => {
    const report = read("docs/security-report.md");
    const start = report.indexOf("\n## Cases by category\n");
    const end = report.indexOf("\n## ", start + 1);
    expect(start).toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);

    const rows = tableRows(report.slice(start, end));
    expect(rows.map((cells) => cells.at(-1))).toEqual(rows.map(() => "0"));
    expect(tableRows(suite)).toEqual(rows.map((cells) => cells.slice(0, -1)));
  });

  it("says how many known gaps there are, in words, and where they are listed", () => {
    const gaps = cases.filter((attack) => attack.expected === "known_gap").length;
    const word = NUMBER_WORDS[gaps];
    expect(word, "a word for the number of known gaps").toBeDefined();
    expect(suite).toContain(`The ${String(word)} known gaps`);
    expect(suite).toContain(`Known gaps: ${String(gaps)}.`);
    expect(suite).toContain("(docs/limitations.md)");
  });
});

describe("the known limitations", () => {
  it("names only attack cases that exist", () => {
    const named = idsIn(LIMITATIONS);
    expect(named.length).toBeGreaterThan(30);
    expect(named.filter((id) => !expected.has(id))).toEqual([]);
  });

  it("lists every known gap of the suite in its table, and nothing else there", () => {
    const listed = tableRows(section(LIMITATIONS, "Known gaps")).map((cells) => cells[0]);
    expect(listed).toEqual(
      cases.filter((attack) => attack.expected === "known_gap").map((attack) => attack.id),
    );
  });

  it("says what the gap is and what to do about it, for every gap", () => {
    for (const cells of tableRows(section(LIMITATIONS, "Known gaps"))) {
      expect(cells, cells[0]).toHaveLength(3);
      expect((cells[1] ?? "").length, cells[0]).toBeGreaterThan(40);
      expect((cells[2] ?? "").length, cells[0]).toBeGreaterThan(5);
    }
  });

  it("lists as accepted false positives only calls the suite expects to be stopped", () => {
    const listed = tableRows(
      section(LIMITATIONS, "False positives the reference policies accept"),
    ).map((cells) => cells[0] ?? "");
    expect(listed.length).toBeGreaterThan(0);
    expect(expectationsOf(listed)).toEqual(["blocked"]);
  });

  it("lists as calls that go through only calls the suite expects to go on", () => {
    const listed = idsIn(
      section(LIMITATIONS, "Calls that go through as the literal text they are"),
    );
    const goesOn = listed.filter((id) => {
      const expectation = expected.get(id);
      return expectation === "allowed" || expectation === "approval";
    });
    // The two policies that do normalize are cited as what stops the same input.
    expect(listed.filter((id) => !goesOn.includes(id)).sort()).toEqual(["ATK-C-27", "ATK-C-28"]);
    expect(goesOn.length).toBeGreaterThanOrEqual(5);
  });

  it("calls no control case a gap and no gap a false positive", () => {
    const gaps = idsIn(section(LIMITATIONS, "Known gaps"));
    const found = gaps.filter((id) => expected.get(id) === "blocked");
    // The two cases that find what two gaps hide, given a hash kept elsewhere.
    expect(found.sort()).toEqual(["ATK-F-21", "ATK-F-22"]);
    expect(gaps.filter((id) => expected.get(id) === "allowed")).toEqual([]);
  });

  it("links only to files and headings that exist", () => {
    const links = [...LIMITATIONS.matchAll(/\]\(([^)#\s]*)(?:#([^)\s]+))?\)/g)];
    expect(links.length).toBeGreaterThanOrEqual(5);
    for (const [, path = "", anchor] of links) {
      const target = new URL(path === "" ? "limitations.md" : path, new URL("docs/", ROOT));
      expect(existsSync(fileURLToPath(target)), path).toBe(true);
      if (anchor !== undefined) {
        expect(
          anchorsOf(readFileSync(fileURLToPath(target), "utf8")),
          `${path}#${anchor}`,
        ).toContain(anchor);
      }
    }
  });

  it("sends the reader to the performance targets that were missed, while there are any", () => {
    const missed = PERFORMANCE.split("\n").filter(
      (line) => line.startsWith("| PERF-") && line.includes("| **not met** |"),
    );
    const performance = section(LIMITATIONS, "Performance");
    expect(missed.length).toBeGreaterThan(0);
    expect(performance).toContain("(performance.md#targets-that-were-missed)");
    expect(anchorsOf(PERFORMANCE)).toContain("targets-that-were-missed");
  });

  it("is where the README sends the reader for what does not hold", () => {
    expect(README).toContain("[known limitations](docs/limitations.md)");
    expect(section(README, "Security suite")).toContain(
      "[docs/limitations.md](docs/limitations.md)",
    );
  });
});
