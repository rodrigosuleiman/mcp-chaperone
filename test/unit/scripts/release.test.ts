import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import {
  checkRelease,
  MAX_CHANGELOG_LENGTH,
  MAX_TAG_LENGTH,
  releaseNotes,
  report,
  type ReleaseFiles,
} from "../../../scripts/release.ts";

const ROOT = new URL("../../../", import.meta.url);
const pathOf = (path: string): string => fileURLToPath(new URL(path, ROOT));
const read = (path: string): string => readFileSync(pathOf(path), "utf8");

const CHANGELOG = [
  "# Changelog",
  "",
  "Some words about the format.",
  "",
  "## [Unreleased]",
  "",
  "## [1.2.3] - 2027-01-02",
  "",
  "First words.",
  "",
  "### Added",
  "",
  "- One thing.",
  "- Another thing, on",
  "  two lines.",
  "",
  "## [1.2.2] - 2026-12-01",
  "",
  "### Fixed",
  "",
  "- An older thing.",
  "",
  "[Unreleased]: https://example.test/compare/v1.2.3...HEAD",
  "[1.2.3]: https://example.test/releases/tag/v1.2.3",
  "",
].join("\n");

const NOTES = [
  "First words.",
  "",
  "### Added",
  "",
  "- One thing.",
  "- Another thing, on",
  "  two lines.",
].join("\n");

/** Files that agree on version 1.2.3, with some of them replaced. */
function files(changes: Partial<ReleaseFiles> = {}): ReleaseFiles {
  return {
    packageJson: JSON.stringify({ name: "example", version: "1.2.3" }),
    lockfile: JSON.stringify({ name: "example", version: "1.2.3", lockfileVersion: 3 }),
    versionSource: '/** Version. */\nexport const VERSION = "1.2.3";\n',
    changelog: CHANGELOG,
    ...changes,
  };
}

describe("release notes", () => {
  it("are the section of the version, without its heading and without what follows", () => {
    expect(releaseNotes(CHANGELOG, "1.2.3")).toBe(NOTES);
  });

  it("of the last section leave out the link definitions at the end of the file", () => {
    expect(releaseNotes(CHANGELOG, "1.2.2")).toBe("### Fixed\n\n- An older thing.");
  });

  it.each([
    ["a version the changelog does not have", CHANGELOG, "1.2.4"],
    ["a section without a date", CHANGELOG.replace("[1.2.3] - 2027-01-02", "[1.2.3]"), "1.2.3"],
    ["a date that is not one", CHANGELOG.replace("2027-01-02", "January 2027"), "1.2.3"],
    ["a section without entries", CHANGELOG, "Unreleased"],
    [
      "a version that is there twice",
      `${CHANGELOG}\n## [1.2.3] - 2027-01-03\n\n- Again.\n`,
      "1.2.3",
    ],
    ["a heading of another level", CHANGELOG.replace("## [1.2.3]", "### [1.2.3]"), "1.2.3"],
    ["a version that is only the start of one", CHANGELOG, "1.2"],
    ["an empty changelog", "", "1.2.3"],
  ])("are missing for %s", (_, changelog, version) => {
    expect(releaseNotes(changelog, version)).toBeNull();
  });

  it("are not read from a changelog above the size limit", () => {
    const padding = "x".repeat(MAX_CHANGELOG_LENGTH);
    expect(releaseNotes(`${CHANGELOG}${padding}`, "1.2.3")).toBeNull();
    expect(checkRelease("v1.2.3", files({ changelog: `${CHANGELOG}${padding}` })).problems).toEqual(
      ["CHANGELOG.md has no single dated section [1.2.3] with entries"],
    );
  });

  it("treat the version as text, not as a pattern", () => {
    expect(releaseNotes(CHANGELOG.replace("[1.2.3]", "[1x2x3]"), "1.2.3")).toBeNull();
    expect(releaseNotes(CHANGELOG, ".*")).toBeNull();
  });
});

describe("a release", () => {
  it("is ready when the tag, the three versions and the changelog agree", () => {
    expect(checkRelease("v1.2.3", files())).toEqual({ problems: [], notes: NOTES });
    expect(report("v1.2.3", files())).toEqual({
      code: 0,
      output: "release: the tag, the versions and the changelog agree\n",
    });
  });

  it.each([
    ["without the v", "1.2.3"],
    ["of another version", "v1.2.4"],
    ["with something after the version", "v1.2.3-rc.1"],
    ["with something before it", "xv1.2.3"],
    ["with a line break", "v1.2.3\n"],
    ["that is empty", ""],
    ["of a branch", "main"],
    ["longer than any version", `v1.2.3${" ".repeat(MAX_TAG_LENGTH)}`],
  ])("is refused under a tag %s", (_, tag) => {
    expect(checkRelease(tag, files()).problems).toEqual([
      "the tag is not v1.2.3, the version of package.json",
    ]);
  });

  it("never repeats the tag", () => {
    const tag = "v9.9.9\u001b[2J$(reboot)";
    const { code, output } = report(tag, files());
    expect(code).toBe(1);
    expect(output).toBe(
      "release: not ready\n  the tag is not v1.2.3, the version of package.json\n",
    );
  });

  it.each([
    ["is private", { name: "example", version: "1.2.3", private: true }],
    ["says it is not private", { name: "example", version: "1.2.3", private: false }],
  ])("is refused for a package that %s", (_, manifest) => {
    expect(
      checkRelease("v1.2.3", files({ packageJson: JSON.stringify(manifest) })).problems,
    ).toEqual(['package.json has a "private" member, so the package cannot be published']);
  });

  it.each([
    ["no version", JSON.stringify({ name: "example" })],
    ["a version that is not text", JSON.stringify({ version: 1 })],
    ["a prerelease version", JSON.stringify({ version: "1.2.3-rc.1" })],
    ["a version with a leading zero", JSON.stringify({ version: "1.02.3" })],
    ["a version of two numbers", JSON.stringify({ version: "1.2" })],
    ["a version with a line after it", JSON.stringify({ version: "1.2.3\n" })],
    ["a version under another member only", '{"__proto__": {"version": "1.2.3"}}'],
    ["text that is not JSON", "{"],
    ["JSON that is not an object", "null"],
    ["a list", '["1.2.3"]'],
  ])("is refused when package.json has %s, whatever the tag", (_, packageJson) => {
    for (const tag of ["v1.2.3", "vundefined", "v"]) {
      expect(checkRelease(tag, files({ packageJson }))).toEqual({
        problems: ["package.json has no version of the form 1.2.3"],
        notes: null,
      });
    }
  });

  it.each([
    ["another version", JSON.stringify({ version: "1.2.2" })],
    ["no version", JSON.stringify({})],
    ["text that is not JSON", "not json"],
  ])("is refused when package-lock.json has %s", (_, lockfile) => {
    expect(checkRelease("v1.2.3", files({ lockfile })).problems).toEqual([
      "package-lock.json is not at version 1.2.3",
    ]);
  });

  it.each([
    ["another version", 'export const VERSION = "1.2.2";\n'],
    ["the version in a comment only", '// export const VERSION = "1.2.3"\n'],
    ["nothing", ""],
  ])("is refused when src/version.ts has %s", (_, versionSource) => {
    expect(checkRelease("v1.2.3", files({ versionSource })).problems).toEqual([
      "src/version.ts is not at version 1.2.3",
    ]);
  });

  it("is refused while entries are left under Unreleased", () => {
    const changelog = CHANGELOG.replace(
      "## [Unreleased]\n",
      "## [Unreleased]\n\n### Added\n\n- Not in 1.2.3.\n",
    );
    expect(checkRelease("v1.2.3", files({ changelog }))).toEqual({
      problems: ["CHANGELOG.md still has entries under [Unreleased]"],
      notes: NOTES,
    });
  });

  it("is refused when the changelog has no section for the version", () => {
    const changelog = CHANGELOG.replace("[1.2.3] - 2027-01-02", "[1.3.0] - 2027-01-02");
    expect(checkRelease("v1.2.3", files({ changelog }))).toEqual({
      problems: ["CHANGELOG.md has no single dated section [1.2.3] with entries"],
      notes: null,
    });
  });

  it("lists everything that is wrong at once", () => {
    const { code, output } = report(
      "v2.0.0",
      files({
        packageJson: JSON.stringify({ version: "1.2.3", private: true }),
        lockfile: "{}",
        versionSource: "",
        changelog: "# Changelog\n\n## [Unreleased]\n\n- Something.\n",
      }),
    );
    expect(code).toBe(1);
    expect(output).toBe(
      [
        "release: not ready",
        "  the tag is not v1.2.3, the version of package.json",
        '  package.json has a "private" member, so the package cannot be published',
        "  package-lock.json is not at version 1.2.3",
        "  src/version.ts is not at version 1.2.3",
        "  CHANGELOG.md has no single dated section [1.2.3] with entries",
        "  CHANGELOG.md still has entries under [Unreleased]",
        "",
      ].join("\n"),
    );
  });
});

describe("this repository", () => {
  const version = (JSON.parse(read("package.json")) as { version: string }).version;
  const repository = {
    packageJson: read("package.json"),
    lockfile: read("package-lock.json"),
    versionSource: read("src/version.ts"),
    changelog: read("CHANGELOG.md"),
  };

  it("is ready to be released under the tag of its version, and under no other", () => {
    expect(checkRelease(`v${version}`, repository).problems).toEqual([]);
    expect(checkRelease(`v${version}.1`, repository).problems).toHaveLength(1);
  });

  it("has release notes that GitHub takes whole", () => {
    const notes = releaseNotes(repository.changelog, version) ?? "";
    expect(notes).toContain("### Added\n");
    // The body of a release may have 125,000 characters.
    expect(notes.length).toBeLessThan(125_000);
  });

  it("links the changelog's versions to the tags they are released under", () => {
    const base = "https://github.com/rodrigosuleiman/mcp-chaperone";
    expect(repository.changelog.trimEnd().split("\n").slice(-2)).toEqual([
      `[Unreleased]: ${base}/compare/v${version}...HEAD`,
      `[${version}]: ${base}/releases/tag/v${version}`,
    ]);
  });
});

describe("the command", () => {
  const SCRIPT = pathOf("scripts/release.ts");
  const version = (JSON.parse(read("package.json")) as { version: string }).version;
  const directory = mkdtempSync(join(tmpdir(), "release-test-"));
  afterAll(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  const run = (...args: string[]): { status: number | null; stdout: string; stderr: string } => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [SCRIPT, ...args], {
      encoding: "utf8",
      cwd: directory,
    });
    return { status, stdout, stderr };
  };

  it("exits with 0 for the tag of this version, from any directory", () => {
    expect(run(`v${version}`)).toEqual({
      status: 0,
      stdout: "release: the tag, the versions and the changelog agree\n",
      stderr: "",
    });
  });

  it("writes the notes where it is told, ending in one line feed", () => {
    const notes = join(directory, "notes.md");
    expect(run(`v${version}`, "--notes", notes).status).toBe(0);
    expect(readFileSync(notes, "utf8")).toBe(
      `${releaseNotes(read("CHANGELOG.md"), version) ?? ""}\n`,
    );
  });

  it("exits with 1 for any other tag, says why on stderr and writes no notes", () => {
    const notes = join(directory, "none.md");
    expect(run("v0.0.1", "--notes", notes)).toEqual({
      status: 1,
      stdout: "",
      stderr: `release: not ready\n  the tag is not v${version}, the version of package.json\n`,
    });
    expect(() => readFileSync(notes)).toThrow();
  });

  it("exits with 1 when the notes cannot be written, without saying where", () => {
    expect(run(`v${version}`, "--notes", join(directory, "missing", "notes.md"))).toEqual({
      status: 1,
      stdout: "",
      stderr: "release: the notes could not be written\n",
    });
  });

  it.each([
    ["no tag", []],
    ["an option it does not have", [`v${version}`, "--out", "x"]],
    ["--notes without a file", [`v${version}`, "--notes"]],
    ["more than it takes", [`v${version}`, "--notes", "x", "y"]],
  ])("exits with 1 and says how it is used when given %s", (_, args) => {
    expect(run(...args)).toEqual({
      status: 1,
      stdout: "",
      stderr: "usage: node scripts/release.ts <tag> [--notes <file>]\n",
    });
  });
});
