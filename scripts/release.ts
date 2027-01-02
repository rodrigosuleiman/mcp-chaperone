// Checks that the repository is ready to be released under a tag, and writes the
// release notes for it.
//
// A release is a tag `v<version>` on a commit whose package.json, package-lock.json and
// src/version.ts all say that version, whose package may be published, and whose
// CHANGELOG.md has a dated section for the version and nothing left under "Unreleased".
// The notes of the release are that section, as it is.
//
//   node scripts/release.ts <tag> [--notes <file>]
//
// Exit code 0 when everything agrees, 1 otherwise. Nothing of the tag is written out.
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** A tag longer than this is not read. */
export const MAX_TAG_LENGTH = 64;

/** A changelog longer than this is not read. */
export const MAX_CHANGELOG_LENGTH = 4 * 1024 * 1024;

const VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const HEADING = /^## \[([^\]\n]+)\](?: - (\d{4}-\d{2}-\d{2}))?$/;
const LINK_DEFINITION = /^\[[^\]\n]+\]: \S+$/;

/** The files a release is checked against, as text. */
export interface ReleaseFiles {
  readonly packageJson: string;
  readonly lockfile: string;
  /** `src/version.ts`. */
  readonly versionSource: string;
  readonly changelog: string;
}

export interface ReleaseCheck {
  /** What keeps the tag from being released; empty when nothing does. */
  readonly problems: readonly string[];
  /** The changelog section of the version, when there is one. */
  readonly notes: string | null;
}

interface Section {
  readonly name: string;
  readonly date: string | null;
  readonly body: string;
}

/** The second-level sections of a changelog, in order, without the link definitions at its end. */
function sections(changelog: string): Section[] {
  const found: { name: string; date: string | null; lines: string[] }[] = [];
  for (const line of changelog.split("\n")) {
    const heading = HEADING.exec(line);
    if (heading !== null) {
      found.push({ name: heading[1] ?? "", date: heading[2] ?? null, lines: [] });
    } else if (!LINK_DEFINITION.test(line)) {
      found.at(-1)?.lines.push(line);
    }
  }
  return found.map(({ name, date, lines }) => ({ name, date, body: lines.join("\n").trim() }));
}

/**
 * The text under `## [version] - date` in a changelog, or `null` when there is no such
 * section, when it has no date, when it is there twice or when it is empty.
 */
export function releaseNotes(changelog: string, version: string): string | null {
  if (changelog.length > MAX_CHANGELOG_LENGTH) {
    return null;
  }
  const named = sections(changelog).filter(({ name }) => name === version);
  const [only] = named;
  if (named.length !== 1 || only === undefined || only.date === null || only.body === "") {
    return null;
  }
  return only.body;
}

/** A property of parsed JSON, when the JSON is an object that has it as its own. */
function member(json: string, key: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return undefined;
  }
  return typeof parsed === "object" && parsed !== null && Object.hasOwn(parsed, key)
    ? (parsed as Record<string, unknown>)[key]
    : undefined;
}

/** Everything that keeps `tag` from being released from these files. */
export function checkRelease(tag: string, files: ReleaseFiles): ReleaseCheck {
  const version = member(files.packageJson, "version");
  if (typeof version !== "string" || !VERSION.test(version)) {
    return {
      problems: ["package.json has no version of the form 1.2.3"],
      notes: null,
    };
  }
  const problems: string[] = [];
  if (tag.length > MAX_TAG_LENGTH || tag !== `v${version}`) {
    problems.push(`the tag is not v${version}, the version of package.json`);
  }
  if (member(files.packageJson, "private") !== undefined) {
    problems.push('package.json has a "private" member, so the package cannot be published');
  }
  if (member(files.lockfile, "version") !== version) {
    problems.push(`package-lock.json is not at version ${version}`);
  }
  if (!files.versionSource.includes(`export const VERSION = "${version}";\n`)) {
    problems.push(`src/version.ts is not at version ${version}`);
  }
  const notes = releaseNotes(files.changelog, version);
  if (notes === null) {
    problems.push(`CHANGELOG.md has no single dated section [${version}] with entries`);
  }
  const unreleased =
    files.changelog.length > MAX_CHANGELOG_LENGTH
      ? []
      : sections(files.changelog).filter(({ name }) => name === "Unreleased");
  if (unreleased.some(({ body }) => body !== "")) {
    problems.push("CHANGELOG.md still has entries under [Unreleased]");
  }
  return { problems, notes };
}

/** What the command writes and exits with. */
export function report(tag: string, files: ReleaseFiles): { code: 0 | 1; output: string } {
  const { problems } = checkRelease(tag, files);
  if (problems.length === 0) {
    return { code: 0, output: "release: the tag, the versions and the changelog agree\n" };
  }
  return {
    code: 1,
    output: ["release: not ready", ...problems.map((problem) => `  ${problem}`), ""].join("\n"),
  };
}

if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const [tag, option, notesPath, ...rest] = process.argv.slice(2);
  const usage =
    tag === undefined ||
    rest.length > 0 ||
    (option !== undefined && (option !== "--notes" || notesPath === undefined));
  if (usage) {
    process.stderr.write("usage: node scripts/release.ts <tag> [--notes <file>]\n");
    process.exitCode = 1;
  } else {
    const at = (path: string): string => fileURLToPath(new URL(`../${path}`, import.meta.url));
    let files: ReleaseFiles | null = null;
    try {
      files = {
        packageJson: readFileSync(at("package.json"), "utf8"),
        lockfile: readFileSync(at("package-lock.json"), "utf8"),
        versionSource: readFileSync(at("src/version.ts"), "utf8"),
        changelog: readFileSync(at("CHANGELOG.md"), "utf8"),
      };
    } catch {
      process.stderr.write("release: a file of the repository could not be read\n");
      process.exitCode = 1;
    }
    if (files !== null) {
      let { code, output } = report(tag, files);
      const { notes } = checkRelease(tag, files);
      if (code === 0 && notes !== null && notesPath !== undefined) {
        try {
          writeFileSync(notesPath, `${notes}\n`);
        } catch {
          code = 1;
          output = "release: the notes could not be written\n";
        }
      }
      (code === 0 ? process.stdout : process.stderr).write(output);
      process.exitCode = code;
    }
  }
}
