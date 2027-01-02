import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { anchorsOf, pathOf, read, withoutCode } from "./support.ts";

const REPOSITORY = pathOf("");

/** A file as links name it: from the root of the repository, with forward slashes on every platform. */
function named(path: string): string {
  return relative(REPOSITORY, path).replaceAll("\\", "/");
}

/** Every Markdown file of the repository that is written by hand or generated into it. */
function documents(directory = REPOSITORY): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      return ["node_modules", "dist", "coverage", "reports"].includes(entry.name) ||
        entry.name.startsWith(".")
        ? []
        : documents(path);
    }
    return entry.name.endsWith(".md") ? [named(path)] : [];
  });
}

interface Link {
  readonly from: string;
  readonly target: string;
}

function linksOf(document: string): Link[] {
  return [...withoutCode(read(document)).matchAll(/\]\(([^)\s]+)\)/g)].map((match) => ({
    from: document,
    target: match[1] ?? "",
  }));
}

const all = documents().sort();
const links = all.flatMap(linksOf);
const local = links.filter((link) => !/^[a-z][a-z0-9+.-]*:/i.test(link.target));

describe("the documents of the repository", () => {
  it("are the ones this test looks at", () => {
    expect(all).toEqual(
      expect.arrayContaining([
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "README.md",
        "SECURITY.md",
        "docs/adr/README.md",
        "docs/commands.md",
        "docs/configuration.md",
        "docs/limitations.md",
        "docs/policy-reference.md",
        "docs/roadmap.md",
        "docs/tool-calls.md",
        "examples/demo/README.md",
        "examples/policies/README.md",
        "test/security/README.md",
      ]),
    );
    expect(local.length).toBeGreaterThan(150);
  });

  it("link only to files that exist", () => {
    const missing = local.filter(({ from, target }) => {
      const path = target.split("#")[0] ?? "";
      return path !== "" && !existsSync(resolve(REPOSITORY, dirname(from), path));
    });
    expect(missing).toEqual([]);
  });

  it("link only to headings that exist", () => {
    const missing = local.filter(({ from, target }) => {
      const [path = "", anchor] = target.split("#");
      if (anchor === undefined) {
        return false;
      }
      const file = path === "" ? from : named(resolve(REPOSITORY, dirname(from), path));
      if (!file.endsWith(".md")) {
        // An anchor into a file that is not a document is a line of code: nothing to check.
        return false;
      }
      return !existsSync(join(REPOSITORY, file)) || !anchorsOf(read(file)).includes(anchor);
    });
    expect(missing).toEqual([]);
  });

  it("never link out of the repository by a path", () => {
    const outside = local.filter(({ from, target }) => {
      const path = target.split("#")[0] ?? "";
      return relative(REPOSITORY, resolve(REPOSITORY, dirname(from), path)).startsWith("..");
    });
    expect(outside).toEqual([]);
  });

  it("show no picture that is not in the repository", () => {
    const pictures = all.flatMap((document) =>
      [...read(document).matchAll(/!\[[^\]]*\]\(([^)\s]+)\)|<img[^>]+src="([^"]+)"/g)].map(
        (match) => ({ from: document, target: match[1] ?? match[2] ?? "" }),
      ),
    );
    const absent = pictures.filter(
      ({ from, target }) =>
        !target.startsWith("https://") && !existsSync(resolve(REPOSITORY, dirname(from), target)),
    );
    expect(absent).toEqual([]);
    // The only pictures loaded from elsewhere are the badges at the top of the README.
    expect(
      pictures.filter(({ target }) => target.startsWith("https://")).map((p) => p.from),
    ).toEqual(["README.md", "README.md", "README.md"]);
  });

  it("are all reachable from the README, directly or through one document", () => {
    const reached = new Set(["README.md"]);
    const queue = ["README.md"];
    for (let document = queue.shift(); document !== undefined; document = queue.shift()) {
      for (const link of local.filter(({ from }) => from === document)) {
        const path = link.target.split("#")[0] ?? "";
        if (path === "") {
          continue;
        }
        let file = named(resolve(REPOSITORY, dirname(document), path));
        if (existsSync(join(REPOSITORY, file)) && statSync(join(REPOSITORY, file)).isDirectory()) {
          file = `${file}/README.md`;
        }
        if (file.endsWith(".md") && !reached.has(file) && existsSync(join(REPOSITORY, file))) {
          reached.add(file);
          queue.push(file);
        }
      }
    }
    expect(all.filter((document) => !reached.has(document))).toEqual([]);
  });
});
