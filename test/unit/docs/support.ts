/** What the tests of the documents share: reading them, and reading their structure. */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const ROOT = new URL("../../../", import.meta.url);

export function pathOf(path: string): string {
  return fileURLToPath(new URL(path, ROOT));
}

export function read(path: string): string {
  return readFileSync(pathOf(path), "utf8");
}

/** A document without the content of its fenced code blocks, line for line. */
export function withoutCode(document: string): string {
  let fenced = false;
  return document
    .split("\n")
    .map((line) => {
      if (line.trimStart().startsWith("```")) {
        fenced = !fenced;
        return "";
      }
      return fenced ? "" : line;
    })
    .join("\n");
}

/** The headings of a document, outside code blocks: level and text. */
export function headingsOf(document: string): { level: number; text: string }[] {
  return [...withoutCode(document).matchAll(/^(#{1,6}) (.+)$/gm)].map((match) => ({
    level: (match[1] ?? "").length,
    text: match[2] ?? "",
  }));
}

/**
 * The anchors GitHub gives the headings of a document: lower case, without
 * punctuation, spaces as hyphens, and a number after a heading that repeats.
 */
export function anchorsOf(document: string): string[] {
  const seen = new Map<string, number>();
  return headingsOf(document).map(({ text }) => {
    const anchor = text
      .toLowerCase()
      .replace(/[^\p{L}\p{N} _-]/gu, "")
      .replaceAll(" ", "-");
    const count = seen.get(anchor) ?? 0;
    seen.set(anchor, count + 1);
    return count === 0 ? anchor : `${anchor}-${String(count)}`;
  });
}

/** The text of a second-level section of a document, without its heading. */
export function section(document: string, heading: string): string {
  const start = document.indexOf(`\n## ${heading}\n`);
  if (start === -1) {
    throw new Error(`there is no section "${heading}"`);
  }
  const body = document.slice(start + heading.length + 5);
  const end = body.search(/\n## /);
  return end === -1 ? body : body.slice(0, end);
}

/** The fenced code blocks of a text that are in a language, without their fences. */
export function codeBlocks(text: string, language: string): string[] {
  const blocks: string[] = [];
  let current: string[] | undefined;
  let indent = 0;
  for (const line of text.split("\n")) {
    const trimmed = line.trimStart();
    if (current === undefined) {
      if (trimmed === `\`\`\`${language}`) {
        current = [];
        indent = line.length - trimmed.length;
      }
    } else if (trimmed === "```") {
      blocks.push(current.map((inner) => inner.slice(indent)).join("\n") + "\n");
      current = undefined;
    } else {
      current.push(line);
    }
  }
  return blocks;
}

/** The cells of every row of the tables in a text, without the header and the rule under it. */
export function tableRows(text: string): string[][] {
  const rows: string[][] = [];
  let inTable = false;
  for (const indented of text.split("\n")) {
    // A table inside a list item is indented like the item's text.
    const line = indented.trimStart();
    if (!line.startsWith("|")) {
      inTable = false;
      continue;
    }
    const cells = line
      .slice(1, line.lastIndexOf("|"))
      .split(/(?<!\\)\|/)
      .map((cell) => cell.trim());
    if (inTable && !cells.every((cell) => /^:?-+:?$/.test(cell))) {
      rows.push(cells);
    }
    inTable = true;
  }
  return rows;
}
