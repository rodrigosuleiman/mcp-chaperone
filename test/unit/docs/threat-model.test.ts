import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { NO_TLS_REFUSED_TEXT } from "../../../src/cli/ui.js";
import { RESERVED_ENV_PREFIX } from "../../../src/upstream/env.js";
import { loadCases } from "../../security/lib/cases.ts";
import { SCENARIOS } from "../../security/scenarios/index.ts";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string): string => readFileSync(fileURLToPath(new URL(path, ROOT)), "utf8");

const MODEL = read("docs/threat-model.md");
const flat = MODEL.replace(/\s+/g, " ");
const cases = loadCases({
  casesDirectory: fileURLToPath(new URL("test/security/cases", ROOT)),
  policiesDirectory: fileURLToPath(new URL("test/security/policies", ROOT)),
  scenarios: Object.keys(SCENARIOS),
});
const expected = new Map(cases.map((attack) => [attack.id, attack.expected]));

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

describe("the threat model", () => {
  it("names only attack cases that exist", () => {
    const named = [...new Set(MODEL.match(/ATK-[A-I]-\d{2}/g))];
    expect(named.length).toBeGreaterThan(60);
    expect(named.filter((id) => !expected.has(id))).toEqual([]);
  });

  it("calls a known gap what the suite records as one, and nothing else", () => {
    const gaps = cases.filter((attack) => attack.expected === "known_gap").map((a) => a.id);
    // The gaps about approvals, the audit trail, redaction and what the upstream sends are
    // named one by one; the ones of the reference policies are referred to as a group.
    for (const id of gaps.filter((gap) => /^ATK-[EFG]-/.test(gap))) {
      expect(MODEL).toContain(id);
    }
    const stops = [...flat.matchAll(/\(([^()]*), (?:a )?known gaps?\)/g)].flatMap(
      (match) => (match[1] ?? "").match(/ATK-[A-I]-\d{2}/g) ?? [],
    );
    expect(stops.sort()).toEqual([
      "ATK-E-18",
      "ATK-F-05",
      "ATK-F-06",
      "ATK-G-04",
      "ATK-G-05",
      "ATK-G-06",
      "ATK-G-07",
    ]);
    expect(stops.every((id) => expected.get(id) === "known_gap")).toBe(true);
  });

  it("says that a case holds only where the suite expects the attack to fail", () => {
    const shown = [...new Set(MODEL.match(/ATK-[A-I]-\d{2}/g))].filter(
      (id) => expected.get(id) === "allowed",
    );
    // Controls are calls that must go through: none is cited as a defense.
    expect(shown).toEqual([]);
  });

  it("links only to files and headings that exist", () => {
    const links = [...MODEL.matchAll(/\]\(([^)#\s]*)(?:#([^)\s]+))?\)/g)];
    expect(links.length).toBeGreaterThanOrEqual(15);
    for (const [, path = "", anchor] of links) {
      const target = new URL(path === "" ? "threat-model.md" : path, new URL("docs/", ROOT));
      expect(existsSync(fileURLToPath(target)), path).toBe(true);
      if (anchor !== undefined) {
        expect(
          anchorsOf(readFileSync(fileURLToPath(target), "utf8")),
          `${path}#${anchor}`,
        ).toContain(anchor);
      }
    }
  });

  it("has a section for every actor of its table", () => {
    const start = MODEL.indexOf("| Actor");
    const rows = MODEL.slice(start, MODEL.indexOf("\n\n", start)).split("\n").slice(2);
    const sections = MODEL.match(/^### .+$/gm) ?? [];
    expect(rows).toHaveLength(8);
    expect(sections).toHaveLength(rows.length);
  });

  it("is where the README and the list of limitations send the reader", () => {
    expect(read("README.md")).toContain("[threat model](docs/threat-model.md)");
    expect(read("docs/limitations.md")).toContain("[threat model](threat-model.md)");
  });

  it("quotes the option, the prefix and the settings as the code spells them", () => {
    expect(NO_TLS_REFUSED_TEXT).toContain("--i-understand-no-tls");
    expect(flat).toContain("`--i-understand-no-tls`");
    expect(flat).toContain(`every \`${RESERVED_ENV_PREFIX}\` variable`);
    for (const setting of [
      "approval.max_pending",
      "approval.forbid_self_approval",
      "approval.notify.include_args",
      "approval.notify.webhook_url",
      "audit.max_arg_bytes",
      "audit.on_failure: allow",
    ]) {
      expect(flat).toContain(`\`${setting}\``);
    }
  });
});
