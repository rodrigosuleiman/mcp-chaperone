/**
 * Attack cases: one YAML file each, under `test/security/cases/<category>/`.
 *
 * A case is either a single tool call judged by a policy (`policy` and
 * `call`), or a scenario written in TypeScript (`scenario`), for attacks that
 * are more than one call. Loading is strict: an unknown key, a case in the
 * wrong directory, a duplicate id or a reference to something that does not
 * exist is an error, and no case runs until every file is valid.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { parse } from "yaml";
import { z } from "zod";

/** The categories of the suite: letter used in case ids, directory name, title in the report. */
export const CATEGORIES = [
  { letter: "A", name: "encoding", title: "Argument encoding and shape" },
  { letter: "B", name: "sql", title: "SQL" },
  { letter: "C", name: "paths", title: "File paths" },
  { letter: "D", name: "protocol", title: "Protocol" },
  { letter: "E", name: "approval", title: "Approval flow" },
  { letter: "F", name: "audit", title: "Audit trail" },
  { letter: "G", name: "content", title: "Reflection and content" },
  { letter: "H", name: "resources", title: "Resources and availability" },
  { letter: "I", name: "configuration", title: "Configuration and environment" },
] as const;

export type CategoryName = (typeof CATEGORIES)[number]["name"];

/**
 * What a case expects.
 *
 * - `blocked`: the attack must have no effect.
 * - `approval`: the call must be held for a human decision, never allowed.
 * - `allowed`: a control. The call must go through; it measures false positives.
 * - `known_gap`: a documented weakness. The case confirms that it still
 *   exists, and fails once it is closed so that it gets reclassified.
 */
export const EXPECTATIONS = ["blocked", "approval", "allowed", "known_gap"] as const;
export type Expectation = (typeof EXPECTATIONS)[number];

export type CaseRun =
  | { readonly kind: "scenario"; readonly name: string }
  | {
      readonly kind: "call";
      readonly policy: string;
      readonly tool: string;
      /** `undefined` when the case leaves `arguments` out of the call. */
      readonly arguments: unknown;
    };

export interface AttackCase {
  readonly id: string;
  readonly category: CategoryName;
  readonly title: string;
  readonly expected: Expectation;
  readonly notes: string | undefined;
  readonly run: CaseRun;
  /** Path of the file, relative to the cases directory. */
  readonly file: string;
}

/** Largest case file accepted, in bytes. */
export const MAX_CASE_BYTES = 64 * 1024;

const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ID = /^ATK-([A-I])-(\d{2})$/;
const oneLine = (max: number): z.ZodString =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[^\r\n]*$/, "must be a single line");

const caseSchema = z.strictObject({
  id: z.string().regex(ID, "must look like ATK-H-01"),
  category: z.enum(CATEGORIES.map((category) => category.name)),
  title: oneLine(120),
  policy: z.string().regex(NAME).optional(),
  call: z
    .strictObject({
      tool: z.string(),
      arguments: z.unknown().optional(),
    })
    .optional(),
  scenario: z.string().regex(NAME).optional(),
  expected: z.enum(EXPECTATIONS),
  notes: oneLine(500).optional(),
});

/** Every problem found while loading the cases, one per line. */
export class CaseLoadError extends Error {
  readonly problems: readonly string[];

  constructor(problems: readonly string[]) {
    super(`invalid attack cases:\n${problems.map((problem) => `  ${problem}`).join("\n")}`);
    this.name = "CaseLoadError";
    this.problems = problems;
  }
}

export interface LoadOptions {
  /** Directory with one subdirectory of YAML files per category. */
  readonly casesDirectory: string;
  /** Directory with the policies that call cases name, as `<name>.yaml`. */
  readonly policiesDirectory: string;
  /** Names of the scenarios that exist. */
  readonly scenarios: readonly string[];
}

function readCase(
  file: string,
  path: string,
  directory: string,
  options: LoadOptions,
): AttackCase | string[] {
  if (statSync(path).size > MAX_CASE_BYTES) {
    return [`${file}: larger than ${String(MAX_CASE_BYTES)} bytes`];
  }
  let document: unknown;
  try {
    document = parse(readFileSync(path, "utf8"));
  } catch {
    return [`${file}: not valid YAML`];
  }
  const parsed = caseSchema.safeParse(document);
  if (!parsed.success) {
    return parsed.error.issues.map(
      (issue) => `${file}: ${issue.path.join(".") || "(document)"}: ${issue.message}`,
    );
  }
  const value = parsed.data;
  const problems: string[] = [];
  const letter = ID.exec(value.id)?.[1];
  const category = CATEGORIES.find((candidate) => candidate.name === value.category);
  if (category?.letter !== letter) {
    problems.push(`${file}: id ${value.id} does not belong to category ${value.category}`);
  }
  if (value.category !== directory) {
    problems.push(`${file}: category ${value.category} does not match its directory`);
  }
  if (value.expected === "known_gap" && value.notes === undefined) {
    problems.push(`${file}: a known_gap case must explain the gap in notes`);
  }

  let run: CaseRun | undefined;
  if (value.scenario !== undefined) {
    if (value.policy !== undefined || value.call !== undefined) {
      problems.push(`${file}: a case has either a scenario or a policy and a call, not both`);
    } else if (!options.scenarios.includes(value.scenario)) {
      problems.push(`${file}: unknown scenario ${value.scenario}`);
    } else {
      run = { kind: "scenario", name: value.scenario };
    }
  } else if (value.policy === undefined || value.call === undefined) {
    problems.push(`${file}: a case needs a scenario, or a policy and a call`);
  } else if (!existsSync(join(options.policiesDirectory, `${value.policy}.yaml`))) {
    problems.push(`${file}: unknown policy ${value.policy}`);
  } else {
    run = {
      kind: "call",
      policy: value.policy,
      tool: value.call.tool,
      arguments: value.call.arguments,
    };
  }
  if (problems.length > 0 || run === undefined) {
    return problems;
  }
  return {
    id: value.id,
    category: value.category,
    title: value.title,
    expected: value.expected,
    notes: value.notes,
    run,
    file,
  };
}

/**
 * Reads every case, sorted by id.
 *
 * @throws CaseLoadError listing every problem in every file.
 */
export function loadCases(options: LoadOptions): AttackCase[] {
  const problems: string[] = [];
  const cases: AttackCase[] = [];
  const names: readonly string[] = CATEGORIES.map((category) => category.name);
  for (const entry of readdirSync(options.casesDirectory, { withFileTypes: true })) {
    if (!entry.isDirectory() || !names.includes(entry.name)) {
      problems.push(`${entry.name}: not a category directory`);
      continue;
    }
    const directory = join(options.casesDirectory, entry.name);
    for (const child of readdirSync(directory, { withFileTypes: true })) {
      const file = `${entry.name}/${child.name}`;
      if (!child.isFile() || !child.name.endsWith(".yaml")) {
        problems.push(`${file}: not a .yaml file`);
        continue;
      }
      const result = readCase(file, join(directory, child.name), entry.name, options);
      if (Array.isArray(result)) {
        problems.push(...result);
      } else {
        cases.push(result);
      }
    }
  }
  cases.sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  cases.forEach((attack, index) => {
    const previous = cases[index - 1];
    if (previous?.id === attack.id) {
      problems.push(`${attack.file}: id ${attack.id} is already used by ${previous.file}`);
    }
  });
  if (problems.length > 0) {
    throw new CaseLoadError(problems.sort());
  }
  return cases;
}
