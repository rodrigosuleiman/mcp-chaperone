import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  ALLOWED_LICENSES,
  checkLicenses,
  isAllowedLicense,
  MAX_LICENSE_LENGTH,
  MAX_REPORTED_PROBLEMS,
  report,
} from "../../../scripts/check-licenses.ts";

const ROOT = new URL("../../../", import.meta.url);
const read = (path: string): string => readFileSync(fileURLToPath(new URL(path, ROOT)), "utf8");

/** A lockfile with these packages, next to the project's own entry. */
function lockfile(packages: Record<string, unknown>): unknown {
  return {
    name: "example",
    lockfileVersion: 3,
    packages: { "": { name: "example", license: "Apache-2.0" }, ...packages },
  };
}

describe("license expressions", () => {
  it("allows each license on the list by its exact name", () => {
    for (const license of ALLOWED_LICENSES) {
      expect(isAllowedLicense(license)).toBe(true);
    }
  });

  it.each([
    "GPL-3.0-only",
    "AGPL-3.0-or-later",
    "MPL-2.0",
    "UNLICENSED",
    "SEE LICENSE IN x",
    "mit",
  ])("does not allow %s", (license) => {
    expect(isAllowedLicense(license)).toBe(false);
  });

  it("allows an alternative when either side is allowed", () => {
    expect(isAllowedLicense("GPL-2.0-only OR MIT")).toBe(true);
    expect(isAllowedLicense("(MIT OR GPL-3.0-only)")).toBe(true);
    expect(isAllowedLicense("GPL-2.0-only OR GPL-3.0-only")).toBe(false);
  });

  it("allows a conjunction only when both sides are allowed", () => {
    expect(isAllowedLicense("MIT AND ISC")).toBe(true);
    expect(isAllowedLicense("MIT AND GPL-3.0-only")).toBe(false);
    expect(isAllowedLicense("GPL-3.0-only AND MIT")).toBe(false);
  });

  it("binds AND tighter than OR, and honors parentheses", () => {
    expect(isAllowedLicense("MIT OR GPL-3.0-only AND GPL-2.0-only")).toBe(true);
    expect(isAllowedLicense("(MIT OR GPL-3.0-only) AND GPL-2.0-only")).toBe(false);
    expect(isAllowedLicense("GPL-2.0-only AND (MIT OR GPL-3.0-only)")).toBe(false);
    expect(isAllowedLicense("ISC AND (MIT OR GPL-3.0-only)")).toBe(true);
    expect(isAllowedLicense("((MIT))")).toBe(true);
  });

  it.each([
    "",
    "   ",
    "MIT OR",
    "OR MIT",
    "MIT AND",
    "MIT ISC",
    "(MIT",
    "MIT)",
    "()",
    "MIT OR OR ISC",
    "MIT, ISC",
    "MIT/ISC",
    "MIT\u0000",
    "Apache-2.0 WITH LLVM-exception",
    "MIT WITH",
    "WITH",
    "AND",
  ])("does not allow what it cannot read: %j", (license) => {
    expect(isAllowedLicense(license)).toBe(false);
  });

  it("does not allow an unreadable tail after an allowed license", () => {
    expect(isAllowedLicense("MIT OR GPL-3.0-only ???")).toBe(false);
    expect(isAllowedLicense("MIT ) OR ISC")).toBe(false);
  });

  it("does not read an expression above the length limit", () => {
    const padded = `MIT${" ".repeat(MAX_LICENSE_LENGTH - 3)}`;
    expect(padded).toHaveLength(MAX_LICENSE_LENGTH);
    expect(isAllowedLicense(padded)).toBe(true);
    expect(isAllowedLicense(`${padded} `)).toBe(false);
  });

  it("takes the list it is given", () => {
    expect(isAllowedLicense("MIT", ["ISC"])).toBe(false);
    expect(isAllowedLicense("ISC", ["ISC"])).toBe(true);
  });
});

describe("checking a lockfile", () => {
  it("passes packages whose licenses are on the list and counts them", () => {
    const check = checkLicenses(
      lockfile({
        "node_modules/a": { version: "1.0.0", license: "MIT" },
        "node_modules/b": { version: "1.0.0", license: "(BSD-3-Clause OR GPL-2.0-only)" },
      }),
    );
    expect(check).toEqual({ checked: 2, problems: [] });
  });

  it("reports a license that is not on the list, with the package and the license", () => {
    const check = checkLicenses(
      lockfile({
        "node_modules/a": { license: "MIT" },
        "node_modules/a/node_modules/c": { license: "GPL-3.0-only" },
      }),
    );
    expect(check.checked).toBe(2);
    expect(check.problems).toEqual([
      { package: "node_modules/a/node_modules/c", reason: "not_allowed", license: "GPL-3.0-only" },
    ]);
  });

  it.each([undefined, "", "  ", null, 7, ["MIT"], { type: "MIT" }])(
    "reports a package that states no license: %j",
    (license) => {
      const check = checkLicenses(lockfile({ "node_modules/a": { version: "1.0.0", license } }));
      expect(check.problems).toEqual([
        { package: "node_modules/a", reason: "missing", license: null },
      ]);
    },
  );

  it("does not look at packages that only development needs", () => {
    const check = checkLicenses(
      lockfile({
        "node_modules/tool": { dev: true, license: "GPL-3.0-only" },
        "node_modules/nameless": { dev: true },
      }),
    );
    expect(check).toEqual({ checked: 0, problems: [] });
  });

  it("looks at optional and peer packages, and at those that are optional or for development", () => {
    const check = checkLicenses(
      lockfile({
        "node_modules/o": { optional: true, license: "GPL-3.0-only" },
        "node_modules/p": { peer: true, license: "GPL-3.0-only" },
        "node_modules/d": { devOptional: true, license: "GPL-3.0-only" },
        "node_modules/f": { dev: false, license: "GPL-3.0-only" },
        "node_modules/t": { dev: "true", license: "GPL-3.0-only" },
      }),
    );
    expect(check.checked).toBe(5);
    expect(check.problems.map((problem) => problem.package)).toEqual([
      "node_modules/o",
      "node_modules/p",
      "node_modules/d",
      "node_modules/f",
      "node_modules/t",
    ]);
  });

  it("does not take the project's own entry for a dependency", () => {
    expect(
      checkLicenses({ lockfileVersion: 3, packages: { "": { license: "GPL-3.0-only" } } }),
    ).toEqual({
      checked: 0,
      problems: [],
    });
  });

  it.each([
    null,
    "text",
    [],
    {},
    { lockfileVersion: 3 },
    { lockfileVersion: 2, packages: {} },
    { lockfileVersion: "3", packages: {} },
    { lockfileVersion: 3, packages: [] },
    { lockfileVersion: 3, packages: { "node_modules/a": "MIT" } },
    { lockfileVersion: 3, packages: { "node_modules/a": null } },
  ])("refuses what is not a version 3 lockfile: %j", (value) => {
    expect(() => checkLicenses(value)).toThrow(new Error("not a version 3 package-lock.json"));
  });
});

describe("the command's report", () => {
  const text = (packages: Record<string, unknown>): string => JSON.stringify(lockfile(packages));

  it("exits with 0 and says how many packages it looked at", () => {
    expect(
      report(text({ "node_modules/a": { license: "MIT" }, "node_modules/b": { license: "ISC" } })),
    ).toEqual({
      code: 0,
      output: "licenses: 2 packages installed with the gateway, every license is on the list\n",
    });
  });

  it("exits with 1 and names each package and what is wrong with it", () => {
    const { code, output } = report(
      text({
        "node_modules/a": { license: "MIT" },
        "node_modules/b": { license: "GPL-3.0-only" },
        "node_modules/c": {},
      }),
    );
    expect(code).toBe(1);
    expect(output).toBe(
      [
        "licenses: 2 of 3 packages installed with the gateway are not acceptable",
        '  "node_modules/b" has a license that is not on the list: "GPL-3.0-only"',
        '  "node_modules/c" states no license',
        `allowed: ${ALLOWED_LICENSES.join(", ")}`,
        "",
      ].join("\n"),
    );
  });

  it("exits with 1 for a file that is not JSON or not a lockfile", () => {
    const refusal = {
      code: 1,
      output: "licenses: the file is not a version 3 package-lock.json\n",
    };
    expect(report("{")).toEqual(refusal);
    expect(report("")).toEqual(refusal);
    expect(report('{"lockfileVersion":1,"dependencies":{}}')).toEqual(refusal);
  });

  it("exits with 1 for a lockfile that names no package to check", () => {
    const refusal = { code: 1, output: "licenses: the lockfile names no package to check\n" };
    expect(report(text({}))).toEqual(refusal);
    expect(report(text({ "node_modules/tool": { dev: true, license: "MIT" } }))).toEqual(refusal);
  });

  it("writes out a bounded number of problems and the real count", () => {
    const packages: Record<string, unknown> = {};
    for (let index = 0; index < MAX_REPORTED_PROBLEMS + 3; index += 1) {
      packages[`node_modules/p${String(index)}`] = { license: "GPL-3.0-only" };
    }
    const { code, output } = report(text(packages));
    const lines = output.split("\n");
    expect(code).toBe(1);
    expect(lines[0]).toBe(
      `licenses: ${String(MAX_REPORTED_PROBLEMS + 3)} of ${String(MAX_REPORTED_PROBLEMS + 3)} packages installed with the gateway are not acceptable`,
    );
    expect(lines.filter((line) => line.includes("not on the list"))).toHaveLength(
      MAX_REPORTED_PROBLEMS,
    );
    expect(lines).toContain("  and 3 more");
  });

  it("keeps a name or a license from breaking out of its line or running on", () => {
    const { output } = report(
      text({
        "node_modules/a\nlicenses: fine": { license: `GPL\u001b[2J\u2028${"x".repeat(150)}` },
      }),
    );
    const lines = output.split("\n");
    expect(lines).toHaveLength(4);
    expect(lines[1]).toBe(
      `  "node_modules/a\\nlicenses: fine" has a license that is not on the list: "GPL\\u001b[2J\\u2028${"x".repeat(112)}..."`,
    );
    // eslint-disable-next-line no-control-regex
    expect(output).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\uffff]/);
  });
});

describe("the project's own lockfile", () => {
  const LOCKFILE = read("package-lock.json");

  it("passes the check", () => {
    const { code, output } = report(LOCKFILE);
    expect(output).toMatch(
      /^licenses: \d+ packages installed with the gateway, every license is on the list\n$/,
    );
    expect(code).toBe(0);
  });

  it("is checked for every runtime dependency the package declares", () => {
    const declared = Object.keys(
      (JSON.parse(read("package.json")) as { dependencies: Record<string, string> }).dependencies,
    );
    const packages = (JSON.parse(LOCKFILE) as { packages: Record<string, { dev?: boolean }> })
      .packages;
    expect(declared.length).toBeGreaterThan(0);
    for (const name of declared) {
      expect(packages[`node_modules/${name}`]?.dev).toBeUndefined();
    }
    expect(checkLicenses(JSON.parse(LOCKFILE)).checked).toBeGreaterThanOrEqual(declared.length);
  });

  it("is what the npm script and the workflow read", () => {
    const scripts = (JSON.parse(read("package.json")) as { scripts: Record<string, string> })
      .scripts;
    expect(scripts["audit:licenses"]).toBe("node scripts/check-licenses.ts");
  });
});
