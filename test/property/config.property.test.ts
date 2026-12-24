import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as fc from "fast-check";
import { afterAll, describe, expect, it } from "vitest";

import { ConfigError, interpolate, loadConfig, parseYaml } from "../../src/config/index.js";

const scratch = mkdtempSync(join(tmpdir(), "config-property-"));
const file = join(scratch, "chaperone.config.yaml");

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

/** Loads `text` as a configuration file. Returns the error when it is rejected. */
function load(text: string, env: Record<string, string> = {}): ConfigError | undefined {
  writeFileSync(file, text);
  try {
    loadConfig({ path: file, env });
    return undefined;
  } catch (error) {
    if (error instanceof ConfigError) {
      return error;
    }
    throw error;
  }
}

/** Every place of a configuration file where a string, or anything else, can go. */
const SLOTS = [
  "version",
  "upstream",
  "upstream.name",
  "upstream.command",
  "upstream.args",
  "upstream.args[0]",
  "upstream.env",
  "upstream.env.KEY",
  "upstream.cwd",
  "upstream.start_timeout_ms",
  "policy.path",
  "policy.watch",
  "actor.id",
  "store.driver",
  "store.url",
  "approval.wait_seconds",
  "approval.notify.webhook_url",
  "approval.notify.format",
  "audit.on_failure",
  "audit.redact_keys",
  "audit.redact_keys[0]",
  "audit.redact_values",
  "limits.max_message_bytes",
  "logging.level",
  "logging",
] as const;

function configWith(slot: (typeof SLOTS)[number], value: string): string {
  const at = (name: string, fallback: string): string => (slot === name ? value : fallback);
  return [
    `version: ${at("version", "1")}`,
    slot === "upstream" ? `upstream: ${value}` : "upstream:",
    ...(slot === "upstream"
      ? []
      : [
          `  name: ${at("upstream.name", "demo")}`,
          `  command: ${at("upstream.command", "server")}`,
          `  args: ${slot === "upstream.args[0]" ? `[${value}]` : at("upstream.args", "[]")}`,
          `  env: ${slot === "upstream.env.KEY" ? `{KEY: ${value}}` : at("upstream.env", "{}")}`,
          `  cwd: ${at("upstream.cwd", ".")}`,
          `  start_timeout_ms: ${at("upstream.start_timeout_ms", "1000")}`,
        ]),
    "policy:",
    `  path: ${at("policy.path", "policy.yaml")}`,
    `  watch: ${at("policy.watch", "true")}`,
    "actor:",
    `  id: ${at("actor.id", "alice")}`,
    "store:",
    `  driver: ${at("store.driver", "memory")}`,
    `  url: ${at("store.url", "postgres://db")}`,
    "approval:",
    `  wait_seconds: ${at("approval.wait_seconds", "45")}`,
    "  notify:",
    `    webhook_url: ${at("approval.notify.webhook_url", "https://hooks.example")}`,
    `    format: ${at("approval.notify.format", "slack")}`,
    "audit:",
    `  on_failure: ${at("audit.on_failure", "deny")}`,
    `  redact_keys: ${slot === "audit.redact_keys[0]" ? `[${value}]` : at("audit.redact_keys", "[]")}`,
    `  redact_values: ${at("audit.redact_values", "default")}`,
    "limits:",
    `  max_message_bytes: ${at("limits.max_message_bytes", "1024")}`,
    slot === "logging" ? `logging: ${value}` : `logging:\n  level: ${at("logging.level", "info")}`,
    "",
  ].join("\n");
}

describe("configuration (properties)", () => {
  it("the reference configuration used by these properties is valid", () => {
    expect(load(configWith("version", "1"))).toBeUndefined();
  });

  it("CF-25 no error message ever contains the value of an interpolated variable", async () => {
    await fc.assert(
      fc.property(
        fc.constantFrom(...SLOTS),
        fc.string({ minLength: 1, maxLength: 40 }),
        fc.constantFrom(
          "${SECRET}",
          "'${SECRET}'",
          "x-${SECRET}",
          "${SECRET} ${UNSET}",
          "${SECRET}${",
        ),
        (slot, noise, reference) => {
          // Long and distinctive enough that it cannot be part of a fixed message by chance.
          const secret = `SECRET<${noise}>0123456789`;
          const error = load(configWith(slot, reference), { SECRET: secret });
          if (error !== undefined) {
            expect(error.message).not.toContain(secret);
            expect(error.lines().join("\n")).not.toContain(secret);
            expect(JSON.stringify(error.issues)).not.toContain(JSON.stringify(secret).slice(1, -1));
          }
        },
      ),
    );
  });

  it("any text is either loaded or rejected with a ConfigError, each issue with a message", async () => {
    await fc.assert(
      fc.property(
        fc.oneof(
          fc.string(),
          fc.string({ unit: "binary" }),
          fc
            .tuple(fc.constantFrom(...SLOTS), fc.string({ maxLength: 30 }))
            .map(([slot, value]) => configWith(slot, value)),
          fc
            .tuple(fc.constantFrom(...SLOTS), fc.json())
            .map(([slot, value]) => configWith(slot, value)),
        ),
        (text) => {
          const error = load(text, { A: "a" });
          if (error !== undefined) {
            expect(error.issues.length).toBeGreaterThan(0);
            for (const issue of error.issues) {
              expect(issue.message.length).toBeGreaterThan(0);
              expect(issue.line ?? 1).toBeGreaterThanOrEqual(1);
              expect(issue.column ?? 1).toBeGreaterThanOrEqual(1);
            }
          }
        },
      ),
    );
  });

  it("parsing YAML never throws and only ever yields plain, finite, acyclic data", async () => {
    const isPlain = (value: unknown, depth = 0): boolean => {
      if (depth > 64) {
        return false;
      }
      if (value === null || typeof value === "string" || typeof value === "boolean") {
        return true;
      }
      if (typeof value === "number") {
        return Number.isFinite(value);
      }
      if (Array.isArray(value)) {
        return value.every((item) => isPlain(item, depth + 1));
      }
      return (
        typeof value === "object" &&
        Object.getPrototypeOf(value) === Object.prototype &&
        Object.values(value).every((item) => isPlain(item, depth + 1))
      );
    };
    await fc.assert(
      fc.property(
        fc.oneof(
          fc.string(),
          fc.json(),
          fc
            .array(
              fc.constantFrom(
                "a: ",
                "&a ",
                "*a",
                "[",
                "]",
                "{",
                "}",
                "\n",
                "  ",
                "- ",
                "!t ",
                "b",
                ",",
              ),
              {
                maxLength: 30,
              },
            )
            .map((parts) => parts.join("")),
        ),
        (text) => {
          const outcome = parseYaml(text);
          if (outcome.ok) {
            expect(isPlain(outcome.document.value)).toBe(true);
          } else {
            expect(outcome.issues.length).toBeGreaterThan(0);
          }
        },
      ),
    );
  });
});

describe("interpolate (properties)", () => {
  const name = fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,10}$/);

  it("text without a reference comes back unchanged", async () => {
    await fc.assert(
      fc.property(
        fc.string().filter((text) => !text.includes("${")),
        fc.dictionary(name, fc.string()),
        (text, env) => {
          expect(interpolate(text, env)).toEqual({ ok: true, value: text });
        },
      ),
    );
  });

  it("CF-14 a value is inserted exactly as it is, whatever it contains", async () => {
    await fc.assert(
      fc.property(
        name,
        fc.oneof(fc.string(), fc.constantFrom("${A}", "${A:-b}", "$(id)", "`id`", "}", "${")),
        fc.string().filter((text) => !text.includes("${")),
        fc.string().filter((text) => !text.includes("${")),
        (variable, value, before, after) => {
          expect(
            interpolate(`${before}\${${variable}}${after}`, { A: "expanded", [variable]: value }),
          ).toEqual({ ok: true, value: `${before}${value}${after}` });
        },
      ),
    );
  });

  it("never throws, and a failure never contains a value from the environment", async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.oneof(fc.string(), fc.constantFrom("${", "}", ":-", "${A}", "${B:-x}", "$")), {
          maxLength: 8,
        }),
        fc.string({ minLength: 6 }),
        (parts, value) => {
          const secret = `<<${value}>>`;
          const result = interpolate(parts.join(""), { A: secret });
          if (!result.ok) {
            expect(result.message).not.toContain(secret);
          }
        },
      ),
    );
  });
});
