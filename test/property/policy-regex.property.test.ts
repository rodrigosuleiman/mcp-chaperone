import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { compilePattern, testValue } from "../../src/policy/index.js";
import type { CompiledPattern, JsonValue, Test } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** Any string, lone surrogates included. */
const anyText = fc.string({ unit: "binary", maxLength: 40 });
/** Well-formed text of any script. */
const unicodeText = fc.string({ unit: "grapheme", maxLength: 20 });
const flags = fc.constantFrom("", "i", "m", "s", "im", "is", "ms", "ims");

/** Every message a pattern can be refused with, apart from the reason of a syntax error. */
const REFUSALS =
  /^(lookahead is not supported|lookbehind is not supported|backreferences are not supported|is too complex: it compiles to more than 2000 instructions|is not a valid regular expression(: [a-zA-Z \])]+)?)$/;

function compiled(source: string, letters: string): CompiledPattern {
  const compilation = compilePattern(source, letters);
  if (!compilation.ok) {
    throw new Error(`expected a valid pattern: ${compilation.message}`);
  }
  return compilation.pattern;
}

/** `text` as a pattern that matches exactly it. */
function literal(text: string): string {
  return text.replace(/[\\^$.|?*+()[\]{}]/g, "\\$&");
}

/**
 * Patterns in the syntax RE2 and JavaScript share, over a small alphabet,
 * so that the two engines can be compared. Nesting is shallow and the texts
 * are short: the reference engine backtracks.
 */
const sharedPattern = fc.letrec<{ node: string }>((tie) => ({
  node: fc.oneof(
    { maxDepth: 3, depthSize: "small" },
    fc.constantFrom(
      "a",
      "b",
      "A",
      ".",
      "[ab]",
      "[^a]",
      "^",
      "$",
      "\\n",
      "\\b",
      "\\s",
      "\\d",
      "\\w",
    ),
    fc.tuple(tie("node"), tie("node")).map(([left, right]) => `${left}${right}`),
    fc.tuple(tie("node"), tie("node")).map(([left, right]) => `(${left}|${right})`),
    fc
      .tuple(tie("node"), fc.constantFrom("*", "+", "?", "{2}", "{0,2}", "*?"))
      .map(([inner, repeat]) => `(?:${inner})${repeat}`),
  ),
})).node;

const sharedText = fc.string({
  unit: fc.constantFrom("a", "b", "A", "B", "\n", " ", "1", "_"),
  maxLength: 12,
});

describe("policy patterns", () => {
  it(
    "compiling never throws, whatever the pattern, and a refusal never repeats it",
    async () => {
      await fc.assert(
        fc.property(
          fc.oneof(
            anyText,
            fc.string({ unit: fc.constantFrom(..."()[]{}?*+|\\^$.-,<>=!:a1PpkQE".split("")) }),
          ),
          flags,
          anyText,
          (source, letters, text) => {
            const compilation = compilePattern(source, letters);
            if (!compilation.ok) {
              expect(compilation.message).toMatch(REFUSALS);
              return;
            }
            expect(Object.isFrozen(compilation.pattern)).toBe(true);
            const first = compilation.pattern.test(text);
            expect(typeof first).toBe("boolean");
            expect(compilation.pattern.test(text)).toBe(first);
            // The same pattern compiled again says the same.
            expect(compiled(source, letters).test(text)).toBe(first);
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "matches and not_matches never agree on a string, and are both unsatisfied on anything else",
    async () => {
      await fc.assert(
        fc.property(
          sharedPattern,
          flags,
          fc.oneof(anyText, fc.jsonValue() as fc.Arbitrary<JsonValue>),
          (source, letters, value) => {
            const pattern = compiled(source, letters);
            const matches: Test = { operator: "matches", value: source, flags: letters, pattern };
            const notMatches: Test = { ...matches, operator: "not_matches" };
            const verdicts = [testValue(matches, value), testValue(notMatches, value)];
            if (typeof value === "string") {
              expect(verdicts.sort()).toEqual(["satisfied", "unsatisfied"]);
              expect(testValue(matches, value)).toBe(
                pattern.test(value) ? "satisfied" : "unsatisfied",
              );
            } else {
              expect(verdicts).toEqual(["unsatisfied", "unsatisfied"]);
            }
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "a text escaped into a pattern is found exactly where the text is",
    async () => {
      await fc.assert(
        fc.property(
          unicodeText,
          unicodeText,
          unicodeText,
          unicodeText,
          (needle, before, after, other) => {
            const pattern = compiled(literal(needle), "");
            expect(pattern.test(`${before}${needle}${after}`)).toBe(true);
            expect(pattern.test(other)).toBe(other.includes(needle));
            const whole = compiled(`^${literal(needle)}$`, "");
            expect(whole.test(needle)).toBe(true);
            expect(whole.test(`${before}${needle}${after}`)).toBe(
              `${before}${needle}${after}` === needle,
            );
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "agrees with the JavaScript engine on the syntax the two share, with every flag",
    async () => {
      await fc.assert(
        fc.property(sharedPattern, flags, sharedText, (source, letters, text) => {
          // `u` makes the reference match code points, as the engine under test does.
          const reference = new RegExp(source, `u${letters}`);
          expect(compiled(source, letters).test(text)).toBe(reference.test(text));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "ignoring case changes nothing for text without letters, and finds a text in any case",
    async () => {
      const word = fc.string({
        unit: fc.constantFrom(..."abcxyzéàσжk".split("")),
        minLength: 1,
        maxLength: 8,
      });
      await fc.assert(
        fc.property(
          word,
          fc.string({ unit: fc.constantFrom(..."0123456789 -_/.;".split("")) }),
          (letters, plain) => {
            const sensitive = compiled(`^${literal(letters)}$`, "");
            const insensitive = compiled(`^${literal(letters)}$`, "i");
            expect(insensitive.test(letters)).toBe(true);
            expect(insensitive.test(letters.toUpperCase())).toBe(true);
            expect(sensitive.test(letters.toUpperCase())).toBe(false);
            const digits = literal(plain);
            expect(compiled(`^${digits}$`, "i").test(plain)).toBe(true);
            expect(compiled(digits, "i").test(letters)).toBe(compiled(digits, "").test(letters));
          },
        ),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
