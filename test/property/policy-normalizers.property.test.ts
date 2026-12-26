import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { normalizeValue, NORMALIZERS } from "../../src/policy/index.js";
import type { JsonValue, Normalizer } from "../../src/policy/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** Any string, lone surrogates included. */
const anyText = fc.string({ unit: "binary", maxLength: 60 });
/** Well-formed text of any script. */
const unicodeText = fc.string({ unit: "grapheme", maxLength: 30 });

const normalizer = fc.constantFrom(...NORMALIZERS);
const normalizers = fc.array(normalizer, { maxLength: 6 });

/** The characters that mean something to the SQL scanner, and a few that do not. */
const sqlUnit = fc.constantFrom(
  "-",
  "-",
  "/",
  "*",
  "$",
  "$",
  "'",
  '"',
  "\\",
  "a",
  "t",
  "e",
  "E",
  "1",
  "_",
  " ",
  "\n",
  "\r",
  ";",
  "é",
);
/** Text made of the characters above: comments, strings and delimiters, mostly broken. */
const sqlSoup = fc.string({ unit: sqlUnit, maxLength: 40 });

/** The characters that mean something in a path. */
const pathSoup = fc.string({
  unit: fc.constantFrom("/", "/", "\\", ".", ".", "a", "b", " ", "%", "é"),
  maxLength: 40,
});

const WHITE_SPACE = /[\p{White_Space}\uFEFF]/u;

/** What one normalizer makes of a string that it must accept. */
function apply(name: Normalizer, text: string): string {
  const result = normalizeValue([name], text);
  if (result.outcome !== "value") {
    throw new Error(`expected ${name} to take the text, got ${result.outcome}`);
  }
  return result.value as string;
}

/** A piece of SQL text, and what must be left of it once comments are gone. */
interface Piece {
  readonly text: string;
  readonly left: string;
}

const kept = (text: string): Piece => ({ text, left: text });

/** What a string or a comment may hold: everything but what would end it. */
const inside = (...excluded: string[]): fc.Arbitrary<string> =>
  fc.string({
    unit: fc
      .constantFrom("-", "/", "*", "$", "'", '"', "a", "t", "1", " ", "\n", "\r", ";")
      .filter((unit) => !excluded.includes(unit)),
    maxLength: 12,
  });

/** Code between the other pieces. It starts and ends with a space, so nothing joins across it. */
const code = fc
  .string({
    unit: fc.constantFrom("a", "b", "1", " ", ",", ";", "(", ")", "=", "\n"),
    maxLength: 8,
  })
  .map((text) => kept(` ${text} `));

/** A plain string, in which a backslash is a character like any other, at its end too. */
const singleQuoted = fc
  .array(fc.oneof(inside("'"), fc.constant("''"), fc.constant("\\")), { maxLength: 3 })
  .map((parts) => kept(`'${parts.join("")}'`));

/** An escape string, in which a backslash takes the character after it. */
const escapeString = fc
  .tuple(
    fc.constantFrom("E", "e"),
    fc.array(fc.oneof(inside("'"), fc.constantFrom("''", "\\'", "\\\\", "\\n", "\\-", "\\/")), {
      maxLength: 3,
    }),
  )
  .map(([prefix, parts]) => kept(`${prefix}'${parts.join("")}'`));

const doubleQuoted = fc
  .array(fc.oneof(inside('"'), fc.constant('""'), fc.constant("\\")), { maxLength: 3 })
  .map((parts) => kept(`"${parts.join("")}"`));

const dollarQuoted = fc
  .tuple(fc.constantFrom("$$", "$t$", "$tag_1$", "$é$"), inside("$"))
  .map(([delimiter, text]) => kept(`${delimiter}${text}${delimiter}`));

const lineComment = fc
  .tuple(inside("\n", "\r"), fc.constantFrom("\n", "\r", "\r\n"))
  .map(([text, end]): Piece => ({ text: `--${text}${end}`, left: end }));

/** Block comments, nested up to three deep. Quotes inside mean nothing. */
const blockComment: fc.Arbitrary<Piece> = fc
  .letrec<{ comment: string }>((tie) => ({
    comment: fc
      .array(fc.oneof({ maxDepth: 3 }, inside("/", "*"), tie("comment")), { maxLength: 3 })
      .map((parts) => `/*${parts.join("")}*/`),
  }))
  .comment.map((text): Piece => ({ text, left: "" }));

/** SQL in which every string and every comment is whole, with code between them. */
const wellFormedSql = fc
  .tuple(
    code,
    fc.array(
      fc.tuple(
        fc.oneof(singleQuoted, escapeString, doubleQuoted, dollarQuoted, lineComment, blockComment),
        code,
      ),
      { maxLength: 8 },
    ),
  )
  .map(([first, rest]) => [first, ...rest.flat()]);

describe("policy normalizers", () => {
  it(
    "never throw, give one of the three outcomes, and repeat themselves, for any value",
    { timeout: TIMEOUT_MS },
    async () => {
      await fc.assert(
        fc.property(
          normalizers,
          fc.oneof(anyText, sqlSoup, pathSoup, fc.jsonValue()),
          (names, value) => {
            const copy = structuredClone(value);
            const result = normalizeValue(names, value as JsonValue);
            expect(["value", "unusable", "indeterminate"]).toContain(result.outcome);
            if (result.outcome === "value") {
              expect(typeof result.value).toBe(names.length === 0 ? typeof value : "string");
            }
            if (typeof value !== "string" && names.length > 0) {
              expect(result.outcome).toBe("unusable");
            }
            expect(normalizeValue(names, value as JsonValue)).toEqual(result);
            expect(value).toEqual(copy);
          },
        ),
        RUNS,
      );
    },
  );

  it("applying a list is applying each normalizer in turn", { timeout: TIMEOUT_MS }, async () => {
    await fc.assert(
      fc.property(normalizers, fc.oneof(anyText, sqlSoup, pathSoup), (names, text) => {
        let expected: JsonValue | undefined = text;
        for (const name of names) {
          const step = normalizeValue([name], expected);
          expected = step.outcome === "value" ? step.value : undefined;
          if (expected === undefined) {
            break;
          }
        }
        const result = normalizeValue(names, text);
        expect(result.outcome === "value" ? result.value : undefined).toBe(expected);
      }),
      RUNS,
    );
  });

  it(
    "PROP-15 strip_sql_comments never makes the string longer and never alters a string in it",
    { timeout: TIMEOUT_MS },
    async () => {
      await fc.assert(
        fc.property(fc.oneof(sqlSoup, anyText), (text) => {
          expect(apply("strip_sql_comments", text).length).toBeLessThanOrEqual(text.length);
        }),
        RUNS,
      );
      await fc.assert(
        fc.property(wellFormedSql, (pieces) => {
          const text = pieces.map((piece) => piece.text).join("");
          // Every string comes out as it went in, and every comment is gone.
          expect(apply("strip_sql_comments", text)).toBe(
            pieces.map((piece) => piece.left).join(""),
          );
        }),
        RUNS,
      );
    },
  );

  it("PROP-16 strip_sql_comments is idempotent", { timeout: TIMEOUT_MS }, async () => {
    await fc.assert(
      fc.property(
        fc.oneof(
          sqlSoup,
          anyText,
          wellFormedSql.map((pieces) => pieces.map((piece) => piece.text).join("")),
        ),
        (text) => {
          const once = apply("strip_sql_comments", text);
          expect(apply("strip_sql_comments", once)).toBe(once);
        },
      ),
      { numRuns: 5000 },
    );
  });

  it(
    "strip_sql_comments changes nothing in text that opens no comment",
    { timeout: TIMEOUT_MS },
    async () => {
      await fc.assert(
        fc.property(fc.oneof(sqlSoup, anyText), (text) => {
          fc.pre(!text.includes("--") && !text.includes("/*"));
          expect(apply("strip_sql_comments", text)).toBe(text);
        }),
        RUNS,
      );
    },
  );

  it("PROP-17 path is idempotent", { timeout: TIMEOUT_MS }, async () => {
    await fc.assert(
      fc.property(fc.oneof(pathSoup, anyText), (text) => {
        const once = apply("path", text);
        expect(apply("path", once)).toBe(once);
      }),
      RUNS,
    );
  });

  it(
    "path leaves no backslash, no empty or dot segment, and .. only at the front",
    { timeout: TIMEOUT_MS },
    async () => {
      await fc.assert(
        fc.property(pathSoup, (text) => {
          const result = apply("path", text);
          expect(result.length).toBeLessThanOrEqual(Math.max(text.length, 1));
          expect(result === "").toBe(text === "");
          expect(result).not.toContain("\\");
          expect(result).not.toContain("//");
          if (result === "." || result === "./" || result === "/" || result === "") {
            return;
          }
          const segments = result.replace(/^\//, "").replace(/\/$/, "").split("/");
          expect(segments).not.toContain("");
          expect(segments).not.toContain(".");
          const firstName = segments.findIndex((segment) => segment !== "..");
          expect(segments.slice(firstName === -1 ? segments.length : firstName)).not.toContain(
            "..",
          );
          // The names that are left were in the text, in the same order.
          const names = text.split(/[/\\]/);
          let from = 0;
          for (const segment of segments) {
            from = names.indexOf(segment, from) + 1;
            expect(from).toBeGreaterThan(0);
          }
        }),
        RUNS,
      );
    },
  );

  it(
    "trim, collapse_whitespace, lower and nfkc are idempotent",
    { timeout: TIMEOUT_MS },
    async () => {
      await fc.assert(
        fc.property(
          fc.constantFrom<Normalizer>("trim", "collapse_whitespace", "lower", "nfkc"),
          fc.oneof(anyText, unicodeText),
          (name, text) => {
            const first = normalizeValue([name], text);
            // Only nfkc can decline: a long run of combining marks.
            fc.pre(first.outcome === "value");
            const once = apply(name, text);
            expect(apply(name, once)).toBe(once);
          },
        ),
        RUNS,
      );
    },
  );

  it(
    "trim leaves no white space at the ends, and collapse_whitespace only single spaces",
    { timeout: TIMEOUT_MS },
    async () => {
      const spaced = fc.string({
        unit: fc.oneof(
          fc.constantFrom(" ", "\t", "\n", "\r", "\u000b", "\u0085", "\u00a0", "\u2003", "\u3000"),
          fc.constantFrom("\u2028", "\ufeff", "a", "b", "\u200b"),
        ),
        maxLength: 30,
      });
      await fc.assert(
        fc.property(fc.oneof(spaced, anyText), (text) => {
          const trimmed = apply("trim", text);
          expect(text).toContain(trimmed);
          expect(WHITE_SPACE.test(trimmed.charAt(0))).toBe(false);
          expect(WHITE_SPACE.test(trimmed.charAt(trimmed.length - 1))).toBe(false);

          const collapsed = apply("collapse_whitespace", text);
          expect(collapsed).not.toContain("  ");
          expect(WHITE_SPACE.test(collapsed.replaceAll(" ", ""))).toBe(false);
          // What is not white space is all there, in order.
          const visible = (value: string): string => value.replace(/[\p{White_Space}\uFEFF]/gu, "");
          expect(visible(collapsed)).toBe(visible(text));
          expect(visible(trimmed)).toBe(visible(text));
        }),
        RUNS,
      );
    },
  );

  it("url_decode undoes percent-encoding, once", { timeout: TIMEOUT_MS }, async () => {
    await fc.assert(
      fc.property(unicodeText, (text) => {
        const encoded = encodeURIComponent(text);
        expect(apply("url_decode", encoded)).toBe(text);
        expect(apply("url_decode", encodeURIComponent(encoded))).toBe(encoded);
        // Every byte written as an escape, whether it needed one or not.
        const escaped = [...new TextEncoder().encode(text)]
          .map((byte) => `%${byte.toString(16).padStart(2, "0")}`)
          .join("");
        expect(apply("url_decode", escaped)).toBe(text);
        expect(apply("url_decode", escaped.toUpperCase())).toBe(text);
      }),
      RUNS,
    );
  });

  it(
    "url_decode takes a text or refuses it whole, and never decodes twice",
    { timeout: TIMEOUT_MS },
    async () => {
      const escapes = fc.string({
        unit: fc.constantFrom("%", "%", "2", "5", "e", "E", "f", "c", "0", "a", "g", "+", "/"),
        maxLength: 20,
      });
      await fc.assert(
        fc.property(escapes, (text) => {
          const result = normalizeValue(["url_decode"], text);
          expect(["value", "unusable"]).toContain(result.outcome);
          if (result.outcome === "value") {
            const decoded = result.value as string;
            expect(decoded.length).toBeLessThanOrEqual(text.length);
            expect(decoded.split("+")).toHaveLength(text.split("+").length);
            // Each escape gave way to one byte: nothing was decoded a second time.
            const escapeCount = text.split("%").length - 1;
            expect(new TextEncoder().encode(decoded)).toHaveLength(text.length - 2 * escapeCount);
          }
        }),
        RUNS,
      );
    },
  );
});
