import { jsonTypeOf, MAX_TESTED_STRING_LENGTH } from "./operators.js";
import type { JsonValue, Normalizer } from "./schema.js";

/**
 * Longest string a normalizer is given or may produce, in UTF-16 code units.
 * A longer one makes the test indeterminate. It is the length above which a
 * pattern or a substring test gives up too.
 */
export const MAX_NORMALIZED_STRING_LENGTH = MAX_TESTED_STRING_LENGTH;

/**
 * Most combining marks in a row that `nfkc` puts in order. Unicode
 * normalization sorts every run of marks, and the time that takes grows with
 * the square of the length of the run: a quarter of a million marks keep the
 * engine busy for tens of seconds. Thirty is the bound of the Unicode
 * Stream-Safe Text Format (UAX #15), which no text of a real language exceeds.
 */
export const MAX_COMBINING_SEQUENCE = 30;

/**
 * What became of a value handed to the normalizers of a test.
 *
 * - `value`: the value to test. With no normalizer it is the value given,
 *   whatever its type; otherwise it is a new string.
 * - `unusable`: the value cannot be normalized, so the test is unsatisfied
 *   whatever its operator: it is not a string, or `url_decode` met a sequence
 *   that is not a percent-encoded character.
 * - `indeterminate`: nothing may be concluded, and whoever gets it must deny
 *   the call. A string was longer than {@link MAX_NORMALIZED_STRING_LENGTH}
 *   before, between or after the normalizers, `nfkc` met more than
 *   {@link MAX_COMBINING_SEQUENCE} combining marks in a row, or the value is
 *   not JSON at all.
 */
export type Normalization =
  | { readonly outcome: "value"; readonly value: JsonValue }
  | { readonly outcome: "unusable" }
  | { readonly outcome: "indeterminate" };

type Failure = Exclude<Normalization, { outcome: "value" }>;

const UNUSABLE: Failure = Object.freeze({ outcome: "unusable" });
const INDETERMINATE: Failure = Object.freeze({ outcome: "indeterminate" });

const TAB = 0x09;
const LINE_FEED = 0x0a;
const CARRIAGE_RETURN = 0x0d;
const SPACE = 0x20;
const DOUBLE_QUOTE = 0x22;
const DOLLAR = 0x24;
const SINGLE_QUOTE = 0x27;
const ASTERISK = 0x2a;
const HYPHEN = 0x2d;
const SLASH = 0x2f;
const BACKSLASH = 0x5c;
const UNDERSCORE = 0x5f;
/** Stands for "no character": the start of the text. */
const NOTHING = -1;

/**
 * Whether a UTF-16 code unit is white space: a character with the Unicode
 * `White_Space` property, or U+FEFF (a byte order mark, which JavaScript
 * counts as white space too). Written out instead of asked of the engine, so
 * that the answer does not depend on the version of Unicode it ships with.
 * Zero-width characters such as U+200B are not white space.
 */
function isSpace(unit: number): boolean {
  if (unit < 0x80) {
    return unit === SPACE || (unit >= TAB && unit <= CARRIAGE_RETURN);
  }
  return (
    unit === 0x85 ||
    unit === 0xa0 ||
    unit === 0x1680 ||
    (unit >= 0x2000 && unit <= 0x200a) ||
    unit === 0x2028 ||
    unit === 0x2029 ||
    unit === 0x202f ||
    unit === 0x205f ||
    unit === 0x3000 ||
    unit === 0xfeff
  );
}

function trim(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isSpace(text.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isSpace(text.charCodeAt(end - 1))) {
    end -= 1;
  }
  return text.slice(start, end);
}

function collapseWhitespace(text: string): string {
  const pieces: string[] = [];
  let kept = 0;
  let index = 0;
  while (index < text.length) {
    if (!isSpace(text.charCodeAt(index))) {
      index += 1;
      continue;
    }
    const start = index;
    do {
      index += 1;
    } while (index < text.length && isSpace(text.charCodeAt(index)));
    pieces.push(text.slice(kept, start), " ");
    kept = index;
  }
  pieces.push(text.slice(kept));
  return pieces.join("");
}

/**
 * A run of more than {@link MAX_COMBINING_SEQUENCE} characters that are, or
 * decompose into, combining marks only. Besides the marks themselves (`\p{M}`)
 * that is the two halfwidth katakana sound marks, which are letters that
 * NFKC turns into marks. One class repeated a fixed number of times: there
 * is nothing for the expression to backtrack into.
 */
const LONG_COMBINING_SEQUENCE = new RegExp(
  `[\\p{M}\\uFF9E\\uFF9F]{${String(MAX_COMBINING_SEQUENCE + 1)}}`,
  "u",
);

function nfkc(text: string): string | Failure {
  return LONG_COMBINING_SEQUENCE.test(text) ? INDETERMINATE : text.normalize("NFKC");
}

function urlDecode(text: string): string | Failure {
  try {
    // One pass over the text. `+` is not an escape and stays a plus sign.
    return decodeURIComponent(text);
  } catch {
    // A `%` that is not followed by two hexadecimal digits, or bytes that are
    // not well-formed UTF-8 (an overlong encoding of `.` included).
    return UNUSABLE;
  }
}

function normalizePath(text: string): string {
  if (text === "") {
    return "";
  }
  const unified = text.replaceAll("\\", "/");
  const kept: string[] = [];
  for (const segment of unified.split("/")) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === ".." && kept.length > 0 && kept.at(-1) !== "..") {
      kept.pop();
    } else {
      // A `..` with nothing left to go up from stays, at the root too: the
      // result then does not look like a path inside any directory.
      kept.push(segment);
    }
  }
  const absolute = unified.startsWith("/");
  if (kept.length === 0) {
    if (absolute) {
      return "/";
    }
    return unified.endsWith("/") ? "./" : ".";
  }
  return `${absolute ? "/" : ""}${kept.join("/")}${unified.endsWith("/") ? "/" : ""}`;
}

function isAsciiLetter(unit: number): boolean {
  return (unit >= 0x41 && unit <= 0x5a) || (unit >= 0x61 && unit <= 0x7a);
}

function isAsciiDigit(unit: number): boolean {
  return unit >= 0x30 && unit <= 0x39;
}

/** Whether a code unit may open the tag of a dollar-quoted string. */
function startsTag(unit: number): boolean {
  return isAsciiLetter(unit) || unit === UNDERSCORE || unit >= 0x80;
}

/** Whether a code unit may follow the first one in the tag of a dollar-quoted string. */
function continuesTag(unit: number): boolean {
  return startsTag(unit) || isAsciiDigit(unit);
}

/** Whether a code unit can be part of an SQL identifier, which a dollar sign can. */
function isIdentifierPart(unit: number): boolean {
  return continuesTag(unit) || unit === DOLLAR;
}

/**
 * Where the delimiter of a dollar-quoted string that opens at `start` ends
 * (`$$`, `$tag$`), or `-1` when the dollar sign at `start` does not open one.
 */
function dollarDelimiterEnd(text: string, start: number): number {
  let index = start + 1;
  if (startsTag(text.charCodeAt(index))) {
    do {
      index += 1;
    } while (continuesTag(text.charCodeAt(index)));
  }
  return text.charCodeAt(index) === DOLLAR ? index + 1 : -1;
}

/**
 * Where the quoted string or identifier that opens at `start` ends, or `-1`
 * when the rest of the text is to be kept as it is: the string never ends,
 * or `stop` is met inside it.
 *
 * A doubled quote, which stands for a quote inside the string, is read as
 * the end of one string and the start of the next. That keeps exactly the
 * same text, since nothing lies between the two.
 */
function quotedEnd(text: string, start: number, quote: number, stop: number): number {
  for (let index = start + 1; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit === stop) {
      return -1;
    }
    if (unit === quote) {
      return index + 1;
    }
  }
  return -1;
}

/**
 * Where the escape string (`E'...'`) whose opening quote is at `start` ends,
 * or `-1` when it never does. In such a string a backslash takes the
 * character after it, a quote included, and a doubled quote stands for a
 * quote.
 */
function escapeStringEnd(text: string, start: number): number {
  let index = start + 1;
  while (index < text.length) {
    const unit = text.charCodeAt(index);
    if (unit === BACKSLASH) {
      index += 2;
    } else if (unit !== SINGLE_QUOTE) {
      index += 1;
    } else if (text.charCodeAt(index + 1) === SINGLE_QUOTE) {
      index += 2;
    } else {
      return index + 1;
    }
  }
  return -1;
}

/** Whether a code unit is the letter that makes the string after it an escape string. */
function isEscapePrefix(unit: number): boolean {
  return unit === 0x45 || unit === 0x65;
}

/**
 * Where the dollar-quoted string whose opening delimiter is `delimiter` ends,
 * searching from `from`, or `-1` when it never does. Every stretch between
 * two dollar signs is looked at once: a delimiter holds no dollar sign but
 * its first and last characters.
 */
function dollarQuotedEnd(text: string, from: number, delimiter: string): number {
  for (let at = text.indexOf("$", from); at !== -1; at = text.indexOf("$", at + 1)) {
    if (text.startsWith(delimiter, at)) {
      return at + delimiter.length;
    }
  }
  return -1;
}

/** Where the line comment that opens at `start` ends: before the line break, which stays. */
function lineCommentEnd(text: string, start: number): number {
  let index = start + 2;
  while (index < text.length) {
    const unit = text.charCodeAt(index);
    if (unit === LINE_FEED || unit === CARRIAGE_RETURN) {
      break;
    }
    index += 1;
  }
  return index;
}

/** Where the block comment that opens at `start` ends, the comments inside it included. */
function blockCommentEnd(text: string, start: number): number {
  let depth = 1;
  let index = start + 2;
  while (index < text.length && depth > 0) {
    const unit = text.charCodeAt(index);
    const next = text.charCodeAt(index + 1);
    if (unit === SLASH && next === ASTERISK) {
      depth += 1;
      index += 2;
    } else if (unit === ASTERISK && next === SLASH) {
      depth -= 1;
      index += 2;
    } else {
      index += 1;
    }
  }
  return index;
}

/**
 * Whether removing the comments between `last` and `unit` would put together
 * two characters that read differently joined than apart: the two halves of
 * a comment opener, the parts of a dollar-quote delimiter, or an `E` and the
 * quote of a string, which together open an escape string.
 */
function joinsIntoSomethingElse(last: number, unit: number, tagPending: boolean): boolean {
  return (
    (unit === HYPHEN && last === HYPHEN) ||
    (unit === ASTERISK && last === SLASH) ||
    (unit === DOLLAR && isIdentifierPart(last)) ||
    (unit === SINGLE_QUOTE && isEscapePrefix(last)) ||
    (tagPending && continuesTag(unit))
  );
}

// Removes SQL comments by the lexical rules of PostgreSQL: `--` up to the end
// of the line, and block comments from `/*` to `*/`, which nest. Nothing is a
// comment inside a string in single quotes, an identifier in double quotes or
// a dollar-quoted string, and those are kept as they are. A comment that is
// never closed is removed up to the end; a string that is never closed is
// kept up to the end.
//
// A comment is replaced by nothing, so `DE/**/LETE` reads `DELETE`. The one
// exception is a comment whose removal would put together two characters
// that read differently joined than apart (see `joinsIntoSomethingElse`): it
// leaves one space. Without that, the result could hold a comment or a
// string that was not in the text, and stripping twice would not give the
// same as stripping once.
//
// Strings in single quotes are read as PostgreSQL reads them by default
// (`standard_conforming_strings = on`):
//
// - in `'...'` a backslash is an ordinary character, so `'\'` is a whole
//   string and what follows it is code, whose comments are removed;
// - in `E'...'` and `e'...'` a backslash takes the character after it, so
//   `E'\''` is a whole string and `E'\'` is not. The `E` is that prefix when
//   it is a word of its own, which it also is right after a comment: a
//   comment removed in front of it then leaves one space, so that the result
//   reads the same way.
//
// A server set up to read a backslash as an escape in every string
// (`standard_conforming_strings = off`) ends some strings elsewhere. For that
// server the result can hide text that it runs. The documentation says so.
//
// Where it cannot be told what the text means, the scan stops and the rest
// of the text is kept as it is, comments included. That is not the safe
// side for every rule: a rule that looks for a word can miss it when a
// comment that was left in splits it or follows it. It happens at:
//
// - a backslash inside a string in single quotes that follows an `E` glued
//   to a number or a dollar sign (`1e'...'`, `$1e'...'`), which older servers
//   read as an escape string and newer ones reject;
// - a dollar-quote delimiter right after a letter, a digit, an underscore, a
//   dollar sign or a character outside ASCII, where it is part of an
//   identifier or the start of a string depending on what came before and on
//   the version of the server.
//
// The time taken is linear in the length of the text.
function stripSqlComments(text: string): string {
  const pieces: string[] = [];
  /** Start of the stretch of text being kept. */
  let kept = 0;
  /** The last character kept before that stretch. */
  let last = NOTHING;
  /** Comments were removed and nothing was kept since. */
  let joint = false;
  /** What is kept ends in a dollar sign and characters that could go on to be a delimiter. */
  let tagPending = false;
  /**
   * The word that what is kept ends in: letters, digits, underscores and
   * dollar signs since the last other character or removed comment.
   */
  const word = {
    length: 0,
    /** It starts as an identifier does. */
    isName: false,
    last: NOTHING,
    /** A comment was removed right before it, and what came before the comment is a word too. */
    joined: false,
  };
  let index = 0;

  const extendWord = (unit: number): void => {
    if (word.length === 0) {
      word.isName = startsTag(unit);
    }
    word.length += 1;
    word.last = unit;
  };
  const endWord = (): void => {
    word.length = 0;
    word.joined = false;
  };

  while (index < text.length) {
    const unit = text.charCodeAt(index);
    const opensComment =
      (unit === HYPHEN || unit === SLASH) &&
      text.charCodeAt(index + 1) === (unit === HYPHEN ? HYPHEN : ASTERISK);
    if (opensComment) {
      if (index > kept) {
        pieces.push(text.slice(kept, index));
        last = text.charCodeAt(index - 1);
      }
      index = unit === HYPHEN ? lineCommentEnd(text, index) : blockCommentEnd(text, index);
      kept = index;
      joint = true;
      continue;
    }
    if (joint) {
      joint = false;
      if (joinsIntoSomethingElse(last, unit, tagPending)) {
        pieces.push(" ");
        last = SPACE;
        tagPending = false;
        endWord();
      } else {
        // The server reads what follows the comment as a new word; the
        // result, with the comment gone, reads it as more of the same one.
        word.joined = word.length > 0;
        word.length = 0;
      }
    }
    if (unit === SINGLE_QUOTE || unit === DOUBLE_QUOTE) {
      let end: number;
      if (unit === SINGLE_QUOTE && word.length > 0 && isEscapePrefix(word.last)) {
        if (word.joined) {
          // Nothing was kept since the comment but this word, so the space
          // lands where the comment was and the word stays one of its own.
          pieces.push(" ");
        }
        if (word.length === 1) {
          end = escapeStringEnd(text, index);
        } else {
          end = quotedEnd(text, index, unit, word.isName ? NOTHING : BACKSLASH);
        }
      } else {
        end = quotedEnd(text, index, unit, NOTHING);
      }
      if (end === -1) {
        break;
      }
      index = end;
      tagPending = false;
      endWord();
    } else if (unit === DOLLAR) {
      const open = dollarDelimiterEnd(text, index);
      if (open === -1) {
        index += 1;
        tagPending = true;
        extendWord(unit);
        continue;
      }
      if (isIdentifierPart(index > kept ? text.charCodeAt(index - 1) : last)) {
        break;
      }
      const end = dollarQuotedEnd(text, open, text.slice(index, open));
      if (end === -1) {
        break;
      }
      // Nothing is pending here, and no word either: a delimiter after a
      // pending dollar sign, or glued to a word, stopped the scan.
      index = end;
    } else {
      index += 1;
      tagPending &&= continuesTag(unit);
      if (isIdentifierPart(unit)) {
        extendWord(unit);
      } else {
        endWord();
      }
    }
  }
  pieces.push(text.slice(kept));
  return pieces.join("");
}

/** What each normalizer does to a string. None of them changes the string it is given. */
const STEPS: Readonly<Record<Normalizer, (text: string) => string | Failure>> = {
  trim,
  // Unicode default case conversion, the same in every locale.
  lower: (text) => text.toLowerCase(),
  collapse_whitespace: collapseWhitespace,
  nfkc,
  strip_sql_comments: stripSqlComments,
  path: normalizePath,
  url_decode: urlDecode,
};

/**
 * Applies the normalizers of a test, in order, to one value that its path
 * led to, and returns what the operator is to be given in its place. The
 * value itself is never changed: what the gateway forwards is what it
 * received.
 *
 * Normalizers work on strings only. With at least one normalizer, a value
 * of any other type is `unusable`, and the test is unsatisfied.
 *
 * - `trim`: removes white space at both ends. White space is every character
 *   with the Unicode `White_Space` property (a no-break space, an em space,
 *   an ideographic space, line and paragraph separators, a vertical tab,
 *   U+0085...) and U+FEFF.
 * - `lower`: lower case by the Unicode rules, the same in every locale.
 *   `İ` (U+0130) becomes `i` followed by a combining dot (U+0307), and `ß`
 *   stays `ß`.
 * - `collapse_whitespace`: every run of white space, as defined for `trim`,
 *   becomes one space (U+0020), a single tab or line break included. After
 *   it, the only white space left is what `\s` matches in a pattern.
 * - `nfkc`: Unicode compatibility normalization. Fullwidth letters become
 *   ASCII, ligatures are taken apart, and a letter followed by a combining
 *   mark becomes the composed letter. Characters of different scripts that
 *   look the same (a Cyrillic `а` and a Latin `a`) stay different.
 * - `strip_sql_comments`: removes line comments and block comments, which nest,
 *   by the lexical rules of PostgreSQL, leaving quoted and dollar-quoted text
 *   alone.
 * - `path`: turns `\` into `/`, drops empty and `.` segments and resolves
 *   `..` against the segment before it, without looking at any file system.
 *   A `..` that has nothing to go up from stays, so `/a/../../etc` becomes
 *   `/../etc`. A final slash stays when there was one. The empty string
 *   stays empty, and a relative path with nothing left becomes `.`.
 * - `url_decode`: one pass of percent-decoding, as UTF-8. `%252e` becomes
 *   `%2e`, not `.`, and `+` stays a plus sign. A `%` that is not followed by
 *   two hexadecimal digits, or bytes that are not well-formed UTF-8, make
 *   the value `unusable`.
 *
 * Pure: never throws and runs no code held by the value. Every normalizer
 * takes time linear in the length of the string.
 */
export function normalizeValue(
  normalizers: readonly Normalizer[],
  value: JsonValue,
): Normalization {
  if (normalizers.length === 0) {
    return { outcome: "value", value };
  }
  if (typeof value !== "string") {
    return jsonTypeOf(value) === undefined ? INDETERMINATE : UNUSABLE;
  }
  let text = value;
  for (const name of normalizers) {
    if (text.length > MAX_NORMALIZED_STRING_LENGTH) {
      return INDETERMINATE;
    }
    const result = STEPS[name](text);
    if (typeof result !== "string") {
      return result;
    }
    text = result;
  }
  return text.length > MAX_NORMALIZED_STRING_LENGTH
    ? INDETERMINATE
    : { outcome: "value", value: text };
}
