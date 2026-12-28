import { describe, expect, it } from "vitest";

import {
  BUILT_IN_KEY_PATTERNS,
  createRedactor,
  DEPTH_MARKER,
  MAX_KEY_COMBINING_SEQUENCE,
  MAX_MATCHED_KEY_LENGTH,
  MAX_REDACTED_DEPTH,
  MAX_REDACTION_PATTERN_LENGTH,
  MAX_REDACTION_PATTERNS,
  MIN_MAX_ARG_BYTES,
  REDACTED,
} from "../../../src/redaction/index.js";
import type { Redaction, Redactor, RedactorOptions } from "../../../src/redaction/index.js";

function redactor(options: Partial<RedactorOptions> = {}): Redactor {
  const created = createRedactor({ maxArgBytes: 8192, ...options });
  if (!created.ok) {
    throw new Error(`not created: ${JSON.stringify(created.problems)}`);
  }
  return created.redactor;
}

function problemsOf(options: Partial<RedactorOptions>): unknown {
  const created = createRedactor({ maxArgBytes: 8192, ...options });
  return created.ok ? [] : created.problems;
}

/** What is recorded for `value` with the default options. */
function recorded(value: unknown, options: Partial<RedactorOptions> = {}): unknown {
  return redactor(options).redact(value).value;
}

function bytesOf(redaction: Redaction): number {
  return Buffer.byteLength(JSON.stringify(redaction.value), "utf8");
}

/** A value parsed from JSON text, which is how arguments reach the gateway. */
function parsed(text: string): unknown {
  return JSON.parse(text) as unknown;
}

// A token with the three parts of a JSON Web Token. Not a real credential.
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl";
// The example access key id of the AWS documentation.
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const PEM_HEADER = "-----BEGIN RSA PRIVATE KEY-----";
const PEM_FOOTER = "-----END RSA PRIVATE KEY-----";

describe("redaction: by key", () => {
  it("RD-01: redacts the value of a password key at the root", () => {
    expect(recorded({ user: "alice", password: "hunter2" })).toEqual({
      user: "alice",
      password: REDACTED,
    });
  });

  it.each(["Password", "PASSWORD", "db_password", "passwd", "pass", "userPassword"])(
    "RD-02: redacts the value of the key %s",
    (key) => {
      expect(recorded({ [key]: "hunter2" })).toEqual({ [key]: REDACTED });
    },
  );

  it("RD-03: redacts a sensitive key nested in objects", () => {
    expect(recorded({ a: { b: { c: { d: { password: "hunter2", e: 1 } } } } })).toEqual({
      a: { b: { c: { d: { password: REDACTED, e: 1 } } } },
    });
  });

  it("RD-04: redacts a sensitive key in an object inside an array", () => {
    expect(recorded({ users: [{ name: "a", token: "t1" }, [{ secret: "s" }]] })).toEqual({
      users: [{ name: "a", token: REDACTED }, [{ secret: REDACTED }]],
    });
  });

  it.each([
    ["an object", { user: "a", pin: 1234 }],
    ["an array", ["a", "b"]],
    ["a number", 1234],
    ["true", true],
    ["null", null],
    ["an empty string", ""],
  ])("RD-05: replaces %s under a sensitive key as a whole", (_, value) => {
    expect(recorded({ credentials: value, other: value })).toEqual({
      credentials: REDACTED,
      other: value,
    });
  });

  it.each([
    ["pass(word|wd)?", ["pass", "password", "passwd"]],
    ["secret", ["secret", "client_secret"]],
    ["token", ["token", "access_token", "tokens"]],
    ["api[_-]?key", ["apikey", "api_key", "api-key", "X-Api-Key"]],
    ["authorization", ["authorization", "Proxy-Authorization"]],
    ["cookie", ["cookie", "Set-Cookie"]],
    ["credential", ["credential", "credentials"]],
    ["private[_-]?key", ["privatekey", "private_key", "private-key"]],
    ["session[_-]?id", ["sessionid", "session_id", "session-id", "PHPSESSIONID"]],
  ])("RD-06: the built-in key pattern %s", (pattern, keys) => {
    expect(BUILT_IN_KEY_PATTERNS).toContain(pattern);
    for (const key of keys) {
      expect(recorded({ [key]: "x" }), key).toEqual({ [key]: REDACTED });
    }
  });

  it("RD-06: has no built-in key pattern without a case", () => {
    expect(BUILT_IN_KEY_PATTERNS).toHaveLength(9);
  });

  it("RD-07: applies an extra key pattern on top of the built-in ones, ignoring case", () => {
    const options = { redactKeys: ["ssn", "^card[0-9]$"] };
    expect(
      recorded({ SSN: "1", user_ssn: "2", card1: "3", card10: "4", password: "5" }, options),
    ).toEqual({
      SSN: REDACTED,
      user_ssn: REDACTED,
      card1: REDACTED,
      card10: "4",
      password: REDACTED,
    });
    expect(recorded({ SSN: "1" })).toEqual({ SSN: "1" });
  });

  it("RD-08: leaves an ordinary key with an ordinary value as it is", () => {
    const value = {
      sql: "select * from users where id = 1",
      limit: 10,
      dry_run: false,
      tags: ["a", "b"],
      nothing: null,
      nested: { path: "/tmp/x", ratio: 0.5 },
    };
    const redaction = redactor().redact(value);
    expect(redaction.value).toEqual(value);
    expect(redaction.truncated).toBe(false);
  });

  it("redacts a key the patterns match only in part: too much is the side to err on", () => {
    expect(recorded({ passenger: "a", max_tokens: 100, compass: "n" })).toEqual({
      passenger: REDACTED,
      max_tokens: REDACTED,
      compass: REDACTED,
    });
  });

  it.each([
    ["full-width letters", "\uff50assword"],
    ["all full-width", "\uff30\uff21\uff33\uff33\uff37\uff2f\uff32\uff24"],
    ["a zero-width space", "p\u200bassword"],
    ["a soft hyphen", "to\u00adken"],
    ["a zero-width joiner", "sec\u200dret"],
    ["a direction mark", "\u202eapikey"],
    ["a ligature", "con\ufb01g_secret"],
  ])("RD-23: redacts under a key written with %s", (_, key) => {
    expect(recorded({ [key]: "hunter2" })).toEqual({ [key]: REDACTED });
  });

  it("RD-23: does not take letters of another script for the ones they look like", () => {
    // The first letter is the Cyrillic er, which no normalization turns into p.
    expect(recorded({ "\u0440assword": "hunter2" })).toEqual({ "\u0440assword": "hunter2" });
  });

  it("matches a key as written too, when a pattern is about what normalization removes", () => {
    expect(recorded({ "a\u200bb": 1, ab: 2 }, { redactKeys: ["\\x{200b}"] })).toEqual({
      "a\u200bb": REDACTED,
      ab: 2,
    });
  });

  it("redacts under a key too long to be matched, without matching it", () => {
    const fits = "k".repeat(MAX_MATCHED_KEY_LENGTH);
    const long = "k".repeat(MAX_MATCHED_KEY_LENGTH + 1);
    expect(recorded({ [fits]: "v", [long]: "v" })).toEqual({ [fits]: "v", [long]: REDACTED });
  });

  it("redacts under a key with a long run of combining marks, without normalizing it", () => {
    const fits = `k${"\u0301".repeat(MAX_KEY_COMBINING_SEQUENCE)}`;
    const long = `k${"\u0301".repeat(MAX_KEY_COMBINING_SEQUENCE + 1)}`;
    expect(recorded({ [fits]: "v", [long]: "v" })).toEqual({ [fits]: "v", [long]: REDACTED });
  });

  it("keeps keys named like properties of every object as members", () => {
    const value = parsed('{"__proto__":{"password":"x","a":1},"constructor":"c","toString":"t"}');
    const result = recorded(value) as Record<string, unknown>;
    expect(Object.keys(result)).toEqual(["__proto__", "constructor", "toString"]);
    expect(Object.getOwnPropertyDescriptor(result, "__proto__")?.value).toEqual({
      password: REDACTED,
      a: 1,
    });
    expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>)["a"]).toBeUndefined();
  });

  it("keeps the members of an object in their order", () => {
    expect(Object.keys(recorded({ z: 1, a: 2, m: { y: 1, b: 2 } }) as object)).toEqual([
      "z",
      "a",
      "m",
    ]);
  });
});

describe("redaction: by value", () => {
  it("RD-09: redacts a JSON Web Token inside a string and keeps the rest", () => {
    expect(recorded({ note: `use ${JWT} to log in` })).toEqual({
      note: `use ${REDACTED} to log in`,
    });
  });

  it.each([
    ["an unsigned token", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.", REDACTED],
    ["an encrypted token of five parts", "eyJhbGciOiJSU0EifQ.a_b.c-d.e.f", REDACTED],
    ["two tokens", `${JWT} ${JWT}`, `${REDACTED} ${REDACTED}`],
    ["a token that is the whole string", JWT, REDACTED],
  ])("RD-09: redacts %s", (_, text, expected) => {
    expect(recorded({ note: text })).toEqual({ note: expected });
  });

  it.each([
    ["two parts only", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0"],
    ["another prefix", "abJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln"],
  ])("RD-09: leaves a text with %s", (_, text) => {
    expect(recorded({ note: text })).toEqual({ note: text });
  });

  it.each([
    ["Authorization: Bearer abc.DEF-123_456~x+y/z==", `Authorization: ${REDACTED}`],
    ["bearer abcdef and more", `${REDACTED} and more`],
    ["BEARER\tabcdef", REDACTED],
    ["Bearer Bearer abcdef", REDACTED],
    ["Bearer   a, Bearer b", `${REDACTED}, ${REDACTED}`],
  ])("RD-10: redacts the token of %j", (text, expected) => {
    expect(recorded({ note: text })).toEqual({ note: expected });
  });

  it("RD-10: leaves the word alone when no token follows", () => {
    expect(recorded({ note: "the bearer, of bad news" })).toEqual({
      note: "the bearer, of bad news",
    });
  });

  it.each([
    [`key=${AWS_KEY};`, `key=${REDACTED};`],
    ["ASIAIOSFODNN7EXAMPLE", REDACTED],
    [`${AWS_KEY}${AWS_KEY}`, `${REDACTED}${REDACTED}`],
  ])("RD-11: redacts the AWS access key id in %j", (text, expected) => {
    expect(recorded({ note: text })).toEqual({ note: expected });
  });

  it.each(["AKIAIOSFODNN7EXAMPL", "akiaiosfodnn7example", "AKIBIOSFODNN7EXAMPLE"])(
    "RD-11: leaves %s, which is not an access key id",
    (text) => {
      expect(recorded({ note: text })).toEqual({ note: text });
    },
  );

  it("RD-12: redacts a PEM private key from its header to its footer", () => {
    const text = `before\n${PEM_HEADER}\nMIIEow\nIBAAKC\n${PEM_FOOTER}\nafter`;
    expect(recorded({ note: text })).toEqual({ note: `before\n${REDACTED}\nafter` });
  });

  it.each([
    ["-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"],
    ["-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----"],
    ["-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"],
    ["-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----"],
  ])("RD-12: redacts a key that starts with %s", (header, footer) => {
    expect(recorded({ note: `${header}\nAAAA\n${footer}` })).toEqual({ note: REDACTED });
  });

  it("RD-12: redacts to the end of the string when the footer is missing", () => {
    expect(recorded({ note: `key: ${PEM_HEADER}\nMIIEow\nIBAAKC` })).toEqual({
      note: `key: ${REDACTED}`,
    });
  });

  it("RD-12: redacts each of two keys and keeps what is between them", () => {
    const key = `${PEM_HEADER}\nAAAA\n${PEM_FOOTER}`;
    expect(recorded({ note: `${key} and ${key}.` })).toEqual({
      note: `${REDACTED} and ${REDACTED}.`,
    });
  });

  it("RD-12: leaves a certificate and a public key, which are not secret", () => {
    const text = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    expect(recorded({ note: text })).toEqual({ note: text });
  });

  it("RD-13: redacts the password of a URL and keeps the rest", () => {
    expect(recorded({ url: "postgres://user:senha@host/db" })).toEqual({
      url: `postgres://user:${REDACTED}@host/db`,
    });
  });

  it.each([
    ["redis://:senha@host:6379", `redis://:${REDACTED}@host:6379`],
    ["https://u:p%40ss:word@example.com/a?b=c", `https://u:${REDACTED}@example.com/a?b=c`],
    ["a://u:p@h b://v:q@i", `a://u:${REDACTED}@h b://v:${REDACTED}@i`],
  ])("RD-13: redacts the password in %s", (text, expected) => {
    expect(recorded({ url: text })).toEqual({ url: expected });
  });

  it.each([
    "https://example.com:8080/a@b",
    "https://user@example.com/",
    "mailto:someone@example.com",
    "https://example.com/a:b@c",
  ])("RD-13: leaves %s, which has no password", (text) => {
    expect(recorded({ url: text })).toEqual({ url: text });
  });

  it("redacts inside strings at every depth, in arrays and at the top", () => {
    expect(recorded({ a: [{ b: [`x ${JWT}`] }], c: `Bearer abc` })).toEqual({
      a: [{ b: [`x ${REDACTED}`] }],
      c: REDACTED,
    });
    expect(recorded(`Bearer abc`)).toBe(REDACTED);
    expect(recorded([AWS_KEY])).toEqual([REDACTED]);
  });

  it("never looks inside the name of a key", () => {
    expect(recorded({ [AWS_KEY]: 1 })).toEqual({ [AWS_KEY]: 1 });
  });

  it("RD-14: with redact_values off, only redaction by value is off", () => {
    const options = { redactValues: "off" as const };
    expect(
      recorded({ note: `Bearer abc ${JWT} ${AWS_KEY}`, url: "a://u:p@h", password: "x" }, options),
    ).toEqual({ note: `Bearer abc ${JWT} ${AWS_KEY}`, url: "a://u:p@h", password: REDACTED });
  });

  it("RD-15: a list of redact_values replaces the built-in patterns", () => {
    const options = { redactValues: ["\\d{16}", "(?i)pin: ?\\d+"] };
    expect(
      recorded({ note: `card 4111111111111111, PIN: 1234, Bearer abc`, password: "x" }, options),
    ).toEqual({ note: `card ${REDACTED}, ${REDACTED}, Bearer abc`, password: REDACTED });
  });

  it("RD-15: an empty list redacts nothing by value", () => {
    expect(recorded({ note: "Bearer abc" }, { redactValues: [] })).toEqual({ note: "Bearer abc" });
  });

  it("puts nothing where a custom pattern matches without taking any text", () => {
    expect(recorded({ note: "ab cd" }, { redactValues: ["\\b"] })).toEqual({ note: "ab cd" });
    expect(recorded({ note: "ab cd" }, { redactValues: ["\\bc|\\b"] })).toEqual({
      note: `ab ${REDACTED}d`,
    });
  });

  it("matches whole characters outside the basic plane and keeps their neighbours", () => {
    expect(recorded({ note: "😀Bearer abc😀" })).toEqual({ note: `😀${REDACTED}😀` });
    expect(recorded({ note: "\ud83d Bearer abc \ude00" })).toEqual({
      note: `\ud83d ${REDACTED} \ude00`,
    });
  });

  it("RD-24: does not redact a secret under an ordinary key and of no known form", () => {
    // The limit of redaction by pattern: this is recorded as it is.
    const value = { note: "the door code is 4711", data: "aHVudGVyMg==", pwd_part_1: "hun" };
    expect(recorded(value)).toEqual(value);
  });
});

describe("redaction: truncation", () => {
  const small = (options: Partial<RedactorOptions> = {}): Redactor =>
    redactor({ maxArgBytes: 100, ...options });

  it("RD-16: does not truncate at the limit or below it", () => {
    // {"a":"..."} takes 8 bytes around the text.
    const atLimit = { a: "x".repeat(92) };
    expect(JSON.stringify(atLimit)).toHaveLength(100);
    const redaction = small().redact(atLimit);
    expect(redaction).toEqual({ value: atLimit, truncated: false });
    expect(bytesOf(redaction)).toBe(100);
  });

  it("RD-17, RD-18: one byte above the limit, truncates the longest string and says so", () => {
    const redaction = small().redact({ a: "x".repeat(60), b: "y".repeat(33) });
    expect(redaction).toEqual({
      value: { a: "[TRUNCATED 60 bytes]", b: "y".repeat(33) },
      truncated: true,
    });
  });

  it("RD-17: truncates the longest strings first, wherever they are, until it fits", () => {
    const value = {
      short: "s".repeat(30),
      list: ["m".repeat(50), { deep: "l".repeat(70) }],
      mid: "n".repeat(40),
    };
    expect(redactor({ maxArgBytes: 140 }).redact(value)).toEqual({
      value: {
        short: "s".repeat(30),
        list: ["[TRUNCATED 50 bytes]", { deep: "[TRUNCATED 70 bytes]" }],
        mid: "[TRUNCATED 40 bytes]",
      },
      truncated: true,
    });
    // With more room, only the longest goes.
    expect(redactor({ maxArgBytes: 190 }).redact(value)).toEqual({
      value: { ...value, list: ["m".repeat(50), { deep: "[TRUNCATED 70 bytes]" }] },
      truncated: true,
    });
  });

  it("RD-17: among strings of one length, truncates the first ones met", () => {
    expect(small().redact(["a".repeat(40), "b".repeat(40), "c".repeat(40)]).value).toEqual([
      "[TRUNCATED 40 bytes]",
      "[TRUNCATED 40 bytes]",
      "c".repeat(40),
    ]);
  });

  it("RD-17: counts bytes, not characters: in the limit, in the order and in the marker", () => {
    // 30 characters of 3 bytes are longer than 60 of one.
    expect(small().redact({ a: "x".repeat(60), b: "\u20ac".repeat(30) })).toEqual({
      value: { a: "x".repeat(60), b: "[TRUNCATED 90 bytes]" },
      truncated: true,
    });
    // 20 line feeds are 20 bytes, and 40 once written as JSON text.
    expect(small().redact({ a: "x".repeat(28), b: "\n".repeat(20), c: "z".repeat(28) })).toEqual({
      value: { a: "x".repeat(28), b: "[TRUNCATED 20 bytes]", c: "z".repeat(28) },
      truncated: true,
    });
  });

  it("RD-18: says nothing was truncated when nothing was", () => {
    expect(small().redact({ a: 1 }).truncated).toBe(false);
    expect(small().redact({ password: "x".repeat(500) })).toEqual({
      value: { password: REDACTED },
      truncated: false,
    });
  });

  it.each([
    ["many numbers", Array.from({ length: 60 }, (_, index) => index)],
    ["many short strings", Array.from({ length: 30 }, () => "ab")],
    ["long keys", { ["k".repeat(120)]: 1 }],
    ["many keys", Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`k${String(i)}`, 1]))],
    [
      "strings that a marker would not shorten",
      ["x".repeat(19), "y".repeat(19), "z".repeat(19), "w".repeat(19), "v".repeat(19)],
    ],
    ["too many long strings", Array.from({ length: 5 }, () => "x".repeat(200))],
  ])("RD-19: with %s and nothing left to truncate, records only that", (_, value) => {
    const redaction = small().redact(value);
    expect(redaction).toEqual({ value: { _truncated: true }, truncated: true });
    expect(JSON.stringify(redaction.value)).toBe('{"_truncated":true}');
  });

  it("RD-19: the smallest limit holds exactly that record", () => {
    expect(MIN_MAX_ARG_BYTES).toBe(19);
    const tiny = redactor({ maxArgBytes: MIN_MAX_ARG_BYTES });
    expect(tiny.redact({ a: "x".repeat(100) })).toEqual({
      value: { _truncated: true },
      truncated: true,
    });
    expect(tiny.redact({ a: "x".repeat(11) })).toEqual({
      value: { a: "x".repeat(11) },
      truncated: false,
    });
  });

  it("truncates a string that a marker shortens by one byte, after longer ones it cannot", () => {
    // Both take 22 bytes as JSON text. The marker of the first also takes
    // 22; that of the second, which is 9 bytes long, takes 21.
    const unshortenable = "x".repeat(20);
    const shortenable = "\u0001\u0001\nxxxxxx";
    const value = [unshortenable, shortenable];
    expect(JSON.stringify(value)).toHaveLength(47);
    expect(redactor({ maxArgBytes: 46 }).redact(value)).toEqual({
      value: [unshortenable, "[TRUNCATED 9 bytes]"],
      truncated: true,
    });
  });

  it("stops truncating as soon as the result is exactly the size of the limit", () => {
    const value = ["x".repeat(60), "y".repeat(40)];
    const kept = ["[TRUNCATED 60 bytes]", "y".repeat(40)];
    const size = JSON.stringify(kept).length;
    expect(redactor({ maxArgBytes: size }).redact(value).value).toEqual(kept);
    expect(redactor({ maxArgBytes: size - 1 }).redact(value).value).toEqual([
      "[TRUNCATED 60 bytes]",
      "[TRUNCATED 40 bytes]",
    ]);
  });

  it("truncates a string longer than the limit without searching it", () => {
    const long = `Bearer ${"a".repeat(200)}`;
    expect(small().redact({ note: long, n: 1 })).toEqual({
      value: { note: "[TRUNCATED 207 bytes]", n: 1 },
      truncated: true,
    });
  });

  it("RD-25: redacts before it truncates: no part of a secret is left in what is kept", () => {
    const secret = "hunter2-hunter2-hunter2-hunter2-hunter2-hunter2-hunter2";
    const value = {
      password: secret,
      note: `Bearer ${secret}`,
      url: `postgres://app:${secret}@db/prod`,
      filler: "f".repeat(60),
    };
    const redaction = redactor({ maxArgBytes: 150 }).redact(value);
    expect(redaction).toEqual({
      value: {
        password: REDACTED,
        note: REDACTED,
        url: `postgres://app:${REDACTED}@db/prod`,
        filler: "[TRUNCATED 60 bytes]",
      },
      truncated: true,
    });
    expect(JSON.stringify(redaction.value)).not.toContain("hunter2");
  });

  it("RD-25: a string is measured as redacted, so a redacted one may not need truncating", () => {
    const value = { note: `Bearer ${"a".repeat(80)}`, other: "o".repeat(50) };
    expect(small().redact(value)).toEqual({
      value: { note: REDACTED, other: "o".repeat(50) },
      truncated: false,
    });
  });

  it(
    "RD-21: what comes out is JSON within the limit, whatever the limit",
    () => {
      const value = {
        sql: "select 1 ".repeat(40),
        rows: Array.from({ length: 20 }, (_, index) => ({
          id: index,
          name: "n".repeat(index * 3),
        })),
        password: "p".repeat(300),
        note: `Bearer ${"t".repeat(100)} \u20ac\u20ac\u20ac "quoted" \n\t\u0000`,
      };
      // Every limit up to 150 bytes, then one in seven up to where everything fits.
      const limits: number[] = [];
      for (let limit = MIN_MAX_ARG_BYTES; limit <= 2200; limit += limit < 150 ? 1 : 7) {
        limits.push(limit);
      }
      let truncations = 0;
      for (const limit of limits) {
        const redaction = redactor({ maxArgBytes: limit }).redact(value);
        const text = JSON.stringify(redaction.value);
        expect(Buffer.byteLength(text, "utf8"), String(limit)).toBeLessThanOrEqual(limit);
        expect(JSON.parse(text), String(limit)).toEqual(redaction.value);
        truncations += redaction.truncated ? 1 : 0;
      }
      // Both sides were seen: limits that need truncation and limits that do not.
      expect(truncations).toBeGreaterThan(100);
      expect(truncations).toBeLessThan(limits.length);
    },
    // Room for a few hundred redactors on a slow machine. Nothing is asserted about the time taken.
    60_000,
  );

  it("RD-21: keeps everything as soon as the limit is the size of the redacted arguments", () => {
    const value = { a: "x".repeat(50), b: ["y".repeat(40), 1, null, true], password: "p" };
    const size = Buffer.byteLength(JSON.stringify(recorded(value)), "utf8");
    expect(redactor({ maxArgBytes: size }).redact(value).truncated).toBe(false);
    expect(redactor({ maxArgBytes: size - 1 }).redact(value).truncated).toBe(true);
  });
});

describe("redaction: the value it is given", () => {
  it("RD-20: does not modify what it is given, and shares nothing with it", () => {
    const value = {
      password: "x",
      list: [{ token: "t", keep: "k".repeat(300) }],
      note: `Bearer abc`,
      inner: { a: 1 },
    };
    const before = JSON.stringify(value);
    const redaction = redactor({ maxArgBytes: 200 }).redact(value);
    expect(JSON.stringify(value)).toBe(before);
    const result = redaction.value as { list: unknown; inner: unknown };
    expect(result.list).not.toBe(value.list);
    expect(result.inner).not.toBe(value.inner);
    expect(result.inner).toEqual(value.inner);
  });

  it("RD-20: works on a frozen value", () => {
    const value = Object.freeze({ password: "x", list: Object.freeze(["Bearer abc"]) });
    expect(recorded(value)).toEqual({ password: REDACTED, list: [REDACTED] });
  });

  it("gives a result that is frozen at every depth", () => {
    const redaction = redactor().redact({ a: [{ b: 1 }], c: {} });
    const result = redaction.value as { a: { b: number }[]; c: object };
    expect(Object.isFrozen(redaction)).toBe(true);
    expect(Object.isFrozen(result)).toBe(true);
    expect(Object.isFrozen(result.a)).toBe(true);
    expect(Object.isFrozen(result.a[0])).toBe(true);
    expect(Object.isFrozen(result.c)).toBe(true);
    expect(
      Object.isFrozen(redactor({ maxArgBytes: 19 }).redact([1, 2, 3, 4, 5, 6, 7, 8, 9]).value),
    ).toBe(true);
  });

  it("RD-22: copies a structure 100 levels deep", () => {
    let value: unknown = { password: "x", note: "Bearer abc" };
    let expected: unknown = { password: REDACTED, note: REDACTED };
    for (let level = 1; level < 100; level += 1) {
      value = level % 2 === 0 ? { next: value } : [value];
      expected = level % 2 === 0 ? { next: expected } : [expected];
    }
    expect(redactor().redact(value)).toEqual({ value: expected, truncated: false });
  });

  function nested(levels: number): unknown {
    let value: unknown = [];
    for (let level = 1; level < levels; level += 1) {
      value = [value];
    }
    return value;
  }

  it(`RD-22: keeps ${String(MAX_REDACTED_DEPTH)} levels and cuts what is deeper`, () => {
    const roomy = redactor({ maxArgBytes: 1_000_000 });
    expect(roomy.redact(nested(MAX_REDACTED_DEPTH))).toEqual({
      value: nested(MAX_REDACTED_DEPTH),
      truncated: false,
    });
    const cut = roomy.redact(nested(MAX_REDACTED_DEPTH + 1));
    expect(cut.truncated).toBe(true);
    expect(JSON.stringify(cut.value)).toBe(
      `${"[".repeat(MAX_REDACTED_DEPTH)}"${DEPTH_MARKER}"${"]".repeat(MAX_REDACTED_DEPTH)}`,
    );
    const object = roomy.redact({ a: nested(MAX_REDACTED_DEPTH), b: 1 });
    expect(object.truncated).toBe(true);
    expect((object.value as { b: unknown }).b).toBe(1);
  });

  it("RD-22: a structure a million levels deep does not exhaust the stack", () => {
    const value = nested(1_000_000);
    const redaction = redactor().redact(value);
    expect(redaction.truncated).toBe(true);
    // What comes out can be written by code that recurses.
    expect(JSON.stringify(redaction.value)).toBe(
      `${"[".repeat(MAX_REDACTED_DEPTH)}"${DEPTH_MARKER}"${"]".repeat(MAX_REDACTED_DEPTH)}`,
    );
    // And when that does not fit either, nothing is kept.
    expect(redactor({ maxArgBytes: 200 }).redact(value)).toEqual({
      value: { _truncated: true },
      truncated: true,
    });
  });

  it("stops as soon as what cannot be shortened is over the limit", () => {
    // A list that holds itself a thousand times over at each of 20 levels
    // would take longer than the universe has to copy in full.
    let value: unknown[] = [1];
    for (let level = 0; level < 20; level += 1) {
      value = Array.from({ length: 1000 }, () => value);
    }
    expect(redactor().redact(value)).toEqual({ value: { _truncated: true }, truncated: true });
  });

  it("reads no more members than could fit in the limit", () => {
    let reads = 0;
    const counted = new Proxy(
      Array.from({ length: 100_000 }, () => 1),
      {
        getOwnPropertyDescriptor(target, key): PropertyDescriptor | undefined {
          reads += 1;
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      },
    );
    expect(redactor({ maxArgBytes: 100 }).redact(counted)).toEqual({
      value: { _truncated: true },
      truncated: true,
    });
    // Each member takes two bytes at least, with its comma.
    expect(reads).toBeLessThanOrEqual(50);
  });

  class Account {
    password = "x";
  }

  it.each([
    ["undefined", undefined],
    ["a function", (): number => 1],
    ["a symbol", Symbol("s")],
    ["a bigint", 10n],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["a date", new Date(0)],
    ["a map", new Map([["a", 1]])],
    ["a class instance", new Account()],
    ["a buffer", Buffer.from("secret")],
  ])("records %s, which is not JSON data, as redacted", (_, item) => {
    expect(recorded({ a: item, b: [item] })).toEqual({ a: REDACTED, b: [REDACTED] });
    expect(recorded(item)).toBe(REDACTED);
  });

  it("records a hole in an array as redacted and keeps the length", () => {
    // eslint-disable-next-line no-sparse-arrays
    expect(recorded([1, , 3])).toEqual([1, REDACTED, 3]);
  });

  it("never calls an accessor or a toJSON method", () => {
    let calls = 0;
    const value = {
      get computed(): string {
        calls += 1;
        return "x";
      },
      inner: {
        toJSON(): string {
          calls += 1;
          return "x";
        },
        a: 1,
      },
    };
    expect(recorded(value)).toEqual({ computed: REDACTED, inner: { toJSON: REDACTED, a: 1 } });
    expect(calls).toBe(0);
  });

  it("lets through what a trap of the value itself throws, and nothing else", () => {
    const trapped = new Proxy(
      {},
      {
        ownKeys(): never {
          throw new Error("trap");
        },
      },
    );
    expect(() => redactor().redact({ a: trapped })).toThrow("trap");
  });

  it("records a value that contains itself as redacted where it comes back", () => {
    const value: Record<string, unknown> = { a: 1 };
    value["self"] = value;
    value["list"] = [value];
    expect(recorded(value)).toEqual({ a: 1, self: REDACTED, list: [REDACTED] });
  });

  it("copies a value that appears twice, twice", () => {
    const shared = { a: 1 };
    expect(recorded({ x: shared, y: [shared] })).toEqual({ x: { a: 1 }, y: [{ a: 1 }] });
  });

  it("copies an object without a prototype, and ignores what is not enumerable", () => {
    const bare = Object.create(null) as Record<string, unknown>;
    bare["password"] = "x";
    bare["a"] = 1;
    Object.defineProperty(bare, "hidden", { value: "h", enumerable: false });
    expect(recorded(bare)).toEqual({ password: REDACTED, a: 1 });
  });

  it("writes the negative zero as zero and keeps every other number", () => {
    const value = [-0, 0, 1.5, -1e21, 5e-324, Number.MAX_SAFE_INTEGER];
    const redaction = redactor().redact(value);
    expect(JSON.stringify(redaction.value)).toBe(JSON.stringify(value));
  });

  it("measures a string with a surrogate that has no pair as JSON text writes it", () => {
    // Six bytes each as an escape, so 10 of them do not fit in 60 bytes.
    const lone = "\ud800".repeat(10);
    expect(redactor({ maxArgBytes: 64 }).redact([lone]).value).toEqual([lone]);
    expect(redactor({ maxArgBytes: 63 }).redact([lone]).value).toEqual(["[TRUNCATED 30 bytes]"]);
  });
});

describe("redaction: options", () => {
  it("is frozen, and its patterns cannot be reached", () => {
    const made = redactor();
    expect(Object.isFrozen(made)).toBe(true);
    expect(Object.keys(made)).toEqual(["redact"]);
  });

  it.each([0, 18, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53])(
    "refuses maxArgBytes %d",
    (maxArgBytes) => {
      expect(problemsOf({ maxArgBytes })).toEqual([
        { option: "maxArgBytes", message: "must be an integer of at least 19" },
      ]);
    },
  );

  it.each([
    ["(", "is not a valid regular expression: missing closing )"],
    ["a(?=b)", "lookahead is not supported"],
    ["(?<=a)b", "lookbehind is not supported"],
    ["(a)\\1", "backreferences are not supported"],
    ["a{2000}", "is not a valid regular expression: invalid repeat count"],
    ["[a-z]{1000}[0-9]{1000}", "is too complex: it compiles to more than 2000 instructions"],
    ["x*", "matches the empty text"],
    ["^", "matches the empty text"],
    ["a".repeat(MAX_REDACTION_PATTERN_LENGTH + 1), "is longer than 1000 characters"],
  ])("refuses the pattern %s in either list", (pattern, message) => {
    expect(problemsOf({ redactKeys: ["ok", pattern] })).toEqual([
      { option: "redactKeys", index: 1, message },
    ]);
    expect(problemsOf({ redactValues: [pattern, "ok"] })).toEqual([
      { option: "redactValues", index: 0, message },
    ]);
  });

  it("accepts a pattern of the longest length", () => {
    const pattern = "a".repeat(MAX_REDACTION_PATTERN_LENGTH);
    expect(problemsOf({ redactKeys: [pattern], redactValues: [pattern] })).toEqual([]);
  });

  it("refuses a list with too many patterns, and accepts one with as many as allowed", () => {
    const most = Array.from({ length: MAX_REDACTION_PATTERNS }, (_, index) => `p${String(index)}`);
    expect(problemsOf({ redactKeys: most, redactValues: most })).toEqual([]);
    expect(problemsOf({ redactKeys: [...most, "("], redactValues: [...most, "("] })).toEqual([
      { option: "redactKeys", message: "has more than 100 patterns" },
      { option: "redactValues", message: "has more than 100 patterns" },
    ]);
  });

  it("reports every problem at once, without repeating any part of a pattern", () => {
    const problems = problemsOf({
      maxArgBytes: 1,
      redactKeys: ["hunter2(", "fine"],
      redactValues: ["fine", "hunter2(?=x)", "hunter2)"],
    });
    expect(problems).toEqual([
      { option: "maxArgBytes", message: "must be an integer of at least 19" },
      {
        option: "redactKeys",
        index: 0,
        message: "is not a valid regular expression: missing closing )",
      },
      { option: "redactValues", index: 1, message: "lookahead is not supported" },
      {
        option: "redactValues",
        index: 2,
        message: "is not a valid regular expression: unexpected )",
      },
    ]);
    expect(JSON.stringify(problems)).not.toContain("hunter2");
    expect(Object.isFrozen(problems)).toBe(true);
    expect(Object.isFrozen((problems as unknown[])[0])).toBe(true);
  });

  it("uses the built-in patterns when no option says otherwise", () => {
    const created = createRedactor({ maxArgBytes: 100 });
    expect(created.ok && created.redactor.redact({ token: "t", note: "Bearer abc" }).value).toEqual(
      {
        token: REDACTED,
        note: REDACTED,
      },
    );
  });

  it("a pattern for values is case-sensitive unless it says otherwise", () => {
    expect(recorded({ a: "ABC abc" }, { redactValues: ["abc"] })).toEqual({ a: `ABC ${REDACTED}` });
    expect(recorded({ a: "ABC abc" }, { redactValues: ["(?i)abc"] })).toEqual({
      a: `${REDACTED} ${REDACTED}`,
    });
  });
});
