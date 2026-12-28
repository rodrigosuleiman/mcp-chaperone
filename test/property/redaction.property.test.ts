import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import type { JsonValue } from "../../src/policy/index.js";
import { createRedactor, MIN_MAX_ARG_BYTES, REDACTED } from "../../src/redaction/index.js";
import type { Redactor } from "../../src/redaction/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

function redactor(maxArgBytes: number): Redactor {
  const created = createRedactor({ maxArgBytes });
  if (!created.ok) {
    throw new Error("the redactor was not created");
  }
  return created.redactor;
}

/** Marks what stands under a sensitive key. No pattern matches it and it is not JSON syntax. */
const CANARY = "\u2603canary\u2603";

const sensitiveKey = fc.constantFrom(
  "password",
  "Password",
  "db_passwd",
  "client_secret",
  "access_token",
  "apiKey",
  "X-API-KEY",
  "Authorization",
  "cookie",
  "credentials",
  "private_key",
  "session-id",
  "\uff50assword",
  "to\u200bken",
);

const ordinaryKey = fc.oneof(
  fc.constantFrom("a", "b", "sql", "note", "", "0", "__proto__", "constructor", "toJSON", "é"),
  fc
    .string({ maxLength: 4 })
    // Anything a key pattern could match is left to the other generator.
    .filter((key) => !/[pstackT\uff00-\uffef]/iu.test(key.normalize("NFKC"))),
);

/** Pieces that the built-in value patterns are about, whole and broken. */
const fragment = fc.constantFrom(
  "Bearer ",
  "bearer",
  "Bearer abc123",
  "eyJ",
  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
  "eyJhbGci.",
  ".",
  "AKIA",
  "ASIA",
  "AKIAIOSFODNN7EXAMPLE",
  "IOSFODNN7EXAMPLE",
  "-----BEGIN RSA PRIVATE KEY-----",
  "-----END RSA PRIVATE KEY-----",
  "-----BEGIN PRIVATE KEY-----",
  "PRIVATE KEY-----",
  "://",
  "://user:",
  "://user:pw@host",
  ":pw@",
  "@",
  ":",
  "/",
  " ",
  "\n",
  REDACTED,
  "[",
  "]",
  "[TRUNCATED 10 bytes]",
  "[TRUNCATED]",
  "\ud800",
  "😀",
  "\u20ac",
  '"',
  "\\",
);

const text = fc.oneof(
  fc.string({ maxLength: 12 }),
  fc.string({ unit: "binary", maxLength: 6 }),
  fc
    .array(fc.oneof(fragment, fc.string({ maxLength: 3 })), { maxLength: 8 })
    .map((parts) => parts.join("")),
  fc.integer({ min: 0, max: 400 }).map((length) => "x".repeat(length)),
);

const scalar: fc.Arbitrary<JsonValue> = fc.oneof(
  fc.constantFrom<JsonValue>(null, true, false, 0, -0, 1.5, 1e21),
  fc.integer(),
  text,
);

function objectOf(members: readonly (readonly [string, JsonValue])[]): JsonValue {
  return Object.fromEntries(members);
}

/** JSON data in which nothing stands under a sensitive key. */
const { value: plain } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4 },
    scalar,
    fc.array(tie("value"), { maxLength: 4 }),
    fc.array(fc.tuple(ordinaryKey, tie("value")), { maxLength: 4 }).map(objectOf),
  ),
}));

/** What is put under a sensitive key: it holds the canary in every string, key or value. */
const { value: marked } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 2 },
    fc.string({ maxLength: 6 }).map((rest) => `${CANARY}${rest}`),
    fc.array(tie("value"), { minLength: 1, maxLength: 3 }),
    fc
      .array(fc.tuple(ordinaryKey, tie("value")), { minLength: 1, maxLength: 3 })
      .map((members) => objectOf(members.map(([key, value]) => [`${CANARY}${key}`, value]))),
  ),
}));

/** JSON data with sensitive keys, and the canary under each, at any place. */
const { value: withSecrets } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4 },
    scalar,
    fc.array(tie("value"), { maxLength: 4 }),
    fc
      .array(fc.oneof(fc.tuple(ordinaryKey, tie("value")), fc.tuple(sensitiveKey, marked)), {
        maxLength: 4,
      })
      .map(objectOf),
  ),
}));

const limit = fc.oneof(
  fc.integer({ min: MIN_MAX_ARG_BYTES, max: 300 }),
  fc.constantFrom(MIN_MAX_ARG_BYTES, 64, 8192, 1_000_000),
);

describe("redaction: properties", () => {
  it(
    "PROP-11: what comes out is always JSON within the limit",
    async () => {
      await fc.assert(
        fc.property(withSecrets, limit, (value, maxArgBytes) => {
          const redaction = redactor(maxArgBytes).redact(value);
          const written = JSON.stringify(redaction.value);
          expect(Buffer.byteLength(written, "utf8")).toBeLessThanOrEqual(maxArgBytes);
          expect(JSON.parse(written)).toEqual(redaction.value);
          // Without truncation the shape is the one that was given.
          if (!redaction.truncated) {
            expect(shapeOf(redaction.value)).toEqual(shapeOf(value));
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-11: with room for everything, nothing is truncated and only strings change",
    async () => {
      await fc.assert(
        fc.property(plain, (value) => {
          const redaction = redactor(1_000_000).redact(value);
          expect(redaction.truncated).toBe(false);
          expect(shapeOf(redaction.value)).toEqual(shapeOf(value));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-12: nothing under a sensitive key survives, wherever the key is",
    async () => {
      await fc.assert(
        fc.property(withSecrets, limit, (value, maxArgBytes) => {
          const redaction = redactor(maxArgBytes).redact(value);
          expect(JSON.stringify(redaction.value)).not.toContain(CANARY);
          for (const [key, member] of sensitiveMembers(redaction.value)) {
            expect(member, key).toBe(REDACTED);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-13: redacting what was redacted changes nothing",
    async () => {
      await fc.assert(
        fc.property(withSecrets, limit, (value, maxArgBytes) => {
          const made = redactor(maxArgBytes);
          const once = made.redact(value);
          const twice = made.redact(once.value);
          expect(JSON.stringify(twice.value)).toBe(JSON.stringify(once.value));
          expect(twice.truncated).toBe(false);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-13: a string made of the pieces the patterns look for is redacted once and for all",
    async () => {
      const made = redactor(1_000_000);
      await fc.assert(
        fc.property(fc.array(fragment, { maxLength: 12 }), (parts) => {
          const once = made.redact(parts.join("")).value;
          expect(made.redact(once).value).toBe(once);
        }),
        { numRuns: 5000 },
      );
    },
    TIMEOUT_MS,
  );

  it(
    "the value given is never modified",
    async () => {
      await fc.assert(
        fc.property(withSecrets, limit, (value, maxArgBytes) => {
          const before = JSON.stringify(value);
          redactor(maxArgBytes).redact(value);
          expect(JSON.stringify(value)).toBe(before);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});

/** The value with every string replaced by a placeholder: what redaction must keep. */
function shapeOf(value: JsonValue, underSensitive = false): JsonValue {
  if (underSensitive || typeof value === "string") {
    return "s";
  }
  if (Array.isArray(value)) {
    return value.map((item) => shapeOf(item));
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, member]) => [key, shapeOf(member, isSensitive(key))]),
    );
  }
  return Object.is(value, -0) ? 0 : value;
}

function isSensitive(key: string): boolean {
  return /pass|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key|session[_-]?id/iu.test(
    key.normalize("NFKC").replace(/\p{Cf}/gu, ""),
  );
}

function sensitiveMembers(value: JsonValue): [string, JsonValue][] {
  if (value === null || typeof value !== "object") {
    return [];
  }
  if (Array.isArray(value)) {
    return value.flatMap((item) => sensitiveMembers(item));
  }
  return Object.entries(value).flatMap(([key, member]) =>
    isSensitive(key) ? [[key, member] as [string, JsonValue]] : sensitiveMembers(member),
  );
}
