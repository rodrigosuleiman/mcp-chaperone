import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { canonicalize } from "../../src/canonical/index.js";
import {
  escapeJsonText,
  escapeText,
  unescapeJsonText,
  unescapeText,
} from "../../src/store/escape.js";
import { prepareAuditEvent } from "../../src/store/event.js";
import { auditEventHash } from "../../src/store/index.js";
import type { JsonValue } from "../../src/store/index.js";

const RUNS = { numRuns: 1000 };
/** Room for a thousand runs on a slow machine. Nothing is asserted about how long a run takes. */
const TIMEOUT_MS = 60_000;

/** Strings of every kind, with what PostgreSQL refuses and what the store marks well represented. */
const text = fc.oneof(
  fc.string({ maxLength: 12 }),
  fc.string({ unit: "binary", maxLength: 8 }),
  fc
    .array(
      fc.constantFrom("\0", "\ud800", "\udc00", "[ESCAPED]", '"', "\\", "\\u0000", "a", "🙂", ""),
      { maxLength: 6 },
    )
    .map((parts) => parts.join("")),
);

function objectOf(members: readonly (readonly [string, JsonValue])[]): JsonValue {
  return Object.fromEntries(members);
}

const { value: json } = fc.letrec<{ value: JsonValue }>((tie) => ({
  value: fc.oneof(
    { maxDepth: 4 },
    fc.constantFrom<JsonValue>(null, true, false, 0, 1, -1, 1.5, 1e21),
    fc.integer(),
    text,
    fc.array(tie("value"), { maxLength: 4 }),
    fc
      .array(fc.tuple(fc.oneof(text, fc.constantFrom("__proto__", "constructor")), tie("value")), {
        maxLength: 4,
      })
      .map(objectOf),
  ),
}));

/** Whether a JSON text is free of what PostgreSQL's jsonb refuses. */
function storable(jsonText: string): boolean {
  const parsed: unknown = JSON.parse(jsonText);
  const pending: unknown[] = [parsed];
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === "string") {
      if (value.includes("\0") || !value.isWellFormed()) {
        return false;
      }
    } else if (typeof value === "object" && value !== null) {
      pending.push(...Object.keys(value), ...(Object.values(value) as unknown[]));
    }
  }
  return true;
}

describe("store properties", () => {
  it(
    "any string is read back as it was written, and is written as something PostgreSQL can hold",
    async () => {
      await fc.assert(
        fc.property(text, (value) => {
          const stored = escapeText(value);
          expect(stored.includes("\0")).toBe(false);
          expect(stored.isWellFormed()).toBe(true);
          expect(unescapeText(stored)).toBe(value);
          // What needs no escaping is stored as it is.
          if (!value.includes("\0") && value.isWellFormed() && !value.startsWith("[ESCAPED]")) {
            expect(stored).toBe(value);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "two different strings are never written as the same one",
    async () => {
      await fc.assert(
        fc.property(text, text, (a, b) => {
          fc.pre(a !== b);
          expect(escapeText(a)).not.toBe(escapeText(b));
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "any JSON value is read back as it was written, keys included, and is written as JSON PostgreSQL can hold",
    async () => {
      await fc.assert(
        fc.property(json, (value) => {
          const canonical = canonicalize(value);
          const stored = escapeJsonText(canonical);
          expect(storable(stored)).toBe(true);
          expect(canonicalize(unescapeJsonText(stored))).toBe(canonical);
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );

  it(
    "an event is prepared the same way every time, and its hash depends on what precedes it",
    async () => {
      await fc.assert(
        fc.property(json, text, fc.option(text, { nil: undefined }), (args, tool, actor) => {
          const input = {
            id: "00000000-0000-4000-8000-000000000001",
            ts: new Date("2026-12-27T12:00:00.000Z"),
            eventType: "call_decision" as const,
            tool,
            argsRedacted: args,
            ...(actor === undefined ? {} : { actor }),
          };
          const first = prepareAuditEvent(input);
          const second = prepareAuditEvent(structuredClone(input));
          expect(second).toEqual(first);
          const hash = auditEventHash(null, first.fields);
          expect(hash).toMatch(/^[0-9a-f]{64}$/);
          expect(auditEventHash(null, second.fields)).toBe(hash);
          expect(auditEventHash(hash, first.fields)).not.toBe(hash);
          // What is recorded for the arguments is what their canonical text says.
          if (first.argsRedactedText !== null) {
            expect(canonicalize(first.fields.argsRedacted)).toBe(first.argsRedactedText);
          }
        }),
        RUNS,
      );
    },
    TIMEOUT_MS,
  );
});
