import { z } from "zod";

import { isWebAddress } from "../notify/message.js";

/** Longest delay Node.js timers accept, in milliseconds. */
const MAX_TIMER_MS = 2_147_483_647;
/**
 * Longest time a call may be held waiting for an approval: one day. The wait
 * becomes a timer, so it has to stay far below the largest delay a timer
 * takes; above that a timer fires at once.
 */
export const MAX_APPROVAL_WAIT_SECONDS = 86_400;

/**
 * Longest time an approval may stay open, and longest time a grant may be
 * used after it was given: 366 days. Both are added to a time of day, and
 * an unbounded number of seconds gives a time no clock or database holds.
 */
export const MAX_APPROVAL_TTL_SECONDS = 31_622_400;

/** Text handed to the operating system: it cannot hold a NUL character. */
const text = z.string().refine((value) => !value.includes("\0"), {
  error: "must not contain a NUL character",
});
const nonEmptyText = text.min(1, { error: "must not be empty" });

function positiveInteger(maximum = Number.MAX_SAFE_INTEGER): z.ZodType<number> {
  return z
    .int({ error: "must be an integer" })
    .min(1, { error: "must be at least 1" })
    .max(maximum, { error: `must be at most ${String(maximum)}` });
}

function nonNegativeInteger(maximum = Number.MAX_SAFE_INTEGER): z.ZodType<number> {
  return z
    .int({ error: "must be an integer" })
    .min(0, { error: "must not be negative" })
    .max(maximum, { error: `must be at most ${String(maximum)}` });
}

function oneOf<const T extends readonly [string, ...string[]]>(values: T): z.ZodType<T[number]> {
  return z.enum(values, { error: `must be one of: ${values.join(", ")}` });
}

export const LOG_LEVELS = ["trace", "debug", "info", "warn", "error"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

const upstream = z.strictObject({
  name: z.string().regex(/^[a-z0-9-]{1,64}$/, {
    error: "must be 1 to 64 characters from a-z, 0-9 and -",
  }),
  command: nonEmptyText.optional(),
  args: z.array(text).default([]),
  env: z
    .record(
      z.string().regex(/^[^=\0]+$/, { error: "is not a valid environment variable name" }),
      text,
    )
    .default({}),
  cwd: nonEmptyText.optional(),
  start_timeout_ms: positiveInteger(MAX_TIMER_MS).default(10_000),
  shutdown_grace_ms: nonNegativeInteger(MAX_TIMER_MS).default(3000),
});

const policy = z.strictObject({
  path: nonEmptyText,
  watch: z.boolean().default(true),
});

const actor = z.strictObject({
  id: z.string().min(1, { error: "must not be empty" }),
});

const store = z
  .strictObject({
    driver: oneOf(["postgres", "memory"]).default("postgres"),
    url: z.string().min(1, { error: "must not be empty" }).optional(),
  })
  .check((context) => {
    if (context.value.driver === "postgres" && context.value.url === undefined) {
      context.issues.push({
        code: "custom",
        message: "is required when store.driver is postgres",
        path: ["url"],
        input: undefined,
      });
    }
  });

/** An absolute `http` or `https` address. With `plain`, one a path can be added to. */
function webAddress(plain: boolean): z.ZodType<string> {
  return z.string().check((context) => {
    const { value } = context;
    if (value !== "" && isWebAddress(value, plain)) {
      return;
    }
    let message = "must not be empty";
    if (value !== "") {
      message = plain
        ? "must be an http or https address without a query or a fragment"
        : "must be an http or https address";
    }
    context.issues.push({ code: "custom", message, input: value });
  });
}

const notify = z.strictObject({
  webhook_url: webAddress(false).optional(),
  format: oneOf(["slack", "json"]).default("slack"),
  ui_base_url: webAddress(true).default("http://127.0.0.1:8787"),
  include_args: z.boolean().default(false),
  timeout_ms: positiveInteger(MAX_TIMER_MS).default(3000),
});

const approval = z.strictObject({
  wait_seconds: nonNegativeInteger(MAX_APPROVAL_WAIT_SECONDS).default(45),
  ttl_seconds: positiveInteger(MAX_APPROVAL_TTL_SECONDS).default(900),
  grant_ttl_seconds: positiveInteger(MAX_APPROVAL_TTL_SECONDS).default(300),
  forbid_self_approval: z.boolean().default(true),
  max_pending: positiveInteger().default(50),
  notify: notify.optional(),
});

const audit = z.strictObject({
  on_failure: oneOf(["deny", "allow"]).default("deny"),
  hash_chain: z.boolean().default(true),
  max_arg_bytes: positiveInteger().default(8192),
  redact_keys: z.array(z.string().min(1, { error: "must not be empty" })).default([]),
  redact_values: z
    .union(
      [z.enum(["default", "off"]), z.array(z.string().min(1, { error: "must not be empty" }))],
      { error: "must be default, off or a list of patterns" },
    )
    .default("default"),
});

const limits = z.strictObject({
  max_message_bytes: positiveInteger().default(4_194_304),
  max_tool_name_length: positiveInteger().default(256),
});

const logging = z.strictObject({
  level: oneOf(LOG_LEVELS).default("info"),
});

/**
 * The configuration file, after interpolation. Strict throughout: a key that
 * is not listed here is an error, never ignored.
 */
export const configFileSchema = z.strictObject({
  version: z.literal(1, { error: "must be 1" }),
  upstream,
  policy,
  actor,
  store: store.prefault({}),
  approval: approval.prefault({}),
  audit: audit.prefault({}),
  limits: limits.prefault({}),
  logging: logging.prefault({}),
});

export type ConfigFile = z.infer<typeof configFileSchema>;
