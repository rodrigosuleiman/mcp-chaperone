import { z } from "zod";

import { MAX_ALLOWED_APPROVERS } from "../approval/index.js";
import { MAX_APPROVAL_WAIT_SECONDS } from "../config/index.js";
import type { YamlValue } from "../config/index.js";
import type { Segment } from "./path.js";
import type { CompiledPattern } from "./regex.js";

/** Most rules a policy may have. */
export const MAX_RULES = 500;
/** Deepest nesting of `all`, `any` and `not` in one `when`. */
export const MAX_CONDITION_DEPTH = 8;
/** Longest regular expression pattern, in UTF-16 code units. */
export const MAX_PATTERN_LENGTH = 1000;
/** Longest denial message, in UTF-16 code units. */
export const MAX_MESSAGE_LENGTH = 500;

/** What a rule id looks like. */
export const RULE_ID_PATTERN = /^[a-z0-9-]{1,64}$/;

/**
 * Ids the gateway records for decisions that no rule made. A rule may not
 * take one, so that an audit event can never be mistaken for another.
 */
export const RESERVED_RULE_IDS: readonly string[] = ["__default__", "__error__", "__malformed__"];

export const ACTIONS = ["allow", "deny", "require_approval"] as const;
export type Action = (typeof ACTIONS)[number];

export const NORMALIZERS = [
  "trim",
  "lower",
  "collapse_whitespace",
  "nfkc",
  "strip_sql_comments",
  "path",
  "url_decode",
] as const;
export type Normalizer = (typeof NORMALIZERS)[number];

export const JSON_TYPES = ["string", "number", "boolean", "object", "array", "null"] as const;
export type JsonType = (typeof JSON_TYPES)[number];

/** The letters `flags` may hold. */
export const REGEX_FLAGS: readonly string[] = ["i", "m", "s"];

/** A JSON value, as written in a policy file or sent as a tool argument. */
export type JsonValue = YamlValue;

/** What a leaf compares the argument with, by operator. */
export type Test =
  | {
      readonly operator: "equals" | "not_equals" | "contains" | "not_contains";
      readonly value: JsonValue;
    }
  | { readonly operator: "in" | "not_in"; readonly value: readonly JsonValue[] }
  | {
      readonly operator: "matches" | "not_matches";
      /** The pattern, as written. */
      readonly value: string;
      /** Letters from {@link REGEX_FLAGS}, each at most once. Empty when none was given. */
      readonly flags: string;
      /** The pattern with its flags, compiled once when the policy was loaded. */
      readonly pattern: CompiledPattern;
    }
  | { readonly operator: "starts_with" | "ends_with"; readonly value: string }
  | { readonly operator: "gt" | "gte" | "lt" | "lte"; readonly value: number }
  | { readonly operator: "exists"; readonly value: boolean }
  | { readonly operator: "type"; readonly value: JsonType }
  | { readonly operator: "max_length" | "min_length"; readonly value: number };

export type Operator = Test["operator"];

export const OPERATORS: readonly Operator[] = [
  "equals",
  "not_equals",
  "in",
  "not_in",
  "matches",
  "not_matches",
  "contains",
  "not_contains",
  "starts_with",
  "ends_with",
  "gt",
  "gte",
  "lt",
  "lte",
  "exists",
  "type",
  "max_length",
  "min_length",
];

/** One test on one argument. */
export interface Leaf {
  readonly kind: "leaf";
  /** Path of the argument, relative to the arguments of the call, as written. */
  readonly arg: string;
  /** The segments of {@link Leaf.arg}, parsed once when the policy is loaded. */
  readonly path: readonly Segment[];
  /** Applied in order to a copy of the value before the test. */
  readonly normalize: readonly Normalizer[];
  readonly test: Test;
}

export type Condition =
  | { readonly kind: "all" | "any"; readonly conditions: readonly Condition[] }
  | { readonly kind: "not"; readonly condition: Condition }
  | Leaf;

export interface RuleApproval {
  readonly reason: string | undefined;
  /** Replaces the configured wait for this rule. */
  readonly waitSeconds: number | undefined;
  /** Who may decide. `undefined`: any approver. */
  readonly approvers: readonly string[] | undefined;
}

export interface Rule {
  readonly id: string;
  readonly description: string | undefined;
  /** Tool names or globs (`*`, `?`). The rule is about a tool that matches any of them. */
  readonly tools: readonly string[];
  /** `undefined`: the rule applies to every call of its tools. */
  readonly when: Condition | undefined;
  readonly action: Action;
  /** Only on `deny` rules. */
  readonly message: string | undefined;
  /** Only on `require_approval` rules. */
  readonly approval: RuleApproval | undefined;
  /** 1-based line of the rule in the file. */
  readonly line: number;
}

/** A policy file that passed every check. Deeply frozen. */
export interface Policy {
  /** The file it was read from, as given by the caller. */
  readonly file: string;
  /** SHA-256 of the bytes of the file, in lowercase hexadecimal. */
  readonly hash: string;
  readonly version: 1;
  readonly default: "deny";
  readonly settings: { readonly hideDeniedTools: boolean };
  /** In file order, which is the order of evaluation. */
  readonly rules: readonly Rule[];
}

const nonEmpty = { error: "must not be empty" };

const ruleId = z.string().check((context) => {
  if (RESERVED_RULE_IDS.includes(context.value)) {
    context.issues.push({ code: "custom", message: "is a reserved id", input: context.value });
  } else if (!RULE_ID_PATTERN.test(context.value)) {
    context.issues.push({
      code: "custom",
      message: "must be 1 to 64 characters from a-z, 0-9 and -",
      input: context.value,
    });
  }
});

const tool = z
  .union([z.string(), z.array(z.string())], {
    error: "must be a tool name, a glob, or a list of them",
  })
  .check((context) => {
    const { value } = context;
    if (value.length === 0) {
      context.issues.push({ code: "custom", message: "must not be empty", input: value });
    } else if (typeof value !== "string") {
      value.forEach((item, index) => {
        if (item === "") {
          context.issues.push({
            code: "custom",
            message: "must not be empty",
            path: [index],
            input: item,
          });
        }
      });
    }
  });

const approval = z.strictObject({
  reason: z.string().min(1, nonEmpty).optional(),
  wait_seconds: z
    .int({ error: "must be an integer" })
    .min(0, { error: "must not be negative" })
    // The same bound as the configured wait it replaces.
    .max(MAX_APPROVAL_WAIT_SECONDS, {
      error: `must be at most ${String(MAX_APPROVAL_WAIT_SECONDS)}`,
    })
    .optional(),
  approvers: z
    .array(z.string().min(1, nonEmpty))
    .min(1, nonEmpty)
    // Every decision looks the approver up in the list: an approval takes no longer one.
    .max(MAX_ALLOWED_APPROVERS, {
      error: `must list at most ${String(MAX_ALLOWED_APPROVERS)} approvers`,
    })
    .optional(),
});

const rule = z.strictObject({
  id: ruleId,
  description: z.string().optional(),
  tool,
  // Conditions are checked by the loader, which reads them from the file's own data.
  when: z.unknown().optional(),
  action: z.enum(ACTIONS, { error: `must be one of: ${ACTIONS.join(", ")}` }),
  message: z
    .string()
    .min(1, nonEmpty)
    .max(MAX_MESSAGE_LENGTH, {
      error: `must be at most ${String(MAX_MESSAGE_LENGTH)} characters`,
    })
    .optional(),
  approval: approval.optional(),
});

const settings = z.strictObject({
  hide_denied_tools: z.boolean().default(true),
});

/**
 * The shape of a policy file. Strict throughout: a key that is not listed is
 * an error. What depends on more than one key, and everything inside `when`,
 * is checked by the loader.
 */
export const policyFileSchema = z.strictObject({
  version: z.literal(1, { error: "must be 1" }),
  default: z.literal("deny", { error: "must be deny" }),
  settings: settings.prefault({}),
  rules: z.array(rule).max(MAX_RULES, {
    error: `must have at most ${String(MAX_RULES)} rules`,
  }),
});

export type PolicyFile = z.infer<typeof policyFileSchema>;
