import { isStaticallyDenied } from "../policy/index.js";
import type { Policy } from "../policy/index.js";

/** The only method whose result is a list of tools. */
export const TOOLS_LIST_METHOD = "tools/list";

/** Most tools one `tools/list` result may hold and still be filtered. */
export const MAX_FILTERED_TOOLS = 10_000;

/**
 * Why a `tools/list` result is relayed as the upstream wrote it.
 *
 * - `disabled`: the policy says `hide_denied_tools: false`.
 * - `unexpected_shape`: `result` is not an object, or `result.tools` is not an array.
 * - `too_many_tools`: the list is longer than {@link MAX_FILTERED_TOOLS}.
 * - `not_serializable`: the filtered result could not be written back as JSON.
 * - `too_large`: written back as JSON, the filtered result is longer than a message may be.
 * - `failure`: something threw.
 */
export type ToolsListRelayReason =
  "disabled" | "unexpected_shape" | "too_many_tools" | "not_serializable" | "too_large" | "failure";

/** What to do with the upstream's result of one `tools/list` request. Frozen. */
export type ToolsListFiltering =
  /** Relay the line the upstream wrote, unchanged. */
  | {
      readonly outcome: "relay";
      readonly reason: ToolsListRelayReason;
      /** `undefined` when the policy could not even be obtained. */
      readonly policyHash: string | undefined;
    }
  /** Send `line` to the client in place of the upstream's line. */
  | {
      readonly outcome: "replace";
      /** The response without the hidden tools, written back as JSON, in UTF-8, without a line feed. */
      readonly line: Uint8Array;
      /** Tools taken out of the list. */
      readonly hidden: number;
      /** Tools left in the list, the unchecked ones included. */
      readonly shown: number;
      /** Items left in the list because they have no name that is a string. */
      readonly unchecked: number;
      readonly policyHash: string;
    };

/** Decides what the client gets for a parsed `tools/list` response that carries a result. Never throws. */
export type ToolsListFilter = (message: unknown) => ToolsListFiltering;

export interface ToolsListFilterOptions {
  /** The policy in force. Asked once per response. */
  readonly policy: () => Policy;
  /**
   * Longest response that may be sent to the client, in bytes. Writing a
   * response back can make it longer than the line it came in, and the limit
   * of what the gateway reads is also the limit of what it writes.
   */
  readonly maxMessageBytes: number;
}

function isObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The value of an own property, or `undefined`: nothing is ever read from a prototype. */
function own(object: Readonly<Record<string, unknown>>, key: string): unknown {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

function relay(reason: ToolsListRelayReason, policyHash: string | undefined): ToolsListFiltering {
  return Object.freeze({ outcome: "relay", reason, policyHash });
}

function filter(message: unknown, options: ToolsListFilterOptions): ToolsListFiltering {
  const policy = options.policy();
  const policyHash = policy.hash;
  if (!policy.settings.hideDeniedTools) {
    return relay("disabled", policyHash);
  }
  const result = isObject(message) ? own(message, "result") : undefined;
  const tools = isObject(result) ? own(result, "tools") : undefined;
  if (!isObject(message) || !isObject(result) || !Array.isArray(tools)) {
    return relay("unexpected_shape", policyHash);
  }
  if (tools.length > MAX_FILTERED_TOOLS) {
    return relay("too_many_tools", policyHash);
  }

  const shown: unknown[] = [];
  let unchecked = 0;
  for (const tool of tools as readonly unknown[]) {
    const name = isObject(tool) ? own(tool, "name") : undefined;
    if (typeof name !== "string") {
      // Not something the policy can be asked about: left where it is.
      unchecked += 1;
      shown.push(tool);
    } else if (!isStaticallyDenied(policy, name)) {
      shown.push(tool);
    }
  }

  // Spreading defines own properties, so a key such as `__proto__` stays data,
  // and every member keeps its place: only the value of `tools` changes.
  let text: string;
  try {
    text = JSON.stringify({ ...message, result: { ...result, tools: shown } });
  } catch {
    return relay("not_serializable", policyHash);
  }
  const line = Buffer.from(text, "utf8");
  if (line.length > options.maxMessageBytes) {
    return relay("too_large", policyHash);
  }
  return Object.freeze({
    outcome: "replace",
    line,
    hidden: tools.length - shown.length,
    shown: shown.length,
    unchecked,
    policyHash,
  });
}

/**
 * Builds the function that takes the statically denied tools out of the
 * result of a `tools/list` request.
 *
 * A tool is hidden when the policy denies every call of it whatever its
 * arguments are, as far as its name tells: no rule is about the name, or the
 * first rule about it is a `deny` without `when`. A tool that is allowed,
 * that requires approval, or whose first rule has a condition stays.
 *
 * - With `hide_denied_tools: false` nothing is hidden and the upstream's line
 *   is relayed as it is.
 * - Otherwise the response is written back as JSON from what was parsed, with
 *   the hidden tools left out. The tools that stay keep their order and their
 *   content, and so does every other member of the result and of the
 *   response (`nextCursor`, `ttlMs`, `cacheScope`, `_meta`, `resultType`).
 *   What the client reads is what was filtered: a key that appears twice, for
 *   one, cannot show the client a list the filter did not see.
 * - An item of the list that is not an object with a `name` that is a string
 *   stays where it is, and is counted in `unchecked`.
 * - A result that is not an object with a `tools` array, a list longer than
 *   {@link MAX_FILTERED_TOOLS}, a response that cannot be written back or
 *   that would be longer than a message may be, and anything that throws:
 *   the upstream's line is relayed unchanged.
 *
 * Hiding a tool is a convenience, not a control: it keeps what the model is
 * offered close to what it may use. Whether a call goes through is decided
 * when the call is made, for hidden and unknown tools like any other. That
 * is why every doubt here leaves the list alone instead of failing the
 * request.
 *
 * The function returned never throws and keeps nothing between responses.
 *
 * @throws RangeError when the limit is not a positive integer.
 */
export function createToolsListFilter(options: ToolsListFilterOptions): ToolsListFilter {
  if (!Number.isSafeInteger(options.maxMessageBytes) || options.maxMessageBytes < 1) {
    throw new RangeError("maxMessageBytes must be a positive integer");
  }
  return (message) => {
    try {
      return filter(message, options);
    } catch {
      return relay("failure", undefined);
    }
  };
}
