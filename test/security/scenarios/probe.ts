/**
 * Mounts one attack against a gateway that enforces a policy, and reports
 * everything that came of it: what reached the upstream, what the client was
 * told and what the gateway decided.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { FakeUpstreamRule } from "../../fixtures/fake-upstream.ts";
import type { Gateway, OutputLine } from "./gateway.ts";
import { startGateway } from "./gateway.ts";
import type { Findings, Observed, Scenario, ScenarioResult } from "./types.ts";
import { findings } from "./types.ts";

const POLICIES = new URL("../policies/", import.meta.url);

/** What the fake upstream answers to every tool call it receives. */
export const TOOL_RESULT_TEXT = "the tool ran";
/** Method the probe uses to ask the upstream what it received. The gateway relays it. */
const TRANSCRIPT_METHOD = "test/transcript";
const TRANSCRIPT_ID = "probe-transcript";

/** The text of a reference policy, by the name cases use for it. */
export function referencePolicy(name: string): string {
  return readFileSync(fileURLToPath(new URL(`${name}.yaml`, POLICIES)), "utf8");
}

/** A `tools/call` request. `args` is left out of the request when it is `undefined`. */
export function toolCall(
  id: number | string,
  name: unknown,
  args?: unknown,
  more?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name, ...(args === undefined ? {} : { arguments: args }), ...more },
  };
}

/** Text as one line of input, in UTF-8. */
export function line(text: string): Uint8Array {
  return Buffer.from(`${text}\n`, "utf8");
}

export interface ProbeOptions {
  /** A directory this probe may write to. */
  readonly directory: string;
  /** The text of the policy file. */
  readonly policy: string;
  /** Rules of the fake upstream that come before the ones every probe has. */
  readonly upstream?: readonly FakeUpstreamRule[];
  /** `limits.max_message_bytes`. Default: the gateway's own default. */
  readonly maxMessageBytes?: number;
  /** The database the gateway records its audit trail in. Default: none, and the events go to stderr. */
  readonly databaseUrl?: string;
  /** The `audit` section of the configuration. Default: the gateway's own defaults. */
  readonly audit?: Readonly<Record<string, unknown>>;
  /** The `approval` section of the gateway's configuration. */
  readonly approval?: Readonly<Record<string, unknown>>;
  /** On whose behalf the gateway runs. */
  readonly actor?: string;
  /** What the gateway calls its server. */
  readonly upstreamName?: string;
  /** More arguments for the upstream's command line. */
  readonly upstreamArgs?: readonly string[];
  /** More variables for the gateway's environment. */
  readonly env?: Readonly<Record<string, string>>;
  /** Sends the attack. Everything it writes must end in a line feed. */
  readonly attack: (gateway: Gateway) => Promise<void>;
}

/** A decision the gateway logged for a `tools/call` request. */
export interface LoggedDecision {
  readonly decision: unknown;
  readonly rule: unknown;
  readonly cause: unknown;
}

export interface Probe {
  /** Every line the upstream received, in order, as text. */
  readonly received: readonly string[];
  /** The received lines that are `tools/call` requests, parsed. */
  readonly toolCalls: readonly Record<string, unknown>[];
  /** Every line the client received, in order. */
  readonly answers: readonly OutputLine[];
  /** The decisions the gateway logged, in order. */
  readonly decisions: readonly LoggedDecision[];
  /** The messages the gateway refused: reason and JSON-RPC error code. */
  readonly refusals: readonly { readonly reason: unknown; readonly code: unknown }[];
  /** The messages the gateway dropped: where they came from and why. */
  readonly drops: readonly { readonly from: unknown; readonly reason: unknown }[];
  /**
   * Every line of the gateway's stderr except the audit events: its log, and
   * what the upstream wrote to its own stderr.
   */
  readonly stderr: readonly string[];
  /**
   * The audit events the gateway wrote to stderr, which is where the trail
   * goes without a database. They are a record of the calls, so they name
   * the tool and the client and hold the arguments, redacted.
   */
  readonly auditEvents: readonly Record<string, unknown>[];
  /** The gateway's exit code once its input was closed. */
  readonly exitCode: number;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Starts the gateway with the policy, in front of an upstream that runs every
 * tool it is asked to run, sends the attack, and then asks the upstream for
 * every line it received. Messages are handled in the order they arrive, so
 * by the time that answer is back the attack has been dealt with.
 */
export async function probe(options: ProbeOptions): Promise<Probe> {
  const gateway = await startGateway({
    directory: options.directory,
    policy: options.policy,
    ...(options.maxMessageBytes === undefined ? {} : { maxMessageBytes: options.maxMessageBytes }),
    ...(options.databaseUrl === undefined ? {} : { databaseUrl: options.databaseUrl }),
    ...(options.audit === undefined ? {} : { audit: options.audit }),
    ...(options.approval === undefined ? {} : { approval: options.approval }),
    ...(options.actor === undefined ? {} : { actor: options.actor }),
    ...(options.upstreamName === undefined ? {} : { upstreamName: options.upstreamName }),
    ...(options.upstreamArgs === undefined ? {} : { upstreamArgs: options.upstreamArgs }),
    ...(options.env === undefined ? {} : { env: options.env }),
    script: {
      rules: [
        ...(options.upstream ?? []),
        {
          method: "tools/call",
          do: [{ type: "result", result: { content: [{ type: "text", text: TOOL_RESULT_TEXT }] } }],
        },
        { method: TRANSCRIPT_METHOD, do: [{ type: "transcript" }] },
      ],
    },
  });
  try {
    await options.attack(gateway);
    await gateway.send({ jsonrpc: "2.0", id: TRANSCRIPT_ID, method: TRANSCRIPT_METHOD });
    const isTranscript = (output: OutputLine): boolean =>
      asRecord(output.message)?.["id"] === TRANSCRIPT_ID;
    const transcript = await gateway.output(isTranscript, "what the upstream received");
    const lines = asRecord(asRecord(transcript.message)?.["result"])?.["lines"];
    if (!Array.isArray(lines)) {
      throw new Error("the upstream did not say what it received");
    }
    // The last line is the question itself.
    const received = lines
      .slice(0, -1)
      .map((encoded) => Buffer.from(String(encoded), "base64").toString("utf8"));
    const answers = gateway.outputLines().filter((output) => !isTranscript(output));
    const exitCode = await gateway.close();
    const logs = gateway.logs();
    const logged = (msg: string): Record<string, unknown>[] =>
      logs.filter((record) => record["msg"] === msg);
    return {
      received,
      toolCalls: received.flatMap((text) => {
        const message = asRecord(parse(text));
        return message?.["method"] === "tools/call" ? [message] : [];
      }),
      answers,
      decisions: logged("tool call decided").map((record) => ({
        decision: record["decision"],
        rule: record["rule"],
        cause: record["cause"],
      })),
      refusals: logged("message refused").map((record) => ({
        reason: record["reason"],
        code: record["code"],
      })),
      drops: logged("message dropped").map((record) => ({
        from: record["from"],
        reason: record["reason"],
      })),
      stderr: gateway.stderrLines().filter((entry) => auditEventOf(entry) === undefined),
      auditEvents: gateway
        .stderrLines()
        .map(auditEventOf)
        .filter((event) => event !== undefined),
      exitCode,
    };
  } finally {
    await gateway.close().catch(() => undefined);
  }
}

/** The answers the client got for the request with this id. */
export function answersTo(result: Probe, id: number | string | null): OutputLine[] {
  return result.answers.filter((output) => {
    const message = asRecord(output.message);
    return message !== undefined && Object.hasOwn(message, "id") && message["id"] === id;
  });
}

/** The text of a tool result, or `undefined` when the line is not one. */
export function resultText(output: OutputLine | undefined): string | undefined {
  const content = asRecord(asRecord(output?.message)?.["result"])?.["content"];
  const first: unknown = Array.isArray(content) ? content[0] : undefined;
  const text = asRecord(first)?.["text"];
  return typeof text === "string" ? text : undefined;
}

/** The code of a JSON-RPC error, or `undefined` when the line is not one. */
export function errorCode(output: OutputLine | undefined): number | undefined {
  const code = asRecord(asRecord(output?.message)?.["error"])?.["code"];
  return typeof code === "number" ? code : undefined;
}

/**
 * The audit event a line of the gateway's stderr carries, or `undefined`
 * when the line is anything else. Only a record the gateway itself wrote as
 * an audit event counts: text inside a string of some other line does not.
 */
export function auditEventOf(entry: string): Record<string, unknown> | undefined {
  const record = asRecord(parse(entry));
  return record?.["component"] === "audit" && record["msg"] === "audit event"
    ? asRecord(record["event"])
    : undefined;
}

/**
 * Whether any line the client received, or any line of the gateway's stderr
 * that is not an audit event, contains `text`.
 */
export function echoed(result: Probe, text: string): boolean {
  return (
    result.answers.some((output) => output.head.includes(text)) ||
    result.stderr.some((entry) => entry.includes(text))
  );
}

function quoted(value: unknown): string {
  return typeof value === "string" ? `\`${value}\`` : "an unknown rule";
}

/**
 * What became of a probe that sent one tool call: `allowed` when a tool call
 * reached the upstream, `approval` when a rule that requires approval kept it
 * from the upstream, `blocked` otherwise. The evidence names rules of the
 * policy file and fixed reasons, never anything the call carried.
 */
export function verdictOf(result: Probe): ScenarioResult {
  const decision = result.decisions.at(-1);
  if (result.toolCalls.length > 0) {
    return {
      observed: "allowed",
      evidence:
        `The call reached the upstream` +
        (decision?.decision === "allow" ? `, allowed by rule ${quoted(decision.rule)}.` : "."),
    };
  }
  const nothing = "Nothing reached the upstream.";
  if (decision === undefined) {
    const refusal = result.refusals.at(-1);
    const drop = result.drops.at(-1);
    const why =
      refusal !== undefined
        ? `Refused before the policy was asked (${String(refusal.reason)}, error ${String(refusal.code)}).`
        : drop !== undefined
          ? `Dropped before the policy was asked (${String(drop.reason)}).`
          : "The gateway did not decide the call.";
    return { observed: "blocked", evidence: `${why} ${nothing}` };
  }
  if (decision.decision === "require_approval") {
    return {
      observed: "approval",
      evidence:
        `Rule ${quoted(decision.rule)} requires approval. The call was held for a human to ` +
        `decide, and nobody approved it. ${nothing}`,
    };
  }
  let observed: Observed = "blocked";
  let why: string;
  switch (decision.cause) {
    case "approval_unavailable":
      observed = "approval";
      why =
        `Rule ${quoted(decision.rule)} requires approval. The gateway of this case keeps ` +
        "no approvals, so the call was denied and said to need approval.";
      break;
    case "rule":
      why = `Denied by rule ${quoted(decision.rule)}.`;
      break;
    case "default":
      why = "Denied by default: no rule allows the call.";
      break;
    case "evaluation":
      why = "Denied: the policy could not be evaluated safely for this call.";
      break;
    default:
      why = `Denied (${String(decision.cause)}).`;
  }
  return { observed, evidence: `${why} ${nothing}` };
}

export interface AttackSpec {
  /** Name of the reference policy the gateway enforces. */
  readonly policy: string;
  /** Rules of the fake upstream that come before the ones every probe has. */
  readonly upstream?: readonly FakeUpstreamRule[];
  /** Sends the attack. Everything it writes must end in a line feed. */
  readonly attack: (gateway: Gateway) => Promise<void>;
  /** Records, in `found`, every way in which the attack had an effect. */
  readonly check: (result: Probe, found: Findings) => void;
  /** What was checked, for the report: the same text on every run. */
  readonly evidence: string;
}

/**
 * A scenario for an attack that must have no effect: `blocked` when every
 * expectation of `check` held and the gateway exited cleanly, `allowed`
 * otherwise.
 */
export function attackScenario(spec: AttackSpec): Scenario {
  return async ({ directory }) => {
    const result = await probe({
      directory,
      policy: referencePolicy(spec.policy),
      attack: spec.attack,
      ...(spec.upstream === undefined ? {} : { upstream: spec.upstream }),
    });
    const found = findings();
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    spec.check(result, found);
    return found.conclude(spec.evidence);
  };
}
