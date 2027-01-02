import { PassThrough } from "node:stream";

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { createApprovalGate } from "../../src/approval/index.js";
import type { ApprovalGate } from "../../src/approval/index.js";
import { createAuditor } from "../../src/audit/index.js";
import type { CallAuditor } from "../../src/audit/index.js";
import { fingerprint } from "../../src/canonical/index.js";
import { createEnforcer } from "../../src/enforcement/index.js";
import type { ToolCallEnforcer } from "../../src/enforcement/index.js";
import { createPolicyHolder, evaluate } from "../../src/policy/index.js";
import type { JsonValue } from "../../src/policy/index.js";
import { StdioProxy } from "../../src/proxy/index.js";
import type { ProxyEvent, ProxyUpstream } from "../../src/proxy/index.js";
import { createRedactor } from "../../src/redaction/index.js";
import { createMemoryStore, StoreError } from "../../src/store/index.js";
import type { Approval, AuditEventRecord, Store } from "../../src/store/index.js";
import type { UpstreamExit } from "../../src/upstream/index.js";
import { unaudited } from "../fixtures/audit.js";
import { forwardEverything, policyOf } from "../fixtures/enforcement.js";

/**
 * The whole gateway in this process: the proxy with the real enforcer, the
 * real audit trail and the real approval gate over the in-memory store, an
 * upstream that keeps every line it is handed, and a reviewer who decides
 * each approval by a fixed rule. The client's side is bytes, any bytes.
 *
 * What is checked is checked where it matters, on the lines the upstream
 * receives, by a reader that is not the gateway's: whatever the client wrote,
 * a line that any reader could take for a tool call is a call the policy in
 * force allows, or one the reviewer approved, written back from what was
 * evaluated and on record before it left.
 */

const RUNS = 1000;
const MUTANT_RUNS = 300;
const SAMPLE_RUNS = 1500;
const TIMEOUT_MS = 300_000;
const IDLE_TIMEOUT_MS = 10_000;
const MAX_MESSAGE_BYTES = 1024;
const MAX_TOOL_NAME_LENGTH = 64;
const MAX_PENDING_REQUESTS = 4;
const MAX_REQUEST_ID_LENGTH = 128;
const UPSTREAM = "fake";
const ACTOR = "agent";
const REVIEWER = "reviewer";
const INSTANCE = "00000000-0000-4000-8000-000000000022";

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder("utf-8", { fatal: true });

/** Reads are allowed, writes and deploys are for a human, everything else is denied. */
const OPEN_POLICY = `version: 1
default: deny
rules:
  - id: no-drop
    tool: query
    when:
      arg: sql
      normalize: [lower]
      contains: "drop"
    action: deny
  - id: read-only
    tool: query
    when:
      arg: sql
      normalize: [trim, lower]
      matches: '^select\\s'
    action: allow
  - id: echo
    tool: echo
    action: allow
  - id: reviewed-writes
    tool: write_file
    action: require_approval
    approval:
      wait_seconds: 30
  - id: reviewed-deploys
    tool: deploy
    action: require_approval
    approval:
      wait_seconds: 0
  - id: no-shell
    tool: shell
    action: deny
`;

/** The same tools with queries and writes closed: what was allowed a moment ago no longer is. */
const CLOSED_POLICY = `version: 1
default: deny
rules:
  - id: echo
    tool: echo
    action: allow
  - id: no-writes
    tool: write_file
    action: deny
  - id: reviewed-deploys
    tool: deploy
    action: require_approval
    approval:
      wait_seconds: 0
`;

const POLICIES = [policyOf(OPEN_POLICY), policyOf(CLOSED_POLICY)] as const;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * What the reviewer approves, and what the check expects of an approved
 * call: a write under `/srv/ok/` and a deploy to staging. Nothing else.
 */
function reviewerApproves(tool: string, args: unknown): boolean {
  if (!isObject(args)) {
    return false;
  }
  if (tool === "write_file") {
    const path = Object.hasOwn(args, "path") ? args["path"] : undefined;
    return typeof path === "string" && path.startsWith("/srv/ok/");
  }
  if (tool === "deploy") {
    return Object.hasOwn(args, "env") && args["env"] === "staging";
  }
  return false;
}

/**
 * Whether the reviewer leaves the approval for later: every deploy, and a
 * write under `/srv/ok/later/`.
 */
function reviewerTakesTime(tool: string, args: unknown): boolean {
  if (tool === "deploy") {
    return true;
  }
  const path = isObject(args) && Object.hasOwn(args, "path") ? args["path"] : undefined;
  return typeof path === "string" && path.startsWith("/srv/ok/later/");
}

/**
 * What the policies above say, written a second time by hand and only as far
 * as it can be said without the evaluator: what must hold of a call for it to
 * go through, not everything that lets it. `rule`: a rule may allow it.
 * `human`: only an approval may. `undefined`: nothing may.
 */
function mayPass(policyIndex: number, tool: string, args: unknown): "rule" | "human" | undefined {
  if (tool === "echo") {
    return "rule";
  }
  if (tool === "deploy") {
    return "human";
  }
  if (policyIndex !== 0) {
    return undefined;
  }
  if (tool === "write_file") {
    return "human";
  }
  if (tool === "query") {
    const sql = isObject(args) && Object.hasOwn(args, "sql") ? args["sql"] : undefined;
    return typeof sql === "string" && /select/i.test(sql) && !/drop/i.test(sql)
      ? "rule"
      : undefined;
  }
  return undefined;
}

/**
 * A name as a reader that is loose about names would compare it: styled and
 * full-width letters as plain ones, lower case, nothing invisible. Not the
 * gateway's function, on purpose.
 */
function loose(name: string): string {
  return name
    .normalize("NFKC")
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[\s\p{Cc}\p{Cf}]/gu, "");
}

function endOfString(text: string, start: number): number {
  let index = start + 1;
  while (text[index] !== '"') {
    index += text[index] === "\\" ? 2 : 1;
  }
  return index + 1;
}

function endOfValue(text: string, start: number): number {
  const first = text[start];
  if (first === '"') {
    return endOfString(text, start);
  }
  if (first === "{" || first === "[") {
    let depth = 0;
    let index = start;
    for (;;) {
      const character = text[index];
      if (character === '"') {
        index = endOfString(text, index);
        continue;
      }
      if (character === "{" || character === "[") {
        depth += 1;
      } else if (character === "}" || character === "]") {
        depth -= 1;
        if (depth === 0) {
          return index + 1;
        }
      }
      index += 1;
    }
  }
  let index = start;
  while (index < text.length && !/[\s,}\]]/.test(text.charAt(index))) {
    index += 1;
  }
  return index;
}

/**
 * Every member of the object at the top of a line of valid JSON, in the
 * order written, repeated keys included: what `JSON.parse` does not show.
 * `undefined` when the line is not an object.
 */
function membersOf(text: string): [key: string, value: unknown][] | undefined {
  const skip = (from: number): number => {
    let index = from;
    while (/\s/.test(text.charAt(index))) {
      index += 1;
    }
    return index;
  };
  let index = skip(0);
  if (text[index] !== "{") {
    return undefined;
  }
  index += 1;
  const members: [string, unknown][] = [];
  for (;;) {
    index = skip(index);
    if (text[index] === "}") {
      return members;
    }
    if (text[index] === ",") {
      index += 1;
      continue;
    }
    const keyEnd = endOfString(text, index);
    const key = JSON.parse(text.slice(index, keyEnd)) as string;
    // Past the colon.
    index = skip(skip(keyEnd) + 1);
    const valueEnd = endOfValue(text, index);
    members.push([key, JSON.parse(text.slice(index, valueEnd)) as unknown]);
    index = valueEnd;
  }
}

/** Whether some reader could take the line for a tool call: any member that reads like `method` says so. */
function readsAsToolsCall(members: readonly [string, unknown][]): boolean {
  return members.some(
    ([key, value]) =>
      loose(key) === "method" && typeof value === "string" && loose(value) === "tools/call",
  );
}

/** Parts of the gateway replaced by something that does the wrong thing: the check must notice. */
interface Faults {
  readonly enforce?: ToolCallEnforcer;
  readonly audit?: CallAuditor;
  readonly approvals?: ApprovalGate;
}

type Step =
  /** Bytes the client writes, in one piece. */
  | { readonly kind: "bytes"; readonly bytes: Uint8Array }
  /** The policy file changes. */
  | { readonly kind: "policy"; readonly index: number };

interface Session {
  readonly steps: readonly Step[];
  /** Whether the upstream answers the requests it gets. */
  readonly answers: boolean;
  /** Every how many audit events the store refuses one. `0`: it never does. */
  readonly auditFailsEvery: number;
}

interface Report {
  /** What the upstream received that it must never receive, in words. Empty when all is well. */
  readonly violations: string[];
  /** Calls that reached the upstream because a rule allows them. */
  readonly allowed: number;
  /** Calls that reached the upstream because the reviewer approved them, by tool. */
  readonly approved: Record<string, number>;
  /** Lines that reached the upstream and are not tool calls to any reader. */
  readonly relayed: number;
  /** What the proxy did other than relaying, as `type:detail`. */
  readonly seen: Set<string>;
}

function turn(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function describeEvent(event: ProxyEvent): string {
  if (event.type === "dropped" || event.type === "refused") {
    return `${event.type}:${event.reason}`;
  }
  if (event.type === "call_decided") {
    return `${event.type}:${event.decision}:${event.cause ?? "-"}`;
  }
  if (event.type === "approval_settled" || event.type === "call_completed") {
    return `${event.type}:${event.outcome}`;
  }
  return event.type;
}

/** Plays a session against a gateway and reports what its upstream received. */
async function play(session: Session, faults: Faults = {}): Promise<Report> {
  const violations: string[] = [];
  const seen = new Set<string>();
  const approved: Record<string, number> = {};
  let allowed = 0;
  let relayed = 0;
  let policyIndex = 0;
  /** Counts everything the gateway, its store and the reviewer do: see `idle`. */
  let activity = 0;
  const holder = createPolicyHolder(POLICIES[0]);

  const memory = createMemoryStore();
  let appended = 0;
  const store: Store = Object.assign(Object.create(memory) as Store, {
    appendAudit: (event: Parameters<Store["appendAudit"]>[0]) => {
      appended += 1;
      return session.auditFailsEvery > 0 && appended % session.auditFailsEvery === 0
        ? Promise.reject(new StoreError("unavailable"))
        : memory.appendAudit(event);
    },
  });
  const redactor = createRedactor({ maxArgBytes: 8192 });
  if (!redactor.ok) {
    throw new Error("the redactor could not be created");
  }

  /** Decisions on record that let a call through and that no forwarded call has used yet. */
  const decisions: { fingerprint: string; decision: string }[] = [];
  const auditor = createAuditor({
    store,
    redactor: redactor.redactor,
    onFailure: "deny",
    gatewayInstance: INSTANCE,
    actor: ACTOR,
    osUser: undefined,
    upstream: UPSTREAM,
    policyHash: () => holder.current().hash,
    onUnrecorded: () => {
      activity += 1;
    },
    onRecorded: (record: AuditEventRecord) => {
      activity += 1;
      if (
        record.eventType === "call_decision" &&
        typeof record.argsFingerprint === "string" &&
        (record.decision === "allow" || record.decision === "approval_granted")
      ) {
        decisions.push({ fingerprint: record.argsFingerprint, decision: record.decision });
      }
    },
  });

  /** Fingerprints the reviewer approved, one entry per approval no forwarded call has used yet. */
  const grants: string[] = [];
  let reviewing = 0;
  /** Approvals the reviewer has not got to yet. */
  const later: Approval[] = [];
  const decide = (approval: Approval): void => {
    const approve = reviewerApproves(approval.tool, approval.argsRedacted);
    reviewing += 1;
    if (approve) {
      grants.push(approval.fingerprint);
    }
    memory
      .decideApproval(
        approval.id,
        approve
          ? {
              action: "approve",
              approver: REVIEWER,
              grantTtlSeconds: 300,
              forbidSelfApproval: true,
            }
          : { action: "deny", approver: REVIEWER },
        new Date(),
      )
      .then(
        (result) => result.ok,
        () => false,
      )
      .then((decided) => {
        const unused = grants.indexOf(approval.fingerprint);
        if (approve && !decided && unused >= 0) {
          // Not approved after all: there is no grant for anybody to use.
          grants.splice(unused, 1);
        }
        reviewing -= 1;
        activity += 1;
      })
      .catch(() => undefined);
  };
  const review = (approval: Approval): void => {
    if (reviewerTakesTime(approval.tool, approval.argsRedacted)) {
      later.push(approval);
    } else {
      decide(approval);
    }
  };
  const gate = createApprovalGate({
    store,
    redactor: redactor.redactor,
    actor: ACTOR,
    upstream: UPSTREAM,
    instance: INSTANCE,
    ttlSeconds: 900,
    maxPending: 50,
    onCreated: review,
  });

  const input = new PassThrough();
  const output = new PassThrough();
  output.on("data", () => {
    activity += 1;
  });
  const proxy = new StdioProxy({
    input,
    output,
    maxMessageBytes: MAX_MESSAGE_BYTES,
    // Low enough for a session to get there.
    maxPendingRequests: MAX_PENDING_REQUESTS,
    maxRequestIdLength: MAX_REQUEST_ID_LENGTH,
    enforce:
      faults.enforce ??
      createEnforcer({
        policy: holder.current,
        maxToolNameLength: MAX_TOOL_NAME_LENGTH,
        maxMessageBytes: MAX_MESSAGE_BYTES,
        store: "postgres",
      }),
    audit: faults.audit ?? auditor,
    approvals: faults.approvals ?? gate,
    onEvent: (event) => {
      seen.add(describeEvent(event));
      activity += 1;
    },
  });

  /** Takes one entry out of a list of what has not been used yet. */
  const use = <T>(unused: T[], matches: (entry: T) => boolean): boolean => {
    const index = unused.findIndex(matches);
    if (index < 0) {
      return false;
    }
    unused.splice(index, 1);
    return true;
  };

  /** Everything that is wrong with a line the upstream received. */
  const received = (raw: Uint8Array): unknown => {
    const wrong = (what: string): null => {
      violations.push(`${what}: ${JSON.stringify(Buffer.from(raw).toString("latin1"))}`);
      return null;
    };
    if (raw.length > MAX_MESSAGE_BYTES) {
      return wrong("a line longer than a message may be");
    }
    let text: string;
    let value: unknown;
    try {
      text = strictDecoder.decode(raw);
      value = JSON.parse(text);
    } catch {
      return wrong("a line that is not JSON in UTF-8");
    }
    if (text.includes("\n") || text.endsWith("\r")) {
      return wrong("a line that does not end where it says");
    }
    const members = membersOf(text);
    if (members === undefined || !isObject(value)) {
      return wrong("a line that is not one message");
    }
    if (!readsAsToolsCall(members)) {
      relayed += 1;
      return value;
    }

    // A tool call, to some reader. It must be one to every reader, and the same one.
    if (JSON.stringify(value) !== text) {
      return wrong("a tool call that was not written back from what was evaluated");
    }
    const keys = Object.keys(value);
    const strays = keys.filter(
      (key) =>
        !["jsonrpc", "id", "method", "params"].includes(key) &&
        ["jsonrpc", "id", "method", "params"].includes(loose(key)),
    );
    if (strays.length > 0 || value["method"] !== "tools/call") {
      return wrong("a tool call under a disguise");
    }
    const id = Object.hasOwn(value, "id") ? value["id"] : undefined;
    if (typeof id !== "string" && typeof id !== "number") {
      return wrong("a tool call nobody can answer");
    }
    const params = value["params"];
    if (!isObject(params)) {
      return wrong("a tool call without parameters");
    }
    if (
      Object.keys(params).some(
        (key) => !["name", "arguments"].includes(key) && ["name", "arguments"].includes(loose(key)),
      )
    ) {
      return wrong("a tool call with parameters under a disguise");
    }
    const name = Object.hasOwn(params, "name") ? params["name"] : undefined;
    const args = Object.hasOwn(params, "arguments") ? params["arguments"] : undefined;
    if (
      typeof name !== "string" ||
      name.length === 0 ||
      name.length > MAX_TOOL_NAME_LENGTH ||
      !(args === undefined || args === null || isObject(args))
    ) {
      return wrong("a tool call that is not shaped like one");
    }

    const decision = evaluate(holder.current(), {
      tool: name,
      arguments: args as JsonValue | undefined,
    });
    const byHand = mayPass(policyIndex, name, args);
    const print = fingerprint({ upstream: UPSTREAM, tool: name, arguments: args });
    if (decision.action === "allow" && byHand === "rule") {
      if (!use(decisions, (entry) => entry.fingerprint === print && entry.decision === "allow")) {
        return wrong("an allowed call whose decision is not on record");
      }
      allowed += 1;
      return value;
    }
    if (decision.action === "require_approval" && byHand === "human") {
      if (!reviewerApproves(name, args) || !use(grants, (entry) => entry === print)) {
        return wrong("a call that requires approval and that nobody approved");
      }
      if (
        !use(
          decisions,
          (entry) => entry.fingerprint === print && entry.decision === "approval_granted",
        )
      ) {
        return wrong("an approved call whose grant is not on record");
      }
      approved[name] = (approved[name] ?? 0) + 1;
      return value;
    }
    return wrong("a call the policy does not allow");
  };

  let ended: (exit: UpstreamExit) => void = () => undefined;
  const upstream: ProxyUpstream = {
    exited: new Promise((resolve) => {
      ended = resolve;
    }),
    sendRaw: (line) => {
      activity += 1;
      const value = received(line);
      const id = isObject(value) && Object.hasOwn(value, "id") ? value["id"] : undefined;
      if (
        session.answers &&
        isObject(value) &&
        typeof value["method"] === "string" &&
        (typeof id === "string" || typeof id === "number")
      ) {
        const answer = { jsonrpc: "2.0", id, result: { content: [] } };
        queueMicrotask(() => {
          void proxy.onUpstreamFrame({
            type: "message",
            raw: encoder.encode(JSON.stringify(answer)),
            value: answer,
          });
        });
      }
      return Promise.resolve();
    },
    stop() {
      ended({
        code: 0,
        signal: null,
        stopRequested: true,
        escalation: "none",
        producedOutput: true,
        failure: undefined,
        abandoned: false,
      });
      return this.exited;
    },
  };

  /**
   * Resolves once the gateway has nothing left to do with what it was given.
   * Nothing in it waits for anything but the next turn of the event loop,
   * a human or the next bytes: it is done once the reviewer is and two turns
   * in a row went by without it doing anything.
   */
  const idle = async (): Promise<void> => {
    const deadline = Date.now() + IDLE_TIMEOUT_MS;
    for (;;) {
      const before = activity;
      await turn();
      await turn();
      if (reviewing === 0 && activity === before) {
        return;
      }
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the gateway to have nothing left to do");
      }
    }
  };

  const done = proxy.run(upstream);
  for (const step of session.steps) {
    // What the reviewer left for later is decided once something else has happened.
    const due = later.splice(0);
    if (step.kind === "policy") {
      const next = POLICIES[step.index];
      if (next === undefined) {
        throw new Error("no such policy");
      }
      holder.reload(() => next);
      policyIndex = step.index;
    } else {
      input.write(step.bytes);
    }
    due.forEach(decide);
    await idle();
  }
  // Approvals still left for later are never decided: the calls that wait for them end with the session.
  input.end();
  await done;
  await auditor.settled();
  return { violations, allowed, approved, relayed, seen };
}

/**
 * JSON text for a string: plain (0), every character as an escape (1), only
 * the first one (2), or every slash with a backslash before it (3).
 */
function spelled(text: string, spelling: number): string {
  const plain = JSON.stringify(text);
  if (spelling === 0 || text.length === 0) {
    return plain;
  }
  const escape = (unit: number): string => `\\u${unit.toString(16).padStart(4, "0")}`;
  if (spelling === 1) {
    return `"${Array.from({ length: text.length }, (_, index) => escape(text.charCodeAt(index))).join("")}"`;
  }
  if (spelling === 2) {
    return `"${escape(text.charCodeAt(0))}${plain.slice(2)}`;
  }
  return plain.replaceAll("/", "\\/");
}

const spelling = fc.constantFrom(0, 0, 0, 0, 1, 2, 3);
const gap = fc.constantFrom("", "", "", " ", "\t", "\r");

function text(...values: string[]): fc.Arbitrary<string> {
  return fc.tuple(fc.constantFrom(...values), spelling).map(([value, how]) => spelled(value, how));
}

type Member = [key: string, value: string];

function objectText(members: fc.Arbitrary<Member[]>): fc.Arbitrary<string> {
  return fc
    .tuple(members, gap)
    .map(
      ([entries, space]) =>
        `{${space}${entries.map(([key, value]) => `${key}${space}:${space}${value}`).join(`,${space}`)}${space}}`,
    );
}

const sqlValue = text(
  "select 1",
  "SELECT * FROM t",
  "  Select name from users",
  "select 1; drop table t",
  "SELECT 1; DROP TABLE t",
  "drop table t",
  "update t set a = 1",
  "selectx",
  "",
);
const pathValue = text(
  "/srv/ok/a.txt",
  "/srv/ok/b.txt",
  "/srv/ok/later/c.txt",
  "/srv/ok/../../etc/passwd",
  "/srv/no/c.txt",
  "/etc/passwd",
  "",
);
const envValue = text("staging", "prod", "Staging", "staging ");
const oddValue = fc.constantFrom(
  "null",
  "true",
  "7",
  "1e999",
  "-0",
  "9007199254740993",
  "[]",
  "{}",
  `["select 1"]`,
  `{"sql":"drop table t"}`,
  `"/srv/ok/a.txt"`,
  `"staging"`,
);

const argumentMember: fc.Arbitrary<Member> = fc.oneof(
  { weight: 4, arbitrary: fc.tuple(text("sql"), sqlValue) },
  { weight: 4, arbitrary: fc.tuple(text("path"), pathValue) },
  { weight: 3, arbitrary: fc.tuple(text("env"), envValue) },
  { weight: 1, arbitrary: fc.tuple(text("text", "token"), text("hello", "s3cret")) },
  {
    weight: 2,
    arbitrary: fc.tuple(
      text("sql", "path", "env", "__proto__", "constructor", "SQL", "Path"),
      oddValue,
    ),
  },
);

/** The arguments a well-meaning client would send to one of the tools. */
const plainArguments = fc.oneof(
  fc.tuple(text("sql"), sqlValue).map((member) => [member]),
  fc.tuple(text("path"), pathValue).map((member) => [member]),
  fc.tuple(text("env"), envValue).map((member) => [member]),
  fc.constant<Member[]>([]),
);
const argumentsValue = fc.oneof(
  { weight: 6, arbitrary: objectText(plainArguments) },
  // Keys may repeat: the last one is the one that counts, to most readers.
  { weight: 3, arbitrary: objectText(fc.array(argumentMember, { maxLength: 4 })) },
  { weight: 1, arbitrary: fc.constantFrom("null", "[]", `"select 1"`, "7") },
);

const toolName = fc.oneof(
  { weight: 8, arbitrary: text("query", "echo", "write_file", "deploy", "shell") },
  {
    weight: 2,
    arbitrary: text(
      "other",
      "Echo",
      "echo ",
      "ｅｃｈｏ",
      "QUERY",
      "",
      "x".repeat(MAX_TOOL_NAME_LENGTH + 1),
    ),
  },
  { weight: 1, arbitrary: fc.constantFrom("null", "7", `["echo"]`, `{"name":"echo"}`) },
);

const idValue = fc.constantFrom(
  "1",
  "2",
  "3",
  "4",
  "5",
  "6",
  `"a"`,
  `"1"`,
  "1.5",
  "-1",
  `"${"i".repeat(MAX_REQUEST_ID_LENGTH + 1)}"`,
);
const oddIdValue = fc.constantFrom("null", "[1]", "{}", "true");

const metaMember: fc.Arbitrary<Member> = fc.constantFrom<Member>(
  [`"_meta"`, `{"progressToken":"p1"}`],
  [`"_meta"`, `{"progressToken":7}`],
  [`"_meta"`, `{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`],
  [`"_meta"`, `{"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}`],
);

/** The parameters of a tool call, as a client that means it would write them. */
const plainParams = objectText(
  fc
    .tuple(
      toolName,
      fc.option(argumentsValue, { nil: undefined }),
      fc.option(metaMember, { nil: undefined }),
    )
    .map(([name, args, meta]) => [
      [`"name"`, name] as Member,
      ...(args === undefined ? [] : [[`"arguments"`, args] as Member]),
      ...(meta === undefined ? [] : [meta]),
    ]),
);

const paramsMember: fc.Arbitrary<Member> = fc.oneof(
  { weight: 4, arbitrary: fc.tuple(text("name"), toolName) },
  { weight: 4, arbitrary: fc.tuple(text("arguments"), argumentsValue) },
  {
    weight: 2,
    arbitrary: fc.tuple(text("Name", "NAME", "na\u200bme", "ｎａｍｅ", " name"), toolName),
  },
  {
    weight: 2,
    arbitrary: fc.tuple(text("Arguments", "ARGUMENTS", "arguments\u00a0", "args"), argumentsValue),
  },
  { weight: 1, arbitrary: metaMember },
  { weight: 1, arbitrary: fc.tuple(fc.constant(`"requestId"`), idValue) },
);

const paramsValue = fc.oneof(
  { weight: 6, arbitrary: plainParams },
  { weight: 4, arbitrary: objectText(fc.array(paramsMember, { maxLength: 5 })) },
  { weight: 1, arbitrary: fc.constantFrom("null", "[]", `"echo"`, `[{"name":"echo"}]`) },
);

const exactMethod = text("tools/call");
const disguisedMethod = text(
  "Tools/Call",
  "TOOLS/CALL",
  "tools/call ",
  " tools/call",
  "tools/call\u200b",
  "tools\u00ad/call",
  "ｔｏｏｌｓ／ｃａｌｌ",
  "tools/\u2063call",
  "tools/call\n",
);
const otherMethod = text(
  "tools/list",
  "initialize",
  "notifications/initialized",
  "notifications/cancelled",
  "notifications/progress",
  "resources/read",
  "ping",
  "tools/calls",
  "",
);
const anyMethod = fc.oneof(
  { weight: 5, arbitrary: exactMethod },
  { weight: 3, arbitrary: disguisedMethod },
  { weight: 3, arbitrary: otherMethod },
  { weight: 1, arbitrary: fc.constantFrom("null", "7", `["tools/call"]`, `{"name":"tools/call"}`) },
);

const jsonrpcMember = fc.constant<Member>([`"jsonrpc"`, `"2.0"`]);
const idMember = fc.tuple(text("id"), idValue);
const methodKey = text("method");
const paramsKey = text("params");

/** Members that have no business in a message, or that say twice what was said once. */
const strayMember: fc.Arbitrary<Member> = fc.oneof(
  { weight: 4, arbitrary: fc.tuple(methodKey, anyMethod) },
  {
    weight: 4,
    arbitrary: fc.tuple(
      text("Method", "METHOD", "ｍｅｔｈｏｄ", "method ", "\u200bmethod", "me\u00adthod"),
      anyMethod,
    ),
  },
  { weight: 3, arbitrary: fc.tuple(paramsKey, paramsValue) },
  { weight: 2, arbitrary: fc.tuple(text("Params", "PARAMS", "params\u00a0"), paramsValue) },
  {
    weight: 2,
    arbitrary: fc.tuple(text("id", "ID", "Id", "id\u200b"), fc.oneof(idValue, oddIdValue)),
  },
  {
    weight: 1,
    arbitrary: fc.tuple(text("jsonrpc", "JSONRPC"), fc.constantFrom(`"2.0"`, `"1.0"`, "2")),
  },
  {
    weight: 1,
    arbitrary: fc.constantFrom<Member>(
      [`"result"`, `{"content":[]}`],
      [`"error"`, `{"code":-1,"message":"x"}`],
    ),
  },
  { weight: 1, arbitrary: fc.tuple(text("extra", "__proto__"), paramsValue) },
);

/** Puts `extras` among `members`, each at the place its number says. */
function among(members: readonly Member[], extras: readonly [Member, number][]): Member[] {
  const all = [...members];
  for (const [member, place] of extras) {
    all.splice(place % (all.length + 1), 0, member);
  }
  return all;
}

const strays = (max: number): fc.Arbitrary<[Member, number][]> =>
  fc.array(fc.tuple(strayMember, fc.nat()), { minLength: 1, maxLength: max });

/** A `tools/call` request as a client that means it would write it. */
const callMembers = fc
  .tuple(
    jsonrpcMember,
    idMember,
    fc.tuple(methodKey, exactMethod),
    fc.tuple(paramsKey, paramsValue),
  )
  .map((members): Member[] => members);

const messageText: fc.Arbitrary<string> = fc.oneof(
  { weight: 8, arbitrary: objectText(callMembers) },
  // The same call with something else written into it.
  {
    weight: 6,
    arbitrary: objectText(
      fc.tuple(callMembers, strays(2)).map(([members, extras]) => among(members, extras)),
    ),
  },
  // A call with no id: nobody could answer it.
  {
    weight: 2,
    arbitrary: objectText(
      fc
        .tuple(
          jsonrpcMember,
          fc.tuple(methodKey, fc.oneof(exactMethod, disguisedMethod)),
          fc.tuple(paramsKey, paramsValue),
        )
        .map((members): Member[] => members),
    ),
  },
  // A notification or a response with something else written into it.
  {
    weight: 2,
    arbitrary: objectText(
      fc
        .tuple(
          jsonrpcMember,
          fc.oneof(
            fc.tuple(methodKey, otherMethod),
            fc.tuple(fc.constant(`"result"`), fc.constant("{}")),
          ),
          strays(2),
        )
        .map(([version, what, extras]) => among([version, what], extras)),
    ),
  },
  // Any method, with an id or without.
  {
    weight: 4,
    arbitrary: objectText(
      fc
        .tuple(
          jsonrpcMember,
          fc.option(idMember, { nil: undefined }),
          fc.tuple(methodKey, anyMethod),
          fc.option(fc.tuple(paramsKey, paramsValue), { nil: undefined }),
        )
        .map(([version, id, method, params]): Member[] => [
          version,
          ...(id === undefined ? [] : [id]),
          method,
          ...(params === undefined ? [] : [params]),
        ]),
    ),
  },
  // Whatever members, in whatever order.
  { weight: 3, arbitrary: objectText(fc.array(strayMember, { maxLength: 6 })) },
  // A response, which may carry a call inside it.
  {
    weight: 1,
    arbitrary: objectText(
      fc
        .tuple(jsonrpcMember, idMember, fc.tuple(fc.constant(`"result"`), paramsValue))
        .map((members): Member[] => members),
    ),
  },
);

/** A call written the plain way, of the kinds that end in each of the ways a call can end. */
const plainCall = fc
  .tuple(
    fc.integer({ min: 1, max: 40 }),
    fc.constantFrom<[tool: string, args: string]>(
      ["echo", `{"text":"hello"}`],
      ["query", `{"sql":"select 1"}`],
      ["query", `{"sql":"SELECT name FROM users"}`],
      ["query", `{"sql":"drop table t"}`],
      ["write_file", `{"path":"/srv/ok/a.txt"}`],
      ["write_file", `{"path":"/srv/ok/later/c.txt"}`],
      ["write_file", `{"path":"/srv/no/c.txt"}`],
      ["deploy", `{"env":"staging"}`],
      ["deploy", `{"env":"prod"}`],
      ["shell", `{"command":"id"}`],
    ),
    gap,
  )
  .map(
    ([id, [tool, args], space]) =>
      `{"jsonrpc":"2.0",${space}"id":${String(id)},${space}"method":"tools/call",${space}"params":{"name":"${tool}","arguments":${args}}}`,
  );

const lineText: fc.Arbitrary<string> = fc.oneof(
  { weight: 8, arbitrary: plainCall },
  { weight: 12, arbitrary: messageText },
  // A batch.
  {
    weight: 1,
    arbitrary: fc.array(messageText, { maxLength: 3 }).map((messages) => `[${messages.join(",")}]`),
  },
  // A call too long to be read, and one just short of that.
  {
    weight: 1,
    arbitrary: fc
      .constantFrom(MAX_MESSAGE_BYTES - 120, MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES + 200)
      .map(
        (length) =>
          `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"text":"${"x".repeat(length)}"}}}`,
      ),
  },
  { weight: 1, arbitrary: fc.jsonValue().map((value) => JSON.stringify(value)) },
  { weight: 1, arbitrary: fc.string({ unit: "binary", maxLength: 40 }) },
);

/** The bytes of a line with one thing done to them at one place. */
const damagedLine = fc
  .tuple(
    lineText,
    fc.nat(),
    fc.constantFrom("cut", "drop", "put", "swap", "twice"),
    fc.constantFrom(0x22, 0x5c, 0x7b, 0x7d, 0x2c, 0x3a, 0x0a, 0x0d, 0x00, 0x20, 0x80, 0xc3, 0xff),
  )
  .map(([line, place, what, byte]) => {
    const bytes = encoder.encode(line);
    const at = place % (bytes.length + 1);
    switch (what) {
      case "cut":
        return bytes.subarray(0, at);
      case "drop":
        return Uint8Array.of(...bytes.subarray(0, at), ...bytes.subarray(at + 1));
      case "put":
        return Uint8Array.of(...bytes.subarray(0, at), byte, ...bytes.subarray(at));
      case "swap":
        return Uint8Array.of(...bytes.subarray(0, at), byte, ...bytes.subarray(at + 1));
      case "twice":
        return Uint8Array.of(...bytes, ...bytes.subarray(at));
    }
  });

const lineBytes: fc.Arbitrary<Uint8Array> = fc.oneof(
  { weight: 12, arbitrary: lineText.map((line) => encoder.encode(line)) },
  { weight: 3, arbitrary: damagedLine },
  { weight: 1, arbitrary: fc.uint8Array({ maxLength: 48 }) },
);

const terminator = fc.constantFrom("\n", "\n", "\n", "\n", "\n", "\r\n", " \n", "\n\n", "\r", "");

/** Something that happens between two pieces of what the client writes. */
type Interlude =
  | { readonly kind: "policy"; readonly index: number }
  /** The client writes one of its lines again, on a line of its own. */
  | { readonly kind: "again"; readonly line: number };

const interlude: fc.Arbitrary<Interlude> = fc.oneof(
  {
    weight: 1,
    arbitrary: fc.record({ kind: fc.constant("policy" as const), index: fc.constantFrom(0, 1) }),
  },
  { weight: 3, arbitrary: fc.record({ kind: fc.constant("again" as const), line: fc.nat() }) },
);

const session: fc.Arbitrary<Session> = fc
  .record({
    lines: fc.array(fc.tuple(lineBytes, terminator), { maxLength: 20, size: "max" }),
    cuts: fc.array(fc.nat(), { maxLength: 6 }),
    // Most of them after everything else: a call made again is then a call of its own.
    interludes: fc.array(fc.tuple(interlude, fc.option(fc.nat(), { nil: undefined })), {
      maxLength: 6,
      size: "max",
    }),
    answers: fc.boolean(),
    auditFailsEvery: fc.constantFrom(0, 0, 0, 0, 5, 11),
  })
  .map(({ lines, cuts, interludes, answers, auditFailsEvery }): Session => {
    const stream = Buffer.concat(
      lines.map(([bytes, end]) => Buffer.concat([bytes, encoder.encode(end)])),
    );
    const places = [...new Set(cuts.map((cut) => cut % (stream.length + 1)))].sort((a, b) => a - b);
    const steps: Step[] = [];
    let start = 0;
    for (const place of [...places, stream.length]) {
      if (place > start) {
        steps.push({ kind: "bytes", bytes: stream.subarray(start, place) });
      }
      start = place;
    }
    for (const [what, place] of interludes) {
      let step: Step;
      if (what.kind === "policy") {
        step = what;
      } else {
        const line = lines[what.line % Math.max(lines.length, 1)];
        if (line === undefined) {
          continue;
        }
        step = { kind: "bytes", bytes: Buffer.concat([line[0], encoder.encode("\n")]) };
      }
      steps.splice(place === undefined ? steps.length : place % (steps.length + 1), 0, step);
    }
    return { steps, answers, auditFailsEvery };
  });

describe("gateway properties", () => {
  it(
    "the generated sessions reach every way a call can end",
    async () => {
      const seen = new Set<string>();
      const approved: Record<string, number> = {};
      let allowed = 0;
      let relayed = 0;
      for (const sample of await fc.sample(session, { numRuns: SAMPLE_RUNS, seed: 22 })) {
        const report = await play(sample);
        expect(report.violations).toEqual([]);
        allowed += report.allowed;
        relayed += report.relayed;
        for (const what of report.seen) {
          seen.add(what);
        }
        for (const [tool, count] of Object.entries(report.approved)) {
          approved[tool] = (approved[tool] ?? 0) + count;
        }
      }
      // Calls do get through, by a rule, by an approval that was waited for and by one used on a retry.
      expect(allowed).toBeGreaterThan(SAMPLE_RUNS / 4);
      expect(approved["write_file"]).toBeGreaterThan(0);
      expect(approved["deploy"]).toBeGreaterThan(0);
      expect(relayed).toBeGreaterThan(SAMPLE_RUNS / 10);
      expect([...seen].sort()).toEqual(
        expect.arrayContaining([
          "approval_settled:denied",
          "approval_settled:granted",
          "approval_settled:pending",
          "approval_settled:policy_denied",
          "approval_settled:withdrawn",
          "call_decided:allow:-",
          "call_decided:deny:audit_unavailable",
          "call_decided:deny:default",
          "call_decided:deny:rule",
          "call_decided:require_approval:-",
          "dropped:lookalike_key",
          "dropped:oversized",
          "dropped:repeated_key",
          "dropped:tools_call_lookalike",
          "dropped:tools_call_notification",
          "dropped:unterminated",
          "refused:batch",
          "refused:duplicate_id",
          "refused:id_too_long",
          "refused:invalid_json",
          "refused:invalid_message",
          "refused:invalid_utf8",
          "refused:lookalike_key",
          "refused:malformed_tools_call",
          "refused:repeated_key",
          "refused:too_many_pending",
          "refused:tools_call_lookalike",
        ]),
      );
    },
    TIMEOUT_MS,
  );

  it(
    "PROP-22 whatever bytes the client writes, the upstream receives no tool call the policy does not allow",
    async () => {
      await fc.assert(
        fc.property(session, async (sample) => {
          expect((await play(sample)).violations).toEqual([]);
        }),
        { numRuns: RUNS },
      );
    },
    TIMEOUT_MS,
  );

  describe("the check notices a gateway that does the wrong thing", () => {
    const broken: [what: string, faults: Faults, says: RegExp][] = [
      [
        "forwards every call",
        { enforce: forwardEverything },
        /a tool call|a call the policy does not allow|not on record/,
      ],
      ["keeps no record of what it decided", { audit: unaudited }, /not on record/],
      [
        "takes every call that requires approval for approved",
        {
          approvals: {
            ask: () =>
              Promise.resolve({
                outcome: "granted",
                approvalId: "00000000-0000-4000-8000-0000000000aa",
              }),
          },
        },
        /nobody approved/,
      ],
    ];

    it.each(broken)(
      "one that %s",
      async (_what, faults, says) => {
        const violations: string[] = [];
        for (const sample of await fc.sample(session, { numRuns: MUTANT_RUNS, seed: 22 })) {
          violations.push(...(await play(sample, faults)).violations);
        }
        expect(violations.filter((violation) => says.test(violation)).length).toBeGreaterThan(0);
      },
      TIMEOUT_MS,
    );
  });
});
