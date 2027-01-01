/**
 * The benchmarks: what each one sets up, runs and reports.
 *
 * Everything measured here is the build in `dist/`, the code the `chaperone`
 * executable runs. The measurements that are about the gateway as a whole
 * start it as a process of its own, as a client would, in front of a server
 * that answers at once; the ones that are about one function call it in this
 * process. Nothing here decides whether a number is good: a measurement says
 * what it found, and says "not met" when a target was missed.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import type * as CanonicalModule from "../../src/canonical/index.js";
import type * as PolicyModule from "../../src/policy/index.js";
import type * as RedactionModule from "../../src/redaction/index.js";
import type * as StoreModule from "../../src/store/index.js";
import type { AuditEventFields } from "../../src/store/index.js";
import type { FakeUpstreamScript } from "../fixtures/fake-upstream.ts";
import { fakeUpstreamCommand } from "../fixtures/fake-upstream.ts";
import type { TestSchema } from "../fixtures/postgres.ts";
import { createTestSchema } from "../fixtures/postgres.ts";
import type { Peer, PeerCommand } from "./lib/peer.ts";
import { startPeer } from "./lib/peer.ts";
import type { Measurement } from "./lib/report.ts";
import { duration, mebibytes, significant, summarize, trend, whole } from "./lib/stats.ts";

const DIST = new URL("../../dist/", import.meta.url);
const BIN = fileURLToPath(new URL("cli/bin.js", DIST));
/** The environment variable the configuration of a gateway with a database takes its URL from. */
const DATABASE_URL_ENV = "CHAPERONE_DATABASE_URL";

/** How much work each measurement does. */
export interface Sizes {
  /** Evaluations of a policy whose rules are cheap to test. */
  readonly evaluations: number;
  /** Evaluations of a policy of 100 rules that each normalize and search a long string. */
  readonly textEvaluations: number;
  /** Evaluations of a policy of 500 such rules. */
  readonly worstTextEvaluations: number;
  /** Round trips measured on each side of a comparison, after the warm-up. */
  readonly roundTrips: number;
  /** Round trips with a database on each side of a comparison. */
  readonly databaseRoundTrips: number;
  /** Round trips made and thrown away before anything is measured. */
  readonly warmUp: number;
  /** Calls sent to find how many a gateway takes per second. */
  readonly throughputCalls: number;
  /** The same, with a database. */
  readonly databaseThroughputCalls: number;
  /** Calls through one gateway while its memory is watched. */
  readonly memoryCalls: number;
  /** The same, with a database. */
  readonly databaseMemoryCalls: number;
  /** How many times the gateway is started to time its start. */
  readonly starts: number;
  /** Events in the audit trail that is verified. */
  readonly trailEvents: number;
  /** Repetitions of each measurement on a large value. */
  readonly repetitions: number;
}

/** The sizes the targets are about. */
export const FULL_SIZES: Sizes = {
  evaluations: 100_000,
  textEvaluations: 1_000,
  worstTextEvaluations: 200,
  roundTrips: 20_000,
  databaseRoundTrips: 5_000,
  warmUp: 1_000,
  throughputCalls: 20_000,
  databaseThroughputCalls: 5_000,
  memoryCalls: 100_000,
  databaseMemoryCalls: 20_000,
  starts: 20,
  trailEvents: 1_000_000,
  repetitions: 30,
};

/** Sizes that only prove that every benchmark runs. Their numbers mean nothing. */
export const SMOKE_SIZES: Sizes = {
  evaluations: 50,
  textEvaluations: 5,
  worstTextEvaluations: 2,
  roundTrips: 20,
  databaseRoundTrips: 10,
  warmUp: 5,
  throughputCalls: 40,
  databaseThroughputCalls: 20,
  memoryCalls: 100,
  databaseMemoryCalls: 20,
  starts: 2,
  trailEvents: 1_200,
  repetitions: 2,
};

export interface BenchmarkContext {
  readonly sizes: Sizes;
  /** An empty directory the benchmarks may write to. */
  readonly directory: string;
  /** A PostgreSQL database in which schemas may be created, or `undefined` when there is none. */
  readonly databaseUrl: string | undefined;
}

export interface Benchmark {
  /** The measurements it makes, as `PERF-01`, whatever number of rows each one reports. */
  readonly ids: readonly string[];
  /** The rows it reports, in order. */
  readonly rows: readonly string[];
  readonly title: string;
  readonly run: (context: BenchmarkContext) => Promise<Measurement[]>;
}

// --- Helpers -----------------------------------------------------------------

async function load<T>(path: string): Promise<T> {
  return (await import(new URL(path, DIST).href)) as T;
}

function notRun(id: string, scenario: string, target: string | null): Measurement {
  return {
    id,
    scenario,
    result: "no database was named for this run",
    target,
    verdict: "not_run",
  };
}

/** Whether a value is under its limit. A value that is exactly the limit is not. */
export function against(limit: number, value: number): "met" | "not_met" {
  return value < limit ? "met" : "not_met";
}

/** Calls `action` `count` times and gives how long each call took, in milliseconds. */
function timeEach(count: number, warmUp: number, action: () => void): number[] {
  for (let index = 0; index < warmUp; index += 1) {
    action();
  }
  const samples: number[] = [];
  for (let index = 0; index < count; index += 1) {
    const start = performance.now();
    action();
    samples.push(performance.now() - start);
  }
  return samples;
}

function spread(samples: readonly number[]): string {
  const summary = summarize(samples);
  return `median ${duration(summary.p50)}, p95 ${duration(summary.p95)}, p99 ${duration(summary.p99)}, slowest ${duration(summary.max)}, over ${whole(summary.count)} runs`;
}

function bytesOf(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value), "utf8");
}

// --- Policies and calls ------------------------------------------------------

const SQL_NORMALIZERS = ["strip_sql_comments", "collapse_whitespace", "trim", "lower"];

type RuleShape = "other_tools" | "fields" | "text";

/**
 * A policy of `count` rules, as the text of its file.
 *
 * - `other_tools`: every rule but the last is about another tool.
 * - `fields`: every rule is about the tool called and compares two short
 *   members of the arguments.
 * - `text`: every rule is about the tool called, normalizes the long string
 *   of the arguments as a policy for SQL would, and searches it for a pattern.
 *
 * With `allowLast` the last rule allows the call, after every other rule was
 * tested and did not match; without it no rule matches.
 */
export function policyText(shape: RuleShape, count: number, allowLast: boolean): string {
  const rules: unknown[] = [];
  const others = allowLast ? count - 1 : count;
  for (let index = 0; index < others; index += 1) {
    const id = `rule-${String(index)}`;
    if (shape === "other_tools") {
      rules.push({ id, tool: `tool-${String(index)}`, action: "allow" });
    } else if (shape === "fields") {
      rules.push({
        id,
        tool: "query",
        when: {
          all: [
            { arg: "options.mode", equals: `mode-${String(index)}` },
            { arg: "options.limit", lte: 100 },
          ],
        },
        action: "deny",
      });
    } else {
      rules.push({
        id,
        tool: "query",
        when: {
          arg: "sql",
          normalize: SQL_NORMALIZERS,
          matches: `^(drop|truncate)\\s+table\\s+t${String(index)}\\b`,
        },
        action: "deny",
      });
    }
  }
  if (allowLast) {
    rules.push({
      id: "read-only-sql",
      tool: "query",
      when: { arg: "sql", normalize: SQL_NORMALIZERS, matches: "^select\\s" },
      action: "allow",
    });
  }
  // JSON is YAML.
  return JSON.stringify({ version: 1, default: "deny", rules });
}

/** The arguments of a query whose statement is `length` characters long. */
export function queryArguments(length: number): {
  sql: string;
  options: { mode: string; limit: number };
} {
  const head = "SELECT id, name FROM customers WHERE ";
  const piece = "id = 12345 OR ";
  const sql = (head + piece.repeat(Math.ceil(length / piece.length))).slice(0, length);
  return { sql, options: { mode: "read", limit: 10 } };
}

/** The policy the gateway is given when whole calls are measured. */
const GATEWAY_POLICY = JSON.stringify({
  version: 1,
  default: "deny",
  rules: [
    {
      id: "read-only-sql",
      tool: "query",
      when: {
        all: [
          { arg: "sql", normalize: SQL_NORMALIZERS, matches: "^select\\s" },
          { arg: "sql", normalize: ["strip_sql_comments"], not_contains: ";" },
        ],
      },
      action: "allow",
    },
    { id: "no-other-sql", tool: "query", action: "deny" },
  ],
});

const CALL = { name: "query", arguments: { sql: "SELECT id, name FROM customers WHERE id = 42" } };

/** A server that answers at once. */
const SERVER: FakeUpstreamScript = {
  rules: [
    {
      method: "initialize",
      do: [
        {
          type: "result",
          result: {
            protocolVersion: "2025-11-25",
            capabilities: { tools: {} },
            serverInfo: { name: "bench", version: "1.0.0" },
          },
        },
      ],
    },
    { method: "ping", do: [{ type: "result", result: {} }] },
    {
      method: "tools/call",
      do: [{ type: "result", result: { content: [{ type: "text", text: "ok" }] } }],
    },
  ],
};

// --- Processes ---------------------------------------------------------------

function ownEnvironment(): Record<string, string | undefined> {
  return Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith("CHAPERONE_")),
  );
}

/** The server alone, as a client that does without the gateway would start it. */
function serverCommand(): PeerCommand {
  const fake = fakeUpstreamCommand(SERVER);
  return { command: fake.command, args: fake.args, env: { ...ownEnvironment(), ...fake.env } };
}

interface Installation {
  readonly configFile: string;
  readonly env: Record<string, string | undefined>;
  readonly directory: string;
}

/** Writes the configuration and the policy of a gateway in front of the server. */
function install(directory: string, databaseUrl: string | undefined): Installation {
  mkdirSync(directory, { recursive: true });
  const fake = fakeUpstreamCommand(SERVER);
  const configFile = join(directory, "chaperone.config.yaml");
  writeFileSync(
    configFile,
    JSON.stringify({
      version: 1,
      upstream: {
        name: "bench",
        command: fake.command,
        args: fake.args,
        env: fake.env,
        shutdown_grace_ms: 500,
      },
      policy: { path: "policy.yaml" },
      actor: { id: "bench" },
      store:
        databaseUrl === undefined
          ? { driver: "memory" }
          : { driver: "postgres", url: `\${${DATABASE_URL_ENV}}` },
    }),
  );
  writeFileSync(join(directory, "policy.yaml"), GATEWAY_POLICY);
  return {
    configFile,
    directory,
    env: {
      ...ownEnvironment(),
      ...(databaseUrl === undefined ? {} : { [DATABASE_URL_ENV]: databaseUrl }),
    },
  };
}

function gatewayCommand(
  installation: Installation,
  nodeOptions: readonly string[] = [],
): PeerCommand {
  return {
    command: process.execPath,
    args: [...nodeOptions, BIN, "run", "--config", installation.configFile],
    env: installation.env,
    cwd: installation.directory,
  };
}

/** Runs one command of the compiled command line to its end. */
function command(
  installation: Installation,
  args: readonly string[],
): { code: number | null; ms: number; output: string } {
  const start = performance.now();
  const result = spawnSync(process.execPath, [BIN, ...args, "--config", installation.configFile], {
    env: installation.env,
    cwd: installation.directory,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    code: result.status,
    ms: performance.now() - start,
    output: `${result.stdout}${result.stderr}`,
  };
}

/** A schema of its own, with the tables the gateway needs. */
async function migratedSchema(
  databaseUrl: string,
  directory: string,
): Promise<{ schema: TestSchema; installation: Installation }> {
  const schema = await createTestSchema(databaseUrl);
  const installation = install(directory, schema.url);
  const migrated = command(installation, ["db", "migrate"]);
  if (migrated.code !== 0) {
    await schema.drop();
    throw new Error(`the schema could not be prepared: ${migrated.output}`);
  }
  return { schema, installation };
}

let nextId = 1;
function newId(): number {
  nextId += 1;
  return nextId;
}

async function handshake(peer: Peer): Promise<void> {
  await peer.request(newId(), "initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "bench", version: "1.0.0" },
  });
  peer.notify("notifications/initialized");
}

/** Whether a response is a tool result that is not an error: the call went through. */
function wentThrough(response: unknown): boolean {
  if (typeof response !== "object" || response === null || !("result" in response)) {
    return false;
  }
  const { result } = response;
  return (
    typeof result === "object" &&
    result !== null &&
    !("isError" in result && result.isError === true)
  );
}

async function expectThrough(peer: Peer, method: string, params: unknown): Promise<void> {
  const response = await peer.request(newId(), method, params);
  if (!wentThrough(response)) {
    throw new Error(`the ${method} request was not answered with a result`);
  }
}

/** One request after the other, each timed from its writing to its answer. */
async function roundTrips(
  peer: Peer,
  method: string,
  params: unknown,
  count: number,
): Promise<number[]> {
  const samples: number[] = [];
  for (let index = 0; index < count; index += 1) {
    const start = performance.now();
    await peer.request(newId(), method, params);
    samples.push(performance.now() - start);
  }
  return samples;
}

/** `count` requests with at most `window` of them unanswered at a time. Gives the time it took. */
async function pipeline(
  peer: Peer,
  method: string,
  params: unknown,
  count: number,
  window: number,
): Promise<number> {
  let sent = 0;
  const start = performance.now();
  const worker = async (): Promise<void> => {
    while (sent < count) {
      sent += 1;
      await peer.request(newId(), method, params);
    }
  };
  await Promise.all(Array.from({ length: Math.min(window, count) }, worker));
  return performance.now() - start;
}

const ROUNDS = 10;

/**
 * Times the same request against the server alone and through the gateway,
 * in alternating rounds, so that whatever else the machine is doing falls on
 * both sides alike.
 */
async function compare(
  direct: Peer,
  gateway: Peer,
  method: string,
  params: unknown,
  count: number,
  warmUp: number,
): Promise<{ direct: number[]; gateway: number[] }> {
  await expectThrough(direct, method, params);
  await expectThrough(gateway, method, params);
  await roundTrips(direct, method, params, warmUp);
  await roundTrips(gateway, method, params, warmUp);
  const perRound = Math.max(Math.ceil(count / ROUNDS), 1);
  const samples = { direct: [] as number[], gateway: [] as number[] };
  for (let round = 0; round < ROUNDS && samples.direct.length < count; round += 1) {
    samples.direct.push(...(await roundTrips(direct, method, params, perRound)));
    samples.gateway.push(...(await roundTrips(gateway, method, params, perRound)));
  }
  return samples;
}

/**
 * What the gateway adds to a round trip: the 95th percentile through it
 * minus the 95th percentile against the server alone, judged against a limit
 * in milliseconds.
 */
export function overhead(
  id: string,
  scenario: string,
  limitMs: number,
  samples: { direct: number[]; gateway: number[] },
): Measurement {
  const direct = summarize(samples.direct);
  const gateway = summarize(samples.gateway);
  const atP95 = gateway.p95 - direct.p95;
  return {
    id,
    scenario: `${scenario}; ${whole(gateway.count)} round trips on each side, one at a time`,
    result: `${duration(atP95)} added at p95`,
    target: `p95 < ${String(limitMs)} ms added`,
    verdict: against(limitMs, atP95),
    detail: `${duration(gateway.p50 - direct.p50)} added at the median. Through the gateway: median ${duration(gateway.p50)}, p95 ${duration(gateway.p95)}, p99 ${duration(gateway.p99)}. Server alone: median ${duration(direct.p50)}, p95 ${duration(direct.p95)}, p99 ${duration(direct.p99)}`,
  };
}

async function withPeers<T>(
  commands: readonly PeerCommand[],
  action: (peers: Peer[]) => Promise<T>,
): Promise<T> {
  const peers: Peer[] = [];
  try {
    for (const one of commands) {
      const peer = await startPeer(one);
      peers.push(peer);
      await handshake(peer);
    }
    return await action(peers);
  } finally {
    await Promise.all(peers.map((peer) => peer.close()));
  }
}

function first<T>(items: readonly T[]): T {
  const [item] = items;
  if (item === undefined) {
    throw new Error("nothing was started");
  }
  return item;
}

/** Resident memory of a process, in bytes, as the operating system reports it. */
function residentBytes(pid: number): number {
  const text = execFileSync("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8" });
  const kibibytes = Number(text.trim());
  if (!Number.isFinite(kibibytes) || kibibytes <= 0) {
    throw new Error("the memory of the process could not be read");
  }
  return kibibytes * 1024;
}

// --- The measurements --------------------------------------------------------

const ARGUMENT_LENGTH = 10_000;

async function evaluation(context: BenchmarkContext): Promise<Measurement[]> {
  const { parsePolicy, evaluate } = await load<typeof PolicyModule>("policy/index.js");
  const call = { tool: "query", arguments: queryArguments(ARGUMENT_LENGTH) };
  const size = `${whole(bytesOf(call.arguments))} bytes of arguments`;
  const { sizes } = context;
  const cases: {
    id: string;
    shape: RuleShape;
    rules: number;
    allowLast: boolean;
    count: number;
    what: string;
    limit: number | null;
  }[] = [
    {
      id: "PERF-01a",
      shape: "other_tools",
      rules: 100,
      allowLast: true,
      count: sizes.evaluations,
      what: "100 rules, 99 of them about other tools, the last one allows the call",
      limit: 1,
    },
    {
      id: "PERF-01b",
      shape: "fields",
      rules: 100,
      allowLast: true,
      count: sizes.evaluations,
      what: "100 rules about the tool called, 99 comparing two short arguments, the last one allows the call",
      limit: 1,
    },
    {
      id: "PERF-01c",
      shape: "text",
      rules: 100,
      allowLast: true,
      count: sizes.textEvaluations,
      what: "100 rules about the tool called, each normalizing the long argument with four normalizers and searching it for a pattern, the last one allows the call",
      limit: 1,
    },
    {
      id: "PERF-02a",
      shape: "fields",
      rules: 500,
      allowLast: false,
      count: sizes.evaluations,
      what: "500 rules about the tool called, each comparing two short arguments, none matches",
      limit: null,
    },
    {
      id: "PERF-02b",
      shape: "text",
      rules: 500,
      allowLast: false,
      count: sizes.worstTextEvaluations,
      what: "500 rules about the tool called, each normalizing the long argument with four normalizers and searching it for a pattern, none matches",
      limit: null,
    },
  ];
  return cases.map((one) => {
    const policy = parsePolicy(
      Buffer.from(policyText(one.shape, one.rules, one.allowLast), "utf8"),
      "policy.yaml",
    );
    const expected = one.allowLast ? "allow" : "deny";
    if (evaluate(policy, call).action !== expected) {
      throw new Error(`${one.id}: the policy does not decide the call as the measurement assumes`);
    }
    const samples = timeEach(one.count, Math.min(one.count, 200), () => {
      evaluate(policy, call);
    });
    const summary = summarize(samples);
    return {
      id: one.id,
      scenario: `Policy evaluation: ${one.what}; ${size}`,
      result: `p95 ${duration(summary.p95)}`,
      target: one.limit === null ? null : `p95 < ${String(one.limit)} ms`,
      verdict: one.limit === null ? "recorded" : against(one.limit, summary.p95),
      detail: spread(samples),
    };
  });
}

async function relay(context: BenchmarkContext): Promise<Measurement[]> {
  const gateway = gatewayCommand(install(join(context.directory, "relay"), undefined));
  return withPeers([serverCommand(), gateway], async (peers) => {
    const samples = await compare(
      first(peers),
      first(peers.slice(1)),
      "ping",
      undefined,
      context.sizes.roundTrips,
      context.sizes.warmUp,
    );
    return [overhead("PERF-03", "A small request the gateway only relays (`ping`)", 2, samples)];
  });
}

async function allowedCallInMemory(context: BenchmarkContext): Promise<Measurement[]> {
  const gateway = gatewayCommand(install(join(context.directory, "call-memory"), undefined));
  return withPeers([serverCommand(), gateway], async (peers) => {
    const samples = await compare(
      first(peers),
      first(peers.slice(1)),
      "tools/call",
      CALL,
      context.sizes.roundTrips,
      context.sizes.warmUp,
    );
    return [
      overhead(
        "PERF-04",
        "A `tools/call` the policy allows, audit trail in memory (the `memory` store)",
        5,
        samples,
      ),
    ];
  });
}

const POSTGRES_CALL = "A `tools/call` the policy allows, audit trail in a local PostgreSQL";

async function allowedCallInPostgres(context: BenchmarkContext): Promise<Measurement[]> {
  if (context.databaseUrl === undefined) {
    return [notRun("PERF-05", POSTGRES_CALL, "p95 < 15 ms added")];
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "call-postgres"),
  );
  try {
    return await withPeers([serverCommand(), gatewayCommand(installation)], async (peers) => {
      const samples = await compare(
        first(peers),
        first(peers.slice(1)),
        "tools/call",
        CALL,
        context.sizes.databaseRoundTrips,
        Math.min(context.sizes.warmUp, context.sizes.databaseRoundTrips),
      );
      return [overhead("PERF-05", POSTGRES_CALL, 15, samples)];
    });
  } finally {
    await schema.drop();
  }
}

const WINDOW = 32;

function rate(count: number, ms: number): number {
  return count / (ms / 1000);
}

async function throughput(context: BenchmarkContext): Promise<Measurement[]> {
  const measurements: Measurement[] = [];
  const { sizes } = context;
  const what = (store: string, count: number): string =>
    `Allowed calls per second through one gateway, ${store}; ${whole(count)} calls, at most ${String(WINDOW)} unanswered at a time`;

  const alone = await withPeers([serverCommand()], async (peers) => {
    await pipeline(first(peers), "tools/call", CALL, sizes.warmUp, WINDOW);
    return pipeline(first(peers), "tools/call", CALL, sizes.throughputCalls, WINDOW);
  });
  const aloneRate = `The server alone takes ${whole(rate(sizes.throughputCalls, alone))} calls per second`;

  const inMemory = install(join(context.directory, "throughput-memory"), undefined);
  const memoryMs = await withPeers([gatewayCommand(inMemory)], async (peers) => {
    await pipeline(first(peers), "tools/call", CALL, sizes.warmUp, WINDOW);
    return pipeline(first(peers), "tools/call", CALL, sizes.throughputCalls, WINDOW);
  });
  measurements.push({
    id: "PERF-06a",
    scenario: what("audit trail in memory", sizes.throughputCalls),
    result: `${whole(rate(sizes.throughputCalls, memoryMs))} calls per second`,
    target: null,
    verdict: "recorded",
    detail: aloneRate,
  });

  const withDatabase = what("audit trail in a local PostgreSQL", sizes.databaseThroughputCalls);
  if (context.databaseUrl === undefined) {
    measurements.push(notRun("PERF-06b", withDatabase, null));
    return measurements;
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "throughput-postgres"),
  );
  try {
    const ms = await withPeers([gatewayCommand(installation)], async (peers) => {
      await pipeline(first(peers), "tools/call", CALL, Math.min(sizes.warmUp, 200), WINDOW);
      return pipeline(first(peers), "tools/call", CALL, sizes.databaseThroughputCalls, WINDOW);
    });
    measurements.push({
      id: "PERF-06b",
      scenario: withDatabase,
      result: `${whole(rate(sizes.databaseThroughputCalls, ms))} calls per second`,
      target: null,
      verdict: "recorded",
      detail: "Each call is two audit events, each written in a transaction of its own",
    });
  } finally {
    await schema.drop();
  }
  return measurements;
}

const GATEWAYS = 4;

async function sharedAudit(context: BenchmarkContext): Promise<Measurement[]> {
  const perGateway = Math.ceil(context.sizes.databaseThroughputCalls / GATEWAYS);
  const scenario = `Audit events per second with ${String(GATEWAYS)} gateways recording in one PostgreSQL; ${whole(perGateway)} allowed calls through each at the same time, at most ${String(WINDOW)} unanswered per gateway`;
  if (context.databaseUrl === undefined) {
    return [notRun("PERF-07", scenario, null)];
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "shared-audit"),
  );
  const count = async (): Promise<number> => {
    const result = await schema.admin.query<{ count: string }>(
      "SELECT count(*)::text AS count FROM audit_events",
    );
    return Number(result.rows[0]?.count);
  };
  try {
    const commands = Array.from({ length: GATEWAYS }, () => gatewayCommand(installation));
    return await withPeers(commands, async (peers) => {
      await Promise.all(peers.map((peer) => pipeline(peer, "tools/call", CALL, 20, WINDOW)));
      const before = await count();
      const start = performance.now();
      await Promise.all(
        peers.map((peer) => pipeline(peer, "tools/call", CALL, perGateway, WINDOW)),
      );
      const ms = performance.now() - start;
      // The event that closes a call is written after the call was answered.
      const expected = before + 2 * perGateway * GATEWAYS;
      for (let attempt = 0; attempt < 500 && (await count()) < expected; attempt += 1) {
        await new Promise<void>((resolve) => {
          setTimeout(resolve, 10);
        });
      }
      const events = (await count()) - before;
      return [
        {
          id: "PERF-07",
          scenario,
          result: `${whole(rate(events, ms))} events per second`,
          target: null,
          verdict: "recorded",
          detail: `${whole(events)} events in ${duration(ms)}, which is ${whole(rate(perGateway * GATEWAYS, ms))} calls per second over the ${String(GATEWAYS)} gateways`,
        },
      ];
    });
  } finally {
    await schema.drop();
  }
}

const MEMORY_LIMIT_BYTES = 120 * 1024 * 1024;
const MEMORY_SAMPLES = 10;
/** A limit on the heap under which the gateway still has room for what it keeps. */
const CAPPED_HEAP_MEBIBYTES = 48;

/**
 * What a series of memory readings comes to: the last one, the highest one
 * (the reading at rest included), and how much the second half rises from
 * one reading to the next. The first half is when the process is still
 * warming up. A rise of more than one percent of the last reading counts as
 * growth.
 */
export function memoryTrend(
  atRest: number,
  series: readonly number[],
): { last: number; peak: number; slope: number; steady: boolean } {
  const last = series.at(-1) ?? atRest;
  const slope = trend(series.slice(Math.floor(series.length / 2)));
  return { last, peak: Math.max(atRest, ...series), slope, steady: slope <= 0.01 * last };
}

/** The two rows about the memory of one gateway: at rest, and over a number of calls. */
export function memoryRows(
  ids: readonly [string, string],
  store: string,
  atRest: number,
  series: readonly number[],
  perSample: number,
): [Measurement, Measurement] {
  const { last, peak, slope, steady } = memoryTrend(atRest, series);
  return [
    {
      id: ids[0],
      scenario: `Resident memory of the gateway process at rest: started, handshake done, one call made; ${store}`,
      result: mebibytes(atRest),
      target: "< 120 MiB",
      verdict: against(MEMORY_LIMIT_BYTES, atRest),
    },
    {
      id: ids[1],
      scenario: `Resident memory of the same process after ${whole(perSample * series.length)} allowed calls, read every ${whole(perSample)} calls; ${store}`,
      result: `${mebibytes(last)} at the end, ${mebibytes(peak)} at the highest reading`,
      target: "< 120 MiB, and no growth from one reading to the next over the second half",
      verdict: peak < MEMORY_LIMIT_BYTES && steady ? "met" : "not_met",
      detail: `Readings, in MiB: ${series.map((bytes) => significant(bytes / (1024 * 1024))).join(", ")}. Trend over the second half: ${significant(slope / (1024 * 1024))} MiB per reading (counted as growth above 1% of the last reading)`,
    },
  ];
}

/** Watches the memory of a gateway before and over a number of allowed calls. */
async function watchMemory(
  peer: Peer,
  ids: readonly [string, string],
  store: string,
  wanted: number,
): Promise<Measurement[]> {
  await expectThrough(peer, "tools/call", CALL);
  const atRest = residentBytes(peer.pid);
  const perSample = Math.max(Math.ceil(wanted / MEMORY_SAMPLES), 1);
  const series: number[] = [];
  for (let sample = 0; sample < MEMORY_SAMPLES; sample += 1) {
    await pipeline(peer, "tools/call", CALL, perSample, WINDOW);
    series.push(residentBytes(peer.pid));
  }
  return memoryRows(ids, store, atRest, series, perSample);
}

async function memory(context: BenchmarkContext): Promise<Measurement[]> {
  const inMemory = gatewayCommand(install(join(context.directory, "memory"), undefined));
  const measurements = await withPeers([inMemory], (peers) =>
    watchMemory(
      first(peers),
      ["PERF-08a", "PERF-08b"],
      "audit trail in memory",
      context.sizes.memoryCalls,
    ),
  );
  // What Node.js holds on to is not what the gateway needs: the same calls with a small heap.
  const capped = gatewayCommand(install(join(context.directory, "memory-capped"), undefined), [
    `--max-old-space-size=${String(CAPPED_HEAP_MEBIBYTES)}`,
  ]);
  const [, underCap] = await withPeers([capped], (peers) =>
    watchMemory(
      first(peers),
      ["PERF-08c", "PERF-08c"],
      `audit trail in memory, Node.js started with \`--max-old-space-size=${String(CAPPED_HEAP_MEBIBYTES)}\``,
      context.sizes.memoryCalls,
    ),
  );
  if (underCap !== undefined) {
    measurements.push({
      ...underCap,
      scenario: underCap.scenario.replace("the same process", "a gateway process"),
      target: null,
      verdict: "recorded",
    });
  }
  const store = "audit trail in a local PostgreSQL";
  if (context.databaseUrl === undefined) {
    measurements.push(
      notRun("PERF-08d", `Resident memory of the gateway process at rest; ${store}`, "< 120 MiB"),
      notRun(
        "PERF-08e",
        `Resident memory of the same process after allowed calls; ${store}`,
        "< 120 MiB",
      ),
    );
    return measurements;
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "memory-postgres"),
  );
  try {
    measurements.push(
      ...(await withPeers([gatewayCommand(installation)], (peers) =>
        watchMemory(
          first(peers),
          ["PERF-08d", "PERF-08e"],
          store,
          context.sizes.databaseMemoryCalls,
        ),
      )),
    );
  } finally {
    await schema.drop();
  }
  return measurements;
}

async function timeStarts(installation: Installation, count: number): Promise<number[]> {
  const samples: number[] = [];
  for (let index = 0; index < count; index += 1) {
    const start = performance.now();
    const peer = await startPeer(gatewayCommand(installation), { keepStderr: true });
    try {
      await peer.stderrLine((line) => line.includes('"gateway started"'));
      samples.push(performance.now() - start);
    } finally {
      await peer.close();
    }
  }
  return samples;
}

async function startUp(context: BenchmarkContext): Promise<Measurement[]> {
  const scenario = (store: string): string =>
    `From starting the gateway process to its record that it is ready (configuration and policy loaded, store checked, server process started, not waited for), ${store}; ${whole(context.sizes.starts)} starts`;
  const row = (id: string, store: string, samples: number[]): Measurement => {
    const summary = summarize(samples);
    return {
      id,
      scenario: scenario(store),
      result: `p95 ${duration(summary.p95)}`,
      target: "< 1 s",
      verdict: against(1000, summary.p95),
      detail: `median ${duration(summary.p50)}, slowest ${duration(summary.max)}`,
    };
  };
  const measurements = [
    row(
      "PERF-09a",
      "audit trail in memory",
      await timeStarts(
        install(join(context.directory, "start-memory"), undefined),
        context.sizes.starts,
      ),
    ),
  ];
  if (context.databaseUrl === undefined) {
    measurements.push(notRun("PERF-09b", scenario("audit trail in a local PostgreSQL"), "< 1 s"));
    return measurements;
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "start-postgres"),
  );
  try {
    measurements.push(
      row(
        "PERF-09b",
        "audit trail in a local PostgreSQL",
        await timeStarts(installation, context.sizes.starts),
      ),
    );
  } finally {
    await schema.drop();
  }
  return measurements;
}

const TRAIL_COLUMNS = [
  ["id", "uuid"],
  ["ts", "timestamptz"],
  ["event_type", "text"],
  ["gateway_instance", "uuid"],
  ["actor", "text"],
  ["os_user", "text"],
  ["client_name", "text"],
  ["client_version", "text"],
  ["protocol_version", "text"],
  ["upstream", "text"],
  ["call_id", "uuid"],
  ["request_id", "text"],
  ["tool", "text"],
  ["args_redacted", "jsonb"],
  ["args_truncated", "boolean"],
  ["args_fingerprint", "text"],
  ["decision", "text"],
  ["rule_id", "text"],
  ["policy_hash", "text"],
  ["approval_id", "uuid"],
  ["decided_by", "text"],
  ["outcome", "text"],
  ["duration_ms", "integer"],
  ["result_bytes", "integer"],
  ["trace_id", "text"],
  ["detail", "jsonb"],
  ["prev_hash", "text"],
  ["hash", "text"],
] as const;

const TRAIL_NAMES = TRAIL_COLUMNS.map(([name]) => name).join(", ");
const INSERT_TRAIL = `INSERT INTO audit_events (${TRAIL_NAMES})
  SELECT ${TRAIL_NAMES} FROM jsonb_to_recordset($1::jsonb)
    AS r(n integer, ${TRAIL_COLUMNS.map(([name, type]) => `${name} ${type}`).join(", ")})
  ORDER BY n`;
const TRAIL_BATCH = 1_000;

/**
 * Writes a trail of `count` events, each chained to the one before with the
 * store's own hash, many rows per statement: appending a million events one
 * at a time would measure the appends, not the verification. The events are
 * what a gateway records for allowed calls.
 */
async function writeTrail(schema: TestSchema, count: number): Promise<void> {
  const { auditEventColumns, auditEventHash } = await load<typeof StoreModule>("store/index.js");
  const gatewayInstance = randomUUID();
  const started = Date.UTC(2026, 0, 1);
  let prevHash: string | null = null;
  let callId = randomUUID();
  for (let written = 0; written < count;) {
    const rows: Record<string, unknown>[] = [];
    for (; rows.length < TRAIL_BATCH && written < count; written += 1) {
      const completion = written % 2 === 1;
      if (!completion) {
        callId = randomUUID();
      }
      const fields: AuditEventFields = {
        id: randomUUID(),
        ts: new Date(started + written),
        eventType: completion ? "call_completed" : "call_decision",
        gatewayInstance,
        actor: "bench",
        osUser: "bench",
        clientName: "bench",
        clientVersion: "1.0.0",
        protocolVersion: "2025-11-25",
        upstream: "bench",
        callId,
        requestId: `n:${String(written)}`,
        tool: CALL.name,
        argsRedacted: CALL.arguments,
        argsTruncated: false,
        argsFingerprint: "0".repeat(64),
        decision: "allow",
        ruleId: "read-only-sql",
        policyHash: "0".repeat(64),
        approvalId: null,
        decidedBy: null,
        outcome: completion ? "forwarded_ok" : null,
        durationMs: completion ? 1 : null,
        resultBytes: completion ? 64 : null,
        traceId: null,
        detail: null,
      };
      const hash: string = auditEventHash(prevHash, fields);
      rows.push({ n: rows.length, ...auditEventColumns(fields), prev_hash: prevHash, hash });
      prevHash = hash;
    }
    await schema.admin.query(INSERT_TRAIL, [JSON.stringify(rows)]);
  }
}

async function verification(context: BenchmarkContext): Promise<Measurement[]> {
  const events = context.sizes.trailEvents;
  const scenario = `\`chaperone audit verify\` on a trail of ${whole(events)} events in a local PostgreSQL, from starting the command to its exit`;
  if (context.databaseUrl === undefined) {
    return [notRun("PERF-10", scenario, null)];
  }
  const { schema, installation } = await migratedSchema(
    context.databaseUrl,
    join(context.directory, "verify"),
  );
  try {
    await writeTrail(schema, events);
    const verified = command(installation, ["audit", "verify"]);
    if (verified.code !== 0) {
      throw new Error(`the trail written for the measurement does not verify: ${verified.output}`);
    }
    return [
      {
        id: "PERF-10",
        scenario,
        result: duration(verified.ms),
        target: null,
        verdict: "recorded",
        detail: `${whole(rate(events, verified.ms))} events per second; the trail was found intact`,
      },
    ];
  } finally {
    await schema.drop();
  }
}

const LARGE_BYTES = 1024 * 1024;

/** Arguments that are one long string of ordinary text. */
function oneString(bytes: number): { text: string } {
  const piece = "The quick brown fox jumps over the lazy dog. ";
  return { text: piece.repeat(Math.ceil(bytes / piece.length)).slice(0, bytes) };
}

/** Arguments that are many small records, some of them with members a redactor looks for. */
function manyRecords(bytes: number): { rows: object[] } {
  const rows: object[] = [];
  let size = 0;
  for (let index = 0; size < bytes; index += 1) {
    const row = {
      id: index,
      name: `customer ${String(index)}`,
      email: `customer${String(index)}@example.com`,
      note: "Paid by transfer. Follow up next quarter.",
      ...(index % 10 === 0 ? { password: "not-a-real-one" } : {}),
    };
    size += JSON.stringify(row).length + 1;
    rows.push(row);
  }
  return { rows };
}

async function redaction(context: BenchmarkContext): Promise<Measurement[]> {
  const { createRedactor } = await load<typeof RedactionModule>("redaction/index.js");
  const redactorFor = (maxArgBytes: number): RedactionModule.Redactor => {
    const created = createRedactor({ maxArgBytes });
    if (!created.ok) {
      throw new Error("the redactor could not be created");
    }
    return created.redactor;
  };
  const string = { what: "one string", value: oneString(LARGE_BYTES) };
  const records = { what: "many small records", value: manyRecords(LARGE_BYTES) };
  const standard = { bytes: 8192, what: "the default `audit.max_arg_bytes` (8,192)" };
  const raised = {
    bytes: 2 * LARGE_BYTES,
    what: "`audit.max_arg_bytes` raised to 2 MiB, so that nothing is cut and every string is searched",
  };
  const cases = [
    { id: "PERF-11a", limit: standard, ...string },
    { id: "PERF-11b", limit: standard, ...records },
    { id: "PERF-11c", limit: raised, ...string },
    { id: "PERF-11d", limit: raised, ...records },
  ];
  return cases.map((one) => {
    const redactor = redactorFor(one.limit.bytes);
    const samples = timeEach(context.sizes.repetitions, 2, () => {
      redactor.redact(one.value);
    });
    return {
      id: one.id,
      scenario: `Redaction of ${whole(bytesOf(one.value))} bytes of arguments that are ${one.what}, with ${one.limit.what}`,
      result: `median ${duration(summarize(samples).p50)}`,
      target: null,
      verdict: "recorded",
      detail: spread(samples),
    };
  });
}

async function canonical(context: BenchmarkContext): Promise<Measurement[]> {
  const { canonicalize, fingerprint } = await load<typeof CanonicalModule>("canonical/index.js");
  const values = [
    { id: "PERF-12a", what: "one string", value: oneString(LARGE_BYTES) },
    { id: "PERF-12b", what: "many small records", value: manyRecords(LARGE_BYTES) },
  ];
  return values.map((one) => {
    const samples = timeEach(context.sizes.repetitions, 2, () => {
      canonicalize(one.value);
    });
    const hashed = timeEach(context.sizes.repetitions, 2, () => {
      fingerprint({ upstream: "bench", tool: "query", arguments: one.value });
    });
    return {
      id: one.id,
      scenario: `Canonical JSON of ${whole(bytesOf(one.value))} bytes of arguments that are ${one.what}`,
      result: `median ${duration(summarize(samples).p50)}`,
      target: null,
      verdict: "recorded",
      detail: `${spread(samples)}. The fingerprint of the same call (canonical JSON, then SHA-256): median ${duration(summarize(hashed).p50)}`,
    };
  });
}

async function policyLoad(context: BenchmarkContext): Promise<Measurement[]> {
  const { parsePolicy } = await load<typeof PolicyModule>("policy/index.js");
  const bytes = Buffer.from(policyText("text", 500, false), "utf8");
  const samples = timeEach(context.sizes.repetitions, 2, () => {
    parsePolicy(bytes, "policy.yaml");
  });
  return [
    {
      id: "PERF-13",
      scenario: `Reading a policy of 500 rules, each with a pattern (${whole(bytes.length)} bytes), as the gateway does at its start and whenever the file changes`,
      result: `median ${duration(summarize(samples).p50)}`,
      target: null,
      verdict: "recorded",
      detail: `${spread(samples)}. Nothing else runs in the gateway meanwhile`,
    },
  ];
}

/** Every measurement, in the order of the report. */
export const BENCHMARKS: readonly Benchmark[] = [
  {
    ids: ["PERF-01", "PERF-02"],
    rows: ["PERF-01a", "PERF-01b", "PERF-01c", "PERF-02a", "PERF-02b"],
    title: "policy evaluation",
    run: evaluation,
  },
  { ids: ["PERF-03"], rows: ["PERF-03"], title: "relayed message", run: relay },
  {
    ids: ["PERF-04"],
    rows: ["PERF-04"],
    title: "allowed call, memory store",
    run: allowedCallInMemory,
  },
  {
    ids: ["PERF-05"],
    rows: ["PERF-05"],
    title: "allowed call, PostgreSQL",
    run: allowedCallInPostgres,
  },
  { ids: ["PERF-06"], rows: ["PERF-06a", "PERF-06b"], title: "calls per second", run: throughput },
  {
    ids: ["PERF-07"],
    rows: ["PERF-07"],
    title: "audit events per second, four gateways",
    run: sharedAudit,
  },
  {
    ids: ["PERF-08"],
    rows: ["PERF-08a", "PERF-08b", "PERF-08c", "PERF-08d", "PERF-08e"],
    title: "memory",
    run: memory,
  },
  { ids: ["PERF-09"], rows: ["PERF-09a", "PERF-09b"], title: "start", run: startUp },
  { ids: ["PERF-10"], rows: ["PERF-10"], title: "audit verify", run: verification },
  {
    ids: ["PERF-11"],
    rows: ["PERF-11a", "PERF-11b", "PERF-11c", "PERF-11d"],
    title: "redaction of large arguments",
    run: redaction,
  },
  {
    ids: ["PERF-12"],
    rows: ["PERF-12a", "PERF-12b"],
    title: "canonical JSON of large arguments",
    run: canonical,
  },
  { ids: ["PERF-13"], rows: ["PERF-13"], title: "policy load", run: policyLoad },
];
