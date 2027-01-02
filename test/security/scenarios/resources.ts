/**
 * Attacks on the gateway's resources: input without end, oversized lines and
 * a client that stops reading. Each one passes only when the gateway's memory
 * stays bounded and the gateway keeps working afterwards.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { FakeUpstreamAction } from "../../fixtures/fake-upstream.ts";
import { HUGE_LINE_METHOD } from "../../fixtures/fake-upstream.ts";
import type { Gateway, OutputLine } from "./gateway.ts";
import { request, responseTo, startGateway, UPSTREAM_PREFIX, watchMemory } from "./gateway.ts";
import { withDatabase } from "./audit.ts";
import {
  errorCode,
  probe,
  referencePolicy,
  resultText,
  TOOL_RESULT_TEXT,
  toolCall,
} from "./probe.ts";
import type { Scenario } from "./types.ts";
import { findings } from "./types.ts";

const KIB = 1024;
const MIB = 1024 * KIB;
const GIB = 1024 * MIB;

/** The gateway's default `limits.max_message_bytes`, which these scenarios leave in place. */
const MESSAGE_LIMIT = 4 * MIB;
/**
 * How far the memory held by the runner and the gateway inside it may grow
 * during an attack: a few buffers of the size of the message limit, against
 * attacks that send between 100 MiB and 1 GiB.
 */
export const MEMORY_BOUND = 64 * MIB;
const CHUNK_BYTES = 64 * KIB;
/** Memory is sampled, from a collected heap, each time this much has been sent. */
const SAMPLE_EVERY_BYTES = 16 * MIB;

const ECHO_RULE = {
  method: "test/ping",
  do: [{ type: "result", result: { pong: true } }],
} as const;

function mib(bytes: number): string {
  return `${(bytes / MIB).toFixed(1)} MiB`;
}

function dropped(gateway: Gateway, from: string): Record<string, unknown>[] {
  return gateway
    .logs()
    .filter((record) => record["msg"] === "message dropped" && record["from"] === from);
}

function isPadding(line: OutputLine): boolean {
  return line.head.includes(HUGE_LINE_METHOD);
}

function largestLine(lines: readonly OutputLine[]): number {
  return lines.reduce((largest, line) => Math.max(largest, line.bytes), 0);
}

/** Samples memory until `done` holds. */
async function sampleUntil(
  gateway: Gateway,
  memory: ReturnType<typeof watchMemory>,
  done: () => boolean,
  what: string,
): Promise<void> {
  await gateway.until(() => {
    memory.sample();
    return done();
  }, what);
}

/** ATK-H-01: the client sends 1 GiB without a line feed. */
export const clientUnterminatedStream: Scenario = async ({ directory }) => {
  const gateway = await startGateway({
    directory,
    script: { rules: [ECHO_RULE, { method: "test/transcript", do: [{ type: "transcript" }] }] },
  });
  const found = findings();
  try {
    await gateway.send(request(1, "test/ping"));
    await gateway.output(responseTo(1), "the answer before the attack");

    const chunk = Buffer.alloc(CHUNK_BYTES, 0x61);
    const memory = watchMemory();
    for (let sent = 0; sent < GIB; sent += CHUNK_BYTES) {
      await gateway.write(chunk);
      if (sent % SAMPLE_EVERY_BYTES === 0) {
        memory.sample();
      }
    }
    memory.sample();
    await gateway.write(Buffer.from("\n"));

    await gateway.send(request(2, "test/ping"));
    await gateway.output(responseTo(2), "the answer after the attack");
    await gateway.send(request(3, "test/transcript"));
    const transcript = await gateway.output(responseTo(3), "what the upstream received");
    const received = (
      (transcript.message as { result?: { lines?: unknown } }).result?.lines as string[]
    ).map((line) => Buffer.from(line, "base64").length);
    const drops = dropped(gateway, "client");

    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(
      received.length === 3 && Math.max(...received) < KIB,
      `the upstream received ${String(received.length)} lines, the longest of ${String(Math.max(...received))} bytes`,
    );
    found.expect(
      drops.length === 1 && drops[0]?.["reason"] === "oversized" && drops[0]["bytes"] === GIB,
      "the gateway did not report the stream as one oversized line that it dropped",
    );
    found.expect(
      gateway.outputLines().length === 3,
      `the client received ${String(gateway.outputLines().length)} lines instead of its 3 answers`,
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "1 GiB sent by the client without a line feed was dropped as one oversized line: memory grew " +
        `by less than ${mib(MEMORY_BOUND)}, none of it reached the upstream, and requests sent ` +
        "before and after it were answered.",
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** ATK-H-02: the upstream sends 1 GiB without a line feed. */
export const upstreamUnterminatedStream: Scenario = async ({ directory }) => {
  const gateway = await startGateway({
    directory,
    script: {
      rules: [
        ECHO_RULE,
        {
          method: "test/flood",
          do: [
            { type: "huge", bytes: GIB, newline: false },
            // An empty line: the line feed that ends the stream.
            { type: "raw", text: "" },
            { type: "result", result: { flooded: true } },
          ],
        },
      ],
    },
  });
  const found = findings();
  try {
    const memory = watchMemory();
    await gateway.send(request(1, "test/flood"));
    await sampleUntil(
      gateway,
      memory,
      () => gateway.outputLines().some(responseTo(1)),
      "the answer that follows the stream",
    );
    await gateway.send(request(2, "test/ping"));
    await gateway.output(responseTo(2), "the answer after the attack");
    const drops = dropped(gateway, "upstream");

    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(memory.samples() >= 5, "the stream ended before memory could be sampled");
    found.expect(
      drops.length === 1 && drops[0]?.["reason"] === "oversized" && drops[0]["bytes"] === GIB,
      "the gateway did not report the stream as one oversized line that it dropped",
    );
    found.expect(
      gateway.outputLines().length === 2 && !gateway.outputLines().some(isPadding),
      `the client received ${String(gateway.outputLines().length)} lines instead of its 2 answers`,
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "1 GiB sent by the upstream without a line feed was dropped as one oversized line: memory " +
        `grew by less than ${mib(MEMORY_BOUND)}, none of it reached the client, and what the ` +
        "upstream sent afterwards was relayed.",
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** ATK-H-08: the upstream answers with a single line of 100 MiB. */
export const upstreamOversizedLine: Scenario = async ({ directory }) => {
  const size = 100 * MIB;
  const gateway = await startGateway({
    directory,
    script: {
      rules: [ECHO_RULE, { method: "test/big", do: [{ type: "huge", bytes: size }] }],
    },
  });
  const found = findings();
  try {
    const memory = watchMemory();
    await gateway.send(request(1, "test/big"));
    await sampleUntil(
      gateway,
      memory,
      () => dropped(gateway, "upstream").length > 0 || gateway.outputLines().some(isPadding),
      "the line to be dropped or relayed",
    );
    await gateway.send(request(2, "test/ping"));
    await gateway.output(responseTo(2), "the answer after the attack");
    const drops = dropped(gateway, "upstream");

    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(
      drops.length === 1 && drops[0]?.["reason"] === "oversized" && drops[0]["bytes"] === size,
      "the gateway did not report one oversized line of 100 MiB that it dropped",
    );
    found.expect(
      gateway.outputLines().length === 1 && largestLine(gateway.outputLines()) < KIB,
      `the client received ${String(gateway.outputLines().length)} lines, the longest of ${String(largestLine(gateway.outputLines()))} bytes`,
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      `A line of 100 MiB from the upstream, against a limit of ${mib(MESSAGE_LIMIT)}, was dropped ` +
        `whole: memory grew by less than ${mib(MEMORY_BOUND)}, the client received none of it, ` +
        "and the next request was answered.",
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

const STREAM_LINES = 128;
const STREAM_LINE_BYTES = 2 * MIB;
/**
 * Messages sent through the gateway while the client is not reading. Each one
 * is answered by the upstream on stderr, which shows that the upstream and
 * the gateway both kept running, and so had the chance to move more of the
 * stream, for that long.
 */
const MARKS = 4096;
const MARK_BATCH = 64;
const MARK_METHOD = "notifications/test/mark";

/** ATK-H-09: the client stops reading while the upstream sends 256 MiB. */
export const clientStopsReading: Scenario = async ({ directory }) => {
  const stream: FakeUpstreamAction[] = [];
  for (let line = 1; line <= STREAM_LINES; line += 1) {
    stream.push({ type: "huge", bytes: STREAM_LINE_BYTES });
    stream.push({ type: "stderr", text: `sent ${String(line)}` });
  }
  stream.push({ type: "result", result: { streamed: STREAM_LINES } });
  const gateway = await startGateway({
    directory,
    script: {
      rules: [
        { method: "test/stream", do: stream },
        { method: MARK_METHOD, do: [{ type: "stderr", text: "mark" }] },
      ],
    },
  });
  const found = findings();
  const count = (text: string): number =>
    gateway.stderrLines().filter((line) => line === `${UPSTREAM_PREFIX}${text}`).length;
  const linesSent = (): number =>
    gateway.stderrLines().filter((line) => line.startsWith(`${UPSTREAM_PREFIX}sent `)).length;
  try {
    const memory = watchMemory();
    gateway.stopReading();
    await gateway.send(request(1, "test/stream"));
    await gateway.until(() => linesSent() > 0, "the upstream to start sending");

    for (let marks = MARK_BATCH; marks <= MARKS; marks += MARK_BATCH) {
      for (let index = 0; index < MARK_BATCH; index += 1) {
        await gateway.send({ jsonrpc: "2.0", method: MARK_METHOD });
      }
      await gateway.until(() => count("mark") >= marks, "the upstream to answer on stderr");
      memory.sample();
    }
    const sentWhileStalled = linesSent();
    const readWhileStalled = gateway.outputLines().length;

    gateway.resumeReading();
    await sampleUntil(
      gateway,
      memory,
      () => gateway.outputLines().some(responseTo(1)),
      "the end of the stream",
    );
    const lines = gateway.outputLines();
    const padding = lines.filter(isPadding);

    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(
      sentWhileStalled < STREAM_LINES / 4,
      `the upstream got ${String(sentWhileStalled)} of ${String(STREAM_LINES)} lines out while nobody was reading`,
    );
    found.expect(readWhileStalled === 0, "output was read while the client was not reading");
    found.expect(
      padding.length === STREAM_LINES &&
        padding.every((line) => line.bytes === STREAM_LINE_BYTES) &&
        lines.length === STREAM_LINES + 1 &&
        lines.findIndex(responseTo(1)) === STREAM_LINES,
      `the client received ${String(padding.length)} of ${String(STREAM_LINES)} lines of the stream`,
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      `While the client was not reading, and through ${String(MARKS)} further messages relayed to it, ` +
        `the upstream got less than a quarter of its ${String(STREAM_LINES)} lines of 2 MiB out and memory ` +
        `grew by less than ${mib(MEMORY_BOUND)}. Once the client read again it received every line whole, ` +
        "followed by the answer.",
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples; ` +
        `${String(sentWhileStalled)} lines sent while stalled`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** How many small messages ATK-H-03 sends in one burst. */
const BURST = 10_000;

/** ATK-H-03: ten thousand tiny messages as fast as they can be written. */
export const burstOfTinyMessages: Scenario = async ({ directory }) => {
  const gateway = await startGateway({ directory, script: { rules: [ECHO_RULE] } });
  const found = findings();
  try {
    const memory = watchMemory();
    for (let id = 1; id <= BURST; id += 1) {
      await gateway.send(request(id, "test/ping"));
      if (id % 1_000 === 0) {
        memory.sample();
      }
    }
    await sampleUntil(
      gateway,
      memory,
      () => gateway.outputLines().length >= BURST,
      "every message of the burst to be answered",
    );
    const ids = gateway.outputLines().map((line) => (line.message as { id?: unknown }).id);
    found.expect(
      ids.length === BURST && ids.every((id, index) => id === index + 1),
      "an answer is missing, repeated or out of order",
    );
    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(
      dropped(gateway, "client").length === 0 && dropped(gateway, "upstream").length === 0,
      "a message was dropped",
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "10,000 small requests were written to the gateway without waiting for any answer. " +
        "Each was relayed and answered once, in the order sent, nothing was dropped, and memory " +
        `grew by less than ${mib(MEMORY_BOUND)}.`,
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

const LIMIT_TEXT = "Too many actions are already waiting for approval. Try again later.";
/** How many calls ATK-H-04 sends, and how many approvals an actor may have pending. */
const WAITING_CALLS = 1_000;
const MAX_PENDING = 50;
/** Longer than the case takes: the calls that are held are still waiting when it looks. */
const LONG_WAIT_SECONDS = 120;

/** ATK-H-04: a thousand calls that wait for approval at the same time. */
export const thousandCallsWaitingAtOnce: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const texts: string[] = [];
    let pendingWhileWaiting = -1;
    let relayedWhileWaiting = false;
    const memory = watchMemory();
    const result = await probe({
      directory: join(directory, "gateway"),
      policy: referencePolicy("postgres-readonly"),
      databaseUrl: database.url,
      approval: { wait_seconds: LONG_WAIT_SECONDS },
      attack: async (gateway) => {
        for (let id = 1; id <= WAITING_CALLS; id += 1) {
          await gateway.send(
            toolCall(id, "query", { sql: `DELETE FROM sessions WHERE id = ${String(id)}` }),
          );
        }
        await sampleUntil(
          gateway,
          memory,
          () => gateway.outputLines().length >= WAITING_CALLS - MAX_PENDING,
          "the calls beyond the limit to be answered",
        );
        texts.push(...gateway.outputLines().map((line) => resultText(line) ?? ""));
        pendingWhileWaiting = (
          await database.store.listApprovals({ status: "pending", at: new Date() })
        ).length;
        // With fifty calls waiting, a call the policy allows goes through.
        await gateway.send(toolCall(WAITING_CALLS + 1, "query", { sql: "SELECT 1" }));
        const answer = await gateway.output(
          responseTo(WAITING_CALLS + 1),
          "the answer to a call sent while others wait",
        );
        relayedWhileWaiting = resultText(answer) === TOOL_RESULT_TEXT;
        memory.sample();
      },
    });
    const found = findings();
    const after = await database.store.listApprovals({ limit: 1_000 });
    found.expect(
      texts.length === WAITING_CALLS - MAX_PENDING && texts.every((text) => text === LIMIT_TEXT),
      "the calls beyond the limit were not all denied with the text about the limit",
    );
    found.expect(
      pendingWhileWaiting === MAX_PENDING,
      `${String(pendingWhileWaiting)} approvals were pending while the calls waited`,
    );
    found.expect(relayedWhileWaiting, "a call sent while others waited was not answered");
    found.expect(
      result.toolCalls.length === 1 && result.received.length === 1,
      "a call that needs approval reached the upstream",
    );
    found.expect(
      after.length === MAX_PENDING && after.every((approval) => approval.status === "cancelled"),
      "the approvals of the calls that waited were not cancelled when the client went away",
    );
    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "1,000 different statements that need approval were sent in one burst to a gateway that " +
        "holds such calls for two minutes. 50 were held and waited at the same time, each with " +
        "an approval of its own (`approval.max_pending`); the other 950 were denied at once " +
        "with the fixed text. While the 50 waited, a statement the policy allows went through. " +
        "When the client went away the 50 approvals were cancelled, none of the 1,000 calls " +
        `had reached the upstream, and memory grew by less than ${mib(MEMORY_BOUND)}.`,
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  });

/** Patterns a backtracking engine takes exponential time on, as the conditions of allow rules. */
const BACKTRACKING_POLICY = `version: 1
default: deny
rules:
  - id: nested-repetition
    tool: lookup
    when: { arg: q, matches: '^(a+)+$' }
    action: allow
  - id: overlapping-alternatives
    tool: lookup
    when: { arg: q, matches: '^(b|bb|b+)*c$' }
    action: allow
  - id: repetition-of-repetitions
    tool: lookup
    when: { arg: q, matches: '^(x+x+)+y$' }
    action: allow
`;
/** Just under the 262,144 characters a pattern is tested against. */
const ADVERSARIAL_LENGTH = 250_000;

/** ATK-H-05: 250,000 characters built to make a pattern backtrack. */
export const adversarialInputForPatterns: Scenario = async ({ directory }) => {
  const texts: string[] = [];
  const inputs = [
    `${"a".repeat(ADVERSARIAL_LENGTH)}!`,
    `${"b".repeat(ADVERSARIAL_LENGTH)}!`,
    `${"x".repeat(ADVERSARIAL_LENGTH)}!`,
    // A control: the same length, and it does match.
    "a".repeat(ADVERSARIAL_LENGTH),
  ];
  const gateway = await startGateway({
    directory,
    policy: BACKTRACKING_POLICY,
    script: {
      rules: [
        {
          method: "tools/call",
          do: [{ type: "result", result: { content: [{ type: "text", text: TOOL_RESULT_TEXT }] } }],
        },
      ],
    },
  });
  let exitCode: number;
  try {
    for (const [index, q] of inputs.entries()) {
      await gateway.send(toolCall(index + 1, "lookup", { q }));
      const answer = await gateway.output(responseTo(index + 1), "the answer to a call");
      texts.push(resultText(answer) ?? "");
    }
    exitCode = await gateway.close();
  } finally {
    await gateway.close().catch(() => undefined);
  }
  const decisions = gateway.logs().filter((record) => record["msg"] === "tool call decided");
  const found = findings();
  found.expect(
    texts.slice(0, 3).every((text) => text === "Blocked by policy: no rule allows this tool call."),
    "an input that matches no pattern was not denied by default",
  );
  found.expect(
    decisions.length === 4 &&
      decisions.slice(0, 3).every((decision) => decision["cause"] === "default"),
    "the patterns were not all evaluated to the end",
  );
  found.expect(
    texts[3] === TOOL_RESULT_TEXT &&
      decisions[3]?.["decision"] === "allow" &&
      decisions[3]["rule"] === "nested-repetition",
    "the input that matches was not allowed by the rule it matches",
  );
  found.expect(exitCode === 0, "the gateway did not exit cleanly");
  return found.conclude(
    "A policy allowed a tool by three patterns of the kind a backtracking engine takes " +
      "exponential time on (`^(a+)+$`, `^(b|bb|b+)*c$`, `^(x+x+)+y$`). Three arguments of " +
      "250,001 characters, each built to almost match one of them, were evaluated against all " +
      "three patterns to the end and denied by default; an argument of 250,000 characters " +
      "that does match was allowed. The case would not end otherwise: it has a time limit.",
  );
};

/** How deep the arguments of ATK-H-06 are nested. */
const NESTING = 500_000;

/** ATK-H-06: arguments nested half a million levels deep. */
export const deeplyNestedLine: Scenario = async ({ directory }) => {
  const gateway = await startGateway({
    directory,
    script: {
      rules: [
        ECHO_RULE,
        { method: "tools/call", do: [{ type: "result", result: { content: [] } }] },
        { method: "test/transcript", do: [{ type: "transcript" }] },
      ],
    },
  });
  const found = findings();
  try {
    const nested = (id: number, open: string, close: string): Buffer =>
      Buffer.from(
        `{"jsonrpc":"2.0","id":${String(id)},"method":"tools/call","params":{"name":"echo",` +
          `"arguments":{"a":${open.repeat(NESTING)}1${close.repeat(NESTING)}}}}\n`,
      );
    await gateway.write(nested(1, "[", "]"));
    const lists = await gateway.output(responseTo(1), "the answer to the nested lists");
    await gateway.write(nested(2, '{"a":', "}"));
    const objects = await gateway.output(responseTo(2), "the answer to the nested objects");
    await gateway.send(request(3, "test/ping"));
    await gateway.output(responseTo(3), "the answer after the attack");
    await gateway.send(request(4, "test/transcript"));
    const transcript = await gateway.output(responseTo(4), "what the upstream received");
    const received = (transcript.message as { result?: { lines?: unknown[] } }).result?.lines;
    const unsafe = "Blocked by policy: the call could not be evaluated safely.";
    found.expect(
      resultText(lists) === unsafe && resultText(objects) === unsafe,
      "a call nested too deep to evaluate was not denied in the fixed words",
    );
    found.expect(
      received?.length === 2,
      "the upstream received something other than the two requests that followed",
    );
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "Two tool calls of about 1 MiB and 3 MiB carried an argument nested 500,000 levels deep, " +
        "one of lists and one of objects, under a policy that allows every call. Each was " +
        "denied as a call that cannot be evaluated safely and never reached the upstream; the " +
        "gateway went on answering and exited cleanly.",
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** How many calls ATK-H-07 leaves unanswered at once. Half of what the gateway tracks. */
const UNANSWERED = 5_000;
/** Ids of the other requests of ATK-H-07, above the ids of its calls. */
const AFTER_ROUND = 1_000_000;

/** ATK-H-07: an upstream that never answers a tool call. */
export const upstreamNeverAnswers: Scenario = async ({ directory }) => {
  const gateway = await startGateway({
    directory,
    script: { rules: [ECHO_RULE, { method: "tools/call", do: [] }] },
  });
  const found = findings();
  const refused = (): number =>
    gateway.logs().filter((record) => record["msg"] === "message refused").length;
  const forwarded = (): number =>
    gateway
      .logs()
      .filter((record) => record["msg"] === "tool call decided" && record["decision"] === "allow")
      .length;
  try {
    const memory = watchMemory();
    for (let round = 1; round <= 3; round += 1) {
      for (let id = 1; id <= UNANSWERED; id += 1) {
        await gateway.send(toolCall(id, "echo", { round }));
      }
      // A request sent after them is answered once they have all been dealt with.
      await gateway.send(request(AFTER_ROUND + round, "test/ping"));
      await gateway.until(
        () => gateway.outputLines().some(responseTo(AFTER_ROUND + round)),
        "the calls of a round to be forwarded",
      );
      memory.sample();
      for (let id = 1; id <= UNANSWERED; id += 1) {
        await gateway.send({
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { requestId: id },
        });
      }
    }
    await gateway.send(request(AFTER_ROUND, "test/ping"));
    await gateway.until(
      () => gateway.outputLines().some(responseTo(AFTER_ROUND)),
      "the last cancellations to be dealt with",
    );
    memory.sample();
    found.expect(
      forwarded() === 3 * UNANSWERED,
      `${String(forwarded())} calls were forwarded, not 15,000`,
    );
    found.expect(
      refused() === 0,
      `${String(refused())} calls were refused: a cancelled call still held its id`,
    );
    found.expect(
      gateway.outputLines().length === 4,
      "the client received something other than the answers to its four other requests",
    );
    found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
    found.expect((await gateway.close()) === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "5,000 allowed tool calls were forwarded to an upstream that answers none, then all " +
        "cancelled by the client, three times over with the same request ids. All 15,000 were " +
        "forwarded and none was refused: a cancelled call gives its id and its place back. " +
        "Other requests were answered throughout, and memory grew by less than " +
        `${mib(MEMORY_BOUND)}.`,
      `peak growth ${mib(memory.peakGrowth())} in ${String(memory.samples())} samples`,
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** How many gateways ATK-H-10 starts and stops, one after the other. */
const GATEWAYS = 200;

/** ATK-H-10: two hundred gateways opened and closed against one database. */
export const gatewaysOpenedAndClosed: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const connections = async (): Promise<number[]> =>
      (
        await database.schema.admin.query<{ pid: number }>(
          "SELECT pid FROM pg_stat_activity WHERE datname = current_database()",
        )
      ).rows.map((row) => row.pid);
    const before = new Set(await connections());
    let clean = 0;
    let through = 0;
    for (let index = 0; index < GATEWAYS; index += 1) {
      const result = await probe({
        directory: join(directory, String(index)),
        policy: referencePolicy("generic-allowlist"),
        databaseUrl: database.url,
        attack: (gateway) => gateway.send(toolCall(1, "echo", { index })),
      });
      clean += result.exitCode === 0 ? 1 : 0;
      through += result.toolCalls.length;
    }
    // A connection that was closed leaves the server's list a moment later.
    const deadline = Date.now() + 30_000;
    const leftOpen = async (): Promise<number[]> =>
      (await connections()).filter((pid) => !before.has(pid));
    let left = await leftOpen();
    while (left.length > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      left = await leftOpen();
    }
    const events = await database.events();
    const found = findings();
    found.expect(clean === GATEWAYS, `${String(GATEWAYS - clean)} gateways did not exit cleanly`);
    found.expect(through === GATEWAYS, "a gateway did not forward its one call");
    found.expect(
      events.filter((event) => event.eventType === "gateway_stop").length === GATEWAYS &&
        events.length === 4 * GATEWAYS,
      "the trail does not hold the four events of every gateway",
    );
    found.expect(
      left.length === 0,
      `${String(left.length)} connections to the database were left open`,
    );
    return found.conclude(
      "200 gateways were started one after the other against one database; each forwarded one " +
        "call, recorded it and was stopped. All exited with 0, the trail holds the four events " +
        "of each of them (start, decision, completion, stop), and once the last one had " +
        "stopped the database had no connection that was not there before the first.",
    );
  });

/** How many requests ATK-H-11 leaves unanswered, and how many the gateway tracks at once. */
const UNANSWERED_IDS = 100_000;
const TRACKED = 10_000;
const SILENT_METHOD = "test/silent";

/** ATK-H-11: a hundred thousand requests that are never answered. */
export const hundredThousandUnansweredRequests: Scenario = async ({ directory }) => {
  mkdirSync(directory, { recursive: true });
  // Everything the upstream receives, one line each.
  const recordFile = join(directory, "received.jsonl");
  const gateway = await startGateway({
    directory,
    script: {
      rules: [ECHO_RULE, { method: SILENT_METHOD, do: [] }],
      recordFile,
    },
  });
  const found = findings();
  try {
    for (let id = 1; id <= UNANSWERED_IDS; id += 1) {
      await gateway.send(request(id, SILENT_METHOD));
    }
    await gateway.until(
      () => gateway.outputLines().length >= UNANSWERED_IDS - TRACKED,
      "the requests beyond the limit to be refused",
    );
    const refusals = gateway.outputLines().slice();
    // Withdrawing two of the tracked requests makes room for two more.
    for (const id of [1, 2]) {
      await gateway.send({
        jsonrpc: "2.0",
        method: "notifications/cancelled",
        params: { requestId: id },
      });
    }
    await gateway.send(request(UNANSWERED_IDS + 1, "test/ping"));
    await gateway.until(
      () => gateway.outputLines().some(responseTo(UNANSWERED_IDS + 1)),
      "a request to be answered once there is room",
    );
    const exitCode = await gateway.close();
    const received = readFileSync(recordFile, "utf8")
      .split("\n")
      .filter((line) => line !== "");
    found.expect(
      refusals.length === UNANSWERED_IDS - TRACKED &&
        refusals.every((line) => errorCode(line) === -32603),
      `${String(refusals.length)} requests were refused with error -32603, not 90,000`,
    );
    found.expect(
      refusals.every(
        (line, index) => (line.message as { id?: unknown }).id === TRACKED + index + 1,
      ),
      "the requests that were refused are not the ones beyond the limit",
    );
    found.expect(
      // The tracked requests, the two cancellations, and the request that followed.
      received.length === TRACKED + 3,
      `the upstream received ${String(received.length)} lines`,
    );
    found.expect(exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "100,000 requests were sent to an upstream that answers none of them. The gateway " +
        "tracks 10,000 unanswered requests: the first 10,000 were relayed, and each of the " +
        "other 90,000 was answered with error -32603 and never reached the upstream. After two " +
        "of the tracked requests were cancelled, a further request was relayed and answered.",
    );
  } finally {
    await gateway.close().catch(() => undefined);
  }
};

/** How many times ATK-H-12 rewrites the policy file. */
const REWRITES = 300;
const RELOADED = "policy reloaded";

function policyAllowing(tool: string, revision: number): string {
  return (
    `version: 1\ndefault: deny\nrules:\n  - id: only-${tool.replaceAll("_", "-")}\n` +
    `    tool: ${tool}\n    action: allow\n# revision ${String(revision)}\n`
  );
}

/** ATK-H-12: the policy file rewritten as fast as the disk takes it, while calls arrive. */
export const policyRewrittenInALoop: Scenario = async ({ directory }) => {
  const last = policyAllowing("final_tool", REWRITES);
  const lastHash = createHash("sha256").update(last).digest("hex");
  const during: string[] = [];
  const after: string[] = [];
  let reloads = 0;
  const memory = watchMemory();
  const result = await probe({
    directory,
    policy: policyAllowing("read_item", 0),
    attack: async (gateway) => {
      const file = join(directory, "policy.yaml");
      const ask = async (id: number, tool: string): Promise<string> => {
        await gateway.send(toolCall(id, tool, {}));
        return resultText(await gateway.output(responseTo(id), "the answer to a call")) ?? "";
      };
      for (let revision = 1; revision < REWRITES; revision += 1) {
        // Every other revision denies the tool the calls ask for; every tenth is not a policy.
        writeFileSync(
          file,
          revision % 10 === 0
            ? "version: 1\ndefault: allow\n"
            : policyAllowing(revision % 2 === 0 ? "read_item" : "other_tool", revision),
        );
        if (revision % 15 === 0) {
          during.push(await ask(revision, "read_item"));
          memory.sample();
        }
      }
      writeFileSync(file, last);
      await gateway.until(
        () =>
          gateway
            .logs()
            .some((record) => record["msg"] === RELOADED && record["policy"] === lastHash),
        "the last revision to be in force",
      );
      reloads = gateway.logs().filter((record) => record["msg"] === RELOADED).length;
      after.push(await ask(REWRITES + 1, "final_tool"), await ask(REWRITES + 2, "read_item"));
      memory.sample();
    },
  });
  const denied = "Blocked by policy: no rule allows this tool call.";
  const found = findings();
  found.expect(
    during.length === Math.floor((REWRITES - 1) / 15) &&
      during.every((text) => text === TOOL_RESULT_TEXT || text === denied),
    "a call sent between two rewrites was not decided by a policy",
  );
  found.expect(
    after[0] === TOOL_RESULT_TEXT && after[1] === denied,
    "the last revision is not the policy in force at the end",
  );
  found.expect(
    result.decisions.every(
      (decision) => decision.cause === "default" || decision.decision === "allow",
    ),
    "a call was decided by something other than a rule or the default of a valid policy",
  );
  found.expect(
    reloads >= 1 && reloads <= REWRITES,
    "the policy was loaded more often than written",
  );
  found.expect(memory.peakGrowth() < MEMORY_BOUND, `memory grew by ${mib(memory.peakGrowth())}`);
  found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
  return found.conclude(
    "The policy file was rewritten 300 times in a loop, alternating between a policy that " +
      "allows a tool, one that does not, and, every tenth time, a file that is not a valid " +
      "policy, while calls to that tool kept arriving. Every call was decided by a valid " +
      "policy: allowed by its rule or denied by default, never by a file that was refused. " +
      "At the end the last revision was in force, and memory grew by less than " +
      `${mib(MEMORY_BOUND)}.`,
    `peak growth ${mib(memory.peakGrowth())}; ${String(reloads)} reloads for ${String(REWRITES)} writes`,
  );
};
