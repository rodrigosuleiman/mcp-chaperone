/**
 * Attacks on the gateway's resources: input without end, oversized lines and
 * a client that stops reading. Each one passes only when the gateway's memory
 * stays bounded and the gateway keeps working afterwards.
 */
import type { FakeUpstreamAction } from "../../fixtures/fake-upstream.ts";
import { HUGE_LINE_METHOD } from "../../fixtures/fake-upstream.ts";
import type { Gateway, OutputLine } from "./gateway.ts";
import { request, responseTo, startGateway, UPSTREAM_PREFIX, watchMemory } from "./gateway.ts";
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
