import { existsSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { policyOf } from "../../fixtures/enforcement.js";
import type { FakeUpstreamRule, FakeUpstreamScript } from "../../fixtures/fake-upstream.js";
import { fakeUpstreamCommand } from "../../fixtures/fake-upstream.js";
import type { Harness } from "../../fixtures/harness.js";
import { startHarness } from "../../fixtures/harness.js";

const BIN = fileURLToPath(new URL("../../../dist/cli/bin.js", import.meta.url));
const WAIT_MS = 15_000;
const scratch = mkdtempSync(join(tmpdir(), "policy-reload-test-"));
let counter = 0;

/** Echo is allowed, the shell is not. */
const BEFORE = `version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
  - id: echo
    tool: echo
    action: allow
`;
/** The other way round. */
const AFTER = `version: 1
default: deny
rules:
  - id: no-echo
    tool: echo
    action: deny
    message: "Echo was switched off."
  - id: shell
    tool: shell
    action: allow
`;
const INVALID = `version: 1
default: allow # marker-in-the-file
rules: []
`;
const HASH_BEFORE = policyOf(BEFORE).hash;
const HASH_AFTER = policyOf(AFTER).hash;

const RELOADED = "policy reloaded";
const REJECTED = "policy file rejected: the policy in force stays in force";
const UNCHANGED = "policy file read again: it holds the policy in force";

type Message = Record<string, unknown>;

interface Gateway {
  readonly harness: Harness;
  /** Path of the policy file the gateway was started with. */
  readonly policyFile: string;
  /** The JSON records the gateway logged so far. */
  logs(): Message[];
  /** The lines the upstream has received so far, as text. */
  received(): Promise<string[]>;
}

const gateways: Harness[] = [];

const TRANSCRIPT_RULE: FakeUpstreamRule = {
  method: "fake/transcript",
  do: [{ type: "transcript" }],
};
const ECHO_CALLS: FakeUpstreamRule = { method: "tools/call", do: [{ type: "echo" }] };
const TOOLS = [{ name: "shell" }, { name: "echo" }, { name: "mystery" }];
const LIST_TOOLS: FakeUpstreamRule = {
  method: "tools/list",
  do: [{ type: "result", result: { tools: TOOLS } }],
};

/**
 * Runs the compiled gateway as a process, with a policy file, in front of a
 * fake upstream. With `watch` on, returns once the gateway has read the file
 * for the first time after it started watching, so that what a test writes
 * afterwards is a change and nothing else.
 */
async function startGateway(
  script: FakeUpstreamScript = { rules: [TRANSCRIPT_RULE, ECHO_CALLS, LIST_TOOLS] },
  watch = true,
): Promise<Gateway> {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const fake = fakeUpstreamCommand(script);
  const file = join(directory, "chaperone.config.yaml");
  const policyFile = join(directory, "policy.yaml");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      upstream: { name: "fake", command: fake.command, args: fake.args, env: fake.env },
      policy: { path: "policy.yaml", watch },
      actor: { id: "tester" },
      store: { driver: "memory" },
      logging: { level: "debug" },
    }),
  );
  writeFileSync(policyFile, BEFORE);
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name !== "CHAPERONE_CONFIG"),
  );
  const harness = await startHarness({
    kind: "binary",
    command: process.execPath,
    args: [BIN, "run", "--config", file],
    env,
  });
  gateways.push(harness);
  await harness.expectStderr((line) => line.includes('"gateway started"'), { timeoutMs: WAIT_MS });
  let transcripts = 0;
  const gateway: Gateway = {
    harness,
    policyFile,
    logs: () =>
      harness
        .stderrLines()
        .filter((line) => line.startsWith("{"))
        .map((line) => JSON.parse(line) as Message),
    received: async () => {
      transcripts += 1;
      const id = `transcript-${String(transcripts)}`;
      await harness.send({ jsonrpc: "2.0", id, method: "fake/transcript" });
      const response = (await harness.expect(hasId(id), { timeoutMs: WAIT_MS })) as {
        result: { lines: string[] };
      };
      return response.result.lines
        .map((line) => Buffer.from(line, "base64").toString())
        .filter((line) => !line.includes('"fake/transcript"'));
    },
  };
  if (watch) {
    await logged(gateway, UNCHANGED, 1);
  }
  return gateway;
}

function hasId(id: number | string): (message: unknown) => boolean {
  return (message) => (message as Message)["id"] === id;
}

function call(id: number | string, name: string, args: unknown = {}): Message {
  return { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } };
}

function denial(id: number | string, text: string): Message {
  return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } };
}

/** Sends a message and returns the answer the client got, parsed. */
async function ask(gateway: Gateway, message: Message): Promise<unknown> {
  await gateway.harness.send(message);
  return gateway.harness.expect(hasId(message["id"] as number | string), { timeoutMs: WAIT_MS });
}

/** The log records with this message. */
function records(gateway: Gateway, msg: string): Message[] {
  return gateway.logs().filter((record) => record["msg"] === msg);
}

/** Waits until the gateway has logged `count` records with this message. */
async function logged(gateway: Gateway, msg: string, count: number): Promise<void> {
  const deadline = Date.now() + WAIT_MS;
  while (records(gateway, msg).length < count) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${String(count)} "${msg}" records`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** The record of a reload, without what differs from run to run. */
function reloadRecord({ level, component, msg, previous, policy }: Message): Message {
  return { level, component, msg, previous, policy };
}

/** The policy each tool call was decided with, in order. */
function decisions(gateway: Gateway): unknown[] {
  return records(gateway, "tool call decided").map(({ decision, rule, policy }) => ({
    decision,
    rule,
    policy,
  }));
}

beforeAll(() => {
  if (!existsSync(BIN)) {
    throw new Error("dist/cli/bin.js is missing: run `npm run build` first");
  }
});

afterEach(async () => {
  for (const harness of gateways.splice(0)) {
    await harness.close({ timeoutMs: WAIT_MS }).catch(() => undefined);
  }
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("reloading the policy file while the gateway runs", () => {
  it("HR-01 HR-04 HR-11 a changed file decides the calls that follow, and the log names the old and the new policy", async () => {
    const gateway = await startGateway();
    expect(await ask(gateway, call(1, "echo", { n: 1 }))).toMatchObject({ id: 1, result: {} });
    expect(await ask(gateway, call(2, "shell"))).toEqual(
      denial(2, "Blocked by policy (rule: no-shell)."),
    );

    writeFileSync(gateway.policyFile, AFTER);
    await logged(gateway, RELOADED, 1);

    expect(await ask(gateway, call(3, "echo", { n: 3 }))).toEqual(
      denial(3, "Blocked by policy (rule: no-echo). Echo was switched off."),
    );
    expect(await ask(gateway, call(4, "shell", { n: 4 }))).toMatchObject({ id: 4, result: {} });

    // The upstream got the two calls the policy of the moment allowed, and nothing else.
    expect(await gateway.received()).toEqual([
      JSON.stringify(call(1, "echo", { n: 1 })),
      JSON.stringify(call(4, "shell", { n: 4 })),
    ]);
    expect(records(gateway, RELOADED).map(reloadRecord)).toEqual([
      {
        level: "info",
        component: "policy",
        msg: RELOADED,
        previous: HASH_BEFORE,
        policy: HASH_AFTER,
      },
    ]);
    expect(decisions(gateway)).toEqual([
      { decision: "allow", rule: "echo", policy: HASH_BEFORE },
      { decision: "deny", rule: "no-shell", policy: HASH_BEFORE },
      { decision: "deny", rule: "no-echo", policy: HASH_AFTER },
      { decision: "allow", rule: "shell", policy: HASH_AFTER },
    ]);
    expect(gateway.harness.invalidStdoutLines()).toEqual([]);
  });

  it("HR-02 HR-03 an invalid file changes nothing: the policy in force stays, and an error says what is wrong", async () => {
    const gateway = await startGateway();

    writeFileSync(gateway.policyFile, INVALID);
    await logged(gateway, REJECTED, 1);

    // `default: allow` did not become the policy, and the old rules still decide.
    expect(await ask(gateway, call(1, "mystery"))).toEqual(
      denial(1, "Blocked by policy: no rule allows this tool call."),
    );
    expect(await ask(gateway, call(2, "shell"))).toEqual(
      denial(2, "Blocked by policy (rule: no-shell)."),
    );
    expect(await ask(gateway, call(3, "echo"))).toMatchObject({ id: 3, result: {} });
    expect(await gateway.received()).toEqual([JSON.stringify(call(3, "echo"))]);

    expect(
      records(gateway, REJECTED).map(
        ({ level, component, reason, problems, problemCount, policy }) => ({
          level,
          component,
          reason,
          problems,
          problemCount,
          policy,
        }),
      ),
    ).toEqual([
      {
        level: "error",
        component: "policy",
        reason: "invalid",
        problems: [`${gateway.policyFile}:2:1: default: must be deny`],
        problemCount: 1,
        policy: HASH_BEFORE,
      },
    ]);
    expect(records(gateway, RELOADED)).toEqual([]);
    expect(decisions(gateway).map((decision) => (decision as Message)["policy"])).toEqual([
      HASH_BEFORE,
      HASH_BEFORE,
      HASH_BEFORE,
    ]);
    // Nothing from the rejected file is repeated.
    expect(gateway.harness.stderrLines().join("\n")).not.toContain("marker-in-the-file");
  });

  it("HR-05 many writes in quick succession end with the last one in force, each reload following from the one before", async () => {
    const gateway = await startGateway();

    for (let write = 0; write < 200; write += 1) {
      writeFileSync(gateway.policyFile, `${BEFORE}# revision ${String(write)}\n`);
    }
    writeFileSync(gateway.policyFile, AFTER);
    const finalReload = (record: Message): boolean => record["policy"] === HASH_AFTER;
    const deadline = Date.now() + WAIT_MS;
    while (!records(gateway, RELOADED).some(finalReload)) {
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the last revision to be loaded");
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }

    expect(await ask(gateway, call(1, "shell"))).toMatchObject({ id: 1, result: {} });
    // However the reads fell between the writes, the reloads form one chain from the policy
    // the gateway started with to the last revision. (That changes arriving within the quiet
    // period cost exactly one read is pinned by the unit tests, which control the timers.)
    const reloads = records(gateway, RELOADED);
    expect(reloads[0]).toMatchObject({ previous: HASH_BEFORE });
    expect(reloads.at(-1)).toMatchObject({ policy: HASH_AFTER });
    reloads.slice(1).forEach((reload, index) => {
      expect(reload["previous"]).toBe(reloads[index]?.["policy"]);
    });
    expect(decisions(gateway)).toEqual([{ decision: "allow", rule: "shell", policy: HASH_AFTER }]);
  });

  it("HR-06 a file written elsewhere and renamed over the policy file is loaded", async () => {
    const gateway = await startGateway();

    writeFileSync(`${gateway.policyFile}.tmp`, AFTER);
    renameSync(`${gateway.policyFile}.tmp`, gateway.policyFile);
    await logged(gateway, RELOADED, 1);

    expect(await ask(gateway, call(1, "shell"))).toMatchObject({ id: 1, result: {} });
    expect(records(gateway, RELOADED).map(reloadRecord)).toMatchObject([
      { previous: HASH_BEFORE, policy: HASH_AFTER },
    ]);
  });

  it("HR-07 HR-08 a deleted file leaves the policy in force and logs an error; created again, it is loaded", async () => {
    const gateway = await startGateway();

    rmSync(gateway.policyFile);
    await logged(gateway, REJECTED, 1);

    expect(records(gateway, REJECTED)[0]).toMatchObject({
      level: "error",
      reason: "invalid",
      problems: [`${gateway.policyFile}: policy file not found`],
      policy: HASH_BEFORE,
    });
    expect(await ask(gateway, call(1, "echo"))).toMatchObject({ id: 1, result: {} });
    expect(await ask(gateway, call(2, "shell"))).toEqual(
      denial(2, "Blocked by policy (rule: no-shell)."),
    );

    writeFileSync(gateway.policyFile, AFTER);
    await logged(gateway, RELOADED, 1);

    expect(await ask(gateway, call(3, "echo"))).toEqual(
      denial(3, "Blocked by policy (rule: no-echo). Echo was switched off."),
    );
    expect(records(gateway, RELOADED).map(reloadRecord)).toMatchObject([
      { previous: HASH_BEFORE, policy: HASH_AFTER },
    ]);
  });

  it("HR-09 with watch: false the file is never read again", async () => {
    const gateway = await startGateway(undefined, false);
    expect(records(gateway, "gateway started")[0]).toMatchObject({
      policy: HASH_BEFORE,
      watch: false,
    });

    writeFileSync(gateway.policyFile, AFTER);

    expect(await ask(gateway, call(1, "echo"))).toMatchObject({ id: 1, result: {} });
    expect(await ask(gateway, call(2, "shell"))).toEqual(
      denial(2, "Blocked by policy (rule: no-shell)."),
    );
    const exit = await gateway.harness.close({ timeoutMs: WAIT_MS });
    expect(exit).toEqual({ code: 0, signal: null });
    // Over its whole life the gateway logged nothing about the policy file: nothing watched it.
    expect(gateway.logs().filter((record) => record["component"] === "policy")).toEqual([]);
    expect(decisions(gateway).map((decision) => (decision as Message)["policy"])).toEqual([
      HASH_BEFORE,
      HASH_BEFORE,
    ]);
  });

  it("HR-10 a call the upstream is still working on when the policy changes is answered as it was decided", async () => {
    // The upstream holds the call until it is told to answer.
    const gateway = await startGateway({
      rules: [
        TRANSCRIPT_RULE,
        { method: "tools/call", do: [] },
        {
          method: "fake/release",
          do: [
            {
              type: "send",
              message: {
                jsonrpc: "2.0",
                id: 1,
                result: { content: [{ type: "text", text: "done" }] },
              },
            },
          ],
        },
      ],
    });
    await gateway.harness.send(call(1, "echo", { n: 1 }));
    await logged(gateway, "tool call decided", 1);

    // The new policy denies the very call that is in flight.
    writeFileSync(gateway.policyFile, AFTER);
    await logged(gateway, RELOADED, 1);
    expect(await ask(gateway, call(2, "echo"))).toEqual(
      denial(2, "Blocked by policy (rule: no-echo). Echo was switched off."),
    );

    await gateway.harness.send({ jsonrpc: "2.0", method: "fake/release" });
    expect(await gateway.harness.expect(hasId(1), { timeoutMs: WAIT_MS })).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { content: [{ type: "text", text: "done" }] },
    });
    await logged(gateway, "tool call completed", 2);
    expect(decisions(gateway)).toEqual([
      { decision: "allow", rule: "echo", policy: HASH_BEFORE },
      { decision: "deny", rule: "no-echo", policy: HASH_AFTER },
    ]);
    expect(records(gateway, "tool call completed").map((record) => record["outcome"])).toEqual([
      "not_forwarded",
      "forwarded_ok",
    ]);
    // Each call got exactly one answer.
    expect(
      gateway.harness
        .messages()
        .filter((message) => typeof (message as Message)["id"] === "number"),
    ).toHaveLength(2);
  });

  it("TL-12 after a reload the next tools/list follows the new policy", async () => {
    const gateway = await startGateway();
    const list = (id: number): Message => ({ jsonrpc: "2.0", id, method: "tools/list" });
    expect(await ask(gateway, list(1))).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { tools: [{ name: "echo" }] },
    });

    writeFileSync(gateway.policyFile, AFTER);
    await logged(gateway, RELOADED, 1);

    expect(await ask(gateway, list(2))).toEqual({
      jsonrpc: "2.0",
      id: 2,
      result: { tools: [{ name: "shell" }] },
    });
    await logged(gateway, "tool list filtered", 2);
    expect(records(gateway, "tool list filtered").map((record) => record["policy"])).toEqual([
      HASH_BEFORE,
      HASH_AFTER,
    ]);

    // An invalid file afterwards leaves the list as the last valid policy has it.
    writeFileSync(gateway.policyFile, INVALID);
    await logged(gateway, REJECTED, 1);
    expect(await ask(gateway, list(3))).toEqual({
      jsonrpc: "2.0",
      id: 3,
      result: { tools: [{ name: "shell" }] },
    });
  });
});
