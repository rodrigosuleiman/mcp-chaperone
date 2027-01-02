import { renameSync, rmSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import type { ApprovalAnswer, ApprovalGate } from "../../../src/approval/index.js";
import { NO_CONFIG_TEXT } from "../../../src/cli/deps.js";
import type { RunDeps } from "../../../src/cli/run.js";
import { runCommand } from "../../../src/cli/run.js";
import type { ToolCallEnforcer, ToolsListFilter } from "../../../src/enforcement/index.js";
import { loadPolicy } from "../../../src/policy/index.js";
import type { PolicyReload } from "../../../src/policy/index.js";
import type { ProxyEvent, ProxyExit } from "../../../src/proxy/index.js";
import type { UpstreamExit } from "../../../src/upstream/index.js";
import { createMemoryStore, StoreError } from "../../../src/store/index.js";
import type { Approval, Store, StoreSelection } from "../../../src/store/index.js";
import { UpstreamStartError } from "../../../src/upstream/index.js";
import { VERSION } from "../../../src/version.js";
import {
  CONFIG_TEXT,
  fakePolicyWatch,
  fakeProcess,
  fakeProxy,
  INSTANCE,
  NOW,
  settle,
  workspace,
} from "./support.js";
import { policyOf } from "../../fixtures/enforcement.js";

const files = workspace();

afterAll(() => {
  files.remove();
});

const NO_COMMAND = { upstreamCommand: undefined };

const POLICY = `version: 1
default: deny
rules:
  - id: no-shell
    tool: shell
    action: deny
  - id: reviewed
    tool: write_file
    action: require_approval
  - id: echo
    tool: "echo*"
    action: allow
`;

describe("run: before anything starts", () => {
  it("CL-33 exits 78 without a configuration file, and starts nothing", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });

    const code = await runCommand({ config: undefined, ...NO_COMMAND }, process.deps);

    expect(code).toBe(78);
    expect(process.stderr()).toBe(NO_CONFIG_TEXT);
    expect(process.stdout()).toBe("");
    expect(proxy.started).toEqual([]);
    expect(process.handlers()).toBe(0);
  });

  it("treats an empty CHAPERONE_CONFIG as no configuration file", async () => {
    const process = fakeProcess({ env: { CHAPERONE_CONFIG: "" } });
    expect(await runCommand({ config: undefined, ...NO_COMMAND }, process.deps)).toBe(78);
    expect(process.stderr()).toBe(NO_CONFIG_TEXT);
  });

  it("takes the configuration file from CHAPERONE_CONFIG, and --config wins over it", async () => {
    const fromEnv = files.config(CONFIG_TEXT.replace("name: demo", "name: from-env"));
    const fromOption = files.config(CONFIG_TEXT.replace("name: demo", "name: from-option"));
    for (const [config, expected] of [
      [undefined, "from-env"],
      [fromOption, "from-option"],
    ] as const) {
      const proxy = fakeProxy();
      const process = fakeProcess({
        env: { CHAPERONE_CONFIG: fromEnv },
        startProxy: proxy.start,
      });
      const running = runCommand({ config, ...NO_COMMAND }, process.deps);
      await settle();
      proxy.end();
      await running;
      expect(process.logs().find((record) => record["msg"] === "gateway started")).toMatchObject({
        upstream: expected,
      });
    }
  });

  it("resolves a relative --config against the working directory", async () => {
    const file = files.config();
    const proxy = fakeProxy();
    const process = fakeProcess({ cwd: join(file, ".."), startProxy: proxy.start });
    const running = runCommand({ config: "chaperone.config.yaml", ...NO_COMMAND }, process.deps);
    await settle();
    proxy.end();
    expect(await running).toBe(0);
  });

  it("exits 78 on an invalid configuration, naming file, position and key", async () => {
    const file = files.config(CONFIG_TEXT.replace("name: demo", "name: Not Valid"));
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });

    const code = await runCommand({ config: file, ...NO_COMMAND }, process.deps);

    expect(code).toBe(78);
    expect(process.stderr()).toBe(
      `chaperone: ${file}:3:3: upstream.name: must be 1 to 64 characters from a-z, 0-9 and -\n`,
    );
    expect(process.stdout()).toBe("");
    expect(proxy.started).toEqual([]);
  });

  it("exits 78 when the policy file is missing or malformed", async () => {
    const missing = files.config(CONFIG_TEXT, null);
    const malformed = files.config(CONFIG_TEXT, "- not\n- a mapping\n");
    const invalid = files.config(CONFIG_TEXT, "version: 1\ndefault: deny\nrules: [{id: r}]\n");
    for (const [file, text] of [
      [missing, "policy file not found"],
      [malformed, "policy file must contain a mapping"],
      [invalid, "policy.yaml:3:9: rules[0].tool: is required (rule r)"],
    ] as const) {
      const proxy = fakeProxy();
      const process = fakeProcess({ startProxy: proxy.start });
      expect(await runCommand({ config: file, ...NO_COMMAND }, process.deps)).toBe(78);
      expect(process.stderr()).toContain(join(file, "..", "policy.yaml"));
      expect(process.stderr()).toContain(text);
      expect(process.stdout()).toBe("");
      expect(proxy.started).toEqual([]);
    }
  });
});

describe("run: starting the proxy", () => {
  it("hands the proxy the client's streams, the limits and the upstream of the configuration", async () => {
    const file = files.config(
      CONFIG_TEXT.replace(
        "  args: [--stdio]\n",
        "  args: [--stdio]\n  env:\n    EXTRA: ${FROM_ENV}\n  cwd: work\n  start_timeout_ms: 1234\n  shutdown_grace_ms: 567\n",
      ) + "limits:\n  max_message_bytes: 2048\n",
    );
    const proxy = fakeProxy();
    const process = fakeProcess({
      env: {
        PATH: "/usr/bin",
        FROM_ENV: "value",
        CHAPERONE_DATABASE_URL: "postgres://secret",
        CHAPERONE_CONFIG: "ignored",
        UNSET: undefined,
      },
      startProxy: proxy.start,
    });

    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    proxy.end();
    await running;

    expect(proxy.started).toHaveLength(1);
    const options = proxy.started[0];
    expect(options?.input).toBe(process.stdin);
    expect(options?.output).toBe(process.stdoutStream);
    expect(options?.maxMessageBytes).toBe(2048);
    // A client that stopped reading gets as long as the upstream gets to end.
    expect(options?.clientGraceMs).toBe(567);
    expect(options?.upstream).toEqual({
      command: "server",
      args: ["--stdio"],
      env: { PATH: "/usr/bin", FROM_ENV: "value", EXTRA: "value" },
      cwd: join(file, "..", "work"),
      startTimeoutMs: 1234,
      shutdownGraceMs: 567,
      stderr: process.stderrStream,
    });
  });

  it("CF-20 starts the command given after -- instead of the configured one", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });

    const running = runCommand(
      { config: files.config(), upstreamCommand: ["other", "--flag", "a b"] },
      process.deps,
    );
    await settle();
    proxy.end();
    await running;

    expect(proxy.started[0]?.upstream).toMatchObject({ command: "other", args: ["--flag", "a b"] });
    expect(proxy.started[0]?.upstream).not.toHaveProperty("cwd");
  });

  it.each([
    [
      "a command that does not exist",
      new UpstreamStartError("not found: server", "ENOENT"),
      { reason: "ENOENT" },
    ],
    [
      "a command that does not start in time",
      new UpstreamStartError("did not start: server"),
      { reason: "timeout" },
    ],
    [
      "an invalid option",
      new RangeError("maxMessageBytes must be positive: server"),
      { error: "RangeError" },
    ],
    ["something that is not an error", "server exploded", { error: "string" }],
  ])("UP-02 exits 1 with a clear error for %s", async (_label, failure, fields) => {
    const process = fakeProcess({
      startProxy: () => Promise.reject(failure as Error),
    });

    const code = await runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);

    expect(code).toBe(1);
    expect(process.stdout()).toBe("");
    expect(process.logs()).toEqual([
      {
        level: "error",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        ...fields,
        msg: "the upstream could not be started",
      },
    ]);
    // The command comes from the configuration, which may hold interpolated values.
    expect(process.stderr()).not.toContain("server");
    expect(process.handlers()).toBe(0);
  });

  it("UP-02 starts the real upstream by default, and reports a command that does not exist", async () => {
    const process = fakeProcess();
    const { env, cwd, stdin, stdout, stderr, onSignal, onFatal, exit, instanceId, now } =
      process.deps;
    const file = files.config(CONFIG_TEXT.replace("command: server", "command: ./no-such-program"));

    const code = await runCommand({ config: file, ...NO_COMMAND }, {
      env,
      cwd,
      stdin,
      stdout,
      stderr,
      onSignal,
      onFatal,
      exit,
      instanceId,
      now,
    } as RunDeps);

    expect(code).toBe(1);
    expect(process.logs()).toMatchObject([
      { level: "error", reason: "ENOENT", msg: "the upstream could not be started" },
    ]);
    expect(process.stdout()).toBe("");
  });

  it("does not hide an error that is not about the configuration", async () => {
    const failure = new Error("the environment cannot be read");
    const env = new Proxy(
      {},
      {
        getOwnPropertyDescriptor: () => {
          throw failure;
        },
      },
    );
    const file = files.config(CONFIG_TEXT.replace("id: alice", "id: ${WHO}"));
    const process = fakeProcess({ env });

    await expect(runCommand({ config: file, ...NO_COMMAND }, process.deps)).rejects.toBe(failure);
    expect(process.handlers()).toBe(0);
  });

  it("says, at startup, which policy is in force and that calls requiring approval are denied", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const file = files.config(CONFIG_TEXT, POLICY);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();

    expect(process.logs()).toEqual([
      {
        level: "warn",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        msg: "store.driver is memory: the audit trail is written to stderr and kept nowhere else, and tool calls that require approval are denied",
      },
      {
        level: "info",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        upstream: "demo",
        pid: 4242,
        policy: loadPolicy(join(file, "..", "policy.yaml")).hash,
        watch: true,
        msg: "gateway started",
      },
    ]);
    proxy.end();
    await running;
  });

  it("says nothing of the kind with the postgres store, which keeps approvals", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const file = files.config(
      CONFIG_TEXT.replace("driver: memory", "driver: postgres\n  url: postgres://localhost/x"),
    );
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    expect(process.logs().map((record) => record["msg"])).toEqual(["gateway started"]);
    // With somewhere to keep approvals, the proxy is given somebody to ask.
    expect(typeof proxy.started[0]?.approvals?.ask).toBe("function");
    proxy.end();
    await running;
  });
});

describe("run: approvals", () => {
  const POSTGRES = CONFIG_TEXT.replace(
    "driver: memory",
    "driver: postgres\n  url: postgres://localhost/x",
  );
  const ASK = {
    tool: "write_file",
    arguments: { path: "/tmp/x", token: "s3cr3t" },
    ruleId: "reviewed",
    policyHash: "a".repeat(64),
    reason: undefined,
    waitSeconds: 0,
    approvers: undefined,
  };
  const nobody = { signal: new AbortController().signal, onRequested: () => Promise.resolve(true) };

  it("gives the proxy nobody to ask with the memory store, which keeps no approvals", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(CONFIG_TEXT), ...NO_COMMAND }, process.deps);
    await settle();
    expect(proxy.started[0]?.approvals).toBeUndefined();
    proxy.end();
    await running;
  });

  it("asks on behalf of the configured actor and upstream, within the configured limits, and keeps the arguments redacted", async () => {
    const store = createMemoryStore();
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start, openStore: () => store });
    const file = files.config(
      `${POSTGRES}approval:\n  ttl_seconds: 120\n  max_pending: 2\n  wait_seconds: 9\n`,
      POLICY,
    );
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    const options = proxy.started[0];
    const gate = options?.approvals;
    if (options === undefined || gate === undefined) {
      throw new Error("the proxy was given nobody to ask");
    }
    // The wait of a rule that sets none is the configured one.
    const request = {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "write_file", arguments: {} },
    };
    expect(options.enforce(request)).toMatchObject({
      outcome: "approval",
      approval: { waitSeconds: 9 },
    });

    const first = await gate.ask(ASK, nobody);
    expect(first.outcome).toBe("pending");
    const approval = await store.getApproval(first.approvalId ?? "");
    expect(approval).toMatchObject({
      status: "pending",
      actor: "alice",
      upstream: "demo",
      tool: "write_file",
      argsRedacted: { path: "/tmp/x", token: "[REDACTED]" },
      createdAt: new Date(NOW),
      expiresAt: new Date(new Date(NOW).getTime() + 120_000),
    });
    expect((await gate.ask({ ...ASK, arguments: { n: 2 } }, nobody)).outcome).toBe("pending");
    expect((await gate.ask({ ...ASK, arguments: { n: 3 } }, nobody)).outcome).toBe("limit");

    // A grant is used in the name of this gateway process.
    await store.decideApproval(
      first.approvalId ?? "",
      { action: "deny", approver: "bob" },
      new Date(NOW),
    );
    const waiting = gate.ask({ ...ASK, arguments: { n: 4 }, waitSeconds: 30 }, nobody);
    let pending: Approval[] = [];
    while (pending.length < 2) {
      await settle();
      pending = await store.listApprovals({ status: "pending" });
    }
    const latest = pending.find(
      (candidate) => JSON.stringify(candidate.argsRedacted) === JSON.stringify({ n: 4 }),
    );
    if (latest === undefined) {
      throw new Error("no approval is pending");
    }
    await store.decideApproval(
      latest.id,
      { action: "approve", approver: "bob", grantTtlSeconds: 60, forbidSelfApproval: true },
      new Date(NOW),
    );
    expect(await waiting).toEqual({ outcome: "granted", approvalId: latest.id });
    expect(await store.getApproval(latest.id)).toMatchObject({
      status: "consumed",
      consumedByInstance: INSTANCE,
    });
    proxy.end();
    await running;
  });
});

describe("run: approval notifications", () => {
  const POSTGRES = CONFIG_TEXT.replace(
    "driver: memory",
    "driver: postgres\n  url: postgres://localhost/x",
  );
  const WEBHOOK = "https://hooks.example.test/services/T000/B000/not-a-real-credential";
  const ASK = {
    tool: "write_file",
    arguments: { path: "/tmp/x", token: "s3cr3t" },
    ruleId: "reviewed",
    policyHash: "a".repeat(64),
    reason: undefined,
    waitSeconds: 0,
    approvers: undefined,
  };
  const nobody = { signal: new AbortController().signal, onRequested: () => Promise.resolve(true) };

  type Fetch = NonNullable<RunDeps["fetch"]>;
  interface Posted {
    readonly url: string;
    readonly body: unknown;
    readonly text: string;
    readonly init: Parameters<Fetch>[1];
  }

  interface Gateway {
    readonly store: Store;
    readonly posted: Posted[];
    readonly process: ReturnType<typeof fakeProcess>;
    readonly gate: ApprovalGate | undefined;
    ask(args?: Record<string, unknown>): Promise<ApprovalAnswer>;
    end(): Promise<number>;
    /** The log records about notifications. */
    notices(): Record<string, unknown>[];
  }

  /** A gateway with the memory store standing in for the database, and a webhook that records. */
  async function gateway(
    approval: string,
    answer: (posted: Posted) => ReturnType<Fetch> = () => Promise.resolve({ status: 200 }),
    config = POSTGRES,
  ): Promise<Gateway> {
    const store = createMemoryStore();
    const proxy = fakeProxy();
    const posted: Posted[] = [];
    const process = fakeProcess({
      startProxy: proxy.start,
      openStore: () => store,
      fetch: (url, init) => {
        const request = { url, init, text: init.body, body: JSON.parse(init.body) as unknown };
        posted.push(request);
        return answer(request);
      },
    });
    const running = runCommand(
      { config: files.config(`${config}approval:\n${approval}`, POLICY), ...NO_COMMAND },
      process.deps,
    );
    await settle();
    const gate = proxy.started[0]?.approvals;
    return {
      store,
      posted,
      process,
      gate,
      ask: async (args: Record<string, unknown> = ASK.arguments) => {
        if (gate === undefined) {
          throw new Error("the proxy was given nobody to ask");
        }
        return gate.ask({ ...ASK, arguments: args }, nobody);
      },
      end: async () => {
        proxy.end();
        return running;
      },
      notices: () => process.logs().filter((record) => record["component"] === "notify"),
    };
  }

  it("AW-29 posts to the configured webhook when an approval is created, in the slack format by default", async () => {
    const g = await gateway(`  notify:\n    webhook_url: ${WEBHOOK}\n`);
    const answer = await g.ask();
    expect(answer.outcome).toBe("pending");
    expect(g.posted).toHaveLength(1);
    expect(g.posted[0]?.url).toBe(WEBHOOK);
    expect(g.posted[0]?.body).toEqual({
      text:
        "Approval needed: `write_file` on `demo` requested by `alice` (rule `reviewed`). " +
        `http://127.0.0.1:8787/approvals/${String(answer.approvalId)}`,
    });
    expect(await g.end()).toBe(0);
    // Delivered: nothing to warn about, and the address of the webhook is in no record.
    expect(g.notices()).toEqual([]);
    expect(g.process.stderr()).not.toContain("hooks.example.test");
  });

  it("uses the format, the address of the interface and the time limit of the configuration", async () => {
    const g = await gateway(
      `  ttl_seconds: 120\n  notify:\n    webhook_url: ${WEBHOOK}\n    format: json\n` +
        "    ui_base_url: https://ops.example.test/chaperone/\n    timeout_ms: 1\n",
      // Never answers: only the time limit ends it.
      (posted) =>
        new Promise((_resolve, reject) => {
          posted.init.signal.addEventListener("abort", () => {
            reject(new Error("aborted"));
          });
        }),
    );
    const answer = await g.ask();
    expect(g.posted[0]?.body).toEqual({
      id: answer.approvalId,
      actor: "alice",
      upstream: "demo",
      tool: "write_file",
      rule_id: "reviewed",
      reason: null,
      expires_at: new Date(new Date(NOW).getTime() + 120_000).toISOString(),
      url: `https://ops.example.test/chaperone/approvals/${String(answer.approvalId)}`,
    });
    await vi.waitFor(() => {
      expect(g.notices()).toMatchObject([
        {
          level: "warn",
          approval: answer.approvalId,
          reason: "timeout",
          msg: "approval notification not delivered: the approval is pending all the same",
        },
      ]);
    });
    await g.end();
  });

  it("NT-03 NT-04 sends the arguments only when the configuration says so, and then redacted", async () => {
    const without = await gateway(`  notify:\n    webhook_url: ${WEBHOOK}\n    format: json\n`);
    await without.ask();
    expect(without.posted[0]?.body).not.toHaveProperty("args");
    expect(without.posted[0]?.text).not.toContain("/tmp/x");
    await without.end();

    const included = await gateway(
      `  notify:\n    webhook_url: ${WEBHOOK}\n    format: json\n    include_args: true\n`,
    );
    await included.ask();
    expect(included.posted[0]?.body).toMatchObject({
      args: { path: "/tmp/x", token: "[REDACTED]" },
      args_truncated: false,
    });
    expect(included.posted[0]?.text).not.toContain("s3cr3t");
    await included.end();
  });

  it("AW-31 posts once for identical calls, and again for another call", async () => {
    const g = await gateway(`  notify:\n    webhook_url: ${WEBHOOK}\n`);
    const first = await g.ask();
    expect(await g.ask()).toEqual(first);
    expect(g.posted).toHaveLength(1);
    await g.ask({ path: "/tmp/y" });
    expect(g.posted).toHaveLength(2);
    await g.end();
  });

  it.each([
    ["answers 500", () => Promise.resolve({ status: 500 }), { reason: "status", status: 500 }],
    [
      "refuses the connection",
      () => Promise.reject(new TypeError(`fetch failed: ${WEBHOOK}`)),
      { reason: "network" },
    ],
    [
      "throws",
      () => {
        throw new Error(`no route to ${WEBHOOK}`);
      },
      { reason: "network" },
    ],
  ] as const)(
    "AW-30 a webhook that %s is a warning: the call is answered as pending and the gateway runs on",
    async (_name, answer, logged) => {
      const g = await gateway(`  notify:\n    webhook_url: ${WEBHOOK}\n`, answer);
      const asked = await g.ask();
      expect(asked.outcome).toBe("pending");
      expect(await g.store.getApproval(asked.approvalId ?? "")).toMatchObject({
        status: "pending",
      });
      await vi.waitFor(() => {
        expect(g.notices()).toMatchObject([
          { level: "warn", approval: asked.approvalId, ...logged },
        ]);
      });
      expect(g.posted).toHaveLength(1);
      expect(await g.end()).toBe(0);
      expect(g.process.exits).toEqual([]);
      expect(g.process.stderr()).not.toContain("hooks.example.test");
    },
  );

  it("AW-30 a webhook that never answers holds back neither the call nor the next one", async () => {
    const g = await gateway(
      `  notify:\n    webhook_url: ${WEBHOOK}\n    timeout_ms: 5\n`,
      (posted) =>
        new Promise((_resolve, reject) => {
          posted.init.signal.addEventListener("abort", () => {
            reject(new Error("aborted"));
          });
        }),
    );
    // Both are answered while neither notification has been.
    expect((await g.ask()).outcome).toBe("pending");
    expect((await g.ask({ path: "/tmp/y" })).outcome).toBe("pending");
    expect(g.posted).toHaveLength(2);
    // Stopping waits for them no longer than their own time limit.
    expect(await g.end()).toBe(0);
    expect(g.notices().map((record) => record["reason"])).toEqual(["timeout", "timeout"]);
  });

  it("logs a delivered notification at the debug level only", async () => {
    const g = await gateway(
      `  notify:\n    webhook_url: ${WEBHOOK}\n`,
      () => Promise.resolve({ status: 204 }),
      `${POSTGRES}logging:\n  level: debug\n`,
    );
    const asked = await g.ask();
    await g.end();
    expect(g.notices()).toMatchObject([
      {
        level: "debug",
        approval: asked.approvalId,
        status: 204,
        msg: "approval notification sent",
      },
    ]);
  });

  it("sends nothing after the gateway has stopped", async () => {
    const g = await gateway(`  notify:\n    webhook_url: ${WEBHOOK}\n`);
    await g.end();
    // The store is closed by then; whatever the gate answers, nobody is told.
    await g.ask();
    expect(g.posted).toEqual([]);
  });

  it.each([
    ["no notification section", "  wait_seconds: 5\n"],
    ["a section without a webhook", "  notify:\n    format: json\n"],
  ])("posts nothing with %s", async (_name, approval) => {
    const g = await gateway(approval, () => {
      throw new Error("nothing should be posted");
    });
    expect((await g.ask()).outcome).toBe("pending");
    await g.end();
    expect(g.posted).toEqual([]);
    expect(g.notices()).toEqual([]);
  });

  it("posts nothing with the memory store, which keeps no approvals", async () => {
    const g = await gateway(
      `  notify:\n    webhook_url: ${WEBHOOK}\n`,
      () => {
        throw new Error("nothing should be posted");
      },
      CONFIG_TEXT,
    );
    expect(g.gate).toBeUndefined();
    await g.end();
    expect(g.posted).toEqual([]);
  });

  it("uses the fetch of the platform unless it is given another", async () => {
    const real = globalThis.fetch;
    const urls: string[] = [];
    globalThis.fetch = ((url: string) => {
      urls.push(url);
      return Promise.resolve(new Response(null, { status: 204 }));
    }) as typeof fetch;
    try {
      const store = createMemoryStore();
      const proxy = fakeProxy();
      const process = fakeProcess({ startProxy: proxy.start, openStore: () => store });
      const running = runCommand(
        {
          config: files.config(
            `${POSTGRES}approval:\n  notify:\n    webhook_url: ${WEBHOOK}\n`,
            POLICY,
          ),
          ...NO_COMMAND,
        },
        process.deps,
      );
      await settle();
      await proxy.started[0]?.approvals?.ask(ASK, nobody);
      proxy.end();
      await running;
      expect(urls).toEqual([WEBHOOK]);
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe("run: the store", () => {
  const POSTGRES = CONFIG_TEXT.replace(
    "driver: memory",
    "driver: postgres\n  url: postgres://gateway:hunter2@db.internal/audit",
  );

  function storeAt(
    version: number | StoreError,
    closes: { count: number } = { count: 0 },
  ): (selection: StoreSelection) => Store {
    return () => ({
      ...createMemoryStore(),
      schemaVersion: () =>
        typeof version === "number" ? Promise.resolve(version) : Promise.reject(version),
      close: () => {
        closes.count += 1;
        return Promise.resolve();
      },
    });
  }

  it("opens the store the configuration names, before the policy is watched or the upstream started", async () => {
    const order: string[] = [];
    const opened: StoreSelection[] = [];
    const proxy = fakeProxy();
    const watch = fakePolicyWatch();
    const process = fakeProcess({
      startProxy: (options) => {
        order.push("proxy");
        return proxy.start(options);
      },
      watchPolicy: (options) => {
        order.push("watch");
        return watch.start(options);
      },
      openStore: (selection) => {
        order.push("store");
        opened.push(selection);
        return storeAt(2)(selection);
      },
    });
    const running = runCommand({ config: files.config(POSTGRES), ...NO_COMMAND }, process.deps);
    await settle();

    expect(order).toEqual(["store", "watch", "proxy"]);
    expect(opened).toEqual([
      { driver: "postgres", url: "postgres://gateway:hunter2@db.internal/audit" },
    ]);
    proxy.end();
    expect(await running).toBe(0);
  });

  it.each([
    [
      0,
      "the database schema is older than this version of chaperone needs: run 'chaperone db migrate'",
    ],
    [3, "the database schema is newer than this version of chaperone: upgrade chaperone"],
  ])(
    "CL-12 exits 78 and says what to do when the schema is at version %i, and starts nothing",
    async (version, msg) => {
      const closes = { count: 0 };
      const proxy = fakeProxy();
      const watch = fakePolicyWatch();
      const process = fakeProcess({
        startProxy: proxy.start,
        watchPolicy: watch.start,
        openStore: storeAt(version, closes),
      });

      const code = await runCommand(
        { config: files.config(POSTGRES), ...NO_COMMAND },
        process.deps,
      );

      expect(code).toBe(78);
      expect(process.logs()).toEqual([
        {
          level: "error",
          time: NOW,
          instance: INSTANCE,
          component: "run",
          schema: version,
          expected: 2,
          msg,
        },
      ]);
      expect(process.stdout()).toBe("");
      expect(proxy.started).toEqual([]);
      expect(watch.started).toEqual([]);
      expect(process.handlers()).toBe(0);
      expect(closes.count).toBe(1);
    },
  );

  it("CL-32 exits 1 when the database cannot be used, naming the reason and never the URL", async () => {
    for (const [error, record] of [
      [new StoreError("unavailable"), { reason: "unavailable" }],
      [new StoreError("timeout", { sqlState: "57014" }), { reason: "timeout", sqlState: "57014" }],
    ] as const) {
      const closes = { count: 0 };
      const proxy = fakeProxy();
      const process = fakeProcess({ startProxy: proxy.start, openStore: storeAt(error, closes) });

      const code = await runCommand(
        { config: files.config(POSTGRES), ...NO_COMMAND },
        process.deps,
      );

      expect(code).toBe(1);
      expect(process.logs()).toEqual([
        {
          level: "error",
          time: NOW,
          instance: INSTANCE,
          component: "run",
          ...record,
          msg: "the database of the store cannot be used",
        },
      ]);
      expect(process.stderr()).not.toMatch(/hunter2|db\.internal/);
      expect(proxy.started).toEqual([]);
      expect(closes.count).toBe(1);
    }
  });

  it("exits 78 for a store.url that is not a PostgreSQL URL, without repeating it", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const deps: RunDeps = { ...process.deps };
    delete (deps as { openStore?: unknown }).openStore;
    const file = files.config(
      CONFIG_TEXT.replace("driver: memory", "driver: postgres\n  url: mysql://u:hunter2@h/db"),
    );

    expect(await runCommand({ config: file, ...NO_COMMAND }, deps)).toBe(78);

    expect(process.logs()).toEqual([
      {
        level: "error",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        reason: "invalid_url",
        msg: "the store cannot be opened: check store.url",
      },
    ]);
    expect(process.stderr()).not.toContain("hunter2");
    expect(proxy.started).toEqual([]);
  });

  it("opens the memory store by default when the configuration names it", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const deps: RunDeps = { ...process.deps };
    delete (deps as { openStore?: unknown }).openStore;
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, deps);
    await settle();
    expect(proxy.started).toHaveLength(1);
    proxy.end();
    expect(await running).toBe(0);
  });

  it("does not hide an error that is not the store's, when opening it or when asking its version", async () => {
    const opening = fakeProcess({
      openStore: () => {
        throw new TypeError("opening");
      },
    });
    await expect(
      runCommand({ config: files.config(), ...NO_COMMAND }, opening.deps),
    ).rejects.toThrow("opening");

    const closes = { count: 0 };
    const asking = fakeProcess({
      openStore: storeAt(new RangeError("asking") as never, closes),
    });
    await expect(
      runCommand({ config: files.config(), ...NO_COMMAND }, asking.deps),
    ).rejects.toThrow("asking");
    expect(closes.count).toBe(1);
  });

  it("closes the store when the gateway ends, however it ends", async () => {
    // After the upstream is gone.
    const closes = { count: 0 };
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start, openStore: storeAt(2, closes) });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();
    expect(closes.count).toBe(0);
    proxy.end();
    await running;
    expect(closes.count).toBe(1);

    // When the upstream could not be started.
    const failed = fakeProcess({
      startProxy: () => Promise.reject(new UpstreamStartError("spawn failed", "ENOENT")),
      openStore: storeAt(2, closes),
    });
    expect(await runCommand({ config: files.config(), ...NO_COMMAND }, failed.deps)).toBe(1);
    expect(closes.count).toBe(2);

    // When the policy file cannot be watched.
    const unwatched = fakeProcess({
      watchPolicy: () => {
        throw new Error("cannot watch");
      },
      openStore: storeAt(2, closes),
    });
    expect(await runCommand({ config: files.config(), ...NO_COMMAND }, unwatched.deps)).toBe(1);
    expect(closes.count).toBe(3);
  });
});

describe("run: the policy", () => {
  function call(name: string, args?: unknown): unknown {
    return {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, ...(args === undefined ? {} : { arguments: args }) },
    };
  }

  async function enforcerOf(
    config = CONFIG_TEXT,
  ): Promise<{ enforce: ToolCallEnforcer; hash: string; end: () => Promise<number> }> {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const file = files.config(config, POLICY);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    const enforce = proxy.started[0]?.enforce;
    if (enforce === undefined) {
      throw new Error("the proxy was started without an enforcer");
    }
    return {
      enforce,
      hash: loadPolicy(join(file, "..", "policy.yaml")).hash,
      end: () => {
        proxy.end();
        return running;
      },
    };
  }

  it("gives the proxy an enforcer that applies the policy file", async () => {
    const { enforce, hash, end } = await enforcerOf();
    const allowed = enforce(call("echo", { text: "hi" }));
    expect(allowed).toMatchObject({ outcome: "forward", ruleId: "echo", policyHash: hash });
    expect(enforce(call("shell", {}))).toEqual({
      outcome: "deny",
      text: "Blocked by policy (rule: no-shell).",
      ruleId: "no-shell",
      cause: "rule",
      policyHash: hash,
      call: { tool: "shell", arguments: {} },
    });
    expect(enforce(call("other", {}))).toMatchObject({ outcome: "deny", ruleId: "__default__" });
    expect(enforce(call("echo", []))).toMatchObject({ outcome: "malformed" });
    expect(await end()).toBe(0);
  });

  it("denies a call that requires approval with the memory store, and has a human asked with the postgres store", async () => {
    const memory = await enforcerOf();
    expect(memory.enforce(call("write_file", {}))).toMatchObject({
      outcome: "deny",
      ruleId: "reviewed",
      text: "approvals require the postgres store",
    });
    await memory.end();
    const postgres = await enforcerOf(
      CONFIG_TEXT.replace("driver: memory", "driver: postgres\n  url: postgres://localhost/x"),
    );
    // The wait is the configured one, because the rule sets none.
    expect(postgres.enforce(call("write_file", {}))).toMatchObject({
      outcome: "approval",
      ruleId: "reviewed",
      approval: { waitSeconds: 45 },
    });
    await postgres.end();
  });

  it("gives the proxy a filter that hides what the policy file denies outright, within the configured size", async () => {
    const list = {
      jsonrpc: "2.0",
      id: 1,
      result: { tools: [{ name: "shell" }, { name: "echo" }, { name: "other" }] },
    };
    async function filteringOf(config: string, policy: string): Promise<unknown> {
      const proxy = fakeProxy();
      const process = fakeProcess({ startProxy: proxy.start });
      const file = files.config(config, policy);
      const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
      await settle();
      const filtering = proxy.started[0]?.filterToolsList?.(list);
      proxy.end();
      expect(await running).toBe(0);
      return filtering;
    }
    const hash = policyOf(POLICY).hash;

    const filtering = (await filteringOf(CONFIG_TEXT, POLICY)) as { line: Uint8Array };
    expect(filtering).toMatchObject({
      outcome: "replace",
      hidden: 2,
      shown: 1,
      unchecked: 0,
      policyHash: hash,
    });
    expect(new TextDecoder().decode(filtering.line)).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"}]}}',
    );

    expect(await filteringOf(`${CONFIG_TEXT}limits:\n  max_message_bytes: 60\n`, POLICY)).toEqual({
      outcome: "relay",
      reason: "too_large",
      policyHash: hash,
    });

    const showAll = POLICY.replace("rules:", "settings:\n  hide_denied_tools: false\nrules:");
    expect(await filteringOf(CONFIG_TEXT, showAll)).toEqual({
      outcome: "relay",
      reason: "disabled",
      policyHash: policyOf(showAll).hash,
    });
  });

  it("takes the limits on the tool name and on what is forwarded from the configuration", async () => {
    const defaults = await enforcerOf();
    expect(defaults.enforce(call("echo".padEnd(256, "o"), {}))).toMatchObject({
      outcome: "forward",
    });
    expect(defaults.enforce(call("echo".padEnd(257, "o"), {}))).toMatchObject({
      outcome: "malformed",
      problem: "name_too_long",
    });
    await defaults.end();

    const strict = await enforcerOf(
      `${CONFIG_TEXT}limits:\n  max_tool_name_length: 4\n  max_message_bytes: 120\n`,
    );
    expect(strict.enforce(call("echo", {}))).toMatchObject({ outcome: "forward" });
    expect(strict.enforce(call("echoo", {}))).toMatchObject({ outcome: "malformed" });
    expect(strict.enforce(call("echo", { text: "a".repeat(120) }))).toMatchObject({
      outcome: "deny",
      cause: "too_large",
    });
    await strict.end();
  });
});

describe("run: reloading the policy", () => {
  const ECHO_ONLY = `version: 1
default: deny
rules:
  - id: echo-only
    tool: echo
    action: allow
`;
  const NO_WATCH = CONFIG_TEXT.replace(
    "path: ./policy.yaml",
    "path: ./policy.yaml\n  watch: false",
  );
  const LIST = {
    jsonrpc: "2.0",
    id: 1,
    result: { tools: [{ name: "shell" }, { name: "echo" }, { name: "write_file" }] },
  };

  function call(name: string): unknown {
    return { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } };
  }

  interface Running {
    readonly policyFile: string;
    readonly enforce: ToolCallEnforcer;
    readonly filter: ToolsListFilter;
    readonly watch: ReturnType<typeof fakePolicyWatch>;
    readonly process: ReturnType<typeof fakeProcess>;
    /** Reads the policy file again, as the watcher would after a change. */
    check(): unknown;
    /** The log records of the `policy` component, without the fixed fields. */
    policyLogs(): Record<string, unknown>[];
    end(): Promise<number>;
  }

  async function start(config = CONFIG_TEXT): Promise<Running> {
    const proxy = fakeProxy();
    const watch = fakePolicyWatch();
    const process = fakeProcess({ startProxy: proxy.start, watchPolicy: watch.start });
    const file = files.config(config, POLICY);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    const options = proxy.started[0];
    if (options?.filterToolsList === undefined) {
      throw new Error("the proxy was started without a filter");
    }
    return {
      policyFile: join(file, "..", "policy.yaml"),
      enforce: options.enforce,
      filter: options.filterToolsList,
      watch,
      process,
      check: () => watch.started[0]?.check(),
      policyLogs: () =>
        process
          .logs()
          .filter((record) => record["component"] === "policy")
          .map(({ time, instance, component, ...rest }) => {
            expect([time, instance, component]).toEqual([NOW, INSTANCE, "policy"]);
            return rest;
          }),
      end: () => {
        proxy.end();
        return running;
      },
    };
  }

  function shown(filter: ToolsListFilter): string {
    const filtering = filter(LIST);
    return filtering.outcome === "replace" ? new TextDecoder().decode(filtering.line) : "relayed";
  }

  it("watches the policy file of the configuration, before the upstream is started", async () => {
    const order: string[] = [];
    const proxy = fakeProxy();
    const watch = fakePolicyWatch();
    const process = fakeProcess({
      startProxy: (options) => {
        order.push("proxy");
        return proxy.start(options);
      },
      watchPolicy: (options) => {
        order.push("watch");
        return watch.start(options);
      },
    });
    const file = files.config(CONFIG_TEXT, POLICY);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();

    expect(order).toEqual(["watch", "proxy"]);
    expect(watch.started.map((options) => options.path)).toEqual([join(file, "..", "policy.yaml")]);
    // The delays are the watcher's own.
    expect(watch.started[0]?.debounceMs).toBeUndefined();
    expect(watch.started[0]?.maxDelayMs).toBeUndefined();
    expect(watch.closes()).toBe(0);
    proxy.end();
    expect(await running).toBe(0);
    expect(watch.closes()).toBe(1);
  });

  it("names, at startup, the policy in force by then when the file changed while the upstream was starting", async () => {
    const proxy = fakeProxy();
    const watch = fakePolicyWatch();
    const file = files.config(CONFIG_TEXT, POLICY);
    const process = fakeProcess({
      startProxy: (options) => {
        writeFileSync(join(file, "..", "policy.yaml"), ECHO_ONLY);
        expect(watch.started[0]?.check()).toMatchObject({ outcome: "accepted" });
        return proxy.start(options);
      },
      watchPolicy: watch.start,
    });
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();

    expect(process.logs().find((record) => record["msg"] === "gateway started")).toMatchObject({
      policy: policyOf(ECHO_ONLY).hash,
      watch: true,
    });
    expect(proxy.started[0]?.enforce(call("shell"))).toMatchObject({ ruleId: "__default__" });
    proxy.end();
    expect(await running).toBe(0);
  });

  it("HR-01 HR-04 HR-11 TL-12 a changed file decides the next calls and the next lists, and is logged with both hashes", async () => {
    const gateway = await start();
    const before = policyOf(POLICY).hash;
    const after = policyOf(ECHO_ONLY).hash;
    expect(gateway.enforce(call("shell"))).toMatchObject({
      ruleId: "no-shell",
      policyHash: before,
    });
    expect(shown(gateway.filter)).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"},{"name":"write_file"}]}}',
    );

    writeFileSync(gateway.policyFile, ECHO_ONLY);
    // Nothing changes before the file is read again.
    expect(gateway.enforce(call("shell"))).toMatchObject({
      ruleId: "no-shell",
      policyHash: before,
    });
    expect(gateway.check()).toEqual({ outcome: "accepted", previousHash: before, hash: after });

    expect(gateway.enforce(call("shell"))).toMatchObject({
      outcome: "deny",
      ruleId: "__default__",
      policyHash: after,
    });
    expect(gateway.enforce(call("echo"))).toMatchObject({
      outcome: "forward",
      ruleId: "echo-only",
      policyHash: after,
    });
    // One policy feeds both: the list follows the same file as the calls.
    expect(shown(gateway.filter)).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"}]}}',
    );
    expect(gateway.filter(LIST)).toMatchObject({ policyHash: after });

    gateway.watch.started[0]?.onReload({ outcome: "accepted", previousHash: before, hash: after });
    expect(gateway.policyLogs()).toEqual([
      { level: "info", previous: before, policy: after, msg: "policy reloaded" },
    ]);
    await gateway.end();
  });

  it("HR-02 HR-03 HR-07 HR-08 a file that is invalid or gone changes nothing and is logged as an error; a valid one afterwards is loaded", async () => {
    const gateway = await start();
    const before = policyOf(POLICY).hash;
    const report = (): void => {
      gateway.watch.started[0]?.onReload(gateway.check() as PolicyReload);
    };

    writeFileSync(gateway.policyFile, POLICY.replace("default: deny", "default: allow # marker"));
    report();
    expect(gateway.enforce(call("shell"))).toMatchObject({
      ruleId: "no-shell",
      policyHash: before,
    });
    expect(gateway.enforce(call("other"))).toMatchObject({ outcome: "deny", policyHash: before });

    rmSync(gateway.policyFile);
    report();
    expect(gateway.enforce(call("echo"))).toMatchObject({ outcome: "forward", policyHash: before });
    expect(shown(gateway.filter)).toBe(
      '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"},{"name":"write_file"}]}}',
    );

    expect(gateway.policyLogs()).toEqual([
      {
        level: "error",
        reason: "invalid",
        problems: [`${gateway.policyFile}:2:1: default: must be deny`],
        problemCount: 1,
        policy: before,
        msg: "policy file rejected: the policy in force stays in force",
      },
      {
        level: "error",
        reason: "invalid",
        problems: [`${gateway.policyFile}: policy file not found`],
        problemCount: 1,
        policy: before,
        msg: "policy file rejected: the policy in force stays in force",
      },
    ]);
    expect(gateway.process.stderr()).not.toContain("marker");

    // Written next to the file and renamed over it, as editors and deployments do.
    writeFileSync(`${gateway.policyFile}.tmp`, ECHO_ONLY);
    renameSync(`${gateway.policyFile}.tmp`, gateway.policyFile);
    report();
    expect(gateway.enforce(call("shell"))).toMatchObject({
      ruleId: "__default__",
      policyHash: policyOf(ECHO_ONLY).hash,
    });
    expect(gateway.policyLogs()[2]).toMatchObject({ level: "info", msg: "policy reloaded" });
    await gateway.end();
  });

  it("does not parse or replace anything when the file still holds the policy in force", async () => {
    const gateway = await start();
    const hash = policyOf(POLICY).hash;
    writeFileSync(gateway.policyFile, POLICY);
    expect(gateway.check()).toEqual({ outcome: "unchanged", hash });
    gateway.watch.started[0]?.onReload({ outcome: "unchanged", hash });
    expect(gateway.policyLogs()).toEqual([]);
    await gateway.end();

    const verbose = await start(`${CONFIG_TEXT}logging:\n  level: debug\n`);
    verbose.watch.started[0]?.onReload({ outcome: "unchanged", hash });
    expect(verbose.policyLogs()).toEqual([
      {
        level: "debug",
        policy: hash,
        msg: "policy file read again: it holds the policy in force",
      },
    ]);
    await verbose.end();
  });

  it("HR-09 with policy.watch off nothing watches the file, and says so at startup", async () => {
    const gateway = await start(NO_WATCH);
    expect(gateway.watch.started).toEqual([]);
    expect(
      gateway.process.logs().find((record) => record["msg"] === "gateway started"),
    ).toMatchObject({ watch: false });

    writeFileSync(gateway.policyFile, ECHO_ONLY);
    expect(gateway.enforce(call("shell"))).toMatchObject({
      ruleId: "no-shell",
      policyHash: policyOf(POLICY).hash,
    });
    expect(await gateway.end()).toBe(0);
    expect(gateway.watch.closes()).toBe(0);
  });

  it("exits 1 without starting the upstream when the policy file cannot be watched", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({
      startProxy: proxy.start,
      watchPolicy: () => {
        throw Object.assign(new Error("secret-marker"), { name: "WatchError" });
      },
    });
    const file = files.config(CONFIG_TEXT, POLICY);

    expect(await runCommand({ config: file, ...NO_COMMAND }, process.deps)).toBe(1);

    expect(proxy.started).toEqual([]);
    expect(process.handlers()).toBe(0);
    expect(process.stdout()).toBe("");
    expect(process.logs()).toEqual([
      {
        level: "error",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        error: "WatchError",
        msg: "the policy file cannot be watched for changes: fix that or set policy.watch to false",
      },
    ]);
    expect(process.stderr()).not.toContain("secret-marker");
  });

  it("logs an error, with the policy that stays in force, when watching stops working", async () => {
    const gateway = await start();
    gateway.watch.started[0]?.onWatchFailed();
    expect(gateway.policyLogs()).toEqual([
      {
        level: "error",
        policy: policyOf(POLICY).hash,
        msg: "the policy file can no longer be watched: changes to it have no effect until the gateway is restarted",
      },
    ]);
    expect(gateway.enforce(call("echo"))).toMatchObject({ outcome: "forward" });
    await gateway.end();
  });

  it("stops watching when the upstream could not be started", async () => {
    const watch = fakePolicyWatch();
    const process = fakeProcess({
      startProxy: () => Promise.reject(new UpstreamStartError("ENOENT")),
      watchPolicy: watch.start,
    });
    const file = files.config(CONFIG_TEXT, POLICY);
    expect(await runCommand({ config: file, ...NO_COMMAND }, process.deps)).toBe(1);
    expect(watch.closes()).toBe(1);
  });

  it("watches with fs.watch by default, and stops when the gateway ends", async () => {
    const proxy = fakeProxy();
    const deps: RunDeps = { ...fakeProcess({ startProxy: proxy.start }).deps };
    delete (deps as { watchPolicy?: unknown }).watchPolicy;
    const file = files.config(CONFIG_TEXT, POLICY);
    const running = runCommand({ config: file, ...NO_COMMAND }, deps);
    await settle();
    proxy.end();
    expect(await running).toBe(0);
  });
});

describe("run: how it ends", () => {
  interface Ending {
    readonly code: number;
    readonly last: Record<string, unknown>;
    readonly stdout: string;
  }

  async function endWith(
    exit: Partial<Omit<ProxyExit, "upstream">> & { upstream?: Partial<UpstreamExit> },
  ): Promise<Ending> {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();
    proxy.end(exit);
    const code = await running;
    expect(process.handlers()).toBe(0);
    return { code, last: process.logs().at(-1) ?? {}, stdout: process.stdout() };
  }

  it("UP-12 exits 0 once the upstream is gone after the client closed its end", async () => {
    const ending = await endWith({ reason: "client_closed" });
    expect(ending).toEqual({
      code: 0,
      stdout: "",
      last: {
        level: "info",
        time: NOW,
        instance: INSTANCE,
        component: "run",
        reason: "client_closed",
        escalation: "none",
        msg: "gateway stopped",
      },
    });
  });

  it("exits 0 after a requested stop, even when the upstream had to be killed", async () => {
    const ending = await endWith({
      reason: "stopped",
      upstream: { code: null, signal: "SIGKILL", escalation: "SIGKILL" },
    });
    expect(ending.code).toBe(0);
    expect(ending.last).toMatchObject({ reason: "stopped", escalation: "SIGKILL" });
  });

  it.each([0, 1, 3, 42, 255])(
    "UP-10 exits %i when the upstream exits with that code",
    async (code) => {
      const ending = await endWith({
        reason: "upstream_exited",
        failedCalls: 2,
        upstream: { code, stopRequested: false },
      });
      expect(ending.code).toBe(code);
      expect(ending.last).toMatchObject({
        level: "error",
        code,
        signal: null,
        failedCalls: 2,
        msg: "the upstream exited",
      });
    },
  );

  it("UP-11 exits 1 when a signal ended the upstream", async () => {
    const ending = await endWith({
      reason: "upstream_exited",
      upstream: { code: null, signal: "SIGSEGV", stopRequested: false },
    });
    expect(ending.code).toBe(1);
    expect(ending.last).toMatchObject({
      code: null,
      signal: "SIGSEGV",
      msg: "the upstream exited",
    });
  });

  it.each([
    [0, 1],
    [null, 1],
    [1, 1],
    [127, 127],
  ])(
    "UP-17 reports an upstream that exits with %s before writing anything as a failure to start, exit %i",
    async (upstreamCode, expected) => {
      const ending = await endWith({
        reason: "upstream_exited",
        upstream: {
          code: upstreamCode,
          signal: upstreamCode === null ? "SIGKILL" : null,
          stopRequested: false,
          producedOutput: false,
        },
      });
      expect(ending.code).toBe(expected);
      expect(ending.last).toMatchObject({
        level: "error",
        code: upstreamCode,
        msg: "the upstream failed to start: it exited without writing anything to stdout",
      });
    },
  );

  it("exits 1 when the upstream could not be stopped", async () => {
    const ending = await endWith({
      reason: "stopped",
      upstream: { code: null, signal: null, escalation: "SIGKILL", abandoned: true },
    });
    expect(ending.code).toBe(1);
    expect(ending.last).toMatchObject({
      level: "error",
      msg: "the upstream could not be stopped and may still be running",
    });
  });

  it("exits 1 when the proxy failed, without logging the error's message", async () => {
    const ending = await endWith({
      reason: "failed",
      failure: new TypeError('Unexpected token in {"secret":"hunter2"}'),
      upstream: { code: 0 },
    });
    expect(ending.code).toBe(1);
    expect(ending.last).toEqual({
      level: "error",
      time: NOW,
      instance: INSTANCE,
      component: "run",
      error: "TypeError",
      msg: "the gateway failed and shut the upstream down",
    });
  });

  it("exits 1 when handling the upstream's output failed", async () => {
    const ending = await endWith({
      reason: "upstream_exited",
      upstream: { code: null, signal: "SIGKILL", failure: new Error("hunter2") },
    });
    expect(ending.code).toBe(1);
    expect(ending.last).toMatchObject({
      error: "Error",
      msg: "the gateway failed and shut the upstream down",
    });
    expect(JSON.stringify(ending.last)).not.toContain("hunter2");
  });
});

describe("run: signals", () => {
  it.each(["SIGTERM", "SIGINT", "SIGHUP"] as const)(
    "UP-14 UP-15 stops the proxy, and so the upstream, on %s",
    async (signal) => {
      const proxy = fakeProxy();
      const process = fakeProcess({ startProxy: proxy.start });
      const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
      await settle();
      expect(proxy.stops()).toBe(0);

      process.signal(signal);
      expect(proxy.stops()).toBe(1);
      expect(process.logs().at(-1)).toMatchObject({
        level: "info",
        signal,
        msg: "signal received, shutting down",
      });

      proxy.end({ reason: "stopped" });
      expect(await running).toBe(0);
      expect(process.stdout()).toBe("");
    },
  );

  it("acts on the first signal only", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();

    process.signal("SIGINT");
    process.signal("SIGINT");
    process.signal("SIGTERM");

    expect(proxy.stops()).toBe(1);
    expect(
      process.logs().filter((record) => record["msg"] === "signal received, shutting down"),
    ).toHaveLength(1);
    proxy.end({ reason: "stopped" });
    await running;
  });

  it("stops an upstream that was still starting when the signal arrived", async () => {
    const proxy = fakeProxy();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const process = fakeProcess({
      startProxy: async (options) => {
        await gate;
        return proxy.start(options);
      },
    });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();

    process.signal("SIGTERM");
    expect(proxy.stops()).toBe(0);
    release();
    await settle();
    expect(proxy.stops()).toBe(1);

    proxy.end({ reason: "stopped" });
    expect(await running).toBe(0);
  });

  it("stops listening for signals once it has ended", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();
    expect(process.handlers()).toBe(4);
    proxy.end();
    await running;

    process.signal("SIGTERM");
    expect(process.handlers()).toBe(0);
    expect(proxy.stops()).toBe(0);
  });
});

describe("run: errors nobody handled", () => {
  it("logs the kind of error and where, never its message, and exits 1 at once", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();

    process.fatal(new SyntaxError('Unexpected token in {"password":"hunter2"}'));

    expect(process.exits).toEqual([1]);
    const record = process.logs().at(-1);
    expect(record).toMatchObject({
      level: "error",
      error: "SyntaxError",
      msg: "unexpected error, exiting",
    });
    expect((record?.["stack"] as string[]).length).toBeGreaterThan(0);
    for (const frame of record?.["stack"] as string[]) {
      expect(frame).toMatch(/^at /);
    }
    expect(process.stderr()).not.toContain("hunter2");
    expect(process.stdout()).toBe("");
    proxy.end();
    await running;
  });

  it.each([
    ["a string", "hunter2", "string"],
    ["undefined", undefined, "undefined"],
    [
      "an error without a stack",
      Object.assign(new Error("hunter2"), { stack: undefined }),
      "Error",
    ],
  ])("copes with %s thrown instead of an error", async (_label, thrown, name) => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();

    process.fatal(thrown);

    expect(process.exits).toEqual([1]);
    expect(process.logs().at(-1)).toMatchObject({ error: name, stack: [] });
    expect(process.stderr()).not.toContain("hunter2");
    proxy.end();
    await running;
  });
});

describe("run: logging", () => {
  const EVENTS: [ProxyEvent, Record<string, unknown>][] = [
    [
      { type: "dropped", from: "upstream", reason: "unsolicited_response", bytes: 51 },
      {
        level: "warn",
        from: "upstream",
        reason: "unsolicited_response",
        bytes: 51,
        msg: "message dropped",
      },
    ],
    [
      { type: "dropped", from: "client", reason: "tools_call_notification" },
      { level: "warn", from: "client", reason: "tools_call_notification", msg: "message dropped" },
    ],
    [
      { type: "refused", reason: "batch", code: -32600 },
      { level: "warn", reason: "batch", code: -32600, msg: "message refused" },
    ],
    [
      { type: "forward_failed", answered: true },
      { level: "error", answered: true, msg: "message could not be written to the upstream" },
    ],
    [
      { type: "client_output_closed" },
      { level: "info", msg: "the client closed its end of the output" },
    ],
    [
      { type: "client_stalled" },
      {
        level: "warn",
        msg: "the client stopped reading: output still owed to it was discarded",
      },
    ],
    [
      { type: "calls_failed", count: 3 },
      { level: "error", count: 3, msg: "the upstream ended with tool calls unanswered" },
    ],
    [
      {
        type: "call_decided",
        decision: "require_approval",
        ruleId: "reviewed",
        cause: undefined,
        policyHash: "abc",
      },
      {
        level: "info",
        decision: "require_approval",
        rule: "reviewed",
        policy: "abc",
        msg: "tool call decided",
      },
    ],
    [
      { type: "approval_requested", approvalId: "00000000-0000-4000-8000-0000000000a1" },
      {
        level: "info",
        approval: "00000000-0000-4000-8000-0000000000a1",
        msg: "approval requested: the tool call is held",
      },
    ],
    [
      {
        type: "approval_settled",
        outcome: "granted",
        approvalId: "00000000-0000-4000-8000-0000000000a1",
      },
      {
        level: "info",
        outcome: "granted",
        approval: "00000000-0000-4000-8000-0000000000a1",
        msg: "approval settled for a held tool call",
      },
    ],
    [
      { type: "approval_settled", outcome: "limit", approvalId: undefined },
      { level: "info", outcome: "limit", msg: "approval settled for a held tool call" },
    ],
    [
      {
        type: "call_decided",
        decision: "allow",
        ruleId: "read-only",
        cause: undefined,
        policyHash: "abc",
      },
      {
        level: "info",
        decision: "allow",
        rule: "read-only",
        policy: "abc",
        msg: "tool call decided",
      },
    ],
    [
      {
        type: "call_decided",
        decision: "deny",
        ruleId: "__error__",
        cause: "failure",
        policyHash: undefined,
      },
      {
        level: "info",
        decision: "deny",
        rule: "__error__",
        cause: "failure",
        msg: "tool call decided",
      },
    ],
    [
      { type: "call_completed", outcome: "forwarded_tool_error", resultBytes: 120 },
      {
        level: "debug",
        outcome: "forwarded_tool_error",
        resultBytes: 120,
        msg: "tool call completed",
      },
    ],
    [
      { type: "call_completed", outcome: "not_forwarded", resultBytes: undefined },
      { level: "debug", outcome: "not_forwarded", msg: "tool call completed" },
    ],
    [
      { type: "tools_list_filtered", hidden: 2, shown: 5, unchecked: 0, policyHash: "abc" },
      {
        level: "debug",
        hidden: 2,
        shown: 5,
        unchecked: 0,
        policy: "abc",
        msg: "tool list filtered",
      },
    ],
    [
      { type: "tools_list_filtered", hidden: 0, shown: 3, unchecked: 1, policyHash: "abc" },
      {
        level: "warn",
        hidden: 0,
        shown: 3,
        unchecked: 1,
        policy: "abc",
        msg: "tool list filtered: items without a name were left in it",
      },
    ],
    [
      { type: "tools_list_unfiltered", reason: "unexpected_shape", policyHash: "abc" },
      {
        level: "warn",
        reason: "unexpected_shape",
        policy: "abc",
        msg: "tool list relayed without hiding denied tools",
      },
    ],
    [
      { type: "tools_list_unfiltered", reason: "failure", policyHash: undefined },
      {
        level: "warn",
        reason: "failure",
        msg: "tool list relayed without hiding denied tools",
      },
    ],
    [
      { type: "era_detected", era: "modern" },
      { level: "info", era: "modern", msg: "protocol era detected" },
    ],
    [
      { type: "era_assumed", era: "legacy" },
      {
        level: "warn",
        era: "legacy",
        msg: "tool call without a handshake or a protocol version: treated as a legacy request",
      },
    ],
  ];

  it("PX-17 logs what the proxy reports to stderr, as JSON lines with the fixed fields, and nothing to stdout", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const file = files.config(`${CONFIG_TEXT}logging:\n  level: trace\n`);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    const before = process.logs().length;

    for (const [event] of EVENTS) {
      proxy.started[0]?.onEvent?.(event);
    }

    expect(process.logs().slice(before)).toEqual(
      EVENTS.map(([, fields]) => ({
        level: fields["level"],
        time: NOW,
        instance: INSTANCE,
        component: "proxy",
        ...fields,
      })),
    );
    expect(process.stdout()).toBe("");
    for (const line of process.stderr().split("\n").slice(0, -1)) {
      expect(() => JSON.parse(line) as unknown).not.toThrow();
    }
    proxy.end();
    await running;
  });

  it("writes nothing below the configured level", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const file = files.config(`${CONFIG_TEXT}logging:\n  level: error\n`);
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    for (const [event] of EVENTS) {
      proxy.started[0]?.onEvent?.(event);
    }
    process.signal("SIGTERM");
    proxy.end({ reason: "stopped" });
    await running;

    expect(process.logs().map((record) => record["level"])).toEqual(["error", "error"]);
  });

  it("uses a random instance id and the system clock by default", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess();
    const { env, cwd, stdin, stdout, onSignal, onFatal, exit } = process.deps;
    const clock = vi.spyOn(Date, "now").mockReturnValue(4242);
    const running = runCommand(
      { config: files.config(), ...NO_COMMAND },
      {
        env,
        cwd,
        stdin,
        stdout,
        stderr: process.stderrStream,
        onSignal,
        onFatal,
        exit,
        startProxy: proxy.start,
      },
    );
    await settle();
    proxy.end();
    await running;
    clock.mockRestore();

    const records = process.logs();
    expect(records.length).toBeGreaterThan(0);
    const instances = new Set(records.map((record) => record["instance"]));
    expect(instances.size).toBe(1);
    expect([...instances][0]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    for (const record of records) {
      expect(record["time"]).toBe(4242);
    }
  });

  it("drops log records, and counts them, while the reader of stderr is not keeping up", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();
    const before = process.logs().length;

    // Nobody reads stderr any more: what is written piles up in the stream.
    process.stderrStream.pause();
    process.stderrStream.cork();
    process.stderrStream.write(`${"x".repeat(1_048_576)}\n`);
    for (let count = 0; count < 5000; count += 1) {
      proxy.started[0]?.onEvent?.({ type: "dropped", from: "client", reason: "oversized" });
    }
    expect(process.stderrStream.writableLength).toBe(1_048_577);

    process.stderrStream.uncork();
    process.stderrStream.resume();
    await settle();
    proxy.end();
    await running;

    const records = process.logs().slice(before);
    expect(records).toMatchObject([
      { component: "logging", dropped: 5000 },
      { component: "run", msg: "gateway stopped" },
    ]);
  });

  it("carries on when stdout or stderr report an error", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();

    const broken = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
    expect(() => process.stderrStream.emit("error", broken)).not.toThrow();
    expect(() => process.stdoutStream.emit("error", broken)).not.toThrow();
    expect(process.exits).toEqual([]);

    proxy.end();
    expect(await running).toBe(0);
  });
});

describe("run: the audit trail", () => {
  const POSTGRES = CONFIG_TEXT.replace(
    "driver: memory",
    "driver: postgres\n  url: postgres://gateway:hunter2@db.internal/audit",
  );
  const ALLOW_FAILURES = `${CONFIG_TEXT}audit:\n  on_failure: allow\n`;
  const CONTEXT = {
    requestId: 7,
    clientName: "claude-desktop",
    clientVersion: undefined,
    protocolVersion: "2025-11-25",
    traceId: undefined,
  };
  const ALLOWED = {
    decision: "allow",
    ruleId: "echo",
    policyHash: undefined,
    tool: "echo",
    evaluated: true,
    arguments: { text: "hi", api_key: "sk-123456" },
    reason: undefined,
  } as const;

  /** Ids `00000000-0000-4000-8000-0000000000NN`, counting from 10. */
  function ids(): () => string {
    let next = 10;
    return () => {
      next += 1;
      return `00000000-0000-4000-8000-${String(next).padStart(12, "0")}`;
    };
  }

  /** A store that keeps events in memory and can be made to refuse them. */
  function failingStore(refuse: { now: boolean }): { store: Store; closes: { count: number } } {
    const memory = createMemoryStore();
    const closes = { count: 0 };
    return {
      closes,
      store: {
        ...memory,
        appendAudit: (event) =>
          refuse.now ? Promise.reject(new StoreError("unavailable")) : memory.appendAudit(event),
        close: () => {
          closes.count += 1;
          return Promise.resolve();
        },
      },
    };
  }

  it("AU-14 records the start before the upstream is started, and the stop with how the gateway ended", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({
      newAuditId: ids(),
      osUser: () => "svc-agent",
      startProxy: (options) => {
        // The start is already on record when the upstream is about to be started.
        expect(process.auditEvents().map((event) => event["event_type"])).toEqual([
          "gateway_start",
        ]);
        return proxy.start(options);
      },
    });
    const file = files.config(CONFIG_TEXT, POLICY);
    const hash = loadPolicy(join(file, "..", "policy.yaml")).hash;
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    proxy.end({ reason: "upstream_exited", upstream: { code: 3, stopRequested: false } });
    expect(await running).toBe(3);

    const nothing = {
      client_name: null,
      client_version: null,
      protocol_version: null,
      call_id: null,
      request_id: null,
      tool: null,
      args_redacted: null,
      args_truncated: null,
      args_fingerprint: null,
      decision: null,
      rule_id: null,
      approval_id: null,
      decided_by: null,
      outcome: null,
      duration_ms: null,
      result_bytes: null,
      trace_id: null,
    };
    const who = {
      ts: new Date(NOW).toISOString(),
      gateway_instance: INSTANCE,
      actor: "alice",
      os_user: "svc-agent",
      upstream: "demo",
      policy_hash: hash,
    };
    const [start, stop] = process.auditEvents();
    expect(process.auditEvents()).toEqual([
      {
        ...nothing,
        ...who,
        seq: 1,
        id: "00000000-0000-4000-8000-000000000011",
        event_type: "gateway_start",
        detail: { version: VERSION, store: "memory", on_failure: "deny", policy_watch: true },
        prev_hash: null,
        hash: expect.stringMatching(/^[0-9a-f]{64}$/) as string,
      },
      {
        ...nothing,
        ...who,
        seq: 2,
        id: "00000000-0000-4000-8000-000000000012",
        event_type: "gateway_stop",
        detail: { reason: "upstream_exited", exit_code: 3 },
        prev_hash: start?.["hash"],
        hash: expect.stringMatching(/^[0-9a-f]{64}$/) as string,
      },
    ]);
    expect(stop?.["hash"]).not.toBe(start?.["hash"]);
    expect(process.stdout()).toBe("");
  });

  it("records the stop of a gateway whose upstream never started", async () => {
    const process = fakeProcess({
      startProxy: () => Promise.reject(new UpstreamStartError("spawn failed", "ENOENT")),
    });
    expect(await runCommand({ config: files.config(), ...NO_COMMAND }, process.deps)).toBe(1);
    expect(process.auditEvents().map((event) => [event["event_type"], event["detail"]])).toEqual([
      ["gateway_start", expect.any(Object)],
      ["gateway_stop", { reason: "start_failed", exit_code: 1 }],
    ]);
  });

  it("AU-18 writes every event to stderr with the memory store, whatever the log level, and nothing to stdout", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start, osUser: () => "svc-agent" });
    const quiet = `${CONFIG_TEXT}logging:\n  level: error\n`;
    const running = runCommand(
      { config: files.config(quiet, POLICY), ...NO_COMMAND },
      process.deps,
    );
    await settle();
    const audit = proxy.started[0]?.audit;
    const ticket = await audit?.decided(CONTEXT, ALLOWED);
    expect(ticket).toEqual({ proceed: true });
    await audit?.completed(ticket ?? { proceed: false }, { end: "forwarded_ok", resultBytes: 99 });
    proxy.end();
    expect(await running).toBe(0);

    // Nothing but the events: the level lets no other record through.
    expect(process.logs()).toEqual([]);
    const events = process.auditEvents();
    expect(events.map((event) => event["event_type"])).toEqual([
      "gateway_start",
      "call_decision",
      "call_completed",
      "gateway_stop",
    ]);
    expect(events[1]).toMatchObject({
      actor: "alice",
      os_user: "svc-agent",
      upstream: "demo",
      gateway_instance: INSTANCE,
      client_name: "claude-desktop",
      protocol_version: "2025-11-25",
      request_id: "n:7",
      tool: "echo",
      decision: "allow",
      rule_id: "echo",
      // AU-08: redacted by the configuration's rules before it is written anywhere.
      args_redacted: { text: "hi", api_key: "[REDACTED]" },
      args_truncated: false,
    });
    expect(events[2]).toMatchObject({
      call_id: events[1]?.["call_id"],
      outcome: "forwarded_ok",
      result_bytes: 99,
      duration_ms: 0,
    });
    expect(process.stderr()).not.toContain("sk-123456");
    expect(process.stdout()).toBe("");
    for (const line of process.stderr().split("\n").slice(0, -1)) {
      expect(JSON.parse(line)).toMatchObject({
        level: "info",
        time: NOW,
        instance: INSTANCE,
        component: "audit",
        msg: "audit event",
      });
    }
  });

  it("uses the redaction options of the configuration", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const config = `${CONFIG_TEXT}audit:\n  max_arg_bytes: 100\n  redact_keys: ["^text$"]\n  redact_values: off\n`;
    const running = runCommand(
      { config: files.config(config, POLICY), ...NO_COMMAND },
      process.deps,
    );
    await settle();
    await proxy.started[0]?.audit.decided(CONTEXT, {
      ...ALLOWED,
      arguments: { text: "hi", header: "Bearer abcdefghijklmnopqrstuvwxyz", long: "x".repeat(100) },
    });
    proxy.end();
    await running;
    expect(process.auditEvents()[1]).toMatchObject({
      args_redacted: {
        text: "[REDACTED]",
        // No value pattern is applied: the configuration turned them off.
        header: "Bearer abcdefghijklmnopqrstuvwxyz",
        long: "[TRUNCATED 100 bytes]",
      },
      args_truncated: true,
    });
  });

  it("keeps the events of a postgres store out of stderr", async () => {
    const proxy = fakeProxy();
    const refuse = { now: false };
    const { store } = failingStore(refuse);
    const process = fakeProcess({ startProxy: proxy.start, openStore: () => store });
    const running = runCommand({ config: files.config(POSTGRES), ...NO_COMMAND }, process.deps);
    await settle();
    await proxy.started[0]?.audit.decided(CONTEXT, ALLOWED);
    proxy.end();
    expect(await running).toBe(0);
    expect(process.auditEvents()).toEqual([]);
    expect(process.stderr()).not.toContain("call_decision");
    expect((await store.listAudit({})).map((event) => event.eventType)).toEqual([
      "gateway_start",
      "call_decision",
      "gateway_stop",
    ]);
  });

  it("AU-11 stops an allowed call when the store refuses the decision, and logs the event whole", async () => {
    const proxy = fakeProxy();
    const refuse = { now: false };
    const { store } = failingStore(refuse);
    const process = fakeProcess({
      startProxy: proxy.start,
      openStore: () => store,
      newAuditId: ids(),
      osUser: () => "svc-agent",
    });
    const running = runCommand({ config: files.config(POSTGRES), ...NO_COMMAND }, process.deps);
    await settle();
    refuse.now = true;
    expect(await proxy.started[0]?.audit.decided(CONTEXT, ALLOWED)).toEqual({ proceed: false });

    const errors = process.logs().filter((record) => record["level"] === "error");
    expect(errors).toEqual([
      {
        level: "error",
        time: NOW,
        instance: INSTANCE,
        component: "audit",
        reason: "unavailable",
        event: expect.objectContaining({
          id: "00000000-0000-4000-8000-000000000013",
          call_id: "00000000-0000-4000-8000-000000000012",
          ts: new Date(NOW).toISOString(),
          event_type: "call_decision",
          gateway_instance: INSTANCE,
          actor: "alice",
          os_user: "svc-agent",
          upstream: "demo",
          tool: "echo",
          decision: "allow",
          rule_id: "echo",
          args_redacted: { text: "hi", api_key: "[REDACTED]" },
          outcome: null,
        }) as unknown,
        msg: "audit event could not be recorded",
      },
    ]);
    expect(process.stderr()).not.toContain("sk-123456");
    expect(process.stderr()).not.toContain("hunter2");
    refuse.now = false;
    proxy.end();
    expect(await running).toBe(0);
  });

  it("AU-12 lets the call through with audit.on_failure allow, says so at startup, and logs the event", async () => {
    const proxy = fakeProxy();
    const refuse = { now: false };
    const { store } = failingStore(refuse);
    const process = fakeProcess({ startProxy: proxy.start, openStore: () => store });
    const config = `${POSTGRES}audit:\n  on_failure: allow\n`;
    const running = runCommand({ config: files.config(config), ...NO_COMMAND }, process.deps);
    await settle();
    expect(process.logs()[0]).toEqual({
      level: "warn",
      time: NOW,
      instance: INSTANCE,
      component: "run",
      msg: "audit.on_failure is allow: tool calls the policy allows are forwarded even when they cannot be recorded in the audit trail",
    });
    refuse.now = true;
    expect(await proxy.started[0]?.audit.decided(CONTEXT, ALLOWED)).toEqual({ proceed: true });
    expect(process.logs().at(-1)).toMatchObject({
      level: "error",
      component: "audit",
      reason: "unavailable",
      event: { event_type: "call_decision", decision: "allow", tool: "echo" },
      msg: "audit event could not be recorded",
    });
    proxy.end();
    expect(await running).toBe(0);
    // The stop could not be recorded either: it is in the log instead.
    expect(process.logs().at(-1)).toMatchObject({
      level: "error",
      event: { event_type: "gateway_stop" },
    });
  });

  it("does not say anything about audit.on_failure when it denies", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, process.deps);
    await settle();
    expect(process.stderr()).not.toContain("on_failure is allow");
    proxy.end();
    await running;
  });

  it("exits 1 without starting the upstream when its start cannot be recorded", async () => {
    const { store, closes } = failingStore({ now: true });
    const watch = fakePolicyWatch();
    const process = fakeProcess({ openStore: () => store, watchPolicy: watch.start });
    expect(await runCommand({ config: files.config(POSTGRES), ...NO_COMMAND }, process.deps)).toBe(
      1,
    );
    expect(
      process.logs().map((record) => [record["level"], record["component"], record["msg"]]),
    ).toEqual([
      ["error", "audit", "audit event could not be recorded"],
      ["error", "run", "the start of the gateway could not be recorded in the audit trail"],
      ["error", "audit", "audit event could not be recorded"],
    ]);
    expect(process.logs()[2]).toMatchObject({
      event: { event_type: "gateway_stop", detail: { reason: "audit_unavailable", exit_code: 1 } },
    });
    expect(closes.count).toBe(1);
    expect(watch.closes()).toBe(1);
    expect(process.handlers()).toBe(0);
  });

  it("starts all the same with audit.on_failure allow", async () => {
    const proxy = fakeProxy();
    const { store } = failingStore({ now: true });
    const process = fakeProcess({ startProxy: proxy.start, openStore: () => store });
    const config = `${POSTGRES}audit:\n  on_failure: allow\n`;
    const running = runCommand({ config: files.config(config), ...NO_COMMAND }, process.deps);
    await settle();
    expect(proxy.started).toHaveLength(1);
    proxy.end();
    expect(await running).toBe(0);
  });

  it("HR-03 HR-04 HR-11 records each change of policy, accepted or rejected, and later events carry the new hash", async () => {
    const proxy = fakeProxy();
    const watch = fakePolicyWatch();
    const process = fakeProcess({ startProxy: proxy.start, watchPolicy: watch.start });
    const file = files.config(CONFIG_TEXT, POLICY);
    const policyFile = join(file, "..", "policy.yaml");
    const before = policyOf(POLICY).hash;
    const running = runCommand({ config: file, ...NO_COMMAND }, process.deps);
    await settle();
    const watching = watch.started[0];
    if (watching === undefined) {
      throw new Error("the policy file is not watched");
    }
    const reload = (): void => {
      watching.onReload(watching.check());
    };

    // The same bytes again: nothing changed, nothing to record.
    reload();
    writeFileSync(policyFile, "version: 1\ndefault: allow\nrules: []\n");
    reload();
    const changed = POLICY.replace("id: no-shell", "id: never-shell");
    const after = policyOf(changed).hash;
    writeFileSync(policyFile, changed);
    reload();
    // A decision that comes without a hash is recorded under the policy in force.
    await proxy.started[0]?.audit.decided(CONTEXT, { ...ALLOWED, decision: "deny" });
    proxy.end();
    expect(await running).toBe(0);

    const events = process.auditEvents();
    expect(
      events.map((event) => [event["event_type"], event["outcome"], event["policy_hash"]]),
    ).toEqual([
      ["gateway_start", null, before],
      ["policy_reload", "rejected", before],
      ["policy_reload", "accepted", after],
      ["call_decision", null, after],
      ["gateway_stop", null, after],
    ]);
    expect(events[1]?.["detail"]).toEqual({
      reason: "invalid",
      problems: [expect.stringContaining("policy.yaml:2:") as string],
      problem_count: 1,
    });
    expect(events[2]?.["detail"]).toEqual({ previous_policy_hash: before });
    expect(events[2]).toMatchObject({
      actor: "alice",
      upstream: "demo",
      gateway_instance: INSTANCE,
    });
  });

  it("records the user the process runs as, and nothing when the system has none to give", async () => {
    const proxy = fakeProxy();
    const real = fakeProcess({ startProxy: proxy.start });
    const running = runCommand({ config: files.config(), ...NO_COMMAND }, real.deps);
    await settle();
    proxy.end();
    await running;
    expect(real.auditEvents()[0]?.["os_user"]).toBe(userInfo().username);

    const unknown = fakeProcess({
      startProxy: () => Promise.reject(new Error("not started")),
      osUser: () => {
        throw new Error("no such user");
      },
    });
    await runCommand({ config: files.config(), ...NO_COMMAND }, unknown.deps);
    expect(unknown.auditEvents()[0]?.["os_user"]).toBeNull();
  });

  it("dates events with the system clock and names them with random ids by default", async () => {
    const proxy = fakeProxy();
    const process = fakeProcess({ startProxy: proxy.start });
    // Everything the process gives, except a clock.
    const deps = Object.fromEntries(
      Object.entries(process.deps).filter(([name]) => name !== "now"),
    ) as unknown as RunDeps;
    vi.useFakeTimers({ toFake: ["Date"], now: NOW + 77 });
    const running = runCommand({ config: files.config(ALLOW_FAILURES), ...NO_COMMAND }, deps);
    await settle();
    proxy.end();
    await running;
    const [start, stop] = process.auditEvents();
    vi.useRealTimers();
    expect(start?.["ts"]).toBe(new Date(NOW + 77).toISOString());
    expect(start?.["id"]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(stop?.["id"]).not.toBe(start?.["id"]);
  });
});
