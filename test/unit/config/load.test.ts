import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import type { ConfigIssue, FileReader, GatewayConfig } from "../../../src/config/index.js";
import {
  ConfigError,
  describeExpected,
  loadConfig,
  decodeText,
  MAX_FILE_BYTES,
  readFileBytes,
  readTextFile,
} from "../../../src/config/index.js";

const scratch = mkdtempSync(join(tmpdir(), "config-test-"));
let counter = 0;

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

function write(text: string | Uint8Array, name = "chaperone.config.yaml"): string {
  counter += 1;
  const directory = join(scratch, `case-${String(counter)}`);
  mkdirSync(directory);
  const file = join(directory, name);
  writeFileSync(file, text);
  return file;
}

const MINIMAL = `version: 1
upstream:
  name: demo
  command: server
policy:
  path: ./policy.yaml
actor:
  id: alice
store:
  driver: memory
`;

interface LoadOptions {
  readonly env?: Record<string, string | undefined>;
  readonly upstreamCommand?: readonly string[];
}

function load(text: string, options: LoadOptions = {}): GatewayConfig {
  return loadConfig({
    path: write(text),
    env: options.env ?? {},
    ...(options.upstreamCommand === undefined ? {} : { upstreamCommand: options.upstreamCommand }),
  });
}

function failure(run: () => unknown): ConfigError {
  try {
    run();
  } catch (error) {
    if (error instanceof ConfigError) {
      return error;
    }
    throw error;
  }
  throw new Error("expected a ConfigError");
}

function issuesOf(text: string, options: LoadOptions = {}): readonly ConfigIssue[] {
  return failure(() => load(text, options)).issues;
}

/** The minimal configuration with one line replaced or added. */
function minimalWith(replacements: Record<string, string>, extra = ""): string {
  let text = MINIMAL;
  for (const [from, to] of Object.entries(replacements)) {
    if (!text.includes(from)) {
      throw new Error(`the minimal configuration has no ${from}`);
    }
    text = text.replace(from, to);
  }
  return text + extra;
}

describe("loadConfig: valid files", () => {
  it("CF-01 loads a minimal configuration and applies the defaults", () => {
    const file = write(MINIMAL);
    const directory = join(file, "..");
    expect(loadConfig({ path: file, env: {} })).toEqual({
      file,
      upstream: {
        name: "demo",
        command: "server",
        args: [],
        env: {},
        cwd: undefined,
        startTimeoutMs: 10_000,
        shutdownGraceMs: 3000,
      },
      policy: { path: join(directory, "policy.yaml"), watch: true },
      actor: { id: "alice" },
      store: { driver: "memory" },
      approval: {
        waitSeconds: 45,
        ttlSeconds: 900,
        grantTtlSeconds: 300,
        forbidSelfApproval: true,
        maxPending: 50,
        notify: undefined,
      },
      audit: {
        onFailure: "deny",
        hashChain: true,
        maxArgBytes: 8192,
        redactKeys: [],
        redactValues: "default",
      },
      limits: { maxMessageBytes: 4_194_304, maxToolNameLength: 256 },
      logging: { level: "info" },
    } satisfies GatewayConfig);
  });

  it("CF-02 loads a complete configuration", () => {
    const text = `version: 1

upstream:
  name: postgres
  command: npx
  args: ["-y", "some-postgres-mcp-server"]
  env:
    DATABASE_URL: \${APP_DATABASE_URL}
  cwd: .
  start_timeout_ms: 5000
  shutdown_grace_ms: 0

policy:
  path: /etc/chaperone/policy.yaml
  watch: false

actor:
  id: \${CHAPERONE_ACTOR}

store:
  driver: postgres
  url: \${CHAPERONE_DATABASE_URL}

approval:
  wait_seconds: 30
  ttl_seconds: 600
  grant_ttl_seconds: 120
  forbid_self_approval: false
  max_pending: 5
  notify:
    webhook_url: \${CHAPERONE_WEBHOOK_URL}
    format: json
    ui_base_url: http://127.0.0.1:9999
    include_args: true
    timeout_ms: 1000

audit:
  on_failure: allow
  hash_chain: false
  max_arg_bytes: 1024
  redact_keys:
    - "ssn"
  redact_values: ["\\\\d{16}"]

limits:
  max_message_bytes: 1048576
  max_tool_name_length: 64

logging:
  level: debug
`;
    const file = write(text);
    const config = loadConfig({
      path: file,
      env: {
        APP_DATABASE_URL: "postgres://app",
        CHAPERONE_ACTOR: "bob",
        CHAPERONE_DATABASE_URL: "postgres://audit",
        CHAPERONE_WEBHOOK_URL: "https://hooks.example/x",
      },
    });
    expect(config).toEqual({
      file,
      upstream: {
        name: "postgres",
        command: "npx",
        args: ["-y", "some-postgres-mcp-server"],
        env: { DATABASE_URL: "postgres://app" },
        cwd: join(file, ".."),
        startTimeoutMs: 5000,
        shutdownGraceMs: 0,
      },
      policy: { path: "/etc/chaperone/policy.yaml", watch: false },
      actor: { id: "bob" },
      store: { driver: "postgres", url: "postgres://audit" },
      approval: {
        waitSeconds: 30,
        ttlSeconds: 600,
        grantTtlSeconds: 120,
        forbidSelfApproval: false,
        maxPending: 5,
        notify: {
          webhookUrl: "https://hooks.example/x",
          format: "json",
          uiBaseUrl: "http://127.0.0.1:9999",
          includeArgs: true,
          timeoutMs: 1000,
        },
      },
      audit: {
        onFailure: "allow",
        hashChain: false,
        maxArgBytes: 1024,
        redactKeys: ["ssn"],
        redactValues: ["\\d{16}"],
      },
      limits: { maxMessageBytes: 1_048_576, maxToolNameLength: 64 },
      logging: { level: "debug" },
    } satisfies GatewayConfig);
  });

  it("applies the defaults of the notification section when only part of it is given", () => {
    const config = load(minimalWith({}, "approval:\n  notify: {}\n"));
    expect(config.approval.notify).toEqual({
      webhookUrl: undefined,
      format: "slack",
      uiBaseUrl: "http://127.0.0.1:8787",
      includeArgs: false,
      timeoutMs: 3000,
    });
  });

  it.each(["off", "default"])("accepts audit.redact_values: %s", (value) => {
    expect(load(minimalWith({}, `audit:\n  redact_values: ${value}\n`)).audit.redactValues).toBe(
      value,
    );
  });

  it("CF-19 accepts approval.wait_seconds: 0", () => {
    expect(load(minimalWith({}, "approval:\n  wait_seconds: 0\n")).approval.waitSeconds).toBe(0);
  });

  it("accepts approval.wait_seconds up to one day", () => {
    expect(load(minimalWith({}, "approval:\n  wait_seconds: 86400\n")).approval.waitSeconds).toBe(
      86_400,
    );
  });

  it("CF-22 resolves a relative policy path against the configuration file, not the working directory", () => {
    const file = write(minimalWith({ "./policy.yaml": "../shared/policy.yaml" }));
    const config = loadConfig({ path: file, env: {}, cwd: "/somewhere/else" });
    expect(config.policy.path).toBe(join(file, "..", "..", "shared", "policy.yaml"));
  });

  it("resolves a relative upstream.cwd against the configuration file", () => {
    const file = write(minimalWith({ "  command: server\n": "  command: server\n  cwd: work\n" }));
    expect(loadConfig({ path: file, env: {} }).upstream.cwd).toBe(join(file, "..", "work"));
  });

  it("resolves a relative path of the configuration file against the given working directory", () => {
    const file = write(MINIMAL);
    const config = loadConfig({ path: "chaperone.config.yaml", env: {}, cwd: join(file, "..") });
    expect(config.file).toBe(file);
  });

  it("CF-23 loads a file that uses anchors and aliases", () => {
    const config = load(
      minimalWith(
        { "  command: server\n": "  command: server\n  args: &args [--stdio, --quiet]\n" },
        "audit:\n  redact_keys: *args\n",
      ),
    );
    expect(config.upstream.args).toEqual(["--stdio", "--quiet"]);
    expect(config.audit.redactKeys).toEqual(["--stdio", "--quiet"]);
  });
});

describe("loadConfig: the upstream command", () => {
  it("CF-20 lets a command given on the command line replace upstream.command and upstream.args", () => {
    const text = minimalWith({
      "  command: server\n": "  command: server\n  args: [--from-file]\n",
    });
    expect(load(text, { upstreamCommand: ["other", "--flag", "value"] }).upstream).toMatchObject({
      command: "other",
      args: ["--flag", "value"],
    });
    expect(load(text, { upstreamCommand: ["other"] }).upstream).toMatchObject({
      command: "other",
      args: [],
    });
  });

  it("CF-20 accepts a file without upstream.command when the command line gives one", () => {
    const text = minimalWith({ "  command: server\n": "" });
    expect(load(text, { upstreamCommand: ["other"] }).upstream.command).toBe("other");
  });

  it("CF-21 rejects a configuration with no command in the file or on the command line", () => {
    const text = minimalWith({ "  command: server\n": "" });
    expect(issuesOf(text)).toEqual([
      {
        path: "upstream.command",
        message: "is required unless a command is given after -- on the command line",
        line: 2,
        column: 1,
      },
    ]);
    expect(issuesOf(text, { upstreamCommand: [] })).toHaveLength(1);
    expect(issuesOf(text, { upstreamCommand: [""] })).toHaveLength(1);
  });
});

describe("loadConfig: interpolation", () => {
  it("CF-10 replaces ${VAR} in string values", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO}" });
    expect(load(text, { env: { WHO: "carol" } }).actor.id).toBe("carol");
  });

  it("CF-11 uses the default of ${VAR:-default} when the variable is not set", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO:-nobody}" });
    expect(load(text).actor.id).toBe("nobody");
  });

  it("CF-12 uses the value of ${VAR:-default} when the variable is set", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO:-nobody}" });
    expect(load(text, { env: { WHO: "carol" } }).actor.id).toBe("carol");
  });

  it("CF-13 reports a variable that is not set, by name and position", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO}" });
    expect(issuesOf(text, { env: { OTHER: "x" } })).toEqual([
      {
        path: "actor.id",
        message: "environment variable WHO is not set and the reference has no default",
        line: 8,
        column: 3,
      },
    ]);
  });

  it("reports every unset variable at once, list items included", () => {
    const text = minimalWith({
      "  command: server\n": "  command: ${CMD}\n  args: [ok, '${ARG}']\n",
    });
    expect(issuesOf(text).map((issue) => [issue.path, issue.line])).toEqual([
      ["upstream.command", 4],
      ["upstream.args[1]", 5],
    ]);
  });

  it("CF-14 does not expand a reference that comes out of a variable", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO}" });
    expect(load(text, { env: { WHO: "${OTHER}", OTHER: "nope" } }).actor.id).toBe("${OTHER}");
  });

  it("CF-15 does not interpret command substitution or backticks", () => {
    const text = minimalWith({
      "  command: server\n": "  command: server\n  args: ['$(touch /tmp/x)', '`id`', '${ARG}']\n",
    });
    expect(load(text, { env: { ARG: "$(id)" } }).upstream.args).toEqual([
      "$(touch /tmp/x)",
      "`id`",
      "$(id)",
    ]);
  });

  it("cannot change the structure of the file through a value", () => {
    const text = minimalWith({ "id: alice": "id: ${WHO}" });
    const config = load(text, { env: { WHO: "x\nstore:\n  driver: postgres\n#" } });
    expect(config.actor.id).toBe("x\nstore:\n  driver: postgres\n#");
    expect(config.store).toEqual({ driver: "memory" });
  });

  it("does not interpolate keys", () => {
    const text = minimalWith({
      "  command: server\n": "  command: server\n  env:\n    '${NAME}': value\n",
    });
    expect(load(text, { env: { NAME: "X" } }).upstream.env).toEqual({ "${NAME}": "value" });
  });

  it("does not turn an interpolated value into a number or a boolean", () => {
    const text = minimalWith({}, "approval:\n  wait_seconds: ${WAIT}\n");
    expect(issuesOf(text, { env: { WAIT: "10" } })).toEqual([
      { path: "approval.wait_seconds", message: "must be a number", line: 12, column: 3 },
    ]);
  });

  it("CF-25 never puts the value of a variable in an error message", () => {
    const secret = "S3cr3t_P4ss w0rd!";
    const env = { SECRET: secret };
    const cases = [
      minimalWith({ "name: demo": "name: ${SECRET}" }),
      minimalWith({ "driver: memory": "driver: ${SECRET}" }),
      minimalWith({ "version: 1": "version: ${SECRET}" }),
      minimalWith({}, "logging:\n  level: ${SECRET}\n"),
      minimalWith({}, "approval:\n  max_pending: ${SECRET}\n"),
      minimalWith({}, "audit:\n  redact_values: ${SECRET}\n"),
      minimalWith({}, "limits: ${SECRET}\n"),
      minimalWith({ "id: alice": "id: ${SECRET} ${MISSING}" }),
      minimalWith({ "id: alice": "id: ${SECRET} ${" }),
      minimalWith({ "  command: server\n": "  command: server\n  args: ${SECRET}\n" }),
    ];
    for (const text of cases) {
      const error = failure(() => load(text, { env }));
      expect(error.issues.length).toBeGreaterThan(0);
      expect(error.message).not.toContain(secret);
      expect(error.lines().join("\n")).not.toContain(secret);
      expect(JSON.stringify(error.issues)).not.toContain(secret);
    }
  });
});

describe("loadConfig: the addresses of the notification section", () => {
  const notify = (lines: string): string => minimalWith({}, `approval:\n  notify:\n${lines}`);

  it.each([
    "https://hooks.example.test/services/T0/B0/x",
    "http://127.0.0.1:9000/hook?room=ops#now",
    "HTTPS://HOOKS.EXAMPLE.TEST",
  ])("takes %s as a webhook", (address) => {
    expect(load(notify(`    webhook_url: "${address}"\n`)).approval.notify?.webhookUrl).toBe(
      address,
    );
  });

  it.each([
    "hooks.example.test/x",
    "ftp://hooks.example.test/x",
    "file:///var/run/hook",
    "javascript:alert(1)",
    "//hooks.example.test",
    "http://",
  ])("rejects %s as a webhook without repeating it", (address) => {
    const issues = issuesOf(notify(`    webhook_url: "${address}"\n`));
    expect(issues).toEqual([
      {
        path: "approval.notify.webhook_url",
        message: "must be an http or https address",
        line: 13,
        column: 5,
      },
    ]);
  });

  it("rejects an empty webhook address as empty, once", () => {
    expect(issuesOf(notify('    webhook_url: ""\n'))).toEqual([
      {
        path: "approval.notify.webhook_url",
        message: "must not be empty",
        line: 13,
        column: 5,
      },
    ]);
    expect(issuesOf(notify('    ui_base_url: ""\n'))).toEqual([
      {
        path: "approval.notify.ui_base_url",
        message: "must not be empty",
        line: 13,
        column: 5,
      },
    ]);
  });

  it("an address that comes from the environment is checked the same way, and never quoted", () => {
    const text = notify("    webhook_url: ${CHAPERONE_WEBHOOK_URL}\n");
    expect(
      load(text, { env: { CHAPERONE_WEBHOOK_URL: "https://hooks.example.test/s3cr3t" } }).approval
        .notify?.webhookUrl,
    ).toBe("https://hooks.example.test/s3cr3t");
    const error = failure(() => load(text, { env: { CHAPERONE_WEBHOOK_URL: "s3cr3t-not-a-url" } }));
    expect(error.issues).toEqual([
      {
        path: "approval.notify.webhook_url",
        message: "must be an http or https address",
        line: 13,
        column: 5,
      },
    ]);
    expect(error.message).not.toContain("s3cr3t");
  });

  it.each(["http://127.0.0.1:8787", "https://ops.example.test/chaperone/", "http://[::1]:8787"])(
    "takes %s as the address of the web interface",
    (address) => {
      expect(load(notify(`    ui_base_url: "${address}"\n`)).approval.notify?.uiBaseUrl).toBe(
        address,
      );
    },
  );

  it.each([
    "127.0.0.1:8787",
    "ops.example.test",
    "ftp://ops.example.test",
    "https://ops.example.test/?tab=pending",
    "https://ops.example.test/?",
    "https://ops.example.test/#pending",
    "https://ops.example.test/#",
  ])("rejects %s as the address of the web interface", (address) => {
    expect(issuesOf(notify(`    ui_base_url: "${address}"\n`))).toEqual([
      {
        path: "approval.notify.ui_base_url",
        message: "must be an http or https address without a query or a fragment",
        line: 13,
        column: 5,
      },
    ]);
  });

  it("rejects an address that is not text", () => {
    expect(issuesOf(notify("    webhook_url: 8787\n"))).toMatchObject([
      { path: "approval.notify.webhook_url", line: 13, column: 5 },
    ]);
  });
});

describe("loadConfig: invalid files", () => {
  it("CF-03 rejects an unknown key at the root, by name", () => {
    expect(issuesOf(minimalWith({}, "extra: 1\n"))).toEqual([
      { path: "extra", message: "unknown key", line: 11, column: 1 },
    ]);
  });

  it("CF-04 rejects an unknown nested key, with its path", () => {
    expect(issuesOf(minimalWith({}, "approval:\n  notify:\n    retries: 3\n"))).toEqual([
      { path: "approval.notify.retries", message: "unknown key", line: 13, column: 5 },
    ]);
    expect(
      issuesOf(minimalWith({ "  command: server\n": "  command: server\n  shell: true\n" })),
    ).toEqual([{ path: "upstream.shell", message: "unknown key", line: 5, column: 3 }]);
  });

  it("CF-05 rejects a missing version", () => {
    expect(issuesOf(minimalWith({ "version: 1\n": "" }))).toEqual([
      { path: "version", message: "is required", line: 1, column: 1 },
    ]);
  });

  it.each(["2", "0", '"1"', "1.0.0", "true"])("CF-05 rejects version: %s", (version) => {
    expect(issuesOf(minimalWith({ "version: 1": `version: ${version}` }))).toEqual([
      { path: "version", message: "must be 1", line: 1, column: 1 },
    ]);
  });

  it.each(["Demo", "my_server", "a b", '""', "x".repeat(65), "ü", "demo\\n"])(
    "CF-06 rejects upstream.name: %s",
    (name) => {
      expect(
        issuesOf(minimalWith({ "name: demo": `name: "${name}"`.replace('""""', '""') })),
      ).toEqual([
        {
          path: "upstream.name",
          message: "must be 1 to 64 characters from a-z, 0-9 and -",
          line: 3,
          column: 3,
        },
      ]);
    },
  );

  it("CF-06 rejects a missing upstream.name and accepts the longest valid one", () => {
    expect(issuesOf(minimalWith({ "  name: demo\n": "" }))).toEqual([
      { path: "upstream.name", message: "is required", line: 2, column: 1 },
    ]);
    const longest = `a-${"0".repeat(62)}`;
    expect(load(minimalWith({ "name: demo": `name: ${longest}` })).upstream.name).toBe(longest);
  });

  it("CF-07 rejects a missing or empty policy.path", () => {
    expect(issuesOf(minimalWith({ "  path: ./policy.yaml\n": "  watch: true\n" }))).toEqual([
      { path: "policy.path", message: "is required", line: 5, column: 1 },
    ]);
    expect(issuesOf(minimalWith({ "path: ./policy.yaml": 'path: ""' }))).toEqual([
      { path: "policy.path", message: "must not be empty", line: 6, column: 3 },
    ]);
    expect(issuesOf(minimalWith({ "policy:\n  path: ./policy.yaml\n": "" }))).toEqual([
      { path: "policy", message: "is required", line: 1, column: 1 },
    ]);
  });

  it("CF-08 rejects an empty or missing actor.id", () => {
    expect(issuesOf(minimalWith({ "id: alice": 'id: ""' }))).toEqual([
      { path: "actor.id", message: "must not be empty", line: 8, column: 3 },
    ]);
    expect(issuesOf(minimalWith({ "id: alice": "id: ${WHO}" }), { env: { WHO: "" } })).toEqual([
      { path: "actor.id", message: "must not be empty", line: 8, column: 3 },
    ]);
    expect(issuesOf(minimalWith({ "actor:\n  id: alice\n": "" }))).toEqual([
      { path: "actor", message: "is required", line: 1, column: 1 },
    ]);
  });

  it("CF-09 rejects the postgres store without a url", () => {
    const expected = { path: "store.url", message: "is required when store.driver is postgres" };
    expect(issuesOf(minimalWith({ "driver: memory": "driver: postgres" }))).toEqual([
      { ...expected, line: 9, column: 1 },
    ]);
    // The driver defaults to postgres, with or without a store section.
    expect(issuesOf(minimalWith({ "  driver: memory\n": "  {}\n" }))).toEqual([
      { ...expected, line: 9, column: 1 },
    ]);
    expect(issuesOf(minimalWith({ "store:\n  driver: memory\n": "" }))).toEqual([
      { ...expected, line: 1, column: 1 },
    ]);
  });

  it("accepts the postgres store with a url and rejects an empty one", () => {
    const text = minimalWith({ "driver: memory": "url: ${URL}" });
    expect(load(text, { env: { URL: "postgres://db" } }).store).toEqual({
      driver: "postgres",
      url: "postgres://db",
    });
    expect(issuesOf(text, { env: { URL: "" } })).toEqual([
      { path: "store.url", message: "must not be empty", line: 10, column: 3 },
    ]);
  });

  it("rejects an unknown store driver without repeating it", () => {
    expect(issuesOf(minimalWith({ "driver: memory": "driver: sqlite" }))).toEqual([
      { path: "store.driver", message: "must be one of: postgres, memory", line: 10, column: 3 },
    ]);
  });

  it.each([
    [
      "upstream.start_timeout_ms",
      "upstream:\n  name: demo\n  command: server\n  start_timeout_ms: 0",
      "must be at least 1",
    ],
    [
      "upstream.start_timeout_ms",
      "upstream:\n  name: demo\n  command: server\n  start_timeout_ms: -5",
      "must be at least 1",
    ],
    [
      "upstream.start_timeout_ms",
      "upstream:\n  name: demo\n  command: server\n  start_timeout_ms: 2147483648",
      "must be at most 2147483647",
    ],
    [
      "upstream.start_timeout_ms",
      "upstream:\n  name: demo\n  command: server\n  start_timeout_ms: 1.5",
      "must be an integer",
    ],
    [
      "upstream.shutdown_grace_ms",
      "upstream:\n  name: demo\n  command: server\n  shutdown_grace_ms: -1",
      "must not be negative",
    ],
    [
      "upstream.shutdown_grace_ms",
      "upstream:\n  name: demo\n  command: server\n  shutdown_grace_ms: 2147483648",
      "must be at most 2147483647",
    ],
  ])("CF-18 rejects %s out of range (%#)", (path, upstream, message) => {
    const text = MINIMAL.replace("upstream:\n  name: demo\n  command: server", upstream);
    expect(issuesOf(text)).toEqual([{ path, message, line: 5, column: 3 }]);
  });

  it.each([
    ["approval", "wait_seconds", "-1", "must not be negative"],
    ["approval", "wait_seconds", "1e400", "invalid"],
    ["approval", "wait_seconds", "86401", "must be at most 86400"],
    ["approval", "wait_seconds", "2147484", "must be at most 86400"],
    ["approval", "ttl_seconds", "0", "must be at least 1"],
    ["approval", "grant_ttl_seconds", "0", "must be at least 1"],
    ["approval", "ttl_seconds", "31622401", "must be at most 31622400"],
    ["approval", "grant_ttl_seconds", "31622401", "must be at most 31622400"],
    ["approval", "grant_ttl_seconds", "9007199254740991", "must be at most 31622400"],
    ["approval", "max_pending", "0", "must be at least 1"],
    ["approval", "max_pending", "-3", "must be at least 1"],
    ["audit", "max_arg_bytes", "0", "must be at least 1"],
    ["limits", "max_message_bytes", "0", "must be at least 1"],
    ["limits", "max_message_bytes", "-1", "must be at least 1"],
    ["limits", "max_message_bytes", "9007199254740993", "must be an integer"],
    ["limits", "max_tool_name_length", "0", "must be at least 1"],
  ])("CF-18 rejects %s.%s: %s", (section, key, value, message) => {
    const found = issuesOf(minimalWith({}, `${section}:\n  ${key}: ${value}\n`));
    expect(found).toHaveLength(1);
    if (message === "invalid") {
      // Not a finite number at all: rejected while reading the YAML.
      expect(found[0]).toMatchObject({ line: 12, column: 17 });
    } else {
      expect(found).toEqual([{ path: `${section}.${key}`, message, line: 12, column: 3 }]);
    }
  });

  it("CF-18 rejects a notification timeout of zero", () => {
    expect(issuesOf(minimalWith({}, "approval:\n  notify:\n    timeout_ms: 0\n"))).toEqual([
      { path: "approval.notify.timeout_ms", message: "must be at least 1", line: 13, column: 5 },
    ]);
  });

  it.each([
    ["upstream.args", "  args: --stdio\n", "must be a list"],
    ["upstream.args[0]", "  args: [1]\n", "must be a string", 5, 10],
    ["upstream.env", "  env: [A]\n", "must be a mapping"],
    ["upstream.env.PORT", "  env:\n    PORT: 8080\n", "must be a string", 6, 5],
    ["upstream.cwd", '  cwd: ""\n', "must not be empty"],
  ])("rejects %s of the wrong type", (path, addition, message, line = 5, column = 3) => {
    const text = minimalWith({ "  command: server\n": `  command: server\n${addition}` });
    expect(issuesOf(text)).toEqual([{ path, message, line, column }]);
  });

  it("rejects text the operating system could not take", () => {
    const text = minimalWith({
      "  command: server\n":
        '  command: "ser\\0ver"\n  args: ["a\\0b"]\n  env:\n    "A=B": x\n    OK: "v\\0"\n',
    });
    expect(issuesOf(text).map((issue) => [issue.path, issue.message])).toEqual([
      ["upstream.command", "must not contain a NUL character"],
      ["upstream.args[0]", "must not contain a NUL character"],
      ["upstream.env.A=B", "is not a valid name"],
      ["upstream.env.OK", "must not contain a NUL character"],
    ]);
  });

  it.each([
    [
      "policy.watch",
      "policy:\n  path: ./policy.yaml\n",
      "policy:\n  path: ./policy.yaml\n  watch: yes\n",
      "must be true or false",
      7,
    ],
    [
      "upstream",
      "upstream:\n  name: demo\n  command: server\n",
      "upstream: demo\n",
      "must be a mapping",
      2,
    ],
    ["actor", "actor:\n  id: alice\n", "actor: [alice]\n", "must be a mapping", 7],
  ])("rejects %s of the wrong type", (path, from, to, message, line) => {
    const found = issuesOf(minimalWith({ [from]: to }));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ path, message, line });
  });

  it.each([
    ["audit", "on_failure", "ignore", "must be one of: deny, allow"],
    ["audit", "redact_values", "none", "must be default, off or a list of patterns"],
    ["audit", "redact_values", "[1]", "must be default, off or a list of patterns"],
    ["audit", "redact_keys", '[""]', "must not be empty"],
    ["audit", "hash_chain", '"true"', "must be true or false"],
    ["logging", "level", "verbose", "must be one of: trace, debug, info, warn, error"],
    ["logging", "level", "INFO", "must be one of: trace, debug, info, warn, error"],
  ])("rejects %s.%s: %s", (section, key, value, message) => {
    const found = issuesOf(minimalWith({}, `${section}:\n  ${key}: ${value}\n`));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ message, line: 12 });
    expect(found[0]?.path?.startsWith(`${section}.${key}`)).toBe(true);
  });

  it("rejects an unknown notification format", () => {
    expect(issuesOf(minimalWith({}, "approval:\n  notify:\n    format: teams\n"))).toEqual([
      {
        path: "approval.notify.format",
        message: "must be one of: slack, json",
        line: 13,
        column: 5,
      },
    ]);
  });

  it("reports every problem of a file, each with its position", () => {
    const text = `version: 3
upstream:
  name: Demo
  command: server
  shell: true
policy: {}
actor:
  id: ""
store:
  driver: memory
`;
    expect(
      issuesOf(text)
        .map((issue) => `${String(issue.line)}: ${issue.path ?? ""}`)
        .sort(),
    ).toEqual([
      "1: version",
      "3: upstream.name",
      "5: upstream.shell",
      "6: policy.path",
      "8: actor.id",
    ]);
  });

  it.each([
    ["an empty file", ""],
    ["a list", "- 1\n"],
    ["a string", "just text\n"],
  ])("rejects %s", (_label, text) => {
    expect(issuesOf(text)).toEqual([{ message: "must be a mapping", line: 1, column: 1 }]);
  });

  it("CF-16 reports invalid YAML with its line and column", () => {
    const error = failure(() => load("version: 1\nupstream:\n  name: [demo\npolicy: x\n"));
    expect(error.issues).toEqual([
      { message: expect.stringMatching(/^invalid YAML: /) as string, line: 4, column: 1 },
    ]);
    expect(error.lines()).toEqual([
      expect.stringMatching(/chaperone\.config\.yaml:4:1: invalid YAML: /) as string,
    ]);
  });

  it("rejects a redaction pattern that cannot be used, with its place in the list", () => {
    const text = minimalWith(
      {},
      [
        "audit:",
        "  redact_keys:",
        "    - ssn",
        '    - "hunter2("',
        "  redact_values:",
        '    - "hunter2(?=x)"',
        '    - "\\\\d{16}"',
        '    - "x*"',
        "",
      ].join("\n"),
    );
    const error = failure(() => load(text));
    expect(error.issues).toEqual([
      {
        message: "is not a valid regular expression: missing closing )",
        path: "audit.redact_keys[1]",
        line: 14,
        column: 7,
      },
      {
        message: "lookahead is not supported",
        path: "audit.redact_values[0]",
        line: 16,
        column: 7,
      },
      {
        message: "matches the empty text",
        path: "audit.redact_values[2]",
        line: 18,
        column: 7,
      },
    ]);
    expect(error.message).not.toContain("hunter2");
  });

  it("rejects a redaction pattern that comes from the environment, without repeating it", () => {
    const error = failure(() =>
      load(minimalWith({}, "audit:\n  redact_keys: ['${PATTERN}']\n"), {
        env: { PATTERN: "hunter2(" },
      }),
    );
    expect(error.lines()).toEqual([
      expect.stringMatching(
        /chaperone\.config\.yaml:12:17: audit\.redact_keys\[0\]: is not a valid regular expression: missing closing \)$/,
      ) as string,
    ]);
    expect(error.message).not.toContain("hunter2");
  });

  it("rejects a list of more than 100 redaction patterns", () => {
    const list = Array.from({ length: 101 }, (_, index) => `p${String(index)}`).join(", ");
    expect(issuesOf(minimalWith({}, `audit:\n  redact_values: [${list}]\n`))).toEqual([
      {
        message: "has more than 100 patterns",
        path: "audit.redact_values",
        line: 12,
        column: 3,
      },
    ]);
  });

  it("rejects audit.max_arg_bytes too small to record that the arguments were left out", () => {
    expect(issuesOf(minimalWith({}, "audit:\n  max_arg_bytes: 18\n"))).toEqual([
      {
        message: "must be an integer of at least 19",
        path: "audit.max_arg_bytes",
        line: 12,
        column: 3,
      },
    ]);
    expect(load(minimalWith({}, "audit:\n  max_arg_bytes: 19\n")).audit.maxArgBytes).toBe(19);
  });

  it("CF-23 rejects a recursive alias", () => {
    expect(issuesOf(minimalWith({}, "audit:\n  redact_keys: &keys [a, *keys]\n"))).toEqual([
      { message: "alias refers to a collection that contains it", line: 12, column: 26 },
    ]);
  });

  it("CF-24 rejects custom YAML tags", () => {
    const found = issuesOf(minimalWith({ "id: alice": "id: !env WHO" }));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ line: 8, column: 7 });
    expect(found[0]?.message).toMatch(/tag/i);
  });
});

describe("loadConfig: reading the file", () => {
  it("CF-17 reports a file that does not exist", () => {
    const missing = join(scratch, "nowhere", "chaperone.config.yaml");
    const error = failure(() => loadConfig({ path: missing, env: {} }));
    expect(error.file).toBe(missing);
    expect(error.issues).toEqual([{ message: "configuration file not found" }]);
    expect(error.lines()).toEqual([`${missing}: configuration file not found`]);
    expect(error.name).toBe("ConfigError");
  });

  it("rejects a directory", () => {
    const error = failure(() => loadConfig({ path: scratch, env: {} }));
    expect(error.issues).toHaveLength(1);
    expect(error.issues[0]?.message).toMatch(
      /^configuration file (is not a regular file|could not be)/,
    );
  });

  it("follows a symbolic link to a regular file", () => {
    const file = write(MINIMAL);
    const link = join(file, "..", "link.yaml");
    symlinkSync(file, link);
    expect(loadConfig({ path: link, env: {} }).actor.id).toBe("alice");
  });

  it("reads a file of exactly the size limit and rejects a larger one", () => {
    const padding = (bytes: number): string =>
      `${MINIMAL}#${"x".repeat(bytes - MINIMAL.length - 2)}\n`;
    expect(load(padding(MAX_FILE_BYTES)).actor.id).toBe("alice");
    expect(issuesOf(padding(MAX_FILE_BYTES + 1))).toEqual([
      { message: `configuration file is larger than ${String(MAX_FILE_BYTES)} bytes` },
    ]);
  });

  it("rejects a file that is not valid UTF-8", () => {
    const file = write(
      Buffer.concat([Buffer.from(MINIMAL), Buffer.from([0x23, 0xff, 0xfe, 0x0a])]),
    );
    expect(failure(() => loadConfig({ path: file, env: {} })).issues).toEqual([
      { message: "configuration file is not valid UTF-8" },
    ]);
  });
});

describe("loadConfig: what the file can put in an error", () => {
  it("reports a key that holds a line feed or an escape sequence on one line", () => {
    const error = failure(() => load(minimalWith({}, '"evil\\nkey\\e[2J": 1\n')));
    expect(error.issues).toEqual([
      { path: "evil\nkey\u001b[2J", message: "unknown key", line: 11, column: 1 },
    ]);
    expect(error.lines()).toEqual([
      expect.stringMatching(
        /chaperone\.config\.yaml:11:1: evil\\x0akey\\x1b\[2J: unknown key$/,
      ) as string,
    ]);
  });
});

describe("readTextFile", () => {
  /** A file system that serves `content` in chunks and fails where the test says so. */
  function reader(
    content: Uint8Array,
    faults: Partial<Record<"open" | "stat" | "read", unknown>> = {},
    chunk = 4096,
  ): FileReader & { closed: number[] } {
    let position = 0;
    const closed: number[] = [];
    return {
      closed,
      openSync: () => {
        if ("open" in faults) {
          throw faults.open;
        }
        return 7;
      },
      fstatSync: () => {
        if ("stat" in faults) {
          throw faults.stat;
        }
        return { isFile: () => true };
      },
      readSync: (_descriptor, buffer, offset, length) => {
        if ("read" in faults) {
          throw faults.read;
        }
        const count = Math.min(chunk, length, content.length - position);
        buffer.set(content.subarray(position, position + count), offset);
        position += count;
        return count;
      },
      closeSync: (descriptor) => {
        closed.push(descriptor);
      },
    };
  }

  const text = new TextEncoder().encode("version: 1\n");
  const withCode = (code: string): Error => Object.assign(new Error(`${code}: hunter2`), { code });

  it("reads a file that arrives in several pieces, and closes it", () => {
    const fs = reader(text, {}, 3);
    expect(readTextFile("/f", "policy", fs)).toBe("version: 1\n");
    expect(fs.closed).toEqual([7]);
  });

  it("hands out the bytes as they are, and the text without a byte order mark", () => {
    const marked = Uint8Array.of(0xef, 0xbb, 0xbf, ...text);
    expect([...readFileBytes("/f", "policy", reader(marked, {}, 2))]).toEqual([...marked]);
    expect(readTextFile("/f", "policy", reader(marked))).toBe("version: 1\n");
    expect(decodeText(marked, "/f", "policy")).toBe("version: 1\n");
    expect(decodeText(new Uint8Array(0), "/f", "policy")).toBe("");
    expect(failure(() => decodeText(Uint8Array.of(0xc3, 0x28), "/f", "policy")).issues).toEqual([
      { message: "policy file is not valid UTF-8" },
    ]);
    expect(failure(() => readTextFile("/f", "policy", reader(Uint8Array.of(0xff)))).issues).toEqual(
      [{ message: "policy file is not valid UTF-8" }],
    );
  });

  it("stops reading, and closes the file, as soon as it is above the size limit", () => {
    // The file reports no size at all: only what is read counts.
    const fs = reader(new Uint8Array(MAX_FILE_BYTES + 5000), {}, 65_536);
    expect(failure(() => readTextFile("/f", "policy", fs)).issues).toEqual([
      { message: `policy file is larger than ${String(MAX_FILE_BYTES)} bytes` },
    ]);
    expect(fs.closed).toEqual([7]);
  });

  it.each([
    ["with a code", withCode("EIO"), "policy file could not be read (EIO)"],
    ["without a code", new Error("hunter2"), "policy file could not be read (unknown error)"],
    ["that is not an error", "hunter2", "policy file could not be read (unknown error)"],
    ["with a code that is not text", { code: 5 }, "policy file could not be read (unknown error)"],
  ])(
    "reports a failure to read %s, without its message, and closes the file",
    (_label, fault, message) => {
      for (const step of ["stat", "read"] as const) {
        const fs = reader(text, { [step]: fault });
        const error = failure(() => readTextFile("/f", "policy", fs));
        expect(error.issues).toEqual([{ message }]);
        expect(error.message).not.toContain("hunter2");
        expect(fs.closed).toEqual([7]);
      }
    },
  );

  it.each([
    [withCode("ENOENT"), "configuration file not found"],
    [withCode("EMFILE"), "configuration file could not be opened (EMFILE)"],
    [null, "configuration file could not be opened (unknown error)"],
  ])("reports a failure to open the file, and closes nothing", (fault, message) => {
    const fs = reader(text, { open: fault });
    expect(failure(() => readTextFile("/f", "configuration", fs)).issues).toEqual([{ message }]);
    expect(fs.closed).toEqual([]);
  });

  it("refuses what is not a regular file", () => {
    const fs: FileReader = { ...reader(text), fstatSync: () => ({ isFile: () => false }) };
    expect(failure(() => readTextFile("/f", "policy", fs)).issues).toEqual([
      { message: "policy file is not a regular file" },
    ]);
  });
});

describe("describeExpected", () => {
  it("has fixed wording for every kind of value, known or not", () => {
    expect(describeExpected("string")).toBe("must be a string");
    expect(describeExpected("record")).toBe("must be a mapping");
    expect(describeExpected("something new")).toBe("has the wrong type");
    expect(describeExpected("constructor")).toBe("has the wrong type");
  });
});
