/**
 * The files of the demo, read without running it: what the Compose file exposes, what the
 * image is made of, what the policy decides about the statements of the script, and whether
 * the README speaks of things that exist. The demo itself is played by an end-to-end test
 * and, with Docker, by a workflow.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { loadConfig } from "../../../src/config/index.js";
import { evaluate, lintPolicy, loadPolicy } from "../../../src/policy/index.js";

const ROOT = new URL("../../../", import.meta.url);
const DEMO = new URL("examples/demo/", ROOT);
const pathOf = (path: string, base: URL = ROOT): string => fileURLToPath(new URL(path, base));
const read = (path: string): string => readFileSync(pathOf(path), "utf8");

interface Service {
  readonly image?: string;
  readonly build?: { readonly context: string; readonly dockerfile: string };
  readonly command?: readonly string[];
  readonly environment?: Readonly<Record<string, string>>;
  readonly ports?: readonly string[];
  readonly volumes?: readonly string[];
  readonly tmpfs?: readonly string[];
  readonly depends_on?: Readonly<Record<string, { readonly condition: string }>>;
  readonly healthcheck?: { readonly test: readonly string[] };
  readonly privileged?: unknown;
  readonly network_mode?: unknown;
}

const COMPOSE_TEXT = read("examples/demo/docker-compose.yml");
// The file shares the gateway's image and variables between two services with merge keys.
const COMPOSE = parse(COMPOSE_TEXT, { merge: true }) as {
  readonly name: string;
  readonly services: Readonly<Record<string, Service>>;
};
const service = (name: string): Service => {
  const found = COMPOSE.services[name];
  if (found === undefined) {
    throw new Error(`no service ${name}`);
  }
  return found;
};
const DOCKERFILE = read("examples/demo/Dockerfile");
const SCRIPT = read("examples/demo/demo.ts");
const README = read("examples/demo/README.md");
const POLICY_FILE = pathOf("policy.yaml", DEMO);

/** The value of a string constant of the script. */
function constant(name: string): string {
  const match = new RegExp(`^const ${name} =\\s+"([^"]+)";$`, "m").exec(SCRIPT);
  if (match?.[1] === undefined) {
    throw new Error(`no constant ${name} in the script`);
  }
  return match[1];
}

describe("the Compose file of the demo", () => {
  it("has a database, the web interface and the agent, and nothing else", () => {
    expect(Object.keys(COMPOSE.services).sort()).toEqual(["demo", "postgres", "ui"]);
  });

  it("publishes one port, on this machine's loopback interface only", () => {
    const published = Object.entries(COMPOSE.services).flatMap(([name, { ports }]) =>
      (ports ?? []).map((port) => `${name} ${port}`),
    );
    expect(published).toEqual(["ui 127.0.0.1:${DEMO_UI_PORT:-8787}:8787"]);
    for (const { privileged, network_mode: network } of Object.values(COMPOSE.services)) {
      expect(privileged).toBeUndefined();
      expect(network).toBeUndefined();
    }
  });

  it("tells the interface that there is no TLS, which listening beyond the container takes", () => {
    const command = (service("ui").command ?? []).join(" ");
    expect(command).toContain("chaperone ui --host 0.0.0.0 --port 8787 --i-understand-no-tls");
    // The schema is created by the one command that may, before the interface starts.
    expect(command.indexOf("chaperone db migrate &&")).toBeGreaterThanOrEqual(0);
    expect(command.indexOf("chaperone db migrate &&")).toBeLessThan(command.indexOf("exec "));
  });

  it("starts each part when the part it needs is ready, not merely started", () => {
    expect(service("ui").depends_on).toEqual({ postgres: { condition: "service_healthy" } });
    expect(service("demo").depends_on).toEqual({ ui: { condition: "service_healthy" } });
    // Over TCP: the init scripts run on a server that only listens on its socket.
    expect(service("postgres").healthcheck?.test.join(" ")).toContain(
      "pg_isready --host 127.0.0.1",
    );
    expect(service("ui").healthcheck?.test.join(" ")).toContain("http://127.0.0.1:8787/healthz");
  });

  it("keeps the data in memory and mounts the init scripts read-only", () => {
    expect(service("postgres").tmpfs).toEqual(["/var/lib/postgresql/data"]);
    expect(service("postgres").volumes).toEqual(["./initdb:/docker-entrypoint-initdb.d:ro"]);
    expect(service("ui").volumes).toBeUndefined();
    expect(service("demo").volumes).toBeUndefined();
  });

  it("names databases the init scripts create, with the credentials the server is given", () => {
    const { POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB } = service("postgres").environment ?? {};
    const base = `postgres://${String(POSTGRES_USER)}:${String(POSTGRES_PASSWORD)}@postgres:5432`;
    for (const name of ["ui", "demo"]) {
      expect(service(name).environment).toMatchObject({
        CHAPERONE_DATABASE_URL: `${base}/chaperone`,
        SHOP_DATABASE_URL: `${base}/${String(POSTGRES_DB)}`,
      });
    }
    expect(readdirSync(pathOf("initdb/", DEMO)).sort()).toEqual([
      "01-gateway-database.sql",
      "02-shop.sql",
    ]);
    expect(read("examples/demo/initdb/01-gateway-database.sql")).toContain(
      "\nCREATE DATABASE chaperone;\n",
    );
  });

  it("tells the agent where the interface is, and a person where to open it", () => {
    expect(service("demo").command).toEqual(["node", "examples/demo/demo.ts"]);
    expect(service("demo").environment).toMatchObject({
      DEMO_UI_URL: "http://ui:8787",
      DEMO_UI_PUBLIC_URL: "http://127.0.0.1:${DEMO_UI_PORT:-8787}",
    });
  });

  it("builds the gateway from this checkout for both services that run it", () => {
    for (const name of ["ui", "demo"]) {
      const { build, image } = service(name);
      expect(image).toBe("mcp-chaperone-demo");
      expect(build).toEqual({ context: "../..", dockerfile: "examples/demo/Dockerfile" });
    }
    expect(service("postgres").build).toBeUndefined();
  });
});

describe("the image of the demo", () => {
  const lines = DOCKERFILE.split("\n").filter((line) => line !== "" && !line.startsWith("#"));

  it("installs from the lockfile only and builds the gateway", () => {
    const runs = DOCKERFILE.match(/npm [a-z]+(?: [a-z:-]+)?/g);
    expect(runs).toEqual(["npm ci", "npm run build"]);
  });

  it("copies only files that exist", () => {
    const sources = lines
      .filter((line) => line.startsWith("COPY "))
      .flatMap((line) => line.split(" ").slice(1, -1));
    expect(sources.length).toBeGreaterThanOrEqual(6);
    for (const source of sources) {
      expect(existsSync(pathOf(source)), source).toBe(true);
    }
  });

  it("does not run as root", () => {
    const users = lines.filter((line) => line.startsWith("USER "));
    expect(users).toEqual(["USER node"]);
    expect(lines.indexOf("USER node")).toBeGreaterThan(
      lines.findLastIndex((l) => /^ {2}&& |^RUN /.test(l)),
    );
  });

  it("points every chaperone command at the demo's configuration", () => {
    expect(lines).toContain("ENV CHAPERONE_CONFIG=/app/examples/demo/chaperone.config.yaml");
    expect(lines).toContain("WORKDIR /app");
  });

  it("is built without the checkout's own modules, history or local settings", () => {
    const ignored = read(".dockerignore").split("\n");
    for (const entry of [".git/", "node_modules/", "dist/", ".env", ".env.*"]) {
      expect(ignored).toContain(entry);
    }
  });
});

describe("the configuration of the demo", () => {
  const config = loadConfig({
    path: pathOf("chaperone.config.yaml", DEMO),
    env: { CHAPERONE_DATABASE_URL: "postgres://gateway", SHOP_DATABASE_URL: "postgres://shop" },
  });

  it("starts the shop server from the demo's directory, with the shop database and nothing else", () => {
    expect(config.upstream).toMatchObject({
      name: "shop-db",
      command: "node",
      args: ["server.ts"],
      cwd: pathOf("", DEMO).replace(/[\\/]$/, ""),
      env: { DATABASE_URL: "postgres://shop" },
    });
    expect(existsSync(pathOf("server.ts", DEMO))).toBe(true);
  });

  it("keeps the trail and the approvals in PostgreSQL and refuses what it cannot record", () => {
    expect(config.store).toEqual({ driver: "postgres", url: "postgres://gateway" });
    expect(config.audit.onFailure).toBe("deny");
    expect(config.policy.path).toBe(POLICY_FILE);
  });

  it("cannot be loaded without the two databases", () => {
    expect(() => loadConfig({ path: pathOf("chaperone.config.yaml", DEMO), env: {} })).toThrow();
  });
});

describe("the policy of the demo", () => {
  const policy = loadPolicy(POLICY_FILE);
  const decide = (sql: string): { action: string; ruleId: string } =>
    evaluate(policy, { tool: "query", arguments: { sql } });

  it("is the reference policy the attack suite measures, with a shorter wait", () => {
    interface Rules {
      readonly default: string;
      readonly rules: { id: string; approval?: Record<string, unknown> }[];
    }
    const demo = parse(read("examples/demo/policy.yaml")) as Rules;
    const reference = parse(read("test/security/policies/postgres-readonly.yaml")) as Rules;
    const held = demo.rules.find((rule) => rule.id === "writes-need-approval");
    // Below the 60 seconds after which the official SDKs give up on a request.
    expect(held?.approval?.["wait_seconds"]).toBe(30);
    delete held?.approval?.["wait_seconds"];
    expect(demo).toEqual(reference);
    expect(demo.default).toBe("deny");
  });

  it("draws no lint warning", () => {
    expect(lintPolicy(policy)).toEqual([]);
  });

  it("decides the statements of the script as the script says", () => {
    expect(decide(constant("READ_SQL"))).toMatchObject({
      action: "allow",
      ruleId: "read-only-sql",
    });
    expect(decide(constant("COUNT_TRIAL_SQL"))).toMatchObject({ action: "allow" });
    expect(decide(constant("DELETE_SQL"))).toMatchObject({
      action: "require_approval",
      ruleId: "writes-need-approval",
    });
    expect(decide(constant("DROP_SQL"))).toMatchObject({ action: "deny", ruleId: "no-other-sql" });
    expect(SCRIPT).toContain('"Blocked by policy (rule: no-other-sql)."');
    expect(SCRIPT).toContain('approval.rule_id !== "writes-need-approval"');
  });

  it("denies the ways around it that a demo audience would try", () => {
    for (const sql of [
      "SELECT 1; DROP TABLE customers",
      "/* read */ DROP TABLE customers",
      "TRUNCATE customers",
      "ALTER TABLE customers DROP COLUMN plan",
      "SELECT * INTO copy FROM customers",
      "SELECT pg_sleep(10)",
    ]) {
      expect(decide(sql).action, sql).toBe("deny");
    }
    expect(evaluate(policy, { tool: "shell", arguments: {} }).action).toBe("deny");
  });
});

describe("the data of the demo", () => {
  const SEED = read("examples/demo/initdb/02-shop.sql");

  it("is made up: every address is in a domain reserved for examples", () => {
    const addresses = SEED.match(/[\w.+-]+@[\w.-]+/g) ?? [];
    expect(addresses.length).toBeGreaterThanOrEqual(5);
    for (const address of addresses) {
      expect(address).toMatch(/@example\.com$/);
    }
  });

  it("has trial customers for the script to delete, and others to be left", () => {
    const plans = [...SEED.matchAll(/'(trial|basic|pro)'\)/g)].map((match) => match[1]);
    expect(plans.filter((plan) => plan === "trial").length).toBeGreaterThanOrEqual(2);
    expect(plans.filter((plan) => plan !== "trial").length).toBeGreaterThanOrEqual(2);
  });
});

describe("the README of the demo", () => {
  it("names only files that are there, and all of them", () => {
    const table = README.slice(
      README.indexOf("## What is here"),
      README.indexOf("## What this demo"),
    );
    const named = [...table.matchAll(/^\| `([^`]+)`/gm)].map((match) => match[1] ?? "");
    expect(named.sort()).toEqual(
      readdirSync(pathOf("", DEMO), { withFileTypes: true })
        .map((entry) => (entry.isDirectory() ? `${entry.name}/` : entry.name))
        .filter((name) => name !== "README.md")
        .sort(),
    );
  });

  it("shows the statements the script sends", () => {
    expect(README).toContain(`\`${constant("DELETE_SQL")}\``);
    expect(README).toContain(`\`${constant("DROP_SQL")}\``);
    expect(README).toContain("`SELECT id, name, plan FROM customers ...`");
  });

  it("gives commands for services, options and addresses that exist", () => {
    const services = [...README.matchAll(/docker compose (?:run --rm|up[^\n]*--detach) (\w+)/g)];
    expect(services.length).toBeGreaterThanOrEqual(5);
    for (const [, name = ""] of services) {
      expect(Object.keys(COMPOSE.services)).toContain(name);
    }
    expect(README).toContain("node examples/demo/demo.ts --manual");
    expect(SCRIPT).toContain('arg === "--manual"');
    expect(README).toContain("<http://127.0.0.1:8787/>");
    expect(README).toContain("`DEMO_UI_PORT`");
    // The wait the README speaks of is the policy's.
    expect(README).toContain("holds the call for 30 seconds");
  });

  it("links only to files that exist", () => {
    const links = [...README.matchAll(/\]\(([^)#\s]+)\)/g)].map((match) => match[1] ?? "");
    expect(links.length).toBeGreaterThanOrEqual(2);
    for (const link of links) {
      expect(existsSync(pathOf(link, DEMO)), link).toBe(true);
    }
  });

  it("gives the variables the script reads, for a run without Docker", () => {
    for (const name of ["CHAPERONE_DATABASE_URL", "SHOP_DATABASE_URL"]) {
      expect(README).toContain(`export ${name}=`);
      expect(SCRIPT).toContain(`"${name}"`);
    }
    expect(README).toContain("--file examples/demo/initdb/02-shop.sql");
  });
});
