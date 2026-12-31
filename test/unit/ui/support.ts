/** A server over a store in memory, with a clock and ids the tests control. */
import type { LightMyRequestResponse } from "fastify";

import { approverTokenHash } from "../../../src/approval/index.js";
import { createMemoryStore } from "../../../src/store/index.js";
import type { AuditEventInput, NewApproval, Store } from "../../../src/store/index.js";
import { createUiServer, SESSION_COOKIE } from "../../../src/ui/index.js";
import type { UiServer, UiServerOptions } from "../../../src/ui/index.js";

export const NOW = 1_800_000_000_000;
export const FINGERPRINT = "f".repeat(64);
export const POLICY_HASH = "a".repeat(64);
export const UNKNOWN_ID = "00000000-0000-4000-8000-0000000000ff";

/** Token `n`: what 32 bytes of that value give. Not random, so that tests can name it. */
export function token(n: number): string {
  return Buffer.alloc(32, n).toString("base64url");
}

export function approvalId(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

export function eventId(n: number): string {
  return `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`;
}

/** A pending approval asked one minute before `NOW`, plus `n` milliseconds. */
export function pending(n: number, changes: Partial<NewApproval> = {}): NewApproval {
  return {
    id: approvalId(n),
    createdAt: new Date(NOW - 60_000 + n),
    ttlSeconds: 900,
    actor: "alice",
    upstream: "demo",
    tool: "query",
    fingerprint: FINGERPRINT,
    argsRedacted: { sql: "delete from t", password: "[REDACTED]" },
    ruleId: "writes-need-approval",
    policyHash: POLICY_HASH,
    reason: "Data modification requires sign-off.",
    ...changes,
  };
}

export function auditEvent(n: number, changes: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    id: eventId(n),
    ts: new Date(NOW - 30_000 + n),
    eventType: "call_decision",
    actor: "alice",
    upstream: "demo",
    tool: "query",
    decision: "allow",
    ruleId: "read-only-sql",
    ...changes,
  };
}

export type LogRecord = [level: string, fields: unknown, message: unknown];

export interface TestServer {
  readonly server: UiServer;
  readonly store: Store;
  /** What the server logged. */
  readonly logs: LogRecord[];
  /** The time the server reads: change it to move the clock. */
  time: number;
  /** Signs in and resolves with the `Cookie` header of the session. */
  readonly signIn: (tokenText?: string) => Promise<string>;
  readonly get: (url: string, cookie?: string) => Promise<LightMyRequestResponse>;
  readonly post: (url: string, body?: unknown, cookie?: string) => Promise<LightMyRequestResponse>;
}

/**
 * A server with two approvers, `maria` (token 1) and `joao` (token 2), and a
 * disabled one, `gone` (token 3).
 */
export async function testServer(
  options: Partial<UiServerOptions> = {},
  wrap: (store: Store) => Store = (store) => store,
): Promise<TestServer> {
  const state = { time: NOW };
  const memory = createMemoryStore({ now: () => new Date(state.time) });
  await memory.addApprover("maria", approverTokenHash(token(1)));
  await memory.addApprover("joao", approverTokenHash(token(2)));
  await memory.addApprover("gone", approverTokenHash(token(3)));
  await memory.disableApprover("gone");
  const store = wrap(memory);
  const logs: LogRecord[] = [];
  const record =
    (level: string) =>
    (fields: unknown, message?: unknown): void => {
      logs.push([level, fields, message]);
    };
  let events = 0;
  const server = createUiServer({
    store,
    grantTtlSeconds: 120,
    forbidSelfApproval: true,
    log: { info: record("info"), warn: record("warn"), error: record("error") },
    osUser: "ops",
    now: () => state.time,
    newAuditId: () => {
      events += 1;
      return eventId(900 + events);
    },
    ...options,
  });
  const get: TestServer["get"] = (url, cookie) =>
    server.app.inject({ method: "GET", url, headers: cookie === undefined ? {} : { cookie } });
  // A body that is text is sent as it is, as JSON text; anything else is serialized.
  const post: TestServer["post"] = (url, body, cookie) =>
    server.app.inject({
      method: "POST",
      url,
      headers: {
        ...(cookie === undefined ? {} : { cookie }),
        ...(typeof body === "string" ? { "content-type": "application/json" } : {}),
      },
      ...(body === undefined ? {} : { payload: body as object }),
    });
  return {
    server,
    store,
    logs,
    get time() {
      return state.time;
    },
    set time(value: number) {
      state.time = value;
    },
    signIn: async (tokenText = token(1)) => {
      const response = await post("/api/login", { token: tokenText });
      if (response.statusCode !== 200) {
        throw new Error(`sign-in answered ${String(response.statusCode)}`);
      }
      return cookieOf(response);
    },
    get,
    post,
  };
}

/** The `Cookie` header a browser would send after this response. */
export function cookieOf(response: LightMyRequestResponse): string {
  const header = response.headers["set-cookie"];
  const text = typeof header === "string" ? header : "";
  const value = new RegExp(`^${SESSION_COOKIE}=([^;]*);`).exec(text)?.[1] ?? "";
  return `${SESSION_COOKIE}=${value}`;
}

/** A store that answers like `store`, except for the methods given. */
export function withMethods(store: Store, methods: Partial<Store>): Store {
  return new Proxy(store, {
    get: (target, name, receiver) =>
      Object.hasOwn(methods, name)
        ? (methods as Record<string | symbol, unknown>)[name]
        : (Reflect.get(target, name, receiver) as unknown),
  });
}
