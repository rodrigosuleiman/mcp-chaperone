/**
 * Runs the compiled `chaperone ui` inside this process, and makes requests
 * to it the way a browser, a page of another site or a program would.
 *
 * The server is the build in `dist/`, started through the command line entry
 * point on a free port of `127.0.0.1`, against the database of the scenario.
 * It counts attempts to sign in by address, five a minute, and everything
 * here comes from `127.0.0.1`: a scenario starts a server of its own and
 * signs in at most five times.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { join } from "node:path";
import { PassThrough } from "node:stream";

import type { main as gatewayMain } from "../../../src/cli/main.js";
import type { Database } from "./audit.ts";
import { DATABASE_URL_ENV, until } from "./gateway.ts";

const MAIN = new URL("../../../dist/cli/main.js", import.meta.url);
const ADDRESS = /^chaperone: the approval interface is at (http:\/\/[^/\s]+)\/$/m;
/** The header every `POST` to the interface's API must carry. */
export const CSRF_HEADER = "x-chaperone-csrf";
/** What that header holds on the request that signs in. */
const SIGN_IN = "sign-in";
/** Name of the cookie that carries a session. */
export const SESSION_COOKIE = "chaperone_session";

export interface Answer {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

/** The `error` member of an answer of the API, when it has one. */
export function problemOf(answer: Answer): unknown {
  try {
    const parsed = JSON.parse(answer.body) as unknown;
    return typeof parsed === "object" && parsed !== null
      ? (parsed as Record<string, unknown>)["error"]
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * One request with exactly these headers, which is what a program that is
 * not a browser can send. A `body` that is text is sent as it is, with no
 * content type of its own; anything else is sent as JSON.
 */
export function send(
  base: string,
  method: string,
  path: string,
  headers: Readonly<Record<string, string>> = {},
  body?: unknown,
): Promise<Answer> {
  const text =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const request = httpRequest(
      `${base}${path}`,
      {
        method,
        headers: {
          ...(text === undefined || typeof body === "string"
            ? {}
            : { "content-type": "application/json" }),
          ...headers,
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
        response.on("error", reject);
      },
    );
    request.on("error", reject);
    request.end(text);
  });
}

/** The session cookie an answer sets, as a `Cookie` header; `undefined` when it sets none. */
export function sessionOf(answer: Answer): string | undefined {
  const pair = answer.headers["set-cookie"]
    ?.map((cookie) => cookie.split(";")[0] ?? "")
    .find((cookie) => cookie.startsWith(`${SESSION_COOKIE}=`));
  return pair === undefined || pair === `${SESSION_COOKIE}=` ? undefined : pair;
}

/**
 * What a browser keeps between requests, and what the interface's own script
 * does with it: the session cookie, and the value the session's pages carry,
 * sent back in the header of every `POST`.
 */
export interface Visitor {
  get(path: string): Promise<Answer>;
  post(path: string, body?: unknown): Promise<Answer>;
  /** Signs in with an approver's token. Counts as one of the five attempts a minute. */
  signIn(token: string): Promise<Answer>;
  /** The session cookie, as a `Cookie` header; empty when nobody is signed in. */
  cookie(): string;
  /** The value tied to the session; the fixed word of the sign-in request when there is none. */
  csrf(): string;
}

export function visitor(base: string): Visitor {
  let cookie = "";
  let csrf = SIGN_IN;
  const headers = (): Record<string, string> => (cookie === "" ? {} : { cookie });
  const post: Visitor["post"] = (path, body) =>
    send(base, "POST", path, { ...headers(), [CSRF_HEADER]: csrf }, body ?? {});
  return {
    get: (path) => send(base, "GET", path, headers()),
    post,
    signIn: async (token) => {
      csrf = SIGN_IN;
      const answer = await post("/api/login", { token });
      const session = sessionOf(answer);
      if (answer.status === 200 && session !== undefined) {
        cookie = session;
        const value = (JSON.parse(answer.body) as Record<string, unknown>)["csrf"];
        csrf = typeof value === "string" ? value : "";
      }
      return answer;
    },
    cookie: () => cookie,
    csrf: () => csrf,
  };
}

/** Characters a reader cannot see, or that change how the text around them is laid out. */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
/** Every element the pages of the interface are made of. */
const PAGE_ELEMENTS = new Set(
  (
    "html head meta title link script body nav a span button main h1 h2 p table thead tbody " +
    "tr th td dl dt dd pre form label input textarea select option code"
  ).split(" "),
);

/**
 * Whether a page holds a control, format or separator character as it is.
 * The line feeds between the lines of the page do not count.
 */
export function hasHiddenCharacter(page: string): boolean {
  return HIDDEN.test(page.replaceAll("\n", ""));
}

/** The text of a page between its one pair of `<pre>` tags, as the reader sees it. */
export function shownArguments(page: string): string | undefined {
  const blocks = page.split("<pre>");
  const parts = blocks.length === 2 ? (blocks[1] ?? "").split("</pre>") : [];
  if (parts.length !== 2) {
    return undefined;
  }
  return (parts[0] ?? "")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&#96;", "`")
    .replaceAll("&#61;", "=")
    .replaceAll("&amp;", "&");
}

/** A page without the block that shows the arguments. */
export function aroundArguments(page: string): string {
  return `${page.split("<pre>")[0] ?? ""}${page.split("</pre>")[1] ?? ""}`;
}

/**
 * The name of every tag a page opens or closes, in order. Two pages that
 * show the same kind of thing have the same tags, whatever values they show.
 */
export function elementsOf(page: string): string[] {
  return [...page.matchAll(/<(\/?[A-Za-z][A-Za-z0-9-]*)/g)].map((match) =>
    (match[1] ?? "").toLowerCase(),
  );
}

/**
 * Whether a page is made of the interface's own markup only: its elements,
 * its one script and its links, with nothing a recorded value brought in.
 */
export function ownMarkupOnly(page: string): boolean {
  const elements = elementsOf(page).map((element) => element.replace("/", ""));
  const addresses = [...page.matchAll(/\s(?:href|src|action)="([^"]*)"/g)].map(
    (match) => match[1] ?? "",
  );
  return (
    elements.every((element) => PAGE_ELEMENTS.has(element)) &&
    elements.filter((element) => element === "script").length === 2 &&
    page.includes('<script src="/static/app.js" defer></script>') &&
    addresses.every((address) => address.startsWith("/") && !address.startsWith("//")) &&
    // Every attribute the pages have is written with a quoted value; none handles an event.
    !/\son[a-z]+\s*=/i.test(page) &&
    !page.replaceAll(/="[^"]*"/g, "").includes("=")
  );
}

export interface Interface {
  /** Address of the server, without a trailing slash. */
  readonly base: string;
  /** Stops the server, as a signal would, and resolves with its exit code. */
  close(): Promise<number>;
}

/**
 * Starts `chaperone ui` on a free port of this machine, against the
 * database of the scenario, with the gateway's default `approval` settings.
 */
export async function startInterface(directory: string, database: Database): Promise<Interface> {
  const { main } = (await import(MAIN.href)) as { main: typeof gatewayMain };
  const home = join(directory, "interface");
  mkdirSync(home, { recursive: true });
  const configFile = join(home, "chaperone.config.yaml");
  writeFileSync(
    configFile,
    JSON.stringify({
      version: 1,
      upstream: { name: "none", command: process.execPath },
      policy: { path: "policy.yaml" },
      actor: { id: "interface" },
      store: { driver: "postgres", url: `\${${DATABASE_URL_ENV}}` },
    }),
  );
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  let printed = "";
  let errors = "";
  stdout.on("data", (chunk: Buffer) => {
    printed += chunk.toString("utf8");
  });
  stderr.on("data", (chunk: Buffer) => {
    errors += chunk.toString("utf8");
  });
  const stop: (() => void)[] = [];
  let exitCode: number | undefined;
  const done = main(["ui", "--port", "0", "--config", configFile], {
    env: { [DATABASE_URL_ENV]: database.url },
    cwd: home,
    stdin,
    stdout,
    stderr,
    // The signals of the runner's process are not the server's: the scenario stops it.
    onSignal: (_signal, handler) => {
      stop.push(handler);
      return () => undefined;
    },
    onFatal: () => () => undefined,
    exit: () => undefined,
  }).then(
    (code) => {
      exitCode = code;
      return code;
    },
    () => {
      exitCode = 1;
      return 1;
    },
  );
  await until(
    () => ADDRESS.test(printed) || exitCode !== undefined,
    "the approval interface to listen",
  );
  const base = ADDRESS.exec(printed)?.[1];
  if (base === undefined) {
    throw new Error(`the approval interface did not start: ${errors.trim()}`);
  }
  return {
    base,
    close: () => {
      for (const handler of stop.splice(0)) {
        handler();
      }
      return done;
    },
  };
}
