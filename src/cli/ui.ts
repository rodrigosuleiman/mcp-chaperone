import { randomUUID } from "node:crypto";
import { isIP } from "node:net";

import { createLogger } from "../logging/index.js";
import { createUiServer, EXPIRY_SWEEP_INTERVAL_MS } from "../ui/index.js";
import { withCurrentDatabase } from "./db.js";
import type { DbDeps } from "./db.js";
import { SHUTDOWN_SIGNALS } from "./deps.js";
import type { CliDeps } from "./deps.js";
import { EXIT_ERROR, EXIT_OK, EXIT_USAGE } from "./exit-codes.js";
import { osUserOf } from "./run.js";

export interface UiDeps extends DbDeps, Pick<CliDeps, "onSignal" | "onFatal"> {
  /** Replaces the clock: milliseconds since the epoch. For tests. */
  readonly now?: () => number;
  /** Replaces the random id of this server process. For tests. */
  readonly instanceId?: () => string;
  /** Replaces the random id of the audit event a decision writes. For tests. */
  readonly newAuditId?: () => string;
  /** Replaces the lookup of the operating system user the server runs as. For tests. */
  readonly osUser?: () => string;
  /** Replaces the time between two sweeps for approvals that ran out, in milliseconds. For tests. */
  readonly sweepIntervalMs?: number;
}

/** The address the interface listens on unless told otherwise: this machine only. */
export const DEFAULT_UI_HOST = "127.0.0.1";
/** The port the interface listens on unless told otherwise. */
export const DEFAULT_UI_PORT = 8787;

export const UI_PORT_TEXT = "chaperone: --port takes a port number from 0 to 65535.\n";
export const UI_HOST_TEXT =
  "chaperone: --host takes an IP address of this machine, such as 127.0.0.1 or 0.0.0.0, " +
  "not a name.\n";
export const NO_TLS_REFUSED_TEXT =
  "chaperone: the approval interface does not encrypt its connections, so by default it " +
  "listens on this machine only. On any other address, sign-in tokens and sessions cross " +
  "the network in the clear, readable by whoever can see the traffic. Put a proxy that " +
  "terminates TLS in front of it, and pass --i-understand-no-tls to listen there anyway. " +
  "Nothing was started.\n";
export const NO_TLS_WARNING_TEXT =
  "chaperone: WARNING: the approval interface listens on an address other than this " +
  "machine's own, without TLS. Sign-in tokens and sessions cross the network in the clear " +
  "unless something in front of it encrypts them.\n";
export const LISTEN_FAILED_TEXT =
  "chaperone: the approval interface could not listen on this address and port. " +
  "Another program may be using the port, or the address is not one of this machine's.\n";

export interface UiCommandOptions {
  readonly config: string | undefined;
  /** Value of `--host`, when given. */
  readonly host: string | undefined;
  /** Value of `--port`, when given. */
  readonly port: string | undefined;
  /** Whether `--i-understand-no-tls` was given. */
  readonly understandNoTls: boolean;
}

/** Whether the address is one only programs on this machine can reach. */
function isLoopback(host: string): boolean {
  return isIP(host) === 4 ? host.startsWith("127.") : host === "::1";
}

function portOf(text: string | undefined): number | undefined {
  if (text === undefined) {
    return DEFAULT_UI_PORT;
  }
  const port = /^[0-9]{1,5}$/.test(text) ? Number(text) : Number.NaN;
  return port <= 65_535 ? port : undefined;
}

/**
 * `chaperone ui`: serves the web interface approvers decide on until the
 * process is told to stop. It is the only command that listens on a port,
 * and by default only programs on this machine can reach it.
 *
 * Like `run`, it works with one version of the database schema and never
 * migrates: exit code 78 when the configuration cannot be used, names no
 * database, or the schema is at another version. 64 for a host or port that
 * is not one, and for an address beyond this machine without
 * `--i-understand-no-tls`. 1 when it cannot listen. 0 when it was stopped
 * by a signal.
 */
export function uiCommand(options: UiCommandOptions, deps: UiDeps): Promise<number> {
  // A daemon whose output nobody reads keeps serving.
  const ignore = (): void => undefined;
  deps.stdout.on("error", ignore);
  deps.stderr.on("error", ignore);
  const port = portOf(options.port);
  if (port === undefined) {
    deps.stderr.write(UI_PORT_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  const host = options.host ?? DEFAULT_UI_HOST;
  if (isIP(host) === 0) {
    deps.stderr.write(UI_HOST_TEXT);
    return Promise.resolve(EXIT_USAGE);
  }
  if (!isLoopback(host)) {
    if (!options.understandNoTls) {
      deps.stderr.write(NO_TLS_REFUSED_TEXT);
      return Promise.resolve(EXIT_USAGE);
    }
    deps.stderr.write(NO_TLS_WARNING_TEXT);
  }
  return withCurrentDatabase(options.config, deps, async (store, config) => {
    const log = createLogger({
      level: config.logging.level,
      instance: (deps.instanceId ?? randomUUID)(),
      write: (line) => {
        deps.stderr.write(line);
      },
      backlog: () => deps.stderr.writableLength,
      ...(deps.now === undefined ? {} : { now: deps.now }),
    })("ui");
    const server = createUiServer({
      store,
      grantTtlSeconds: config.approval.grantTtlSeconds,
      forbidSelfApproval: config.approval.forbidSelfApproval,
      log,
      osUser: osUserOf(deps),
      now: deps.now,
      newAuditId: deps.newAuditId,
      baseUrl: config.approval.notify?.uiBaseUrl,
    });

    let stop: (code: number) => void = () => undefined;
    const stopped = new Promise<number>((resolve) => {
      stop = resolve;
    });
    const undo = [
      ...SHUTDOWN_SIGNALS.map((signal) =>
        deps.onSignal(signal, () => {
          stop(EXIT_OK);
        }),
      ),
      deps.onFatal((error) => {
        log.error(
          { error: error instanceof Error ? error.name : typeof error },
          "an error nobody handled: the interface stops",
        );
        stop(EXIT_ERROR);
      }),
    ];

    let sweeping: Promise<unknown> = Promise.resolve();
    let timer: NodeJS.Timeout | undefined;
    try {
      let address: string;
      try {
        address = await server.app.listen({ host, port });
      } catch {
        deps.stderr.write(LISTEN_FAILED_TEXT);
        return EXIT_ERROR;
      }
      deps.stdout.write(`chaperone: the approval interface is at ${address}/\n`);
      log.info({ host, port: Number(new URL(address).port) }, "listening");
      const sweep = (): void => {
        sweeping = server.sweep();
      };
      sweep();
      timer = setInterval(sweep, deps.sweepIntervalMs ?? EXPIRY_SWEEP_INTERVAL_MS);
      const code = await stopped;
      log.info({}, "stopping");
      return code;
    } finally {
      clearInterval(timer);
      for (const remove of undo) {
        remove();
      }
      await server.app.close();
      // The store is closed next: a sweep that is still running finishes first.
      await sweeping;
    }
  });
}
