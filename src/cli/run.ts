import { randomUUID } from "node:crypto";
import { userInfo } from "node:os";

import { createApprovalGate } from "../approval/index.js";
import type { ApprovalGate } from "../approval/index.js";
import { createAuditor } from "../audit/index.js";
import type { Auditor, CallAuditor, UnrecordedProblem } from "../audit/index.js";
import type { GatewayConfig } from "../config/index.js";
import { createEnforcer, createToolsListFilter } from "../enforcement/index.js";
import type { ToolCallEnforcer, ToolsListFilter } from "../enforcement/index.js";
import { createLogger } from "../logging/index.js";
import type { Logger } from "../logging/index.js";
import { createNotifier } from "../notify/index.js";
import type { NotificationOutcome, Notifier, WebhookFetch } from "../notify/index.js";
import { createPolicyHolder, reloadPolicy, watchPolicyFile } from "../policy/index.js";
import type { PolicyReload, PolicyWatch, PolicyWatchOptions } from "../policy/index.js";
import { startProxy } from "../proxy/index.js";
import { createRedactor } from "../redaction/index.js";
import type { Redactor } from "../redaction/index.js";
import type { ProxyEvent, ProxyExit, RunningProxy, StartProxyOptions } from "../proxy/index.js";
import {
  auditEventColumns,
  auditRecordColumns,
  latestSchemaVersion,
  openStore,
  StoreError,
} from "../store/index.js";
import type { AuditEventInput, AuditEventRecord, Store, StoreSelection } from "../store/index.js";
import {
  buildUpstreamEnv,
  exitCodeFor,
  failedToStart,
  UpstreamStartError,
} from "../upstream/index.js";
import { VERSION } from "../version.js";
import type { CliDeps, ShutdownSignal } from "./deps.js";
import { SHUTDOWN_SIGNALS } from "./deps.js";
import { EXIT_CONFIG, EXIT_ERROR, EXIT_OK } from "./exit-codes.js";
import type { ConfigSelection } from "./load.js";
import { loadOrReport } from "./load.js";

export interface RunDeps extends CliDeps {
  /** Replaces the proxy. For tests. */
  readonly startProxy?: (options: StartProxyOptions) => Promise<RunningProxy>;
  /** Replaces the random id of this gateway process. For tests. */
  readonly instanceId?: () => string;
  /** Replaces the clock used for log timestamps. For tests. */
  readonly now?: () => number;
  /** Replaces the store that is opened. For tests. */
  readonly openStore?: (selection: StoreSelection) => Store;
  /** Replaces the watcher of the policy file. For tests. */
  readonly watchPolicy?: (options: PolicyWatchOptions) => PolicyWatch;
  /** Replaces the random ids of audit events and calls. For tests. */
  readonly newAuditId?: () => string;
  /** Replaces the lookup of the operating system user the gateway runs as. For tests. */
  readonly osUser?: () => string;
  /** Replaces the `fetch` that posts approval notifications. For tests. */
  readonly fetch?: WebhookFetch;
}

/**
 * Longest time the gateway waits, when it stops, for notifications that are
 * still on their way, in milliseconds. A shorter `approval.notify.timeout_ms`
 * ends them sooner.
 */
export const NOTIFY_SHUTDOWN_GRACE_MS = 3000;

function ignore(): void {
  // In `run`, a closed stdout or stderr is handled by the proxy, not by ending the process.
}

function variablesOf(env: CliDeps["env"]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) {
    if (value !== undefined) {
      result[name] = value;
    }
  }
  return result;
}

/** Stack frames only: the first line of a stack holds the message, which may quote input. */
function framesOf(error: unknown): string[] {
  const stack = error instanceof Error ? error.stack : undefined;
  return (stack ?? "")
    .split("\n")
    .filter((line) => /^\s+at /.test(line))
    .map((line) => line.trim());
}

function nameOf(error: unknown): string {
  return error instanceof Error ? error.name : typeof error;
}

function logProxyEvent(log: Logger, event: ProxyEvent): void {
  switch (event.type) {
    case "dropped":
      log.warn({ from: event.from, reason: event.reason, bytes: event.bytes }, "message dropped");
      return;
    case "refused":
      log.warn({ reason: event.reason, code: event.code }, "message refused");
      return;
    case "call_decided":
      log.info(
        {
          decision: event.decision,
          rule: event.ruleId,
          cause: event.cause,
          policy: event.policyHash,
        },
        "tool call decided",
      );
      return;
    case "approval_requested":
      log.info({ approval: event.approvalId }, "approval requested: the tool call is held");
      return;
    case "approval_settled":
      log.info(
        { outcome: event.outcome, approval: event.approvalId },
        "approval settled for a held tool call",
      );
      return;
    case "call_completed":
      log.debug({ outcome: event.outcome, resultBytes: event.resultBytes }, "tool call completed");
      return;
    case "tools_list_filtered": {
      const counts = {
        hidden: event.hidden,
        shown: event.shown,
        unchecked: event.unchecked,
        policy: event.policyHash,
      };
      if (event.unchecked > 0) {
        log.warn(counts, "tool list filtered: items without a name were left in it");
      } else {
        log.debug(counts, "tool list filtered");
      }
      return;
    }
    case "tools_list_unfiltered":
      log.warn(
        { reason: event.reason, policy: event.policyHash },
        "tool list relayed without hiding denied tools",
      );
      return;
    case "forward_failed":
      log.error({ answered: event.answered }, "message could not be written to the upstream");
      return;
    case "client_output_closed":
      log.info("the client closed its end of the output");
      return;
    case "client_stalled":
      log.warn("the client stopped reading: output still owed to it was discarded");
      return;
    case "calls_failed":
      log.error({ count: event.count }, "the upstream ended with tool calls unanswered");
      return;
    case "era_detected":
      log.info({ era: event.era }, "protocol era detected");
      return;
    case "era_assumed":
      log.warn(
        { era: event.era },
        "tool call without a handshake or a protocol version: treated as a legacy request",
      );
      return;
  }
}

function logPolicyReload(log: Logger, reload: PolicyReload): void {
  if (reload.outcome === "unchanged") {
    log.debug({ policy: reload.hash }, "policy file read again: it holds the policy in force");
    return;
  }
  if (reload.outcome === "accepted") {
    log.info({ previous: reload.previousHash, policy: reload.hash }, "policy reloaded");
    return;
  }
  // The problems are fixed wording with positions: they never repeat a value from the file.
  log.error(
    {
      reason: reload.reason,
      problems: reload.problems,
      problemCount: reload.problemCount,
      policy: reload.hash,
    },
    "policy file rejected: the policy in force stays in force",
  );
}

/** The name of the operating system user, or `undefined` where the system has none to give. */
export function osUserOf(deps: Pick<RunDeps, "osUser">): string | undefined {
  try {
    return (deps.osUser ?? (() => userInfo().username))();
  } catch {
    return undefined;
  }
}

/** What takes secrets out of arguments before they are kept, as the configuration asks. */
function redactorFor(config: GatewayConfig): Redactor {
  const redactor = createRedactor({
    maxArgBytes: config.audit.maxArgBytes,
    redactKeys: config.audit.redactKeys,
    redactValues: config.audit.redactValues,
  });
  if (!redactor.ok) {
    // Loading the configuration created the same redactor: it cannot fail here.
    throw new Error("the redaction options of the configuration cannot be used");
  }
  return redactor.redactor;
}

/**
 * Builds what records the audit trail of this gateway process.
 *
 * - An event the store did not take is logged as an error with the whole
 *   event: the log is then the only place it exists.
 * - With `store.driver: memory` nothing outlives the process, so every event
 *   is also written to stderr as it is recorded, whatever the log level.
 *
 * Events hold arguments only as they were redacted.
 */
function auditorFor(
  config: GatewayConfig,
  deps: RunDeps,
  store: Store,
  redactor: Redactor,
  instance: string,
  policyHash: () => string,
  log: Logger,
  eventLog: Logger,
): Auditor {
  const { now } = deps;
  return createAuditor({
    store,
    redactor,
    onFailure: config.audit.onFailure,
    gatewayInstance: instance,
    actor: config.actor.id,
    osUser: osUserOf(deps),
    upstream: config.upstream.name,
    policyHash,
    ...(now === undefined ? {} : { now: () => new Date(now()) }),
    ...(deps.newAuditId === undefined ? {} : { newId: deps.newAuditId }),
    ...(config.store.driver === "memory"
      ? {
          onRecorded: (record: AuditEventRecord) => {
            eventLog.info(
              {
                event: auditRecordColumns(record),
              },
              "audit event",
            );
          },
        }
      : {}),
    onUnrecorded: (event: AuditEventInput, problem: UnrecordedProblem) => {
      log.error(
        { reason: problem, event: auditEventColumns(event) },
        "audit event could not be recorded",
      );
    },
  });
}

/** Logs how the gateway ended and returns its exit code. */
function conclude(log: Logger, exit: ProxyExit): number {
  const { upstream } = exit;
  if (upstream.abandoned) {
    log.error("the upstream could not be stopped and may still be running");
    return EXIT_ERROR;
  }
  if (exit.reason === "failed" || upstream.failure !== undefined) {
    log.error(
      { error: nameOf(exit.failure ?? upstream.failure) },
      "the gateway failed and shut the upstream down",
    );
    return EXIT_ERROR;
  }
  if (exit.reason === "upstream_exited") {
    if (failedToStart(upstream)) {
      log.error(
        { code: upstream.code, signal: upstream.signal },
        "the upstream failed to start: it exited without writing anything to stdout",
      );
      // A clean exit code must not make a failure to start look like success.
      return upstream.code === null || upstream.code === 0 ? EXIT_ERROR : upstream.code;
    }
    log.error(
      { code: upstream.code, signal: upstream.signal, failedCalls: exit.failedCalls },
      "the upstream exited",
    );
    return exitCodeFor(upstream);
  }
  log.info({ reason: exit.reason, escalation: upstream.escalation }, "gateway stopped");
  return EXIT_OK;
}

/**
 * Opens the store of the configuration and checks that its schema is the one
 * this version works with. The gateway never changes the schema by itself:
 * with any other version it does not start, and says how to migrate.
 * Returns the store, or the exit code when it cannot be used.
 */
async function openCheckedStore(
  config: GatewayConfig,
  deps: RunDeps,
  log: Logger,
): Promise<Store | number> {
  let store: Store;
  try {
    store = (deps.openStore ?? openStore)(config.store);
  } catch (error) {
    if (!(error instanceof StoreError)) {
      throw error;
    }
    log.error({ reason: error.problem }, "the store cannot be opened: check store.url");
    return EXIT_CONFIG;
  }
  let schema: number;
  try {
    schema = await store.schemaVersion();
  } catch (error) {
    await store.close();
    if (!(error instanceof StoreError)) {
      throw error;
    }
    log.error(
      { reason: error.problem, sqlState: error.sqlState },
      "the database of the store cannot be used",
    );
    return EXIT_ERROR;
  }
  const expected = latestSchemaVersion();
  if (schema !== expected) {
    await store.close();
    log.error(
      { schema, expected },
      schema < expected
        ? "the database schema is older than this version of chaperone needs: run 'chaperone db migrate'"
        : "the database schema is newer than this version of chaperone: upgrade chaperone",
    );
    return EXIT_CONFIG;
  }
  return store;
}

function logNotification(log: Logger, outcome: NotificationOutcome): void {
  if (outcome.outcome === "sent") {
    log.debug(
      { approval: outcome.approvalId, status: outcome.status },
      "approval notification sent",
    );
    return;
  }
  // Never the address of the webhook, which is a credential, nor what it answered.
  log.warn(
    { approval: outcome.approvalId, reason: outcome.reason, status: outcome.status },
    "approval notification not delivered: the approval is pending all the same",
  );
}

/**
 * Builds what tells a webhook about each approval this gateway creates, or
 * nothing when no webhook is configured. With the `memory` store no approval
 * is ever created, so it is never told anything.
 */
function notifierFor(config: GatewayConfig, deps: RunDeps, log: Logger): Notifier | undefined {
  const settings = config.approval.notify;
  if (settings?.webhookUrl === undefined) {
    return undefined;
  }
  return createNotifier({
    webhookUrl: settings.webhookUrl,
    format: settings.format,
    uiBaseUrl: settings.uiBaseUrl,
    includeArgs: settings.includeArgs,
    timeoutMs: settings.timeoutMs,
    onOutcome: (outcome) => {
      logNotification(log, outcome);
    },
    ...(deps.fetch === undefined ? {} : { fetch: deps.fetch }),
  });
}

/**
 * Builds what asks a human about the calls that require approval. The
 * `memory` store keeps no approvals: with it there is nobody to ask, and the
 * enforcer denies such calls itself.
 */
function approvalsFor(
  config: GatewayConfig,
  deps: RunDeps,
  store: Store,
  redactor: Redactor,
  instance: string,
  notifier: Notifier | undefined,
): ApprovalGate | undefined {
  if (config.store.driver === "memory") {
    return undefined;
  }
  const { now } = deps;
  return createApprovalGate({
    store,
    redactor,
    actor: config.actor.id,
    upstream: config.upstream.name,
    instance,
    ttlSeconds: config.approval.ttlSeconds,
    maxPending: config.approval.maxPending,
    ...(now === undefined ? {} : { now: () => new Date(now()) }),
    ...(deps.newAuditId === undefined ? {} : { newId: deps.newAuditId }),
    ...(notifier === undefined
      ? {}
      : {
          onCreated: (approval) => {
            notifier.notify(approval);
          },
        }),
  });
}

function proxyOptions(
  config: GatewayConfig,
  deps: RunDeps,
  enforce: ToolCallEnforcer,
  audit: CallAuditor,
  approvals: ApprovalGate | undefined,
  filterToolsList: ToolsListFilter,
  onEvent: (event: ProxyEvent) => void,
): StartProxyOptions {
  const { upstream } = config;
  return {
    input: deps.stdin,
    output: deps.stdout,
    maxMessageBytes: config.limits.maxMessageBytes,
    enforce,
    audit,
    ...(approvals === undefined ? {} : { approvals }),
    filterToolsList,
    // A client that stopped reading gets as long as the upstream gets to end.
    clientGraceMs: upstream.shutdownGraceMs,
    onEvent,
    upstream: {
      command: upstream.command,
      args: upstream.args,
      env: buildUpstreamEnv(variablesOf(deps.env), upstream.env),
      ...(upstream.cwd === undefined ? {} : { cwd: upstream.cwd }),
      startTimeoutMs: upstream.startTimeoutMs,
      shutdownGraceMs: upstream.shutdownGraceMs,
      stderr: deps.stderr,
    },
  };
}

/**
 * `chaperone run`: the stdio gateway between an MCP client and the upstream
 * MCP server.
 *
 * - Nothing but JSON-RPC messages is ever written to stdout. Logs go to
 *   stderr, one JSON object per line.
 * - Every `tools/call` request is checked against the policy file. Only a
 *   call the policy allows reaches the upstream, written back from what was
 *   evaluated; any other is answered by the gateway.
 * - A call that requires approval is held while a human is asked: an
 *   approval is recorded in the database and the gateway waits for the
 *   decision, for as long as the rule or `approval.wait_seconds` says.
 *   Approved in that time, the call is forwarded, unless the policy in force
 *   by then denies it. Otherwise the client is told what became of it. With
 *   `store.driver: memory` there is nowhere to keep an approval, and such a
 *   call is denied.
 * - With `approval.notify.webhook_url` set, every approval the gateway
 *   creates is announced to that webhook, once, without the call waiting
 *   for it: a webhook that is slow, refuses or is gone delays nothing and
 *   is logged as a warning. The arguments of the call are not in the
 *   notification unless `approval.notify.include_args` is set, and then
 *   only as they were redacted. When the gateway stops, notifications still
 *   on their way get up to three seconds.
 * - Unless the policy says otherwise, the tools it denies outright are left
 *   out of what the upstream answers to `tools/list`.
 * - Unless `policy.watch` is off, the policy file is read again when it
 *   changes. A valid file replaces the policy in force at once, for tool
 *   calls and tool lists alike; anything else is logged as an error and
 *   changes nothing. A call already decided is not decided again.
 * - Every tool call is recorded in the audit trail: what was decided, before
 *   anything is forwarded, and then how the call ended. A call the policy
 *   allows whose decision cannot be recorded is denied, unless
 *   `audit.on_failure` is `allow`. The trail also holds the start and the
 *   stop of the gateway and every change of policy, accepted or rejected.
 *   The gateway does not start when its start cannot be recorded, again
 *   unless `audit.on_failure` is `allow`.
 * - With `store.driver: postgres`, the database must be reachable and its
 *   schema at the version this gateway works with, or nothing starts: exit
 *   code 78 and the instruction to run `chaperone db migrate` for a schema
 *   that is not, 1 for a database that cannot be used. The gateway never
 *   migrates by itself.
 * - The client's input is not read before the configuration is loaded, the
 *   policy file is checked, the store is checked and the upstream has started. A failure at any of
 *   these steps is reported on stderr and ends the process with an error code.
 * - `SIGTERM`, `SIGINT` and `SIGHUP` shut down the same way as the client
 *   closing its end: the upstream is ended in stages and the gateway exits
 *   once it is gone.
 * - When the upstream ends by itself, the gateway exits with the upstream's
 *   exit code, or 1 when a signal ended it or it never started speaking.
 * - Exiting does not depend on the client reading stdout. Once the gateway
 *   is shutting down, output the client leaves unread for the shutdown grace
 *   period is discarded.
 * - An error nobody handled ends the process at once, which also kills the
 *   upstream: the gateway never carries on in an unknown state.
 */
export async function runCommand(selection: ConfigSelection, deps: RunDeps): Promise<number> {
  deps.stdout.on("error", ignore);
  deps.stderr.on("error", ignore);

  const loaded = loadOrReport(selection, deps);
  if (loaded === undefined) {
    return EXIT_CONFIG;
  }
  const { config } = loaded;
  // The one policy in force: what decides tool calls is what filters tool lists.
  const policy = createPolicyHolder(loaded.policy);
  const enforce = createEnforcer({
    policy: policy.current,
    maxToolNameLength: config.limits.maxToolNameLength,
    maxMessageBytes: config.limits.maxMessageBytes,
    store: config.store.driver,
    approvalWaitSeconds: config.approval.waitSeconds,
  });
  const filterToolsList = createToolsListFilter({
    policy: policy.current,
    maxMessageBytes: config.limits.maxMessageBytes,
  });

  const instance = (deps.instanceId ?? randomUUID)();
  const loggerOptions = {
    instance,
    write: (line: string) => {
      deps.stderr.write(line);
    },
    backlog: () => deps.stderr.writableLength,
    ...(deps.now === undefined ? {} : { now: deps.now }),
  };
  const loggerFor = createLogger({ ...loggerOptions, level: config.logging.level });
  const log = loggerFor("run");
  const proxyLog = loggerFor("proxy");

  const store = await openCheckedStore(config, deps, log);
  if (typeof store === "number") {
    return store;
  }
  const redactor = redactorFor(config);
  const notifier = notifierFor(config, deps, loggerFor("notify"));
  const approvals = approvalsFor(config, deps, store, redactor, instance, notifier);
  const audit = auditorFor(
    config,
    deps,
    store,
    redactor,
    instance,
    () => policy.current().hash,
    loggerFor("audit"),
    // Events written out because nothing else keeps them are not subject to the log level.
    createLogger({ ...loggerOptions, level: "info" })("audit"),
  );

  let policyWatch: PolicyWatch | undefined;
  if (config.policy.watch) {
    const policyLog = loggerFor("policy");
    const { path } = config.policy;
    try {
      policyWatch = (deps.watchPolicy ?? watchPolicyFile)({
        path,
        check: () => policy.reload(() => reloadPolicy(path, policy.current())),
        onReload: (reload) => {
          logPolicyReload(policyLog, reload);
          if (reload.outcome !== "unchanged") {
            audit.policyChanged(reload);
          }
        },
        onWatchFailed: () => {
          policyLog.error(
            { policy: policy.current().hash },
            "the policy file can no longer be watched: changes to it have no effect until the gateway is restarted",
          );
        },
      });
    } catch (error) {
      // Running on would leave whoever tightens the policy believing it took effect.
      log.error(
        { error: nameOf(error) },
        "the policy file cannot be watched for changes: fix that or set policy.watch to false",
      );
      await store.close();
      return EXIT_ERROR;
    }
  }

  let proxy: RunningProxy | undefined;
  let stopSignal: ShutdownSignal | undefined;
  const cleanups = SHUTDOWN_SIGNALS.map((signal) =>
    deps.onSignal(signal, () => {
      if (stopSignal !== undefined) {
        return;
      }
      stopSignal = signal;
      log.info({ signal }, "signal received, shutting down");
      proxy?.stop();
    }),
  );
  cleanups.push(
    deps.onFatal((error) => {
      log.error({ error: nameOf(error), stack: framesOf(error) }, "unexpected error, exiting");
      // Exiting kills the upstream: nothing is forwarded after an error nobody handled.
      deps.exit(EXIT_ERROR);
    }),
  );

  if (config.audit.onFailure === "allow") {
    log.warn(
      "audit.on_failure is allow: tool calls the policy allows are forwarded even when they cannot be recorded in the audit trail",
    );
  }
  /** How the gateway ended, for the audit trail. */
  let ending: { reason: string; exitCode: number } = {
    reason: "start_failed",
    exitCode: EXIT_ERROR,
  };
  try {
    const started = await audit.gatewayStarted({
      version: VERSION,
      store: config.store.driver,
      on_failure: config.audit.onFailure,
      policy_watch: config.policy.watch,
    });
    if (!started && config.audit.onFailure === "deny") {
      // A gateway whose audit trail does not work would deny every call anyway.
      log.error("the start of the gateway could not be recorded in the audit trail");
      ending = { reason: "audit_unavailable", exitCode: EXIT_ERROR };
      return EXIT_ERROR;
    }
    try {
      proxy = await (deps.startProxy ?? startProxy)(
        proxyOptions(config, deps, enforce, audit, approvals, filterToolsList, (event) => {
          logProxyEvent(proxyLog, event);
        }),
      );
    } catch (error) {
      log.error(
        error instanceof UpstreamStartError
          ? { reason: error.code ?? "timeout" }
          : { error: nameOf(error) },
        "the upstream could not be started",
      );
      return EXIT_ERROR;
    }
    if (stopSignal !== undefined) {
      // The signal arrived while the upstream was starting.
      proxy.stop();
    }
    if (config.store.driver === "memory") {
      log.warn(
        "store.driver is memory: the audit trail is written to stderr and kept nowhere else, and tool calls that require approval are denied",
      );
    }
    log.info(
      {
        upstream: config.upstream.name,
        pid: proxy.pid,
        policy: policy.current().hash,
        watch: config.policy.watch,
      },
      "gateway started",
    );
    const exit = await proxy.exited;
    const exitCode = conclude(log, exit);
    ending = { reason: exit.reason, exitCode };
    return exitCode;
  } finally {
    policyWatch?.close();
    for (const cleanup of cleanups) {
      cleanup();
    }
    await audit.gatewayStopped({ reason: ending.reason, exit_code: ending.exitCode });
    // A call that was told its approval is pending may be the last thing before the client leaves.
    await notifier?.close(NOTIFY_SHUTDOWN_GRACE_MS);
    await store.close();
  }
}
