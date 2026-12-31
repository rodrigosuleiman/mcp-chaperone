import type { Approval } from "../store/index.js";
import { buildNotification, isWebAddress } from "./message.js";
import type { NotificationFormat } from "./message.js";

/** Most notifications that may be on their way at once. One more is not sent. */
export const DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT = 100;

/** Longest time one notification may take, in milliseconds: what a timer accepts. */
export const MAX_NOTIFICATION_TIMEOUT_MS = 2_147_483_647;

/** What the notifier needs of `fetch`. The global one satisfies it. */
export type WebhookFetch = (
  url: string,
  init: {
    readonly method: "POST";
    readonly headers: Readonly<Record<string, string>>;
    readonly body: string;
    readonly signal: AbortSignal;
    readonly redirect: "error";
  },
) => Promise<{
  readonly status: number;
  readonly body?: { cancel(): Promise<void> } | null;
}>;

/**
 * How sending one notification ended.
 *
 * - `sent`: the webhook answered with a status from 200 to 299.
 * - `failed`, with the reason:
 *   - `status`: it answered with another status (given). A redirection is
 *     never followed.
 *   - `timeout`: no answer within the time limit.
 *   - `network`: the request could not be made or was cut.
 *   - `busy`: too many notifications were on their way; this one was not sent.
 *   - `unbuildable`: the notification could not be put together.
 *   - `stopped`: the notifier was closed before the webhook answered.
 *
 * Nothing here repeats the address of the webhook, which is a credential,
 * or anything the webhook or the network said.
 */
export type NotificationOutcome =
  | { readonly approvalId: string; readonly outcome: "sent"; readonly status: number }
  | {
      readonly approvalId: string;
      readonly outcome: "failed";
      readonly reason: "status" | "timeout" | "network" | "busy" | "unbuildable" | "stopped";
      readonly status?: number;
    };

export interface NotifierOptions {
  /** Where notifications are posted: an `http` or `https` address. Never logged or reported. */
  readonly webhookUrl: string;
  readonly format: NotificationFormat;
  /** Where approvers open the web interface: a plain `http` or `https` address. */
  readonly uiBaseUrl: string;
  /** Whether the redacted arguments go into the notification. */
  readonly includeArgs: boolean;
  /** How long the webhook has to answer, in milliseconds. At least 1. */
  readonly timeoutMs: number;
  /** Told how each notification ended. What it throws is ignored. */
  readonly onOutcome?: (outcome: NotificationOutcome) => void;
  /** Default: {@link DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT}. */
  readonly maxInFlight?: number;
  /** Replaces the global `fetch`. For tests. */
  readonly fetch?: WebhookFetch;
}

/** Tells a webhook that an approval was asked for. */
export interface Notifier {
  /**
   * Sends the notification for one approval. Returns at once: nothing waits
   * for the webhook. Never throws.
   */
  notify(approval: Approval): void;
  /**
   * Waits until no notification is on its way, for at most `graceMs`
   * milliseconds; what is still unanswered then is given up (`stopped`).
   * Notifications asked for afterwards are not sent. Never rejects.
   */
  close(graceMs: number): Promise<void>;
}

/**
 * Builds what posts a notification to a webhook when an approval is created.
 *
 * - One `POST` per approval, with a JSON body, and no second try: a
 *   notification that fails is reported to `onOutcome` and forgotten.
 * - Nothing waits for it. The call that asked for the approval goes on
 *   whether the webhook is fast, slow, refusing connections or gone.
 * - A request that takes longer than `timeoutMs` is aborted.
 * - A redirection is not followed: the notification goes to the address
 *   that was configured or nowhere.
 * - The answer of the webhook is not read beyond its status.
 * - At most `maxInFlight` notifications are on their way at once. One more
 *   is not sent, so that a webhook that never answers cannot make requests
 *   pile up.
 *
 * @throws TypeError when an address is not an `http` or `https` address.
 *   The message does not repeat it.
 * @throws RangeError when `timeoutMs` or `maxInFlight` is not a positive integer.
 */
export function createNotifier(options: NotifierOptions): Notifier {
  const { webhookUrl, format, uiBaseUrl, includeArgs, timeoutMs } = options;
  if (typeof webhookUrl !== "string" || !isWebAddress(webhookUrl)) {
    throw new TypeError("webhookUrl must be an http or https address");
  }
  if (typeof uiBaseUrl !== "string" || !isWebAddress(uiBaseUrl, true)) {
    throw new TypeError("uiBaseUrl must be an http or https address without a query or a fragment");
  }
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > MAX_NOTIFICATION_TIMEOUT_MS
  ) {
    throw new RangeError("timeoutMs must be a positive integer a timer accepts");
  }
  const maxInFlight = options.maxInFlight ?? DEFAULT_MAX_NOTIFICATIONS_IN_FLIGHT;
  if (!Number.isSafeInteger(maxInFlight) || maxInFlight < 1) {
    throw new RangeError("maxInFlight must be a positive integer");
  }
  const send: WebhookFetch = options.fetch ?? ((url, init) => fetch(url, init));

  /** What ends each request that is on its way, and the promise that settles when it has ended. */
  const inFlight = new Map<AbortController, Promise<void>>();
  let closed = false;

  function report(outcome: NotificationOutcome): void {
    try {
      options.onOutcome?.(Object.freeze(outcome));
    } catch {
      // Whoever listens cannot make a notification fail twice.
    }
  }

  async function post(
    approvalId: string,
    body: string,
    controller: AbortController,
  ): Promise<void> {
    const limit = { passed: false };
    const timer = setTimeout(() => {
      limit.passed = true;
      controller.abort();
    }, timeoutMs);
    // Ends the wait even for a `fetch` that does not heed its signal.
    const aborted = new Promise<never>((_resolve, reject) => {
      controller.signal.addEventListener(
        "abort",
        () => {
          reject(new Error("aborted"));
        },
        { once: true },
      );
    });
    try {
      const response = await Promise.race([
        send(webhookUrl, {
          method: "POST",
          headers: { "content-type": "application/json; charset=utf-8" },
          body,
          signal: controller.signal,
          redirect: "error",
        }),
        aborted,
      ]);
      const { status } = response;
      // Whatever the webhook wrote back is not read.
      void Promise.resolve()
        .then(() => response.body?.cancel())
        .catch(() => undefined);
      if (status >= 200 && status <= 299) {
        report({ approvalId, outcome: "sent", status });
      } else {
        report({ approvalId, outcome: "failed", reason: "status", status });
      }
    } catch {
      // The error may quote the address: only what kind of failure it was is kept.
      const reason = limit.passed ? "timeout" : controller.signal.aborted ? "stopped" : "network";
      report({ approvalId, outcome: "failed", reason });
    } finally {
      clearTimeout(timer);
    }
  }

  function notify(approval: Approval): void {
    let approvalId = "";
    try {
      approvalId = approval.id;
      if (closed) {
        report({ approvalId, outcome: "failed", reason: "stopped" });
        return;
      }
      if (inFlight.size >= maxInFlight) {
        report({ approvalId, outcome: "failed", reason: "busy" });
        return;
      }
      let body: string;
      try {
        body = JSON.stringify(buildNotification(approval, { format, uiBaseUrl, includeArgs }));
      } catch {
        report({ approvalId, outcome: "failed", reason: "unbuildable" });
        return;
      }
      const controller = new AbortController();
      const sending = post(approvalId, body, controller).finally(() => {
        inFlight.delete(controller);
      });
      inFlight.set(controller, sending);
    } catch {
      // Not an approval at all: there is nothing to tell anybody about.
      report({ approvalId, outcome: "failed", reason: "unbuildable" });
    }
  }

  async function close(graceMs: number): Promise<void> {
    closed = true;
    if (inFlight.size === 0) {
      return;
    }
    const grace = Number.isFinite(graceMs)
      ? Math.min(Math.max(0, graceMs), MAX_NOTIFICATION_TIMEOUT_MS)
      : 0;
    let timer: NodeJS.Timeout | undefined;
    const elapsed = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, grace);
    });
    await Promise.race([Promise.allSettled(inFlight.values()), elapsed]);
    clearTimeout(timer);
    const left = [...inFlight];
    for (const [controller] of left) {
      controller.abort();
    }
    await Promise.allSettled(left.map(([, sending]) => sending));
  }

  return { notify, close };
}
