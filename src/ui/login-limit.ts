/** How many attempts to sign in one address may make within {@link LOGIN_WINDOW_MS}. */
export const LOGIN_ATTEMPTS_PER_WINDOW = 5;

/** The time the attempts of an address are counted over: one minute. */
export const LOGIN_WINDOW_MS = 60_000;

/** How many addresses are remembered at once. With no room left, a new address is refused. */
export const DEFAULT_MAX_LOGIN_CLIENTS = 10_000;

export interface LoginLimiterOptions {
  /** Milliseconds since the epoch. Default: the system clock. */
  readonly now?: (() => number) | undefined;
  /** Default: {@link DEFAULT_MAX_LOGIN_CLIENTS}. */
  readonly maxClients?: number | undefined;
}

/** Whether an attempt may go on, and when to try again if not. */
export type LoginAttempt =
  { readonly allowed: true } | { readonly allowed: false; readonly retryAfterSeconds: number };

/** Counts the attempts to sign in of each address, in memory: the count ends with the process. */
export interface LoginLimiter {
  /**
   * Counts one attempt of this address and says whether it may go on. The
   * sixth attempt within a minute may not, and neither may any later one
   * until the first of the five is a minute old. An attempt that is refused
   * is not counted.
   */
  attempt(address: string): LoginAttempt;
  /** How many addresses are remembered right now. */
  size(): number;
}

export function createLoginLimiter(options: LoginLimiterOptions = {}): LoginLimiter {
  const now = options.now ?? Date.now;
  const maxClients = options.maxClients ?? DEFAULT_MAX_LOGIN_CLIENTS;
  if (!Number.isSafeInteger(maxClients) || maxClients < 1) {
    throw new RangeError("maxClients must be a positive integer");
  }
  // For each address, when its counted attempts were made, oldest first: five at most.
  const attempts = new Map<string, number[]>();

  const recent = (times: readonly number[], time: number): number[] =>
    times.filter((at) => at > time - LOGIN_WINDOW_MS);

  const refused = (oldest: number, time: number): LoginAttempt => ({
    allowed: false,
    retryAfterSeconds: Math.max(1, Math.ceil((oldest + LOGIN_WINDOW_MS - time) / 1000)),
  });

  return {
    attempt: (address) => {
      const time = now();
      const times = recent(attempts.get(address) ?? [], time);
      const [oldest] = times;
      if (oldest !== undefined && times.length >= LOGIN_ATTEMPTS_PER_WINDOW) {
        attempts.set(address, times);
        return refused(oldest, time);
      }
      if (!attempts.has(address) && attempts.size >= maxClients) {
        // Make room by forgetting the addresses whose attempts are all over a minute old.
        for (const [other, otherTimes] of attempts) {
          if (recent(otherTimes, time).length === 0) {
            attempts.delete(other);
          }
        }
        if (attempts.size >= maxClients) {
          // Still no room: forgetting an address that is being counted would hand it five
          // more attempts, so the new one waits instead.
          return refused(time, time);
        }
      }
      times.push(time);
      attempts.set(address, times);
      return { allowed: true };
    },
    size: () => attempts.size,
  };
}
