import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** How long a session lasts: eight hours. */
export const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

/** How many random bytes a session id is made of. */
export const SESSION_ID_BYTES = 32;

/** How many sessions are kept at once. One more ends the oldest. */
export const DEFAULT_MAX_SESSIONS = 1_000;

/** Name of the cookie that carries the session id. */
export const SESSION_COOKIE = "chaperone_session";

/** Name of the header every `POST` to the API carries, in the lower case Node gives header names. */
export const CSRF_HEADER = "x-chaperone-csrf";

/**
 * What the header holds on a request to sign in: there is no session yet to
 * tie a value to. That the header is there at all is what counts: a page of
 * another site cannot add a header of its own to a request without asking
 * this server first, and this server never says yes.
 */
export const SIGN_IN_CSRF = "sign-in";

/** The text of a session id, and of the value tied to a session: 32 bytes in base64url. */
const SESSION_ID = /^[A-Za-z0-9_-]{43}$/;

/** Somebody who signed in with an approver's token. */
export interface Session {
  readonly id: string;
  /** The registered name of the approver, as it was when the session began. */
  readonly approver: string;
  /**
   * SHA-256 of the token the session began with. The token itself is not
   * kept. The approver is looked up by it again on every request, so that a
   * session ends the moment its approver is disabled.
   */
  readonly tokenHash: string;
  /**
   * The value every `POST` of this session must repeat in its
   * `X-Chaperone-CSRF` header. The pages of the session carry it; the cookie
   * does not, so a request another site makes the browser send has the
   * cookie and not this.
   */
  readonly csrf: string;
  /** When the session stops being one, in milliseconds since the epoch. */
  readonly expiresAt: number;
}

export interface SessionsOptions {
  /** Milliseconds since the epoch. Default: the system clock. */
  readonly now?: (() => number) | undefined;
  /** Source of random bytes. Default: the system's. */
  readonly random?: ((size: number) => Uint8Array) | undefined;
  /** Default: {@link DEFAULT_MAX_SESSIONS}. */
  readonly maxSessions?: number | undefined;
}

/** The sessions of one server process, kept in memory: they end with it. */
export interface Sessions {
  /** Begins a session with an id nobody has seen before. */
  begin(approver: string, tokenHash: string): Session;
  /** The session with this id, unless there is none or its time is over. */
  find(id: string | undefined): Session | undefined;
  /** Ends a session. Ending one that does not exist changes nothing. */
  end(id: string): void;
  /** How many sessions are kept right now, expired ones included. */
  size(): number;
}

export function createSessions(options: SessionsOptions = {}): Sessions {
  const now = options.now ?? Date.now;
  const random = options.random ?? randomBytes;
  const maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
  if (!Number.isSafeInteger(maxSessions) || maxSessions < 1) {
    throw new RangeError("maxSessions must be a positive integer");
  }
  // The value tied to a session is made from its id with a key that never leaves this
  // process: whoever does not hold the session cannot work it out.
  const key = randomBytes(SESSION_ID_BYTES);
  // In the order they began: the first one is the oldest.
  const sessions = new Map<string, Session>();

  const dropExpired = (): void => {
    const time = now();
    for (const [id, session] of sessions) {
      if (session.expiresAt <= time) {
        sessions.delete(id);
      }
    }
  };

  return {
    begin: (approver, tokenHash) => {
      const bytes = random(SESSION_ID_BYTES);
      if (!(bytes instanceof Uint8Array) || bytes.length !== SESSION_ID_BYTES) {
        throw new RangeError("a session id is made of exactly 32 random bytes");
      }
      const id = Buffer.from(bytes).toString("base64url");
      if (sessions.has(id)) {
        throw new RangeError("the random source repeated a session id");
      }
      dropExpired();
      // The map keeps the order sessions began in, so the first ones are the oldest.
      for (const oldest of sessions.keys()) {
        if (sessions.size < maxSessions) {
          break;
        }
        sessions.delete(oldest);
      }
      const session: Session = Object.freeze({
        id,
        approver,
        tokenHash,
        csrf: createHmac("sha256", key).update(id).digest("base64url"),
        expiresAt: now() + SESSION_TTL_MS,
      });
      sessions.set(id, session);
      return session;
    },
    find: (id) => {
      if (id === undefined || !SESSION_ID.test(id)) {
        return undefined;
      }
      const session = sessions.get(id);
      if (session === undefined) {
        return undefined;
      }
      if (session.expiresAt <= now()) {
        sessions.delete(id);
        return undefined;
      }
      return session;
    },
    end: (id) => {
      sessions.delete(id);
    },
    size: () => sessions.size,
  };
}

/**
 * The session id a request carries in its `Cookie` header, when it carries
 * exactly one. A request that names the cookie twice carries none: which of
 * the two a browser meant is not for the server to guess.
 */
export function sessionIdOf(cookieHeader: string | undefined): string | undefined {
  if (cookieHeader === undefined) {
    return undefined;
  }
  const values = cookieHeader
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair.startsWith(`${SESSION_COOKIE}=`))
    .map((pair) => pair.slice(SESSION_COOKIE.length + 1));
  const [value] = values;
  return values.length === 1 && value !== undefined && SESSION_ID.test(value) ? value : undefined;
}

/**
 * Whether a request's `X-Chaperone-CSRF` header holds the value tied to the
 * session. Anything but one header with exactly that value is a no; the
 * comparison takes the same time whatever the header holds.
 */
export function csrfMatches(session: Session, header: unknown): boolean {
  if (typeof header !== "string" || !SESSION_ID.test(header) || !SESSION_ID.test(session.csrf)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(header, "ascii"), Buffer.from(session.csrf, "ascii"));
}

/** The `Set-Cookie` value that hands a session id to the browser. */
export function sessionCookie(id: string): string {
  return `${SESSION_COOKIE}=${id}; Max-Age=${String(SESSION_TTL_MS / 1000)}; Path=/; HttpOnly; SameSite=Strict`;
}

/** The `Set-Cookie` value that makes the browser forget its session id. */
export function clearedSessionCookie(): string {
  return `${SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict`;
}
