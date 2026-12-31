import { describe, expect, it } from "vitest";

import {
  createSessions,
  CSRF_HEADER,
  csrfMatches,
  DEFAULT_MAX_SESSIONS,
  SESSION_COOKIE,
  SESSION_ID_BYTES,
  SESSION_TTL_MS,
  sessionCookie,
  sessionIdOf,
  SIGN_IN_CSRF,
} from "../../../src/ui/index.js";
import { clearedSessionCookie } from "../../../src/ui/sessions.js";

const NOW = 1_800_000_000_000;
const HASH = "a".repeat(64);

/** A source of bytes that are not random: the n-th id is 32 bytes of the value n. */
function counter(): (size: number) => Uint8Array {
  let n = 0;
  return (size) => {
    n += 1;
    return Buffer.alloc(size, n);
  };
}

function idOf(n: number): string {
  return Buffer.alloc(SESSION_ID_BYTES, n).toString("base64url");
}

describe("sessions", () => {
  it("begins a session with an id of 32 random bytes that lasts eight hours", () => {
    const sizes: number[] = [];
    const sessions = createSessions({
      now: () => NOW,
      random: (size) => {
        sizes.push(size);
        return Buffer.alloc(size, 7);
      },
    });
    const session = sessions.begin("maria", HASH);
    expect(sizes).toEqual([32]);
    expect(session).toEqual({
      id: idOf(7),
      approver: "maria",
      tokenHash: HASH,
      csrf: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) as string,
      expiresAt: NOW + 8 * 60 * 60 * 1000,
    });
    expect(Object.isFrozen(session)).toBe(true);
    expect(sessions.find(session.id)).toBe(session);
    expect(SESSION_TTL_MS).toBe(28_800_000);
  });

  it("takes its ids from the system's random source by default, and each one is new", () => {
    const sessions = createSessions();
    const ids = new Set([1, 2, 3, 4, 5].map(() => sessions.begin("maria", HASH).id));
    expect(ids.size).toBe(5);
    for (const id of ids) {
      expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
    expect(sessions.size()).toBe(5);
  });

  it("UI-10: a session is over eight hours after it began, and not a millisecond earlier", () => {
    let time = NOW;
    const sessions = createSessions({ now: () => time, random: counter() });
    const session = sessions.begin("maria", HASH);
    time = NOW + SESSION_TTL_MS - 1;
    expect(sessions.find(session.id)).toBe(session);
    time = NOW + SESSION_TTL_MS;
    expect(sessions.find(session.id)).toBeUndefined();
    expect(sessions.size()).toBe(0);
  });

  it("finds nothing for no id, an id that is not one, and an id nobody was given", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    sessions.begin("maria", HASH);
    expect(sessions.find(undefined)).toBeUndefined();
    expect(sessions.find("")).toBeUndefined();
    expect(sessions.find("__proto__")).toBeUndefined();
    expect(sessions.find(`${idOf(1)}x`)).toBeUndefined();
    expect(sessions.find(idOf(9))).toBeUndefined();
  });

  it("ends a session, and ending one that does not exist changes nothing", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const first = sessions.begin("maria", HASH);
    const second = sessions.begin("joao", HASH);
    sessions.end(first.id);
    sessions.end("nobody");
    expect(sessions.find(first.id)).toBeUndefined();
    expect(sessions.find(second.id)).toBe(second);
    expect(sessions.size()).toBe(1);
  });

  it("keeps at most maxSessions: one more ends the oldest", () => {
    const sessions = createSessions({ now: () => NOW, random: counter(), maxSessions: 3 });
    const begun = [1, 2, 3, 4, 5].map(() => sessions.begin("maria", HASH));
    expect(sessions.size()).toBe(3);
    expect(begun.map((session) => sessions.find(session.id) !== undefined)).toEqual([
      false,
      false,
      true,
      true,
      true,
    ]);
    expect(DEFAULT_MAX_SESSIONS).toBe(1_000);
  });

  it("forgets the sessions that are over before it ends one that is not", () => {
    let time = NOW;
    const sessions = createSessions({ now: () => time, random: counter(), maxSessions: 2 });
    const old = sessions.begin("maria", HASH);
    time = NOW + SESSION_TTL_MS - 1;
    const recent = sessions.begin("joao", HASH);
    time = NOW + SESSION_TTL_MS;
    const next = sessions.begin("ana", HASH);
    expect(sessions.size()).toBe(2);
    expect(sessions.find(old.id)).toBeUndefined();
    expect(sessions.find(recent.id)).toBe(recent);
    expect(sessions.find(next.id)).toBe(next);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses to be created with maxSessions %s",
    (maxSessions) => {
      expect(() => createSessions({ maxSessions })).toThrow(RangeError);
    },
  );

  it.each([
    ["too few bytes", () => Buffer.alloc(31)],
    ["too many bytes", () => Buffer.alloc(33)],
    ["something that is not bytes", () => "x".repeat(32) as unknown as Uint8Array],
  ])("begins nothing when the random source gives %s", (_what, random) => {
    const sessions = createSessions({ random });
    expect(() => sessions.begin("maria", HASH)).toThrow(RangeError);
    expect(sessions.size()).toBe(0);
  });

  it("begins nothing when the random source repeats an id", () => {
    const sessions = createSessions({ now: () => NOW, random: () => Buffer.alloc(32, 1) });
    const first = sessions.begin("maria", HASH);
    expect(() => sessions.begin("joao", HASH)).toThrow(RangeError);
    expect(sessions.find(first.id)?.approver).toBe("maria");
  });
});

describe("the value tied to a session", () => {
  it("is 32 bytes of text of its own: not the id, and not what another session has", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const first = sessions.begin("maria", HASH);
    const second = sessions.begin("maria", HASH);
    for (const session of [first, second]) {
      expect(session.csrf).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(Buffer.from(session.csrf, "base64url")).toHaveLength(32);
      expect(session.csrf).not.toBe(session.id);
    }
    expect(first.csrf).not.toBe(second.csrf);
  });

  it("cannot be worked out from the id: another process gives the same id another value", () => {
    const one = createSessions({ now: () => NOW, random: counter() }).begin("maria", HASH);
    const other = createSessions({ now: () => NOW, random: counter() }).begin("maria", HASH);
    expect(other.id).toBe(one.id);
    expect(other.csrf).not.toBe(one.csrf);
    expect(csrfMatches(one, other.csrf)).toBe(false);
  });

  it("matches the header that holds exactly it", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const session = sessions.begin("maria", HASH);
    expect(csrfMatches(session, session.csrf)).toBe(true);
    expect(CSRF_HEADER).toBe("x-chaperone-csrf");
    expect(SIGN_IN_CSRF).toBe("sign-in");
  });

  it.each([
    ["no header", () => undefined],
    ["an empty header", () => ""],
    ["the header given twice", (csrf: string) => [csrf, csrf]],
    ["the header given twice, as Node joins it", (csrf: string) => `${csrf}, ${csrf}`],
    ["the value without its last character", (csrf: string) => csrf.slice(0, -1)],
    ["the value with one more character", (csrf: string) => `${csrf}A`],
    ["the value with a space before it", (csrf: string) => ` ${csrf}`],
    ["a value of the right length", () => "A".repeat(43)],
    ["a value of the right length that is not ASCII", () => "é".repeat(43)],
    ["the word a request to sign in carries", () => SIGN_IN_CSRF],
    ["a number", () => 7],
    ["null", () => null],
  ])("does not match %s", (_what, header) => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const session = sessions.begin("maria", HASH);
    expect(csrfMatches(session, header(session.csrf))).toBe(false);
  });

  it("does not match the value of another session, or the id of its own", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const maria = sessions.begin("maria", HASH);
    const joao = sessions.begin("joao", HASH);
    expect(csrfMatches(maria, joao.csrf)).toBe(false);
    expect(csrfMatches(joao, maria.csrf)).toBe(false);
    expect(csrfMatches(maria, maria.id)).toBe(false);
  });

  it("a session whose value is not one matches nothing, not even that", () => {
    const sessions = createSessions({ now: () => NOW, random: counter() });
    const session = sessions.begin("maria", HASH);
    for (const csrf of ["", "short", "x".repeat(44)]) {
      expect(csrfMatches({ ...session, csrf }, csrf)).toBe(false);
    }
  });
});

describe("sessionIdOf", () => {
  const id = idOf(3);

  it("reads the id from the cookie header, alone or among other cookies", () => {
    expect(sessionIdOf(`${SESSION_COOKIE}=${id}`)).toBe(id);
    expect(sessionIdOf(`theme=dark; ${SESSION_COOKIE}=${id};lang=en`)).toBe(id);
  });

  it.each([
    ["no header", undefined],
    ["an empty header", ""],
    ["other cookies only", "theme=dark"],
    ["a cookie whose name only ends like it", `x${SESSION_COOKIE}=${id}`],
    ["a value that is not an id", `${SESSION_COOKIE}=${id}x`],
    ["an empty value", `${SESSION_COOKIE}=`],
    ["the cookie twice", `${SESSION_COOKIE}=${id}; ${SESSION_COOKIE}=${idOf(4)}`],
    ["the cookie twice with one value", `${SESSION_COOKIE}=${id}; ${SESSION_COOKIE}=${id}`],
  ])("reads none from %s", (_what, header) => {
    expect(sessionIdOf(header)).toBeUndefined();
  });
});

describe("the session cookie", () => {
  it("UI-08: is HttpOnly, SameSite=Strict, for the whole site, and lasts as long as the session", () => {
    expect(sessionCookie("abc")).toBe(
      "chaperone_session=abc; Max-Age=28800; Path=/; HttpOnly; SameSite=Strict",
    );
  });

  it("is taken back with the same attributes and no value", () => {
    expect(clearedSessionCookie()).toBe(
      "chaperone_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict",
    );
  });
});
