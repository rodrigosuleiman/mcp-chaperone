import { createHash, randomBytes } from "node:crypto";

/** How many random bytes an approver token is made of. */
export const APPROVER_TOKEN_BYTES = 32;

/** The text of a token: 32 bytes in base64url, which is 43 characters without padding. */
const APPROVER_TOKEN = /^[A-Za-z0-9_-]{43}$/;

/**
 * A new approver token: 32 bytes from the system's random source, written
 * in base64url. `random` replaces that source in tests; whatever it gives
 * must be exactly 32 bytes, or nothing is made of it.
 */
export function newApproverToken(random: (size: number) => Uint8Array = randomBytes): string {
  const bytes = random(APPROVER_TOKEN_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== APPROVER_TOKEN_BYTES) {
    throw new RangeError("an approver token is made of exactly 32 random bytes");
  }
  return Buffer.from(bytes).toString("base64url");
}

/** Whether `text` has the form of an approver token. Says nothing about whether one was issued. */
export function isApproverToken(text: unknown): text is string {
  return typeof text === "string" && APPROVER_TOKEN.test(text);
}

/**
 * What is kept of a token: the SHA-256 of its text, as 64 lower-case
 * hexadecimal digits. The token itself is never stored, so whoever reads the
 * database cannot sign in with what is there.
 */
export function approverTokenHash(token: string): string {
  if (!isApproverToken(token)) {
    throw new TypeError("not an approver token");
  }
  return createHash("sha256").update(token, "utf8").digest("hex");
}
