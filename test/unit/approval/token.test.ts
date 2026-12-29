import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  APPROVER_TOKEN_BYTES,
  approverTokenHash,
  isApproverToken,
  newApproverToken,
} from "../../../src/approval/index.js";

describe("approver token", () => {
  it("is 32 random bytes in base64url: 43 characters, none of them padding", () => {
    expect(APPROVER_TOKEN_BYTES).toBe(32);
    const sizes: number[] = [];
    const bytes = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);
    const token = newApproverToken((size) => {
      sizes.push(size);
      return bytes;
    });
    expect(sizes).toEqual([32]);
    expect(token).toBe(Buffer.from(bytes).toString("base64url"));
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(new Uint8Array(Buffer.from(token, "base64url"))).toEqual(bytes);
  });

  it("comes from the system's random source when no other is given", () => {
    const tokens = new Set(Array.from({ length: 50 }, () => newApproverToken()));
    expect(tokens.size).toBe(50);
    for (const token of tokens) {
      expect(isApproverToken(token)).toBe(true);
    }
  });

  it.each([
    ["31 bytes", () => new Uint8Array(31)],
    ["33 bytes", () => new Uint8Array(33)],
    ["no bytes", () => new Uint8Array(0)],
    ["a string", () => "x".repeat(32) as never],
    ["an array", () => Array.from({ length: 32 }, () => 0) as never],
    ["nothing", () => undefined as never],
  ])("makes nothing of a random source that gives %s", (_label, random) => {
    expect(() => newApproverToken(random)).toThrow(RangeError);
  });

  it("lets what the random source throws through", () => {
    expect(() =>
      newApproverToken(() => {
        throw new Error("no entropy");
      }),
    ).toThrow("no entropy");
  });

  it("is hashed with SHA-256 of its text, as 64 lower-case hexadecimal digits", () => {
    const token = newApproverToken(() => new Uint8Array(32).fill(7));
    const hash = approverTokenHash(token);
    expect(hash).toBe(createHash("sha256").update(token).digest("hex"));
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(approverTokenHash(token)).toBe(hash);
    expect(hash).not.toContain(token);
  });

  it("gives different hashes to different tokens", () => {
    const one = newApproverToken(() => new Uint8Array(32).fill(1));
    const other = newApproverToken(() => new Uint8Array(32).fill(2));
    expect(approverTokenHash(one)).not.toBe(approverTokenHash(other));
  });

  const TOKEN = "A".repeat(43);

  it.each<[string, unknown]>([
    ["an empty string", ""],
    ["42 characters", TOKEN.slice(1)],
    ["44 characters", `${TOKEN}A`],
    ["padding", `${TOKEN.slice(1)}=`],
    ["a base64 character that is not base64url", `${TOKEN.slice(1)}+`],
    ["a slash", `${TOKEN.slice(1)}/`],
    ["a space at the end", `${TOKEN.slice(1)} `],
    ["a line break at the end", `${TOKEN}\n`],
    ["a line break at the start", `\n${TOKEN}`],
    ["a letter of another script", `${TOKEN.slice(1)}А`],
    ["a number", 7],
    ["null", null],
    ["nothing", undefined],
    ["an object that prints as a token", { toString: () => TOKEN }],
  ])("%s is not a token and is never hashed", (_label, value) => {
    expect(isApproverToken(value)).toBe(false);
    expect(() => approverTokenHash(value as never)).toThrow(TypeError);
  });

  it("says nothing of the value it refuses", () => {
    const secret = "hunter2-hunter2";
    let message = "";
    try {
      approverTokenHash(secret);
    } catch (error) {
      message = String(error);
    }
    expect(message).toBe("TypeError: not an approver token");
  });

  it("takes every character of the alphabet", () => {
    expect(isApproverToken("abcdefghijklmnopqrstuvwxyzABCDEFGHIJ01234-_")).toBe(true);
  });
});
