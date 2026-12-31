import { describe, expect, it } from "vitest";

import {
  isKnownHost,
  isOwnOrigin,
  knownAddresses,
  MAX_HOST_LENGTH,
} from "../../../src/ui/index.js";

describe("knownAddresses", () => {
  it("knows localhost and nothing else when it is told no base address", () => {
    const known = knownAddresses(undefined);
    expect([...known.names]).toEqual(["localhost"]);
    expect([...known.origins]).toEqual([]);
  });

  it.each([
    ["http://127.0.0.1:8787", "127.0.0.1", "http://127.0.0.1:8787"],
    [
      "https://Approvals.Example.com/ui/?x=1#y",
      "approvals.example.com",
      "https://approvals.example.com",
    ],
    [
      "https://approvals.example.com:8443",
      "approvals.example.com",
      "https://approvals.example.com:8443",
    ],
    ["http://approvals.example.com:80/", "approvals.example.com", "http://approvals.example.com"],
    [
      "https://user:secret@approvals.example.com",
      "approvals.example.com",
      "https://approvals.example.com",
    ],
    ["http://[::1]:8787", "[::1]", "http://[::1]:8787"],
  ])("takes the name and the origin of %s", (baseUrl, name, origin) => {
    const known = knownAddresses(baseUrl);
    expect([...known.names]).toEqual(["localhost", name]);
    expect([...known.origins]).toEqual([origin]);
  });

  it.each([
    ["text that is not an address", "approvals.example.com"],
    ["an address without a scheme", "//approvals.example.com"],
    ["an address of another scheme", "ftp://approvals.example.com"],
    ["an address that runs script", "javascript:alert(1)"],
    ["a file", "file:///etc/passwd"],
    ["an empty address", ""],
    ["an address that is too long", `https://${"a".repeat(MAX_HOST_LENGTH)}.example`],
  ])("takes nothing from %s", (_what, baseUrl) => {
    const known = knownAddresses(baseUrl);
    expect([...known.names]).toEqual(["localhost"]);
    expect([...known.origins]).toEqual([]);
  });
});

describe("isKnownHost", () => {
  const known = knownAddresses("https://approvals.example.com");

  it.each([
    "localhost",
    "localhost:8787",
    "LocalHost:1",
    "127.0.0.1",
    "127.0.0.1:8787",
    "10.0.0.5:65535",
    "0.0.0.0",
    "[::1]",
    "[::1]:8787",
    "[2001:db8::1]:443",
    "[::FFFF:192.0.2.1]",
    "approvals.example.com",
    "Approvals.Example.COM:8443",
  ])("takes %s", (host) => {
    expect(isKnownHost(host, known)).toBe(true);
  });

  it.each([
    ["no header", undefined],
    ["an empty header", ""],
    ["a name nobody told the server", "attacker.example"],
    ["a name under the known one", "x.approvals.example.com"],
    ["a name the known one is under", "example.com"],
    ["a name that begins with the known one", "approvals.example.com.attacker.example"],
    ["the known name with a dot after it", "approvals.example.com."],
    ["localhost with a dot after it", "localhost."],
    ["a name that begins with an address", "127.0.0.1.attacker.example"],
    ["an address of three numbers", "127.0.1"],
    ["an address as one number", "2130706433"],
    ["an address in hexadecimal", "0x7f.0.0.1"],
    ["an address with a number that is too large", "127.0.0.256"],
    ["an IPv6 address without brackets", "::1"],
    ["an IPv6 address without brackets and with a port", "::1:8787"],
    ["brackets around a name", "[localhost]"],
    ["brackets around an IPv4 address", "[127.0.0.1]"],
    ["brackets that are not closed", "[::1"],
    ["empty brackets", "[]"],
    ["a port that is not a number", "localhost:http"],
    ["a port of six digits", "localhost:123456"],
    ["an empty port", "localhost:"],
    ["two ports", "localhost:80:80"],
    ["two hosts", "localhost, attacker.example"],
    ["two hosts with a space", "localhost attacker.example"],
    ["a user before the host", "localhost@attacker.example"],
    ["a path after the host", "localhost/attacker.example"],
    ["a query after the host", "localhost?attacker.example"],
    ["a space before the host", " localhost"],
    ["a line break after the host", "localhost\n"],
    ["a tab after the host", "localhost\t"],
    ["a scheme before the host", "http://localhost"],
    ["a name with a letter of another script", "lоcalhost"],
    ["a name of nothing but a port", ":8787"],
    ["a header that is too long", `${"a".repeat(MAX_HOST_LENGTH)}:1`],
  ])("refuses %s", (_what, host) => {
    expect(isKnownHost(host, known)).toBe(false);
  });

  it("takes a header of exactly the longest length", () => {
    const name = "a".repeat(MAX_HOST_LENGTH);
    expect(isKnownHost(name, { names: new Set([name]), origins: new Set() })).toBe(true);
    expect(MAX_HOST_LENGTH).toBe(300);
  });

  it("without a base address only addresses and localhost are known", () => {
    const none = knownAddresses(undefined);
    expect(isKnownHost("approvals.example.com", none)).toBe(false);
    expect(isKnownHost("localhost", none)).toBe(true);
    expect(isKnownHost("192.0.2.1", none)).toBe(true);
  });

  it("a name that every object has as a property is not a known name", () => {
    const none = knownAddresses(undefined);
    for (const name of ["constructor", "tostring", "__proto__", "hasownproperty"]) {
      expect(isKnownHost(name, none)).toBe(false);
    }
  });
});

describe("isOwnOrigin", () => {
  const known = knownAddresses("https://approvals.example.com:8443/ui");
  const HOST = "127.0.0.1:8787";

  it("lets a request without the header through: no browser made it", () => {
    expect(isOwnOrigin(undefined, HOST, known)).toBe(true);
    expect(isOwnOrigin(undefined, undefined, known)).toBe(true);
  });

  it.each([
    ["the address the request was sent to", "http://127.0.0.1:8787"],
    ["the same address behind TLS", "https://127.0.0.1:8787"],
    ["the same address in capitals", "HTTP://127.0.0.1:8787"],
    ["the base address the server was told", "https://approvals.example.com:8443"],
    ["the base address in capitals", "HTTPS://APPROVALS.EXAMPLE.COM:8443"],
  ])("takes %s", (_what, origin) => {
    expect(isOwnOrigin(origin, HOST, known)).toBe(true);
  });

  it.each([
    ["another site", "https://attacker.example"],
    ["the same address on another port", "http://127.0.0.1:8788"],
    ["the same address without its port", "http://127.0.0.1"],
    ["the base address without its port", "https://approvals.example.com"],
    ["the base address without TLS", "http://approvals.example.com:8443"],
    ["the base address with its path", "https://approvals.example.com:8443/ui"],
    ["a site that begins like this one", "http://127.0.0.1:8787.attacker.example"],
    ["a page without an origin", "null"],
    ["an empty header", ""],
    ["another scheme", "ftp://127.0.0.1:8787"],
    ["no scheme", "127.0.0.1:8787"],
    ["the origin with a slash after it", "http://127.0.0.1:8787/"],
    ["the origin with a space before it", " http://127.0.0.1:8787"],
    ["two origins", "http://127.0.0.1:8787, http://127.0.0.1:8787"],
    ["an origin that is too long", `http://${"a".repeat(MAX_HOST_LENGTH)}`],
  ])("refuses %s", (_what, origin) => {
    expect(isOwnOrigin(origin, HOST, known)).toBe(false);
  });

  it("refuses any origin on a request that names no host, or a host the server does not know", () => {
    expect(isOwnOrigin("http://127.0.0.1:8787", undefined, known)).toBe(false);
    expect(isOwnOrigin("http://", "", known)).toBe(false);
    expect(isOwnOrigin("http://attacker.example", "attacker.example", known)).toBe(false);
    expect(isOwnOrigin("http://localhost/x", "localhost/x", known)).toBe(false);
  });
});
