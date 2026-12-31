import { isIP } from "node:net";

/** A `Host` header: a name, an IPv4 address or an IPv6 address in brackets, and maybe a port. */
const HOST = /^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]{1,5})?$/;

/** The longest `Host` or `Origin` header that is looked at, in UTF-16 code units. */
export const MAX_HOST_LENGTH = 300;

/** The name every machine has for itself. */
const LOCAL_NAME = "localhost";

/** Where the interface is known to be reached, beyond this machine's own addresses. */
export interface KnownAddresses {
  /** Host names the interface answers to, in lower case. */
  readonly names: ReadonlySet<string>;
  /** Origins (`scheme://host[:port]`) the interface's own pages are loaded from, in lower case. */
  readonly origins: ReadonlySet<string>;
}

/**
 * The names and origins a base address adds: the one approvers are told to
 * open (`approval.notify.ui_base_url`), which is how the interface is reached
 * when something stands in front of it. An address that cannot be read, or
 * that is not `http` or `https`, adds nothing.
 */
export function knownAddresses(baseUrl: string | undefined): KnownAddresses {
  const names = new Set<string>([LOCAL_NAME]);
  const origins = new Set<string>();
  if (baseUrl !== undefined && baseUrl.length <= MAX_HOST_LENGTH && URL.canParse(baseUrl)) {
    const url = new URL(baseUrl);
    if (url.protocol === "http:" || url.protocol === "https:") {
      names.add(url.hostname.toLowerCase());
      origins.add(url.origin.toLowerCase());
    }
  }
  return { names, origins };
}

/**
 * Whether the `Host` header names this server: an IP address, `localhost`,
 * or a name the server was told it has.
 *
 * A page of another site can make a browser talk to this server under a name
 * of that site's own, by having the name resolve to this machine (DNS
 * rebinding); the browser then treats the two as one site. Such a request
 * carries that name here, and a name nobody told the server about is not
 * answered. An address written as numbers cannot be pointed anywhere else,
 * so every IP address is taken.
 */
export function isKnownHost(header: string | undefined, known: KnownAddresses): boolean {
  if (header === undefined || header.length > MAX_HOST_LENGTH) {
    return false;
  }
  const host = HOST.exec(header.toLowerCase())?.[1];
  if (host === undefined) {
    return false;
  }
  if (host.startsWith("[")) {
    return isIP(host.slice(1, -1)) === 6;
  }
  return isIP(host) === 4 || known.names.has(host);
}

/**
 * Whether a request that changes something comes from the interface's own
 * pages, going by its `Origin` header. A browser names there the site whose
 * page made the request. No header at all is a program that is not a
 * browser, and passes: the session and its CSRF value still stand in its
 * way. A header that names anything but the address the request itself was
 * sent to (its `Host`), or the base address the server was told, does not.
 */
export function isOwnOrigin(
  origin: string | undefined,
  host: string | undefined,
  known: KnownAddresses,
): boolean {
  if (origin === undefined) {
    return true;
  }
  if (host === undefined || origin.length > MAX_HOST_LENGTH || !isKnownHost(host, known)) {
    return false;
  }
  const from = origin.toLowerCase();
  const to = host.toLowerCase();
  return from === `http://${to}` || from === `https://${to}` || known.origins.has(from);
}
