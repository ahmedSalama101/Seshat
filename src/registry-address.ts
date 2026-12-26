// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Where a verifier is allowed to be pointed (federation review, F1).
 *
 * A trust list is a credential a registry signs, and its entries are URLs. A verifier that follows them fetches
 * whatever they name, so a trusted registry - or a compromised one - could name `http://127.0.0.1:9200` or
 * `http://169.254.169.254/latest` and turn the verifier into a request forger against its own host or its cloud
 * metadata. That is the whole attack: no key is broken, the verifier simply does as it is told.
 *
 * So an endpoint is refused when its host is one of the addresses that are only reachable from inside: loopback,
 * link-local (which is where cloud metadata lives), private ranges, the unspecified address, and the names that
 * resolve to loopback. The refusal names the class, so an operator sees what was refused rather than "invalid URL".
 *
 * The one exception is explicit and local: `setAllowLocalRegistries(true)`, which the command line reaches through
 * `--allow-local-registries` and which refuses to be turned on when `NODE_ENV` is `production`. A verifier that
 * trusts a registry on `127.0.0.1` is a developer's verifier, and it has to say so.
 */

/**
 * Whether a local endpoint is allowed at all.
 *
 * Off by default: a URL that arrives inside a credential - a registry in a trust list, a status list in a passport -
 * is a request the verifier will make, and one that can name `127.0.0.1` or `169.254.169.254` turns it into a
 * request forger. `setAllowLocalRegistries(true)` is the development door, and it refuses to open in production.
 */
let localRegistriesAllowed = false;

export function setAllowLocalRegistries(allowed: boolean): void {
  if (allowed && typeof process !== "undefined" && process.env.NODE_ENV === "production") {
    throw new Error(
      "a local registry endpoint is a development affordance and this process is in production: a verifier that will fetch 127.0.0.1 or 169.254.169.254 because a credential named it is a request forger",
    );
  }
  localRegistriesAllowed = allowed;
}

export function allowLocalRegistries(): boolean {
  return localRegistriesAllowed;
}

/** What kind of address a registry URL names. */
export type RegistryAddressClass = "public" | "loopback" | "link-local" | "private" | "unspecified" | "unparseable";

export interface RegistryAddress {
  /** The host as the URL wrote it, lowercased, without brackets. */
  host: string;
  class: RegistryAddressClass;
}

const LOOPBACK_V4 = /^127\./;
const LINK_LOCAL_V4 = /^169\.254\./;
const PRIVATE_V4 = [/^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./];
const UNSPECIFIED_V4 = /^0\.0\.0\.0$/;
/** Names that mean "this machine". A hostname that resolves to loopback cannot be told apart without DNS. */
const LOCAL_NAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);

/** The IPv6 classes, by their leading group. */
function classifyIpv6(host: string): RegistryAddressClass {
  const address = host.split("%")[0] ?? host;
  if (address === "::1" || address === "0:0:0:0:0:0:0:1") return "loopback";
  if (address === "::" || address === "0:0:0:0:0:0:0:0") return "unspecified";
  // `::ffff:a.b.c.d` is an IPv4 address wearing IPv6 clothes, and so is the hex form a URL parser writes:
  // `[::ffff:127.0.0.1]` becomes `::ffff:7f00:1`, which is loopback and must not be read as a public v6 address.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (mapped !== null) return classifyIpv4(mapped[1] as string);
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(address);
  if (hexMapped !== null) {
    const high = Number.parseInt(hexMapped[1] as string, 16);
    const low = Number.parseInt(hexMapped[2] as string, 16);
    return classifyIpv4(`${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`);
  }
  const first = (address.split(":").find((group) => group !== "") ?? "").toLowerCase();
  const value = Number.parseInt(first === "" ? "0" : first, 16);
  if (!Number.isFinite(value)) return "unparseable";
  // fe80::/10 link-local, fc00::/7 unique-local.
  if ((value & 0xffc0) === 0xfe80) return "link-local";
  if ((value & 0xfe00) === 0xfc00) return "private";
  return "public";
}

function classifyIpv4(host: string): RegistryAddressClass {
  const parts = host.split(".");
  if (parts.length !== 4) return "unparseable";
  const octets = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) return "unparseable";
  if (UNSPECIFIED_V4.test(host)) return "unspecified";
  if (LOOPBACK_V4.test(host)) return "loopback";
  if (LINK_LOCAL_V4.test(host)) return "link-local";
  if (PRIVATE_V4.some((pattern) => pattern.test(host))) return "private";
  return "public";
}

/** Classify a registry URL's host. Never throws: an unreadable URL is a class, not an exception. */
export function classifyRegistryAddress(url: string): RegistryAddress {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { host: "", class: "unparseable" };
  }
  // URL keeps the brackets on an IPv6 host; strip them so the classifier sees `::1`. A single trailing dot is the
  // same name - `http://localhost./` resolves to localhost - so it is removed before anything is compared.
  const host = parsed.hostname.replace(/^\[/, "").replace(/\]$/, "").replace(/\.$/, "").toLowerCase();
  if (host === "") return { host, class: "unparseable" };
  if (LOCAL_NAMES.has(host) || host.endsWith(".localhost")) return { host, class: "loopback" };
  if (host.includes(":")) return { host, class: classifyIpv6(host) };
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return { host, class: classifyIpv4(host) };
  // A name that is not an IP literal: public by this check, which is all a check without DNS can say.
  return { host, class: "public" };
}

/** Whether an address is one only this machine (or its network) can reach. */
export function isLocalAddress(address: RegistryAddress): boolean {
  return address.class !== "public";
}

/** How a refusal names the class it found, in words an operator can act on. */
export function addressClassWords(address: RegistryAddress): string {
  switch (address.class) {
    case "loopback":
      return "a loopback address, which is this machine and not a registry anywhere";
    case "link-local":
      return "a link-local address, which is where cloud metadata services answer";
    case "private":
      return "a private address, which is inside a network a verifier has no business reaching on a credential's word";
    case "unspecified":
      return "the unspecified address, which names no host at all";
    case "unparseable":
      return "not a readable host";
    default:
      return "a public address";
  }
}
