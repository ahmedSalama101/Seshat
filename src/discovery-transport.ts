// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { lookup } from "node:dns";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { type DiscoveryReader } from "./discovery-command.js";
import { httpRequest } from "./http.js";
import { PassportError } from "./issue.js";

// Conservative ordinary global-unicast destinations. Do not treat special-purpose anycast,
// translation, tunneling, multicast, documentation or unallocated address forms as public.
// https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
// https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
const excluded = new BlockList();
for (const [base, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.31.196.0", 24], ["192.52.193.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["192.175.48.0", 24], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
] as const) excluded.addSubnet(base, bits);
const v6GlobalUnicast = new BlockList();
v6GlobalUnicast.addSubnet("2000::", 3, "ipv6");
for (const [base, bits] of [
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["2620:4f:8000::", 48], ["3fff::", 20],
] as const) excluded.addSubnet(base, bits, "ipv6");

export function isPublicDiscoveryAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !excluded.check(address);
  return family === 6 && !address.includes("%") && v6GlobalUnicast.check(address, "ipv6") && !excluded.check(address, "ipv6");
}

/** Supply only vetted addresses to Node's actual connect (not a separate preflight DNS read). */
const lookupPublic: LookupFunction = (hostname, options, done) => {
  lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) { done(error, ""); return; }
    if (!addresses.length || addresses.some(({ address }) => !isPublicDiscoveryAddress(address))) {
      done(new Error("discovery hostname did not resolve exclusively to public addresses"), "");
      return;
    }
    if (options.all) done(null, addresses);
    else {
      const first = addresses[0]!;
      done(null, first.address, first.family);
    }
  });
};

export function discoveryHttpReader(options: {
  allowLocal: ReadonlySet<string>;
  signal: AbortSignal;
  onRequest: () => void;
  ca?: string | string[];
}): DiscoveryReader {
  return async (endpoint, path, accept) => {
    const base = new URL(endpoint.url);
    if (base.username || base.password || /[?#]/.test(endpoint.url)) throw new PassportError("invalid discovery endpoint base");
    const local = options.allowLocal.has(base.origin);
    if (base.protocol !== "https:" && !(local && base.protocol === "http:")) throw new PassportError("discovery requires HTTPS for this origin");
    const literal = base.hostname.replace(/^\[|\]$/g, "");
    if (!local && isIP(literal) && !isPublicDiscoveryAddress(literal)) {
      throw new PassportError("the registry has a non-public discovery address");
    }
    return await httpRequest(`${base.href.replace(/\/+$/, "")}${path}`, {
      accept, maxRedirects: 0, freshConnection: true, signal: options.signal,
      maxBytes: 1024 * 1024, onRequest: options.onRequest,
      ...(local ? {} : { lookup: lookupPublic }),
      ...(options.ca === undefined ? {} : { ca: options.ca }),
    });
  };
}
