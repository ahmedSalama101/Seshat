// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A credentialed request is believed over HTTPS, and a header alone does not make it so (R-088).
 *
 * The registry refuses a request carrying a token or a signature unless the socket is TLS or both ends are
 * loopback. That is right for a registry serving its own certificate and wrong for one behind a platform that
 * terminates TLS at its edge, which is how this build is deployed on Fly: the socket the registry sees is plain
 * HTTP from the platform's proxy, and the first real deployment refused every write with "credentialed requests
 * require HTTPS except on literal loopback".
 *
 * The fix cannot be "trust `X-Forwarded-Proto`": any client can write that header, and a registry that believed it
 * from anyone would accept a token in cleartext from anyone who typed one word. So the header is believed only when
 * the connection carrying it comes from an address in `--trusted-proxy`, and the case this file is about is the
 * one where it does not: a peer outside the list claiming HTTPS is still refused.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { credentialTransportAllowed } from "../src/index.js";

const PROXY = { localAddress: "172.19.0.2", remoteAddress: "172.19.0.5" };

test("a TLS socket is protected, and so is a socket with loopback at both ends", () => {
  assert.equal(credentialTransportAllowed({ tls: true, ...PROXY, trustedProxies: [] }), true);
  assert.equal(
    credentialTransportAllowed({ tls: false, localAddress: "127.0.0.1", remoteAddress: "127.0.0.1", trustedProxies: [] }),
    true,
  );
  assert.equal(
    credentialTransportAllowed({ tls: false, localAddress: "::1", remoteAddress: "::1", trustedProxies: [] }),
    true,
  );
});

test("a plain HTTP request from a peer that is not a proxy is refused, header or not", () => {
  assert.equal(credentialTransportAllowed({ tls: false, ...PROXY, trustedProxies: [] }), false);
  assert.equal(credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "https", trustedProxies: [] }), false);
  assert.equal(
    credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "https", trustedProxies: ["10.0.0.0/8"] }),
    false,
    "a peer outside the trusted-proxy list claimed HTTPS and was believed",
  );
});

test("a trusted proxy's word counts, and only for HTTPS", () => {
  const trustedProxies = ["172.19.0.0/16"];
  assert.equal(credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "https", trustedProxies }), true);
  assert.equal(
    credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "https, http", trustedProxies }),
    true,
    "the first hop is the client's leg; a trailing entry does not undo it",
  );
  assert.equal(credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "http", trustedProxies }), false);
  assert.equal(credentialTransportAllowed({ tls: false, ...PROXY, trustedProxies }), false, "no header, no claim");
  assert.equal(
    credentialTransportAllowed({ tls: false, ...PROXY, forwardedProto: "https", trustedProxies: ["172.19.0.5"] }),
    true,
    "an exact address in the list is enough",
  );
});

test("the loopback path is not the proxy path: one end loopback is not protected", () => {
  assert.equal(
    credentialTransportAllowed({ tls: false, localAddress: "127.0.0.1", remoteAddress: "172.19.0.5", trustedProxies: [] }),
    false,
  );
  assert.equal(credentialTransportAllowed({ tls: false, remoteAddress: undefined, trustedProxies: ["0.0.0.0/0"] }), false);
});
