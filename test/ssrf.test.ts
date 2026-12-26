// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A trust list must not be able to aim a verifier (federation review, F1).
 *
 * A registry endpoint is a URL a credential names, and the verifier fetches it. So a trusted registry - or a
 * compromised one - could name `http://127.0.0.1:9200`, `http://169.254.169.254/latest` or `http://10.0.0.5` and turn
 * the verifier into a request forger against its own host, its cloud metadata service or its private network. No key
 * is broken; the verifier does as it is told.
 *
 * These tests hold the refusal, the one explicit exception, and the transport default. They deliberately do not
 * import `test/fixtures/io.ts`, because that fixture turns the exception on for the suite.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { RegistryDirectory, registryEndpoint, setAllowLocalRegistries } from "../src/index.js";
import { classifyRegistryAddress } from "../src/registry-address.js";

const DID = "did:seshat:" + "1".repeat(64);

/** Every address that is only reachable from inside, and the class it has to be refused as. */
const REFUSED: [string, string][] = [
  ["http://127.0.0.1:9200", "loopback"],
  ["http://127.1.2.3:8080", "loopback"],
  ["http://localhost:8080", "loopback"],
  ["http://app.localhost:8080", "loopback"],
  ["http://[::1]:8080", "loopback"],
  ["http://169.254.169.254/latest/meta-data", "link-local"],
  ["http://[fe80::1]:8080", "link-local"],
  ["http://10.0.0.5:8080", "private"],
  ["http://172.16.4.4:8080", "private"],
  ["http://192.168.1.10:8080", "private"],
  ["http://[fc00::1]:8080", "private"],
  ["http://0.0.0.0:8080", "unspecified"],
  // An IPv4 address in IPv6 clothing is the same address.
  ["http://[::ffff:127.0.0.1]:8080", "loopback"],
];

test("every address a credential could use to reach inside is refused, by name", () => {
  setAllowLocalRegistries(false);
  try {
    for (const [url, kind] of REFUSED) {
      assert.equal(classifyRegistryAddress(url).class, kind, `${url} should classify as ${kind}`);
      assert.throws(
        () => registryEndpoint(DID, url),
        (error: Error) =>
          /is refused rather than fetched/.test(error.message) && error.message.includes(kind === "loopback" ? "loopback" : ""),
        `${url} must be refused`,
      );
    }
  } finally {
    setAllowLocalRegistries(true);
  }
});

test("a public address is accepted with the door shut", () => {
  setAllowLocalRegistries(false);
  try {
    assert.equal(registryEndpoint(DID, "https://registry.example.org").url, "https://registry.example.org");
    assert.equal(registryEndpoint(DID, "http://203.0.113.10:8080").url, "http://203.0.113.10:8080");
  } finally {
    setAllowLocalRegistries(true);
  }
});

test("the explicit exception is the only way through, and it names itself", () => {
  setAllowLocalRegistries(false);
  assert.throws(() => registryEndpoint(DID, "http://127.0.0.1:8080"), /is refused rather than fetched/);
  setAllowLocalRegistries(true);
  assert.equal(registryEndpoint(DID, "http://127.0.0.1:8080").url, "http://127.0.0.1:8080");
});

test("the exception cannot be turned on in production", () => {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  try {
    assert.throws(() => setAllowLocalRegistries(true), /development affordance and this process is in production/);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
    setAllowLocalRegistries(true);
  }
});

test("a trust-chain walk refuses a plain-http registry by default", async () => {
  setAllowLocalRegistries(false);
  try {
    // A public http endpoint passes the address check and is then refused by the transport: TLS is the default for a
    // walk, because the transport is the only thing binding a response to the registry the signed list named.
    const directory = new RegistryDirectory({ anchors: [registryEndpoint(DID, "http://203.0.113.10:8080")] });
    await assert.rejects(() => directory.health(registryEndpoint(DID, "http://203.0.113.10:8080")), /only talks to registries over TLS/);
  } finally {
    setAllowLocalRegistries(true);
  }
});
