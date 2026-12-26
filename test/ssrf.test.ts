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
  ["http://localhost./", "loopback"],
  ["http://app.localhost./:8080", "loopback"],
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

test("a name with a trailing dot is the same name, and is refused too", () => {
  // `new URL("http://localhost./").hostname` is "localhost." with the dot, so a check that compared the string
  // exactly let `http://localhost./` through while refusing `http://localhost/` (federation review, G1).
  setAllowLocalRegistries(false);
  try {
    for (const url of ["http://localhost./", "http://app.localhost./:8080", "http://127.0.0.1./:9200"]) {
      const address = classifyRegistryAddress(url);
      assert.notEqual(address.class, "public", `${url} must not classify as public`);
      assert.throws(() => registryEndpoint(DID, url), /is refused rather than fetched/, `${url} must be refused`);
    }
  } finally {
    setAllowLocalRegistries(true);
  }
});

test("a status list URL inside a passport is refused with the door shut", async () => {
  // G2: the list URL arrives inside the credential, so a passport someone sent could make the verifier fetch
  // `http://127.0.0.1:<port>/status-list#0`. The fetcher refuses the address itself, before any request is made.
  const { HttpStatusListFetcher } = await import("../src/index.js");
  setAllowLocalRegistries(false);
  try {
    const fetcher = new HttpStatusListFetcher();
    await assert.rejects(
      () => fetcher.fetch("http://127.0.0.1:47811/status-list#0"),
      /names 127\.0\.0\.1, which is a loopback address/,
    );
    await assert.rejects(
      () => fetcher.fetch("http://169.254.169.254/latest/meta-data"),
      /link-local address, which is where cloud metadata services answer/,
    );
    await assert.rejects(() => fetcher.fetchSince("http://10.0.0.5/list", 1, 1), /private address/);
  } finally {
    setAllowLocalRegistries(true);
  }
  // With the door open the address check passes, and the failure is the network's rather than the policy's.
  const fetcher = new HttpStatusListFetcher({ timeoutMs: 200 });
  await assert.rejects(() => fetcher.fetch("http://127.0.0.1:47811/status-list#0"), (error: Error) => !/refused|loopback address, which is/.test(error.message));
});

test("with the door shut, a walk cannot even be built on a local anchor", () => {
  // The suite's fixture opens the door for every registry it starts, so this is the one integration path that runs
  // with it closed: the directory's own constructor is where an anchor becomes a fetchable endpoint.
  setAllowLocalRegistries(false);
  try {
    assert.throws(
      () => new RegistryDirectory({ anchors: [{ did: DID, url: "http://127.0.0.1:8080" }] }),
      /is refused rather than fetched/,
    );
    assert.throws(
      () => new RegistryDirectory({ anchors: [{ did: DID, url: "http://169.254.169.254" }] }),
      /link-local address/,
    );
  } finally {
    setAllowLocalRegistries(true);
  }
});
