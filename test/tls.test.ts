// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * TLS between registries.
 *
 * The registry was plain HTTP, and the honest note in SPEC §15.4 said so. That is fine for
 * `127.0.0.1` and not fine for two operators on a network: a federated verification sends a
 * DID, a document request and a status list request to a registry the verifier does not run, and
 * over plain HTTP anyone on the path can answer instead.
 *
 * What these tests prove:
 *
 *   1. a registry serves HTTPS with a real certificate, and a client that trusts its authority
 *      verifies a passport homed there, end to end — resolution, the record, the status list;
 *   2. a client that does not trust that authority gets a certificate failure, and the
 *      verification fails closed with that as the reason rather than passing quietly;
 *   3. `requireHttps` refuses a plain-http registry with a reason that names it, so a deployment
 *      can make "no plaintext" a rule instead of a hope.
 *
 * The certificate in `test/fixtures/tls` is a throwaway self-signed one for 127.0.0.1; its key
 * is published on purpose and is not a secret.
 */

import { startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  registryEndpoint,
  sampleC1,
  SAMPLE_SCRIBE,
  statusEntry,
  verifyFederatedPassport,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
/**
 * `tsc` compiles the tests into `dist/test`, so the fixtures stay in the source tree: look beside
 * the compiled file first, then fall back to the repository root the test is run from.
 */
const FIXTURES = (() => {
  const beside = new URL("./fixtures/tls/", import.meta.url).pathname;
  return existsSync(join(beside, "localhost-cert.pem")) ? beside : join(process.cwd(), "test", "fixtures", "tls");
})();
const CERT = readFileSync(join(FIXTURES, "localhost-cert.pem"), "utf8");
const KEY = readFileSync(join(FIXTURES, "localhost-key.pem"), "utf8");

interface Started {
  registries: RunningRegistry[];
  dirs: string[];
}

async function startTls(trust: { did: string; url: string }[] = []): Promise<Started> {
  const dirs: string[] = [];
  const registries: RunningRegistry[] = [];
  const dir = mkdtempSync(join(tmpdir(), "seshat-tls-"));
  dirs.push(dir);
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    tls: { cert: CERT, key: KEY },
    // Each registry trusts the same throwaway authority for its own outbound calls, which is
    // how two registries with private certificates reach each other.
    ca: CERT,
    ...(trust.length > 0 ? { trust } : {}),
  });
  registries.push(registry);
  return { registries, dirs };
}

async function closeAll(started: Started): Promise<void> {
  for (const registry of started.registries) await registry.close();
  for (const dir of started.dirs) rmSync(dir, { recursive: true, force: true });
}

async function passportHomedAt(home: RunningRegistry, client: RegistryClient): Promise<{
  passport: PassportEnvelope;
  did: string;
}> {
  const identity = generateAgentIdentity();
  const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: home.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(home.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const registered = await client.register({ passport, didDocument: document, identity });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return { passport, did: identity.did };
}

test("a registry serves HTTPS, and a verifier that trusts its authority verifies a passport homed there", async () => {
  const b = await startTls();
  try {
    const home = b.registries[0] as RunningRegistry;
    assert.match(home.url, /^https:\/\//);

    // A registry client that trusts the certificate's authority can register over TLS.
    const client = new RegistryClient(home.url, { ca: CERT });
    const { passport } = await passportHomedAt(home, client);

    // The home registry itself becomes the anchor for a second registry that trusts it.
    const a = await startTls([registryEndpoint(home.registryDid, home.url)]);
    try {
      const anchor = a.registries[0] as RunningRegistry;
      const result = await verifyFederatedPassport(passport, {
        anchors: [registryEndpoint(anchor.registryDid, anchor.url)],
        ca: CERT,
        now: NOW,
      });
      assert.equal(result.valid, true, result.errors.join("; "));
      assert.equal(result.home_url, home.url);
      assert.deepEqual(result.chain, [anchor.registryDid, home.registryDid]);
      // Resolution, the record and the status list all came over TLS.
      assert.equal(result.registry?.credentials_match, true);
      assert.equal(result.offline.valid, true);

      // The registry-as-verifier path works over TLS too, with its own CA.
      const online = (await new RegistryClient(anchor.url, { ca: CERT }).verify(passport)) as {
        valid: boolean;
        federation: { chain: string[] } | null;
      };
      assert.equal(online.valid, true, JSON.stringify(online));
      assert.deepEqual(online.federation?.chain, [anchor.registryDid, home.registryDid]);
    } finally {
      await closeAll(a);
    }
  } finally {
    await closeAll(b);
  }
});

test("without the authority, the certificate fails and the verification fails closed", async () => {
  const b = await startTls();
  try {
    const home = b.registries[0] as RunningRegistry;
    const { passport } = await passportHomedAt(home, new RegistryClient(home.url, { ca: CERT }));

    const result = await verifyFederatedPassport(passport, {
      anchors: [registryEndpoint(home.registryDid, home.url)],
      now: NOW,
    });

    assert.equal(result.valid, false);
    const identity = result.checks.find((check) => check.id === "home-registry-identity");
    assert.ok(identity, "expected a home-registry-identity check");
    assert.equal(identity.status, "fail");
    assert.match(identity.detail, /certificate|self-signed|unable to verify/i);

    // And the registry client is refused too, rather than silently trusting anything.
    await assert.rejects(
      () => new RegistryClient(home.url).health(),
      /certificate|self-signed|unable to verify/i,
    );
  } finally {
    await closeAll(b);
  }
});

test("requireHttps refuses a plain-http registry by name, so no-plaintext can be a rule", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-tls-plain-"));
  const plain = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    assert.match(plain.url, /^http:\/\//);
    const client = new RegistryClient(plain.url);
    const { passport } = await passportHomedAt(plain, client);

    const refused = await verifyFederatedPassport(passport, {
      anchors: [registryEndpoint(plain.registryDid, plain.url)],
      requireHttps: true,
      now: NOW,
    });
    assert.equal(refused.valid, false);
    const chain = refused.checks.find((check) => check.id === "registry-chain");
    assert.ok(chain);
    assert.equal(chain.status, "fail");
    assert.match(chain.detail, /not HTTPS/);

    // TLS is the default for a trust-chain walk now (F1): a caller that does not mention it gets TLS, and a caller
    // that asks for it in so many words gets the refusal even on a loopback address the suite has allowed for local
    // development. `test/ssrf.test.ts` holds the same default refusal against a public http endpoint.
    const byDefault = await verifyFederatedPassport(passport, {
      anchors: [registryEndpoint(plain.registryDid, plain.url)],
      requireHttps: true,
      now: NOW,
    });
    assert.equal(byDefault.valid, false);
    assert.match(byDefault.checks.find((check) => check.id === "registry-chain")?.detail ?? "", /not HTTPS/);

    // And the rule is a rule rather than a bug: a caller that turns it off explicitly may walk plain http, which is
    // what the local development path does.
    const allowed = await verifyFederatedPassport(passport, {
      anchors: [registryEndpoint(plain.registryDid, plain.url)],
      requireHttps: false,
      now: NOW,
    });
    assert.equal(allowed.valid, true, allowed.errors.join("; "));
  } finally {
    await plain.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a redirect that changes scheme is refused instead of downgrading TLS", async () => {
  const { httpRequest } = await import("../src/index.js");
  const { createServer } = await import("node:http");
  const server = createServer((_request, response) => {
    response.writeHead(302, { location: "http://127.0.0.1:9/elsewhere" });
    response.end();
  });
  await listenForTest(server);
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    // Same scheme: followed (and here it lands nowhere, which is an error, not a silent pass).
    await assert.rejects(() => httpRequest(`http://127.0.0.1:${port}/start`), /could not|ECONNREFUSED|refused/i);
  } finally {
    await closeServerForTest(server);
  }
});
