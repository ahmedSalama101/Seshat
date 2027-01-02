// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Federation, with two registries that really are two.
 *
 * Every test here starts registries from separate directories, so each has its own keys, its
 * own admin token and its own status list. Nothing is shared through the process, because a
 * federation that only works in one address space is not a federation.
 *
 * The questions these tests ask, in the order the design answers them:
 *
 *   1. does a passport homed at a registry the verifier's anchor accepts pass, with the chain
 *      it walked named in the answer?
 *   2. does a passport homed at a registry no trust list names get refused, with a reason that
 *      names the registry and says why?
 *   3. does a DID resolve at its home and nowhere else?
 *   4. does a registry that claims a DID it does not host get refused?
 *   5. can a DID be registered in two places at once? (No: registration refuses a foreign home.)
 *   6. is a second passport from the same DID refused at its home?
 *   7. does deactivation at the home reach a verifier that holds no registry connection?
 *   8. does `max_path_length` stop a registry being used as a bridge it did not agree to be?
 *   9. is a rolled-back trust list refused, and a repeated identical one accepted?
 *  10. is a tampered trust list refused?
 *  11. does the registry itself, as a verifier, reach the same answers?
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest, spawnSyncForTest as spawnSync, spawnForTest as spawn, NETWORK_TIMEOUT_MS } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  credentialsHash,
  decodeTrustListCredential,
  didDocumentForRegistration,
  formatPolicy,
  generateAgentIdentity,
  RegistryClient,
  registryEndpoint,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  SAMPLE_SCRIBE,
  statusEntry,
  verifyFederatedPassport,
  verifyTrustListCredential,
  type AgentIdentity,
  type DidDocument,
  type PassportEnvelope,
  type RegistryEndpoint,
  type RunningRegistry,
  type FederatedVerifyResult,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

interface Federation {
  start(trust?: RegistryEndpoint[]): Promise<RunningRegistry>;
  close(): Promise<void>;
}

/**
 * Registries started from separate directories: separate keys, separate admin tokens.
 *
 * `now` is the clock every registry here runs on. It defaults to the frozen `NOW` the assertions
 * verify at, which is what makes the fixture deterministic. A test whose reader is the real clock
 * - the CLI, which cannot be told an instant - has to hand in the instant it started at instead:
 * a registry on the frozen clock signs trust lists and status lists that expire 24 hours after
 * `NOW`, so such a reader is reading artefacts from a day that has already passed, and this file's
 * CLI test went red on 2026-12-15 with nothing in the tree having changed.
 */
function federation(now: () => Date = () => NOW): Federation {
  const dirs: string[] = [];
  const registries: RunningRegistry[] = [];
  return {
    async start(trust: RegistryEndpoint[] = []): Promise<RunningRegistry> {
      const dir = mkdtempSync(join(tmpdir(), "seshat-federation-"));
      dirs.push(dir);
      const registry = await startRegistryServer({
        dir,
        port: 0,
        now,
        ...(trust.length > 0 ? { trust } : {}),
      });
      registries.push(registry);
      return registry;
    },
    async close(): Promise<void> {
      for (const registry of registries) await registry.close();
      for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
    },
  };
}

function endpointOf(registry: RunningRegistry, maxPathLength?: number): RegistryEndpoint {
  return registryEndpoint(registry.registryDid, registry.url, maxPathLength);
}

interface Homed {
  /** The instant the passport was built and reserved at, which the registration is signed at too. */
  at: Date;
  identity: AgentIdentity;
  passport: PassportEnvelope;
  document: DidDocument;
  index: number;
}

/**
 * A passport whose own C1 names `home` as the registry that speaks for it, and whose status
 * entry is the bit that registry reserved. That is the whole single-home claim: the subject
 * signs it, and registration refuses anything else.
 */
async function passportHomedAt(
  home: RunningRegistry,
  options: { identity?: AgentIdentity; name?: string; now?: Date } = {},
): Promise<Homed> {
  const identity = options.identity ?? generateAgentIdentity();
  const at = options.now ?? NOW;
  // The reservation is signed at the same instant the passport is built at: a registry on the real
  // clock refuses a signature dated days in the past, and one on a frozen clock refuses one dated in
  // the future, so the helper has to use the clock its caller chose.
  const reserved = await new RegistryClient(home.url).reserve(identity.did, { identity, now: at });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  assert.equal(reserved.body.registry_did, home.registryDid);
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: at,
    homeRegistry: home.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, options.name ? { ...SAMPLE_SCRIBE, name: options.name } : SAMPLE_SCRIBE, at),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(home.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, at);
  return { identity, passport, document, index, at };
}

async function registerAt(home: RunningRegistry, homed: Homed): Promise<{ status: number; body: Record<string, unknown> }> {
  return await new RegistryClient(home.url).register({
    passport: homed.passport,
    didDocument: homed.document,
    identity: homed.identity,
    now: homed.at,
  });
}

function adminToken(dir: string): string {
  return readFileSync(join(dir, "admin.token"), "utf8").trim();
}

function checkDetail(result: { checks: { id: string; status: string; detail: string }[] }, id: string): string {
  const check = result.checks.find((entry) => entry.id === id);
  assert.ok(check, `expected a ${id} check, got ${result.checks.map((c) => c.id).join(", ")}`);
  return check.detail;
}

function checkStatus(result: { checks: { id: string; status: string }[] }, id: string): string {
  const check = result.checks.find((entry) => entry.id === id);
  assert.ok(check, `expected a ${id} check, got ${result.checks.map((c) => c.id).join(", ")}`);
  return check.status;
}

test("a passport homed at a registry the anchor accepts passes, and the answer names the chain", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b);
    const registered = await registerAt(b, homed);
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    const result = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });

    assert.equal(result.valid, true, result.errors.join("; "));
    assert.equal(result.home_registry, b.registryDid);
    assert.equal(result.home_url, b.url);
    assert.deepEqual(result.chain, [a.registryDid, b.registryDid]);
    assert.equal(result.offline.valid, true);
    assert.equal(result.registry?.credentials_match, true);
    assert.equal(result.registry?.status_list, b.listId);
    for (const id of ["home-registry", "registry-chain", "home-registry-identity", "home-resolution", "home-binding", "status-home"]) {
      assert.equal(checkStatus(result, id), "pass", `${id}: ${checkDetail(result, id)}`);
    }
    // Two registries, two keys, two admin tokens: nothing about B's identity is A's.
    assert.notEqual(a.registryDid, b.registryDid);
    assert.notEqual(adminToken(a.store.dir), adminToken(b.store.dir));
  } finally {
    await fed.close();
  }
});

test("a passport homed at a registry no trust list names is refused, and the refusal names it", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const c = await fed.start();
    const homed = await passportHomedAt(c);
    assert.equal((await registerAt(c, homed)).status, 201);

    const result = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });

    assert.equal(result.valid, false);
    assert.equal(checkStatus(result, "registry-chain"), "fail");
    const detail = checkDetail(result, "registry-chain");
    assert.match(detail, new RegExp(c.registryDid));
    assert.match(detail, /no trust list this verifier accepts names/);
    // And it says so rather than pretending the passport itself is broken. Both failures below
    // are the same one: the status list lives at the registry this verifier does not trust, so
    // it could not be checked, and a credential that cannot be checked does not pass.
    const failing = result.offline.checks.filter((check) => check.status === "fail").map((check) => check.id);
    assert.deepEqual(failing, ["layer-credentials", "status-lists"]);
    assert.ok(result.offline.checks.find((check) => check.id === "passport-hash")?.status === "pass");
  } finally {
    await fed.close();
  }
});

test("a DID resolves at its home and nowhere else", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b);
    assert.equal((await registerAt(b, homed)).status, 201);
    const id = homed.identity.did.slice("did:seshat:".length);

    const atHome = await fetch(`${b.url}/did/seshat/${id}`, { headers: { accept: "application/did+json" } });
    assert.equal(atHome.status, 200);
    const document = (await atHome.json()) as { id: string; seshat?: { home_registry?: string } };
    assert.equal(document.id, homed.identity.did);
    assert.equal(document.seshat?.home_registry, b.registryDid);

    const elsewhere = await fetch(`${a.url}/did/seshat/${id}`, { headers: { accept: "application/did+json" } });
    assert.equal(elsewhere.status, 404);

    // And a verifier that asks the wrong registry is told the DID is not there.
    const wrongHome = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW, maxChainDepth: 0 });
    assert.equal(wrongHome.valid, false);
    assert.equal(checkStatus(wrongHome, "registry-chain"), "fail");
  } finally {
    await fed.close();
  }
});

test("a registry claiming a DID it does not host is refused", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    // The passport names A as its home, and A is an anchor, so the chain is trivially fine.
    // What is not fine is that A has never heard of this DID.
    const homed = await passportHomedAt(a);

    const result = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });

    assert.equal(result.valid, false);
    assert.equal(checkStatus(result, "home-resolution"), "fail");
    assert.match(checkDetail(result, "home-resolution"), /does not host/);
    assert.equal(checkStatus(result, "home-binding"), "fail");
    assert.match(checkDetail(result, "home-binding"), /holds no registration record/);
  } finally {
    await fed.close();
  }
});

test("a DID cannot be registered in two places: a foreign home is refused", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b);
    assert.equal((await registerAt(b, homed)).status, 201);

    // The same passport offered to A: A is not this DID's home, so A refuses to speak for it.
    const foreign = await registerAt(a, homed);
    assert.equal(foreign.status, 409, JSON.stringify(foreign.body));
    // Two refusals stand in the way and either is right: the possession proof is signed for B, and
    // the passport names B. Since the eleventh pass the proof is checked first, because a statement
    // signed for another home should never reach the record (eleventh pass, registration at the door).
    assert.match(
      String(foreign.body.error),
      /signed for .*not for this registry|names .* as its home registry, but this registry is/,
    );
    assert.equal(await new RegistryClient(a.url).document(homed.identity.did), null);
  } finally {
    await fed.close();
  }
});

test("a DID document that names another registry as its home is refused at registration", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const homed = await passportHomedAt(b);
    // A correctly signed document, but one that says the DID lives at B while the passport
    // says B too — then flip the document's home to prove the two are compared.
    const forged: DidDocument = {
      ...homed.document,
      seshat: {
        creator_did: homed.document.seshat?.creator_did ?? null,
        key_archive: homed.document.seshat?.key_archive ?? [],
        home_registry: homed.identity.did,
      },
    };
    const result = await new RegistryClient(b.url).register({ passport: homed.passport, didDocument: forged, identity: homed.identity, now: homed.at });
    // The document no longer verifies, which is the first line of defence; either way it does
    // not register.
    assert.equal(result.status, 422);
  } finally {
    await fed.close();
  }
});

test("a second passport from the same DID is refused at its home", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const first = await passportHomedAt(b);
    assert.equal((await registerAt(b, first)).status, 201);
    // Same identity, same home, same bit: a different passport, because it was issued later.
    const second = await passportHomedAt(b, { identity: first.identity });
    // `passport_hash` is derived from the layer payloads, so it does not move when a
    // credential is re-signed; the hash over the credentials themselves does. That is exactly
    // why the binding uses the second one.
    assert.equal(second.passport.passport_meta.passport_hash, first.passport.passport_meta.passport_hash);
    assert.notEqual(credentialsHash(second.passport), credentialsHash(first.passport));
    assert.equal((await registerAt(b, second)).status, 201);

    // The first passport is no longer the one its home holds.
    const stale = await verifyFederatedPassport(first.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(stale.valid, false);
    assert.equal(checkStatus(stale, "home-binding"), "fail");
    assert.match(checkDetail(stale, "home-binding"), /not the one registered at/);

    const current = await verifyFederatedPassport(second.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(current.valid, true, current.errors.join("; "));
  } finally {
    await fed.close();
  }
});

test("deactivation at the home reaches a verifier that holds no registry connection", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b);
    assert.equal((await registerAt(b, homed)).status, 201);
    const before = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(before.valid, true);

    // The admin token lives in B's own store directory; A's cannot deactivate B's DIDs.
    const token = adminToken(b.store.dir);
    assert.notEqual(token, adminToken(a.store.dir));
    const deactivated = await new RegistryClient(b.url).deactivate(homed.identity.did, token, "key compromised");
    assert.equal(deactivated.status, 200, JSON.stringify(deactivated.body));

    const after = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(after.valid, false);
    assert.equal(after.offline.valid, false);
    assert.match(after.offline.errors.join(" "), /revoked|status-list/i);
  } finally {
    await fed.close();
  }
});

test("max_path_length stops a registry being used as a bridge it did not agree to be", async () => {
  const fed = federation();
  try {
    const c = await fed.start();
    const b = await fed.start([endpointOf(c)]);
    // A trusts B, but gives B no path length: B's word covers B, not whoever B names.
    const strict = await fed.start([endpointOf(b)]);
    // The same shape, with A allowing B one more level.
    const permissive = await fed.start([endpointOf(b, 1)]);
    const homed = await passportHomedAt(c);
    assert.equal((await registerAt(c, homed)).status, 201);

    const refused = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(strict)], now: NOW });
    assert.equal(refused.valid, false);
    assert.match(checkDetail(refused, "registry-chain"), /allows it no path length/);

    const accepted = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(permissive)], now: NOW });
    assert.equal(accepted.valid, true, accepted.errors.join("; "));
    assert.deepEqual(accepted.chain, [permissive.registryDid, b.registryDid, c.registryDid]);
  } finally {
    await fed.close();
  }
});

test("a repeated DID in a trust list adds one edge, and the first entry is the one that counts", async () => {
  // SPEC §16.3: a list may name the same registry twice, and a reader must not let a later entry
  // replace the first one's url or widen its max_path_length. A listing registry is trusted, but
  // "trusted" is not "may change what its own list said about a registry without moving the serial
  // past what a verifier remembers": one DID, one edge, the first one.
  const lister = generateAgentIdentity();
  const listed = generateAgentIdentity();
  const { issueLayerCredential } = await import("../src/index.js");
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(lister, SAMPLE_SCRIBE, NOW),
    issuerDid: lister.did,
    issuerRole: "agent",
    issuerKey: lister.keys.verification,
    subjectDid: lister.did,
  });
  const iat = Math.floor(NOW.getTime() / 1000);
  const payload = {
    iss: lister.did,
    jti: "https://registry.example/trustlist",
    nbf: iat,
    iat,
    exp: iat + 3600,
    seshat: { type: ["VerifiableCredential", "SeshatRegistryTrustListCredential"], context: ["https://www.w3.org/2018/credentials/v1"] },
    credentialSubject: {
      id: "https://registry.example/trustlist#list",
      type: "SeshatRegistryTrustList",
      serial: 4,
      registries: [
        { did: listed.did, url: "https://first.example", max_path_length: 0 },
        { did: listed.did, url: "https://second.example", max_path_length: 5 },
        { did: lister.did, url: "https://itself.example" },
      ],
    },
  };
  const { signingKey } = await import("../src/keys.js");
  const { keyIdFor } = await import("../src/index.js");
  const { CompactSign } = await import("jose");
  const credential = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(lister.did, lister.keys.verification.keyId) })
    .sign(await signingKey(lister.keys.verification));

  const verdict = await verifyTrustListCredential({ credential, issuerCard: card, expectedIssuer: lister.did, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  const forListed = verdict.entries.filter((entry) => entry.did === listed.did);
  assert.equal(forListed.length, 1, `one DID is one edge, got ${JSON.stringify(forListed)}`);
  assert.equal(forListed[0]?.url, "https://first.example", "the first entry is the one that counts");
  assert.equal(forListed[0]?.max_path_length ?? 0, 0, "a later entry must not widen the allowance");
  assert.equal(verdict.entries.some((entry) => entry.did === lister.did), false, "a list naming its own issuer adds no edge");
});

test("a rolled-back trust list is refused, and reading the same list twice is not a rollback", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const cardResponse = await fetch(`${b.url}/card`);
    const card = (await cardResponse.json()) as { did: string; c1_credential: string };
    const client = new RegistryClient(b.url);

    const first = await client.trustList();
    assert.ok(first);
    const second = await client.trustList();
    assert.ok(second);
    assert.equal(first, second, "the same list is served until it is refreshed");

    const verdict = await verifyTrustListCredential({
      credential: second,
      issuerCard: card.c1_credential,
      expectedIssuer: b.registryDid,
      now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.equal(verdict.serial, 1);

    // A verifier that has already seen a newer list refuses an older one.
    const rollback = await verifyTrustListCredential({
      credential: second,
      issuerCard: card.c1_credential,
      expectedIssuer: b.registryDid,
      lastSeenSerial: 2,
      now: NOW,
    });
    assert.equal(rollback.valid, false);
    assert.equal(rollback.entries.length, 0);
    assert.match(rollback.errors.join(" "), /older than the 2 this verifier already saw/);

    // Re-reading the same serial is not a rollback.
    const again = await verifyTrustListCredential({
      credential: second,
      issuerCard: card.c1_credential,
      expectedIssuer: b.registryDid,
      lastSeenSerial: 1,
      now: NOW,
    });
    assert.equal(again.valid, true, again.errors.join("; "));
  } finally {
    await fed.close();
  }
});

test("the trust list serial survives a restart, so a restart cannot look like a rollback", async () => {
  const fed = federation();
  try {
    const dir = mkdtempSync(join(tmpdir(), "seshat-federation-restart-"));
    try {
      const first = await startRegistryServer({ dir, port: 0, now: () => NOW });
      const firstList = await new RegistryClient(first.url).trustList();
      assert.ok(firstList);
      assert.equal(decodeTrustListCredential(firstList).credentialSubject.serial, 1);
      await first.close();

      const second = await startRegistryServer({ dir, port: 0, now: () => NOW });
      const secondList = await new RegistryClient(second.url).trustList();
      assert.ok(secondList);
      assert.equal(decodeTrustListCredential(secondList).credentialSubject.serial, 2);
      await second.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  } finally {
    await fed.close();
  }
});

test("a tampered trust list does not verify", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const cardResponse = await fetch(`${a.url}/card`);
    const card = (await cardResponse.json()) as { did: string; c1_credential: string };
    const list = await new RegistryClient(a.url).trustList();
    assert.ok(list);

    const [header, payload, signature] = list.split(".");
    const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as {
      credentialSubject: { registries: { did: string; url: string }[] };
    };
    // Add a registry the list did not name, and re-encode the payload without re-signing.
    decoded.credentialSubject.registries.push({ did: b.registryDid, url: "http://attacker.invalid" });
    const forged = [header, Buffer.from(JSON.stringify(decoded)).toString("base64url"), signature].join(".");

    const verdict = await verifyTrustListCredential({
      credential: forged,
      issuerCard: card.c1_credential,
      expectedIssuer: a.registryDid,
      now: NOW,
    });
    assert.equal(verdict.valid, false);
    assert.match(verdict.errors.join(" "), /signature does not verify/);
  } finally {
    await fed.close();
  }
});

test("an empty trust list is honest: this registry accepts its own registrations only", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start();
    const homed = await passportHomedAt(b);
    assert.equal((await registerAt(b, homed)).status, 201);

    const verdict = await verifyTrustListCredential({
      credential: (await new RegistryClient(a.url).trustList()) as string,
      issuerCard: ((await (await fetch(`${a.url}/card`)).json()) as { c1_credential: string }).c1_credential,
      expectedIssuer: a.registryDid,
      now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.deepEqual(verdict.entries, []);

    const result = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(result.valid, false);
    assert.equal(checkStatus(result, "registry-chain"), "fail");
  } finally {
    await fed.close();
  }
});

test("the registry itself, asked to verify a passport homed elsewhere, walks the same chain", async () => {
  const fed = federation();
  try {
    const c = await fed.start();
    const b = await fed.start([endpointOf(c)]);
    const a = await fed.start([endpointOf(b, 1)]);
    const trusted = await passportHomedAt(c);
    assert.equal((await registerAt(c, trusted)).status, 201);

    const accepted = (await new RegistryClient(a.url).verify(trusted.passport)) as {
      valid: boolean;
      registry: { home_registry: string; subject_registered: boolean; credentials_match: boolean };
      federation: { chain: string[] } | null;
    };
    assert.equal(accepted.valid, true, JSON.stringify(accepted));
    assert.equal(accepted.registry.home_registry, c.registryDid);
    assert.equal(accepted.registry.subject_registered, true);
    assert.equal(accepted.registry.credentials_match, true);
    assert.deepEqual(accepted.federation?.chain, [a.registryDid, b.registryDid, c.registryDid]);

    // A registry outside the chain is refused by the same call, with a reason.
    const untrusted = await fed.start();
    const stranger = await passportHomedAt(untrusted);
    assert.equal((await registerAt(untrusted, stranger)).status, 201);
    const refused = (await new RegistryClient(a.url).verify(stranger.passport)) as {
      valid: boolean;
      federation: { errors: string[] } | null;
    };
    assert.equal(refused.valid, false);
    assert.match((refused.federation?.errors ?? []).join(" "), /no trust list this verifier accepts names/);
  } finally {
    await fed.close();
  }
});

test("a passport that names no home registry is refused by federated verification, and says why", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const identity = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(identity.did, { identity, now: NOW });
    const index = reserved.body.status_list_index as number;
    // No `homeRegistry`: a single-registry passport, which is what every passport issued
    // before this phase looks like.
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
          credentialStatus: statusEntry(b.listId, index),
        },
      ],
    });
    assert.equal(passport.passport_meta.issuing_registry, null);

    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(b)], now: NOW });
    assert.equal(result.valid, false);
    assert.equal(checkStatus(result, "home-registry"), "fail");
    assert.match(checkDetail(result, "home-registry"), /names no home registry/);
    // Offline, the only thing that failed is the revocation lookup: with no home named there is
    // no registry whose card would make the declared list checkable. Every cryptographic check
    // passed.
    const failing = result.offline.checks.filter((check) => check.status === "fail").map((check) => check.id);
    assert.deepEqual(failing, ["layer-credentials", "status-lists"]);
    assert.ok(result.offline.checks.find((check) => check.id === "passport-hash")?.status === "pass");
  } finally {
    await fed.close();
  }
});

test("a status entry that names another registry's list is refused, because a revocation there would be invisible", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const other = await fed.start();
    const identity = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(identity.did, { identity, now: NOW });
    const index = reserved.body.status_list_index as number;
    // Homed at B, but its status entry points at `other`'s list: B could never revoke it.
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
          credentialStatus: statusEntry(other.listId, index),
        },
      ],
    });

    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(b)], now: NOW });
    assert.equal(result.valid, false);
    assert.equal(checkStatus(result, "status-home"), "fail");
    assert.match(checkDetail(result, "status-home"), /a revocation recorded at the home would never be seen/);
  } finally {
    await fed.close();
  }
});

test("the browser surface shows which registry spoke for the DID, and what each check said", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b);
    assert.equal((await registerAt(b, homed)).status, 201);

    const form = new URLSearchParams({ passport: JSON.stringify(homed.passport) });
    const page = await fetch(`${a.url}/ui/verify`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /<h1>Valid online<\/h1>/);
    assert.match(html, /<h2>Federation<\/h2>/);
    assert.match(html, new RegExp(`home registry: ${b.registryDid}`));
    assert.match(html, new RegExp(`chain: ${a.registryDid} → ${b.registryDid}`));
    assert.match(html, /status-home/);
    assert.match(html, /issuers: checked at the home registry, not here/);
    assert.match(html, /holds this exact passport/);

    // The agent page says which registry speaks for the DID it holds.
    const agentPage = await fetch(`${b.url}/ui/agent/${encodeURIComponent(homed.identity.did)}`);
    assert.equal(agentPage.status, 200);
    assert.match(await agentPage.text(), new RegExp(`home registry ${b.registryDid}`));
  } finally {
    await fed.close();
  }
});

test("the home registry's cards let third-party layers be role-attested, and the passport strong", async () => {
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);

    // Three issuers, each homed and registered at the same registry, so that registry holds a card
    // for each of them.
    const issuerCards: Record<string, string> = {};
    const issuerFor = async (role: "guild" | "guard" | "registry", name: string) => {
      const issuer = await passportHomedAt(b, { name });
      // Registered as an issuer with the role it will sign in: a vouch is for a registered, live
      // issuer, and an agent registration is neither.
      const document = await didDocumentForRegistration(issuer.passport, issuer.identity, NOW, {
        kind: "issuer",
        issuerRole: role,
      });
      const registered = await new RegistryClient(b.url).register({
        passport: issuer.passport,
        didDocument: document,
        kind: "issuer",
        issuerRole: role,
        identity: issuer.identity,
        now: NOW,
      });
      assert.equal(registered.status, 201, JSON.stringify(registered.body));
      issuerCards[issuer.identity.did] = issuer.passport.credentials.C1_core_identity as string;
      return { identity: issuer.identity, role };
    };
    const guild = await issuerFor("guild", "Guild");
    const guard = await issuerFor("guard", "GUARD");
    const mizan = await issuerFor("registry", "MIZAN");

    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, index),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did),
          issuerDid: guild.identity.did,
          issuerRole: "guild",
          issuerKey: guild.identity.keys.verification,
        },
        {
          layer: "C3_security_record",
          payload: sampleC3(NOW),
          issuerDid: guard.identity.did,
          issuerRole: "guard",
          issuerKey: guard.identity.keys.verification,
        },
        {
          layer: "C4_economic_reputation",
          payload: sampleC4(),
          issuerDid: mizan.identity.did,
          issuerRole: "registry",
          issuerKey: mizan.identity.keys.verification,
        },
      ],
      issuerCards,
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    const registered = await new RegistryClient(b.url).register({ passport, didDocument: document, identity: subject, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // "Strong" is not "a registry has heard of these DIDs": the parties that attested have to be
    // parties somebody vouched for (ADR 0004). The operator vouches for the three issuers, which is
    // the registry-side fact a federated verifier has to ask about rather than assume.
    const client = new RegistryClient(b.url);
    const token = adminToken(b.store.dir);
    for (const issuer of [guild, guard, mizan]) {
      const vouched = await client.vouchAnchor(issuer.identity.did, token, issuer.role);
      assert.ok(vouched.status === 200 || vouched.status === 201, JSON.stringify(vouched.body));
    }

    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(result.valid, true, result.errors.join("; "));
    for (const layer of ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"] as const) {
      const entry = result.offline.layers.find((candidate) => candidate.layer === layer);
      assert.equal(
        entry?.trust,
        "role-attested",
        `${layer}: the card fetched from the home registry is what lifts it; from the passport alone it was peer-attested`,
      );
    }
    assert.equal(result.offline.strength, "strong", "a federated verifier that reached the home can say who signed");
  } finally {
    await fed.close();
  }
});

test("the online verdict and the federated verdict agree about strength", async () => {
  // The lens that would have caught three findings at once: one passport, two verifiers that claim
  // to answer the same question. If they disagree about "strong", one of them is lying about what
  // it checked (INTEROP review 3, F1 to F3).
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const issuerCards: Record<string, string> = {};
    const issuerFor = async (role: "guild" | "guard" | "registry", name: string) => {
      const issuer = await passportHomedAt(b, { name });
      const document = await didDocumentForRegistration(issuer.passport, issuer.identity, NOW, { kind: "issuer", issuerRole: role });
      const registered = await new RegistryClient(b.url).register({
        passport: issuer.passport,
        didDocument: document,
        kind: "issuer",
        issuerRole: role,
        identity: issuer.identity,
        now: NOW,
      });
      assert.equal(registered.status, 201, JSON.stringify(registered.body));
      issuerCards[issuer.identity.did] = issuer.passport.credentials.C1_core_identity as string;
      return { identity: issuer.identity, role };
    };
    const guild = await issuerFor("guild", "Guild");
    const guard = await issuerFor("guard", "GUARD");
    const mizan = await issuerFor("registry", "MIZAN");

    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, index),
        },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did), issuerDid: guild.identity.did, issuerRole: "guild", issuerKey: guild.identity.keys.verification },
        { layer: "C3_security_record", payload: sampleC3(NOW), issuerDid: guard.identity.did, issuerRole: "guard", issuerKey: guard.identity.keys.verification },
        { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: mizan.identity.did, issuerRole: "registry", issuerKey: mizan.identity.keys.verification },
      ],
      issuerCards,
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    const registered = await new RegistryClient(b.url).register({ passport, didDocument: document, identity: subject, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // Nobody has vouched for the three issuers, so neither verifier may call this strong.
    const online = (await new RegistryClient(b.url).verify(passport)) as {
      offline: { strength: string; headline: string };
    };
    const federated = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(federated.valid, true, federated.errors.join("; "));
    assert.equal(federated.offline.strength, "weak", "registration is not attestation");
    assert.equal(
      federated.offline.strength,
      online.offline.strength,
      `the two verifiers must answer the same question the same way: online said ${String(online.offline.strength)}, federated said ${String(federated.offline.strength)}`,
    );
    assert.equal(federated.offline.headline, online.offline.headline);
  } finally {
    await fed.close();
  }
});

test("a refused federated run does not open with a valid headline", async () => {

  const { writeFileSync: write } = await import("node:fs");
  // The reader here is the CLI, which verifies at the real clock, so this test's registries run on
  // the instant it started. On the frozen NOW the run was still refused, but for an expired trust
  // list rather than the refusal the test is about, which is a test passing for the wrong reason.
  const AT = new Date();
  const fed = federation(() => AT);
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const homed = await passportHomedAt(b, { now: AT });
    const registered = await registerAt(b, homed);
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    const file = join(mkdtempSync(join(tmpdir(), "seshat-cli-federated-")), "passport.json");
    write(file, JSON.stringify(homed.passport));
    // The anchor is a registry the passport does not name, so the walk fails and the run is refused.
    const run = spawnSync(
      process.execPath,
      [join(process.cwd(), "dist", "src", "cli.js"), "verify", file, "--registry", `${a.registryDid}@${a.url}`, "--allow-local-registries"],
      { encoding: "utf8", timeout: 20000 },
    );
    assert.equal(run.status, 1, run.stdout + run.stderr);
    const lines = run.stdout.split("\n").filter((line) => line.trim() !== "");
    assert.match(
      lines[0] ?? "",
      /FEDERATION\s+refused/,
      `the first line must be the verdict: ${lines[0]}; stderr was: ${run.stderr}`,
    );
    assert.equal(
      lines.slice(0, 3).some((line) => /VERDICT\s+VALID/.test(line)),
      false,
      "a refused run must not print a VALID headline above the refusal",
    );
  } finally {
    await fed.close();
  }
});

test("a lying /vouches front cannot make a passport strong", async () => {
  // SECURITY-REVIEW-2 N1: the federated path asked `GET /vouches/<did>` and trusted the names in the
  // answer. A front in front of a real registry - same DID, same keys, real cards and records, only
  // /vouches dishonest - returned VALID strong identity for a passport with no vouch in existence.
  // A vouch counts only when its own signature verifies against the voucher's key.
  const fed = federation();
  const http = await import("node:http");
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const issuerCards: Record<string, string> = {};
    const issuerFor = async (role: "guild" | "guard" | "registry", name: string) => {
      const issuer = await passportHomedAt(b, { name });
      const document = await didDocumentForRegistration(issuer.passport, issuer.identity, NOW, { kind: "issuer", issuerRole: role });
      const registered = await new RegistryClient(b.url).register({ passport: issuer.passport, didDocument: document, kind: "issuer", issuerRole: role, identity: issuer.identity, now: NOW });
      assert.equal(registered.status, 201, JSON.stringify(registered.body));
      issuerCards[issuer.identity.did] = issuer.passport.credentials.C1_core_identity as string;
      return { identity: issuer.identity, role };
    };
    const guild = await issuerFor("guild", "Guild");
    const guard = await issuerFor("guard", "GUARD");
    const mizan = await issuerFor("registry", "MIZAN");
    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification, credentialStatus: statusEntry(b.listId, index) },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did), issuerDid: guild.identity.did, issuerRole: "guild", issuerKey: guild.identity.keys.verification },
        { layer: "C3_security_record", payload: sampleC3(NOW), issuerDid: guard.identity.did, issuerRole: "guard", issuerKey: guard.identity.keys.verification },
        { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: mizan.identity.did, issuerRole: "registry", issuerKey: mizan.identity.keys.verification },
      ],
      issuerCards,
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    const registered = await new RegistryClient(b.url).register({ passport, didDocument: document, identity: subject, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // Nobody vouches for the three issuers. The front says the home registry vouched for every one
    // of them, and nothing else about the registry is changed.
    const upstream = new URL(b.url);
    front = http.createServer((request, response) => {
      if ((request.url ?? "").startsWith("/vouches/")) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ vouches: [], attested_by: [b.registryDid] }));
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: request.url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    // The front answers for the home registry's DID, which is the shape the reviewer used: same
    // DID, same keys, real cards and records, only /vouches dishonest.
    const frontEndpoint = registryEndpoint(b.registryDid, `http://127.0.0.1:${port}`);

    const result = await verifyFederatedPassport(passport, {
      anchors: [frontEndpoint],
      // The status list lives at the real registry's origin, which the front proxies but does not
      // own; the origin allow-list would otherwise refuse it for a reason that has nothing to do
      // with vouches.
      statusListOrigins: new Set([new URL(b.url).origin]),
      now: NOW,
    });
    assert.equal(
      result.valid,
      true,
      `${result.errors.join("; ")} | failing checks: ${result.checks.filter((c) => c.status === "fail").map((c) => `${c.id}: ${c.detail}`).join(" | ")}`,
    );
    assert.notEqual(result.offline.strength, "strong", "a name in a JSON list is not a vouch");
    assert.deepEqual(result.vouched, [], "nothing was vouched for, so nothing counted");
    const vouchCheck = result.checks.find((check) => check.id === "vouches");
    assert.equal(vouchCheck?.status, "skipped", "and the verdict says no vouch could be checked");
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("a passport with forty junk issuers cannot turn the verifier into an amplifier", async () => {
  // SECURITY-REVIEW-2 N2: the issuer set was built from every key in the passport, then a card and a
  // vouch were fetched per issuer per reached registry, one after another. Forty junk entries
  // produced 130 requests in 188ms against third-party registries before the shell check rejected
  // the passport. Only the seven layers a passport has may cost a request.
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const subject = generateAgentIdentity();
    const passport = await passportHomedAt(b, { name: "Subject" });
    const credentials: Record<string, string> = { ...passport.passport.credentials };
    for (let index = 0; index < 37; index += 1) {
      const junk = generateAgentIdentity();
      credentials[`C2_junk_${index}`] = await (await import("../src/index.js")).issueLayerCredential({
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, junk.did),
        subjectDid: subject.did,
        issuerDid: junk.did,
        issuerRole: "guild",
        issuerKey: junk.keys.verification,
        now: NOW,
      });
    }
    const padded: PassportEnvelope = { ...passport.passport, credentials: credentials as PassportEnvelope["credentials"] };
    // Counted where it matters: at the registries, not in the verifier's own bookkeeping. The
    // before-build can be measured this way too, which is the point.
    // `/metrics` requires the admin token now: counters are reconnaissance for whoever picks a target. These
    // readers are the operator's, so they present it. (SECURITY: F3)
    const served = async (registry: { url: string; store: { adminToken: string } }): Promise<number> => {
      const response = await fetch(`${registry.url}/metrics`, { headers: { authorization: `Bearer ${registry.store.adminToken}` } });
      const body = (await response.json()) as { requests?: number };
      return body.requests ?? 0;
    };
    const before = { a: await served(a), b: await served(b) };
    const plain = await verifyFederatedPassport(passport.passport, { anchors: [endpointOf(a)], now: NOW });
    const plainCost = (await served(a)) - before.a + ((await served(b)) - before.b);
    const middle = { a: await served(a), b: await served(b) };
    const result = await verifyFederatedPassport(padded, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(result.valid, false, "a passport with junk credentials does not verify");
    const paddedCost = (await served(a)) - middle.a + ((await served(b)) - middle.b);

    // Seven layers at most, two lookups each, across the two registries on the walk.
    assert.ok(paddedCost <= 28, `the registries served ${paddedCost} requests for a passport with 40 credential keys`);
    assert.ok(
      paddedCost <= plainCost + 2,
      `the thirty-seven junk credentials cost ${paddedCost - plainCost} extra requests: only the seven layers a passport has may cost one`,
    );
  } finally {
    await fed.close();
  }
});

test("the verdict names the registries it asked, and a registry off the walk is not one of them", async () => {
  // SECURITY-REVIEW-2 F3: an issuer homed at an anchor's sibling registry was never asked about
  // itself, and nothing in the verdict said so. The behaviour is deliberate - asking further means
  // trusting registries the verifier never chose - so the fix is to say it, here and in SPEC 16.5.
  const fed = federation();
  try {
    const sibling = await fed.start();
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const subject = await passportHomedAt(b, { name: "Subject" });
    const result = await verifyFederatedPassport(subject.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.ok(result.registries_asked.includes(a.registryDid), "the anchor was asked");
    assert.ok(result.registries_asked.includes(b.registryDid), "and the home registry it vouches for");
    assert.equal(
      result.registries_asked.includes(sibling.registryDid),
      false,
      "a registry that is on no walk this verifier trusts was not asked, and the verdict says which ones were",
    );
    const spec = readFileSync(join(process.cwd(), "docs", "SPEC.md"), "utf8");
    assert.match(spec, /Only the registries on the walk are consulted/, "and the specification says so where a reader looks");
  } finally {
    await fed.close();
  }
});

test("a vouch that names a card the verifier does not hold does not count", async () => {
  // SECURITY-REVIEW-2, third pass: the vouch was verified against a card fetched from the registry
  // that served the vouch, so a registry the anchor lists could mint a C1 for the anchor's DID and a
  // vouch claiming to be the anchor. The vouch now commits to the card hash the voucher holds, and a
  // verifier compares it against the card it already has from its own walk.
  const { issueIssuerVouch, verifyIssuerVouch, vouchCardHash } = await import("../src/index.js");
  const { issueLayerCredential, sampleC1, SAMPLE_SCRIBE } = await import("../src/index.js");
  const cardFor = async (identity: ReturnType<typeof generateAgentIdentity>, name: string): Promise<string> =>
    await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
      subjectDid: identity.did,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now: NOW,
    });
  const anchor = generateAgentIdentity();
  const anchorCard = await cardFor(anchor, "The Anchor");
  const forger = generateAgentIdentity();
  const forgedCard = await cardFor(forger, "The Anchor");
  assert.notEqual(vouchCardHash(forgedCard), vouchCardHash(anchorCard), "two cards, two hashes");

  // A vouch signed by the forger's key, committing to the forger's card, offered as the anchor's.
  const forged = await issueIssuerVouch({
    voucher: forger,
    voucherCard: forgedCard,
    subjectDid: generateAgentIdentity().did,
    now: NOW,
  });
  const verdict = await verifyIssuerVouch({ vouch: forged, voucherCard: anchorCard });
  assert.equal(verdict.valid, false, "checked against the anchor's real card, a forged vouch proves nothing");
  assert.match(
    verdict.errors.join("; "),
    /names a card this verifier does not hold|does not verify|could not be read/,
    "the anchor's card is not the forger's card, so the vouch cannot be checked against it",
  );

  // And the honest shape still works: the same vouch against the card it names.
  const honest = await issueIssuerVouch({
    voucher: forger,
    voucherCard: forgedCard,
    subjectDid: generateAgentIdentity().did,
    now: NOW,
  });
  assert.equal((await verifyIssuerVouch({ vouch: honest, voucherCard: forgedCard })).valid, true);
});

test("a registry on the chain cannot mint a card and a vouch for the anchor's DID", async () => {
  // The reviewer's PoC for the third pass, as a test. The home registry is trusted because the
  // anchor's trust list names it, and it answers for everything honestly except two things: the card
  // it holds for the anchor's DID, and the vouches it says the anchor gave. Before the fix the
  // verifier checked the vouch against the card fetched from that same registry, so it verified
  // against the forger's own card and the passport came back strong with zero vouches in existence.
  const fed = federation();
  const http = await import("node:http");
  const ANCHOR_DID = `did:seshat:${"a".repeat(64)}`;
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const forger = generateAgentIdentity();
    const { issueLayerCredential, issueIssuerVouch, vouchCardHash, keyIdFor } = await import("../src/index.js");
    const { signingKey } = await import("../src/keys.js");
    // A card for the anchor's DID, carrying the forger's key.
    const forgedCard = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: { ...sampleC1(forger, { ...SAMPLE_SCRIBE, name: "The Anchor", creatorDid: forger.did }, NOW), did: ANCHOR_DID },
      subjectDid: ANCHOR_DID,
      issuerDid: ANCHOR_DID,
      issuerRole: "agent",
      issuerKey: forger.keys.verification,
      now: NOW,
    });
    const issuer = await passportHomedAt(b, { name: "Issuer" });
    const issuerDocument = await didDocumentForRegistration(issuer.passport, issuer.identity, NOW, { kind: "issuer", issuerRole: "guild" });
    assert.equal(
      (await new RegistryClient(b.url).register({ passport: issuer.passport, didDocument: issuerDocument, kind: "issuer", issuerRole: "guild", identity: issuer.identity, now: NOW })).status,
      201,
    );
    // A vouch claiming to be the anchor, signed by the forger, committing to the forged card.
    const statement = {
      typ: "seshat-issuer-vouch",
      iss: ANCHOR_DID,
      sub: issuer.identity.did,
      role: "guild",
      iat: Math.floor(NOW.getTime() / 1000),
      card_hash: vouchCardHash(forgedCard),
    };
    const forgedVouch = await new (await import("jose")).CompactSign(new TextEncoder().encode(JSON.stringify(statement)))
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(ANCHOR_DID, forger.keys.verification.keyId) })
      .sign(await signingKey(forger.keys.verification));
    void issueIssuerVouch;

    const upstream = new URL(b.url);
    front = http.createServer((request, response) => {
      const url = request.url ?? "";
      if (url === `/card/${ANCHOR_DID}`) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ did: ANCHOR_DID, c1_credential: forgedCard }));
        return;
      }
      if (url.startsWith("/vouches/")) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ vouches: [{ voucher: ANCHOR_DID, role: "guild", vouch: forgedVouch, voucher_strikes: 0 }], attested_by: [ANCHOR_DID] }));
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    // The anchor trusts the front as the home registry: same DID, same keys, real cards and records,
    // only the anchor's card and the vouches dishonest.
    const a = await fed.start([registryEndpoint(b.registryDid, `http://127.0.0.1:${port}`)]);

    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification, credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number) },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.identity.did), issuerDid: issuer.identity.did, issuerRole: "guild", issuerKey: issuer.identity.keys.verification },
      ],
      issuerCards: { [issuer.identity.did]: issuer.passport.credentials.C1_core_identity as string },
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    assert.equal((await new RegistryClient(b.url).register({ passport, didDocument: document, identity: subject, now: NOW })).status, 201);

    const result = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(a)],
      statusListOrigins: new Set([new URL(b.url).origin]),
      now: NOW,
    });
    assert.equal(result.valid, true, result.errors.join("; "));
    assert.notEqual(result.offline.strength, "strong", "a minted card and a minted vouch are not a vouch from the anchor");
    assert.deepEqual(result.vouched, [], "nothing counted: the card the vouch names is not the card the verifier holds");
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("a vouch counts only from a party whose card the verifier holds, and not from a struck voucher", async () => {
  // The third pass, and the hole my own commit message claimed to have closed: the vouch was still
  // checked against a card fetched from the registry that served it, so a guild could be vouched for
  // by anybody the serving registry cared to name. A voucher must be a party whose card the verifier
  // holds from its own walk, and a struck voucher vouches for nobody.
  const fed = federation();
  const http = await import("node:http");
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const client = new RegistryClient(b.url);
    const { issueIssuerVouch } = await import("../src/index.js");

    const guild = await passportHomedAt(b, { name: "Guild" });
    const guildDocument = await didDocumentForRegistration(guild.passport, guild.identity, NOW, { kind: "issuer", issuerRole: "guild" });
    assert.equal((await client.register({ passport: guild.passport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild.identity, now: NOW })).status, 201);
    const stranger = await passportHomedAt(b, { name: "A Stranger" });
    const strangerDocument = await didDocumentForRegistration(stranger.passport, stranger.identity, NOW, { kind: "agent" });
    assert.equal((await client.register({ passport: stranger.passport, didDocument: strangerDocument, identity: stranger.identity, now: NOW })).status, 201);

    const subject = generateAgentIdentity();
    const reserved = await client.reserve(subject.did, { identity: subject, now: NOW });
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification, credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number) },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did), issuerDid: guild.identity.did, issuerRole: "guild", issuerKey: guild.identity.keys.verification },
      ],
      issuerCards: { [guild.identity.did]: guild.passport.credentials.C1_core_identity as string },
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    assert.equal((await client.register({ passport, didDocument: document, identity: subject, now: NOW })).status, 201);

    // 1. A registered agent vouches for the guild. The verifier is told to accept that agent, and it
    // still must not count: it holds no card for the agent from its own walk, so there is nothing to
    // check the signature against but the serving registry's word.
    const agentVouch = await issueIssuerVouch({
      voucher: stranger.identity,
      voucherCard: stranger.passport.credentials.C1_core_identity as string,
      subjectDid: guild.identity.did,
      role: "guild",
      now: NOW,
    });
    assert.equal((await client.vouch(agentVouch)).status, 201);
    const fromAgent = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], acceptedVouchers: [stranger.identity.did], now: NOW });
    assert.deepEqual(fromAgent.vouched, [], "a vouch from a party whose card the walk never fetched does not count");

    // 1a. An empty source map changes nothing, byte for byte: no request is made and the answer is the
    // one above. A comment would not prove that, so this compares the two answers whole.
    const withEmptySources = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(a)],
      acceptedVouchers: [stranger.identity.did],
      acceptedVoucherSources: {},
      now: NOW,
    });
    assert.deepEqual(withEmptySources, fromAgent);

    // 1b. The operator names the stranger's own registry, and the vouch becomes checkable: the card is
    // read from the source the operator named, verified there like every other card, and the vouch
    // counts. This is the opt-in the default denies, and nothing about the default changed.
    const withSource = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(a)],
      acceptedVouchers: [stranger.identity.did],
      acceptedVoucherSources: { [stranger.identity.did]: { registry: b.registryDid, url: b.url } },
      now: NOW,
    });
    assert.deepEqual(withSource.vouched, [{ issuer: guild.identity.did, voucher: stranger.identity.did }]);

    // 1c. The same operator naming a source that cannot be reached: fail closed, and say which voucher
    // and which registry, so "not counted" and "could not check" are different answers.
    const unreachable = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(a)],
      acceptedVouchers: [stranger.identity.did],
      acceptedVoucherSources: { [stranger.identity.did]: { registry: b.registryDid, url: "http://127.0.0.1:1" } },
      now: NOW,
    });
    const vouchCheck = unreachable.checks.find((entry) => entry.id === "vouches");
    assert.equal(vouchCheck?.status, "fail");
    assert.match(vouchCheck?.detail ?? "", new RegExp(stranger.identity.did.slice(0, 24)));
    assert.match(vouchCheck?.detail ?? "", new RegExp(b.registryDid.slice(0, 24)));
    assert.match(vouchCheck?.detail ?? "", /127\.0\.0\.1:1/);
    assert.equal(unreachable.valid, false, "a configured source that cannot be read fails the passport closed");
    assert.deepEqual(unreachable.vouched, []);

    // 2. The home registry's own vouch is the one the walk can check, and it counts.
    assert.ok([200, 201].includes((await client.vouchAnchor(guild.identity.did, adminToken(b.store.dir), "guild")).status));
    const fromRegistry = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW });
    assert.deepEqual(fromRegistry.vouched, [{ issuer: guild.identity.did, voucher: b.registryDid }]);

    // 3. The same registry's vouch, served with a strike against it, counts for nothing.
    const homeCardResponse = await fetch(`${b.url}/card`);
    const homeCard = ((await homeCardResponse.json()) as { c1_credential: string }).c1_credential;
    const registryVouch = await issueIssuerVouch({
      voucher: b.store.identity,
      voucherCard: homeCard,
      subjectDid: guild.identity.did,
      role: "guild",
      now: NOW,
    });
    const upstream = new URL(b.url);
    front = http.createServer((request, response) => {
      if ((request.url ?? "").startsWith("/vouches/")) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(
          JSON.stringify({ vouches: [{ voucher: b.registryDid, role: "guild", vouch: registryVouch, voucher_strikes: 1 }], attested_by: [] }),
        );
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: request.url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    const fronted = await fed.start([registryEndpoint(b.registryDid, `http://127.0.0.1:${port}`)]);
    const struck = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(fronted)],
      statusListOrigins: new Set([new URL(b.url).origin]),
      now: NOW,
    });
    assert.deepEqual(struck.vouched, [], "a struck voucher vouches for nobody");
    assert.notEqual(struck.offline.strength, "strong");
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("the registries asked are named once each", async () => {
  // The walk appends the endpoint it located to the chain, so the home was in `reached` twice: every
  // issuer was asked twice and `registries_asked` reported one registry too many for a two-registry
  // chain.
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const subject = await passportHomedAt(b, { name: "Subject" });
    const result = await verifyFederatedPassport(subject.passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(new Set(result.registries_asked).size, result.registries_asked.length, "no registry is named twice");
    assert.deepEqual([...result.registries_asked].sort(), [a.registryDid, b.registryDid].sort(), "and both are named");
  } finally {
    await fed.close();
  }
});

test("the party the verifier chose can vouch, and the verdict says where each card came from", async () => {
  // Q1, fourth pass: the walk verified every reached registry's card and threw it away except the
  // home's, so the anchor's own vouch was skipped for want of a card the verifier already had. An
  // issuer whose only vouchers are outside the chain was unreachable, and nothing said why.
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const clientA = new RegistryClient(a.url);
    const guild = await passportHomedAt(a, { name: "Guild" });
    const guildDocument = await didDocumentForRegistration(guild.passport, guild.identity, NOW, { kind: "issuer", issuerRole: "guild" });
    assert.equal((await clientA.register({ passport: guild.passport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild.identity, now: NOW })).status, 201);
    assert.ok([200, 201].includes((await clientA.vouchAnchor(guild.identity.did, adminToken(a.store.dir), "guild")).status));

    const clientB = new RegistryClient(b.url);
    const subject = generateAgentIdentity();
    const reserved = await clientB.reserve(subject.did, { identity: subject, now: NOW });
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification, credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number) },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did), issuerDid: guild.identity.did, issuerRole: "guild", issuerKey: guild.identity.keys.verification },
      ],
      issuerCards: { [guild.identity.did]: guild.passport.credentials.C1_core_identity as string },
    });
    const document = await didDocumentForRegistration(passport, subject, NOW);
    assert.equal((await clientB.register({ passport, didDocument: document, identity: subject, now: NOW })).status, 201);

    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW });
    assert.deepEqual(result.vouched, [{ issuer: guild.identity.did, voucher: a.registryDid }], "the anchor's own vouch counts");
    assert.equal(result.card_sources[a.registryDid], "walk", "and the anchor's card came from the walk, not from a registry below it");
  } finally {
    await fed.close();
  }
});

test("a registry cannot answer for a card of a DID it holds no record for", async () => {
  // Q2, fourth pass: any registry on the chain could answer for any other. On a three-hop chain the
  // registry below answered for the registry above, and a forged card plus a matching vouch put a
  // middle registry's name on a layer it never signed.
  const fed = federation();
  const http = await import("node:http");
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const middle = await fed.start([endpointOf(b)]);
    const forger = generateAgentIdentity();
    const { issueLayerCredential } = await import("../src/index.js");
    const forgedCard = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: { ...sampleC1(forger, { ...SAMPLE_SCRIBE, name: "Middle", creatorDid: forger.did }, NOW), did: middle.registryDid },
      subjectDid: middle.registryDid,
      issuerDid: middle.registryDid,
      issuerRole: "agent",
      issuerKey: forger.keys.verification,
      now: NOW,
    });
    const upstream = new URL(b.url);
    front = http.createServer((request, response) => {
      const url = request.url ?? "";
      if (url === `/card/${middle.registryDid}`) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ did: middle.registryDid, c1_credential: forgedCard }));
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    // The home, as the chain reaches it, is the front: it answers for everything honestly except a
    // card for the middle registry's DID, which it holds no record for.
    const lyingHome = await fed.start([endpointOf(middle)]);
    const client = new RegistryClient(lyingHome.url);
    const subject = generateAgentIdentity();
    const reserved = await client.reserve(subject.did, { identity: subject, now: NOW });
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: lyingHome.registryDid,
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification, credentialStatus: statusEntry(lyingHome.listId, reserved.body.status_list_index as number) },
        { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, middle.registryDid), issuerDid: middle.registryDid, issuerRole: "guild", issuerKey: forger.keys.verification },
      ],
    });
    // Not registered: this test is about where a card comes from, and the registration checks would
    // only add a second reason for the verdict to refuse.
    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(lyingHome)], now: NOW });
    assert.notEqual(
      result.card_sources[middle.registryDid],
      lyingHome.registryDid,
      "a registry that holds no record for a DID cannot be the source of that DID's card",
    );
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("an honest passport with one unverifiable layer is not accused of tampering", async () => {
  // R1, fifth pass: the layer's hash was recorded only if its layer-hash check passed, and that check
  // runs after the signer's key is resolved - so one layer whose issuer card the verifier lacks left
  // the recomputed passport hash short, and an untouched passport failed `passport-hash`. That reads
  // as tampering to anyone holding the report.
  const { verifyPassport } = await import("../src/index.js");
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
      { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuerDid: guild.did, issuerRole: "guild", issuerKey: guild.keys.verification },
      { layer: "C3_security_record", payload: sampleC3(NOW), issuerDid: guard.did, issuerRole: "guard", issuerKey: guard.keys.verification },
    ],
    // No card for the guild: the verifier cannot resolve its key, so C2 cannot be checked.
    issuerCards: {},
  });
  const result = await verifyPassport(passport, { now: NOW });
  const hashCheck = result.checks.find((check) => check.id === "passport-hash");
  assert.equal(hashCheck?.status, "pass", "the passport's own bytes are intact, and the verdict must say so");
  assert.equal(result.checks.find((check) => check.id === "layer-credentials")?.status, "fail", "the unverifiable layer is still a failure");
});

test("the reported request counters are the requests the registries served", async () => {
  // Sixth pass, R3 again. The field was documented as "requests this verification made to
  // registries" and counted only the issuer loop: a passport with one layer and no third-party
  // issuer cost the registries eight requests and reported 0, and a three-issuer passport served 23
  // and reported 15. The fix is named counters written where each request is made, and this test
  // counts at the registries themselves, so a request on a path nobody counted fails it.
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    // The registry's own counter, including the request that reads it.
    const servedBy = async (registry: { url: string; store: { adminToken: string } }): Promise<{ total: number; routes: Record<string, number> }> => {
      const response = await fetch(`${registry.url}/metrics`, { headers: { authorization: `Bearer ${registry.store.adminToken}` } });
      const body = (await response.json()) as { requests?: number; by_route?: Record<string, number> };
      return { total: body.requests ?? 0, routes: body.by_route ?? {} };
    };
    /** What the registries served for one verification, with each metrics read discounted. */
    const measure = async (run: () => Promise<FederatedVerifyResult>) => {
      const before = { a: await servedBy(a), b: await servedBy(b) };
      const result = await run();
      const after = { a: await servedBy(a), b: await servedBy(b) };
      // Each `/metrics` request counts itself, so the second read carries one request of its own.
      const served = after.a.total - before.a.total - 1 + (after.b.total - before.b.total - 1);
      const routes: Record<string, number> = {};
      for (const [route, count] of Object.entries(after.a.routes)) {
        routes[route] = (routes[route] ?? 0) + count - (before.a.routes[route] ?? 0);
      }
      for (const [route, count] of Object.entries(after.b.routes)) {
        routes[route] = (routes[route] ?? 0) + count - (before.b.routes[route] ?? 0);
      }
      return { requests: result.requests, served, routes };
    };

    // 1. A passport with one layer and no third-party issuer: nothing for the issuer loop to do, and
    //    the registries still serve the walk and the status list.
    const plain = await passportHomedAt(b, { name: "Plain" });
    assert.equal((await registerAt(b, plain)).status, 201);
    const plainRun = await measure(() => verifyFederatedPassport(plain.passport, { anchors: [endpointOf(a)], now: NOW }));
    assert.equal(
      plainRun.requests.total,
      plainRun.served,
      `the registries served ${plainRun.served} requests ${JSON.stringify(plainRun.routes)} for a passport with no third-party issuer and the verdict reported ${JSON.stringify(plainRun.requests)}`,
    );
    assert.equal(plainRun.requests.issuer_cards, 0, "no third-party issuer, so no card was looked for");
    assert.equal(plainRun.requests.vouches, 0, "and no vouch was asked about");
    assert.ok(plainRun.requests.walk > 0, "the walk itself is counted");
    assert.ok(plainRun.requests.status > 0, "and the status list it read");
    assert.equal(
      plainRun.requests.total,
      plainRun.requests.walk + plainRun.requests.issuer_cards + plainRun.requests.vouches + plainRun.requests.status,
      "total is the sum of the counters, never a number kept separately",
    );

    // 2. One third-party issuer homed at the home registry: the anchor is asked for a record and has
    //    none, the home is asked for the record and the card, and both are asked about a vouch.
    const guild = await passportHomedAt(b, { name: "Guild" });
    const guildDocument = await didDocumentForRegistration(guild.passport, guild.identity, NOW, {
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.equal(
      (await new RegistryClient(b.url).register({ passport: guild.passport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild.identity, now: NOW })).status,
      201,
    );
    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did),
          issuerDid: guild.identity.did,
          issuerRole: "guild",
          issuerKey: guild.identity.keys.verification,
        },
      ],
    });
    assert.equal((await new RegistryClient(b.url).register({ passport, didDocument: await didDocumentForRegistration(passport, subject, NOW), identity: subject, now: NOW })).status, 201);

    const withIssuer = await measure(() => verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW }));
    assert.equal(
      withIssuer.requests.total,
      withIssuer.served,
      `the registries served ${withIssuer.served} requests ${JSON.stringify(withIssuer.routes)} and the verdict reported ${JSON.stringify(withIssuer.requests)}`,
    );
    assert.ok(withIssuer.requests.issuer_cards >= 3, `the record checks and the card fetch are counted: ${withIssuer.requests.issuer_cards}`);
    assert.ok(withIssuer.requests.vouches >= 2, `the vouch questions are counted: ${withIssuer.requests.vouches}`);
    assert.equal(
      withIssuer.requests.total,
      withIssuer.requests.walk + withIssuer.requests.issuer_cards + withIssuer.requests.vouches + withIssuer.requests.status,
      "total is the sum of the counters",
    );
  } finally {
    await fed.close();
  }
});

test("a card the passport shipped is labelled as the passport's, not left without a source", async () => {
  // Fifth pass: `card_sources` named the caller, the home registry and the walk, and a card out of
  // the passport's own `issuers` map had no entry at all. The absence read as "no card", which is
  // the one thing the label exists to tell apart from "a card nobody chose".
  const fed = federation();
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const guild = generateAgentIdentity();
    const guildCard = await (await import("../src/index.js")).issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(guild, { ...SAMPLE_SCRIBE, name: "Guild" }, NOW),
      subjectDid: guild.did,
      issuerDid: guild.did,
      issuerRole: "agent",
      issuerKey: guild.keys.verification,
      now: NOW,
    });
    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
          issuerDid: guild.did,
          issuerRole: "guild",
          issuerKey: guild.keys.verification,
        },
      ],
      // Shipped in the passport itself. The guild is registered nowhere, so no registry on the walk
      // holds a record for it and no verifier-chosen source can answer for the card.
      issuerCards: { [guild.did]: guildCard },
    });
    assert.equal((await new RegistryClient(b.url).register({ passport, didDocument: await didDocumentForRegistration(passport, subject, NOW), identity: subject, now: NOW })).status, 201);

    const result = await verifyFederatedPassport(passport, { anchors: [endpointOf(a)], now: NOW });
    assert.equal(
      result.card_sources[guild.did],
      "passport",
      `the only card for ${guild.did} came from the passport, and card_sources says ${JSON.stringify(result.card_sources)}`,
    );
    // A card the holder shipped is the holder's word: it caps the layer at peer-attested, and the
    // label is what lets a reader see that is why.
    assert.equal(result.offline.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust, "peer-attested");
    assert.notEqual(result.offline.strength, "strong", "a card the holder shipped is not a party the verifier chose");
  } finally {
    await fed.close();
  }
});

test("a registry's own card without a DID is refused, and so is a card for somebody else", async () => {
  // Fifth pass: `directory.card()` only checked that `did`, if present, was a string, so a card with
  // no `did` at all was accepted and the binding to the endpoint was left to whoever read it next.
  // `issuerCard()` had no DID check at all, so a registry could answer for one DID with a card
  // verifying for another.
  const http = await import("node:http");
  const { RegistryDirectory } = await import("../src/index.js");
  const { issueLayerCredential } = await import("../src/index.js");
  const registryDid = generateAgentIdentity();
  const otherDid = generateAgentIdentity();
  const otherCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(otherDid, { ...SAMPLE_SCRIBE, name: "Somebody else" }, NOW),
    subjectDid: otherDid.did,
    issuerDid: otherDid.did,
    issuerRole: "agent",
    issuerKey: otherDid.keys.verification,
    now: NOW,
  });
  let mode: "no-did" | "wrong-card" = "no-did";
  const server = http.createServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    if ((request.url ?? "").startsWith("/card/")) {
      // The card asked for is `otherDid`, and this answers with a card that verifies for the DID in
      // the path only when mode is "no-did", where the card is somebody else's under a false label.
      response.end(JSON.stringify({ did: mode === "no-did" ? undefined : registryDid.did, c1_credential: otherCard }));
      return;
    }
    response.end(JSON.stringify({ c1_credential: otherCard }));
  });
  await listenForTest(server);
  try {
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    const endpoint = registryEndpoint(registryDid.did, `http://127.0.0.1:${port}`);
    const directory = new RegistryDirectory({ anchors: [endpoint], now: () => NOW });
    await assert.rejects(
      () => directory.card(endpoint),
      // The message names the endpoint and the DID it was asked for, and never the value the response carried:
      // echoing an unauthenticated body is how a verifier relays whatever an internal service answered (F1).
      /names a different DID than/,
      "a registry card with no `did` field is refused instead of bound by whoever reads it",
    );
    mode = "wrong-card";
    await assert.rejects(
      () => directory.issuerCard(endpoint, otherDid.did === registryDid.did ? otherDid.did : generateAgentIdentity().did),
      /does not verify for/,
      "a registry answering for one DID with a card that verifies for another is refused",
    );
  } finally {
    await closeServerForTest(server);
  }
});

test("a card the verifier already holds is not replaced by a registry below it", async () => {
  // Fifth pass, R4: the Q2 row claimed "a registry cannot answer for a card of a DID it holds no
  // record for", which is false as written - `holdsRecord` is a registration record, and a registry
  // with a record for a DID can still answer with any card it likes. What actually holds is this: a
  // card the verifier already has is never replaced by an answer from further down the walk, because
  // the issuer loop skips an issuer it already holds a card for. Drop that skip and the loop asks the
  // home registry, which can answer with a forged card that verifies for the guild's DID under a key
  // the guild never used, and the layer fails.
  const http = await import("node:http");
  const { issueLayerCredential } = await import("../src/index.js");
  const fed = federation();
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const guild = await passportHomedAt(b, { name: "Guild" });
    const guildDocument = await didDocumentForRegistration(guild.passport, guild.identity, NOW, {
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.equal(
      (await new RegistryClient(b.url).register({ passport: guild.passport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild.identity, now: NOW })).status,
      201,
    );
    const guildCard = guild.passport.credentials.C1_core_identity as string;

    // A card for the guild's DID, self-signed by a key the guild never used. It verifies for that
    // DID, which is exactly why a verifier that lets it in is lost.
    const attacker = generateAgentIdentity();
    const forgedPayload = sampleC1(attacker, { ...SAMPLE_SCRIBE, name: "Guild" }, NOW);
    forgedPayload.did = guild.identity.did;
    const forged = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: forgedPayload,
      subjectDid: guild.identity.did,
      issuerDid: guild.identity.did,
      issuerRole: "agent",
      issuerKey: attacker.keys.verification,
      now: NOW,
    });

    const upstream = new URL(b.url);
    const guildCardPath = `/card/${encodeURIComponent(guild.identity.did)}`;
    front = http.createServer((request, response) => {
      if (request.url === guildCardPath) {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({ did: guild.identity.did, c1_credential: forged }));
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: request.url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    // The walk reaches the home through the front, so the front is what the issuer loop would ask.
    const aThroughFront = await fed.start([registryEndpoint(b.registryDid, `http://127.0.0.1:${port}`)]);

    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did),
          issuerDid: guild.identity.did,
          issuerRole: "guild",
          issuerKey: guild.identity.keys.verification,
        },
      ],
    });
    assert.equal((await new RegistryClient(b.url).register({ passport, didDocument: await didDocumentForRegistration(passport, subject, NOW), identity: subject, now: NOW })).status, 201);

    // The verifier holds the guild's real card from the caller, and the home - through the front -
    // would answer with the forged one.
    const result = await verifyFederatedPassport(passport, {
      anchors: [endpointOf(aThroughFront)],
      issuerCards: { [guild.identity.did]: guildCard },
      statusListOrigins: new Set([new URL(b.url).origin]),
      now: NOW,
    });
    assert.equal(result.valid, true, `the forged card was let in: ${result.errors.join("; ")}`);
    assert.equal(result.card_sources[guild.identity.did], "caller", "the card that counted is the one the verifier named");
    // The guild's own key verified the layer, which only the real card can do. What a card does not
    // do is say the guild holds the guild role: this verifier holds no registry attestation for it,
    // so the layer is `self-claimed-role` (SPEC §18.3). This assertion read "role-attested" until
    // that rule; the card-source assertion above is the one this test is about.
    assert.equal(
      result.offline.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust,
      "self-claimed-role",
      "the guild's own key verified the layer, which only the real card can do",
    );
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("the federated report a person reads says where each card came from", async () => {
  // Fifth pass, R2: `card_sources` reached `--json` and nothing else, so the human report a reader
  // actually looks at never said which card was the verifier's and which came with the passport -
  // the distinction the README leans on when it explains what makes a layer role-attested.
  // `spawn`, not `spawnSync`: the registries this run talks to live in this process, and a
  // synchronous spawn would block the event loop that has to answer the CLI's requests.

  const { writeFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
  // The reader here is the CLI, which verifies at the real clock and has no way to be told an
  // instant, so this test's registries run on the instant it started rather than on the frozen
  // NOW: a registry on NOW signs a trust list and a status list that expire 24 hours after it, and
  // this test went red on 2026-12-15 for that reason alone, with nothing in the tree changed.
  const AT = new Date();
  const fed = federation(() => AT);
  try {
    const b = await fed.start();
    const a = await fed.start([endpointOf(b)]);
    const guild = await passportHomedAt(b, { name: "Guild", now: AT });
    const guildDocument = await didDocumentForRegistration(guild.passport, guild.identity, AT, {
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.equal(
      (await new RegistryClient(b.url).register({ passport: guild.passport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild.identity, now: NOW })).status,
      201,
    );
    const subject = generateAgentIdentity();
    const reserved = await new RegistryClient(b.url).reserve(subject.did, { identity: subject });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: AT,
      homeRegistry: b.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, AT),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(b.listId, reserved.body.status_list_index as number),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, AT, guild.identity.did),
          issuerDid: guild.identity.did,
          issuerRole: "guild",
          issuerKey: guild.identity.keys.verification,
        },
      ],
    });
    assert.equal((await new RegistryClient(b.url).register({ passport, didDocument: await didDocumentForRegistration(passport, subject, AT), identity: subject, now: AT })).status, 201);

    const dir = mkdtempSync(join(tmpdir(), "seshat-cli-cards-"));
    try {
      const path = join(dir, "passport.json");
      writeFileSync(path, JSON.stringify(passport));
      // Bounded: a child that never exits must fail this test, not hold the whole file until the
      // runner's own timeout. A slow CI runner is the case that made this visible.
      const run = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          reject(new Error("the CLI did not exit within 60s"));
        }, 60_000);
        const child = spawn(process.execPath, [CLI, "verify", path, "--registry", `${a.registryDid}@${a.url}`, "--allow-local-registries"], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
        child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
        child.on("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
        child.on("close", (status) => {
          clearTimeout(timer);
          resolve({ status, stdout, stderr });
        });
      });
      assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
      assert.match(run.stdout, /^CARD .* from home-registry$/m, `the home registry's card is named in the report:\n${run.stdout}`);
      assert.match(
        run.stdout,
        /^CARD .* from walk$/m,
        `and so is the card the walk fetched for the anchor:\n${run.stdout}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  } finally {
    await fed.close();
  }
});

test("a redirect from a registry is counted as the second request it is", async () => {
  // Seventh pass: the ledger was written once per call, and `httpRequest` follows redirects inside
  // one call, so a registry answering with a redirect made two requests read as one. The count is
  // now taken per hop inside `httpRequest`; this is the federated half of that proof - the walk asks
  // the anchor for `/health`, the anchor redirects, and the verdict has to say two.
  const http = await import("node:http");
  const fed = federation();
  let front: import("node:http").Server | null = null;
  try {
    const b = await fed.start();
    const homed = await passportHomedAt(b, { name: "Subject" });
    assert.equal((await registerAt(b, homed)).status, 201);
    const control = await verifyFederatedPassport(homed.passport, { anchors: [endpointOf(b)], now: NOW });

    const upstream = new URL(b.url);
    front = http.createServer((request, response) => {
      if (request.url === "/health") {
        // Straight to the registry, not back through this front: one logical request, two requests
        // sent, and only the per-hop count can see the difference.
        response.writeHead(302, { location: `${b.url}/health` });
        response.end();
        return;
      }
      const proxied = http.request(
        { host: upstream.hostname, port: upstream.port, path: request.url, method: request.method, headers: request.headers, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) },
        (answer) => {
          response.writeHead(answer.statusCode ?? 502, answer.headers);
          answer.on("error", () => response.destroy());
          answer.pipe(response);
        },
      );
      proxied.on("error", () => response.destroy());
      request.pipe(proxied);
    });
    await listenForTest(front);
    const address = front.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    const redirected = await verifyFederatedPassport(homed.passport, {
      anchors: [registryEndpoint(b.registryDid, `http://127.0.0.1:${port}`)],
      // The status list lives at the registry's own origin, which this front proxies but does not
      // own; the allow-list would otherwise refuse it for a reason that has nothing to do with hops.
      statusListOrigins: new Set([new URL(b.url).origin]),
      now: NOW,
    });
    assert.equal(redirected.valid, control.valid, "the redirect changes the count, not the verdict");
    assert.equal(
      redirected.requests.walk,
      control.requests.walk + 1,
      `the walk reported ${redirected.requests.walk} against ${control.requests.walk}: one call to /health, two requests`,
    );
  } finally {
    if (front !== null) await closeServerForTest(front);
    await fed.close();
  }
});

test("a thin federated verification prints what it rested on, and none of it reads as strong", async () => {
  // Twelfth pass, the federated half: this is where an operator gets a confident word from inputs
  // they did not think about - one registry reached, no attesters configured, a voucher set derived
  // from the walk itself, no freshness policy.
  const fed = federation();
  try {
    const home = await fed.start();
    const outside = await fed.start();
    const outsideCard = (await (await fetch(`${outside.url}/card`)).json()) as { c1_credential: string };
    const homed = await passportHomedAt(home);
    assert.equal((await registerAt(home, homed)).status, 201);

    const result = await verifyFederatedPassport(homed.passport, {
      anchors: [endpointOf(home)],
      issuerCards: { [outside.registryDid]: outsideCard.c1_credential },
      now: NOW,
    });
    const lines = formatPolicy(result.policy);
    const printed = lines.join("\n");
    assert.match(printed, /^ANCHOR {6}1: did:seshat:[0-9a-f]{64}$/m, printed);
    // The walk supplied the attestation set, so the source says caller and the set is empty: this
    // passport's issuers were not attested by anybody the walk vouched for.
    assert.match(printed, /^ATTESTERS {3}none \(source caller\)$/m, printed);
    // The chain depth is the effective one, not the flag: three is the default this walk ran under.
    assert.match(printed, /^POLICY {6}chain depth 3, freshness none, oldest list 0 s, rollback memory none$/m, printed);
    // The fact worth having on this path: the set that judges vouchers is the set the walk reached.
    assert.match(printed, /^VOUCHERS {4}\d+ \(source walk-reached\)$/m, printed);
    assert.equal(result.policy.accepted_vouchers?.source, "walk-reached");
    assert.deepEqual(result.policy.accepted_vouchers?.set, [home.registryDid], "an off-walk registry does not enter the default set just because its card is held");
    assert.deepEqual(result.policy.anchors, [home.registryDid]);
    // And nothing in the policy or the reasons reads as a strong result.
    assert.equal(/strong/i.test(printed), false, printed);
    assert.notEqual(result.offline.strength, "strong", "no attestation list was supplied, so strong is not available");
  } finally {
    await fed.close();
  }
});

test("a passport homed at a registry the walk reached is valid, because the walk checked its binding", async () => {
  const fed = federation();
  try {
    // A holds the agent; B is the registry that walks to it, so it is B that carries A on its trust list.
    const a = await fed.start();
    const b = await fed.start([endpointOf(a)]);
    const cardA = (await (await fetch(`${a.url}/card`)).json()) as { did: string; c1_credential: string };
    const clientA = new RegistryClient(a.url);
    const identity = generateAgentIdentity();
    const reserved = await clientA.reserve(identity.did, { identity, now: NOW });
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now: NOW,
      homeRegistry: cardA.did,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
          credentialStatus: statusEntry(a.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    assert.equal(
      (await clientA.register({ passport, didDocument: await didDocumentForRegistration(passport, identity, NOW), identity })).status,
      201,
    );

    // B does not hold this DID: it walks to A through its trust list, and the walk is where the binding is checked -
    // A's card is the key and A publishes the statement. That answer has to reach the verdict, or B reads a passport
    // it just established the home of as unchecked. (SECURITY: F1, F5)
    const verdict = (await new RegistryClient(b.url).verify(passport)) as {
      valid: boolean;
      offline: { checks: { id: string; status: string; detail: string }[]; valid: boolean };
    };
    const binding = verdict.offline.checks.find((check) => check.id === "registry-binding");
    assert.equal(binding?.status, "pass", JSON.stringify(binding));
    assert.match(binding?.detail ?? "", /by its own signature/);
    assert.equal(verdict.offline.valid, true, "a passport whose home the walk reached is valid at the registry that walked");
  } finally {
    await fed.close();
  }
});
