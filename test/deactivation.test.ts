// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Deactivation, enforced rather than recorded.
 *
 * The gap this closes, in the repository's own words: a document may carry
 * `seshat.deactivated: true`, and resolution reports it, but nothing forced a deactivated
 * agent's passport to stop verifying. So these tests ask the only question that matters:
 * after deactivation, does anything still say yes?
 *
 * Three surfaces have to say no — the registry's own online verdict, the status list a
 * verifier checks on its own, and resolution — and one surface has to keep working: the
 * document still resolves, so a caller learns the agent was deactivated rather than that it
 * never existed.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  decodeLayerCredential,
  didDocumentForRegistration,
  generateAgentIdentity,
  HttpDidSource,
  HttpStatusListFetcher,
  SeshatResolver,
  publicJwkFromMultibase,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyPassport,
  type DidDocument,
  type AgentIdentity,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-deactivation-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

interface Registered {
  passport: PassportEnvelope;
  document: DidDocument;
  did: string;
  index: number;
  /** The identity the passport was built for, which the registration's PUP proof is signed with (R-063). */
  identity: AgentIdentity;
}

/** Reserve this DID's bit, then build a passport whose own C1 declares it. */
async function passportAt(registry: RunningRegistry): Promise<Registered> {
  const identity = generateAgentIdentity();
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    // The bit is this registry's, so the passport declares it as home: without that, the DID
    // would be naming whoever it liked as the authority that may revoke it.
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  return { passport, document, did: identity.did, index, identity };
}

async function register(
  registry: RunningRegistry,
  entry: Registered,
): Promise<{ status: number; body: Record<string, unknown> }> {
  return await new RegistryClient(registry.url).register({
    passport: entry.passport,
    didDocument: entry.document,
    identity: entry.identity,
  });
}

async function adminToken(dir: string): Promise<string> {
  return readFileSync(join(dir, "admin.token"), "utf8").trim();
}

/** The registry's own C1 card, which a verifier needs to check the signature on its list. */
async function registryCard(url: string): Promise<{ did: string; c1_credential: string }> {
  const response = await fetch(`${url}/card`);
  assert.equal(response.status, 200);
  return (await response.json()) as { did: string; c1_credential: string };
}

/**
 * The registry's assertion key, as a verifier that pinned it would hold it.
 *
 * A passport whose registry binding was checked is the only one that reads `valid` now, and the key to check it with
 * is the registry's own - the card publishes it. This is what a relying party that trusts one registry does, and it
 * keeps these assertions about deactivation rather than about whose key the passport carries.
 */
/** The binding as a relying party reads it: the registry publishes it at `/did/seshat/<id>/binding`. */
function bindingFetcherFor(registry: RunningRegistry) {
  return async (input: { did: string; homeRegistry: string }): Promise<string | null> => {
    if (input.homeRegistry !== registry.registryDid) return null;
    const response = await fetch(`${registry.url}/did/seshat/${input.did.slice("did:seshat:".length)}/binding`);
    if (!response.ok) return null;
    return ((await response.json()) as { binding?: string }).binding ?? null;
  };
}

function bindingKeysFrom(c1Credential: string): Record<string, Record<string, unknown>> {
  const layer = decodeLayerCredential(c1Credential).layer as { did: string; cryptographic_keys: { assertion_key: { public_key_multibase: string } } };
  return { [layer.did]: publicJwkFromMultibase(layer.cryptographic_keys.assertion_key.public_key_multibase) as unknown as Record<string, unknown> };
}

test("deactivation takes an agent out of circulation, and nothing still says yes", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const entry = await passportAt(registry);
    const registered = await register(registry, entry);
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    assert.equal(registered.body.status_list_index, entry.index);

    // Before: the registry says yes, and so does an independent verifier with the list.
    const before = (await client.verify(entry.passport)) as { valid: boolean };
    assert.equal(before.valid, true);

    const card = await registryCard(registry.url);
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.c1_credential } };
    const offlineBefore = await verifyPassport(withCard, {
      statusLists: new HttpStatusListFetcher(),
      registryBindingKeys: bindingKeysFrom(card.c1_credential),
      registryBindingFetcher: bindingFetcherFor(registry),
      now: NOW,
    });
    assert.equal(offlineBefore.valid, true, offlineBefore.errors.join("\n"));

    // Deactivation needs the admin token, exactly like revocation.
    const token = await adminToken(dir);
    const unauthorised = await client.deactivate(entry.did, "wrong-token");
    assert.equal(unauthorised.status, 401);

    const deactivated = await client.deactivate(entry.did, token, "the key was compromised");
    assert.equal(deactivated.status, 200, JSON.stringify(deactivated.body));
    const body = deactivated.body as { deactivated: boolean; status_list_index: number; status_entry: { statusListIndex: string } };
    assert.equal(body.deactivated, true);
    assert.equal(body.status_list_index, entry.index);
    assert.equal(body.status_entry.statusListIndex, String(entry.index));

    // 1. The registry's own online verdict says no, and says why.
    const after = (await client.verify(entry.passport)) as {
      valid: boolean;
      registry: { subject_deactivated: boolean; subject_revoked: boolean };
      offline: { layers: { errors: string[] }[] };
    };
    assert.equal(after.registry.subject_deactivated, true);
    assert.equal(after.registry.subject_revoked, false, "deactivation is its own state, not a rename of revocation");
    assert.equal(after.valid, false);

    // 2. An independent verifier that never talks to the registry's records, only to its
    //    published status list, also says no — the bit is set and the check fails closed.
    const offlineAfter = await verifyPassport(withCard, {
      statusLists: new HttpStatusListFetcher(),
      registryBindingKeys: bindingKeysFrom(card.c1_credential),
      registryBindingFetcher: bindingFetcherFor(registry),
      now: NOW,
    });
    assert.equal(offlineAfter.valid, false);
    const layerErrors = offlineAfter.layers.flatMap((layer) => layer.errors);
    assert.ok(
      layerErrors.some((error) => new RegExp(`status-list: revoked: bit ${entry.index}`).test(error)),
      layerErrors.join("\n"),
    );

    // 3. Resolution answers for a deactivated DID the way W3C DID Resolution says it must.
    //
    //    This assertion used to require the document back, with `deactivated: true` beside it, on the
    //    reasoning that a caller should learn the agent was deactivated rather than that it vanished. The
    //    reasoning was not wrong, but the answer was: the Resolve algorithm's step 5.2 is normative - a
    //    deactivated DID resolves to `didDocument: null` with `deactivated` in the document metadata - and a
    //    protocol does not get to keep its own reading of a MUST because it reads better. The assertion changed
    //    because the standard is normative, not because it was inconvenient. What the old behaviour was for is
    //    not lost: `deactivated: true` is what tells this apart from `notFound`, which returns no document
    //    metadata at all.
    const resolver = new SeshatResolver({ sources: [new HttpDidSource(registry.url)] });
    const resolved = await resolver.resolve(entry.did);
    assert.equal(resolved.didDocument, null, "a deactivated DID resolves to no document");
    assert.equal(resolved.didDocumentMetadata.deactivated, true);
    assert.equal(resolved.didResolutionMetadata.contentType, undefined, "there is no representation to name a media type for");

    // 4. Deactivation is final: the same DID cannot register its way back in.
    const again = await register(registry, entry);
    assert.equal(again.status, 409, JSON.stringify(again.body));
    assert.match(String((again.body as { error: string }).error), /deactivat/i);

    // 5. And the store itself refuses, not only the route, so no other caller can slip past.
    assert.throws(
      () =>
        registry.store.register({
          did: entry.did,
          kind: "agent",
          passportHash: "0".repeat(64),
          credentialsHash: "0".repeat(64),
          c1Credential: entry.passport.credentials.C1_core_identity as string,
          didDocument: entry.document,
        }),
      /deactivat/i,
    );
  });
});

test("a deactivated DID keeps its place in the status list, and a second call is a no-op", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const first = await passportAt(registry);
    const second = await passportAt(registry);
    assert.equal((await register(registry, first)).status, 201);
    assert.equal((await register(registry, second)).status, 201);

    const token = await adminToken(dir);
    assert.equal((await client.deactivate(second.did, token)).status, 200);
    const twice = await client.deactivate(second.did, token, "again");
    assert.equal(twice.status, 200);

    const health = await client.health();
    assert.equal(health.deactivated, 1);
    assert.equal(health.revoked, 0);

    // Only the deactivated DID's bit is set: deactivating one agent must not take another
    // out of circulation with it.
    const card = await registryCard(registry.url);
    const firstWithCard: PassportEnvelope = { ...first.passport, issuers: { [card.did]: card.c1_credential } };
    const stillValid = await verifyPassport(firstWithCard, {
      statusLists: new HttpStatusListFetcher(),
      registryBindingKeys: bindingKeysFrom(card.c1_credential),
      registryBindingFetcher: bindingFetcherFor(registry),
      now: NOW,
    });
    assert.equal(stillValid.valid, true, stillValid.errors.join("\n"));
  });
});

test("the registry republishes its list when it changes, not on every request", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const entry = await passportAt(registry);
    assert.equal((await register(registry, entry)).status, 201);

    // Same bytes twice: an `iat` that moves on every request would make a verifier's
    // freshness policy unable to tell a live answer from a stale copy of one.
    const first = await (await fetch(`${registry.url}/statuslist`)).text();
    const second = await (await fetch(`${registry.url}/statuslist`)).text();
    assert.equal(first, second);

    const token = await adminToken(dir);
    assert.equal((await client.deactivate(entry.did, token, "changed")).status, 200);
    const after = await (await fetch(`${registry.url}/statuslist`)).text();
    assert.notEqual(after, first, "a change republishes the list");
    const payload = JSON.parse(Buffer.from(after.split(".")[1] as string, "base64url").toString("utf8")) as {
      credentialSubject: { encodedList: string };
    };
    const { decodeBitstring, bitAt } = await import("../src/index.js");
    assert.equal(bitAt(decodeBitstring(payload.credentialSubject.encodedList), entry.index), true);
  });
});

test("deactivating a DID the registry has never seen is a 404, not a silent success", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const token = await adminToken(dir);
    const result = await client.deactivate("did:seshat:" + "0".repeat(64), token, "unknown");
    assert.equal(result.status, 404);
  });
});
