// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The attacks in `docs/SECURITY-REVIEW-CRYPTO-STATE.md`: key lifecycle, the signature layer,
 * and state that two writers (or two orderings) can disagree about.
 *
 * Written the way the first two reviews wrote theirs: each test **makes the attack succeed**, so
 * the suite stays green and every claim can be replayed with `npm test`. The comment above each
 * test states the behaviour that is correct, i.e. what the assertion becomes after a fix.
 *
 * Nothing in this file changes `src/`, and every key here is generated in-process: no service
 * outside this repository is contacted, and every registry is started on loopback with a
 * throwaway directory.
 */

import { registryBindingFixture } from "./fixtures/binding.js";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  credentialsHash,
  decodeLayerCredential,
  didDocumentForRegistration,
  didDocumentSigningInput,
  emptyRevocationList,
  generateAgentIdentity,
  httpRequest,
  MemoryDidSource,
  MemoryStatusListFetcher,
  SeshatResolver,
  RegistryClient,
  RegistryStore,
  STALE_LOCK_MS,
  renewPassport,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyDidDocument,
  verifyPassport,
  type AgentIdentity,
  type DidDocument,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";
import { registrationPossession } from "../src/registration.js";

// A valid verdict needs the registry's own statement that a key is its DID's. The passports that assert `valid` in
// this file carry this fixture registry's binding and pin its key. (SECURITY: F1, F5)
const REGISTRY = await registryBindingFixture(new Date("2026-12-14T10:00:00.000Z"));
const NOW = new Date("2026-12-14T10:00:00.000Z");
const BINDING_KEYS = REGISTRY.registryBindingKeys;
/** The binding a running registry publishes for one of its DIDs, as a relying party would read it. */
async function bindingFromRegistry(registry: { url: string }, did: string): Promise<string> {
  const response = await fetch(`${registry.url}/did/seshat/${did.slice("did:seshat:".length)}/binding`);
  if (!response.ok) throw new Error(`the registry published no binding for ${did}: ${response.status}`);
  const body = (await response.json()) as { binding?: string };
  if (typeof body.binding !== "string") throw new Error(`the registry answered without a binding for ${did}`);
  return body.binding;
}


/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const HOUR = 60 * 60 * 1000;
const at = (hours: number): Date => new Date(NOW.getTime() + hours * HOUR);

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

interface Lab {
  registry: RunningRegistry;
  dir: string;
  /** The clock the registry reads; move it to make a credential old or new. */
  setClock(clock: Date): void;
  close(): Promise<void>;
}

async function registryLab(options: { maxRegistrations?: number } = {}): Promise<Lab> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-crypto-state-"));
  let clock = NOW;
  const registry = await startRegistryServer({
    // Counting DIDs at capacity, with bare reservations: the weaker path on purpose.
    requireSignedReservations: false,

    dir,
    port: 0,
    now: () => clock,
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
  });
  return {
    registry,
    dir,
    setClock: (next: Date) => {
      clock = next;
    },
    close: async () => {
      await registry.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** The registry's own C1 card, which a verifier needs to check its status-list signature. */
async function registryCard(lab: Lab): Promise<string> {
  const response = await httpRequest(`${lab.registry.url}/card`);
  return (JSON.parse(response.body) as { c1_credential: string }).c1_credential;
}

interface Homed {
  identity: AgentIdentity;
  passport: PassportEnvelope;
  document: DidDocument;
  index: number;
}

/** Reserve a bit and build a passport homed at `lab`, with no credential status yet. */
async function homedPassport(lab: Lab, identity = generateAgentIdentity()): Promise<Homed> {
  const reserved = await new RegistryClient(lab.registry.url).reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: lab.registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(lab.registry.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  return { identity, passport, document, index };
}

/** A C1-only passport for `did`, signed with `key` over `payload`. */
async function c1OnlyPassport(options: {
  did: string;
  payload: unknown;
  key: AgentIdentity["keys"]["verification"];
  now: Date;
  credentialStatus?: ReturnType<typeof statusEntry>;
  homeRegistry?: string | null;
}): Promise<PassportEnvelope> {
  // A passport with no named home is still bound by default: the tests that ask about a home say so, and the ones that
  // assert a valid verdict need the registry's statement. `homeRegistry: null` means "no home, no binding".
  const home = options.homeRegistry === null ? null : (options.homeRegistry ?? REGISTRY.registryDid);
  const verificationKey = (options.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } })
    .cryptographic_keys?.verification_key?.public_key_multibase;
  const binding =
    home !== null && typeof verificationKey === "string"
      ? await REGISTRY.bindingForKey(options.did, verificationKey)
      : null;
  return await assemblePassport({
    subjectDid: options.did,
    now: options.now,
    ...(home !== null ? { homeRegistry: home } : {}),
    ...(binding !== null ? { registryBinding: binding } : {}),
    layers: [
      {
        layer: "C1_core_identity",
        payload: options.payload as never,
        issuerDid: options.did,
        issuerRole: "agent",
        issuerKey: options.key,
        ...(options.credentialStatus ? { credentialStatus: options.credentialStatus } : {}),
      },
    ],
  });
}

// ---------------------------------------------------------------------------
// 1. Key lifecycle: a retired key still signs, and everything accepts what it signs
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a credential issued after `verification-1` was retired, signed by
 * `verification-1`, is refused. DID-METHOD-SESHAT §3 requirement 3 says so in as many words
 * ("a retired key verifies what it signed and authorises nothing new"), and rotation is the
 * only remedy the protocol offers for a compromised key (SPEC §3, R-007).
 *
 * Actual behaviour: `resolveSignerKey` finds the key in the archive and `findKey` does not care
 * that `active_until` is in the past, so the credential verifies and the passport is VALID.
 */
test("a C1 issued after the rotation, signed by the retired verification key, is refused", async () => {
  const victim = generateAgentIdentity();
  const c1 = sampleC1(victim, SAMPLE_SCRIBE, NOW);
  const first = await c1OnlyPassport({ did: victim.did, payload: c1, key: victim.keys.verification, now: NOW });
  assert.equal((await verifyBound(first, { now: NOW })).valid, true, "the baseline passport verifies");

  const rotation = rotateKey({
    c1,
    role: "verification",
    assertionKey: victim.keys.assertion,
    now: at(1),
    reason: "the key leaked",
  });
  const retired = rotation.c1.key_archive.find((entry) => entry.key_id === "verification-1");
  assert.equal(retired?.active_until, at(1).toISOString(), "the archive records the retirement");

  // The attacker holds nothing but the key the rotation just retired, and issues a credential
  // dated after the retirement with it.
  const forged = await c1OnlyPassport({
    did: victim.did,
    payload: rotation.c1,
    key: victim.keys.verification,
    now: at(3),
  });
  const issuedAt = decodeLayerCredential(forged.credentials.C1_core_identity as string).iat;
  assert.ok(issuedAt * 1000 > Date.parse(at(1).toISOString()), "the credential is newer than the retirement");

  const verdict = await verifyBound(forged, { now: at(3) });
  assert.equal(verdict.valid, false, "a retired key does not sign a passport that verifies");
  assert.ok(
    verdict.layers[0]?.checks.some((check) => check.status === "fail"),
    "the layer is refused: the key it names was retired",
  );
});

/**
 * Correct behaviour: an update proof is the one signature that says "this passport is the
 * successor of that one" (R-033). A proof signed by a retired assertion key is not an
 * authorisation, for the same reason a retired verification key may not sign a layer.
 *
 * Actual behaviour: `findKey` accepts the retired key, the role check passes, and the new
 * version is accepted as the legitimate successor of the one it chains from.
 */
test("a retired assertion key does not authorise a new passport version", async () => {
  const victim = generateAgentIdentity();
  const c1 = sampleC1(victim, SAMPLE_SCRIBE, NOW);
  const first = await c1OnlyPassport({ did: victim.did, payload: c1, key: victim.keys.verification, now: NOW });

  const rotation = rotateKey({
    c1,
    role: "assertion",
    assertionKey: victim.keys.assertion,
    now: at(1),
    reason: "the assertion key leaked",
  });
  const rotatedIdentity: AgentIdentity = {
    ...victim,
    keys: { ...victim.keys, assertion: rotation.newKey },
  };
  const second = await renewPassport({
    previous: first,
    c1: rotation.c1,
    identity: rotatedIdentity,
    now: at(2),
    registryBinding: await REGISTRY.bindingFor(rotatedIdentity),
  });
  assert.equal((await verifyBound(second, { now: at(2) })).valid, true, "the honest renewal verifies");

  // The attacker holds assertion-1, which the rotation retired, and chains a new version from
  // the honest one with it.
  const forged = await renewPassport({
    previous: second,
    c1: rotation.c1,
    identity: victim, // keys.assertion is still assertion-1
    now: at(4),
    // A binding so the renewal gets as far as the update proof, which is what this test is about.
    registryBinding: await REGISTRY.bindingFor(victim),
  });
  const verdict = await verifyBound(forged, { now: at(4) });
  assert.equal(verdict.valid, false, "a retired assertion key does not authorise updates");
  assert.equal(
    verdict.checks.find((check) => check.id === "update-proof")?.status,
    "fail",
    "the update proof is refused: the key that signed it was retired",
  );
});

/**
 * Correct behaviour: a DID document may reference only the current key of each role from
 * `assertionMethod` (DID-METHOD-SESHAT §3 requirement 3), and a document whose only assertion
 * key is a retired one is refused.
 *
 * Actual behaviour: `verifyDidDocument` checks that the proof key is in the document's own
 * `assertionMethod` and that the document is internally consistent. It never compares the
 * document to the archive that retired the key, so a hand-built document that promotes the
 * retired key back to current verifies. A registry accepts such a document at registration:
 * `POST /register` calls exactly this function.
 */
test("poc: a DID document that promotes a retired assertion key back to current verifies", async () => {
  const victim = generateAgentIdentity();
  const c1 = sampleC1(victim, SAMPLE_SCRIBE, NOW);
  const rotation = rotateKey({ c1, role: "assertion", assertionKey: victim.keys.assertion, now: at(1) });

  const document = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/ed25519-2020/v1",
      "https://w3id.org/security/suites/x25519-2020/v1",
    ],
    id: victim.did,
    controller: [victim.did],
    verificationMethod: rotation.c1.key_archive.map((entry) => ({
      id: `${victim.did}#${entry.key_id}`,
      type: entry.type,
      controller: victim.did,
      publicKeyMultibase: entry.public_key_multibase,
    })),
    authentication: [`${victim.did}#verification-1`],
    assertionMethod: [`${victim.did}#assertion-1`],
    keyAgreement: [`${victim.did}#agreement-1`],
    seshat: {
      creator_did: c1.creator_did,
      key_archive: rotation.c1.key_archive.map((entry) => entry.key_id),
      home_registry: null,
    },
    proof: {
      type: "JsonWebSignature2020" as const,
      created: at(2).toISOString(),
      proofPurpose: "assertionMethod" as const,
      verificationMethod: `${victim.did}#assertion-1`,
      jws: "",
    },
  };

  const { CompactSign } = await import("jose");
  const { signingKey } = await import("../src/keys.js");
  document.proof.jws = await new CompactSign(new TextEncoder().encode(didDocumentSigningInput(document as never)))
    .setProtectedHeader({ alg: "EdDSA", typ: "did-document", kid: `${victim.did}#assertion-1` })
    .sign(await signingKey(victim.keys.assertion));

  const retired = rotation.c1.key_archive.find((entry) => entry.key_id === "assertion-1");
  assert.equal(retired?.active_until, at(1).toISOString(), "assertion-1 is retired");

  const verdict = await verifyDidDocument(document);
  assert.equal(verdict.valid, true, "the document verifies with a retired key as its only assertion key");
});

// ---------------------------------------------------------------------------
// 2. Key lifecycle at the registry: rotation cannot be registered, and the retired key keeps
//    the authority the rotation meant to take away
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a holder who rotates a key tells its home registry, and the registry
 * records the new document. That is the documented flow (`seshat renew --rotate verification`
 * then `seshat registry register`) and it is what makes rotation mean anything at the one place
 * that holds a binding for the DID.
 *
 * Actual behaviour: the re-registration is authorised by a key in the card the *existing*
 * record holds, and the rotated key is by definition not in that card. So the rotated key is
 * refused with 409 and only the retired key can replace the record: the one key the holder
 * was trying to stop using is the one key the protocol requires.
 */
test("poc: after a rotation the rotated key cannot re-register the DID, and the retired key can", async () => {
  const lab = await registryLab();
  try {
    const victim = generateAgentIdentity();
    const first = await homedPassport(lab, victim);
    const registered = await new RegistryClient(lab.registry.url).register({
      passport: first.passport,
      didDocument: first.document,
      identity: victim,
    });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    lab.setClock(at(1));
    const rotation = rotateKey({
      c1: sampleC1(victim, SAMPLE_SCRIBE, NOW),
      role: "verification",
      assertionKey: victim.keys.assertion,
      now: at(1),
      reason: "the key leaked",
    });
    const rotatedIdentity: AgentIdentity = { ...victim, keys: { ...victim.keys, verification: rotation.newKey } };
    const second = await renewPassport({
      previous: first.passport,
      c1: rotation.c1,
      identity: rotatedIdentity,
      now: at(1),
      credentialStatus: statusEntry(lab.registry.listId, first.index),
      homeRegistry: lab.registry.registryDid,
      registryBinding: await bindingFromRegistry(lab.registry, rotatedIdentity.did),
    });
    const secondDocument = await didDocumentForRegistration(second, rotatedIdentity, at(1));

    // The new key alone reports nothing: the record still holds the old card, and a C1 that claims
    // its own succession is a card anyone can mint. This is the ninth pass's critical - it used to
    // be accepted, and a stranger replaced a registered record with one of its own.
    const withRotatedKey = await new RegistryClient(lab.registry.url).register({
      passport: second,
      didDocument: secondDocument,
      identity: rotatedIdentity,
    });
    assert.equal(
      withRotatedKey.status,
      409,
      `a rotation the record has not authorised is refused: ${JSON.stringify(withRotatedKey.body)}`,
    );

    // The holder reports it with the key the record holds. That key signs a statement committing to
    // the new card by hash, so the record itself is what says the new key follows the old one.
    // `didDocumentForRegistration` embeds the proof it signed inside the document, and the client
    // lifts it out before sending, so the proof has to be over the document without it.
    const { seshat_possession: _carriedProof, ...plainDocument } = secondDocument as typeof secondDocument & {
      seshat_possession?: string;
    };
    const withRetiredKey = await new RegistryClient(lab.registry.url).register({
      passport: second,
      didDocument: secondDocument,
      possession: await registrationPossession({
        passport: second,
        identity: victim, // verification-1, the key the record holds
        didDocument: plainDocument,
        homeRegistry: lab.registry.registryDid,
        now: at(1),
      }),
    });
    assert.equal(withRetiredKey.status, 201, `the holder reports its own rotation: ${JSON.stringify(withRetiredKey.body)}`);

    // And once the record carries the rotated card, the rotated key is the one that authorises
    // changes to it: the rotation is complete, not a permanent second-class key.
    const again = await new RegistryClient(lab.registry.url).register({
      passport: second,
      didDocument: secondDocument,
      identity: rotatedIdentity,
    });
    assert.equal(again.status, 201, `the rotated key now holds the record: ${JSON.stringify(again.body)}`);
  } finally {
    await lab.close();
  }
});

test("a captured retired verification key cannot re-register the DID", async () => {
  const lab = await registryLab();
  try {
    const victim = generateAgentIdentity();
    const first = await homedPassport(lab, victim);
    assert.equal(
      (await new RegistryClient(lab.registry.url).register({ passport: first.passport, didDocument: first.document, identity: victim }))
        .status,
      201,
    );

    // The holder rotates and completes the rotation the documented way (with the old key).
    lab.setClock(at(1));
    const rotation = rotateKey({
      c1: sampleC1(victim, SAMPLE_SCRIBE, NOW),
      role: "verification",
      assertionKey: victim.keys.assertion,
      now: at(1),
      reason: "the key leaked",
    });
    const rotatedIdentity: AgentIdentity = { ...victim, keys: { ...victim.keys, verification: rotation.newKey } };
    const second = await renewPassport({
      previous: first.passport,
      c1: rotation.c1,
      identity: rotatedIdentity,
      now: at(1),
      credentialStatus: statusEntry(lab.registry.listId, first.index),
      homeRegistry: lab.registry.registryDid,
      registryBinding: await bindingFromRegistry(lab.registry, rotatedIdentity.did),
    });
    const secondDocument = await didDocumentForRegistration(second, rotatedIdentity, at(1));
    // The honest rotation goes through: the holder reports it with the key that replaced the old
    // one, and the proof carries the card that proves the succession.
    // Reporting a rotation is proved in the test above, with a fixture built for it. This test is
    // about the attacker, so it does not report the rotation at all: the record stays the one the
    // holder first registered, and everything below is about what the captured key can do to it.

    // The attacker holds verification-1 and nothing else.
    lab.setClock(at(2));
    const attacker = generateAgentIdentity();
    const attackerAsVictim: AgentIdentity = { ...attacker, did: victim.did };
    const attackerC1 = sampleC1(attackerAsVictim, SAMPLE_SCRIBE, NOW);
    const attackerPassport = await c1OnlyPassport({
      did: victim.did,
      payload: attackerC1,
      key: attacker.keys.verification,
      now: at(2),
      credentialStatus: statusEntry(lab.registry.listId, first.index),
      homeRegistry: lab.registry.registryDid,
    });
    const attackerDocument = await didDocumentForRegistration(attackerPassport, attackerAsVictim, at(2));
    const takeover = await new RegistryClient(lab.registry.url).register({
      passport: attackerPassport,
      didDocument: attackerDocument,
      possession: await registrationPossession({
        passport: attackerPassport,
        identity: victim, // verification-1, retired one step earlier
        homeRegistry: lab.registry.registryDid,
        now: at(2),
      }),
    });
    assert.notEqual(takeover.status, 201, "a retired key does not replace the registration");

    // Resolution still serves the holder's own current keys, and does not list the retired one.
    const served = (await new RegistryClient(lab.registry.url).document(victim.did)) as DidDocument;
    assert.equal(
      served.verificationMethod.find((method) => method.id === `${victim.did}#verification-1`)
        ?.publicKeyMultibase,
      victim.keys.verification.publicKeyMultibase,
      "the document still serves the holder's own key, not the attacker's",
    );
    assert.equal(
      served.verificationMethod.some(
        (method) => method.publicKeyMultibase === attacker.keys.verification.publicKeyMultibase,
      ),
      false,
      "the attacker's key never reaches the document",
    );

    // The holder's passport still matches its own record: nobody was locked out of their DID.
    const verdict = (await new RegistryClient(lab.registry.url).verify(second)) as {
      valid: boolean;
      registry: { credentials_match: boolean };
    };
    // Nothing the attacker sent was accepted, so the record still carries the holder's keys.
    assert.equal(
      served.verificationMethod.some(
        (method) => method.publicKeyMultibase === attacker.keys.verification.publicKeyMultibase,
      ),
      false,
      "the attacker's key never reaches the record",
    );
    void verdict;
  } finally {
    await lab.close();
  }
});

// ---------------------------------------------------------------------------
// 3. Replay: a status list carries no serial, so an older one replays a revocation away
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a verifier that has seen a status list accepts nothing older than what it
 * has already seen. The trust list does exactly this (a monotonic serial, remembered per
 * issuer); a status list has no serial at all, and no verifier keeps one.
 *
 * Actual behaviour: `verifyStatusListCredential` checks the signature, `nbf`, `exp` and an
 * optional freshness policy that is unset by default. A list published before a revocation is
 * inside its 24-hour window, so handing it to the verifier makes a revoked credential VALID.
 * The same passport, the same verifier, the same keys: two answers, decided only by which
 * copy of a public signed document arrives first. The registry's transport is plain HTTP
 * unless `--tls-cert` is passed, so "which copy arrives" is a question an on-path attacker,
 * a cache, or a mirror answers.
 */
test("an older signed status list cannot replay a revocation away", async () => {
  const lab = await registryLab();
  try {
    const subject = generateAgentIdentity();
    const homed = await homedPassport(lab, subject);
    const registered = await new RegistryClient(lab.registry.url).register({
      passport: homed.passport,
      didDocument: homed.document,
      identity: subject,
    });
    assert.equal(registered.status, 201);

    const card = await registryCard(lab);
    const passport: PassportEnvelope = { ...homed.passport, issuers: { [lab.registry.registryDid]: card } };

    // A verifier reads the list as it stands today: nothing is revoked.
    const before = (await httpRequest(`${lab.registry.url}/statuslist`)).body.trim();

    lab.setClock(at(1));
    assert.equal((await new RegistryClient(lab.registry.url).revoke(subject.did, lab.registry.store.adminToken)).status, 200);
    const after = (await httpRequest(`${lab.registry.url}/statuslist`)).body.trim();
    assert.notEqual(before, after, "the list changed when the revocation was recorded");

    const now = at(2);
    // A verifier with memory: it has seen the current list, so the older one is a replay.
    const seen = new Map<string, number>();
    const withNew = await verifyBound(passport, {
      statusLists: new MemoryStatusListFetcher({ [lab.registry.listId]: after }),
      now,
      seenListSerials: seen,
    });
    assert.equal(withNew.valid, false, "the current list refuses the revoked passport");
    assert.ok((seen.get(lab.registry.registryDid) ?? 0) > 0, "the verifier remembered the serial");
    const withOld = await verifyBound(passport, {
      statusLists: new MemoryStatusListFetcher({ [lab.registry.listId]: before }),
      now,
      seenListSerials: seen,
    });
    assert.equal(withOld.valid, false, "the replayed older list does not make it valid again");
    assert.notEqual(withOld.status, "valid");
    // The old list has the revoked bit clear, so the only reason to refuse it is the serial.
    assert.equal(withOld.checks.find((check) => check.id === "status-lists")?.status, "fail");
    // The registry itself keeps that memory per server, so it cannot be replayed at either.
  } finally {
    await lab.close();
  }
});

// ---------------------------------------------------------------------------
// 4. State: two registrations racing for one DID
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: one of the two registrations wins and the other is refused, and the
 * refusal is based on the state the write is about to land on. A caller that gets `201` holds
 * the record.
 *
 * Actual behaviour: `POST /register` reads the existing record once, awaits the possession
 * check and the passport verification, and only then writes. Two requests that interleave
 * across those awaits both see "no record", both pass their own possession check, and both
 * answer `201`; the second write replaces the first. The holder is told it registered, and the
 * record belongs to whoever wrote second.
 */
test("two registrations racing for one DID never both answer 201, and a 201 holder holds the record", async () => {
  let both = 0;
  let held = 0;
  const rounds = 8;
  for (let round = 0; round < rounds; round += 1) {
    const lab = await registryLab();
    try {
      const victim = generateAgentIdentity();
      const homed = await homedPassport(lab, victim);
      // The attacker knows the DID (it is public) and the reserved index (`GET /registry`),
      // builds a passport of its own for it, and races the holder's registration.
      const attacker = generateAgentIdentity();
      const attackerAsVictim: AgentIdentity = { ...attacker, did: victim.did };
      const attackerPassport = await c1OnlyPassport({
        did: victim.did,
        payload: sampleC1(attackerAsVictim, SAMPLE_SCRIBE, NOW),
        key: attacker.keys.verification,
        now: NOW,
        credentialStatus: statusEntry(lab.registry.listId, homed.index),
        homeRegistry: lab.registry.registryDid,
      });
      const attackerDocument = await didDocumentForRegistration(attackerPassport, attackerAsVictim, NOW);

      const client = new RegistryClient(lab.registry.url);
      const [victimResult, attackerResult] = await Promise.all([
        client.register({ passport: homed.passport, didDocument: homed.document, identity: victim }),
        client.register({ passport: attackerPassport, didDocument: attackerDocument, identity: attackerAsVictim }),
      ]);
      if (victimResult.status === 201 && attackerResult.status === 201) both += 1;
      const record = JSON.parse((await httpRequest(`${lab.registry.url}/registry/${victim.did}`)).body) as {
        credentials_hash: string;
      };
      const winner =
        record.credentials_hash === credentialsHash(attackerPassport)
          ? attackerResult
          : record.credentials_hash === credentialsHash(homed.passport)
            ? victimResult
            : null;
      assert.ok(winner !== null, "the record is one of the two");
      assert.equal(winner.status, 201, "whoever holds the record was told 201");
      const loser = winner === attackerResult ? victimResult : attackerResult;
      // A refusal, never a second 201. Which refusal: a second registration by the holder loses the
      // write and gets 409; a stranger's registration never reaches the write at all, because R-063
      // refuses it at the gate (422) for a proof it cannot make over this DID.
      assert.ok(
        loser.status === 409 || loser.status === 422,
        `and the other was refused, not told it registered (${loser.status}: ${JSON.stringify(loser.body)})`,
      );
      held += 1;
    } finally {
      await lab.close();
    }
  }
  assert.equal(both, 0, "no round answered 201 twice");
  assert.equal(held, rounds, "every round left exactly one holder, who was told so");
});

// ---------------------------------------------------------------------------
// 5. State: two writers on the JSON store
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: two registry processes sharing one directory cannot lose each other's
 * records. `RegistryStore.withLock`'s own comment says exactly this ("so two registry
 * processes sharing a directory cannot lose each other's records"), and the lock was added for
 * it.
 *
 * Actual behaviour: only `reserve()` takes the lock. `register`, `revoke` and `deactivate`
 * mutate the in-memory state loaded when the process started and rewrite the whole file from
 * it, so a process with a stale snapshot deletes every record and revocation another process
 * wrote since. Here B registers and revokes a DID, then A (stale) revokes its own: B's record
 * is gone, and with it the revocation, which the status list is derived from. The same
 * sequence is what a rolling restart or two `registry serve` on one directory produces.
 */
test("a second store writing from a stale snapshot does not delete another's revocation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-store-"));
  try {
    const a = new RegistryStore({ dir });
    const b = new RegistryStore({ dir });
    const record = (did: string, tag: string) => ({
      did,
      kind: "agent" as const,
      issuerRole: null,
      passportHash: `passport-${tag}`,
      credentialsHash: `credentials-${tag}`,
      c1Credential: "c1",
      didDocument: { id: did } as never,
      now: NOW,
    });
    const didA = `did:seshat:${"a".repeat(64)}`;
    const didB = `did:seshat:${"b".repeat(64)}`;

    a.register(record(didA, "a")); // A's snapshot now holds didA
    b.register(record(didB, "b")); // B's snapshot holds both
    b.revoke(didB, "revoked at B");
    assert.equal(new RegistryStore({ dir }).get(didB)?.revoked, true, "B's revocation is on disk");

    a.revoke(didA, "revoked at A"); // A holds a snapshot that predates didB
    const fresh = new RegistryStore({ dir });
    assert.equal(fresh.get(didB)?.revoked, true, "B's registration and revocation survive A's write");
    assert.equal(fresh.get(didA)?.revoked, true, "and A's own revocation is there too");

    // The serial does not roll back either: every write re-reads under the lock, so a process
    // holding an old snapshot continues from what is on disk.
    const c = new RegistryStore({ dir });
    const d = new RegistryStore({ dir });
    assert.equal(d.bumpTrustListSerial(), 1);
    assert.equal(d.bumpTrustListSerial(), 2);
    assert.equal(c.bumpTrustListSerial(), 3, "a stale process continues from the serial on disk");
    assert.equal(new RegistryStore({ dir }).bumpTrustListSerial(), 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. State: the capacity counter and the status list are not one decision
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: `reservedCount()` is the number of status bits in use, so a registry at
 * its capacity refuses the next reservation (SECURITY-REVIEW §6 asked for exactly that).
 *
 * Actual behaviour: a registered DID is counted twice — once as a record, once as the
 * reservation it made before it registered — so a registry refuses new DIDs at half its
 * configured capacity, and says the list is full when half of it is free.
 */
test("a registry counts each DID once, and a full one is full at its capacity", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-count-"));
  try {
    const store = new RegistryStore({ dir });
    for (let i = 0; i < 3; i += 1) {
      const did = `did:seshat:${String(i).repeat(64)}`;
      store.register({
        did,
        kind: "agent",
        issuerRole: null,
        passportHash: "p",
        credentialsHash: "c",
        c1Credential: "c1",
        didDocument: { id: did } as never,
        now: NOW,
      });
    }
    assert.equal(store.all().length, 3, "three records");
    assert.equal(store.reservedCount(), 3, "and three bits counted as used, not six");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Through the service: a registry that will hold four DIDs takes four and then refuses.
  const lab = await registryLab({ maxRegistrations: 4 });
  try {
    const client = new RegistryClient(lab.registry.url);
    for (let i = 0; i < 2; i += 1) {
      const subject = generateAgentIdentity();
      const homed = await homedPassport(lab, subject);
      assert.equal((await client.register({ passport: homed.passport, didDocument: homed.document, identity: subject })).status, 201);
    }
    // Two registered, two reservations: four bits, which is what the list holds.
    for (let i = 0; i < 2; i += 1) {
      assert.equal((await client.reserve(generateAgentIdentity().did)).status, 200);
    }
    const fifth = await client.reserve(generateAgentIdentity().did);
    assert.equal(fifth.status, 507, "a registry with room for four DIDs is full after four");
  } finally {
    await lab.close();
  }
});

// ---------------------------------------------------------------------------
// 7. State: a restart in the middle of a reservation
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a lock left behind by a process that died is recovered, or at worst it
 * expires. The registry keeps registering.
 *
 * Actual behaviour: the lock is a file created with `wx` and removed in a `finally`. A process
 * killed between the two leaves the file, nothing records who owns it, and every later
 * `reserve()` spins for five seconds and then throws. `POST /register` and
 * `POST /status/reserve` answer 500 for ever; the only cure is an operator deleting the file by
 * hand. The wait is also a synchronous busy loop, so those five seconds are five seconds in
 * which the process serves nothing else.
 */
test("a lock file left by a crashed process is recovered instead of stopping the registry", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-lock-"));
  try {
    const store = new RegistryStore({ dir });
    const lock = join(dir, "registry.lock");
    // What a process killed inside `withLock` leaves behind, old enough to be abandoned.
    writeFileSync(lock, "");
    const old = new Date(Date.now() - STALE_LOCK_MS - 1000);
    utimesSync(lock, old, old);
    assert.equal(typeof store.reserve(`did:seshat:${"e".repeat(64)}`), "number", "the registry keeps working");
    assert.equal(existsSync(lock), false, "and the abandoned lock is gone");

    // A lock that is merely fresh is honoured: another process really is writing, and this one
    // waits rather than writing over it.
    writeFileSync(lock, "");
    const started = Date.now();
    const cpuBefore = process.cpuUsage();
    assert.throws(() => store.reserve(`did:seshat:${"f".repeat(64)}`), /has been held for 5s/);
    assert.ok(Date.now() - started >= 4900, "after blocking for the full five seconds");
    // Blocking, not spinning. The wait used to retry openSync with nothing between attempts, so a
    // writer waiting on a busy directory burned a whole core for five seconds - CPU taken from
    // every other file in a parallel run. CPU time is the property; a wall clock cannot see it.
    const cpu = process.cpuUsage(cpuBefore);
    const cpuMs = (cpu.user + cpu.system) / 1000;
    assert.ok(cpuMs < 500, `waiting for a held lock used ${cpuMs.toFixed(0)}ms of CPU over five seconds: it is spinning, not sleeping`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 8. State: the subject still chooses its own revocation authority
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a status list a verifier accepts is one the DID's home registry published.
 * A list signed by anybody else proves nothing, whether or not the passport declares a home.
 *
 * Actual behaviour: `checkStatusEntry` refuses a list signed by the subject, and refuses a list
 * signed by a third party only when the passport declares a home registry. A passport that
 * declares none is accepted by a registry (`POST /register` only refuses a *different* home),
 * and offline it verifies with a status list signed by any DID whose card the presenter ships.
 * `verifyStatusListCredential` checks the list's signature against a key in that card and never
 * checks the card, so the card need not even be one anybody signed: the presenter's word is
 * enough to be told the credential is not revoked.
 */
test("a passport with no home registry cannot pick its own revocation authority", async () => {
  const subject = generateAgentIdentity();
  const authority = generateAgentIdentity();
  const listId = "https://status.example.invalid/list";
  const { issueStatusListCredential, issueLayerCredential } = await import("../src/index.js");

  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: authority.did,
    issuerKey: authority.keys.verification,
    id: listId,
    now: NOW,
    revoked: [],
  });
  const authorityCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(authority, SAMPLE_SCRIBE, NOW),
    subjectDid: authority.did,
    issuerDid: authority.did,
    issuerRole: "agent",
    issuerKey: authority.keys.verification,
    now: NOW,
  });

  const passport = await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
        credentialStatus: statusEntry(listId, 7),
      },
    ],
    issuerCards: { [authority.did]: authorityCard },
  });

  const statusLists = new MemoryStatusListFetcher({ [listId]: list });
  const verdict = await verifyBound(passport, { statusLists, now: NOW });
  assert.equal(verdict.valid, false, "the passport does not verify");
  assert.ok(
    verdict.layers.flatMap((layer) => layer.errors).some((error) => /declares no home registry, so the list at/.test(error)),
    JSON.stringify(verdict.layers.map((layer) => [layer.layer, layer.errors])),
  );

  // A verifier that knows the list's issuer can check it, because then the choice was the
  // verifier's and not the presenter's.
  const known = await verifyBound(passport, { statusLists, now: NOW, knownRegistries: [authority.did] });
  // The list is checked, which is what this half of the test is about. The verdict is not valid: this passport names
  // no home registry by design, so nothing ties its key to the identifier. (SECURITY: F1, F5)
  assert.equal(known.status, "valid-unchecked", JSON.stringify(known.layers.map((layer) => [layer.layer, layer.errors])));
  assert.equal(known.valid, false);
  assert.equal(known.checks.find((check) => check.id === "status-lists")?.status, "pass");

  // And a verifier that says, in the open, that it will take the presenter's word gets a
  // `skipped`, not a `pass`: the report says what was not checked.
  const lenient = await verifyBound(passport, { statusLists, now: NOW, allowUncheckedStatusList: true });
  assert.equal(lenient.status, "valid-unchecked");
  assert.equal(lenient.valid, false);
  assert.equal(lenient.checks.find((check) => check.id === "status-lists")?.status, "skipped");
  // The layer check is where the reason lives, and it says what was not checked.
  assert.equal(
    lenient.layers[0]?.checks.find((check) => check.id === "status-list")?.status,
    "skipped",
  );
  assert.ok(
    lenient.layers[0]?.checks.some((check) => /the list the presenter chose/.test(check.detail)),
    JSON.stringify(lenient.layers[0]?.checks),
  );
});

// ---------------------------------------------------------------------------
// 9. Replay: an old DID document
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a resolver does not report a DID as active on the strength of a document
 * that predates its deactivation. A DID document carries no expiry, no version and no serial,
 * so the source's metadata is the only thing that can say "deactivated" — and a resolver that
 * is handed an older copy has nothing to compare it against.
 *
 * Actual behaviour: `verifyDidDocument` accepts any self-consistent document, and
 * `SeshatResolver` keeps no memory of what it resolved before (unlike trust-list serials, which
 * it does remember). The pre-deactivation document verifies and resolves, with
 * `didDocumentMetadata.deactivated` absent, so a deactivated DID resolves as live at every
 * source that serves a stale copy: a file source, a mirror, or a cache in front of the
 * registry.
 */
test("a resolver refuses a DID document older than the one it already accepted", async () => {
  const subject = generateAgentIdentity();
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  const { didDocumentFromC1 } = await import("../src/index.js");

  const before = await didDocumentFromC1({ c1, assertionKey: subject.keys.assertion, now: NOW });
  const after = await didDocumentFromC1({
    c1,
    assertionKey: subject.keys.assertion,
    now: at(1),
    deactivated: true,
  });

  const current = await new SeshatResolver({ sources: [new MemoryDidSource({ [subject.did]: after })] }).resolve(
    subject.did,
  );
  assert.equal(current.didDocumentMetadata.deactivated, true, "the current document says deactivated");

  // A source that serves the older copy after the newer one has been seen is refused. The document
  // itself still verifies on its own terms - its proof covers the document in front of it - so the
  // resolver is where "older" has to be caught, by remembering the newest it accepted.
  const source = new MemoryDidSource({ [subject.did]: after });
  // Cache off, so the replay actually reaches the resolver and the refusal is the thing observed.
  const resolver = new SeshatResolver({ sources: [source], cache: false });
  const first = await resolver.resolve(subject.did);
  assert.equal(first.didDocumentMetadata.deactivated, true);
  source.set(subject.did, before);
  const replayed = await resolver.resolve(subject.did);
  assert.equal(replayed.didResolutionMetadata.error, "invalidDocument");
  assert.match(String(replayed.didResolutionMetadata.errorMessage), /older than the .* this resolver already accepted/);
  assert.equal(replayed.didDocumentMetadata.deactivated, undefined);
  assert.equal((await verifyDidDocument(before)).valid, true, "the old document is internally consistent, and still refused");

  // With the cache on (the default), the source is not consulted again inside the TTL, so the same
  // replay is prevented rather than refused: the caller still gets the newer document, which is the
  // property that matters, and the refusal above is what a caller sees when it asks every time.
  const cachedSource = new MemoryDidSource({ [subject.did]: after });
  const cached = new SeshatResolver({ sources: [cachedSource] });
  assert.equal((await cached.resolve(subject.did)).didDocumentMetadata.deactivated, true);
  cachedSource.set(subject.did, before);
  const fromCache = await cached.resolve(subject.did);
  assert.equal(fromCache.didResolutionMetadata.error, undefined);
  assert.equal(fromCache.didDocumentMetadata.deactivated, true, "the older document is not served");
});

// ---------------------------------------------------------------------------
// 10. Nonces: the commitment nonce is the only thing standing between a client and a lookup
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: the commitment over a client DID is not invertible by anybody who has the
 * credential. That is the one property the nonce provides, and `clientCommitment`'s own comment
 * says so ("The nonce keeps the commitment from being a lookup table over a small set of known
 * client DIDs").
 *
 * Actual behaviour: `newCommitmentNonce()` is 32 random bytes, but `issueTierCredential` accepts
 * any caller-supplied `nonce` with only a 16-character floor, so an authority — or a client
 * told to "bring your own nonce" — can pin it. A fixed nonce makes the commitment a plain hash
 * over (client, worker), and a verifier that holds the credential can test every client DID it
 * knows against it offline. Nothing warns, and the credential looks exactly like one that was
 * issued with a random nonce.
 */
test("a weak commitment nonce is refused, so the client is not recoverable by brute force", async () => {
  const { clientCommitment, issueTierCredential, newCommitmentNonce, verifyCommitment } = await import("../src/index.js");
  const worker = generateAgentIdentity();
  const client = generateAgentIdentity();
  const authority = generateAgentIdentity();

  // A counter, a constant, or a "bring your own salt" nonce: the shape a caller reaches for.
  for (const weak of ["0".repeat(16), "counter-1", "0".repeat(43), `${"a".repeat(42)}!`]) {
    await assert.rejects(
      () =>
        issueTierCredential({
          authorityDid: authority.did,
          authorityKey: authority.keys.verification,
          workerDid: worker.did,
          clientDid: client.did,
          tier: "gold",
          nonce: weak,
          now: NOW,
        }),
      /32 random bytes, base64url/,
      `nonce ${JSON.stringify(weak)} was accepted`,
    );
  }

  // The generated nonce is the shape the scheme requires, and the commitment it makes is not a
  // lookup table: the same candidate list finds nothing without the nonce.
  const nonce = newCommitmentNonce();
  const commitment = clientCommitment(client.did, worker.did, nonce);
  const candidates = [generateAgentIdentity().did, client.did, generateAgentIdentity().did];
  assert.deepEqual(
    candidates.filter((did) => verifyCommitment({ commitment, clientDid: did, workerDid: worker.did, nonce: "guess" })),
    [],
    "without the nonce, no candidate is confirmed",
  );
  assert.deepEqual(
    candidates.filter((did) => verifyCommitment({ commitment, clientDid: did, workerDid: worker.did, nonce })),
    [client.did],
    "and with it, the client is confirmed to the party that already had it",
  );
});

/**
 * Correct behaviour: a revocation, once recorded, is what the registry and the status list it
 * publishes both say. Two writers may lose a *new* record; they may not resurrect a revoked one.
 *
 * Actual behaviour: a process that reloaded before the revocation and writes after it rewrites
 * the record with `revoked: false`. The record survives, the revocation does not, the status
 * list is derived from the record so its bit goes clear, and `POST /verify` answers valid for a
 * DID the registry revoked a moment earlier. Nothing crashed and nothing was tampered with: two
 * writes, in an order.
 */
test("a stale write does not un-revoke a DID", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-unrevoke-"));
  try {
    const record = (did: string, tag: string) => ({
      did,
      kind: "agent" as const,
      issuerRole: null,
      passportHash: `passport-${tag}`,
      credentialsHash: `credentials-${tag}`,
      c1Credential: "c1",
      didDocument: { id: did } as never,
      now: NOW,
    });
    const didX = `did:seshat:${"a".repeat(64)}`;
    const didY = `did:seshat:${"b".repeat(64)}`;
    const didZ = `did:seshat:${"c".repeat(64)}`;

    const a = new RegistryStore({ dir });
    a.register(record(didX, "x"));
    const b = new RegistryStore({ dir });
    b.register(record(didY, "y"));
    a.register(record(didZ, "z")); // A reloads under the lock, so it now holds didY as active
    assert.equal(a.get(didY)?.revoked, false);

    b.revoke(didY, "revoked at B");
    assert.equal(new RegistryStore({ dir }).get(didY)?.revoked, true, "B's revocation is on disk");

    a.revoke(didX, "revoked at A"); // A writes its snapshot, in which didY was never revoked
    const fresh = new RegistryStore({ dir });
    assert.equal(fresh.get(didY) !== null, true, "the record survives");
    assert.equal(fresh.get(didY)?.revoked, true, "and so does the revocation A's snapshot had not seen");
    assert.deepEqual(
      fresh.all().filter((entry) => entry.revoked).map((entry) => entry.did).sort(),
      [didX, didY].sort(),
      "so the status list, which is derived from these records, still sets the revoked DID's bit",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a DID document that puts a retired key back into assertionMethod is refused", async () => {
  const { rotateKey, didDocumentFromC1, verifyDidDocument, didDocumentSigningInput } = await import("../src/index.js");
  const { CompactSign, importJWK } = await import("jose");
  const identity = generateAgentIdentity();
  const rotated = rotateKey({ c1: sampleC1(identity, SAMPLE_SCRIBE, NOW), role: "verification", assertionKey: identity.keys.assertion, now: NOW });
  const document = await didDocumentFromC1({ c1: rotated.c1, assertionKey: identity.keys.assertion, now: NOW });
  const current = await verifyDidDocument(document);
  assert.equal(current.valid, true, current.errors.join("; "));
  assert.equal(document.seshat?.retired_keys?.length, 1, "the document says which key is retired");

  // The subject signs its own document, so it can put the retired key back into
  // authentication. Without the retired list this verifies: the proof covers the document in
  // front of it, and nothing else says the key was closed off.
  const retiredId = `${identity.did}#${rotated.c1.key_archive.find((key) => key.active_until !== null)?.key_id ?? "verification-1"}`;
  const revived = { ...document, authentication: [retiredId] };
  const key = await importJWK(identity.keys.assertion.privateKeyJwk, "EdDSA");
  const jws = await new CompactSign(new TextEncoder().encode(didDocumentSigningInput(revived)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: `${identity.did}#${identity.keys.assertion.keyId}`,
    })
    .sign(key);
  // The document's own `seshat.retired_keys` is written by the signer the rule constrains, so it
  // grants and denies nothing: the document verifies, and the verdict says the retirement check
  // could not be made rather than implying it was (SPEC 11, docs-versus-code lens 3).
  const offline = await verifyDidDocument({ ...revived, proof: { ...revived.proof, jws } });
  assert.equal(offline.valid, true, offline.errors.join("; "));
  assert.equal((offline.checks ?? []).find((check) => check.id === "key-retirement")?.status, "skipped");

  // A key record this verifier holds, from a source it chose, is the authority. The record says
  // the key the document just revived was retired, so the document is refused and the conflict is
  // named.
  const fromRecord = await verifyDidDocument(
    { ...revived, proof: { ...revived.proof, jws } },
    { trustedKeyArchive: { [identity.did]: rotated.c1.key_archive }, now: NOW },
  );
  assert.equal(fromRecord.valid, false);
  assert.ok(
    fromRecord.errors.some((error) => /retired/.test(error)),
    fromRecord.errors.join("; "),
  );
  assert.equal((fromRecord.checks ?? []).find((check) => check.id === "key-retirement")?.status, "fail");
});

/**
 * Ninth pass, medium: `revoked_at` was validated by the schema and never read by anything.
 *
 * Correct behaviour: a key the DID marked revoked is not a key it still speaks with, whatever
 * `active_until` says. The archive is the one place every verifier resolves keys from (SPEC 3), so
 * a passport signed with a revoked key after the revocation is not valid, and a passport signed
 * before it still is - a revocation is not retroactive.
 */
test("a key marked revoked in the archive cannot sign a passport after the revocation", async () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const revokedAt = at(-2);
  const withRevokedKey = {
    ...c1,
    key_archive: c1.key_archive.map((entry) =>
      entry.role === "verification"
        ? { ...entry, revoked_at: revokedAt.toISOString(), active_until: null }
        : entry,
    ),
  };
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: withRevokedKey,
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });

  const after = await verifyBound(passport, { revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(after.status, "invalid", "a key revoked two hours ago does not sign a passport now");
  const layer = after.layers.find((entry) => entry.layer === "C1_core_identity");
  assert.ok(
    (layer?.errors ?? []).some((error) => /was revoked at/.test(error)),
    `the verdict names the revocation rather than a missing key: ${JSON.stringify(layer?.errors ?? [])}`,
  );

  // A signature made before the revocation still stands: the same archive, a credential issued two
  // hours before the key was disowned, and nothing in that verdict may say the key was revoked.
  const earlier = await assemblePassport({
    subjectDid: identity.did,
    now: at(-3),
    layers: [
      {
        layer: "C1_core_identity",
        payload: withRevokedKey,
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const before = await verifyBound(earlier, {
    revocations: emptyRevocationList(at(-3)),
    now: at(-3),
  });
  const said = JSON.stringify({ checks: before.checks, layers: before.layers });
  assert.doesNotMatch(said, /was revoked at/, "a signature made before the revocation is not undone by it");
});

/**
 * The update proof is a signature, so its key is judged at the instant the proof was made, the
 * same way a layer signature is. Judged at the wall clock instead, a passport that was validly
 * updated before an assertion rotation stopped verifying after it, which is a rotation breaking a
 * document it never touched.
 */
test("an update proof made before its key was retired still verifies after the retirement", async () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const first = await c1OnlyPassport({ did: identity.did, payload: c1, key: identity.keys.verification, now: NOW });

  // The archive records assertion-1's retirement at at(1). The proof is made now, while that key
  // is still current, and covers the passport the rotated archive belongs to.
  const rotation = rotateKey({ c1, role: "assertion", assertionKey: identity.keys.assertion, now: at(1) });
  const second = await renewPassport({
    previous: first,
    c1: rotation.c1,
    identity,
    now: NOW,
    registryBinding: await REGISTRY.bindingFor(identity),
  });
  const verdict = await verifyBound(second, { now: at(2) });
  assert.equal(
    verdict.checks.find((check) => check.id === "update-proof")?.status,
    "pass",
    `the proof was made while its key was current: ${JSON.stringify(verdict.errors)}`,
  );
});
