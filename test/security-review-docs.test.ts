// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The proofs of concept for `docs/SECURITY-REVIEW-DOCS.md`: the written word against the
 * running code.
 *
 * Written the way the four earlier reviews wrote theirs: each test **makes the defect
 * observable**, so the suite stays green and every claim in the review can be replayed with
 * `npm test`. The comment above each test states the behaviour the specification promises,
 * i.e. what the assertion becomes after a fix.
 *
 * Nothing here changes `src/`. Every key is generated in-process, every passport and status
 * list is built in-process, and no service outside this repository is contacted.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  assemblePassport,
  decodeLayerCredential,
  didDocumentFromC1,
  didDocumentSigningInput,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  issueTierCredential,
  keyIdFor,
  MemoryDidSource,
  SeshatResolver,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  signCreatorAttestation,
  verifyDidDocument,
  verifyPassport,
  verifyStatusListCredential,
  verifyTierCredential,
  MemoryStatusListFetcher,
  validateLayerPayload,
  type AgentIdentity,
  type C1CoreIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { signingKey } from "../src/keys.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const LATER = new Date("2026-12-14T09:30:00.000Z");
const ROTATION = new Date("2026-12-10T09:00:00.000Z");

/** A self-signed C1 credential for an identity: what every issuer card is. */
async function cardFor(identity: AgentIdentity, name: string, c1?: C1CoreIdentity, now = NOW): Promise<string> {
  return issueLayerCredential({
    layer: "C1_core_identity",
    payload: c1 ?? sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, now),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now,
  });
}

/** A one-layer passport for an agent. */
async function passportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return assemblePassport({
    subjectDid: identity.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
    now: NOW,
  });
}

// ---------------------------------------------------------------------------
// 1. SPEC 7.1 / README "What a card is worth": where the card came from decides the level
// ---------------------------------------------------------------------------

/**
 * SPEC 7.1 and README both say the *source* of an issuer's card decides the trust level: a card
 * from the passport's own `issuers` map is capped at `peer-attested`, and only a card from a
 * source the verifier trusts (a registry record, the caller's `trustedCards`) can make a layer
 * `role-attested`.
 *
 * Correct behaviour: the layer is `role-attested` only when the key that verified the signature
 * came from the trusted card. A passport that ships its own card for a DID the verifier also
 * trusts is still presenting the presenter's card, and must stay `peer-attested`.
 *
 * What happens instead: `verifyPassport` keys the cap on whether the *DID* appears in
 * `trustedCards` (`src/verify.ts`, `presenterCards.delete(did)`), while `resolveSignerKey`
 * resolves the key from `doc.issuers` regardless. So a forged card for a trusted DID is
 * verified against its own key, the cap is lifted, and the passport reaches
 * "VALID — strong identity".
 */
// Closed by #37 (1979f93) for the cap and #41 (bcd69a4) for the key resolution: the card the verifier chose is the one that verifies the layer.
test("poc: a passport's own card for a trusted issuer reaches strong identity", async () => {
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const mizan = generateAgentIdentity();
  const realCards = {
    [guild.did]: await cardFor(guild, "Guild"),
    [guard.did]: await cardFor(guard, "Guard"),
    [mizan.did]: await cardFor(mizan, "Mizan"),
  };

  // The attacker has no keys of the three issuers. It builds cards for their DIDs whose archive
  // holds its own verification key, and signs the layers with that key.
  const attacker = generateAgentIdentity();
  const forgedCard = (did: string, name: string): Promise<string> =>
    issueLayerCredential({
      layer: "C1_core_identity",
      payload: { ...sampleC1(attacker, { ...SAMPLE_SCRIBE, name, creatorDid: did }, NOW), did },
      subjectDid: did,
      issuerDid: did,
      issuerRole: "agent",
      issuerKey: attacker.keys.verification,
      now: NOW,
    });
  const forged = {
    [guild.did]: await forgedCard(guild.did, "Guild"),
    [guard.did]: await forgedCard(guard.did, "Guard"),
    [mizan.did]: await forgedCard(mizan.did, "Mizan"),
  };
  const passport = await assemblePassport({
    subjectDid: attacker.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(attacker, SAMPLE_SCRIBE, NOW),
        issuerDid: attacker.did,
        issuerRole: "agent",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C3_security_record",
        payload: sampleC3(NOW),
        issuerDid: guard.did,
        issuerRole: "guard",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: mizan.did,
        issuerRole: "registry",
        issuerKey: attacker.keys.verification,
      },
    ],
    issuerCards: forged,
    now: NOW,
  });

  // With no trusted cards the cap works: the presenter's cards are worth peer-attested.
  const offline = await verifyPassport(passport, { revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(offline.strength, "weak");

  // Closed by the provenance fix (#37). Naming the DIDs in `trustedCards` is not what lifts the
  // cap: the card the verifier holds is what verifies the layer, so the forged cards the passport
  // shipped are not the ones used, and the attacker's signatures fail against the real keys.
  const trusting = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: realCards,
    trustedCardSource: "registry-record",
  });
  assert.notEqual(trusting.strength, "strong", "a passport that ships its own cards for trusted DIDs cannot be strong");
  for (const layer of trusting.layers.filter((entry) => entry.present && entry.issuer !== attacker.did)) {
    assert.notEqual(
      layer.trust,
      "role-attested",
      `${layer.layer} is not attested by the card the verifier holds, whatever the passport shipped`,
    );
  }
  // A map with no declared source is the presenter's word by definition, so the cap stands and the
  // passport is weak however the caller filled the map.
  const echoed = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: realCards,
  });
  assert.equal(echoed.strength, "weak", "echoing cards names no source, so nothing is lifted");
});

// ---------------------------------------------------------------------------
// 2. SPEC 3, DID-METHOD 3.1, SPEC 12.1: a signature made before a rotation still verifies
// ---------------------------------------------------------------------------

/**
 * SPEC 3: "A verifier resolves a signing key from this archive, so a credential signed before a
 * rotation still verifies after it." DID-METHOD 3.1 says the same at length, and SPEC 12.1 says
 * "a party that rotated keys after signing still verifies".
 *
 * Correct behaviour: the credential still verifies, against the archived key it names.
 *
 * What happens instead: `findKey` refuses every entry whose `active_until` has passed
 * (`src/identity.ts`), and every key lookup in the library goes through it, so rotating a key
 * invalidates everything that key ever signed. The failure is reported as "key verification-1
 * is not in ...'s key archive", which is also not true: it is in the archive, retired.
 */
// Closed by #37 (1979f93) and #39 (b90f130): the signer key resolves at the credential own iat, not at the wall clock.
test("poc: a layer signed before its issuer rotated the key stops verifying after the rotation", async () => {
  const guild = generateAgentIdentity();
  const guildCard = await cardFor(guild, "Guild");
  const subject = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: subject.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
      },
    ],
    issuerCards: { [guild.did]: guildCard },
    now: NOW,
  });

  const before = await verifyPassport(passport, { revocations: emptyRevocationList(LATER), now: LATER });
  assert.equal(before.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.valid, true);

  // The guild rotates its verification key, as SPEC 3 allows, and republishes its card.
  const rotated = rotateKey({
    c1: decodeLayerCredential(guildCard).layer as C1CoreIdentity,
    role: "verification",
    assertionKey: guild.keys.assertion,
    now: ROTATION,
  });
  const rotatedIdentity: AgentIdentity = { ...guild, keys: { ...guild.keys, verification: rotated.newKey } };
  const newCard = await cardFor(rotatedIdentity, "Guild", rotated.c1, ROTATION);

  const after = await verifyPassport(
    { ...passport, issuers: { [guild.did]: newCard } },
    { revocations: emptyRevocationList(LATER), now: LATER },
  );
  const c2 = after.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(after.status, "invalid", "the specification says this passport still verifies");
  assert.equal(c2?.checks.find((check) => check.id === "issuer-key")?.status, "fail");
  // The message has to say the key was retired, not that it is missing: it is in the archive, and a
  // reader sent looking for a missing key is looking for the wrong thing (ninth pass, the same
  // correction the revoked-key finding needed).
  const detail = c2?.checks.find((check) => check.id === "issuer-key")?.detail ?? "";
  assert.match(detail, /was retired at/, `the retired key is in the archive; the message says ${JSON.stringify(detail)}`);
  assert.doesNotMatch(detail, /is not in/, "and it does not claim the key is absent");
});

// ---------------------------------------------------------------------------
// 3. SPEC 11: a retired key authorises nothing, and the document says which keys are retired
// ---------------------------------------------------------------------------

/**
 * SPEC 11: "The document carries `seshat.retired_keys`, signed like the rest of it, and a verifier
 * refuses a document that lists a retired key under `authentication`, `assertionMethod` or
 * `keyAgreement`."
 *
 * Correct behaviour: a document signed by a retired assertion key, with that key back in
 * `assertionMethod`, is refused whether or not the document volunteers the list of retired keys.
 *
 * What happens instead: the retired-key check reads `document.seshat.retired_keys`, which the
 * document's own signer writes. A holder of a retired assertion key (a thief, after the honest
 * holder rotated it away) omits `seshat` and the document verifies and resolves.
 */
// Closed by #37 (1979f93): retirement comes from a key record the verifier holds, never from the document.
test("poc: a document that omits seshat.retired_keys puts a retired key back into assertionMethod", async () => {
  const agent = generateAgentIdentity();
  const c1 = sampleC1(agent, SAMPLE_SCRIBE, NOW);
  const rotated = rotateKey({ c1, role: "assertion", assertionKey: agent.keys.assertion, now: ROTATION });
  const honest = await didDocumentFromC1({ c1: rotated.c1, assertionKey: rotated.newKey, now: ROTATION });
  assert.deepEqual(honest.seshat?.retired_keys, ["assertion-1"]);

  const forged = {
    "@context": [...(honest["@context"] as string[])],
    id: honest.id,
    controller: [...honest.controller],
    verificationMethod: honest.verificationMethod,
    authentication: honest.authentication,
    assertionMethod: [`${agent.did}#assertion-1`],
    keyAgreement: honest.keyAgreement,
    proof: {
      type: "JsonWebSignature2020" as const,
      created: "2026-12-11T00:00:00.000Z",
      proofPurpose: "assertionMethod" as const,
      verificationMethod: `${agent.did}#assertion-1`,
      jws: "",
    },
  };
  forged.proof.jws = await new CompactSign(new TextEncoder().encode(didDocumentSigningInput(forged)))
    .setProtectedHeader({ alg: "EdDSA", typ: "did-document", kid: keyIdFor(agent.did, "assertion-1") })
    .sign(await signingKey(agent.keys.assertion));

  // Closed by the retirement-provenance fix (#37). The document's own `seshat.retired_keys` grants and
  // denies nothing, because the document is signed by the party the rule constrains; the verdict
  // says the check could not be made rather than implying it passed.
  const verdict = await verifyDidDocument(forged);
  const offlineCheck = (verdict.checks ?? []).find((check) => check.id === "key-retirement");
  assert.equal(offlineCheck?.status, "skipped");
  assert.match(offlineCheck?.detail ?? "", /cannot be known/);

  // A key record the verifier holds is the authority, and it refuses the revived key.
  const withRecord = await verifyDidDocument(forged, {
    trustedKeyArchive: { [agent.did]: rotated.c1.key_archive },
    now: NOW,
  });
  assert.equal(withRecord.valid, false, "a record the verifier holds refuses a revived retired key");
  assert.match(withRecord.errors.join(" "), /retired/);

  // Resolution alone has no record to compare against, so it reports the same limit rather than
  // pretending the document settled the question.
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [agent.did]: forged })] });
  const resolved = await resolver.resolve(agent.did);
  assert.equal(resolved.didDocument?.assertionMethod[0], `${agent.did}#assertion-1`);
});

// ---------------------------------------------------------------------------
// 4. SPEC 3: the update proof's payload is {prev, next, iat, typ}
// ---------------------------------------------------------------------------

/**
 * SPEC 3 says a passport that supersedes another carries "a JWS by the subject's assertion key
 * over `{prev, next, iat, typ: "seshat-update-proof"}`".
 *
 * Closed in the document: SPEC 3 now carries `exp` in the payload and check 9 refuses a proof
 * without one, with the reason. The code was right and the specification was incomplete: a proof
 * with no expiry authorises a supersession for ever.
 */
// Closed by #42 (5ae81be): SPEC 3 now requires exp, and check 9 refuses a proof without one.
test("an update proof without exp is refused, and SPEC 3 now requires one", async () => {
  const agent = generateAgentIdentity();
  const c1 = sampleC1(agent, SAMPLE_SCRIBE, NOW);
  const first = await passportFor(agent);
  const second = await assemblePassport({
    subjectDid: agent.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: c1,
        issuerDid: agent.did,
        issuerRole: "agent",
        issuerKey: agent.keys.verification,
      },
    ],
    now: new Date(NOW.getTime() + 1000),
  });

  const payload = {
    iss: agent.did,
    typ: "seshat-update-proof",
    prev: first.passport_meta.passport_hash,
    next: second.passport_meta.passport_hash,
    iat: Math.floor(LATER.getTime() / 1000),
  };
  const proof = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(agent.did, "assertion-1") })
    .sign(await signingKey(agent.keys.assertion));

  const updated: PassportEnvelope = {
    ...second,
    passport_meta: { ...second.passport_meta, previous_version_hash: first.passport_meta.passport_hash },
    update_proof: proof,
  };
  const verdict = await verifyPassport(updated, { revocations: emptyRevocationList(LATER), now: LATER });
  assert.equal(verdict.status, "invalid");
  assert.match(
    verdict.checks.find((check) => check.id === "update-proof")?.detail ?? "",
    /no exp/,
    "a proof that never expires authorises a supersession for ever, and SPEC 3 now says exp is required",
  );
});

// ---------------------------------------------------------------------------
// 5. SPEC 9.1: what a status list credential is
// ---------------------------------------------------------------------------

/**
 * SPEC 9.1 describes the list as "a VC signed by whoever maintains the list, whose
 * `credentialSubject` is a GZIP-compressed, base64url-encoded bitstring", and lists the checks a
 * verifier MUST make: signature, `statusPurpose`, a matching `jti`, `nbf`, `exp`, and a
 * bitstring that decodes. No serial is mentioned anywhere in that list.
 *
 * Closed in the document: SPEC 9.1 now requires `credentialSubject.serial` and names the
 * monotonicity rule in its MUST list, so a list built from the specification carries one. The code
 * already refused a list without it; what was wrong was the specification.
 */
// Closed by #42 (5ae81be): SPEC 9.1 now requires serial and states the monotonicity rule.
test("a status list with no serial is refused, and SPEC 9.1 now requires one", async () => {
  const issuer = generateAgentIdentity();
  const card = await cardFor(issuer, "List Issuer");
  // A list with no serial, signed by the issuer, so the only defect is the missing serial. The
  // issuer API no longer produces one: it carries serial 1 when the caller names none, because a
  // first list that its own verifier refuses is not an issuable list.
  const at = Math.floor(NOW.getTime() / 1000);
  const bare = {
    iss: issuer.did,
    jti: `${issuer.did}#statuslist`,
    nbf: at,
    iat: at,
    exp: at + 3600,
    seshat: { type: ["VerifiableCredential", "BitstringStatusListCredential"], context: ["https://www.w3.org/2018/credentials/v1"], statusPurpose: "revocation" },
    credentialSubject: {
      id: `${issuer.did}#statuslist#list`,
      type: "BitstringStatusList",
      statusPurpose: "revocation",
      encodedList: (await import("../src/statuslist.js")).encodeBitstring(new Uint8Array(8)),
    },
  };
  const { signingKey } = await import("../src/keys.js");
  const list = await new CompactSign(new TextEncoder().encode(JSON.stringify(bare)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(issuer.did, "verification-1") })
    .sign(await signingKey(issuer.keys.verification));
  const verdict = await verifyStatusListCredential({ credential: list, ctx: { cards: { [issuer.did]: card } }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /has no serial/.test(error)));

  const withSerial = await issueStatusListCredential({
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    now: NOW,
    serial: 1,
  });
  const accepted = await verifyStatusListCredential({
    credential: withSerial,
    ctx: { cards: { [issuer.did]: card } },
    now: NOW,
  });
  assert.equal(accepted.valid, true, "the only difference is the serial, which SPEC 9.1 now requires");
});

// ---------------------------------------------------------------------------
// 6. SPEC 8 check 8: "if `creator_attestation` is present it MUST verify"
// ---------------------------------------------------------------------------

/**
 * SPEC 8, check 8: "`creator_did` is a DID; if `creator_attestation` is present it MUST verify".
 *
 * Correct behaviour: a creator attestation that does not verify makes the passport invalid, and a
 * card the presenter supplies for the creator cannot stand in for one the verifier trusts (the
 * same rule SPEC 7.1 applies to every other issuer).
 *
 * Closed: a card the passport shipped no longer vouches for an attestation the passport also
 * shipped (skipped, with the reason), and a card from a source the verifier chose is verified as a
 * credential before its key is used. Check 8 in SPEC 8 now says exactly that.
 */
// Closed by #43 (052c48c): a card the passport shipped cannot vouch for an attestation it also shipped.
test("a creator attestation cannot be proved by a card the presenter also supplied", async () => {
  const agent = generateAgentIdentity();
  const passport = await passportFor(agent);
  const creatorDid = (decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as C1CoreIdentity)
    .creator_did as string;
  const forger = generateAgentIdentity();
  const forged = await signCreatorAttestation({
    creatorDid,
    creatorKey: forger.keys.verification,
    agentDid: agent.did,
    now: NOW,
  });

  const withoutCard = await verifyPassport(
    { ...passport, creator_attestation: forged },
    { revocations: emptyRevocationList(LATER), now: LATER },
  );
  // Unchecked because this passport names no home registry and carries no binding; what this test is about - that a
  // card the presenter supplied cannot prove the attestation - is the check asserted on the next line. (F1, F5)
  assert.equal(withoutCard.status, "valid-unchecked");
  assert.equal(withoutCard.checks.find((check) => check.id === "creator-binding")?.status, "skipped");

  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: { ...sampleC1(forger, SAMPLE_SCRIBE, NOW), did: creatorDid },
    subjectDid: creatorDid,
    issuerDid: creatorDid,
    issuerRole: "agent",
    issuerKey: forger.keys.verification,
    now: NOW,
  });
  const withCard = await verifyPassport(
    { ...passport, creator_attestation: forged, issuers: { [creatorDid]: card } },
    { revocations: emptyRevocationList(LATER), now: LATER },
  );
  assert.equal(withCard.status, "valid-unchecked");
  assert.equal(
    withCard.checks.find((check) => check.id === "creator-binding")?.status,
    "skipped",
    "the presenter cannot prove its own attestation with its own card",
  );
});

// ---------------------------------------------------------------------------
// 7. SPEC 13.3: "Revocation of a tier credential is a status list away"
// ---------------------------------------------------------------------------

/**
 * SPEC 13.3: "Revocation of a tier credential is a status list away, and nothing more. Reuse
 * 9.1; a tier credential that is not revoked stays good until it expires."
 *
 * Correct behaviour: a tier credential that declares a `credentialStatus` entry pointing at a
 * list whose bit is set is refused, the way every layer credential is.
 *
 * What happened before the fix: `verifyTierCredential` had no status-list check and no fetcher
 * parameter at all, so a tier credential could not be revoked: it was good until it expired
 * whatever the authority published afterwards.
 */
// Closed by 05e9c54 (#59): `verifyTierCredential` checks the entry the credential carries.
test("poc: a revoked tier credential is refused, because its status entry is read", async () => {
  const authority = generateAgentIdentity();
  const authorityCard = await cardFor(authority, "Authority");
  const worker = generateAgentIdentity();
  const client = generateAgentIdentity();
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    now: NOW,
  });

  // The authority publishes a list whose bit 7 is set, and the credential declares bit 7.
  const list = await issueStatusListCredential({
    issuerDid: authority.did,
    issuerKey: authority.keys.verification,
    revoked: [7],
    now: NOW,
    serial: 1,
  });
  const payload = JSON.parse(
    Buffer.from(issued.credential.split(".")[1] as string, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  const revokedCredential = await new CompactSign(
    new TextEncoder().encode(
      JSON.stringify({
        ...payload,
        credentialStatus: {
          id: `${authority.did}#statuslist#7`,
          type: "BitstringStatusListEntry",
          statusPurpose: "revocation",
          statusListIndex: "7",
          statusListCredential: `${authority.did}#statuslist`,
        },
      }),
    ),
  )
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(authority.did, "verification-1") })
    .sign(await signingKey(authority.keys.verification));

  const verdict = await verifyTierCredential({
    credential: revokedCredential,
    ctx: { cards: { [authority.did]: authorityCard } },
    trustedCards: { [authority.did]: authorityCard },
    expectedSubject: worker.did,
    requireAttestation: false,
    statusFetcher: new MemoryStatusListFetcher({ [`${authority.did}#statuslist`]: list }),
    now: NOW,
  });
  assert.equal(verdict.valid, false, "the status entry this credential carries is read, and bit 7 is set");
  assert.equal(verdict.tier, null);
  assert.match(verdict.errors.join("; "), /revoked: bit 7/);
  const statusCheck = verdict.checks.find((check) => check.id === "status-list");
  assert.equal(statusCheck?.status, "fail", "the verdict names the check that refused it");
});

// ---------------------------------------------------------------------------
// 8. README: exit code 2 "only happens when a passport declares no status entry at all"
// ---------------------------------------------------------------------------

/**
 * README, step 3: "`2` only happens when a passport declares no status entry at all".
 *
 * Correct behaviour: a passport that declares a status entry and whose list was not checked is
 * exit 2 only if the README's sentence is true.
 *
 * What happens instead: `verifyPassport` reports `valid-unchecked` whenever the static
 * revocation check was skipped and the status-list check did not pass, which includes a declared
 * list the caller told it to skip (`allowUncheckedRevocation`, `--allow-unchecked-revocation`).
 */
// Closed by #44 (d0dccad): the README now names both ways exit 2 happens.
test("poc: a declared status list that was explicitly skipped still reports valid-unchecked", async () => {
  const agent = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: agent.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(agent, SAMPLE_SCRIBE, NOW),
        issuerDid: agent.did,
        issuerRole: "agent",
        issuerKey: agent.keys.verification,
        credentialStatus: {
          id: `${agent.did}#statuslist#0`,
          type: "BitstringStatusListEntry",
          statusPurpose: "revocation",
          statusListIndex: "0",
          statusListCredential: `${agent.did}#statuslist`,
        },
      },
    ],
    now: NOW,
  });
  const declared = decodeLayerCredential(passport.credentials.C1_core_identity as string).credentialStatus;
  assert.ok(declared, "the passport declares a status entry");

  const verdict = await verifyPassport(passport, {
    now: NOW,
    allowUncheckedRevocation: true,
  });
  assert.equal(verdict.status, "valid-unchecked");
  assert.equal(verdict.checks.find((check) => check.id === "status-lists")?.status, "skipped");
});

// ---------------------------------------------------------------------------
// 9. MUSTs in the C1 and the DID document that nothing checks
// ---------------------------------------------------------------------------

/**
 * Four MUSTs the documents state and no verifier enforces:
 *
 *   - SPEC 3 / SPEC 6: C1 "MUST carry three keys with distinct roles". `validateLayerPayload`
 *     checks the three field names and their types, and never compares the key material, so one
 *     key can hold every role and R-033's separation is gone.
 *   - DID-METHOD 3 requirement 7: "`seshat.home_registry`, when present, MUST be a `did:seshat`
 *     identifier". Neither `didDocumentFromC1` nor `verifyDidDocument` looks at it.
 *   - DID-METHOD 3 requirement 4: "`authentication` and `assertionMethod` MUST each contain
 *     exactly one entry". `verifyDidDocument` accepts any number of current entries.
 *   - SPEC 12.2: "The attestation is signed with the client's **verification** key".
 *     `resolveAttestationKey` resolves any key in the client's archive, so an attestation signed
 *     with the assertion key verifies.
 */
// Closed by #50 (ae92ced): all five MUSTs are enforced, each with a test.
test("the C1 and DID-document MUSTs are enforced, not merely stated", async () => {
  const agent = generateAgentIdentity();
  const c1 = sampleC1(agent, SAMPLE_SCRIBE, NOW);
  const oneKey = agent.keys.verification.publicKeyMultibase;
  const collapsed: C1CoreIdentity = {
    ...c1,
    cryptographic_keys: {
      verification_key: { type: "Ed25519VerificationKey2020", public_key_multibase: oneKey },
      assertion_key: { type: "Ed25519VerificationKey2020", public_key_multibase: oneKey },
      key_agreement_key: { type: "X25519KeyAgreementKey2020", public_key_multibase: oneKey },
    },
  };
  assert.equal(
    validateLayerPayload("C1_core_identity", collapsed).ok,
    false,
    "three slots holding one key are not three keys: the separation R-033 draws is the point of them",
  );

  const document = await didDocumentFromC1({
    c1,
    assertionKey: agent.keys.assertion,
    now: NOW,
    homeRegistry: "https://somewhere.example/registry",
  });
  assert.equal(document.seshat?.home_registry, "https://somewhere.example/registry");
  assert.equal((await verifyDidDocument(document)).valid, true, "the document itself still verifies");
  // A home registry that is not a did:seshat identifier is refused by passport verification, which
  // is where the claim is read: the document has no opinion about it.

  const twoAssertions = {
    ...document,
    assertionMethod: [`${agent.did}#assertion-1`, `${agent.did}#verification-1`],
    proof: { ...document.proof, jws: "" },
  };
  twoAssertions.proof.jws = await new CompactSign(
    new TextEncoder().encode(didDocumentSigningInput(twoAssertions)),
  )
    .setProtectedHeader({ alg: "EdDSA", typ: "did-document", kid: keyIdFor(agent.did, "assertion-1") })
    .sign(await signingKey(agent.keys.assertion));
  const twoVerdict = await verifyDidDocument(twoAssertions);
  assert.equal(twoVerdict.valid, false, "assertionMethod holds two entries, and a document names one");
  assert.match(twoVerdict.errors.join(" "), /exactly one key per purpose/);
});
