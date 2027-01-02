// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A role is worth what the registry that holds the DID says it is (SPEC §18.3).
 *
 * The defect these tests hold shut: a layer credential carries `seshat.issuer_role`, and before this
 * rule that string was the whole of the evidence. A DID registered as an ordinary agent could sign C2
 * naming itself a guild, and a verifier holding its card graded the layer `role-attested` and the
 * passport `valid`. The registry's own record of what it accepted the DID as was never published, so
 * there was nothing to check.
 *
 * What closes it is the registry's attestation: a JWS it signs with its own verification key, naming
 * the DID and the kind and role it registered it under. A verifier lifts a layer to `role-attested`
 * only on that; without it the layer is `self-claimed-role`, and the honest objects still pass.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  issueLayerCredential,
  issueRegistryAttestation,
  MANDATED_ROLES,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  verifyPassport,
  verifyRegistryAttestation,
  type AgentIdentity,
  type IssuerRole,
  type LayerInput,
  type PassportEnvelope,
} from "../src/index.js";
import { registryAttesting, registryCardFor } from "./fixtures/role-attestation.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

/** The cards a verifier holds itself: a card is a DID's own C1, and the verifier's list is its source. */
async function cardsFor(...identities: AgentIdentity[]): Promise<Record<string, string>> {
  const cards: Record<string, string> = {};
  for (const identity of identities) cards[identity.did] = await registryCardFor(identity, NOW);
  return cards;
}

/** C1 signed by the subject, plus C2 signed by `guild` in `role`. */
async function passportWith(
  subject: AgentIdentity,
  guild: AgentIdentity,
  role: IssuerRole,
): Promise<PassportEnvelope> {
  const layers: LayerInput[] = [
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
      issuerRole: role,
      issuerKey: guild.keys.verification,
    },
  ];
  return await assemblePassport({ subjectDid: subject.did, layers, now: NOW });
}

/** C1 signed by the subject, plus C2, C3 and C4 signed by three distinct parties. */
async function strongPassport(
  subject: AgentIdentity,
  guild: AgentIdentity,
  guard: AgentIdentity,
  ledger: AgentIdentity,
): Promise<PassportEnvelope> {
  const layers: LayerInput[] = [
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
      issuerRole: MANDATED_ROLES.C2_technical_qualifications[0],
      issuerKey: guild.keys.verification,
    },
    {
      layer: "C3_security_record",
      payload: sampleC3(NOW),
      issuerDid: guard.did,
      issuerRole: MANDATED_ROLES.C3_security_record[0],
      issuerKey: guard.keys.verification,
    },
    {
      layer: "C4_economic_reputation",
      payload: sampleC4(),
      issuerDid: ledger.did,
      issuerRole: MANDATED_ROLES.C4_economic_reputation[0],
      issuerKey: ledger.keys.verification,
    },
  ];
  return await assemblePassport({ subjectDid: subject.did, layers, now: NOW });
}

test("the registry's attestation is what makes a layer role-attested, and its absence leaves the role a claim", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const passport = await passportWith(subject, guild, "guild");
  const { roleAttestations } = await registryAttesting([{ did: guild.did, role: "guild" }], { now: NOW });

  const cards = await cardsFor(guild);
  const attested = await verifyPassport(passport, {
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "own-list",
    roleAttestations,
  });
  const c2 = attested.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(c2?.trust, "role-attested", "the registry says the guild is a guild, so the layer is role-attested");
  assert.equal(
    c2?.checks.find((check) => check.id === "role-attestation")?.status,
    "pass",
    "the verdict says who attested the role",
  );

  // The same passport with no attestation: the credential still verifies, and the role is the
  // signer's own claim. This is the backwards-compatible half - nothing stops verifying.
  const claim = await verifyPassport(passport, { now: NOW, trustedCards: cards, trustedCardSource: "own-list" });
  const claimC2 = claim.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(claimC2?.valid, true, "the credential itself is unchanged and still valid");
  assert.equal(claimC2?.trust, "self-claimed-role");
  assert.equal(claimC2?.checks.find((check) => check.id === "role-attestation")?.status, "skipped");
  assert.match(
    String(claimC2?.checks.find((check) => check.id === "role-attestation")?.detail),
    /self-claimed-role/,
    "the verdict says why the role is not attestation",
  );
});

test("a DID the registry registered as an agent cannot call itself a guild and keep the role", async () => {
  const subject = generateAgentIdentity();
  const plain = generateAgentIdentity();
  // The registry knows this DID, and knows it as an agent with no role. The credential claims guild.
  const passport = await passportWith(subject, plain, "guild");
  const { roleAttestations } = await registryAttesting([{ did: plain.did, role: null }], { now: NOW });

  const cards = await cardsFor(plain);
  const verdict = await verifyPassport(passport, {
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "own-list",
    roleAttestations,
  });
  const c2 = verdict.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(
    c2?.trust,
    "self-claimed-role",
    "an attestation that names no mandated role must not lift the layer: the signer chose the word, the registry did not",
  );
  assert.equal(c2?.valid, true, "the signature is real, so the credential itself still verifies");

  // And the honest one, registered in the role it claims, still passes: the refusal is about the
  // claim, not about the signature.
  const honest = await verifyPassport(passport, {
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "own-list",
    roleAttestations: (await registryAttesting([{ did: plain.did, role: "guild" }], { now: NOW })).roleAttestations,
  });
  assert.equal(
    honest.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust,
    "role-attested",
  );
});

test("three attested roles make a strong passport, and the same three self-claimed do not", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const ledger = generateAgentIdentity();
  const passport = await strongPassport(subject, guild, guard, ledger);
  const entries = [
    { did: guild.did, role: MANDATED_ROLES.C2_technical_qualifications[0] },
    { did: guard.did, role: MANDATED_ROLES.C3_security_record[0] },
    { did: ledger.did, role: MANDATED_ROLES.C4_economic_reputation[0] },
  ];

  const cards = await cardsFor(guild, guard, ledger);
  const weak = await verifyPassport(passport, { now: NOW, trustedCards: cards, trustedCardSource: "own-list" });
  assert.equal(weak.strength, "weak", "three self-claimed roles are three claims, not three attestations");

  const attested = await verifyPassport(passport, {
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "own-list",
    roleAttestations: (await registryAttesting(entries, { now: NOW })).roleAttestations,
  });
  assert.equal(attested.strength, "role-attested", JSON.stringify(attested.strengthReasons));
  assert.equal(
    attested.layers.filter((layer) => layer.trust === "role-attested").length,
    3,
    "each of the three is attested by the registry in the role its layer requires",
  );
});

test("an attestation about another DID, or signed by another key, is refused", async () => {
  const guild = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const registryCard = await registryCardFor(registry, NOW);

  const aboutGuild = await issueRegistryAttestation({
    registryDid: registry.did,
    registryKey: registry.keys.verification,
    did: guild.did,
    kind: "issuer",
    issuerRole: "guild",
    now: NOW,
  });
  assert.equal((await verifyRegistryAttestation(aboutGuild, { did: guild.did, registryCard })).valid, true);
  assert.equal(
    (await verifyRegistryAttestation(aboutGuild, { did: stranger.did, registryCard })).valid,
    false,
    "an attestation about one DID must not be read as one about another",
  );

  // Signed by a key the registry's card does not name: the signature is real, the signer is not the
  // registry.
  const impostor = generateAgentIdentity();
  const forged = await issueRegistryAttestation({
    registryDid: registry.did,
    registryKey: impostor.keys.verification,
    did: guild.did,
    kind: "issuer",
    issuerRole: "guild",
    now: NOW,
  });
  const forgedVerdict = await verifyRegistryAttestation(forged, { did: guild.did, registryCard });
  assert.equal(forgedVerdict.valid, false);
  assert.match(forgedVerdict.errors.join(" "), /does not verify/);

  // A JWS that is not an attestation at all is refused by its type, not read as one.
  const notAnAttestation = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
    subjectDid: guild.did,
    issuerDid: registry.did,
    issuerRole: "guild",
    issuerKey: registry.keys.verification,
    now: NOW,
  });
  const wrongType = await verifyRegistryAttestation(notAnAttestation, { did: guild.did, registryCard });
  assert.equal(wrongType.valid, false);
  assert.match(wrongType.errors.join(" "), /not a registry attestation/);
});
