// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The two findings from the docs-versus-code lens that a signature alone does not produce: a
 * forged card for a DID the caller trusts, and a key retired after it signed something.
 *
 * Each test states the attack, shows what the verifier must say about it, and would pass on the
 * buggy code in the other direction, which is why the assertions name the check and the trust
 * level rather than only the verdict.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { registryAttesting } from "./fixtures/role-attestation.js";
import {
  assemblePassport,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  MANDATED_ROLES,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  verifyPassport,
  type AgentIdentity,
  type LayerInput,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const DAY = 86400 * 1000;

function cardFor(issuer: AgentIdentity, c1: ReturnType<typeof sampleC1>, now: Date): Promise<string> {
  return issueLayerCredential({
    layer: "C1_core_identity",
    payload: c1,
    subjectDid: issuer.did,
    issuerDid: issuer.did,
    issuerRole: "agent",
    issuerKey: issuer.keys.verification,
    now,
  });
}

test("a forged card echoed back through trustedCards does not lift the cap", async () => {
  // The guild is a DID this verifier trusts. An attacker has no key of the guild's, so it signs a
  // C2 itself with its own key, and ships a C1 for the guild's DID that it also signed itself. The
  // layer verifies against that forged card, so the cryptography says nothing is wrong.
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const attacker = generateAgentIdentity();

  // The card names the guild, carries the attacker's keys in its archive, and is signed by the
  // attacker's own key: it proves a key, which is all a card ever proves, and it proves nothing
  // about the guild.
  const forgedCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: { ...sampleC1(attacker, { ...SAMPLE_SCRIBE, name: "Guild" }, NOW), did: guild.did },
    subjectDid: guild.did,
    issuerDid: guild.did,
    issuerRole: "agent",
    issuerKey: attacker.keys.verification,
    now: NOW,
  });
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
      issuerKey: attacker.keys.verification,
    },
  ];
  const passport = await assemblePassport({
    subjectDid: subject.did,
    layers,
    issuerCards: { [guild.did]: forgedCard },
    now: NOW,
  });

  // Echoing the passport's own bytes into trustedCards names no source, so it adds nothing.
  const echoed = await verifyPassport(passport, {
    revocations: emptyRevocationList(),
    now: NOW,
    trustedCards: { [guild.did]: forgedCard },
  });
  const c2 = echoed.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(c2?.present, true);
  assert.equal(
    c2?.trust,
    "peer-attested",
    "a card that came with the passport is the presenter's word, whatever map it also arrived in",
  );
  assert.equal(
    c2?.checks.find((check) => check.id === "issuer-card-source")?.status,
    "skipped",
    "the verdict says why the layer is not role-attested",
  );

  // The same card, from a source the caller names, is a source: the caller is the authority on
  // what it trusts, and this is what the option is for.
  const declared = await verifyPassport(passport, {
    revocations: emptyRevocationList(),
    now: NOW,
    trustedCards: { [guild.did]: forgedCard },
    trustedCardSource: "registry-record",
  });
  const declaredC2 = declared.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  // A card from a source the caller names is a source, and that is all it is: it proves the key, and
  // the role the credential claims stays the signer's own claim until the registry that holds the DID
  // attests it (SPEC §18.3). This assertion read "role-attested" until that rule, which is exactly the
  // hole the forged card walked through.
  assert.equal(declaredC2?.trust, "self-claimed-role");
});

test("a key retired after it signed a layer still verifies that layer", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guildC1 = sampleC1(guild, { ...SAMPLE_SCRIBE, name: "Guild" }, NOW);
  // The guild signs the C2 today...
  const c2 = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
    subjectDid: subject.did,
    issuerDid: guild.did,
    issuerRole: MANDATED_ROLES.C2_technical_qualifications[0],
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  // ...and rotates its verification key tomorrow, which retires the key that signed it.
  const rotated = rotateKey({ c1: guildC1, role: "verification", assertionKey: guild.keys.assertion, now: new Date(NOW.getTime() + DAY) });
  const rotatedCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: rotated.c1,
    subjectDid: guild.did,
    issuerDid: guild.did,
    issuerRole: "agent",
    issuerKey: rotated.newKey,
    now: new Date(NOW.getTime() + DAY),
  });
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
        issuerRole: MANDATED_ROLES.C2_technical_qualifications[0],
        issuerKey: guild.keys.verification,
      },
    ],
    issuerCards: { [guild.did]: rotatedCard },
    now: NOW,
  });
  // A verifier looking at the passport two days later. The key was current when the C2 was signed
  // and is retired now: the credential stands, because a rotation is not a reason to disown what
  // the old key signed.
  const { roleAttestations } = await registryAttesting(
    [{ did: guild.did, role: MANDATED_ROLES.C2_technical_qualifications[0] }],
    { now: NOW },
  );
  const later = await verifyPassport(passport, {
    revocations: emptyRevocationList(),
    now: new Date(NOW.getTime() + 2 * DAY),
    trustedCards: { [guild.did]: rotatedCard },
    trustedCardSource: "registry-record",
    roleAttestations,
  });
  const laterC2 = later.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(
    laterC2?.checks.find((check) => check.id === "issuer-key")?.status,
    "pass",
    `the C2 the retired key signed still resolves: ${JSON.stringify(laterC2?.checks)}`,
  );
  assert.equal(laterC2?.trust, "role-attested");

  // The same credential with an iat after the rotation is refused: the key authorised nothing
  // after it was retired.
  const afterRotation = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
    subjectDid: subject.did,
    issuerDid: guild.did,
    issuerRole: MANDATED_ROLES.C2_technical_qualifications[0],
    issuerKey: guild.keys.verification,
    now: new Date(NOW.getTime() + 2 * DAY),
  });
  const late: PassportEnvelope = { ...passport, credentials: { ...passport.credentials, C2_technical_qualifications: afterRotation } };
  const refused = await verifyPassport(late, {
    revocations: emptyRevocationList(),
    now: new Date(NOW.getTime() + 2 * DAY),
    trustedCards: { [guild.did]: rotatedCard },
    trustedCardSource: "registry-record",
  });
  const refusedC2 = refused.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(
    refusedC2?.checks.find((check) => check.id === "issuer-key")?.status,
    "fail",
    "a key that was already retired when the credential was signed authorises nothing",
  );
});
