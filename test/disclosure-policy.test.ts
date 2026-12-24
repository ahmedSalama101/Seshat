// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The disclosure policy (SPEC §13, R-043).
 *
 * The paper asks for three named sets per layer and says one of them is never disclosed. These tests
 * hold the naming, the refusal, and the one property that matters: a private claim cannot leave in a
 * presentation, even when the holder asks for it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  claimsInSet,
  DISCLOSURE_SETS,
  disclosureSetFor,
  generateAgentIdentity,
  issueLayerCredential,
  presentPassport,
  refusePrivateDisclosure,
  sampleC1,
  sampleC4,
  sampleC5,
  SAMPLE_SCRIBE,
  whyPrivate,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");

async function passportFor(identity: AgentIdentity) {
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, NOW), issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: identity.did, issuerRole: "registry", issuerKey: identity.keys.verification },
      { layer: "C5_affiliations", payload: sampleC5(SAMPLE_SCRIBE, NOW), issuerDid: identity.did, issuerRole: "authorised-entity", issuerKey: identity.keys.verification },
    ],
  });
}

test("every claim lands in exactly one of the three sets, and a claim the tables do not name is selective", () => {
  assert.deepEqual([...DISCLOSURE_SETS], ["public", "selective", "private"]);
  assert.equal(disclosureSetFor("C1_core_identity", "did"), "public");
  assert.equal(disclosureSetFor("C4_economic_reputation", "client_commitments"), "private");
  // Not named anywhere: the holder may still disclose it, so it is selective rather than private.
  assert.equal(disclosureSetFor("C4_economic_reputation", "lifetime_statistics"), "selective");
  assert.equal(claimsInSet("C4_economic_reputation", "private").includes("client_commitments"), true);
  assert.equal(claimsInSet("C1_core_identity", "public").includes("did"), true);
});

test("a private claim says why it is private, and the reason names a third party", () => {
  for (const layer of ["C2_technical_qualifications", "C4_economic_reputation", "C5_affiliations", "C7_live_operational"] as const) {
    for (const claim of claimsInSet(layer, "private")) {
      const why = whyPrivate(layer, claim);
      assert.ok(why !== null && why.length > 20, `${layer}.${claim} has a reason`);
      assert.match(why as string, /name|counterpart|client|contract|professional|issuer/i, `${layer}.${claim}: ${why}`);
    }
  }
});

test("asking for a private claim is refused by name, with the reason", () => {
  assert.throws(
    () => refusePrivateDisclosure("C4_economic_reputation", "client_commitments"),
    /C4_economic_reputation\.client_commitments is in the private set and is never disclosed: which clients an agent has committed to is client data/,
  );
  // A public or selective claim is not refused here: the holder may disclose it.
  assert.doesNotThrow(() => refusePrivateDisclosure("C4_economic_reputation", "mizan_reputation_score"));
  assert.doesNotThrow(() => refusePrivateDisclosure("C4_economic_reputation", "lifetime_statistics"));
});

test("a presentation that asks for a private claim is refused, not quietly narrowed", async () => {
  const identity = generateAgentIdentity();
  const passport = await passportFor(identity);
  // The layer has to be an SD-JWT for a presentation to open claims from it at all.
  const sd = await issueLayerCredential({
    layer: "C5_affiliations",
    payload: sampleC5(SAMPLE_SCRIBE, NOW),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "authorised-entity",
    issuerKey: identity.keys.verification,
    selective: ["external_certifications", "peer_endorsements"],
    now: NOW,
  });
  const withSd = { ...passport, credentials: { ...passport.credentials, C5_affiliations: sd } };

  await assert.rejects(
    () =>
      presentPassport({
        passport: withSd,
        disclose: { C5_affiliations: ["external_certifications"] },
        holderKey: identity.keys.verification,
        aud: "did:seshat:verifier",
        nonce: "nonce-for-the-test",
        now: NOW,
      }),
    /C5_affiliations\.external_certifications is in the private set and is never disclosed/,
  );

  // The same presentation with a selective claim is made, which is what shows the refusal was about
  // the set and not about the layer.
  const presented = await presentPassport({
    passport: withSd,
    disclose: { C5_affiliations: ["peer_endorsements"] },
    holderKey: identity.keys.verification,
    aud: "did:seshat:verifier",
    nonce: "nonce-for-the-test",
    now: NOW,
  });
  assert.ok(typeof presented.layers.C5_affiliations === "string");
});
