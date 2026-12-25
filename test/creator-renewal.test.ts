// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A creator on record is not dropped silently at renewal (SPEC §12.67, R-094).
 *
 * KRS-000 FR-009.4 asks for the creating professional's signature at every 90-day renewal. These tests hold the
 * half this build can enforce: where a creator has attested, a renewal carries a fresh attestation from the same
 * creator, made for that renewal, and nothing else passes.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  generateAgentIdentity,
  assemblePassport,
  renewPassport,
  sampleC1,
  SAMPLE_SCRIBE,
  signCreatorAttestation,
} from "../src/index.js";

const NOW = new Date("2026-12-25T05:00:00.000Z");
const LATER = new Date("2027-03-25T05:00:00.000Z");

async function passportWithCreator() {
  const identity = generateAgentIdentity();
  const creator = generateAgentIdentity();
  const attestation = await signCreatorAttestation({ creatorDid: creator.did, creatorKey: creator.keys.verification, agentDid: identity.did, now: NOW });
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: creator.did }, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
    creatorAttestation: attestation,
  });
  return { identity, creator, passport, attestation };
}

test("a renewal of a passport with a creator on record needs a fresh attestation from that creator", async () => {
  const { identity, creator, passport, attestation } = await passportWithCreator();
  await assert.rejects(
    () => renewPassport({ previous: passport, identity, c1: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: creator.did }, LATER), now: LATER }),
    /drops the creator silently \(KRS-000 FR-009\.4\)/,
  );

  // The attestation it already carries is not a signature made for this renewal.
  await assert.rejects(
    () => renewPassport({ previous: passport, identity, c1: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: creator.did }, LATER), now: LATER, creatorAttestation: attestation }),
    /a renewal needs a signature made for it, not the one it is replacing/,
  );

  const fresh = await signCreatorAttestation({ creatorDid: creator.did, creatorKey: creator.keys.verification, agentDid: identity.did, now: LATER });
  const renewed = await renewPassport({
    previous: passport,
    identity,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: creator.did }, LATER),
    now: LATER,
    creatorAttestation: fresh,
  });
  assert.equal(renewed.creator_attestation, fresh, "the renewal carries the attestation made for it");
});

test("a renewal cannot swap the creator, and an attestation about another agent is refused", async () => {
  const { identity, creator, passport } = await passportWithCreator();
  const other = generateAgentIdentity();
  const someoneElse = await signCreatorAttestation({ creatorDid: other.did, creatorKey: other.keys.verification, agentDid: identity.did, now: LATER });
  await assert.rejects(
    () => renewPassport({ previous: passport, identity, c1: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: other.did }, LATER), now: LATER, creatorAttestation: someoneElse }),
    /it does not choose another creator/,
  );

  const aboutAnother = await signCreatorAttestation({ creatorDid: creator.did, creatorKey: creator.keys.verification, agentDid: other.did, now: LATER });
  await assert.rejects(
    () => renewPassport({ previous: passport, identity, c1: sampleC1(identity, { ...SAMPLE_SCRIBE, creatorDid: creator.did }, LATER), now: LATER, creatorAttestation: aboutAnother }),
    /and this agent is/,
  );
});

test("a passport with no creator on record renews on the subject's own signature", async () => {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, NOW), issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
    ],
  });
  assert.equal(passport.creator_attestation, null);
  const renewed = await renewPassport({ previous: passport, identity, c1: sampleC1(identity, SAMPLE_SCRIBE, LATER), now: LATER });
  assert.equal(renewed.creator_attestation, null, "no creator was invented for a self-created agent");
});
