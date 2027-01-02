// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * An issuer signs a layer credential on its own machine, and the subject places it (R-023, SPEC §18.2).
 *
 * The party that issues C2..C7 is a third party - a guild, a guard, a registry. Until this path existed the only way
 * it could sign was to hand its private key file to the process assembling the subject's passport. These tests hold
 * the replacement: the credential is signed by the issuer, placed as-is, and the three ways of getting it wrong -
 * signing for yourself and calling it a guild's, placing somebody else's credential, and signing for another
 * subject - are each refused.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  decodeLayerCredential,
  generateAgentIdentity,
  issueLayerCredential,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  verifyPassport,
  type AgentIdentity,
  type LayerPayload,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

/** The issuer's own card, so its signature can be checked offline. */
async function cardFor(issuer: AgentIdentity): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(issuer, { ...SAMPLE_SCRIBE, name: "The Guild" }),
    subjectDid: issuer.did,
    issuerDid: issuer.did,
    issuerRole: "agent",
    issuerKey: issuer.keys.verification,
    now: NOW,
  });
}

function c1For(subject: AgentIdentity): Parameters<typeof assemblePassport>[0]["layers"][number] {
  return {
    layer: "C1_core_identity",
    payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
    issuerDid: subject.did,
    issuerRole: "agent",
    issuerKey: subject.keys.verification,
  };
}

test("a credential the guild signed on its own machine is placed as-is and stays the guild's", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const payload = sampleC2({ ...SAMPLE_SCRIBE, guildDid: guild.did }, NOW, guild.did) as unknown as LayerPayload;
  const credential = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload,
    subjectDid: subject.did,
    issuerDid: guild.did,
    issuerRole: "guild",
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  const passport = await assemblePassport({
    subjectDid: subject.did,
    layers: [c1For(subject), { layer: "C2_technical_qualifications", credential }],
    issuerCards: { [guild.did]: await cardFor(guild) },
    now: NOW,
  });
  const placed = decodeLayerCredential(passport.credentials.C2_technical_qualifications as string);
  assert.equal(placed.iss, guild.did, "the placed credential must stay the guild's");
  assert.equal(placed.sub, subject.did);
  assert.equal(placed.seshat.issuer_role, "guild");
  // A passport with no registry binding verifies as `valid-unchecked` - the binding is the registry's own statement
  // about the key, and there is no registry here. What this asserts is that the guild's C2 is not the reason the
  // verdict stops short.
  const verdict = await verifyPassport(passport);
  assert.equal(verdict.status, "valid-unchecked", `a guild-signed C2 should verify: ${JSON.stringify(verdict.status)}`);
});

test("an agent that signs C2 for itself and calls it a guild's is refused at verification", async () => {
  const subject = generateAgentIdentity();
  const impostor = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2({ ...SAMPLE_SCRIBE, guildDid: subject.did }, NOW, subject.did) as unknown as LayerPayload,
    subjectDid: subject.did,
    issuerDid: subject.did,
    issuerRole: "guild",
    issuerKey: subject.keys.verification,
    now: NOW,
  });
  const passport = await assemblePassport({
    subjectDid: subject.did,
    layers: [c1For(subject), { layer: "C2_technical_qualifications", credential: impostor }],
    now: NOW,
  });
  const verdict = await verifyPassport(passport);
  assert.equal(verdict.valid, false, "a self-issued C2 named as a guild's must not be a valid passport");
});

test("a credential the guild signed for another subject cannot be moved into this one", async () => {
  const subject = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const forStranger = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2({ ...SAMPLE_SCRIBE, guildDid: guild.did }, NOW, guild.did) as unknown as LayerPayload,
    subjectDid: stranger.did,
    issuerDid: guild.did,
    issuerRole: "guild",
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  await assert.rejects(
    () =>
      assemblePassport({
        subjectDid: subject.did,
        layers: [c1For(subject), { layer: "C2_technical_qualifications", credential: forStranger }],
        now: NOW,
      }),
    /is about did:seshat:.*and this passport is about/,
  );
});

test("a credential supplied for one layer cannot be placed as another", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const c2 = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2({ ...SAMPLE_SCRIBE, guildDid: guild.did }, NOW, guild.did) as unknown as LayerPayload,
    subjectDid: subject.did,
    issuerDid: guild.did,
    issuerRole: "guild",
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  await assert.rejects(
    () =>
      assemblePassport({
        subjectDid: subject.did,
        layers: [c1For(subject), { layer: "C3_security_record", credential: c2 }],
        now: NOW,
      }),
    /is a C2_technical_qualifications credential|passport is invalid/,
  );
});
