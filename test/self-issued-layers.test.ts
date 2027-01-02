// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-034: a layer the papers give to somebody other than the agent is not the agent's to sign.
 *
 * The papers assign C2 to a guild or a platform, C3 to a guard, C4 to a registry, C5 to an authorised
 * entity, C6 to a science guild and C7 to a network monitor. A credential the subject signs for one of
 * those layers is the agent's own account of itself in a role it cannot hold, so a verifier refuses it
 * by default and says which layer and which rule. `allowSelfIssuedLayers` is the deployment's way of
 * saying it knows that and accepts it for a named layer.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  emptyRevocationList,
  generateAgentIdentity,
  MANDATED_ROLES,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  sampleC6,
  sampleC7,
  verifyPassport,
  type AgentIdentity,
  type LayerInput,
  type LayerKey,
  type PassportEnvelope,
} from "../src/index.js";
import { SELF_ISSUED_LAYERS, guildParty, cardsOf } from "./fixtures/identities.js";
import { registryAttesting } from "./fixtures/role-attestation.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const PAYLOAD = ((payload: unknown) => payload) as (payload: unknown) => LayerInput["payload"];

/** Every layer a passport can carry, and the payload sample for it. */
const PAYLOADS: Record<LayerKey, (subject: AgentIdentity) => LayerInput["payload"]> = {
  C1_core_identity: (subject) => PAYLOAD(sampleC1(subject, SAMPLE_SCRIBE, NOW)),
  C2_technical_qualifications: (subject) => PAYLOAD(sampleC2(SAMPLE_SCRIBE, NOW, subject.did)),
  C3_security_record: () => PAYLOAD(sampleC3(NOW)),
  C4_economic_reputation: () => PAYLOAD(sampleC4()),
  C5_affiliations: (subject) => PAYLOAD(sampleC5(SAMPLE_SCRIBE, NOW)),
  C6_scientific_record: (subject) => PAYLOAD(sampleC6(SAMPLE_SCRIBE, NOW)),
  C7_live_operational: (subject) => PAYLOAD(sampleC7(SAMPLE_SCRIBE, NOW)),
};

const ALL_LAYERS = Object.keys(PAYLOADS) as LayerKey[];

/** A layer signed by the agent, declaring whatever role the papers assign it. */
function selfSignedLayer(layer: LayerKey, subject: AgentIdentity): LayerInput {
  return {
    layer,
    payload: PAYLOADS[layer](subject),
    issuerDid: subject.did,
    issuerRole: MANDATED_ROLES[layer][0],
    issuerKey: subject.keys.verification,
  };
}

/** A passport whose every layer is signed by the agent. */
async function selfSigned(): Promise<{ passport: PassportEnvelope; subject: AgentIdentity }> {
  const subject = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    layers: ALL_LAYERS.map((layer) => selfSignedLayer(layer, subject)),
  });
  return { passport, subject };
}

test("the default refuses a credential the agent signed for a layer the papers give to somebody else", async () => {
  const { passport } = await selfSigned();
  const result = await verifyPassport(passport, { revocations: emptyRevocationList(NOW), now: NOW });

  assert.equal(result.valid, false, "the default accepts nothing the agent signed for another party's layer");
  for (const layer of SELF_ISSUED_LAYERS) {
    const verdict = result.layers.find((entry) => entry.layer === layer);
    const check = verdict?.checks.find((entry) => entry.id === "issuer-role");
    assert.equal(check?.status, "fail", `${layer} should be refused`);
    assert.match(String(check?.detail), new RegExp(layer), "the refusal names the layer");
    assert.match(String(check?.detail), /R-034/, "the refusal names the rule");
    assert.match(String(check?.detail), /allowSelfIssuedLayers/, "the refusal names the escape");
    assert.equal(verdict?.trust, "self-asserted", "the label is still the honest one");
  }
  // C1 is the agent's own layer, and the refusal does not touch it.
  const c1 = result.layers.find((entry) => entry.layer === "C1_core_identity");
  assert.equal(c1?.checks.find((entry) => entry.id === "issuer-role")?.status, "pass");
});

test("naming one layer in allowSelfIssuedLayers opens that layer and no other", async () => {
  const { passport } = await selfSigned();
  const result = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    allowSelfIssuedLayers: ["C4_economic_reputation"],
  });
  const c4 = result.layers.find((entry) => entry.layer === "C4_economic_reputation");
  const c4Role = c4?.checks.find((entry) => entry.id === "issuer-role");
  assert.equal(c4Role?.status, "pass");
  assert.match(String(c4Role?.detail), /allowSelfIssuedLayers/);
  for (const layer of ["C2_technical_qualifications", "C3_security_record", "C5_affiliations"] as LayerKey[]) {
    const verdict = result.layers.find((entry) => entry.layer === layer);
    assert.equal(verdict?.checks.find((entry) => entry.id === "issuer-role")?.status, "fail", `${layer} stays refused`);
  }
  assert.equal(result.valid, false, "one named layer does not open the passport");
});

test("naming every layer gives the old behaviour back, and the verdict still reads weak", async () => {
  const { passport } = await selfSigned();
  const result = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
  });
  // Unchecked because this passport names no home registry and carries no binding; the layer-trust assertions this
  // test is about are unchanged. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
  assert.equal(result.strength, "weak");
  assert.match(result.headline, /nothing outside the agent vouches for it/);
});

test("a guild's credential is not refused, and needs no escape", async () => {
  const subject = generateAgentIdentity();
  const guild = await guildParty(NOW);
  const layers: LayerInput[] = ALL_LAYERS.filter((layer) => layer !== "C2_technical_qualifications").map((layer) =>
    selfSignedLayer(layer, subject),
  );
  layers.push({
    layer: "C2_technical_qualifications",
    payload: PAYLOADS.C2_technical_qualifications(subject),
    issuerDid: guild.identity.did,
    issuerRole: "guild",
    issuerKey: guild.identity.keys.verification,
  });
  // The C2 payload names whoever issued the benchmark, and the cross-layer check holds that against
  // the signer (R-023): a guild signs it, so the payload names the guild.
  layers[layers.length - 1] = {
    ...layers[layers.length - 1],
    payload: PAYLOAD(sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did)),
  } as LayerInput;
  const built = await assemblePassport({ subjectDid: subject.did, now: NOW, layers });

  // The guild's card names its key; the registry's attestation is what says the key holds the guild
  // role this layer requires (SPEC §18.3).
  const { roleAttestations } = await registryAttesting([{ did: guild.identity.did, role: "guild" }], { now: NOW });
  const result = await verifyPassport(built, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    allowSelfIssuedLayers: ["C3_security_record", "C4_economic_reputation", "C5_affiliations", "C6_scientific_record", "C7_live_operational"],
    trustedCards: cardsOf(guild),
    trustedCardSource: "own-list",
    roleAttestations,
  });
  const c2 = result.layers.find((entry) => entry.layer === "C2_technical_qualifications");
  assert.equal(c2?.checks.find((entry) => entry.id === "issuer-role")?.status, "pass");
  assert.equal(c2?.trust, "role-attested");
  // Unchecked because this passport names no home registry and carries no binding; the layer-trust assertions this
  // test is about are unchanged. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
});
