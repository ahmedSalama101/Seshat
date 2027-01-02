// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The four frozen decisions, pinned (SPEC §3.2, §7.1, §14.5, §16.1).
 *
 * Three of them were already the behaviour; these tests exist so that a later change cannot quietly
 * make `strong` mean something else, or make a reached registry a judge of its own issuers.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { registryAttesting } from "./fixtures/role-attestation.js";
import {
  assemblePassport,
  generateAgentIdentity,
  issueLayerCredential,
  MANDATED_ROLES,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  SAMPLE_SCRIBE,
  verifyPassport,
  type AgentIdentity,
  type LayerInput,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-19T10:00:00.000Z");

interface Fixture {
  passport: PassportEnvelope;
  cards: Record<string, string>;
  /** The registry's attestations of the three issuers' roles, which is what a role is worth. */
  roleAttestations: Record<string, { attestation: string; registryCard: string }>;
  issuers: AgentIdentity[];
}

/** C2, C3 and C4 signed by three distinct parties, with their cards carried by the passport. */
async function fixture(): Promise<Fixture> {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const cards: Record<string, string> = {};
  for (const [identity, name] of [
    [guild, "Guild"],
    [guard, "GUARD"],
    [registry, "MIZAN"],
  ] as [AgentIdentity, string][]) {
    cards[identity.did] = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
      subjectDid: identity.did,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now: NOW,
    });
  }
  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
    },
  ];
  for (const spec of [
    { layer: "C2_technical_qualifications" as const, payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuer: guild },
    { layer: "C3_security_record" as const, payload: sampleC3(NOW), issuer: guard },
    { layer: "C4_economic_reputation" as const, payload: sampleC4(), issuer: registry },
  ]) {
    layers.push({
      layer: spec.layer,
      payload: spec.payload as LayerInput["payload"],
      issuerDid: spec.issuer.did,
      issuerRole: MANDATED_ROLES[spec.layer][0],
      issuerKey: spec.issuer.keys.verification,
    });
  }
  const passport = await assemblePassport({ subjectDid: subject.did, layers, issuerCards: cards, now: NOW });
  // The registry's attestation of each issuer's role: a card names a key, and only the registry says
  // which role that key holds (SPEC §18.3).
  const { roleAttestations } = await registryAttesting(
    [
      { did: guild.did, role: "guild" },
      { did: guard.did, role: "guard" },
      { did: registry.did, role: "registry" },
    ],
    { now: NOW },
  );
  return { passport, cards, roleAttestations, issuers: [guild, guard, registry] };
}

test("peer-attested strong layers are never strong, even when their issuers are on the accepted list", async () => {
  const fx = await fixture();
  // No trustedCards: every third-party card is the presenter's own copy, so each layer is at best
  // peer-attested. Naming the issuers as attested must not rescue that.
  const verdict = await verifyPassport(fx.passport, {
    now: NOW,
    attestedIssuers: new Set(fx.issuers.map((issuer) => issuer.did)),
  });
  const strong = ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"];
  for (const layer of strong) {
    assert.equal(verdict.layers.find((entry) => entry.layer === layer)?.trust, "peer-attested");
  }
  assert.notEqual(verdict.strength, "strong");
  assert.equal(verdict.strength, "weak");
});

test("role-attested layers without an accepted list are role-attested, not strong", async () => {
  const fx = await fixture();
  const verdict = await verifyPassport(fx.passport, {
    now: NOW,
    trustedCards: fx.cards,
    trustedCardSource: "own-list",
    roleAttestations: fx.roleAttestations,
  });
  assert.equal(verdict.strength, "role-attested");
  assert.equal(verdict.strengthRule, "role-attested-only");
});

test("strong needs both role-attested layers and an accepted list of their issuers", async () => {
  const fx = await fixture();
  const verdict = await verifyPassport(fx.passport, {
    now: NOW,
    trustedCards: fx.cards,
    trustedCardSource: "own-list",
    roleAttestations: fx.roleAttestations,
    attestedIssuers: new Set(fx.issuers.map((issuer) => issuer.did)),
  });
  assert.equal(verdict.strength, "strong", verdict.strengthReasons.join("; "));
  assert.equal(verdict.strengthRule, "attested-issuers");

  // One issuer missing from the list is enough to leave it weak: the default is deny, per issuer.
  const partial = await verifyPassport(fx.passport, {
    now: NOW,
    trustedCards: fx.cards,
    trustedCardSource: "own-list",
    roleAttestations: fx.roleAttestations,
    attestedIssuers: new Set(fx.issuers.slice(0, 2).map((issuer) => issuer.did)),
  });
  assert.equal(partial.strength, "weak");
});
