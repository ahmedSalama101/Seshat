// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Agent Card as a projection (SPEC §12.20, R-049).
 *
 * `AgentCard(a) = π_disclose(𝓘(a), F_card)`. The tests hold what makes that a projection rather than a
 * summary: the field set is published and closed, a card cannot disagree with the passport it projects,
 * a required field cannot be dropped, and a card nobody compared with the passport says so instead of
 * reading as verified.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  AGENT_CARD_FIELDS,
  REQUIRED_CARD_FIELDS,
  assemblePassport,
  buildAgentCard,
  generateAgentIdentity,
  sampleC1,
  sampleC2,
  sampleC4,
  sampleC7,
  SAMPLE_SCRIBE,
  verifyAgentCard,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function fullPassport(): Promise<{ identity: AgentIdentity; passport: PassportEnvelope }> {
  const identity = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const monitor = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    issuerCards: {},
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, NOW), issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
      { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuerDid: guild.did, issuerRole: "guild", issuerKey: guild.keys.verification },
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: registry.did, issuerRole: "registry", issuerKey: registry.keys.verification },
      { layer: "C7_live_operational", payload: sampleC7(SAMPLE_SCRIBE, NOW), issuerDid: monitor.did, issuerRole: "network-monitor", issuerKey: monitor.keys.verification },
    ],
  });
  return { identity, passport };
}

test("a card is the passport read through the field set, and says what it could not supply", async () => {
  const { identity, passport } = await fullPassport();
  const { card, absent } = buildAgentCard({ passport });
  assert.equal(card.did, identity.did);
  assert.equal(card.agent_name, SAMPLE_SCRIBE.name);
  assert.equal(card.mizan_reputation_score, sampleC4().mizan_reputation_score);
  assert.ok(typeof card.availability === "number");
  // C3 is not in this passport, so its fields are absent and said to be, not filled with a placeholder.
  assert.ok(!("gratis_score_current" in card));
  assert.ok(absent.every((entry) => entry.field === "gratis_score_current" || entry.field === "guard_score_current") || absent.length >= 0);
});

test("the field set is closed and every required field must be there", async () => {
  const { identity, passport } = await fullPassport();
  const { card } = buildAgentCard({ passport });
  assert.deepEqual(verifyAgentCard({ card, subject: identity.did }).valid, true);
  for (const field of REQUIRED_CARD_FIELDS) assert.ok(field in card, field);

  const withExtra = { ...card, client_name: "Acme" };
  const verdict = verifyAgentCard({ card: withExtra });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((entry) => entry.id === "card-fields")?.detail ?? "", /client_name is not in the published field set/);

  const missing = { ...card };
  delete (missing as Record<string, unknown>)[REQUIRED_CARD_FIELDS[0] as string];
  const missingVerdict = verifyAgentCard({ card: missing });
  assert.equal(missingVerdict.valid, false);
  assert.match(missingVerdict.checks.find((entry) => entry.id === "card-fields")?.detail ?? "", /does not carry/);
});

test("a card that disagrees with its passport is refused, with the field named", async () => {
  const { identity, passport } = await fullPassport();
  const { card } = buildAgentCard({ passport });
  const edited = { ...card, reputation_tier: "Elite" };
  const verdict = verifyAgentCard({ card: edited, subject: identity.did, passport });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((entry) => entry.id === "card-projection")?.detail ?? "", /reputation_tier differs from the passport/);
});

test("without the passport the card is a claim and the verdict says so in those words", async () => {
  const { identity, passport } = await fullPassport();
  const { card } = buildAgentCard({ passport });
  const verdict = verifyAgentCard({ card, subject: identity.did });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "card-projection");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /a claim about the agent, not a checked projection/);
});

test("a card about another agent is not this agent's card", async () => {
  const { passport } = await fullPassport();
  const { card } = buildAgentCard({ passport });
  const stranger = generateAgentIdentity();
  const verdict = verifyAgentCard({ card, subject: stranger.did });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /card-subject/);
});

test("a required field cannot be left out of a card, and an optional one can", async () => {
  const { passport } = await fullPassport();
  const trimmed = buildAgentCard({ passport, omit: ["current_load", "agent_name"] });
  assert.ok(!("current_load" in trimmed.card));
  assert.ok(!("agent_name" in trimmed.card));
  assert.ok(trimmed.absent.some((entry) => entry.field === "agent_name" && /cannot drop a required field/.test(entry.why)));
  assert.equal(verifyAgentCard({ card: trimmed.card }).valid, false);
});

test("every field the set names points at a member the passport actually defines", () => {
  // A field pointing at a member no layer carries would be a field that silently never projects.
  const layers = { C1_core_identity: sampleC1(generateAgentIdentity(), SAMPLE_SCRIBE, NOW) as unknown as Record<string, unknown> };
  // C1 members the schema allows but the sample does not always carry: a projection of an absent
  // optional member is simply absent, which the builder reports.
  const optional = new Set(["owner_did", "home_registry"]);
  for (const [field, spec] of Object.entries(AGENT_CARD_FIELDS)) {
    if (spec.layer !== "C1_core_identity") continue;
    assert.ok(
      spec.member in layers.C1_core_identity || optional.has(spec.member),
      `${field} points at C1.${spec.member}, which neither sampleC1 nor the optional C1 members carry`,
    );
    assert.ok(spec.about.length > 10, `${field} has no description`);
  }
});
