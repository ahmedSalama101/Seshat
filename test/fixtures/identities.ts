// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Parties that issue layers, for fixtures that want a passport a real verifier would accept.
 *
 * The papers make C2 a guild's or platform's statement and C3 a guard's, and a fixture that signs them
 * with the agent's own key is exercising a shortcut no real verifier takes: the layer reads
 * `self-asserted`, and the verifier never has to resolve an issuer's card. These helpers give a test a
 * real issuing party - its identity, its own passport, and the card a verifier needs to resolve it -
 * so the fixtures can exercise the path a deployment actually takes.
 */

import {
  assemblePassport,
  cardsFromPassports,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  type AgentIdentity,
  type LayerKey,
  type PassportEnvelope,
} from "../../src/index.js";

/**
 * Every layer the papers give to a party other than the agent (R-034).
 *
 * A test that is about some other rule - a status list, a presentation, a quorum - names these so the
 * verifier accepts the fixture's self-issued layers, and the assertion it was making stays the same.
 * A test that is about issuer trust itself uses `guildParty` and `cardsOf` instead.
 */
export const SELF_ISSUED_LAYERS: LayerKey[] = [
  "C2_technical_qualifications",
  "C3_security_record",
  "C4_economic_reputation",
  "C5_affiliations",
  "C6_scientific_record",
  "C7_live_operational",
];

/** An issuing party: who it is, the passport that names it, and the card a verifier resolves it by. */
export interface IssuingParty {
  identity: AgentIdentity;
  passport: PassportEnvelope;
  /** The card a verifier holds: the party's own C1 credential, as `cardsFromPassports` reads it. */
  card: string;
}

const SAMPLE_PROFILES = {
  guild: { ...SAMPLE_SCRIBE, name: "Sample Guild", domain: "guild" },
  guard: { ...SAMPLE_SCRIBE, name: "Sample Guard", domain: "security" },
  registry: { ...SAMPLE_SCRIBE, name: "Sample Registry", domain: "registry" },
} as const;

async function party(profile: keyof typeof SAMPLE_PROFILES, now: Date): Promise<IssuingParty> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_PROFILES[profile], now),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const cards = cardsFromPassports(passport);
  const card = cards[identity.did];
  if (card === undefined) throw new Error("the issuing party's own passport did not produce a card");
  return { identity, passport, card };
}

/** A guild: the party C2 requires. */
export async function guildParty(now: Date): Promise<IssuingParty> {
  return await party("guild", now);
}

/** A guard: the party C3 requires. */
export async function guardParty(now: Date): Promise<IssuingParty> {
  return await party("guard", now);
}

/** A registry: the party C4 requires. */
export async function registryParty(now: Date): Promise<IssuingParty> {
  return await party("registry", now);
}

/** The cards a verifier holds, from the parties it was given. */
export function cardsOf(...parties: IssuingParty[]): Record<string, string> {
  const cards: Record<string, string> = {};
  for (const party of parties) cards[party.identity.did] = party.card;
  return cards;
}
