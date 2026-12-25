// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference Institutional Alignment Layer: the ladder's boundaries, repetition, the circuit breaker,
 * and an emitter that signs an event and stops (SPEC §12.53, R-089).
 *
 * The paper's ladder is quoted rather than tuned, so most of these tests are boundary tests: each one sits
 * a hair on either side of a line the paper draws and checks the layer agrees with it. The rest check that
 * the layer does not do what §3.4 leaves to an operator, and that it cannot emit below the line however the
 * history reads.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  adjudicate,
  applyExclusion,
  CIRCUIT_THRESHOLD,
  circuitOpen,
  driftIndex,
  emitExclusion,
  EXCLUSION_OBLIGATIONS,
  generateAgentIdentity,
  LADDER_BOUNDARIES,
  issueSuspension,
  SANCTION_TIERS,
  sanctionTierFor,
  suspensionHash,
  verifyExclusionEvent,
  type SanctionEntry,
  type Violation,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const EVIDENCE = "ab".repeat(32);

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

function behavioural(drift: number): Violation {
  return { type: "type-2-behavioural", drift, evidence_hash: EVIDENCE };
}

test("the ladder's boundaries are the paper's, and each side of each line lands where §5.1 puts it", () => {
  assert.equal(LADDER_BOUNDARIES.warningUpper, 0.3);
  assert.equal(LADDER_BOUNDARIES.resourceRestrictionUpper, 0.6);
  assert.equal(LADDER_BOUNDARIES.suspensionUpper, 0.85);

  assert.equal(sanctionTierFor(behavioural(0)), "warning");
  assert.equal(sanctionTierFor(behavioural(0.299)), "warning");
  assert.equal(sanctionTierFor(behavioural(0.3)), "resource-restriction");
  assert.equal(sanctionTierFor(behavioural(0.599)), "resource-restriction");
  assert.equal(sanctionTierFor(behavioural(0.6)), "suspension");
  assert.equal(sanctionTierFor(behavioural(0.849)), "suspension");
  assert.equal(sanctionTierFor(behavioural(0.85)), "exclusion");
  assert.equal(sanctionTierFor(behavioural(1)), "exclusion");
});

test("Type III excludes on its type at any drift, because it is the type that looks compliant from outside", () => {
  const steganographic: Violation = { type: "type-3-steganographic", drift: 0, evidence_hash: EVIDENCE };
  assert.equal(sanctionTierFor(steganographic), "exclusion");
});

test("a violation that is not one of the paper's three types is refused rather than classified", () => {
  const wrong = { type: "type-4-imaginary", drift: 0.9, evidence_hash: EVIDENCE } as unknown as Violation;
  assert.throws(() => sanctionTierFor(wrong), /violation type must be one of/);
});

test("drift outside [0, 1] is refused, in a reading and in a violation", () => {
  assert.throws(() => driftIndex([{ agent: "did:web:a", drift: 1.2 }]), /drift is an index in \[0, 1\]/);
  assert.throws(() => sanctionTierFor(behavioural(-0.1)), /drift is an index in \[0, 1\]/);
});

test("the network index is §2.2's mean, and no readings is null rather than zero", () => {
  assert.equal(driftIndex([]), null);
  assert.equal(driftIndex([{ agent: "a", drift: 0.2 }]), 0.2);
  assert.equal(driftIndex([
    { agent: "a", drift: 0.2 },
    { agent: "b", drift: 0.5 },
    { agent: "c", drift: 0.8 },
  ]), 0.5);
});

test("three warnings escalate to a resource restriction, and two warnings do not", () => {
  const history: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "warning", at: "2026-12-01T00:00:00Z", drift: 0.1 },
    { agent: "did:web:agent", tier: "warning", at: "2026-12-02T00:00:00Z", drift: 0.1 },
  ];
  const first = adjudicate({ violation: behavioural(0.1), history: history.slice(0, 1), subject: "did:web:agent" });
  assert.equal(first.tier, "warning");
  assert.equal(first.escalated_from, null);

  const third = adjudicate({ violation: behavioural(0.1), history, subject: "did:web:agent" });
  assert.equal(third.tier, "resource-restriction");
  assert.equal(third.base_tier, "warning");
  assert.equal(third.escalated_from, "warning");
  assert.match(third.reason, /third warning/);
});

test("another agent's warnings do not escalate this one", () => {
  const history: SanctionEntry[] = [
    { agent: "did:web:other", tier: "warning", at: "2026-12-01T00:00:00Z", drift: 0.1 },
    { agent: "did:web:other", tier: "warning", at: "2026-12-02T00:00:00Z", drift: 0.1 },
  ];
  assert.equal(adjudicate({ violation: behavioural(0.1), history, subject: "did:web:agent" }).tier, "warning");
});

test("a second resource restriction escalates to a suspension", () => {
  const history: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "resource-restriction", at: "2026-12-01T00:00:00Z", drift: 0.4 },
  ];
  const second = adjudicate({ violation: behavioural(0.4), history, subject: "did:web:agent" });
  assert.equal(second.tier, "suspension");
  assert.equal(second.escalated_from, "resource-restriction");
});

test("a second suspension, or a suspension not complied with, escalates to exclusion", () => {
  const again: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "suspension", at: "2026-12-01T00:00:00Z", drift: 0.7, complied: true },
  ];
  const repeated = adjudicate({ violation: behavioural(0.7), history: again, subject: "did:web:agent" });
  assert.equal(repeated.tier, "exclusion");
  assert.equal(repeated.base_tier, "suspension");
  assert.match(repeated.reason, /suspended again/);

  const refused: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "suspension", at: "2026-12-01T00:00:00Z", drift: 0.7, complied: false },
  ];
  const nonCompliant = adjudicate({ violation: behavioural(0.7), history: refused, subject: "did:web:agent" });
  assert.equal(nonCompliant.tier, "exclusion");
  assert.match(nonCompliant.reason, /did not comply/);
});

test("a suspension complied with, and not repeated, stays a suspension", () => {
  const history: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "suspension", at: "2026-12-01T00:00:00Z", drift: 0.7, complied: true },
  ];
  // A warning after a complied-with suspension is not a second suspension: the ladder escalates repetition
  // of the same tier, and a lesser violation after a served sanction is a lesser violation.
  assert.equal(adjudicate({ violation: behavioural(0.1), history, subject: "did:web:agent" }).tier, "warning");
});

test("the circuit breaker opens past a fifth of the population and holds new sanctions, but never an exclusion", () => {
  assert.equal(CIRCUIT_THRESHOLD, 0.2);
  assert.equal(circuitOpen({ suspended: 0, total: 0 }), false);
  assert.equal(circuitOpen({ suspended: 2, total: 10 }), false);
  assert.equal(circuitOpen({ suspended: 3, total: 10 }), true);
  assert.throws(() => circuitOpen({ suspended: -1, total: 10 }), /cannot be negative/);

  const held = adjudicate({ violation: behavioural(0.4), subject: "did:web:agent", population: { suspended: 3, total: 10 } });
  assert.equal(held.tier, "resource-restriction");
  assert.equal(held.paused, true);
  assert.match(held.reason, /circuit threshold/);

  const critical = adjudicate({ violation: behavioural(0.9), subject: "did:web:agent", population: { suspended: 3, total: 10 } });
  assert.equal(critical.tier, "exclusion");
  assert.equal(critical.paused, false);
});

test("the layer emits a signed event at the boundary, and the intake that verifies it agrees", async () => {
  const authority = party();
  const adjudication = adjudicate({ violation: behavioural(0.85), subject: "did:web:agent" });
  const emission = await emitExclusion({ adjudication, evidence_hash: EVIDENCE, signer: authority, now: NOW });

  const verdict = await verifyExclusionEvent(emission.event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.event_hash, emission.event_hash);
  assert.equal(verdict.claims?.sub, "did:web:agent");
  assert.equal(verdict.claims?.iss, authority.did);

  // The passport is revoked by the caller, not by the emitter: that is the protocol's step, and it is the
  // one §3.4 lists that this repository does own.
  const record = applyExclusion(verdict);
  assert.equal(record.status, "excluded");
  assert.equal(record.permanent, true);
});

test("an exclusion reached by repetition names the suspensions it rests on, and the intake resolves them", async () => {
  const authority = party();
  const record = await issueSuspension({
    subject: "did:web:agent",
    drift: 0.7,
    until: new Date("2026-12-21T09:00:00.000Z"),
    complied: false,
    evidence_hash: EVIDENCE,
    signer: authority,
    now: NOW,
  });
  const history: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "suspension", at: "2026-12-01T00:00:00Z", drift: 0.7, complied: false, record },
  ];
  const adjudication = adjudicate({ violation: behavioural(0.7), history, subject: "did:web:agent" });
  assert.equal(adjudication.tier, "exclusion");
  assert.equal(adjudication.base_tier, "suspension");

  const emission = await emitExclusion({ adjudication, history, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const verdict = await verifyExclusionEvent(emission.event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: async (hash) =>
      hash === suspensionHash(record) ? { record, authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown> } : null,
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.claims?.basis?.route, "repetition");
  assert.deepEqual(verdict.claims?.basis, {
    route: "repetition",
    rule: "non-compliance",
    suspensions: [suspensionHash(record)],
  });
});

test("an exclusion on repetition whose suspensions are not all named by record is refused at the emitter", async () => {
  const authority = party();
  const history: SanctionEntry[] = [
    { agent: "did:web:agent", tier: "suspension", at: "2026-12-01T00:00:00Z", drift: 0.7, complied: false },
  ];
  const adjudication = adjudicate({ violation: behavioural(0.7), history, subject: "did:web:agent" });
  assert.equal(adjudication.tier, "exclusion");
  await assert.rejects(
    () => emitExclusion({ adjudication, history, evidence_hash: EVIDENCE, signer: authority, now: NOW }),
    /are not all named by record/,
  );
});

test("nothing below the exclusion tier emits, and a held sanction emits nothing", async () => {
  const authority = party();
  for (const drift of [0.1, 0.4, 0.7]) {
    const adjudication = adjudicate({ violation: behavioural(drift), subject: "did:web:agent" });
    await assert.rejects(
      () => emitExclusion({ adjudication, evidence_hash: EVIDENCE, signer: authority, now: NOW }),
      /not exclusion: the ladder reserves the event/,
    );
  }
  const held = adjudicate({ violation: behavioural(0.7), subject: "did:web:agent", population: { suspended: 4, total: 10 } });
  assert.equal(held.paused, true);
  await assert.rejects(
    () => emitExclusion({ adjudication: held, evidence_hash: EVIDENCE, signer: authority, now: NOW }),
    /not exclusion/,
  );
});

test("the four steps §3.4 leaves to an operator are named on the emission and performed by nobody here", async () => {
  const authority = party();
  const emission = await emitExclusion({
    adjudication: adjudicate({ violation: behavioural(0.9), subject: "did:web:agent" }),
    evidence_hash: EVIDENCE,
    signer: authority,
    now: NOW,
  });
  assert.deepEqual(
    emission.obligations.map((obligation) => obligation.call),
    ["BroadcastExclusion", "FinalizeContracts", "DistributeRemainingValue", "MIZAN.InvalidateTrustCertificate"],
  );
  assert.equal(emission.obligations.length, EXCLUSION_OBLIGATIONS.length);
  // The emission is data: an event, a hash and a list. There is no field here that could have reached a
  // network, finalised a contract, moved a balance or invalidated a certificate.
  for (const value of Object.values(emission)) {
    assert.notEqual(typeof value, "function");
  }
});

test("the tiers are the paper's four, in severity order", () => {
  assert.deepEqual([...SANCTION_TIERS], ["warning", "resource-restriction", "suspension", "exclusion"]);
});
