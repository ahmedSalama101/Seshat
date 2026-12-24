// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The C6 scientific record: aggregates computed from what the institution recorded (SPEC §12.44, R-081).
 *
 * The property that matters is that a published rate follows from the published contributions, and that a
 * reader can tell a novelty the institution measured from one it was handed.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import type { JWK } from "jose";
import {
  aggregate,
  canonicalize,
  DEFAULT_NOVELTY_THRESHOLD,
  generateAgentIdentity,
  issueScienceRecord,
  NOVELTY_THRESHOLD_SOURCE,
  verifyScienceRecord,
  type Contribution,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

function contribution(overrides: Partial<Contribution> = {}): Contribution {
  return {
    contribution_id: "sci-0001",
    type: "hypothesis",
    domain: "oncology",
    outcome: "confirmed",
    reproducibility_score: 0.9,
    discovery_value_at_submission: 0.7,
    novelty: { value: 0.8, provenance: "measured" },
    l3_record: "did:kemet:l3:abc123",
    date: "2026-03-14",
    ...overrides,
  };
}

const THREE: Contribution[] = [
  contribution({ contribution_id: "sci-0001", novelty: { value: 0.8, provenance: "measured" } }),
  contribution({
    contribution_id: "sci-0002",
    type: "hypothesis",
    outcome: "refuted",
    reproducibility_score: 0.5,
    novelty: { value: 0.2, provenance: "supplied" },
  }),
  contribution({ contribution_id: "sci-0003", type: "experiment", outcome: "confirmed", reproducibility_score: 0.7 }),
];

test("the aggregates are computed from the contributions, not accepted", () => {
  const aggregates = aggregate(THREE);
  assert.equal(aggregates.hypotheses_verified, 2, "confirmed outcomes, of any type");
  assert.equal(aggregates.hypotheses_contributed, 2, "hypothesis-type contributions");
  assert.equal(aggregates.reproducibility_avg, 0.7, "(0.9 + 0.5 + 0.7) / 3");
  assert.equal(aggregates.novel_hypothesis_rate, 0.5, "one of two hypotheses reaches the threshold");
  assert.deepEqual(aggregates.novelty_provenance, { measured: 2, supplied: 1 });
});

test("a novelty whose origin is not stated is refused, so a supplied number cannot read as measured", () => {
  const unstated = { ...contribution(), novelty: { value: 0.8 } } as unknown as Contribution;
  assert.throws(() => aggregate([unstated]), /novelty.provenance must be "measured" or "supplied"/);
});

test("the paper's silence on the threshold is published rather than hidden", () => {
  assert.equal(DEFAULT_NOVELTY_THRESHOLD, 0.5);
  assert.match(NOVELTY_THRESHOLD_SOURCE, /KRS-008 §9\.4 states no threshold/);
});

test("a record's aggregates are recomputed by the verifier, and a wrong one is refused", async () => {
  const issuer = party();
  const record = await issueScienceRecord({ subject: "did:seshat:agent", scienceTier: "contributor", contributions: THREE, signer: issuer, now: NOW });
  const verdict = await verifyScienceRecord(record, { publicKeyJwk: publicOf(issuer.privateKeyJwk), now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.claims?.aggregates.novel_hypothesis_rate, 0.5);
  assert.equal(verdict.claims?.novelty_threshold, DEFAULT_NOVELTY_THRESHOLD);

  // The same record, signed by the same key, with a better rate written into it: a verifier that trusted
  // the aggregates would accept this.
  const claims = JSON.parse(Buffer.from(record.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  (claims.aggregates as Record<string, number>).novel_hypothesis_rate = 1;
  const forged = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-science-record+jws", kid: issuer.keyId })
    .sign(issuer.privateKeyJwk);
  const forgedVerdict = await verifyScienceRecord(forged, { publicKeyJwk: publicOf(issuer.privateKeyJwk), now: NOW });
  assert.equal(forgedVerdict.valid, false);
  const check = forgedVerdict.checks.find((entry: { id: string }) => entry.id === "aggregates");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /novel_hypothesis_rate states 1 and the contributions give 0.5/);
});

test("a record from another key, or with a value outside its range, does not verify", async () => {
  const issuer = party();
  const stranger = party();
  const record = await issueScienceRecord({ subject: "did:seshat:agent", scienceTier: "lead", contributions: THREE, signer: issuer, now: NOW });
  const wrongKey = await verifyScienceRecord(record, { publicKeyJwk: publicOf(stranger.privateKeyJwk), now: NOW });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.checks[0]?.id, "signature");

  await assert.rejects(
    () => issueScienceRecord({ subject: "did:seshat:agent", scienceTier: "contributor", contributions: [contribution({ reproducibility_score: 1.4 })], signer: issuer, now: NOW }),
    /reproducibility_score is a fraction in \[0, 1\]/,
  );
  await assert.rejects(
    () => issueScienceRecord({ subject: "did:seshat:agent", scienceTier: "contributor", contributions: [], signer: issuer, now: NOW }),
    /a science record with no contributions has nothing to average/,
  );
  await assert.rejects(
    () => issueScienceRecord({ subject: "did:seshat:agent", scienceTier: "legend" as never, contributions: THREE, signer: issuer, now: NOW }),
    /science_tier must be one of/,
  );
});
