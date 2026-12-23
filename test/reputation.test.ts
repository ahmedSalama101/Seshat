// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The recomputable reputation score (SPEC §12.9).
 *
 * The score is only worth anything if a verifier gets the same number from the same facts, so these
 * tests hold the arithmetic (exact, no floats), the rules that make it non-buyable (self-written and
 * circular inputs count zero), and the decay. Every rule is asserted on the score and on the line the
 * input was ignored with, because a number that drops an input silently is a number nobody can check.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { REPUTATION_FORMULA, reputationScore, type ReputationInput } from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
const SUBJECT = "did:seshat:subject";
const CLIENT = "did:seshat:client";
const OTHER = "did:seshat:other";

function input(overrides: Partial<ReputationInput> = {}): ReputationInput {
  return {
    id: "urn:seshat:attestation:1",
    kind: "attestation",
    subject_did: SUBJECT,
    issuer_did: CLIENT,
    issuer_trust: "peer-attested",
    at: NOW.toISOString(),
    outcome: "completed",
    ...overrides,
  };
}

test("one client-attested completion scores, and the formula is named", () => {
  const score = reputationScore([input()], { subject: SUBJECT, now: NOW });
  assert.equal(score.formula, REPUTATION_FORMULA);
  assert.equal(score.counted, 1);
  assert.equal(score.ignored.length, 0);
  // weight = trust 1 x kind 1.0 x outcome 1.0 x quality 1.0 x decay 1.0 = 1.0, scaled by 1e6.
  assert.equal(score.weight, "1000000");
  // score = 100 * 1 / (1 + 8) = 11.11
  assert.equal(score.score, "11.11");
});

test("the same facts give the same digits, and the score rises with more of them", () => {
  const one = reputationScore([input()], { subject: SUBJECT, now: NOW });
  const again = reputationScore([input()], { subject: SUBJECT, now: NOW });
  assert.deepEqual(one, again);
  const three = reputationScore(
    [input({ id: "a" }), input({ id: "b" }), input({ id: "c" })],
    { subject: SUBJECT, now: NOW },
  );
  assert.ok(Number(three.score) > Number(one.score));
  assert.equal(three.weight, "3000000");
});

test("a subject's own word about itself counts for nothing", () => {
  const score = reputationScore([input({ issuer_did: SUBJECT, issuer_trust: "role-attested" })], {
    subject: SUBJECT,
    now: NOW,
  });
  assert.equal(score.score, "0.00");
  assert.equal(score.counted, 0);
  assert.match(score.ignored[0]?.why ?? "", /own word about itself/);
});

test("a self-asserted issuer is worth nothing even about somebody else", () => {
  const score = reputationScore([input({ issuer_trust: "self-asserted" })], { subject: SUBJECT, now: NOW });
  assert.equal(score.counted, 0);
  assert.match(score.ignored[0]?.why ?? "", /self-asserted is worth nothing/);
});

test("a circular pair counts for nothing on both sides", () => {
  const score = reputationScore(
    [
      input({ id: "a", issuer_did: CLIENT }),
      input({ id: "b", issuer_did: SUBJECT, subject_did: CLIENT }),
    ],
    { subject: SUBJECT, now: NOW },
  );
  assert.equal(score.counted, 0);
  assert.match(score.ignored.map((entry) => entry.why).join("; "), /circular/);
});

test("a role-attested party is worth twice a peer, and a vouch less than an attestation", () => {
  const peer = reputationScore([input()], { subject: SUBJECT, now: NOW });
  const role = reputationScore([input({ issuer_trust: "role-attested" })], { subject: SUBJECT, now: NOW });
  assert.equal(role.weight, "2000000");
  assert.ok(Number(role.score) > Number(peer.score));
  const vouch = reputationScore([input({ kind: "vouch" })], { subject: SUBJECT, now: NOW });
  assert.equal(vouch.weight, "250000");
  assert.ok(Number(vouch.score) < Number(peer.score));
});

test("an old record fades: one half-life halves it, two quarter it", () => {
  const fresh = reputationScore([input()], { subject: SUBJECT, now: NOW });
  const half = reputationScore([input({ at: new Date(NOW.getTime() - 365 * 86_400_000).toISOString() })], {
    subject: SUBJECT,
    now: NOW,
  });
  assert.equal(half.weight, "500000");
  const quarter = reputationScore([input({ at: new Date(NOW.getTime() - 730 * 86_400_000).toISOString() })], {
    subject: SUBJECT,
    now: NOW,
  });
  assert.equal(quarter.weight, "250000");
  assert.ok(Number(quarter.score) < Number(half.score));
  assert.ok(Number(half.score) < Number(fresh.score));
});

test("decay follows 2^-f between whole half-lives, not one power steeper", async () => {
  // The fractional part of a half-life is the part that is easy to get wrong: a record aged half a
  // half-life is worth 2^(-1/2) = 0.7071, not 2^(-1). Before this test the factor started at one half
  // and every fractional age decayed one power too fast, so an old record lost more than the
  // published formula says (found while pinning the action log's score, §12.11).
  const { decayFactor } = await import("../src/reputation.js");
  const half = 365 * 86_400_000;
  const near = (age: number, expected: number) => {
    const actual = Number(decayFactor(Math.round(age * half), half));
    assert.ok(Math.abs(actual - expected) <= 8, `age ${age} half-lives gave ${actual}, expected about ${expected}`);
  };
  near(0, 1_000_000);
  near(0.25, 840_896);
  near(0.5, 707_107);
  near(0.75, 594_604);
  near(1, 500_000);
  near(2, 250_000);
});

test("a partial outcome weighs half, and a failed one is not evidence for anything", () => {
  const partial = reputationScore([input({ outcome: "partial" })], { subject: SUBJECT, now: NOW });
  assert.equal(partial.weight, "500000");
  const failed = reputationScore([input({ outcome: "failed" })], { subject: SUBJECT, now: NOW });
  assert.equal(failed.counted, 0);
  assert.match(failed.ignored[0]?.why ?? "", /evidence against/);
});

test("a quality below one scales the weight, and a malformed one is refused rather than guessed", () => {
  const half = reputationScore([input({ quality: "0.5" })], { subject: SUBJECT, now: NOW });
  assert.equal(half.weight, "500000");
  const bad = reputationScore([input({ quality: "1.5" })], { subject: SUBJECT, now: NOW });
  assert.equal(bad.counted, 0);
  assert.match(bad.ignored[0]?.why ?? "", /not a number between 0 and 1/);
});

test("the same object presented twice counts once, and says so", () => {
  const score = reputationScore([input(), input()], { subject: SUBJECT, now: NOW });
  assert.equal(score.counted, 1);
  assert.equal(score.weight, "1000000");
  assert.match(score.ignored[0]?.why ?? "", /counted once/);
});

test("a fact dated after the moment the score is read is refused", () => {
  const score = reputationScore([input({ at: new Date(NOW.getTime() + 86_400_000).toISOString() })], {
    subject: SUBJECT,
    now: NOW,
  });
  assert.equal(score.counted, 0);
  assert.match(score.ignored[0]?.why ?? "", /cannot have happened yet/);
});

test("inputs about somebody else do not move this subject's score", () => {
  const score = reputationScore([input({ subject_did: OTHER })], { subject: SUBJECT, now: NOW });
  assert.equal(score.counted, 0);
  assert.equal(score.score, "0.00");
});
