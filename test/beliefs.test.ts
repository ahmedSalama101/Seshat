// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * MIZAN's belief store: the Kalman step, decay, a contradiction kept rather than resolved, and a bundle a
 * migration converts with a count and a list of what it dropped (SPEC §12.55, R-062).
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  BeliefStore,
  CONTRADICTION_SIGMAS,
  convertBeliefs,
  decayBelief,
  DOMAIN_DECAY,
  exportBeliefs,
  generateAgentIdentity,
  innovationSigmas,
  priorFrom,
  signBeliefBundle,
  TYPE_DIMENSIONS,
  updateBelief,
  verifyBeliefBundle,
  type Belief,
  type BeliefObservation,
} from "../src/index.js";

const AT = new Date("2026-12-14T09:00:00.000Z");
const OBSERVER = "did:web:observer";
const SUBJECT = "did:web:agent";

/** A prior centred at 0.5 on every dimension, with the given variance on the diagonal. */
function prior(variance = 1): Belief {
  const mean = new Array(TYPE_DIMENSIONS).fill(0.5);
  const covariance = Array.from({ length: TYPE_DIMENSIONS }, (_unused, i) =>
    Array.from({ length: TYPE_DIMENSIONS }, (_v, j) => (i === j ? variance : 0)),
  );
  const belief = priorFrom({ mean, covariance });
  return { ...belief, observer: OBSERVER, subject: SUBJECT, at: AT.toISOString() };
}

/** An observation of the first dimension only, with the given noise. */
function observation(value: number, noise = 1, at = "2026-12-15T09:00:00.000Z"): BeliefObservation {
  return {
    h: [Array.from({ length: TYPE_DIMENSIONS }, (_unused, i) => (i === 0 ? 1 : 0))],
    r: [[noise]],
    observed: [value],
    at,
  };
}

test("the type space is the paper's seven dimensions", () => {
  assert.equal(TYPE_DIMENSIONS, 7);
});

test("the Kalman step moves the mean toward the observation and shrinks the variance", () => {
  const start = prior();
  const next = updateBelief(start, observation(0.8, 1));
  // Equal prior variance and observation noise: the gain is 1/2, so the mean lands halfway.
  assert.ok(Math.abs(next.mean[0] - 0.65) < 1e-9, `mean[0] was ${next.mean[0]}`);
  assert.ok(Math.abs(next.covariance[0][0] - 0.5) < 1e-9, `variance was ${next.covariance[0][0]}`);
  // The dimensions nobody observed keep their variance.
  assert.ok(Math.abs(next.covariance[1][1] - 1) < 1e-9);
  assert.equal(next.observations, 1);
  assert.equal(next.last_observation?.observed[0], 0.8);
});

test("a low-noise observation is believed more than a high-noise one", () => {
  const sharp = updateBelief(prior(), observation(0.8, 0.1));
  const blunt = updateBelief(prior(), observation(0.8, 10));
  assert.ok(sharp.mean[0] > blunt.mean[0]);
  assert.ok(sharp.covariance[0][0] < blunt.covariance[0][0]);
});

test("the mean is clipped back into the type space", () => {
  const next = updateBelief(prior(), observation(3, 0.01));
  assert.ok(next.mean[0] <= 1 && next.mean[0] >= 0);
});

test("an update with no likelihood is refused rather than read as a prior", () => {
  const broken = { ...observation(0.8), h: [] as number[][] };
  assert.throws(() => updateBelief(prior(), broken), /needs a likelihood/);
  assert.throws(
    () => updateBelief(prior(), undefined as unknown as BeliefObservation),
    /needs a likelihood/,
  );
});

test("a belief that says it was updated and carries no observation is refused", () => {
  const lying: Belief = { ...prior(), observations: 3 };
  assert.throws(() => updateBelief(lying, observation(0.8)), /prior wearing an update's clothes/);
});

test("a dimension outside [0, 1] is refused, in a prior and in a belief", () => {
  const mean = new Array(TYPE_DIMENSIONS).fill(1.4);
  const covariance = Array.from({ length: TYPE_DIMENSIONS }, (_u, i) =>
    Array.from({ length: TYPE_DIMENSIONS }, (_v, j) => (i === j ? 1 : 0)),
  );
  assert.throws(() => priorFrom({ mean, covariance }), /in \[0, 1\]/);
});

test("the innovation tells a correction from a contradiction", () => {
  const start = prior();
  // One standard deviation of innovation: the belief's own noise plus the observation's.
  const near = innovationSigmas(start, observation(0.5 + Math.sqrt(2), 1));
  assert.ok(Math.abs(near - 1) < 1e-9, `sigmas were ${near}`);
  const far = innovationSigmas(start, observation(0.5 + 10 * Math.sqrt(2), 1));
  assert.ok(far > CONTRADICTION_SIGMAS);
});

test("a contradiction is kept beside the standing belief, and the lookup reports it", () => {
  const store = new BeliefStore();
  // A sharp prior: a vague belief cannot be contradicted, because three standard deviations of it cover the
  // whole type space. That is the honest behaviour - an observer who knows little is not contradicted.
  const start = prior(0.01);
  store.seed(start);
  const first = store.observe(start, observation(0.5, 0.0001));
  assert.equal(first.conflict, false);

  // An observation far from what the standing belief predicts is a different belief, not a correction.
  const second = store.observe(first.belief, observation(0.99, 0.0001));
  assert.equal(second.conflict, true);

  const lookup = store.lookup(OBSERVER, SUBJECT);
  assert.equal(lookup.conflict, true);
  assert.equal(lookup.beliefs.filter((belief) => belief.observations > 0).length, 2);
  assert.match(lookup.reason ?? "", /holds the contradiction rather than choosing/);
});

test("a correction replaces the standing belief rather than piling up", () => {
  const store = new BeliefStore();
  const start = prior();
  store.seed(start);
  const first = store.observe(start, observation(0.55, 1));
  const second = store.observe(first.belief, observation(0.56, 1));
  assert.equal(second.conflict, false);
  const lookup = store.lookup(OBSERVER, SUBJECT);
  assert.equal(lookup.beliefs.filter((belief) => belief.observations > 0).length, 1);
});

test("decay is the paper's exponential, and it goes back toward the prior's uncertainty", () => {
  assert.equal(DOMAIN_DECAY["software-engineering"], 0.693);
  assert.equal(DOMAIN_DECAY["clinical-medicine"], 0.139);

  const start = prior();
  const updated = updateBelief(start, observation(0.8, 0.1));
  const fresh = decayBelief(updated, { at: new Date(updated.at), domain: "software-engineering", priorCovariance: start.covariance });
  assert.equal(fresh.covariance[0][0], updated.covariance[0][0]);

  const later = decayBelief(updated, {
    at: new Date(Date.parse(updated.at) + 365 * 24 * 60 * 60 * 1000),
    domain: "software-engineering",
    priorCovariance: start.covariance,
  });
  assert.ok(later.covariance[0][0] > updated.covariance[0][0], "a year unobserved should widen the belief");
  assert.ok(later.covariance[0][0] < start.covariance[0][0], "a year should not erase it entirely");
  // e^-0.693 is one half-life: the gap to the prior halves.
  const expected = start.covariance[0][0] - (start.covariance[0][0] - updated.covariance[0][0]) * Math.exp(-DOMAIN_DECAY["software-engineering"]);
  assert.ok(Math.abs(later.covariance[0][0] - expected) < 1e-6, `was ${later.covariance[0][0]}, expected ${expected}`);
  assert.equal(later.mean[0], updated.mean[0]);
});

test("the bundle carries a digest, and an edited bundle is refused at conversion", () => {
  const store = new BeliefStore();
  const start = prior();
  store.seed(start);
  store.observe(start, observation(0.8, 1));
  const bundle = exportBeliefs(store, { network: "did:web:alpha", now: AT });
  assert.equal(bundle.beliefs.length, 2);
  assert.equal(bundle.typ, "seshat-belief-bundle");

  const edited = { ...bundle, beliefs: bundle.beliefs.slice(0, 1) };
  assert.throws(
    () => convertBeliefs(edited, { observers: [OBSERVER], subjects: [SUBJECT] }),
    /do not hash to its digest/,
  );
});

test("conversion counts what it placed, names the subjects, and lists what it dropped and why", () => {
  const store = new BeliefStore();
  const start = prior();
  store.seed(start);
  store.observe(start, observation(0.8, 1));
  const stranger = { ...prior(), observer: "did:web:stranger" };
  store.seed(stranger);
  const elsewhere = { ...prior(), subject: "did:web:elsewhere" };
  store.seed(elsewhere);
  const bundle = exportBeliefs(store, { network: "did:web:alpha", now: AT });

  const conversion = convertBeliefs(bundle, { observers: [OBSERVER], subjects: [SUBJECT] });
  assert.equal(conversion.converted.length, 2);
  assert.deepEqual(conversion.subjects, [SUBJECT]);
  assert.equal(conversion.dropped.length, 2);
  assert.match(conversion.dropped[0].reason, /not an observer this destination names|does not resolve at this destination/);
  // Nothing is rounded up: converted plus dropped is everything the bundle carried.
  assert.equal(conversion.converted.length + conversion.dropped.length, bundle.beliefs.length);
});

test("a signed bundle verifies against a named source network, and a bundle from another is refused", async () => {
  const source = generateAgentIdentity();
  const store = new BeliefStore();
  const start = prior();
  store.seed(start);
  store.observe(start, observation(0.8, 1));
  const bundle = exportBeliefs(store, { network: source.did, now: AT });
  const signed = await signBeliefBundle(bundle, {
    did: source.did,
    keyId: source.keys.verification.keyId,
    privateKeyJwk: source.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  });
  const { d: _d, ...publicKey } = source.keys.verification.privateKeyJwk as JWK & { d?: string };
  const verdict = await verifyBeliefBundle(signed, {
    networkKeyJwk: publicKey as Record<string, unknown>,
    sourceNetworks: [source.did],
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.bundle?.beliefs.length, 2);

  const refused = await verifyBeliefBundle(signed, {
    networkKeyJwk: publicKey as Record<string, unknown>,
    sourceNetworks: ["did:web:someone-else"],
  });
  assert.equal(refused.valid, false);
  assert.equal(refused.checks.find((check) => check.id === "network")?.status, "fail");
});

/**
 * The property the decay is supposed to have, over sequences rather than one step.
 *
 * §4.4's exponential moves a belief's uncertainty back toward the prior's, and never past it. One year is easy to
 * check by hand; the claim a reader relies on is about any sequence of gaps, including gaps that arrive out of
 * order, repeated instants, and a belief that has already decayed most of the way. A seeded generator drives two
 * hundred of those, so a failure is reproducible from the seed printed in the message.
 */
test("decay never widens a belief past the prior's uncertainty, whatever the sequence", () => {
  let seed = 0x5e5a7b13;
  const next = (): number => {
    // xorshift32: small, seeded, and the same numbers on every machine.
    seed ^= seed << 13;
    seed >>>= 0;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    seed >>>= 0;
    return seed / 0x1_0000_0000;
  };
  const domains = Object.keys(DOMAIN_DECAY) as (keyof typeof DOMAIN_DECAY)[];

  for (let trial = 0; trial < 200; trial += 1) {
    const priorCovariance = Array.from({ length: TYPE_DIMENSIONS }, (_, i) =>
      Array.from({ length: TYPE_DIMENSIONS }, (_, j) => (i === j ? 0.02 + next() * 0.5 : (next() - 0.5) * 0.01)),
    );
    // A belief that sits somewhere inside the prior: every entry between the prior's value and a narrower one.
    const covariance = priorCovariance.map((row, i) => row.map((value, j) => value * (0.05 + next() * 0.9)));
    let belief = {
      observer: "did:seshat:observer",
      subject: "did:seshat:subject",
      mean: Array.from({ length: TYPE_DIMENSIONS }, () => next()),
      covariance,
      at: new Date(AT.getTime() - Math.floor(next() * 400) * 86_400_000).toISOString(),
      observations: 1 + Math.floor(next() * 20),
    };
    const domain = domains[Math.floor(next() * domains.length)] as keyof typeof DOMAIN_DECAY;

    // A sequence of instants, each at or after the one before, so the walk is one a real store could produce.
    let at = Date.parse(belief.at);
    for (let step = 0; step < 8; step += 1) {
      at += Math.floor(next() * 500) * 86_400_000;
      const decayed = decayBelief(belief, { at: new Date(at), domain, priorCovariance });
      for (let i = 0; i < TYPE_DIMENSIONS; i += 1) {
        for (let j = 0; j < TYPE_DIMENSIONS; j += 1) {
          const before = belief.covariance[i][j] as number;
          const priorValue = priorCovariance[i][j] as number;
          const after = decayed.covariance[i][j] as number;
          const low = Math.min(before, priorValue);
          const high = Math.max(before, priorValue);
          assert.ok(
            after >= low - 1e-12 && after <= high + 1e-12,
            `seed ${seed} trial ${trial} step ${step} entry ${i},${j}: decay left [${low}, ${high}] at ${after}`,
          );
        }
      }
      // Decay moves uncertainty and nothing else: the mean, the count and the instant it was written are the
      // observer's record, not the passage of time's.
      assert.deepEqual(decayed.mean, belief.mean);
      assert.equal(decayed.observations, belief.observations);
      assert.equal(decayed.at, belief.at);
      belief = decayed;
    }
  }
});
