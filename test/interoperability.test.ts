// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Interoperability with a third-party platform (SPEC §12.31, R-071).
 *
 * The tests hold the four conditions of KRS-018 Theorem 1, the accreditation levels of definition 14,
 * and the two things a federation must not do: accept a platform that issues no W3C identity, and let a
 * transferred reputation arrive stronger than the federation computed it (KRS-036's monotonicity).
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  canIssueIndependentClaims,
  checkInteroperability,
  equivalenceCoefficient,
  federationTier,
  initialReputation,
  MAX_DP_EPSILON,
  MAX_ONTOLOGY_GAP,
  ontologyGap,
  tierCarries,
  type PlatformDeclaration,
} from "../src/index.js";

const AT = "2026-12-24T00:00:00.000Z";

function platform(overrides: Partial<PlatformDeclaration> = {}): PlatformDeclaration {
  return {
    platform_id: "did:web:platform-a.example",
    identity: { did_methods: ["web"], credential_formats: ["vc+ld+json"] },
    ontology: { concepts: ["contract", "party", "obligation", "dispute", "remedy"] },
    privacy: { mechanism: "differential-privacy", epsilon: 1.5 },
    settlement: { mechanism: "escrowed-credits" },
    active_since: "2025-01-01T00:00:00.000Z",
    ...overrides,
  };
}

const other = platform({
  platform_id: "did:web:platform-b.example",
  ontology: { concepts: ["contract", "party", "obligation", "dispute", "remedy", "witness"] },
});

test("two conforming platforms interoperate, and the verdict names each condition", () => {
  const verdict = checkInteroperability(platform(), other, { at: AT });
  assert.equal(verdict.interop, true);
  assert.deepEqual(verdict.refusals, []);
  assert.equal(verdict.gap, 1 - 5 / 6);
  for (const name of ["S1", "S2", "S3", "S4"] as const) {
    assert.equal(verdict.conditions[name].ok, true, `${name} should hold`);
    assert.ok(verdict.conditions[name].detail.length > 0);
  }
  assert.equal(verdict.accreditation, "registered");
  assert.equal(canIssueIndependentClaims(verdict), true);
});

test("a platform that issues no W3C credential fails S2, and its claims do not count", () => {
  const legacy = platform({
    platform_id: "did:web:legacy.example",
    identity: { did_methods: ["web"], credential_formats: ["application/json"] },
  });
  const verdict = checkInteroperability(platform(), legacy, { at: AT });
  assert.equal(verdict.interop, false);
  assert.equal(verdict.conditions.S2.ok, false);
  assert.match(verdict.refusals.join("\n"), /S2: .*legacy\.example issues no W3C Verifiable Credential/);
  assert.equal(verdict.accreditation, "none");
  assert.equal(canIssueIndependentClaims(verdict), false, "Strong() needs an independent issuer, and this is not one");
});

test("a platform that issues no DID fails S2 as well", () => {
  const anonymous = platform({ identity: { did_methods: [], credential_formats: ["vc+jwt"] } });
  const verdict = checkInteroperability(anonymous, other, { at: AT });
  assert.equal(verdict.conditions.S2.ok, false);
  assert.match(verdict.refusals.join("\n"), /issues no W3C DID/);
});

test("both W3C encodings count, with or without the did: prefix on a method", () => {
  const jwt = platform({ identity: { did_methods: ["did:key"], credential_formats: ["vc+jwt"] } });
  const verdict = checkInteroperability(jwt, other, { at: AT });
  assert.equal(verdict.conditions.S2.ok, true);
  assert.match(verdict.conditions.S2.detail, /key/);
});

test("S1 refuses two ontologies that share too little", () => {
  const stranger = platform({ ontology: { concepts: ["recipe", "ingredient", "oven"] } });
  const verdict = checkInteroperability(platform(), stranger, { at: AT });
  assert.equal(verdict.conditions.S1.ok, false);
  assert.equal(verdict.gap, 1);
  assert.match(verdict.refusals.join("\n"), /S1: the ontological gap is 1\.000/);
});

test("S3 refuses a platform with no differential privacy, or a budget over the paper's limit", () => {
  const noDp = platform({ privacy: { mechanism: "k-anonymity", epsilon: 1 } });
  assert.match(checkInteroperability(noDp, other, { at: AT }).refusals.join("\n"), /S3: .*applies no differential privacy/);

  const spendthrift = platform({ privacy: { mechanism: "differential-privacy", epsilon: MAX_DP_EPSILON + 0.5 } });
  assert.match(checkInteroperability(spendthrift, other, { at: AT }).refusals.join("\n"), /S3: .*states epsilon 5\.5/);
});

test("S4 refuses a platform that names no settlement", () => {
  const freeloader = platform({ settlement: { mechanism: "  " } });
  assert.match(checkInteroperability(freeloader, other, { at: AT }).refusals.join("\n"), /S4: .*names no settlement mechanism/);
});

test("a platform meeting only S2 and S4 is Provisional, and does not interoperate", () => {
  const provisional = platform({ ontology: { concepts: ["recipe"] }, privacy: { mechanism: "none", epsilon: 0 } });
  const verdict = checkInteroperability(provisional, other, { at: AT });
  assert.equal(verdict.interop, false);
  assert.equal(verdict.conditions.S2.ok, true);
  assert.equal(verdict.conditions.S4.ok, true);
  assert.equal(verdict.accreditation, "provisional");
  assert.equal(canIssueIndependentClaims(verdict), false, "a provisional platform has not passed the theorem");
});

test("Registered needs six months of activity, Certified an independent audit and eighteen", () => {
  const young = platform({ active_since: "2026-10-01T00:00:00.000Z" });
  assert.equal(checkInteroperability(young, other, { at: AT }).accreditation, "provisional");

  const audited = platform({
    active_since: "2024-01-01T00:00:00.000Z",
    audit: { independent: true, at: "2026-06-01T00:00:00.000Z" },
  });
  assert.equal(checkInteroperability(audited, other, { at: AT }).accreditation, "certified");

  const selfAudit = platform({
    active_since: "2024-01-01T00:00:00.000Z",
    audit: { independent: false, at: "2026-06-01T00:00:00.000Z" },
  });
  assert.equal(
    checkInteroperability(selfAudit, other, { at: AT }).accreditation,
    "registered",
    "an audit the platform ran on itself is not the independent audit Certified asks for",
  );
});

test("the ontology gap is the paper's formula, and two empty ontologies are not compatible", () => {
  assert.equal(ontologyGap(["a", "b"], ["a", "b"]), 0);
  assert.equal(ontologyGap(["a", "b"], ["b", "c"]), 1 - 1 / 3);
  assert.equal(ontologyGap([], []), 1, "naming no concepts cannot pass S1 on nothing");
  assert.equal(ontologyGap(["a"], []), 1);
});

test("the equivalence coefficient is symmetric and zero when a network has nothing to weigh", () => {
  const a = { mean_operation_value: 100, mean_reputation: 0.9 };
  const b = { mean_operation_value: 40, mean_reputation: 0.6 };
  const ab = equivalenceCoefficient(a, b, 0.8);
  const ba = equivalenceCoefficient(b, a, 0.8);
  assert.equal(ab, ba);
  assert.ok(Math.abs(ab - (0.4 * (0.6 / 0.9)) * 0.8) < 1e-12);
  assert.equal(equivalenceCoefficient({ mean_operation_value: 0, mean_reputation: 0.9 }, b, 0.8), 0);
  assert.equal(equivalenceCoefficient(a, { mean_operation_value: 10, mean_reputation: 0 }, 0.8), 0);
  assert.throws(() => equivalenceCoefficient(a, b, 1.5), /domain similarity has to be between 0 and 1/);
});

test("the three federation tiers follow the paper's thresholds, and say what crosses", () => {
  assert.equal(federationTier(0.8), "full");
  assert.equal(federationTier(0.79), "partial");
  assert.equal(federationTier(0.5), "partial");
  assert.equal(federationTier(0.49), "observer");
  assert.equal(federationTier(0), "none");
  assert.deepEqual(tierCarries("full"), { reputation: true, capabilities: true, history: true });
  assert.deepEqual(tierCarries("partial"), { reputation: true, capabilities: true, history: false });
  assert.deepEqual(tierCarries("observer"), { reputation: false, capabilities: false, history: false });
  assert.deepEqual(tierCarries("none"), { reputation: false, capabilities: false, history: false });
});

test("a transferred reputation never arrives stronger than the federation computed it", () => {
  const capped = initialReputation({ federated: 0.9, networkMean: 0.5, networkSd: 0.1, beta: 2 });
  assert.ok(Math.abs(capped - 0.7) < 1e-12, "the receiving network's ceiling holds it at mean + beta * sd");

  const passes = initialReputation({ federated: 0.4, networkMean: 0.5, networkSd: 0.1, beta: 2 });
  assert.equal(passes, 0.4, "under the ceiling, the federated score crosses unchanged");

  for (const federated of [0, 0.25, 0.5, 0.75, 1]) {
    for (const networkMean of [0.1, 0.5, 0.9]) {
      for (const beta of [0, 1, 3]) {
        const init = initialReputation({ federated, networkMean, networkSd: 0.05, beta });
        assert.ok(init <= federated + 1e-12, `monotonicity: ${init} must not exceed ${federated}`);
      }
    }
  }

  assert.throws(() => initialReputation({ federated: 0.5, networkMean: 0.5, networkSd: -1, beta: 1 }), /cannot be negative/);
});

test("a declaration that is not a declaration is refused by name", () => {
  assert.throws(
    () => checkInteroperability(platform({ platform_id: "" }), other, { at: AT }),
    /has no platform_id/,
  );
  assert.throws(
    () => checkInteroperability(platform({ identity: { did_methods: "web" as never, credential_formats: [] } }), other, { at: AT }),
    /did_methods has to be a list of strings/,
  );
  assert.throws(
    () => checkInteroperability(platform({ active_since: "last year" }), other, { at: AT }),
    /have to be RFC 3339 timestamps/,
  );
});
