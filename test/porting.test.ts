// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Porting a score between networks (SPEC §12.18, R-057 and R-058).
 *
 * The papers' rule: carry the rank, not the number. The tests hold the parts that make that checkable -
 * each network publishes its own parameters as a signed object, a verifier ports only between two
 * networks whose parameters it holds and can check, and a score nobody can recompute stays a claim.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  NETWORK_PARAMETERS_TYP,
  PORTING_FORMULA,
  assemblePassport,
  decodeNetworkParameters,
  generateAgentIdentity,
  issueNetworkParameters,
  portScore,
  rankIn,
  sampleC1,
  SAMPLE_SCRIBE,
  scoreAtRank,
  validateNetworkParameters,
  verifyPorting,
  type AgentIdentity,
  type NetworkParametersClaim,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function cardFor(identity: AgentIdentity): Promise<string> {
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  return passport.credentials.C1_core_identity as string;
}

const signer = (identity: AgentIdentity) => ({
  did: identity.did,
  keyId: `${identity.did}#${identity.keys.verification.keyId}`,
  privateKeyJwk: identity.keys.verification.privateKeyJwk,
});

/** Two networks with different distributions, so a copied score would be visibly wrong. */
const NETWORK_A = { mu: "0.70", sigma: "0.10", n: 400, quantiles: { "10": "0.55", "25": "0.63", "50": "0.71", "75": "0.78", "90": "0.84" } };
const NETWORK_B = { mu: "0.45", sigma: "0.15", n: 900, quantiles: { "10": "0.25", "25": "0.34", "50": "0.45", "75": "0.56", "90": "0.66" } };

async function published(network: AgentIdentity, params: typeof NETWORK_A, name: string): Promise<string> {
  return await issueNetworkParameters({ network: signer(network), name, now: NOW, ...params });
}

test("a score is carried by rank, so the same rank lands lower in a weaker network", async () => {
  const a = decodeNetworkParameters(await published(generateAgentIdentity(), NETWORK_A, "A")).claim;
  const b = decodeNetworkParameters(await published(generateAgentIdentity(), NETWORK_B, "B")).claim;
  const ported = portScore({ score: 0.71, from: a, to: b, gamma: "1.00" });
  assert.equal(ported.formula, PORTING_FORMULA);
  assert.equal(ported.rank_in_source, "0.5000");
  assert.equal(ported.score, "0.45", "the median of A is the median of B, which is not the same number");
  assert.notEqual(ported.score, "0.71", "a copied score would have said 0.71");
});

test("gamma below one discounts the rank, as the paper's weaker conditions require", async () => {
  const a = decodeNetworkParameters(await published(generateAgentIdentity(), NETWORK_A, "A")).claim;
  const b = decodeNetworkParameters(await published(generateAgentIdentity(), NETWORK_B, "B")).claim;
  const full = portScore({ score: 0.78, from: a, to: b, gamma: "1.00" });
  const discounted = portScore({ score: 0.78, from: a, to: b, gamma: "0.85" });
  assert.ok(Number(discounted.score) < Number(full.score), `${discounted.score} should be below ${full.score}`);
  assert.throws(
    () => portScore({ score: 0.78, from: a, to: b, gamma: "0.5" }),
    (error: Error) => /gamma must be one of/.test(JSON.stringify(error)),
  );
});

test("the rank and its inverse agree on the published points", async () => {
  const a = decodeNetworkParameters(await published(generateAgentIdentity(), NETWORK_A, "A")).claim;
  for (const [point, value] of Object.entries(NETWORK_A.quantiles)) {
    assert.equal(rankIn(Number(value), a).toFixed(2), (Number(point) / 100).toFixed(2));
    assert.equal(scoreAtRank(Number(point) / 100, a).toFixed(2), Number(value).toFixed(2));
  }
  // Outside the published points the parameters say nothing, so the ends are held rather than invented.
  assert.equal(rankIn(0.99, a), 0.9);
  assert.equal(scoreAtRank(0.99, a), Number(NETWORK_A.quantiles["90"]));
});

test("parameters a verifier holds and can check make the score ported; without them it stays a claim", async () => {
  const a = generateAgentIdentity();
  const b = generateAgentIdentity();
  const fromJws = await published(a, NETWORK_A, "A");
  const toJws = await published(b, NETWORK_B, "B");
  const cards = { [a.did]: await cardFor(a), [b.did]: await cardFor(b) };
  const claimed = portScore({ score: 0.71, from: decodeNetworkParameters(fromJws).claim, to: decodeNetworkParameters(toJws).claim, gamma: "1.00" }).score;

  const ported = await verifyPorting({ score: 0.71, claimed, gamma: "1.00", fromParameters: fromJws, toParameters: toJws, networkCards: cards, now: NOW });
  assert.equal(ported.status, "ported", JSON.stringify(ported.errors));
  assert.equal(ported.ported?.score, claimed);

  const missing = await verifyPorting({ score: 0.71, claimed, gamma: "1.00", fromParameters: fromJws, toParameters: null, networkCards: cards, now: NOW });
  assert.equal(missing.status, "claim");
  assert.ok(
    missing.checks.some((check) => check.id === "porting-parameters" && /stays a claim/.test(check.detail)),
    JSON.stringify(missing.checks),
  );
});

test("a stated ported score that the two distributions do not give is refused", async () => {
  const a = generateAgentIdentity();
  const b = generateAgentIdentity();
  const fromJws = await published(a, NETWORK_A, "A");
  const toJws = await published(b, NETWORK_B, "B");
  const cards = { [a.did]: await cardFor(a), [b.did]: await cardFor(b) };
  const verdict = await verifyPorting({ score: 0.71, claimed: "0.71", gamma: "1.00", fromParameters: fromJws, toParameters: toJws, networkCards: cards, now: NOW });
  assert.equal(verdict.status, "fail");
  assert.match(verdict.errors.join(" "), /recomputed 0.45/);
});

test("parameters from a network whose card the verifier does not hold establish nothing", async () => {
  const a = generateAgentIdentity();
  const b = generateAgentIdentity();
  const fromJws = await published(a, NETWORK_A, "A");
  const toJws = await published(b, NETWORK_B, "B");
  const verdict = await verifyPorting({
    score: 0.71,
    claimed: "0.45",
    gamma: "1.00",
    fromParameters: fromJws,
    toParameters: toJws,
    networkCards: { [a.did]: await cardFor(a) },
    now: NOW,
  });
  assert.equal(verdict.status, "fail");
  assert.match(verdict.errors.join(" "), /porting-parameters/);
});

test("the parameters are the papers' parameters, and a family nobody can compute is refused", async () => {
  const base = { iss: generateAgentIdentity().did, network: "A", formula: PORTING_FORMULA, family: "empirical", ...NETWORK_A, published_at: "2026-12-01T10:00:00Z" };
  assert.deepEqual(validateNetworkParameters(base), []);
  assert.equal(validateNetworkParameters({ ...base, family: "lognormal" }).length, 1);
  assert.match(validateNetworkParameters({ ...base, family: "lognormal" })[0] as string, /refused rather than approximated/);
  assert.equal(validateNetworkParameters({ ...base, quantiles: { "10": "0.5", "25": "0.6", "50": "0.7" } }).length, 2);
  assert.match(
    validateNetworkParameters({ ...base, quantiles: { "10": "0.9", "25": "0.6", "50": "0.7", "75": "0.8", "90": "0.95" } }).join(" "),
    /must not decrease/,
  );
  const jws = await published(generateAgentIdentity(), NETWORK_A, "A");
  const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8"));
  assert.equal(header.typ, NETWORK_PARAMETERS_TYP);
  void ({} as NetworkParametersClaim);
});
