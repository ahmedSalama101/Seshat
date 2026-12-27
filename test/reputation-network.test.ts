// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A second reputation network.
 *
 * The point of a second network is that it can disagree with the first. So the tests that matter here
 * are the ones about keeping the two apart: a number from one network is not a number from the other,
 * and a comparison reports both rather than a third number nobody published.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  SCORE_STATEMENT_TYP,
  compareNetworks,
  comparisonHash,
  issueScoreStatement,
  requireSameNetwork,
  verifyScoreStatement,
  type ScoreStatementClaims,
} from "../src/reputation-network.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const networkA: AgentIdentity = generateAgentIdentity();
const networkB: AgentIdentity = generateAgentIdentity();
const subject: AgentIdentity = generateAgentIdentity();

const window = { from: new Date("2026-09-01T00:00:00.000Z"), to: new Date("2026-12-01T00:00:00.000Z") };

function keyOf(identity: AgentIdentity) {
  return { keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as unknown as Record<string, unknown> };
}

const resolveKey = (kid: string): Record<string, unknown> | null => {
  for (const identity of [networkA, networkB, subject]) {
    if (kid === `${identity.did}#${identity.keys.verification.keyId}`) return identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
  }
  return null;
};

function statement(network: AgentIdentity, score: string, overrides: { scale?: string; window?: { from: Date; to: Date }; subjectDid?: string } = {}): string {
  return issueScoreStatement({
    networkDid: network.did,
    subjectDid: overrides.subjectDid ?? subject.did,
    score,
    scale: overrides.scale ?? "100",
    evidenceCount: 42,
    window: overrides.window ?? window,
    method: "seshat-reputation-v1",
    key: keyOf(network),
    now: NOW,
  });
}

test("a network's statement verifies against that network's key", () => {
  const verdict = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey, subjectDid: subject.did, networkDid: networkA.did });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.score, "72.5");
  assert.equal(verdict.claims?.subject, subject.did);
  assert.equal(verdict.claims?.method, "seshat-reputation-v1");
});

test("a statement about another agent, or from another network, is not an answer", () => {
  const signed = statement(networkA, "72.5");
  const otherSubject = verifyScoreStatement(signed, { resolveKey, subjectDid: networkB.did });
  assert.equal(otherSubject.valid, false);
  assert.ok(otherSubject.errors.some((problem) => problem.includes("not ") && problem.includes(networkB.did)), otherSubject.errors.join("; "));

  const otherNetwork = verifyScoreStatement(signed, { resolveKey, networkDid: networkB.did });
  assert.equal(otherNetwork.valid, false);
  assert.ok(otherNetwork.errors.some((problem) => problem.includes("issued by")), otherNetwork.errors.join("; "));
});

test("a statement signed by another key, or typed as something else, is refused", () => {
  const forged = issueScoreStatement({
    networkDid: networkA.did,
    subjectDid: subject.did,
    score: "99",
    scale: "100",
    evidenceCount: 1000,
    window,
    method: "seshat-reputation-v1",
    key: keyOf(networkB),
    now: NOW,
  });
  const forgedVerdict = verifyScoreStatement(forged, { resolveKey });
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.includes("the statement's signature does not verify"), forgedVerdict.errors.join("; "));

  const [header, payload, signature] = statement(networkA, "72.5").split(".");
  const retyped = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "seshat-payment-receipt+jwt" })).toString("base64url");
  const verdict = verifyScoreStatement(`${retyped}.${payload}.${signature}`, { resolveKey });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes(SCORE_STATEMENT_TYP)), verdict.errors.join("; "));
});

test("a score is a decimal string and a scale is a whole number: no float stands between the number and its reader", () => {
  assert.throws(() => statement(networkA, "seventy"), /decimal string/);
  assert.throws(() => statement(networkA, "72", { scale: "0" }), /positive whole number/);
  assert.throws(() => statement(networkA, "72", { scale: "1.5" }), /positive whole number/);
});

test("two networks' numbers are not each other's", () => {
  const a = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const b = verifyScoreStatement(statement(networkB, "40"), { resolveKey }).claims as ScoreStatementClaims;
  assert.throws(() => requireSameNetwork(a, b), /different reputation networks/);
  requireSameNetwork(a, a);
});

test("a comparison reports both numbers and their gap, never one number", () => {
  const a = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const b = verifyScoreStatement(statement(networkB, "40.25"), { resolveKey }).claims as ScoreStatementClaims;
  const comparison = compareNetworks(a, b);
  assert.equal(comparison.comparable, true, comparison.problems.join("; "));
  assert.deepEqual(comparison.statements.map((entry) => entry.score), ["72.5", "40.25"]);
  assert.equal(comparison.gap, "32.25");
  assert.equal(comparisonHash(comparison).length > 0, true);
});

test("a gap is exact on the decimal strings, including when it is negative", () => {
  const a = verifyScoreStatement(statement(networkA, "10.1"), { resolveKey }).claims as ScoreStatementClaims;
  const b = verifyScoreStatement(statement(networkB, "10.2"), { resolveKey }).claims as ScoreStatementClaims;
  assert.equal(compareNetworks(a, b).gap, "-0.1");
});

test("numbers on different scales, or about different windows or agents, are not comparable and say why", () => {
  const a = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const otherScale = verifyScoreStatement(statement(networkB, "0.725", { scale: "1" }), { resolveKey }).claims as ScoreStatementClaims;
  const otherWindow = verifyScoreStatement(
    statement(networkB, "40", { window: { from: new Date("2026-06-01T00:00:00.000Z"), to: new Date("2026-09-01T00:00:00.000Z") } }),
    { resolveKey },
  ).claims as ScoreStatementClaims;
  const otherAgent = verifyScoreStatement(statement(networkB, "40", { subjectDid: networkA.did }), { resolveKey }).claims as ScoreStatementClaims;

  for (const [name, second] of [["scale", otherScale], ["window", otherWindow], ["agent", otherAgent]] as const) {
    const comparison = compareNetworks(a, second);
    assert.equal(comparison.comparable, false, name);
    assert.equal(comparison.gap, null, name);
    assert.ok(comparison.problems.length > 0, name);
  }
});

test("the same network twice is not a comparison", () => {
  const a = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const again = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const comparison = compareNetworks(a, again);
  assert.equal(comparison.comparable, false);
  assert.ok(comparison.problems.some((problem) => problem.includes("same network")), comparison.problems.join("; "));
});

/**
 * The review's finding 12: two details in the comparison, both of them quiet.
 *
 * `comparisonHash` was named a hash and returned the canonical bytes in base64url, so a record quoting it
 * quoted a document rather than a digest, and two of them could only be compared by reading both.
 * `asScaled` fixed the working scale at six places, so a seven-decimal score was multiplied by ten instead
 * of divided and the gap came out an order of magnitude too large - in exactly the case a finer score was
 * used for.
 */
test("a comparison is filed under a digest, not under its own bytes", () => {
  const a = verifyScoreStatement(statement(networkA, "72.5"), { resolveKey }).claims as ScoreStatementClaims;
  const b = verifyScoreStatement(statement(networkB, "40.25"), { resolveKey }).claims as ScoreStatementClaims;
  const comparison = compareNetworks(a, b);
  const digest = comparisonHash(comparison);
  assert.match(digest, /^[0-9a-f]{64}$/, `a comparison hash is a sha3-256 digest, got ${digest}`);
  // The same comparison hashes the same way, and a different one does not: a digest nobody can compare is
  // not a digest.
  assert.equal(comparisonHash(compareNetworks(a, b)), digest);
  const c = verifyScoreStatement(statement(networkB, "40.5"), { resolveKey }).claims as ScoreStatementClaims;
  assert.notEqual(comparisonHash(compareNetworks(a, c)), digest);
});

test("a gap between two seven-decimal scores is exact, not an order of magnitude out", () => {
  const a = verifyScoreStatement(statement(networkA, "0.1234567"), { resolveKey }).claims as ScoreStatementClaims;
  const b = verifyScoreStatement(statement(networkB, "0.1000000"), { resolveKey }).claims as ScoreStatementClaims;
  const comparison = compareNetworks(a, b);
  assert.equal(comparison.comparable, true, comparison.problems.join("; "));
  assert.equal(comparison.gap, "0.0234567");
});
