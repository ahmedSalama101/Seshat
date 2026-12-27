// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The signed-claim pattern: one path for the five claims an issuer signs (docs/adr-signed-claims.md).
 *
 * Four things have to hold for every one of them: a true attestation proves, a wrong issuer's attestation
 * cannot be passed off as this issuer's, an expired attestation cannot be proved, and a verifier that
 * does not accept the issuer refuses the proof whatever the arithmetic says.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  CLAIM_KIND,
  SIGNED_CLAIMS,
  buildSignedTree,
  proveSignedClaim,
  samePublicInputs,
  statementPublicInputs,
  verifySignedClaim,
  type Attestation,
  type SignedClaim,
  type SignedClaimStatement,
} from "../src/signed-claim.js";

const SUBJECT = "111111";
const ISSUER = "222222";
const OTHER_ISSUER = "333333";
const ISSUED = 1_700_000_000;
const VALID_UNTIL = 1_800_000_000;

function attestation(claim: SignedClaim, value: number, overrides: Partial<Attestation> = {}): Attestation {
  return {
    subject: SUBJECT,
    issuer: ISSUER,
    claim,
    value,
    issuedAt: ISSUED,
    validUntil: VALID_UNTIL,
    salt: "444444",
    ...overrides,
  };
}

function statement(claim: SignedClaim, root: string, overrides: Partial<SignedClaimStatement> = {}): SignedClaimStatement {
  return { claim, subject: SUBJECT, issuer: ISSUER, now: 1_750_000_000, root, ...overrides };
}

/** Each of the five, with a value that satisfies its predicate. */
const CASES: { claim: SignedClaim; value: number; threshold?: number }[] = [
  { claim: "domain-proficiency-gte", value: 90, threshold: 80 },
  { claim: "active-guild-member", value: 1 },
  { claim: "gratis-tier-gte", value: 2, threshold: 2 },
  { claim: "uptime-gte-U", value: 99, threshold: 95 },
  { claim: "human-verified", value: 1 },
];

for (const { claim, value, threshold } of CASES) {
  test(`${claim}: a true attestation proves and verifies`, async () => {
    const tree = await buildSignedTree([attestation(claim, value)]);
    const proof = await proveSignedClaim(attestation(claim, value), tree.paths[0] as { path: string[]; index: number }, statement(claim, tree.root, { ...(threshold !== undefined ? { threshold } : {}) }));
    const verdict = await verifySignedClaim(proof, { expectedRoot: tree.root, trustedIssuers: [ISSUER] });
    assert.equal(verdict.verified, true, verdict.reason);
    assert.equal(verdict.claim, claim);
    assert.equal(CLAIM_KIND[claim] > 0, true);
    assert.equal(SIGNED_CLAIMS[claim].startsWith("claim_"), true);
  });
}

test("an attestation another issuer signed cannot be proved as this issuer's", async () => {
  const claim: SignedClaim = "human-verified";
  const mine = attestation(claim, 1);
  const theirs = attestation(claim, 1, { issuer: OTHER_ISSUER });
  const tree = await buildSignedTree([theirs]);
  // The path is genuine and the root is the tree's; the statement names the wrong issuer, and the
  // circuit's leaf no longer matches the root.
  await assert.rejects(
    () => proveSignedClaim(theirs, tree.paths[0] as { path: string[]; index: number }, statement(claim, tree.root)),
    /not in the tree|Cannot satisfy constraint|failed/i,
  );
  assert.equal(mine.issuer, ISSUER);
});

test("an expired attestation cannot be proved, whatever the predicate says", async () => {
  const claim: SignedClaim = "domain-proficiency-gte";
  const expired = attestation(claim, 95);
  const tree = await buildSignedTree([expired]);
  await assert.rejects(
    () => proveSignedClaim(expired, tree.paths[0] as { path: string[]; index: number }, statement(claim, tree.root, { threshold: 80, now: VALID_UNTIL + 1 })),
    /expired|Cannot satisfy constraint|failed/i,
  );
});

test("a verifier that does not accept the issuer refuses the proof", async () => {
  const claim: SignedClaim = "uptime-gte-U";
  const attest = attestation(claim, 99);
  const tree = await buildSignedTree([attest]);
  const proof = await proveSignedClaim(attest, tree.paths[0] as { path: string[]; index: number }, statement(claim, tree.root, { threshold: 95 }));
  const verdict = await verifySignedClaim(proof, { expectedRoot: tree.root, trustedIssuers: [OTHER_ISSUER] });
  assert.equal(verdict.verified, false);
  assert.equal(verdict.issuerTrusted, false);
  assert.match(verdict.reason, /not an issuer this verifier accepts/);
});

test("a proof about a root the verifier did not pin is refused before any arithmetic", async () => {
  const claim: SignedClaim = "active-guild-member";
  const attest = attestation(claim, 1);
  const tree = await buildSignedTree([attest]);
  const proof = await proveSignedClaim(attest, tree.paths[0] as { path: string[]; index: number }, statement(claim, tree.root));
  const other = await buildSignedTree([attestation(claim, 0)]);
  const verdict = await verifySignedClaim(proof, { expectedRoot: other.root, trustedIssuers: [ISSUER] });
  assert.equal(verdict.verified, false);
  assert.equal(verdict.rootMatches, false);
  assert.match(verdict.reason, /commits to root/);
});

test("the reviewer's attack: a proof of one statement cannot be presented as another", async () => {
  // The attack was that nothing compared the prover's public inputs to the statement, and the pinned root
  // was compared against a `root` field the prover also supplied. So a proof of a true attestation was
  // presented as a proof of a different issuer, subject, threshold or instant.
  const claim = "domain-proficiency-gte" as const;
  const tree = await buildSignedTree([attestation(claim, 90)]);
  const honest = statement(claim, tree.root, { threshold: 80 });
  const proof = await proveSignedClaim(attestation(claim, 90), tree.paths[0] as { path: string[]; index: number }, honest);

  // What the verifier must refuse: the same proof, the same bytes, a different statement.
  const moved = (change: Partial<typeof honest>) => ({
    ...proof,
    statement: { ...proof.statement, ...change },
    root: change.root ?? proof.root,
  });
  for (const attack of [
    moved({ issuer: "999999" }),
    moved({ subject: "888888" }),
    moved({ threshold: 99 }),
    moved({ now: 1_750_000_001 }),
    moved({ root: "0x" + "11".repeat(32) }),
  ]) {
    const verdict = await verifySignedClaim(attack, { expectedRoot: tree.root });
    assert.equal(verdict.verified, false, `the proof was accepted for a statement it was not made about: ${JSON.stringify(attack.statement)}`);
  }

  // The honest one still verifies, so the refusal is the binding and not a broken path.
  const good = await verifySignedClaim(proof, { expectedRoot: tree.root });
  assert.equal(good.verified, true, good.reason);

  // And the comparison itself is exact: one field changed is not equal.
  const expected = statementPublicInputs(honest);
  assert.equal(samePublicInputs(expected, proof.publicInputs), true);
  const shifted = [...proof.publicInputs];
  shifted[3] = "0x01";
  assert.equal(samePublicInputs(expected, shifted), false);
  assert.equal(samePublicInputs(expected, proof.publicInputs.slice(0, 4)), false);
});
