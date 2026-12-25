// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The register a unique-possession claim is checked against (SPEC §12.60, R-063).
 *
 * "This entropy was never used before" is unfalsifiable against the prover's own word. These tests hold the
 * two things that make it a claim: the register refuses the same commitment twice, and absence is proved
 * against a root a verifier names - with the neighbouring leaves, so a proof cannot be a wave at a tree.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  auditPath,
  entropyCommitment,
  entropyNullifier,
  PUP_COMMITMENT_TAG,
  PUP_NULLIFIER_TAG,
  PupRegister,
  verifyAbsence,
} from "../src/index.js";

function entropy(seed: string): Uint8Array {
  return new TextEncoder().encode(seed.repeat(8));
}

test("the commitment is the hash of the entropy and nothing else, and different entropy commits differently", () => {
  const a = entropyCommitment(entropy("a"));
  const b = entropyCommitment(entropy("b"));
  assert.notEqual(a, b);
  assert.equal(a, entropyCommitment(entropy("a")), "the same entropy commits to the same value");
  assert.match(a, /^[A-Za-z0-9_-]{16,}$/);
});

test("the register refuses the same commitment twice, which is the duplicate it exists to catch", () => {
  const register = new PupRegister();
  const commitment = entropyCommitment(entropy("a"));
  register.add(commitment);
  assert.throws(
    () => register.add(commitment),
    /already registered as commitment/,
  );
  assert.equal(register.size(), 1);
});

test("an absent commitment is proved absent with its two neighbours, and the proof checks", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d", "e", "f", "g"]) register.add(entropyCommitment(entropy(seed)));
  const absent = entropyCommitment(entropy("not-registered"));
  const proof = register.absenceProof(absent);
  const verdict = verifyAbsence(proof, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, true, verdict.detail);
});

test("a commitment that sorts before every leaf and one that sorts after are both provable", () => {
  const register = new PupRegister();
  for (const seed of ["m", "n", "o"]) register.add(entropyCommitment(entropy(seed)));
  const leaves = register.sorted();

  // A value below every leaf and one above every leaf, in the alphabet the hashes use.
  const firstProof = register.absenceProof("0".repeat(64));
  assert.equal(firstProof.left, null, "nothing sorts below a value below the first leaf");
  assert.equal(verifyAbsence(firstProof, { root: register.root(), size: register.size() }).valid, true);

  const lastProof = register.absenceProof("z".repeat(64));
  assert.equal(lastProof.right, null);
  assert.equal(verifyAbsence(lastProof, { root: register.root(), size: register.size() }).valid, true);
});

test("a present commitment cannot be proved absent", () => {
  const register = new PupRegister();
  const commitment = entropyCommitment(entropy("a"));
  register.add(commitment);
  assert.throws(() => register.absenceProof(commitment), /is in this register/);
});

test("a proof about another register is refused, and so is one about another size", () => {
  const mine = new PupRegister();
  const theirs = new PupRegister();
  for (const seed of ["a", "b", "c"]) mine.add(entropyCommitment(entropy(seed)));
  for (const seed of ["x", "y", "z"]) theirs.add(entropyCommitment(entropy(seed)));

  const proof = theirs.absenceProof(entropyCommitment(entropy("absent")));
  const wrongRoot = verifyAbsence(proof, { root: mine.root(), size: mine.size() });
  assert.equal(wrongRoot.valid, false);
  assert.match(wrongRoot.detail, /a claim about another register is not a claim about this one/);

  const wrongSize = verifyAbsence(proof, { root: theirs.root(), size: theirs.size() + 1 });
  assert.equal(wrongSize.valid, false);
  assert.match(wrongSize.detail, /the register holds/);
});

test("neighbours that are not adjacent are refused, so nothing can hide between them", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d", "e"]) register.add(entropyCommitment(entropy(seed)));
  // A commitment that sorts between the second and third leaves, found by trying values until the proof has
  // a neighbour on each side: the fixture is about adjacency, not about which value is absent.
  const between = register.sorted()[1] as string;
  let proof = register.absenceProof(`${between.slice(0, -1)}f`);
  for (let attempt = 0; proof.left === null || proof.right === null; attempt += 1) {
    proof = register.absenceProof(`${between}${attempt.toString(16)}`);
    assert.ok(attempt < 64, "no absent commitment landed between two leaves");
  }
  assert.ok(proof.left !== null && proof.right !== null);

  // A pair two apart, each with its own valid inclusion proof: both neighbours really are in the tree, and
  // the gap between them is where a matching commitment could hide.
  const leaves = register.sorted();
  const leftIndex = proof.left.index;
  const rightIndex = Math.min(leaves.length - 1, proof.right.index + 1);
  assert.ok(rightIndex > leftIndex + 1, "the fixture has a leaf to skip");
  const widened = {
    ...proof,
    left: { commitment: leaves[leftIndex] as string, index: leftIndex, path: auditPath(leftIndex, leaves) },
    right: { commitment: leaves[rightIndex] as string, index: rightIndex, path: auditPath(rightIndex, leaves) },
  };
  const verdict = verifyAbsence(widened, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, false);
  assert.match(verdict.detail, /not adjacent/);
});

test("a proof with no neighbour at all is refused: an empty register is not evidence", () => {
  const verdict = verifyAbsence(
    { commitment: "abc", root: "root", size: 0, left: null, right: null },
    { root: "root", size: 0 },
  );
  assert.equal(verdict.valid, false);
  assert.match(verdict.detail, /empty register/);
});

test("the root moves when a commitment is added, which is what makes it a statement about a set", () => {
  const register = new PupRegister();
  register.add(entropyCommitment(entropy("a")));
  const first = register.root();
  register.add(entropyCommitment(entropy("b")));
  assert.notEqual(register.root(), first);
});

test("the commitment and the nullifier are different functions of the same entropy, under pinned tags", () => {
  // Domain separation: the same entropy must not derive to the same value in both roles, or a value that is
  // safe in one place becomes a collision in the other.
  assert.notEqual(PUP_COMMITMENT_TAG, PUP_NULLIFIER_TAG);
  const source = entropy("a");
  assert.notEqual(entropyCommitment(source), entropyNullifier(source));
  assert.notEqual(entropyCommitment(source), entropyCommitment(source, new TextEncoder().encode("salt")));
  assert.equal(entropyNullifier(source), entropyNullifier(source), "one source, one nullifier, whatever salt");

  // A vector frozen from this build, so a second implementation that derives different bytes finds out here.
  const vector = new TextEncoder().encode("seshat-pup-vector-2026");
  const salt = new TextEncoder().encode("salt-1");
  assert.equal(entropyCommitment(vector, salt), "6d92bd7ed4ae187d70b508bb15a4035f290a80ff304db92e1388f8bfabd66262");
  assert.equal(entropyCommitment(vector), "68396f1441dfa756f558940ae4941847f87339e22b99f9d436c0d4f8fc8509a0");
  assert.equal(entropyNullifier(vector), "ca42a9ab1b2b7251fa1e63cb7448e453819f80ee6fc39044f57f0fe2eadb5086");
});

test("the register records a nullifier with the time it was added, and refuses a second one", () => {
  const register = new PupRegister();
  const at = new Date("2026-12-14T10:00:00.000Z");
  const nullifier = entropyNullifier(entropy("a"));
  const added = register.addNullifier(nullifier, at);
  assert.equal(added.at, at.toISOString());
  assert.equal(register.nullifierAddedAt(nullifier), at.toISOString());
  assert.throws(() => register.addNullifier(nullifier, new Date("2026-12-15T10:00:00.000Z")), /already registered, as nullifier/);
  assert.equal(register.nullifierCount(), 1);
});

test("a nullifier the register has never seen answers null, which is what makes the two absences different", () => {
  const register = new PupRegister();
  assert.equal(register.nullifierAddedAt(entropyNullifier(entropy("never"))), null);
});

test("a commitment's entry time is recorded, and an absent one answers null", () => {
  const register = new PupRegister();
  const at = new Date("2026-12-14T10:00:00.000Z");
  const commitment = entropyCommitment(entropy("a"));
  register.add(commitment, at);
  assert.equal(register.addedAt(commitment), at.toISOString());
  assert.equal(register.addedAt(entropyCommitment(entropy("b"))), null);
});
