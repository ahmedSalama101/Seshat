// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The root the paper writes for an update (SPEC §18.1, R-035).
 *
 * KRS-006 §8.2: `NewRoot = H(OldRoot ‖ H(I_new) ‖ t ‖ Nonce)`. These tests hold the formula's inputs, the chain
 * it produces, and the one thing it is for: a rewritten version changes every root after it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { buildVersionRoots, chainAuditPath, chainMerkleRoot, verifyVersionRoots, versionRoot } from "../src/index.js";

const H = (seed: string): string => seed.repeat(64).slice(0, 64);
const AT = "2026-12-25T05:00:00.000Z";
const NONCE = "nonce-0000000000001";

test("the root is a function of the old root, the new hash, the instant and the nonce, and of nothing else", () => {
  const base = { previousRoot: H("a"), versionHash: H("b"), at: AT, nonce: NONCE };
  const root = versionRoot(base);
  assert.match(root, /^[0-9a-f]{64}$/);
  assert.equal(versionRoot(base), root, "the same inputs give the same root");
  assert.notEqual(versionRoot({ ...base, previousRoot: H("c") }), root);
  assert.notEqual(versionRoot({ ...base, versionHash: H("d") }), root);
  assert.notEqual(versionRoot({ ...base, at: "2026-12-26T05:00:00.000Z" }), root);
  assert.notEqual(versionRoot({ ...base, nonce: "nonce-0000000000002" }), root);
  // The first version has no old root, and that is a value rather than an absence.
  assert.notEqual(versionRoot({ ...base, previousRoot: null }), root);
});

test("a version's root chains from the one before it, and the chain verifies from the genesis the verifier names", () => {
  const versions = [
    { hash: H("1"), at: AT, nonce: "nonce-0000000000001" },
    { hash: H("2"), at: "2026-12-26T05:00:00.000Z", nonce: "nonce-0000000000002" },
    { hash: H("3"), at: "2026-12-27T05:00:00.000Z", nonce: "nonce-0000000000003" },
  ];
  const built = buildVersionRoots(versions);
  assert.equal(built.steps.length, 3);
  assert.equal(built.steps[0]?.previousRoot, null);
  assert.equal(built.steps[1]?.previousRoot, built.steps[0]?.root);
  assert.equal(built.root, built.steps[2]?.root);
  const verdict = verifyVersionRoots(built.steps);
  assert.equal(verdict.valid, true, verdict.detail);

  // A chain that starts from a genesis the verifier names is checked against that value, not against null.
  const fromGenesis = buildVersionRoots(versions, H("9"));
  assert.equal(verifyVersionRoots(fromGenesis.steps, H("9")).valid, true);
  assert.equal(verifyVersionRoots(fromGenesis.steps, null).valid, false);
});

test("a rewritten version breaks the chain at its own index, not somewhere in the middle", () => {
  const versions = [
    { hash: H("1"), at: AT, nonce: "nonce-0000000000001" },
    { hash: H("2"), at: "2026-12-26T05:00:00.000Z", nonce: "nonce-0000000000002" },
    { hash: H("3"), at: "2026-12-27T05:00:00.000Z", nonce: "nonce-0000000000003" },
  ];
  const built = buildVersionRoots(versions);
  // Version 1 rewritten, with its root left as it was: the step's own inputs no longer produce it.
  const rewritten = built.steps.map((step, index) => (index === 1 ? { ...step, versionHash: H("f") } : step));
  const verdict = verifyVersionRoots(rewritten);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.broken_at, 1);
  assert.match(verdict.detail, /the version was rewritten/);

  // And a version dropped from the middle: the step after it starts from a root that is not the previous one.
  const dropped = [built.steps[0]!, built.steps[2]!];
  const gap = verifyVersionRoots(dropped);
  assert.equal(gap.valid, false);
  assert.equal(gap.broken_at, 1);
  assert.match(gap.detail, /starts from .* and the version before it ended at/);
});

test("the inclusion half is beside it: a Merkle root over the ordered hashes and a path that proves one of them", () => {
  const hashes = [H("1"), H("2"), H("3")];
  const root = chainMerkleRoot(hashes);
  assert.ok(root !== null);
  const path = chainAuditPath({ valid: true, versions: hashes.map((hash, index) => ({ passportHash: hash, declaredHash: hash, previousHash: index === 0 ? null : hashes[index - 1]!, subject: null, issuedAt: AT, credentialsHash: hash, recoveryKey: null })), subject: null, root, duplicates: [], revisions: [], problems: [] }, hashes[1]!);
  assert.ok(Array.isArray(path));
  // A nonce is the only thing that stops two identical updates sharing a root, so a short one is refused.
  assert.throws(() => versionRoot({ previousRoot: null, versionHash: H("1"), at: AT, nonce: "short" }), /a nonce is at least 16 characters/);
  assert.throws(() => versionRoot({ previousRoot: null, versionHash: "nope", at: AT, nonce: NONCE }), /a version hash is 32 bytes in hex/);
});
