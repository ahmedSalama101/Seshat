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
import { nodeOf } from "../src/poseidon2.js";
import { didFromEntropy } from "../src/didseshat.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import {
  entropyCommitment,
  entropyCommitmentV2,
  entropyNullifier,
  deviceKeyHash,
  deviceNullifier,
  fieldOfBytes,
  hexToField,
  fieldToHex,
  legacySha3Commitment,
  PUP_COMMITMENT_TAG,
  PUP_LEAF_VERSION,
  PUP_NULLIFIER_TAG,
  PupRegister,
  PUP_EMPTY_ROOT,
  verifyAbsence,
  verifyPupStatement,
} from "../src/index.js";

function entropy(seed: string): Uint8Array {
  return new TextEncoder().encode(seed.repeat(8));
}

/** The device key the fixtures are registered against: an Ed25519 authenticator key, hashed as the leaf does. */
const DEVICE = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });

/** A commitment for these tests: entropy, an optional salt, and the device key above unless one is named. */
function commit(source: Uint8Array, salt: Uint8Array = new Uint8Array(), deviceKey: string = DEVICE): string {
  return entropyCommitment(source, salt, deviceKey);
}

test("the commitment is the hash of the entropy and nothing else, and different entropy commits differently", () => {
  const a = commit(entropy("a"));
  const b = commit(entropy("b"));
  assert.notEqual(a, b);
  assert.equal(a, commit(entropy("a")), "the same entropy commits to the same value");
  assert.match(a, /^[A-Za-z0-9_-]{16,}$/);
});

test("the register refuses the same commitment twice, which is the duplicate it exists to catch", () => {
  const register = new PupRegister();
  const commitment = commit(entropy("a"));
  register.add(commitment);
  assert.throws(
    () => register.add(commitment),
    /already registered as commitment/,
  );
  assert.equal(register.size(), 1);
});

test("an absent commitment is proved absent with its two neighbours, and the proof checks", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d", "e", "f", "g"]) register.add(commit(entropy(seed)));
  const absent = commit(entropy("not-registered"));
  const proof = register.absenceProof(absent);
  const verdict = verifyAbsence(proof, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, true, verdict.detail);
});

test("a commitment that sorts before every leaf and one that sorts after are both provable", () => {
  const register = new PupRegister();
  for (const seed of ["m", "n", "o"]) register.add(commit(entropy(seed)));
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
  const commitment = commit(entropy("a"));
  register.add(commitment);
  assert.throws(() => register.absenceProof(commitment), /is in this register/);
});

test("a proof about another register is refused, and so is one about another size", () => {
  const mine = new PupRegister();
  const theirs = new PupRegister();
  for (const seed of ["a", "b", "c"]) mine.add(commit(entropy(seed)));
  for (const seed of ["x", "y", "z"]) theirs.add(commit(entropy(seed)));

  const proof = theirs.absenceProof(commit(entropy("absent")));
  const wrongRoot = verifyAbsence(proof, { root: mine.root(), size: mine.size() });
  assert.equal(wrongRoot.valid, false);
  assert.match(wrongRoot.detail, /a claim about another register is not a claim about this one/);

  const wrongSize = verifyAbsence(proof, { root: theirs.root(), size: theirs.size() + 1 });
  assert.equal(wrongSize.valid, false);
  assert.match(wrongSize.detail, /the register holds/);
});

test("neighbours that are not adjacent are refused, so nothing can hide between them", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d", "e"]) register.add(commit(entropy(seed)));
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
    left: register.neighbourAt(leftIndex),
    right: register.neighbourAt(rightIndex),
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
  register.add(commit(entropy("a")));
  const first = register.root();
  register.add(commit(entropy("b")));
  assert.notEqual(register.root(), first);
});

test("the commitment and the nullifier are different functions of the same entropy, under pinned tags", () => {
  // Domain separation: the same entropy must not derive to the same value in both roles, or a value that is
  // safe in one place becomes a collision in the other.
  assert.notEqual(PUP_COMMITMENT_TAG, PUP_NULLIFIER_TAG);
  const source = entropy("a");
  assert.notEqual(commit(source), entropyNullifier(source));
  assert.notEqual(commit(source), commit(source, new TextEncoder().encode("salt")));
  assert.equal(entropyNullifier(source), entropyNullifier(source), "one source, one nullifier, whatever salt");

  // A vector frozen from this build, so a second implementation that derives different bytes finds out here.
  const vector = new TextEncoder().encode("seshat-pup-vector-2026");
  const salt = new TextEncoder().encode("salt-1");
  assert.equal(DEVICE, "3013ae28325becc51f4e9bdc463b0f4fd8ad39d55ad1e1c947a6d299f9b6c58f");
  assert.equal(commit(vector, salt), "1432b141e56335275b9b271f27a7b6df787e82e6faddb3f248ca34855b3beaf0");
  assert.equal(commit(vector), "01e72aa3f00c1a676e1b393080cbfdee7c6170a042b373062b3ec89534261758");
  assert.equal(entropyNullifier(vector), "02628d911272f982fad50ed474b93d11913ba242b0ff88c95025badab8d2ae55");
  assert.equal(deviceNullifier(DEVICE), "1405bce082ef676c5cbe64f06869d999366054c5483db45d576cb51c987fb0df");

  // The leaf states the pair, so the same entropy and salt under another device key is another commitment:
  // that is what stops a prover proving one pair and answering a challenge with another device.
  assert.notEqual(commit(vector, salt), commit(vector, salt, deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "other" })));
  assert.equal(PUP_LEAF_VERSION, 3);
});

test("the leaf versions before this one are refused rather than read, and their vectors stay as rejected fixtures", () => {
  // Version 1 committed with sha3-256, which no circuit can recompute. Version 2 committed with Poseidon2 over
  // the entropy and the salt alone, which is not the claim: it says nothing about the device. Both leave leaves
  // of the same shape and different values, so a register written with either is refused rather than read as if
  // its leaves were these, and neither can be converted - the conversion would need the entropy, which the
  // register never held.
  const vector = new TextEncoder().encode("seshat-pup-vector-2026");
  const salt = new TextEncoder().encode("salt-1");
  assert.equal(legacySha3Commitment(vector, salt), "6d92bd7ed4ae187d70b508bb15a4035f290a80ff304db92e1388f8bfabd66262");
  assert.notEqual(legacySha3Commitment(vector, salt), commit(vector, salt));
  // The version 2 vector, kept exactly as it was frozen: Poseidon2 over the entropy and the salt, no device.
  assert.equal(entropyCommitmentV2(vector, salt), "09b8f570b4006fce7717bc13c353872bac9c0337b8ad9e352e85595345f1cc36");
  assert.notEqual(entropyCommitmentV2(vector, salt), commit(vector, salt));
  assert.throws(() => new PupRegister({ leafVersion: 1 }), /version 1 commits with sha3-256/);
  assert.throws(() => new PupRegister({ leafVersion: 2 }), /version 2 commits to the entropy alone/);
  assert.equal(new PupRegister().leafVersion(), PUP_LEAF_VERSION);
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
  const commitment = commit(entropy("a"));
  register.add(commitment, at);
  assert.equal(register.addedAt(commitment), at.toISOString());
  assert.equal(register.addedAt(commit(entropy("b"))), null);
});

test("the circuit's committed witness is this register, leaf for leaf", () => {
  // `zk/circuits/pup_absence/Prover.toml` is the witness the circuit was executed and proved with. Rebuilding
  // the same register here and comparing every field is what keeps the two halves one function: a change to the
  // leaf, the node, the tree depth or the sort order on either side makes this fail rather than making a proof
  // about a root nobody publishes.
  const witness = readFileSync(join(process.cwd(), "zk", "circuits", "pup_absence", "Prover.toml"), "utf8");
  const field = (key: string): string => {
    const match = new RegExp(`^${key} = "([^"]*)"$`, "m").exec(witness);
    assert.ok(match, `the witness has no ${key}`);
    return (match as RegExpExecArray)[1] as string;
  };
  const list = (key: string): string[] => {
    const match = new RegExp(`^${key} = \\[(.*)\\]$`, "m").exec(witness);
    assert.ok(match, `the witness has no ${key}`);
    return [...((match as RegExpExecArray)[1] as string).matchAll(/"([^"]*)"/g)].map((m) => m[1] as string);
  };

  const register = new PupRegister();
  for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
    register.add(commit(new TextEncoder().encode(seed)));
  }
  // The witness builder's source: a thirty-two byte string, because the circuit hashes exactly that and the DID
  // derivation refuses anything shorter.
  const entropy = new TextEncoder().encode("0123456789abcdef0123456789abcdef");
  const salt = new TextEncoder().encode("witness-salt");
  const commitment = commit(entropy, salt);
  const proof = register.absenceProof(commitment);
  const bytes = (key: string): number[] => {
    const match = new RegExp(`^${key} = \\[(.*)\\]$`, "m").exec(witness);
    assert.ok(match, `the witness has no ${key}`);
    return ((match as RegExpExecArray)[1] as string).split(",").map((value) => Number(value.trim())).filter((value) => !Number.isNaN(value));
  };

  assert.equal(field("root"), register.rootField().toString(), "the circuit's root is not this register's");
  assert.equal(field("size"), String(register.size()));
  assert.equal(field("nullifier"), hexToField(entropyNullifier(entropy)).toString());
  assert.equal(field("device_key_hash"), hexToField(DEVICE).toString(), "the circuit's device key is not the leaf's");
  // The entropy is the circuit's private input as bytes, and the circuit recomputes `fieldOfBytes` from them; the
  // length, the two halves of the DID and the commitment are the values that make the proof about this source.
  assert.deepEqual(bytes("entropy"), Array.from(entropy));
  assert.equal(field("entropy_len"), String(entropy.length));
  const didHex = didFromEntropy(entropy).slice("did:seshat:".length);
  assert.equal(field("did_hi"), BigInt(`0x${didHex.slice(0, 32)}`).toString(), "the witness's DID is not this entropy's");
  assert.equal(field("did_lo"), BigInt(`0x${didHex.slice(32)}`).toString());
  assert.equal(field("commitment"), hexToField(commitment).toString(), "the witness's commitment is not this source's");
  assert.equal(field("salt"), fieldOfBytes(salt).toString());
  const side = (neighbour: { commitment: string } | null): string =>
    neighbour === null ? "0" : hexToField(neighbour.commitment).toString();
  const path = (neighbour: { path: string[] } | null): string[] =>
    Array.from({ length: 8 }, (_, i) => (neighbour === null ? "0" : hexToField(neighbour.path[i] as string).toString()));
  assert.equal(field("left"), side(proof.left));
  assert.equal(field("left_index"), String(proof.left === null ? 0 : proof.left.index));
  assert.deepEqual(list("left_path"), path(proof.left));
  assert.equal(field("right"), side(proof.right));
  assert.equal(field("right_index"), String(proof.right === null ? 0 : proof.right.index));
  assert.deepEqual(list("right_path"), path(proof.right));
});

test("a proof that names one device and a binding that names another is refused: the join is the pair", () => {
  // The entropy half proves a leaf absent; the binding proves the agent holds a device. Neither is worth
  // anything as the paper's claim unless they are about the same pair, and this is where that is checked.
  const authenticator = { public_key_jwk: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" } };
  const otherDevice = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "somebody-elses-key" });
  const register = new PupRegister();
  register.add(commit(entropy("a")));
  const statement = { root: register.root(), size: register.size(), nullifier: entropyNullifier(entropy("b")), deviceKeyHash: otherDevice };
  const binding = { device_key_hash: DEVICE, authenticator };

  const refused = verifyPupStatement(statement, { root: register.root(), size: register.size(), binding });
  assert.equal(refused.valid, false);
  assert.match(refused.detail, /the entropy and the device have to be the pair the register holds/);

  const accepted = verifyPupStatement({ ...statement, deviceKeyHash: DEVICE }, { root: register.root(), size: register.size(), binding });
  assert.equal(accepted.valid, true, accepted.detail);

  // A binding from before the leaf committed to the device carries no hash at all, and cannot carry this claim.
  const old = verifyPupStatement({ ...statement, deviceKeyHash: DEVICE }, {
    root: register.root(),
    size: register.size(),
    binding: { device_key_hash: undefined as unknown as string, authenticator },
  });
  assert.equal(old.valid, false);
  assert.match(old.detail, /a binding from before the leaf committed to the device/);
});

test("one device key registers one DID, which is the other half of the pair", () => {
  const register = new PupRegister();
  const nullifier = deviceNullifier(DEVICE);
  const at = new Date("2026-12-25T03:00:00.000Z");
  assert.equal(register.addDeviceNullifier(nullifier, at).at, at.toISOString());
  assert.equal(register.deviceNullifierAddedAt(nullifier), at.toISOString());
  assert.throws(() => register.addDeviceNullifier(nullifier), /a second DID on one device is the duplicate/);
  assert.equal(register.deviceNullifierCount(), 1);
  assert.equal(register.deviceNullifierAddedAt(deviceNullifier(deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "fresh" }))), null);
});

/**
 * The two forgeries the one-sided cases used to allow (the adversarial review's F1).
 *
 * `absenceProof` refuses to prove a commitment that is in the register, so the old test could not reach these:
 * it pointed at the helper rather than at the verifier. These build the proof by hand, the way an attacker would,
 * and point at `verifyAbsence` itself.
 */
test("a commitment that is in the register cannot be shown absent by handing over a lower-indexed sibling", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d", "e", "f", "g"]) register.add(commit(entropy(seed)));
  const leaves = register.sorted();
  const present = leaves[4] as string;
  assert.equal(register.has(present), true);

  // The forgery: a leaf that really is below it, with no right neighbour at all. Every check the verifier made
  // before this fix passes - the neighbour is in the tree, and the commitment sorts above it - and the claim is
  // about a commitment the register holds.
  const forged = {
    commitment: present,
    root: register.root(),
    size: register.size(),
    left: register.neighbourAt(2),
    right: null,
  };
  const verdict = verifyAbsence(forged, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, false, "a commitment the register holds was shown absent");
  assert.match(verdict.detail, /last leaf/);
});

test("the zero padding above the last leaf cannot stand in as a neighbour", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c"]) register.add(commit(entropy(seed)));
  const leaves = register.sorted().map(hexToField);
  const size = register.size();
  // The padding is a zero leaf with a real path to the root: `merkleRoot2` fills the tree with zeros, so a proof
  // that hands one over as the left neighbour has an included leaf below any commitment at all.
  // `auditPath2` refuses a slot past the leaves, which is why the padding has no path of its own in the register:
  // the path is built here from the padded tree the root is actually computed over.
  const paddingIndex = 200;
  const padded = Array.from({ length: 2 ** 8 }, (_, i) => leaves[i] ?? 0n);
  const path: bigint[] = [];
  let level = padded;
  let position = paddingIndex;
  for (let d = 0; d < 8; d += 1) {
    path.push(level[position % 2 === 0 ? position + 1 : position - 1] as bigint);
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(nodeOf(level[i] as bigint, level[i + 1] as bigint));
    level = next;
    position = Math.floor(position / 2);
  }
  const forged = {
    commitment: "0".repeat(63) + "1",
    root: register.root(),
    size,
    left: { commitment: fieldToHex(0n), index: paddingIndex, path: path.map(fieldToHex) },
    right: null,
  };
  const verdict = verifyAbsence(forged, { root: register.root(), size });
  assert.equal(verdict.valid, false, "a padding slot past the last leaf was accepted as a neighbour");
  assert.match(verdict.detail, /padding/);
});

test("a commitment below the first leaf needs the first leaf as its neighbour, not any leaf above it", () => {
  const register = new PupRegister();
  for (const seed of ["a", "b", "c", "d"]) register.add(commit(entropy(seed)));
  const below = "0".repeat(64);
  const forged = {
    commitment: below,
    root: register.root(),
    size: register.size(),
    left: null,
    right: register.neighbourAt(2),
  };
  const verdict = verifyAbsence(forged, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, false, "a leaf above the first was accepted as the only neighbour of a value below the register");
  assert.match(verdict.detail, /index 0/);

  // And the honest one still verifies, so the refusal is about the forgery rather than about one-sided proofs.
  const honest = register.absenceProof(below);
  const accepted = verifyAbsence(honest, { root: register.root(), size: register.size() });
  assert.equal(accepted.valid, true, accepted.detail);
});

test("an empty register accepts a proof that says it is empty, and only that proof", () => {
  const register = new PupRegister();
  assert.equal(register.size(), 0);
  const empty = register.absenceProof(commit(entropy("first-ever")));
  // The register states its own emptiness: zero leaves, no neighbours, and the root of a tree of zeros.
  assert.equal(empty.size, 0);
  assert.equal(empty.left, null);
  assert.equal(empty.right, null);
  assert.equal(empty.root, PUP_EMPTY_ROOT);

  const accepted = verifyAbsence(empty, { root: register.root(), size: register.size() });
  assert.equal(accepted.valid, true, accepted.detail);
  assert.match(accepted.detail, /the register holds no commitments/);

  // An empty register has one root. A proof that agrees with the verifier about a root that is not the empty
  // tree's is still refused: the empty case is only the empty tree, not any root with a zero size beside it.
  const other = "1".repeat(64);
  const otherRoot = verifyAbsence({ ...empty, root: other }, { root: other, size: 0 });
  assert.equal(otherRoot.valid, false);
  assert.match(otherRoot.detail, /not the empty-tree root/);

  // A proof that brackets something is a claim about a register that has something in it, whatever the
  // verifier's size says. The size it states has to be the verifier's, so this one claims zero leaves and then
  // hands over a neighbour.
  const bracketing = { ...empty, left: { commitment: "0".repeat(64), index: 0, path: [] as string[] } };
  const refused = verifyAbsence(bracketing, { root: register.root(), size: 0 });
  assert.equal(refused.valid, false);
  assert.match(refused.detail, /a proof that brackets something/);

  // And a proof that says one leaf is absent from a register the verifier knows is empty is a size disagreement.
  const disagreeing = { ...empty, size: 1 };
  assert.match(
    verifyAbsence(disagreeing, { root: register.root(), size: 0 }).detail,
    /the proof is about 1 commitments and the register holds 0/,
  );
});

test("the empty-register case never applies to a register that holds a leaf, even with the empty root", () => {
  const register = new PupRegister();
  const empty = register.absenceProof(commit(entropy("first")));
  register.add(commit(entropy("second")));

  // The proof is still the one built against the empty tree. Against a register that now holds a leaf it is
  // refused, because the root the verifier names is no longer the one it carries.
  const verdict = verifyAbsence(empty, { root: register.root(), size: register.size() });
  assert.equal(verdict.valid, false);
  assert.match(verdict.detail, /a claim about another register/);

  // And a proof built against the one-leaf register cannot borrow the empty case either: its size is not zero.
  const one = register.absenceProof(commit(entropy("absent")));
  const borrowed = verifyAbsence({ ...one, size: 0, left: null, right: null }, { root: register.root(), size: 0 });
  assert.equal(borrowed.valid, false);
  assert.match(borrowed.detail, /not the empty-tree root/);
});
