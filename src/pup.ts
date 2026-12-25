// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Proof of Unique Possession, the half a register can hold (R-063, SPEC §12.60).
 *
 * KRS-006 §5.3 defines PUP as a ZK-SNARK over `(entropy_source, hardware_binding)` whose statement is "no
 * prior DID from the same source": the proof shows a registrar that a new DID's entropy was never used for a
 * registered one, without revealing the entropy. The paper's proof is checked against something - the
 * registrar's record of what it has registered - and that is what this module builds.
 *
 * **A claim about history needs a record to be a claim about.** "This entropy was never used before" is
 * unfalsifiable against the prover's own word: an agent that reused its entropy and says it did not is
 * indistinguishable from one that did not, unless the statement is checked against a named set of commitments
 * that somebody else holds. So the register is the artefact: a sorted set of entropy commitments, one per
 * registered DID, published as a Merkle root a verifier names.
 *
 * **The entropy never leaves the agent.** What the register holds is `sha3-256(entropy)` - a commitment. A
 * second DID built on the same entropy produces the same commitment, which the register refuses; a different
 * entropy produces a different one. The commitment is what a non-membership proof is about, and it is the
 * only thing the registry ever sees.
 *
 * **Non-membership, without the proof system.** The set is sorted, so absence is shown by two neighbours:
 * the largest commitment below this one and the smallest above it, each with an inclusion proof against the
 * published root. A verifier checks both inclusions and the ordering and learns that nothing sits at this
 * position. The ZK half - proving that without revealing which commitment it is - is the circuit, and it
 * proves exactly this statement against exactly this root.
 *
 * **What the proof is only as complete as.** The register it is checked against. An agent that registers at a
 * second registry, or before this one existed, is absent from this root and the proof is true about a set
 * that does not contain it. §12.60 says so, and the row says so: the claim is "not in this register", never
 * "never used anywhere".
 */

import { sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";
import { auditPath, merkleRoot, verifyInclusion } from "./log.js";

/**
 * The tags the two hashes are derived under, pinned so a second implementation derives the same values.
 *
 * The commitment and the nullifier are different functions of the same entropy, and domain separation is what
 * keeps a value that is safe in one place from being a collision in the other. The tags are part of the wire:
 * changing either one changes every commitment and every nullifier ever derived.
 */
export const PUP_COMMITMENT_TAG = "seshat/pup/commitment/v1";
export const PUP_NULLIFIER_TAG = "seshat/pup/nullifier/v1";

/**
 * The commitment a DID's entropy source is registered under: `sha3-256(tag, entropy, salt)`.
 *
 * The salt is what keeps the commitment from being a second name for the entropy: two DIDs built from one
 * source commit differently, so the public set says nothing about which DIDs share a source. The nullifier is
 * what links them, and it is the registry's to hold rather than the register's to publish.
 */
export function entropyCommitment(entropy: Uint8Array, salt: Uint8Array = new Uint8Array()): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  if (!(salt instanceof Uint8Array)) throw new PassportError("a salt is a byte string, empty when none is given");
  const input = Buffer.concat([Buffer.from(PUP_COMMITMENT_TAG, "utf8"), Buffer.from([0]), Buffer.from(entropy), Buffer.from([0]), Buffer.from(salt)]);
  return sha3_256Hex(input.toString("base64url"));
}

/**
 * The nullifier the registry records: `sha3-256(tag, entropy)`, and the same value whatever salt was used.
 *
 * One entropy source, one nullifier. That is what lets a registry refuse a second DID from a source it has
 * already seen while the commitment that was proved absent stays private. The circuit binds this to the same
 * entropy the commitment was built from, so a prover cannot present a nullifier unrelated to what it proved.
 */
export function entropyNullifier(entropy: Uint8Array): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  const input = Buffer.concat([Buffer.from(PUP_NULLIFIER_TAG, "utf8"), Buffer.from([0]), Buffer.from(entropy)]);
  return sha3_256Hex(input.toString("base64url"));
}

/** One neighbour of the position an absent commitment would occupy. */
export interface AbsenceNeighbour {
  commitment: string;
  index: number;
  path: string[];
}

/** A statement that a commitment is absent from a register with a stated root and size. */
export interface AbsenceProof {
  /** The commitment being shown absent. In the ZK half this stays private; here it is what is checked. */
  commitment: string;
  root: string;
  size: number;
  /** The largest commitment below it, or null when it sorts before every leaf. */
  left: AbsenceNeighbour | null;
  /** The smallest commitment above it, or null when it sorts after every leaf. */
  right: AbsenceNeighbour | null;
}

/**
 * The registry's set of entropy commitments.
 *
 * Sorted, so absence has neighbours; rooted, so a verifier can name what it is checking against. A duplicate
 * is refused at the point it is presented, which is the one thing the register can enforce without a proof:
 * the same entropy twice is the same commitment twice.
 */
export class PupRegister {
  private readonly commitments: string[] = [];
  private readonly commitmentTimes = new Map<string, string>();
  private readonly nullifiers = new Map<string, string>();

  /**
   * Record a nullifier, and when. A nullifier already held is refused: that is a second DID on the same
   * entropy, which is the duplicate this mechanism exists to catch.
   *
   * The time is recorded because it cannot be added later without ambiguity: an agent registered before this
   * register existed is distinguishable from one that never registered at all, and a proof can say which kind
   * of absence it is showing.
   */
  addNullifier(nullifier: string, at: Date = new Date()): { added: boolean; at: string } {
    if (!/^[A-Za-z0-9_-]{16,}$/.test(nullifier)) {
      throw new PassportError(`a nullifier is a hash, got ${JSON.stringify(nullifier)}`);
    }
    const existing = this.nullifiers.get(nullifier);
    if (existing !== undefined) {
      throw new PassportError(
        `this entropy source is already registered, as nullifier ${nullifier} at ${existing}: a second DID on the same source is the duplicate the register exists to refuse`,
        ["PUP is a claim about history, and a register that accepted the same nullifier twice would have no history to be about"],
      );
    }
    const stamp = at.toISOString();
    this.nullifiers.set(nullifier, stamp);
    return { added: true, at: stamp };
  }

  /** When a nullifier was recorded, or null when it never was. */
  nullifierAddedAt(nullifier: string): string | null {
    return this.nullifiers.get(nullifier) ?? null;
  }

  nullifierCount(): number {
    return this.nullifiers.size;
  }

  /** Add a commitment to the public set, and note when. A commitment already present is refused. */
  add(commitment: string, at: Date = new Date()): { added: boolean; index: number } {
    if (!/^[A-Za-z0-9_-]{16,}$/.test(commitment)) {
      throw new PassportError(`a commitment is a hash, got ${JSON.stringify(commitment)}`);
    }
    const existing = this.commitments.indexOf(commitment);
    if (existing >= 0) {
      throw new PassportError(
        `this entropy source is already registered as commitment ${commitment}: a second DID on the same source is the duplicate the register exists to refuse`,
        ["PUP is a claim about history, and a register that accepted the same commitment twice would have no history to be about"],
      );
    }
    this.commitments.push(commitment);
    this.commitments.sort();
    this.commitmentTimes.set(commitment, at.toISOString());
    return { added: true, index: this.commitments.indexOf(commitment) };
  }

  /** The published root a verifier names. */
  root(): string {
    return merkleRoot(this.sorted());
  }

  size(): number {
    return this.commitments.length;
  }

  /** The commitments, sorted. A verifier that holds this list can check a proof without the root's help. */
  sorted(): string[] {
    return [...this.commitments].sort();
  }

  has(commitment: string): boolean {
    return this.commitments.includes(commitment);
  }

  /** When a commitment entered the public set, or null when it is not in it. */
  addedAt(commitment: string): string | null {
    return this.commitmentTimes.get(commitment) ?? null;
  }

  /**
   * The neighbours that show a commitment absent.
   *
   * Refuses when the commitment is present: absence is not a thing to prove about a leaf that is there.
   */
  absenceProof(commitment: string): AbsenceProof {
    if (this.has(commitment)) {
      throw new PassportError(`${commitment} is in this register, so it cannot be shown absent`);
    }
    const leaves = this.sorted();
    const root = merkleRoot(leaves);
    let leftIndex = -1;
    for (let index = 0; index < leaves.length; index += 1) {
      if ((leaves[index] as string) < commitment) leftIndex = index;
    }
    const rightIndex = leftIndex + 1 < leaves.length ? leftIndex + 1 : -1;
    const neighbour = (index: number): AbsenceNeighbour | null =>
      index < 0 ? null : { commitment: leaves[index] as string, index, path: auditPath(index, leaves) };
    return {
      commitment,
      root,
      size: leaves.length,
      left: neighbour(leftIndex),
      right: neighbour(rightIndex),
    };
  }
}

/**
 * Check an absence proof against the root a verifier names.
 *
 * Two inclusions and one ordering, and nothing else: each neighbour must be in the tree the verifier expects,
 * the neighbours must be adjacent in sorted order, and the commitment must fall strictly between them (or
 * before the first, or after the last, when a side is empty). A proof whose root is another registry's is
 * refused, because the claim is about this register.
 */
export function verifyAbsence(proof: AbsenceProof, options: { root: string; size: number }): { valid: boolean; detail: string } {
  if (proof.root !== options.root) {
    return { valid: false, detail: `the proof is about root ${proof.root}, and this verifier names ${options.root}: a claim about another register is not a claim about this one` };
  }
  if (proof.size !== options.size) {
    return { valid: false, detail: `the proof is about ${proof.size} commitments and the register holds ${options.size}` };
  }
  if (proof.left === null && proof.right === null) {
    return { valid: false, detail: "a proof with no neighbour at all is a claim about an empty register: register the commitment instead of proving it absent" };
  }
  for (const side of [proof.left, proof.right]) {
    if (side === null) continue;
    const included = verifyInclusion({ index: side.index, size: options.size, leaf: side.commitment, path: side.path, root: options.root });
    if (!included) return { valid: false, detail: `the ${side === proof.left ? "left" : "right"} neighbour ${side.commitment} is not in the tree at index ${side.index}` };
  }
  if (proof.left !== null && proof.right !== null) {
    if (!(proof.left.index + 1 === proof.right.index)) {
      return { valid: false, detail: `the neighbours are at ${proof.left.index} and ${proof.right.index}: they are not adjacent, so something could sit between them` };
    }
    if (!(proof.left.commitment < proof.commitment && proof.commitment < proof.right.commitment)) {
      return { valid: false, detail: "the commitment does not sort between its neighbours" };
    }
  }
  if (proof.left === null && proof.right !== null && !(proof.commitment < proof.right.commitment)) {
    return { valid: false, detail: "the commitment does not sort before the first leaf" };
  }
  if (proof.right === null && proof.left !== null && !(proof.commitment > proof.left.commitment)) {
    return { valid: false, detail: "the commitment does not sort after the last leaf" };
  }
  return { valid: true, detail: `the commitment is absent from a register of ${options.size} commitments at root ${options.root}` };
}
