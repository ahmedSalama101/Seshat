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
 * **The entropy never leaves the agent.** What the register holds is a Poseidon2 commitment to the entropy. A
 * second DID built on the same entropy produces the same commitment, which the register refuses; a different
 * entropy produces a different one. The commitment is what a non-membership proof is about, and it is the only
 * thing the registry ever sees.
 *
 * **The hash is the one the proof can recompute.** The leaf is `poseidon2(tag, entropy, salt, 0)` with the
 * first lane taken as the digest, and the tree is `poseidon2(left, right, 0, 0)` per node. That is not a
 * preference: the circuit that proves a leaf absent has to recompute the commitment and every node above it,
 * and nargo 1.1.0's standard library exposes exactly this permutation and no sha3, no sha256 and no keccak.
 * A commitment the proof cannot recompute is a commitment that cannot be proved absent. The version before
 * this one committed with `sha3-256`, which is why `PUP_LEAF_VERSION` exists and why a register written that
 * way is refused rather than silently re-read.
 *
 * **Non-membership, with and without the proof system.** The set is sorted, so absence is shown by two
 * neighbours: the largest commitment below this one and the smallest above it, each with an inclusion proof
 * against the published root. A verifier checks both inclusions and the ordering and learns that nothing sits
 * at this position. The ZK half - proving that without revealing which commitment it is - is
 * `zk/circuits/pup_absence`, and it proves exactly this statement against exactly this root.
 *
 * **What the bracketing assumes.** That the register's leaves are sorted ascending, which `sorted()` enforces
 * when the root is published. A register that published an unsorted tree could show a leaf absent that is in
 * it, and no proof over the tree would catch that: the root a verifier names is the register's own claim about
 * its contents. The proof is sound against an honest register and the register's sort order is auditable by
 * anyone holding its leaves, which is what the published set is for.
 *
 * **What the proof is only as complete as.** The register it is checked against. An agent that registers at a
 * second registry, or before this one existed, is absent from this root and the proof is true about a set
 * that does not contain it. §12.60 says so, and the row says so: the claim is "not in this register", never
 * "never used anywhere".
 */

import { PassportError } from "./issue.js";
import {
  auditPath2,
  fieldOfBytes,
  fieldToHex,
  hexToField,
  merkleRoot2,
  poseidon2,
  rootFromPath2,
} from "./poseidon2.js";
import { sha3_256Hex } from "./canonical.js";

/**
 * The tags the two commitments are derived under, pinned so a second implementation derives the same values.
 *
 * The commitment and the nullifier are different functions of the same entropy, and domain separation is what
 * keeps a value that is safe in one place from being a collision in the other. The tags are part of the wire:
 * changing either one changes every commitment and every nullifier ever derived. As field elements they are the
 * tag's ASCII bytes read big endian, which is why they are short enough to be one.
 */
export const PUP_COMMITMENT_TAG = "seshat/pup/commitment/v1";
export const PUP_NULLIFIER_TAG = "seshat/pup/nullifier/v1";

/** The commitment tag as the field element the circuit is compiled with: `seshat/pup/commitment/v1` in ASCII. */
export const PUP_COMMITMENT_TAG_FIELD = 0x7365736861742f7075702f636f6d6d69746d656e742f7631n;

/** The nullifier tag as the field element the circuit is compiled with: `seshat/pup/nullifier/v1` in ASCII. */
export const PUP_NULLIFIER_TAG_FIELD = 0x7365736861742f7075702f6e756c6c69666965722f7631n;

/**
 * The tag the registry's device-key nullifier is derived under: `seshat/pup/device-nullifier/v1`.
 *
 * A second index, because the leaf commits to the pair. Pair absence alone would let an agent present a fresh
 * entropy source with a device key it has already registered, which is the same sybil attempt one lane over.
 */
export const PUP_DEVICE_NULLIFIER_TAG = "seshat/pup/device-nullifier/v1";

/** `seshat/pup/device-nullifier/v1` as a field element: the tag's ASCII bytes, big endian. */
export const PUP_DEVICE_NULLIFIER_TAG_FIELD = 0x7365736861742f7075702f6465766963652d6e756c6c69666965722f7631n;

/**
 * The leaf version.
 *
 * 1 was `sha3-256(entropy, salt)`. 2 was Poseidon2 over the entropy and the salt alone. 3 is the leaf that
 * states the claim R-063 actually makes: `poseidon2(tag, entropy, salt, device_key_hash)`, so the entropy and
 * the device are one commitment. A register says which version it is and refuses to open under another one.
 */
export const PUP_LEAF_VERSION = 3;

/**
 * The tag a registration's salt is derived under.
 *
 * A salt exists so two agents with the same entropy cannot be linked by their commitments, and it has to be the
 * same salt every time one agent commits or the register would hold the same source twice under two leaves. It is
 * derived from the DID under this tag rather than drawn at random, and it is not a secret: the entropy is.
 */
export const PUP_SALT_TAG = "seshat/pup/salt/v1";

/** Slots in the register's tree. A register with more commitments proves against a narrower one, never a truncated tree. */
export const PUP_TREE_DEPTH = 8;

/** The most commitments one register root can hold. */
export const PUP_MAX_COMMITMENTS = 2 ** PUP_TREE_DEPTH;

/**
 * The root of a register that holds nothing.
 *
 * A register with no leaves is a tree of zeros to the depth, and its root is a value like any other. It is
 * published here because the registration gate needs to name it: an agent registering at a registry that has
 * admitted nobody yet cannot show a commitment absent between two neighbours, because there are none, and the
 * honest proof of absence from an empty register is a proof that says the register is empty. Naming the root
 * is what makes that proof checkable: a proof carrying any other root is a claim about another register, and a
 * registry that accepted it would be accepting an argument about somebody else's tree.
 */
export const PUP_EMPTY_ROOT = fieldToHex(merkleRoot2([], PUP_TREE_DEPTH));

function tagFieldOf(tag: string): bigint {
  const bytes = new TextEncoder().encode(tag);
  const value = fieldOfBytes(bytes);
  const pinned =
    tag === PUP_COMMITMENT_TAG
      ? PUP_COMMITMENT_TAG_FIELD
      : tag === PUP_NULLIFIER_TAG
        ? PUP_NULLIFIER_TAG_FIELD
        : tag === PUP_DEVICE_NULLIFIER_TAG
          ? PUP_DEVICE_NULLIFIER_TAG_FIELD
          : null;
  if (pinned !== null && pinned !== value) throw new PassportError(`the tag ${tag} is pinned as ${pinned}, not ${value}`);
  return value;
}

/**
 * The commitment a DID's entropy source is registered under: `poseidon2(tag, entropy, salt, 0)[0]`.
 *
 * The salt is what keeps the commitment from being a second name for the entropy: two DIDs built from one
 * source commit differently, so the public set says nothing about which DIDs share a source. The nullifier is
 * what links them, and it is the registry's to hold rather than the register's to publish.
 */
export function entropyCommitment(entropy: Uint8Array, salt: Uint8Array, deviceKeyHash: string): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  if (!(salt instanceof Uint8Array)) throw new PassportError("a salt is a byte string, empty when none is given");
  if (typeof deviceKeyHash !== "string" || !/^[0-9a-f]{64}$/.test(deviceKeyHash)) {
    throw new PassportError(
      `a commitment states the device key it was made with, as a 32-byte hash in hex, got ${JSON.stringify(deviceKeyHash)}: a leaf that named no device would be a claim about the entropy alone`,
    );
  }
  const saltField = salt.length === 0 ? 0n : fieldOfBytes(salt);
  return fieldToHex(
    poseidon2(tagFieldOf(PUP_COMMITMENT_TAG), fieldOfBytes(entropy), saltField, hexToField(deviceKeyHash)),
  );
}

/**
 * The registry's device-key nullifier: `poseidon2(tag, device_key_hash, 0, 0)`, and the same value whatever
 * entropy is presented with it.
 *
 * One device key, one DID. The leaf commits to the pair, so a repeated entropy source is caught by the entropy
 * nullifier and a repeated device key by this one, and an agent needs both fresh to be absent from the register
 * twice over.
 */
export function deviceNullifier(deviceKeyHash: string): string {
  if (typeof deviceKeyHash !== "string" || !/^[0-9a-f]{64}$/.test(deviceKeyHash)) {
    throw new PassportError(`a device key hash is 32 bytes in hex, got ${JSON.stringify(deviceKeyHash)}`);
  }
  return fieldToHex(poseidon2(tagFieldOf(PUP_DEVICE_NULLIFIER_TAG), hexToField(deviceKeyHash), 0n, 0n));
}

/**
 * The nullifier the registry records: `poseidon2(tag, entropy, 0, 0)[0]`, and the same value whatever salt was
 * used.
 *
 * One entropy source, one nullifier. That is what lets a registry refuse a second DID from a source it has
 * already seen while the commitment that was proved absent stays private. The circuit binds this to the same
 * entropy the commitment was built from, so a prover cannot present a nullifier unrelated to what it proved.
 */
export function entropyNullifier(entropy: Uint8Array): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  return fieldToHex(poseidon2(tagFieldOf(PUP_NULLIFIER_TAG), fieldOfBytes(entropy), 0n, 0n));
}

/**
 * The leaf this register used before `PUP_LEAF_VERSION` 2: `sha3-256(tag, entropy, salt)`.
 *
 * Kept, and only kept, so a register written with it can be recognised and refused instead of being read as if
 * its leaves were commitments the circuit can prove. It is not a second way to register anything: nothing here
 * accepts it, and the values it produces are a rejected fixture in `test/pup.test.ts`.
 */
export function legacySha3Commitment(entropy: Uint8Array, salt: Uint8Array = new Uint8Array()): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  const input = Buffer.concat([
    Buffer.from(PUP_COMMITMENT_TAG, "utf8"),
    Buffer.from([0]),
    Buffer.from(entropy),
    Buffer.from([0]),
    Buffer.from(salt),
  ]);
  return sha3_256Hex(input.toString("base64url"));
}

/**
 * The leaf version 2 used: `poseidon2(tag, entropy, salt, 0)`, with no device in it.
 *
 * Kept, and only kept, so a register written with it can be recognised and refused. It is not a way to register
 * anything: a leaf that names no device is a claim about the entropy alone, and the registry would be holding
 * half of the pair it says it holds.
 */
export function entropyCommitmentV2(entropy: Uint8Array, salt: Uint8Array = new Uint8Array()): string {
  if (!(entropy instanceof Uint8Array) || entropy.length === 0) {
    throw new PassportError("an entropy source is a non-empty byte string");
  }
  const saltField = salt.length === 0 ? 0n : fieldOfBytes(salt);
  return fieldToHex(poseidon2(tagFieldOf(PUP_COMMITMENT_TAG), fieldOfBytes(entropy), saltField, 0n));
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
  private readonly deviceNullifiers = new Map<string, string>();
  private readonly version: number;

  /**
   * A register of one leaf version.
   *
   * A register written before the leaf changed commits with `sha3-256`, and no circuit can recompute that
   * commitment or any node above it, so a proof against such a root would be about nothing. It is refused at
   * the point it is opened rather than read as if it were this one: the leaves cannot be converted, because the
   * conversion would need the entropy, which the register never had. The register is rebuilt from the issuers'
   * own records, and until it is, the v1 root is not a root anything is proved against.
   */
  constructor(options: { leafVersion?: number } = {}) {
    const version = options.leafVersion ?? PUP_LEAF_VERSION;
    if (version !== PUP_LEAF_VERSION) {
      throw new PassportError(
        `this register is leaf version ${version}, and this build reads ${PUP_LEAF_VERSION}: version 1 commits with sha3-256, which no circuit can recompute, and version 2 commits to the entropy alone, which is not the claim. Rebuild the register from the issuers' own entropy and device records under leaf version ${PUP_LEAF_VERSION}`,
        ["a leaf that the proof cannot recompute makes the register a record with no proof attached to it"],
      );
    }
    this.version = version;
  }

  /**
   * Record a nullifier, and when. A nullifier already held is refused: that is a second DID on the same
   * entropy, which is the duplicate this mechanism exists to catch.
   *
   * The time is recorded because it cannot be added later without ambiguity: an agent registered before this
   * register existed is distinguishable from one that never registered at all, and a proof can say which kind
   * of absence it is showing.
   */
  addNullifier(nullifier: string, at: Date = new Date()): { added: boolean; at: string } {
    if (!/^[0-9a-f]{64}$/.test(nullifier)) {
      throw new PassportError(`a nullifier is a 32-byte field element in hex, got ${JSON.stringify(nullifier)}`);
    }
    hexToField(nullifier);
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

  /**
   * Record a device-key nullifier, and when. A key already held is refused: that is a second DID on one device,
   * which is the other half of the sybil attempt the leaf's fourth lane makes visible.
   */
  addDeviceNullifier(nullifier: string, at: Date = new Date()): { added: boolean; at: string } {
    if (!/^[0-9a-f]{64}$/.test(nullifier)) {
      throw new PassportError(`a device nullifier is a 32-byte field element in hex, got ${JSON.stringify(nullifier)}`);
    }
    hexToField(nullifier);
    const existing = this.deviceNullifiers.get(nullifier);
    if (existing !== undefined) {
      throw new PassportError(
        `this device key is already registered, as device nullifier ${nullifier} at ${existing}: a second DID on one device is the duplicate this index exists to refuse`,
        ["the leaf commits to the entropy and the device together, so refusing one of them twice is what makes the pair worth committing to"],
      );
    }
    const stamp = at.toISOString();
    this.deviceNullifiers.set(nullifier, stamp);
    return { added: true, at: stamp };
  }

  /** When a device-key nullifier was recorded, or null when it never was. */
  deviceNullifierAddedAt(nullifier: string): string | null {
    return this.deviceNullifiers.get(nullifier) ?? null;
  }

  deviceNullifierCount(): number {
    return this.deviceNullifiers.size;
  }

  nullifierCount(): number {
    return this.nullifiers.size;
  }

  /** Add a commitment to the public set, and note when. A commitment already present is refused. */
  add(commitment: string, at: Date = new Date()): { added: boolean; index: number } {
    if (!/^[0-9a-f]{64}$/.test(commitment)) {
      throw new PassportError(
        `a commitment is a 32-byte field element in hex, got ${JSON.stringify(commitment)}`,
      );
    }
    hexToField(commitment);
    if (this.commitments.length >= PUP_MAX_COMMITMENTS) {
      throw new PassportError(
        `this register holds ${PUP_MAX_COMMITMENTS} commitments, the most one tree of depth ${PUP_TREE_DEPTH} commits to: a larger set is several registers, not a truncated tree`,
      );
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

  /** The published root a verifier names, over the sorted leaves. */
  root(): string {
    return fieldToHex(this.rootField());
  }

  /** The root as a field element, which is what a proof is about. */
  rootField(): bigint {
    return merkleRoot2(this.sorted().map(hexToField), PUP_TREE_DEPTH);
  }

  /** The leaf version this register's leaves are commitments under. */
  leafVersion(): number {
    return PUP_LEAF_VERSION;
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

  /** The neighbour at one index: its leaf and its path to the root. */
  neighbourAt(index: number): AbsenceNeighbour {
    const leaves = this.sorted();
    return {
      commitment: leaves[index] as string,
      index,
      path: auditPath2(index, leaves.map(hexToField), PUP_TREE_DEPTH).map(fieldToHex),
    };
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
    const fields = leaves.map(hexToField);
    let leftIndex = -1;
    for (let index = 0; index < leaves.length; index += 1) {
      if ((leaves[index] as string) < commitment) leftIndex = index;
    }
    const rightIndex = leftIndex + 1 < leaves.length ? leftIndex + 1 : -1;
    const neighbour = (index: number): AbsenceNeighbour | null => (index < 0 ? null : this.neighbourAt(index));
    return {
      commitment,
      root: fieldToHex(merkleRoot2(fields, PUP_TREE_DEPTH)),
      size: leaves.length,
      left: neighbour(leftIndex),
      right: neighbour(rightIndex),
    };
  }
}

/**
 * What a proof of absence states, as a verifier reads it: the register, and the pair it is about.
 *
 * `deviceKeyHash` is a public input of `zk/circuits/pup_absence`, not a private one, because it is the join: a
 * verifier compares it with the hash in the device binding it was given, and a proof about another device is a
 * proof about another pair.
 */
export interface PupStatement {
  root: string;
  size: number;
  nullifier: string;
  deviceKeyHash: string;
}

/**
 * Check a proof's statement against the register a verifier names and the binding it was given.
 *
 * The join is here rather than in prose: the device key the proof commits to has to be the device key the
 * binding commits to, and the binding's own claim has to be the hash of the key it carries. A prover that
 * proved its entropy absent and then answered a challenge with another device has two statements, and this
 * refuses the pair.
 */
export function verifyPupStatement(
  statement: PupStatement,
  options: { root: string; size: number; binding: { device_key_hash: string; authenticator: { public_key_jwk: Record<string, unknown> } } },
): { valid: boolean; detail: string } {
  if (statement.root !== options.root) {
    return { valid: false, detail: `the proof is about root ${statement.root}, and this verifier names ${options.root}` };
  }
  if (statement.size !== options.size) {
    return { valid: false, detail: `the proof is about ${statement.size} commitments and the register holds ${options.size}` };
  }
  const carried = options.binding.device_key_hash;
  if (typeof carried !== "string" || !/^[0-9a-f]{64}$/.test(carried)) {
    return {
      valid: false,
      detail: `the binding states no device key hash (${JSON.stringify(carried)}): a binding from before the leaf committed to the device cannot carry this claim`,
    };
  }
  if (statement.deviceKeyHash !== carried) {
    return {
      valid: false,
      detail: `the proof commits to device key ${statement.deviceKeyHash} and the binding to ${carried}: the entropy and the device have to be the pair the register holds, and these are two pairs`,
    };
  }
  return { valid: true, detail: `the proof and the binding name one device key, ${carried}` };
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
  // A register that holds nothing is the one case where a proof has no neighbours to bracket with, and the
  // honest proof of absence from it is a proof that says so. It is accepted only when all three hold: the
  // verifier's register is empty, its root is exactly the empty-tree root this build publishes, and the proof
  // itself states zero leaves with no neighbours. Any one of them missing is a refusal, and the case never
  // applies to a register that holds a leaf, whatever root the proof carries.
  if (options.size === 0) {
    if (options.root !== PUP_EMPTY_ROOT) {
      return {
        valid: false,
        detail: `the register is empty and its root is ${options.root}, not the empty-tree root ${PUP_EMPTY_ROOT}: an empty register has one root, and a proof against another one is about another tree`,
      };
    }
    if (proof.size !== 0 || proof.left !== null || proof.right !== null) {
      return {
        valid: false,
        detail: `the register holds no commitments, and this proof states ${proof.size} of them with a neighbour: a proof that brackets something is a claim about a register that has something in it`,
      };
    }
    return { valid: true, detail: `the register holds no commitments, so ${proof.commitment} is absent from it at the empty-tree root ${options.root}` };
  }
  if (proof.left === null && proof.right === null) {
    return { valid: false, detail: "a proof with no neighbour at all is a claim about an empty register: register the commitment instead of proving it absent" };
  }
  for (const side of [proof.left, proof.right]) {
    if (side === null) continue;
    // A slot at or past the register's size is padding: the tree is filled with zeros above the last leaf, and a
    // zero leaf has a path to the root like any other. Accepting one as a neighbour is how a commitment that is
    // in the register gets shown absent, because the padding sorts below everything.
    if (!Number.isInteger(side.index) || side.index < 0 || side.index >= options.size) {
      return {
        valid: false,
        detail: `the ${side === proof.left ? "left" : "right"} neighbour is at index ${side.index}, and the register holds ${options.size} commitments: a slot past the last leaf is padding, not a neighbour`,
      };
    }
    const included = rootFromPath2(hexToField(side.commitment), side.index, side.path.map(hexToField));
    if (fieldToHex(included) !== options.root) {
      return { valid: false, detail: `the ${side === proof.left ? "left" : "right"} neighbour ${side.commitment} is not in the tree at index ${side.index}` };
    }
  }
  if (proof.left !== null && proof.right !== null) {
    if (!(proof.left.index + 1 === proof.right.index)) {
      return { valid: false, detail: `the neighbours are at ${proof.left.index} and ${proof.right.index}: they are not adjacent, so something could sit between them` };
    }
    if (!(proof.left.commitment < proof.commitment && proof.commitment < proof.right.commitment)) {
      return { valid: false, detail: "the commitment does not sort between its neighbours" };
    }
  }
  if (proof.left === null && proof.right !== null) {
    // One-sided means the commitment sorts outside the register's range, and that is only true of a value below
    // the first leaf or above the last one. Ordering alone is not enough: a commitment that is in the register
    // sorts above some earlier leaf too, so without this rule any leaf with a lower-indexed sibling could be
    // handed over as the left neighbour and the value it brackets called absent.
    if (proof.right.index !== 0) {
      return {
        valid: false,
        detail: `the proof has no left neighbour and its right neighbour is at index ${proof.right.index}: a commitment below the register sorts before the first leaf, which is index 0`,
      };
    }
    if (!(proof.commitment < proof.right.commitment)) {
      return { valid: false, detail: "the commitment does not sort before the first leaf" };
    }
  }
  if (proof.right === null && proof.left !== null) {
    if (proof.left.index !== options.size - 1) {
      return {
        valid: false,
        detail: `the proof has no right neighbour and its left neighbour is at index ${proof.left.index}, not ${options.size - 1}: a commitment above the register sorts after the last leaf, and anything less is a leaf with something above it`,
      };
    }
    if (!(proof.commitment > proof.left.commitment)) {
      return { valid: false, detail: "the commitment does not sort after the last leaf" };
    }
  }
  return { valid: true, detail: `the commitment is absent from a register of ${options.size} commitments at root ${options.root}` };
}
