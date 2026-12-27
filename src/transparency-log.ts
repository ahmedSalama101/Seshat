// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A transparency log as a second anchoring path, beside the chain rather than instead of it (R-088).
 *
 * A chain gives a value the writer cannot change afterwards and charges for every byte it keeps. A log
 * gives the same property for the price of one hash: records are appended to a Merkle tree, the log
 * signs a tree head over the tree, witnesses cosign that head, and the head's own digest goes on a chain
 * every so often. The chain record then covers every entry under that head, which is what makes the log
 * a path a party that will never be on the chain can still use, and what turns the chain's cost into
 * once per checkpoint rather than once per record.
 *
 * **The record is the same record.** A log entry is an `AnchorRecord` - identifier, digest, instant -
 * and the leaf's input is the canonical bytes of exactly those three members, which are the bytes a
 * chain transaction carries. Nothing is re-encoded for the log, so a value anchored in one place can be
 * looked for in the other without a translation step that could disagree with itself.
 *
 * **The tree and the head are the registry log's, not a second implementation.** `merkleRoot`,
 * `auditPath`, `verifyInclusion`, `signTreeHead` and `verifyTreeHead` in `src/log.ts` are RFC 9162 over
 * SHA3-256 and are already tested; this module uses them rather than growing a parallel Merkle tree that
 * would drift from the one the registry serves. A head here is the same statement the registry's log
 * makes - issuer, tree size, root, instant - signed with the log operator's verification key, so a
 * verifier that already checks registry heads checks these the same way.
 *
 * **Growth is proved, not assumed.** A longer head is accepted only with a consistency proof (RFC 9162
 * §2.1.4): `consistencyPath` produces it and `verifyConsistency` walks it from the old root to the new
 * one, so a log that forks and shows a longer different tree fails at one end or the other. A head that
 * goes backwards is refused, two roots at one size are a fork, and `checkpointTreeHead` refuses to write a
 * head that does not prove it extends the one before it, so a fork cannot become permanent by being the
 * head that reached the chain.
 */

import { createHash } from "node:crypto";
import { CompactSign, compactVerify } from "jose";
import type { Anchor, AnchorAttestation, AnchorCheck, AnchorReading, AnchorReceipt, AnchorRecord } from "./anchor.js";
import { canonicalize, sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";
import { auditPath, merkleNodeHash, merkleRoot, signTreeHead, splitPoint, verifyInclusion, type TreeHeadPayload } from "./log.js";
import type { AgentKeyPair } from "./types.js";

/** A witness's cosignature `typ`, distinct from the log's own signature over the same head. */
export const TREE_HEAD_COSIGNATURE_TYP = "seshat-tree-head-cosignature+jws";

/** The leaf hash of one record: `SHA3-256(0x00 || canonical(record))`, the log's domain separation. */
export function anchorLeaf(record: AnchorRecord): string {
  const bytes = Buffer.from(canonicalize({ id: record.id, hash: record.hash, at: record.at }), "utf8");
  return createHash("sha3-256").update(Buffer.from([0x00])).update(bytes).digest("hex");
}

/** One leaf's path to the root, in the shape `verifyInclusion` takes. */
export interface LogInclusion {
  index: number;
  size: number;
  leaf: string;
  path: string[];
  root: string;
}

/** A witness's statement that it has seen this head. */
export interface WitnessCosignature {
  /** The witness's DID, which is what a verifier's configured list is keyed by. */
  witness: string;
  /**
   * The operator the witness belongs to.
   *
   * Witnessing is mutual monitoring: an operator's key witnesses the logs of *other* operators, never its
   * own. A cosignature that says it belongs to the log's own operator is refused rather than counted,
   * because an operator cosigning its own log is a second signature and not a second party.
   */
  operator: string;
  signature: string;
}

/**
 * How strong a head's witnessing is.
 *
 * `independent` is the only one a verifier should read as monitoring: at least the threshold of
 * cosignatures verified and every one of them belongs to an operator other than the log's. The other two
 * are said plainly rather than dressed up, because a head whose only witness is its own operator is a
 * head with one party behind it.
 */
export type WitnessStrength = "independent" | "own-operator-only" | "below-threshold";

/** What a verifier concludes about a head's witnesses. */
export interface WitnessVerdict {
  ok: boolean;
  strength: WitnessStrength;
  /** The witnesses whose cosignatures verified, by DID, with repeats removed. */
  signers: string[];
  /** The distinct operators those witnesses belong to, the log's own operator never among them. */
  operators: string[];
  /** The witnesses refused because they belong to the log's own operator, by DID. */
  refused: string[];
  threshold: number;
  reason: string;
}

/** The newest head a verifier has accepted. A head that disagrees with it is refused. */
export interface TreeHeadSeen {
  root: string;
  size: number;
}

/** What a verifier concludes about a head against the newest one it has already accepted. */
export interface TreeHeadCheck {
  ok: boolean;
  reason: string;
}

/** An append-only Merkle log of anchor records, published by one log operator. */
export class MerkleTransparencyLog {
  /** The operator's DID: what a head's `iss` says, and what a checkpoint is filed under. */
  readonly id: string;
  private readonly records: AnchorRecord[] = [];
  private readonly leaves: string[] = [];

  constructor(id: string) {
    if (typeof id !== "string" || id.length === 0) throw new PassportError("a log names the operator that publishes it");
    this.id = id;
  }

  /** Append a record and return where it landed and the root the append produced. */
  append(record: AnchorRecord): { index: number; leaf: string; root: string; size: number } {
    const leaf = anchorLeaf(record);
    this.records.push({ id: record.id, hash: record.hash, at: record.at });
    this.leaves.push(leaf);
    return { index: this.leaves.length - 1, leaf, root: merkleRoot([...this.leaves]), size: this.leaves.length };
  }

  get size(): number {
    return this.leaves.length;
  }

  /** The root over every entry, or the empty tree's root when there are none. */
  root(): string {
    return merkleRoot([...this.leaves]);
  }

  /** The leaf hashes, oldest first, for a caller that checks a tree itself. */
  leafHashes(): string[] {
    return [...this.leaves];
  }

  /**
   * Sign a head over the log as it stands, or over its first `size` entries.
   *
   * Signed with the operator's verification key, the same key a registry's log head is signed with, so
   * one verifier path covers both.
   */
  async head(options: { key: AgentKeyPair; now?: Date; size?: number }): Promise<{ head: string; payload: TreeHeadPayload }> {
    const size = options.size ?? this.leaves.length;
    if (!Number.isInteger(size) || size < 0 || size > this.leaves.length) {
      throw new PassportError(`a head covers 0 to ${this.leaves.length} entries, got ${JSON.stringify(size)}`);
    }
    const root = merkleRoot(this.leaves.slice(0, size));
    const now = options.now ?? new Date();
    const head = await signTreeHead({ registryDid: this.id, key: options.key, treeSize: size, root, now });
    const payload: TreeHeadPayload = {
      iss: this.id,
      typ: "seshat-log-tree-head",
      tree_size: size,
      root,
      iat: Math.floor(now.getTime() / 1000),
    };
    return { head, payload };
  }

  /** The record at an index, so a verifier can be shown what it is being asked to check. */
  recordAt(index: number): AnchorRecord {
    const record = this.records[index];
    if (record === undefined) throw new PassportError(`this log has no entry ${index}`);
    return { ...record };
  }

  /** Every record, oldest first. */
  all(): readonly AnchorRecord[] {
    return this.records.map((record) => ({ ...record }));
  }

  /** The inclusion proof for one entry, against the log as it stands or against its first `size` entries. */
  inclusion(index: number, size: number = this.leaves.length): LogInclusion {
    if (!Number.isInteger(index) || index < 0 || index >= size) {
      throw new PassportError(`entry ${JSON.stringify(index)} is not among the first ${size}`);
    }
    const leaves = this.leaves.slice(0, size);
    return {
      index,
      size,
      leaf: this.leaves[index] as string,
      path: auditPath(index, leaves),
      root: merkleRoot(leaves),
    };
  }

  /** The consistency proof between the tree at `oldSize` entries and the one at `size`, or the whole log. */
  consistency(oldSize: number, size: number = this.leaves.length): string[] {
    if (!Number.isInteger(size) || size < 1 || size > this.leaves.length) {
      throw new PassportError(`a consistency proof ends at 1 to ${this.leaves.length} entries, got ${JSON.stringify(size)}`);
    }
    return consistencyPath(oldSize, this.leaves.slice(0, size));
  }

  /** The index of every entry written under an identifier, oldest first. */
  indexesOf(id: string): number[] {
    const found: number[] = [];
    for (const [index, record] of this.records.entries()) if (record.id === id) found.push(index);
    return found;
  }
}

/** Whether a proof reaches the head's root. The tree arithmetic is `src/log.ts`'s. */
export function verifyLogInclusion(proof: LogInclusion, head: TreeHeadPayload): boolean {
  if (proof.size !== head.tree_size || proof.root !== head.root) return false;
  return verifyInclusion({ index: proof.index, size: proof.size, leaf: proof.leaf, path: proof.path, root: proof.root });
}

/**
 * The log behind the `Anchor` interface, so a caller anchors to a log without knowing it is one.
 *
 * What a write returns as its reference is the entry's position and leaf hash, not a transaction. A
 * verdict that reported this as a chain transaction would be reporting an attestation nobody made.
 */
export class TransparencyLogAnchor implements Anchor {
  readonly kind = "log";
  readonly attestedBy: AnchorAttestation = "log";
  private readonly log: MerkleTransparencyLog;

  constructor(log: MerkleTransparencyLog) {
    this.log = log;
  }

  async write(record: AnchorRecord): Promise<AnchorReceipt> {
    const written = this.log.append(record);
    return { id: record.id, hash: record.hash, reference: `log:${this.log.id}#${written.index}:${written.leaf}`, at: record.at };
  }

  async read(id: string): Promise<AnchorReading> {
    const indexes = this.log.indexesOf(id);
    if (indexes.length === 0) return { id, found: false, hash: null, reference: null, at: null };
    const index = indexes[indexes.length - 1] as number;
    const record = this.log.recordAt(index);
    return { id, found: true, hash: record.hash, reference: `log:${this.log.id}#${index}:${anchorLeaf(record)}`, at: record.at };
  }

  async verify(id: string, expectedHash: string): Promise<AnchorCheck> {
    const reading = await this.read(id);
    if (!reading.found) {
      return {
        id,
        matches: false,
        found: false,
        expected: expectedHash,
        read: null,
        reference: null,
        attestedBy: "log",
        reason: "this log has no entry under that identifier",
      };
    }
    const matches = reading.hash === expectedHash;
    return {
      id,
      matches,
      found: true,
      expected: expectedHash,
      read: reading.hash,
      reference: reading.reference,
      attestedBy: "log",
      reason: matches
        ? `the log holds ${expectedHash} for ${id}; this is the log's word, and its inclusion in a signed head is checked by verifyCheckpointCovers`
        : `the log holds ${String(reading.hash)} for ${id}, and this one is ${expectedHash}; this is the log's word, not a chain's`,
    };
  }
}

/**
 * The digest of a head: what a witness signs and what a chain checkpoint carries.
 *
 * Taken over the canonical payload and not over the JWT text, so the statement a witness signs and the
 * statement the chain holds are the same bytes. A digest over the JWT would move when the log re-signed
 * the same head, which is a change nobody made.
 */
export function headDigest(head: TreeHeadPayload): string {
  return sha3_256Hex(headOf(head));
}

/** The bytes a head's digest is taken over: the payload as the log signs it, member by member. */
export function headOf(head: TreeHeadPayload): string {
  return canonicalize({ iss: head.iss, typ: head.typ, tree_size: head.tree_size, root: head.root, iat: head.iat });
}

/** A witness's cosignature over a head: the head's digest, signed again by somebody else. */
export async function cosignLogHead(
  head: TreeHeadPayload,
  witness: { did: string; operator: string; keyId: string; privateKeyJwk: Record<string, unknown> },
): Promise<WitnessCosignature> {
  if (typeof witness.operator !== "string" || witness.operator.length === 0) {
    throw new PassportError("a witness names the operator it belongs to: witnessing another operator's log is the point");
  }
  if (typeof witness.did !== "string" || witness.did.length === 0) {
    throw new PassportError("a cosignature names the witness that made it");
  }
  const signature = await new CompactSign(new TextEncoder().encode(cosignaturePayload(head, witness.did, witness.operator)))
    .setProtectedHeader({ alg: "EdDSA", typ: TREE_HEAD_COSIGNATURE_TYP, kid: witness.keyId })
    .sign(witness.privateKeyJwk);
  return { witness: witness.did, operator: witness.operator, signature };
}

/**
 * What a witness signs: the head's digest, its own DID, and the operator it belongs to.
 *
 * The operator has to be inside the signature. Signing the head alone left `operator` an unsigned field
 * on the message, so the same signature could be relabelled from "the log's own operator" to "a peer
 * operator" and the verdict went from `own-operator-only` to `independent` without one byte of the
 * signature changing. The witness's DID is in there for the same reason: a cosignature is one witness's
 * statement about one head, and neither of those may be swapped afterwards.
 */
export function cosignaturePayload(head: TreeHeadPayload, witness: string, operator: string): string {
  return sha3_256Hex(canonicalize({ head: headDigest(head), witness, operator }));
}

/**
 * Check that enough *other operators'* witnesses have cosigned this head.
 *
 * Witnessing is mutual monitoring, not self-attestation: an operator's witness key signs the logs of
 * other operators, so a cosignature that belongs to the log's own operator is refused and named rather
 * than counted. A verifier states a threshold, and the head is `independent` only when the threshold is
 * met by cosignatures from operators other than the log's own.
 *
 * When the only cosignature is the log operator's own, the verdict says `own-operator-only` and says why.
 * That is the honest answer for a log whose operator has no peers yet: one party has signed, and calling
 * that monitoring would be reporting a second signature as a second party.
 */
export async function verifyWitnesses(
  head: TreeHeadPayload,
  cosignatures: readonly WitnessCosignature[],
  keys: Record<string, Record<string, unknown>>,
  options: { threshold: number; operator: string },
): Promise<WitnessVerdict> {
  if (!Number.isInteger(options.threshold) || options.threshold < 1) {
    throw new PassportError(`a witness threshold is a whole number of at least 1, got ${JSON.stringify(options.threshold)}`);
  }
  if (typeof options.operator !== "string" || options.operator.length === 0) {
    throw new PassportError("a witness check names the log's own operator, so its own witnesses can be refused");
  }
  const signers = new Set<string>();
  const operators = new Set<string>();
  const refused = new Set<string>();
  let ignored = 0;
  for (const cosignature of cosignatures) {
    if (cosignature.operator === options.operator) {
      refused.add(cosignature.witness);
      continue;
    }
    const key = keys[cosignature.witness];
    if (key === undefined) {
      ignored += 1;
      continue;
    }
    const parts = cosignature.signature.split(".");
    if (parts.length !== 3) continue;
    let header: { typ?: unknown };
    try {
      header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown };
    } catch {
      continue;
    }
    if (header.typ !== TREE_HEAD_COSIGNATURE_TYP) continue;
    try {
      await compactVerify(cosignature.signature, key as never, { algorithms: ["EdDSA"] });
    } catch {
      continue;
    }
    // The signed payload names the head, the witness and the operator, so a cosignature cannot be
    // relabelled to another operator or another witness after the fact.
    const payload = Buffer.from(parts[1] as string, "base64url").toString("utf8");
    if (payload !== cosignaturePayload(head, cosignature.witness, cosignature.operator)) continue;
    signers.add(cosignature.witness);
    operators.add(cosignature.operator);
  }
  const list = [...signers].sort();
  const operatorList = [...operators].sort();
  const ownRefused = [...refused].sort();
  const suffix = ignored > 0 ? `; ${ignored} cosignature(s) came from witnesses this verifier holds no key for` : "";
  const ownNote = ownRefused.length > 0 ? `; ${ownRefused.length} cosignature(s) were refused because they belong to the log's own operator` : "";

  if (list.length >= options.threshold) {
    return {
      ok: true,
      strength: "independent",
      signers: list,
      operators: operatorList,
      refused: ownRefused,
      threshold: options.threshold,
      reason: `${list.length} cosignatures from ${operatorList.length} other operator(s) verified, and the threshold is ${options.threshold}${ownNote}${suffix}`,
    };
  }
  if (list.length === 0 && ownRefused.length > 0) {
    return {
      ok: false,
      strength: "own-operator-only",
      signers: [],
      operators: [],
      refused: ownRefused,
      threshold: options.threshold,
      reason: `the only cosignature(s) belong to the log's own operator: that is one party signing its own log, not independent monitoring${suffix}`,
    };
  }
  return {
    ok: false,
    strength: "below-threshold",
    signers: list,
    operators: operatorList,
    refused: ownRefused,
    threshold: options.threshold,
    reason: `${list.length} cosignatures from other operators verified, and the threshold is ${options.threshold}${ownNote}${suffix}`,
  };
}

/** RFC 9162 §2.1.4's `SUBPROOF`: the hashes a verifier needs to walk from the old tree to the new one. */
function subproof(m: number, leaves: readonly string[], complete: boolean): string[] {
  const n = leaves.length;
  if (m === n) return complete ? [] : [merkleRoot([...leaves])];
  const k = splitPoint(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), complete), merkleRoot(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), merkleRoot(leaves.slice(0, k))];
}

/**
 * The consistency proof between a tree of `oldSize` entries and a bigger one (RFC 9162 §2.1.4).
 *
 * What it is for: a verifier that accepted a head at N entries has to be able to tell a log that grew
 * from a log that forked. The proof is the hashes that connect the old root to the new one, and
 * `verifyConsistency` walks them.
 */
export function consistencyPath(oldSize: number, leafHashes: readonly string[]): string[] {
  const size = leafHashes.length;
  if (!Number.isInteger(oldSize) || oldSize < 1) throw new PassportError(`a consistency proof starts at a whole number of entries of at least 1, got ${JSON.stringify(oldSize)}`);
  if (oldSize > size) throw new PassportError(`a consistency proof cannot start at ${oldSize} entries of a tree of ${size}`);
  if (oldSize === size) return [];
  return subproof(oldSize, [...leafHashes], true);
}

/**
 * Whether `next` is the same tree as `old`, grown (RFC 9162 §2.1.4.2).
 *
 * Same size: the proof must be empty and the roots equal. A smaller next tree is refused, because a tree
 * cannot grow backwards. Bigger: the proof is walked from the old root to the new one, and both ends have
 * to land - the old root exactly, and the new root exactly. A forked tree fails at one end or the other.
 */
export function verifyConsistency(
  old: { size: number; root: string },
  next: { size: number; root: string },
  proof: readonly string[],
): boolean {
  if (!Number.isInteger(old.size) || !Number.isInteger(next.size)) return false;
  if (old.size < 1 || next.size < old.size) return false;
  if (old.size === next.size) return proof.length === 0 && old.root === next.root;
  let fn = old.size - 1;
  let sn = next.size - 1;
  while ((fn & 1) === 1) {
    fn >>>= 1;
    sn >>>= 1;
  }
  let from: string;
  let to: string;
  let rest: readonly string[];
  if (fn === 0) {
    from = old.root;
    to = old.root;
    rest = proof;
  } else {
    const first = proof[0];
    if (first === undefined) return false;
    from = first;
    to = first;
    rest = proof.slice(1);
  }
  for (const hash of rest) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      from = merkleNodeHash(hash, from);
      to = merkleNodeHash(hash, to);
      if ((fn & 1) === 0) {
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      }
    } else {
      to = merkleNodeHash(to, hash);
    }
    fn >>>= 1;
    sn >>>= 1;
  }
  return sn === 0 && from === old.root && to === next.root;
}

/**
 * Refuse a head that goes backwards, and refuse two roots at the same size.
 *
 * The first is a rollback: a log that shows a smaller tree than the one this verifier already holds is
 * hiding entries it published. The second is a fork: two roots at one size are two different histories.
 * A longer head is accepted, and the reason says what that does and does not establish.
 */
export function checkTreeHead(seen: TreeHeadSeen | null, next: TreeHeadSeen, proof?: readonly string[]): TreeHeadCheck {
  if (seen === null) return { ok: true, reason: "no earlier head was seen, so this one is the first" };
  if (next.size < seen.size) {
    return { ok: false, reason: `rollback: this head covers ${next.size} entries and the one already held covers ${seen.size}` };
  }
  if (next.size === seen.size) {
    if (next.root === seen.root) return { ok: true, reason: `the same head at ${next.size} entries` };
    return { ok: false, reason: `fork: two different roots at ${next.size} entries` };
  }
  if (proof === undefined || proof.length === 0) {
    return {
      ok: false,
      reason: `a longer head is refused without a consistency proof: this one covers ${next.size} entries and the one held covers ${seen.size}`,
    };
  }
  if (!verifyConsistency(seen, next, proof)) {
    return {
      ok: false,
      reason: `fork: the consistency proof does not show that the tree at ${next.size} entries extends the one held at ${seen.size}, so it is a different tree`,
    };
  }
  return { ok: true, reason: `the tree at ${next.size} entries extends the one held at ${seen.size}, and the proof says so` };
}

/** The identifier a log's head is checkpointed under on a chain. */
export function checkpointId(logDid: string): string {
  return `transparency-log:${logDid}`;
}

/** The record a chain checkpoint carries: the log's identifier and the head's own digest. */
export function checkpointRecord(head: TreeHeadPayload): AnchorRecord {
  if (typeof head.iss !== "string" || head.iss.length === 0) throw new PassportError("a checkpoint names the log it checkpoints");
  if (!Number.isInteger(head.tree_size) || head.tree_size < 0) throw new PassportError("a checkpoint covers a whole number of entries");
  if (typeof head.iat !== "number" || !Number.isFinite(head.iat)) throw new PassportError("a checkpoint carries an instant");
  return { id: checkpointId(head.iss), hash: headDigest(head), at: new Date(head.iat * 1000).toISOString() };
}

function requireChain(anchor: Anchor, what: string): void {
  const attestedBy = anchor.attestedBy;
  if (attestedBy !== "chain") {
    throw new PassportError(
      `${what} writes to a chain, and this anchor attests ${JSON.stringify(attestedBy ?? "unknown")}: a log's own word is not a chain's`,
    );
  }
}

/** What a checkpoint needs to know about the head before it. */
export interface CheckpointOptions {
  /** The head this one must extend, and the proof that it does. Absent only for the first checkpoint. */
  extends?: { head: TreeHeadPayload; proof: readonly string[] };
  /** Set for the first checkpoint of a log, where there is no earlier head to extend. */
  first?: boolean;
}

/**
 * Put a head's digest on a chain. The anchor must be a chain's, and the guard is the point.
 *
 * A checkpoint is also where a fork would become permanent, so a head is only written when it either
 * states that it is the first, or proves that it extends the head before it. Both are explicit: a caller
 * that forgets both gets a refusal, not a checkpoint of a head nobody showed was the same tree.
 */
export async function checkpointTreeHead(chain: Anchor, head: TreeHeadPayload, options: CheckpointOptions = {}): Promise<AnchorReceipt> {
  requireChain(chain, "a checkpoint");
  if (options.extends !== undefined) {
    const previous = options.extends.head;
    if (previous.iss !== head.iss) {
      throw new PassportError(`a checkpoint extends a head of the same log, and this one extends ${previous.iss}`);
    }
    if (previous.tree_size >= head.tree_size) {
      throw new PassportError(`a checkpoint extends a smaller head, and ${previous.tree_size} is not smaller than ${head.tree_size}`);
    }
    const check = checkTreeHead({ root: previous.root, size: previous.tree_size }, { root: head.root, size: head.tree_size }, options.extends.proof);
    if (!check.ok) throw new PassportError(`this head is not checkpointed: ${check.reason}`);
  } else if (options.first !== true) {
    throw new PassportError(
      "a checkpoint states the head it extends and the proof, or that it is the log's first: a head written without either could be a fork",
    );
  }
  return chain.write(checkpointRecord(head));
}

/** Whether the chain holds this head's digest under the log's checkpoint identifier. */
export async function verifyCheckpoint(chain: Anchor, head: TreeHeadPayload): Promise<AnchorCheck> {
  requireChain(chain, "a checkpoint");
  const record = checkpointRecord(head);
  return chain.verify(record.id, record.hash);
}

/** How often a head is checkpointed: every so many entries, every so long, or both. */
export interface CheckpointPolicy {
  everyEntries?: number;
  everySeconds?: number;
}

/**
 * Whether this head is due for a checkpoint.
 *
 * Either rule alone is a gap: entries alone means a log that stops growing is never checkpointed again,
 * and time alone means a burst of entries sits uncovered until the clock turns. With both, the first one
 * reached is the trigger.
 */
export function checkpointDue(
  policy: CheckpointPolicy,
  last: { size: number; at: string } | null,
  head: { size: number; at: string },
  now: Date,
): { due: boolean; reason: string } {
  if (policy.everyEntries === undefined && policy.everySeconds === undefined) {
    throw new PassportError("a checkpoint policy states at least one of everyEntries and everySeconds");
  }
  if (last === null) return { due: true, reason: "nothing has been checkpointed yet" };
  const reasons: string[] = [];
  if (policy.everyEntries !== undefined) {
    const grown = head.size - last.size;
    if (grown >= policy.everyEntries) reasons.push(`${grown} entries since the last checkpoint, and the rule is every ${policy.everyEntries}`);
  }
  if (policy.everySeconds !== undefined) {
    const elapsed = (now.getTime() - Date.parse(last.at)) / 1000;
    if (elapsed >= policy.everySeconds) reasons.push(`${Math.floor(elapsed)} seconds since the last checkpoint, and the rule is every ${policy.everySeconds}`);
  }
  return reasons.length > 0
    ? { due: true, reason: reasons.join("; ") }
    : {
        due: false,
        reason: `nothing is due: ${head.size - last.size} entries and ${Math.floor((now.getTime() - Date.parse(last.at)) / 1000)} seconds since the last checkpoint`,
      };
}

/** What a verifier concludes about one entry: which attestation covers it, and whether that holds. */
export interface CoverageVerdict {
  covered: boolean;
  /** Which attestation the verdict rests on: the log's signed head, or a chain checkpoint of that head. */
  attestedBy: "log" | "chain";
  /** Whether the entry's inclusion proof reaches the head's root. */
  included: boolean;
  /** The chain's answer about the head, or null when no chain was consulted. */
  checkpoint: AnchorCheck | null;
  reason: string;
}

/**
 * Whether a head, and a chain checkpoint of that head, cover one entry.
 *
 * The two answers are kept apart on purpose. An inclusion proof under the log's own signed head is the
 * log's word, and the verdict says so even when it holds. A chain checkpoint adds the chain's word about
 * the head, which is what makes the entry as good as anything else the chain holds, and the verdict names
 * that too rather than reporting one as the other.
 */
export async function verifyCheckpointCovers(
  chain: Anchor | null,
  head: TreeHeadPayload,
  proof: LogInclusion,
): Promise<CoverageVerdict> {
  const included = verifyLogInclusion(proof, head);
  if (!included) {
    return {
      covered: false,
      attestedBy: chain === null ? "log" : "chain",
      included: false,
      checkpoint: null,
      reason: "the entry's inclusion proof does not reach the root of the head it was presented with",
    };
  }
  if (chain === null) {
    return {
      covered: true,
      attestedBy: "log",
      included: true,
      checkpoint: null,
      reason: `the entry is included in the log's own signed head at ${head.tree_size} entries; no chain was consulted, so this is the log's word`,
    };
  }
  const checkpoint = await verifyCheckpoint(chain, head);
  if (!checkpoint.matches) {
    return {
      covered: false,
      attestedBy: "chain",
      included: true,
      checkpoint,
      reason: `the entry is included in the head, and the chain does not hold that head's digest: ${checkpoint.reason}`,
    };
  }
  return {
    covered: true,
    attestedBy: "chain",
    included: true,
    checkpoint,
    reason: `the entry is included in the head at ${head.tree_size} entries, and the chain holds that head's digest (${String(checkpoint.reference)})`,
  };
}
