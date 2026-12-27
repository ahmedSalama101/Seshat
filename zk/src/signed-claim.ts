// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Claims an issuer signs, proved as membership in a commitment (see docs/adr-signed-claims.md).
 *
 * An issuer publishes a Poseidon2 Merkle root over its attestations and signs the root once. A holder
 * proves membership of its own attestation and states what it says; the verifier pins the root and the
 * issuer. The five claims that need another party's signature share this one path:
 *
 *   claim:domain-proficiency-gte   value >= threshold
 *   claim:active-guild-member      value == 1
 *   claim:gratis-tier-gte          value >= threshold (a tier index)
 *   claim:uptime-gte-U             value >= threshold (a percentage, at most 100)
 *   claim:human-verified           value == 1
 *
 * What this does not do: verify an Ed25519 signature inside the circuit. Noir 1.1.0 has secp256k1 and
 * Poseidon2 in its standard library and no Ed25519, and the protocol's issuers sign with Ed25519. The ADR
 * records that, and the choice that follows from it.
 */

import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";
import { loadArtifact, type CircuitName } from "./circuit.js";
import { checkCrs, defaultCrsDir, SRS_SIZE } from "./crs.js";
import { bytesToField, fieldToBytes, p2, toField } from "./log-root.js";

/** The five claims this pattern answers, and the circuit that answers each. */
export const SIGNED_CLAIMS = {
  "domain-proficiency-gte": "claim_proficiency",
  "active-guild-member": "claim_guild_member",
  "gratis-tier-gte": "claim_gratis_tier",
  "uptime-gte-U": "claim_uptime",
  "human-verified": "claim_human_verified",
} as const satisfies Record<string, CircuitName>;

export type SignedClaim = keyof typeof SIGNED_CLAIMS;

/** The claim kind each circuit expects in the leaf, matching the constants in the Noir sources. */
export const CLAIM_KIND: Record<SignedClaim, number> = {
  "domain-proficiency-gte": 1,
  "active-guild-member": 2,
  "gratis-tier-gte": 3,
  "uptime-gte-U": 4,
  "human-verified": 5,
};

/** Depth of the tree, matching DEPTH in zk/circuits/signed_claim. */
export const TREE_DEPTH = 8;

/** One attestation an issuer made about one subject. */
export interface Attestation {
  /** The subject, as a field element in decimal. */
  subject: string;
  /** The issuer, as a field element in decimal. */
  issuer: string;
  claim: SignedClaim;
  /** The number the claim is about: a score, a tier index, a flag, a percentage. */
  value: number;
  issuedAt: number;
  validUntil: number;
  /** Keeps two attestations with the same fields from hashing the same. */
  salt: string;
}

/** What a verifier is asking. */
export interface SignedClaimStatement {
  claim: SignedClaim;
  subject: string;
  issuer: string;
  /** The score, tier index or percentage. Absent for the flag claims. */
  threshold?: number;
  /** The instant the verifier is asking at, as seconds. */
  now: number;
  /** The root the issuer published, hex. The verifier pins it; the proof is about it. */
  root: string;
}

export interface SignedClaimProof {
  statement: SignedClaimStatement;
  proof: string;
  publicInputs: string[];
  root: string;
  bytes: number;
}

/**
 * The public inputs a statement must produce, in the order the circuit takes them.
 *
 * This is what binds a proof to a statement. The circuit proves something about the fields it is given,
 * and the verifier used to pass the prover's own array of public inputs to `verifyProof` while comparing
 * the pinned root against a separate `root` field the prover also supplied: a proof of one statement could
 * be presented as a proof of another, because nothing compared the two. The order here is the `fn main`
 * order of each circuit: root, the issuer-side field, the subject, the threshold for the claims that have
 * one, then the instant.
 */
export function statementPublicInputs(statement: SignedClaimStatement): bigint[] {
  const issuerField = toField(statement.issuer);
  const subject = toField(statement.subject);
  const root = BigInt(statement.root);
  const now = BigInt(statement.now);
  if (statement.threshold === undefined) return [root, issuerField, subject, now];
  if (!Number.isInteger(statement.threshold) || statement.threshold < 0) {
    throw new Error(`a threshold is a whole number, got ${JSON.stringify(statement.threshold)}`);
  }
  return [root, issuerField, subject, BigInt(statement.threshold), now];
}

/** Whether the inputs a proof carries are the inputs the statement names, field for field. */
export function samePublicInputs(expected: readonly bigint[], actual: readonly string[]): boolean {
  if (expected.length !== actual.length) return false;
  for (const [index, value] of expected.entries()) {
    let read: bigint;
    try {
      read = BigInt(actual[index] as string);
    } catch {
      return false;
    }
    if (read !== value) return false;
  }
  return true;
}

/** The leaf an attestation commits to, computed with the same two permutations the circuit uses. */
export async function attestationLeaf(api: Barretenberg, attestation: Attestation): Promise<bigint> {
  const inner = await p2(api, toField(attestation.subject), toField(attestation.issuer), BigInt(CLAIM_KIND[attestation.claim]), BigInt(attestation.value));
  return p2(api, inner, BigInt(attestation.issuedAt), BigInt(attestation.validUntil), toField(attestation.salt));
}

/** A tree over the issuer's attestations, and the path for each one. */
export interface SignedTree {
  root: string;
  /** The path and index for each attestation, in the order they were given. */
  paths: { path: string[]; index: number }[];
}

/**
 * Build the tree.
 *
 * Empty leaves are zero, and a tree holds 2^DEPTH attestations; a book that outgrows one tree gets
 * another root, which is the issuer's publishing decision rather than this function's.
 */
export async function buildSignedTree(attestations: Attestation[], options: { crsDir?: string } = {}): Promise<SignedTree> {
  const capacity = 2 ** TREE_DEPTH;
  if (attestations.length > capacity) throw new Error(`a tree holds ${capacity} attestations; this one has ${attestations.length}`);
  const crs = checkCrs(options.crsDir ?? defaultCrsDir());
  if (!crs.ok) throw new Error(`the reference string is not usable: ${crs.problems.join("; ")}`);
  const api = await Barretenberg.new({ crsPath: crs.dir, srsSize: SRS_SIZE });
  try {
    let level: bigint[] = [];
    for (const attestation of attestations) level.push(await attestationLeaf(api, attestation));
    while (level.length < capacity) level.push(0n);
    const levels: bigint[][] = [level];
    while (level.length > 1) {
      const next: bigint[] = [];
      for (let i = 0; i < level.length; i += 2) next.push(await p2(api, level[i] as bigint, level[i + 1] as bigint, 0n, 0n));
      levels.push(next);
      level = next;
    }
    const root = (levels[levels.length - 1] as bigint[])[0] as bigint;
    const paths = attestations.map((_, index) => {
      const path: string[] = [];
      let position = index;
      for (let depth = 0; depth < TREE_DEPTH; depth += 1) {
        const sibling = position ^ 1;
        const node = (levels[depth] as bigint[])[sibling] ?? 0n;
        path.push("0x" + Buffer.from(fieldToBytes(node)).toString("hex"));
        position >>= 1;
      }
      return { path, index };
    });
    return { root: "0x" + Buffer.from(fieldToBytes(root)).toString("hex"), paths };
  } finally {
    await api.destroy();
  }
}

/** The circuit's inputs, in the order its `main` takes them. */
function inputsFor(
  statement: SignedClaimStatement,
  attestation: Attestation,
  path: string[],
  index: number,
  issuerKey: "issuer" | "guild" | "monitor" | "provider",
): Record<string, unknown> {
  const common: Record<string, unknown> = {
    root: statement.root,
    subject: statement.subject,
    now: String(statement.now),
    value: String(attestation.value),
    issued_at: String(attestation.issuedAt),
    valid_until: String(attestation.validUntil),
    salt: attestation.salt,
    path,
    index: String(index),
    [issuerKey]: statement.issuer,
  };
  if (statement.threshold !== undefined) {
    const name =
      statement.claim === "gratis-tier-gte" ? "min_tier" : statement.claim === "uptime-gte-U" ? "min_uptime" : "min_score";
    common[name] = String(statement.threshold);
  }
  return common;
}

function issuerKeyFor(claim: SignedClaim): "issuer" | "guild" | "monitor" | "provider" {
  if (claim === "active-guild-member") return "guild";
  if (claim === "uptime-gte-U") return "monitor";
  if (claim === "human-verified") return "provider";
  return "issuer";
}

/** How many public inputs each circuit takes, in the order the circuit lists them. */
export const SIGNED_PUBLIC_INPUTS: Record<SignedClaim, number> = {
  "domain-proficiency-gte": 5,
  "active-guild-member": 4,
  "gratis-tier-gte": 5,
  "uptime-gte-U": 5,
  "human-verified": 4,
};

/** Prove one signed claim: the attestation and its path are private, the statement is public. */
export async function proveSignedClaim(
  attestation: Attestation,
  tree: { path: string[]; index: number },
  statement: SignedClaimStatement,
  options: { crsDir?: string } = {},
): Promise<SignedClaimProof> {
  if (attestation.claim !== statement.claim) throw new Error(`the attestation is for ${attestation.claim}, and the statement is ${statement.claim}`);
  const crs = checkCrs(options.crsDir ?? defaultCrsDir());
  if (!crs.ok) throw new Error(`the reference string is not usable: ${crs.problems.join("; ")}`);
  const artifact = loadArtifact(SIGNED_CLAIMS[statement.claim]);
  const api = await Barretenberg.new({ crsPath: crs.dir, srsSize: SRS_SIZE });
  try {
    const noir = new Noir(artifact as never);
    const { witness } = await noir.execute(inputsFor(statement, attestation, tree.path, tree.index, issuerKeyFor(statement.claim)) as never);
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    const proof = await backend.generateProof(witness);
    return {
      statement,
      proof: "0x" + Buffer.from(proof.proof).toString("hex"),
      publicInputs: proof.publicInputs.map((input) => "0x" + Buffer.from(input.replace(/^0x/, ""), "hex").toString("hex")),
      root: statement.root,
      bytes: proof.proof.byteLength,
    };
  } finally {
    await api.destroy();
  }
}

export interface SignedClaimVerdict {
  claim: SignedClaim;
  verified: boolean;
  rootMatches: boolean | null;
  issuerTrusted: boolean;
  reason: string;
}

/**
 * Verify one signed claim.
 *
 * Three things are checked here and one inside the circuit. Here: the proof verifies against the circuit's
 * key, the root is the one this verifier pinned, and the issuer is one it accepts. Inside: the attestation
 * is in the tree, names this subject and issuer, is the right claim kind, has not expired, and satisfies
 * the predicate.
 */
export async function verifySignedClaim(
  proof: SignedClaimProof,
  options: { expectedRoot?: string; trustedIssuers?: readonly string[]; crsDir?: string } = {},
): Promise<SignedClaimVerdict> {
  const verdict: SignedClaimVerdict = {
    claim: proof.statement.claim,
    verified: false,
    rootMatches: null,
    issuerTrusted: false,
    reason: "",
  };
  const expected = SIGNED_PUBLIC_INPUTS[proof.statement.claim];
  if (proof.publicInputs.length !== expected) {
    verdict.reason = `a ${proof.statement.claim} proof carries ${expected} public inputs, this one carries ${proof.publicInputs.length}`;
    return verdict;
  }
  if (options.trustedIssuers !== undefined) {
    verdict.issuerTrusted = options.trustedIssuers.includes(proof.statement.issuer);
    if (!verdict.issuerTrusted) {
      verdict.reason = `${proof.statement.issuer} is not an issuer this verifier accepts`;
      return verdict;
    }
  } else {
    verdict.issuerTrusted = true;
  }
  // The statement is what the proof has to be about: every public input is recomputed from it, and a proof
  // whose inputs are not these is refused before any arithmetic runs.
  const expectedInputs = statementPublicInputs(proof.statement);
  if (!samePublicInputs(expectedInputs, proof.publicInputs)) {
    verdict.reason = "the proof's public inputs are not the statement's: root, issuer, subject, threshold or instant differ";
    return verdict;
  }
  if (options.expectedRoot !== undefined) {
    verdict.rootMatches = BigInt(options.expectedRoot) === BigInt(proof.statement.root);
    if (!verdict.rootMatches) {
      verdict.reason = `the proof commits to root ${proof.statement.root}, not the ${options.expectedRoot} this verifier pinned`;
      return verdict;
    }
  }
  const artifact = loadArtifact(SIGNED_CLAIMS[proof.statement.claim]);
  const crs = checkCrs(options.crsDir ?? defaultCrsDir());
  if (!crs.ok) throw new Error(`the reference string is not usable: ${crs.problems.join("; ")}`);
  const api = await Barretenberg.new({ crsPath: crs.dir, srsSize: SRS_SIZE });
  try {
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    verdict.verified = await backend.verifyProof({
      proof: Uint8Array.from(Buffer.from(proof.proof.replace(/^0x/, ""), "hex")),
      // The expected inputs, not the ones the proof arrived with: they were compared above, and verifying
      // against the statement is the difference between checking a proof and checking a claim about one.
      publicInputs: expectedInputs.map((value) => "0x" + Buffer.from(fieldToBytes(value)).toString("hex")),
    });
    verdict.reason = verdict.verified ? "the attestation is in the issuer's tree and satisfies the claim" : "the proof does not verify against the circuit's key";
    return verdict;
  } finally {
    await api.destroy();
  }
}

export { bytesToField };
