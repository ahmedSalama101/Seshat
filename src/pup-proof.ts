// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The proof a registration carries, and the statement a registry checks it against (R-063, SPEC §12.60).
 *
 * The gate used to check a textual absence proof and a device binding, and both of those are the caller's to
 * write: the statement's subject was compared with the C1's DID and the binding was signed by the C1's key, so a
 * squatter could prove that entropy it generated is absent and present a passport claiming someone else's DID.
 * Nothing connected the DID to the source, and the aggressive review of `cfe9e7a` said so.
 *
 * The proof closes that because the DID is one of its public inputs: `zk/circuits/pup_absence` recomputes
 * sha3-256 of the entropy and asserts both halves of the digest, so a proof for entropy that does not hash to the
 * DID the passport claims cannot exist. The commitment is public for the same reason in the other direction - the
 * registry records a commitment, and it must be the one the proof is about.
 *
 * **What this module is, and what it is not.** It is the statement, the wire shape, and the seam a verifier plugs
 * into. It is not a verifier: the proving system lives in `zk/`, which is where bb.js is, and a registry that has
 * not been given a verifier refuses registrations rather than taking a proof on trust. That is the fail-closed
 * direction: no verifier means no registration, not "the proof looked fine".
 */

import { PassportError } from "./issue.js";

/** The circuit's public inputs, in the order the artifact publishes them. */
export const PUP_PROOF_PUBLIC_INPUTS = [
  "root",
  "size",
  "nullifier",
  "device_key_hash",
  "did_hi",
  "did_lo",
  "commitment",
] as const;

/** What a registration carries as its proof: the proof's bytes, and the two public values the registry records. */
export interface PupProof {
  /** The proof, base64. Its public inputs are the statement below, so a proof about another statement fails. */
  proof: string;
  /** The commitment the proof is about, as a 32-byte field element in hex. The registry records this one. */
  commitment: string;
  /** The nullifier for the entropy source, as a 32-byte field element in hex. Recorded, and never twice. */
  nullifier: string;
}

/** The statement the proof has to be about, as the registry computes it: never as the caller sends it. */
export interface PupProofStatement {
  /** The registry's own register root, in hex. */
  root: string;
  /** Its size, which is the number of commitments it holds. */
  size: number;
  /** The entropy source's nullifier, from the caller, checked for reuse before the write. */
  nullifier: string;
  /** The hash of the device key in the passport's C1, computed by the registry from that key. */
  device_key_hash: string;
  /** The DID the passport claims, split into two field elements because a 256-bit digest does not fit in one. */
  did_hi: string;
  did_lo: string;
  /** The commitment the caller asks the registry to record. */
  commitment: string;
}

/** A verifier: proof bytes and the public inputs they must be about. Returns whether the proof holds. */
export type PupProofVerifier = (input: { proof: Uint8Array; publicInputs: string[] }) => Promise<boolean>;

/**
 * The DID's two halves, as the circuit publishes them: the first sixteen bytes and the last sixteen, each read
 * big-endian into a field element. The circuit recomputes sha3-256 of the entropy and compares these, so a DID
 * that is not the hash of the prover's source cannot be registered.
 */
export function didHalves(did: string): { did_hi: string; did_lo: string } {
  const match = /^did:seshat:([0-9a-f]{64})$/.exec(did);
  if (match === null) {
    throw new PassportError(`a DID is did:seshat: followed by 64 lowercase hex characters, got ${JSON.stringify(did)}`);
  }
  const hex = match[1] as string;
  return { did_hi: BigInt(`0x${hex.slice(0, 32)}`).toString(), did_lo: BigInt(`0x${hex.slice(32)}`).toString() };
}

/** The public inputs, in the artifact's order, from a statement. */
export function pupPublicInputs(statement: PupProofStatement): string[] {
  // A field element travels as 32 bytes of hex or as a decimal integer, depending on which side of the code wrote
  // it: the register publishes hex, the circuit's public inputs are decimal. Both are the same number, and the
  // inputs are decimal because that is what the proof was generated over.
  const field = (name: "root" | "nullifier" | "device_key_hash" | "did_hi" | "did_lo" | "commitment"): string => {
    const value = statement[name];
    if (typeof value !== "string") {
      throw new PassportError(`the statement's ${name} is a field element, got ${JSON.stringify(value)}`);
    }
    if (/^[0-9a-f]{64}$/.test(value)) return BigInt(`0x${value}`).toString();
    if (/^[0-9]+$/.test(value)) return value;
    throw new PassportError(`the statement's ${name} is a field element in hex or decimal, got ${JSON.stringify(value)}`);
  };
  return [
    field("root"),
    String(statement.size),
    field("nullifier"),
    field("device_key_hash"),
    field("did_hi"),
    field("did_lo"),
    field("commitment"),
  ];
}

/** Read the `pup` a registration body carries, refusing anything that is not the shape above. */
export function readPupProof(value: unknown): PupProof {
  const carried = value as { proof?: unknown; commitment?: unknown; nullifier?: unknown } | null | undefined;
  if (carried === null || typeof carried !== "object") {
    throw new PassportError(
      "registration needs a proof of unique possession: send `pup: { proof, commitment, nullifier }`, which `seshat register` builds from the agent's own entropy and the registry's published register",
    );
  }
  for (const field of ["proof", "commitment", "nullifier"] as const) {
    if (typeof carried[field] !== "string" || (carried[field] as string) === "") {
      throw new PassportError(`the proof of unique possession carries no ${field}`);
    }
  }
  const hex = /^[0-9a-f]{64}$/;
  if (!hex.test(carried.commitment as string)) throw new PassportError("the commitment is a 32-byte field element in hex");
  if (!hex.test(carried.nullifier as string)) throw new PassportError("the nullifier is a 32-byte field element in hex");
  return { proof: carried.proof as string, commitment: carried.commitment as string, nullifier: carried.nullifier as string };
}
