// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The log side of the commitment: the same leaf and root the circuits compute, computed here.
 *
 * A prover holds the entries; the issuer's log publishes a root for a window. If the two sides did not
 * agree on the function, every proof would be about a root nobody published, so this module is the
 * other half of the circuit and a test checks the two agree lane for lane.
 *
 * The function, stated as this build's: a leaf is `p2(id, kind, severity, time)` and the root is a fold
 * `p2(root, leaf_i, 0, 0)` over the window's sixteen slots, starting from the issuer's field element.
 * `p2` is one Poseidon2 permutation over a four-wide state with the first lane taken as the digest -
 * the permutation is what nargo 1.1.0's standard library exposes; the sponge around it is not public.
 */

import type { Barretenberg } from "@aztec/bb.js";
import type { LogEntry } from "./claim.js";

/** Slots in a window. A longer window is proved as several windows, never truncated. */
export const MAX_ENTRIES = 16;

/** The BN254 scalar field modulus. */
export const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** A field element as a bigint, refusing anything outside the field. */
export function toField(value: bigint | number | string): bigint {
  const v = BigInt(value);
  if (v < 0n || v >= FIELD_MODULUS) throw new Error(`${value} is not a BN254 field element`);
  return v;
}

/** Field element to the 32 big-endian bytes the bb API takes. */
export function fieldToBytes(value: bigint | number | string): Uint8Array {
  const hex = toField(value).toString(16).padStart(64, "0");
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

/** 32 big-endian bytes to a field element. */
export function bytesToField(bytes: Uint8Array): bigint {
  return BigInt("0x" + Buffer.from(bytes).toString("hex"));
}

/** The permutation, first lane as the digest. */
export async function p2(api: Barretenberg, a: bigint, b: bigint, c: bigint, d: bigint): Promise<bigint> {
  const out = await api.poseidon2Permutation({
    inputs: [fieldToBytes(a), fieldToBytes(b), fieldToBytes(c), fieldToBytes(d)],
  });
  return bytesToField(out.outputs[0]);
}

/** One entry's leaf, as the circuits compute it. */
export async function leafOf(api: Barretenberg, entry: LogEntry): Promise<bigint> {
  // Two permutations, matching the circuits lane for lane: the first is the leaf as it was before the
  // value lane existed, the second folds that number in. A leaf is a function of five lanes now, and the
  // test that compares the log side with the circuit is what keeps the two halves honest.
  const inner = await p2(api, toField(entry.id), BigInt(entry.kind), BigInt(laneOf(entry)), BigInt(entry.time));
  return p2(api, inner, toField(valueOf(entry)), 0n, 0n);
}

/**
 * The leaf's `value` lane: the number the claim is about.
 *
 * An amount in minor units, a client, a dispute - whatever the entry's kind says it is. Absent, it is
 * zero, so every entry written before this lane existed hashes the same as it did.
 */
export function valueOf(entry: LogEntry): number {
  return entry.value ?? 0;
}

/**
 * What the leaf's `severity` lane holds for this entry.
 *
 * A task carries its quality score there when it has one, because the lane is otherwise unused for a
 * task and the circuits that count tasks do not read it. One lane, one meaning per kind, so the root a
 * quality proof commits to is the root a task-count proof commits to.
 */
export function laneOf(entry: LogEntry): number {
  return entry.kind === 1 && entry.quality !== undefined ? entry.quality : entry.severity;
}

/**
 * The root a window commits to: the issuer, then every slot folded in order, empty slots as zero.
 *
 * Empty slots are folded too, so the root commits to the window's length as well as its contents: a
 * prover that drops an entry changes the root, and a verifier holding the published root sees that.
 */
export async function rootOf(
  api: Barretenberg,
  entries: LogEntry[],
  issuerField: bigint | number | string,
): Promise<bigint> {
  if (entries.length > MAX_ENTRIES) {
    throw new Error(`a window holds at most ${MAX_ENTRIES} entries; this one has ${entries.length}. Prove a narrower window`);
  }
  let root = toField(issuerField);
  for (let i = 0; i < MAX_ENTRIES; i++) {
    const entry = entries[i];
    const leaf = entry ? await leafOf(api, entry) : 0n;
    root = await p2(api, root, leaf, 0n, 0n);
  }
  return root;
}
