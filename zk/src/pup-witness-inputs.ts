// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The witness the `pup_absence` circuit takes, built from the register and the agent's own values (R-063, SPEC §12.60).
 *
 * It lives here rather than in the measuring script because it drifted once: the circuit grew the DID's two halves,
 * the entropy's length and the commitment, and the script kept sending the older, smaller input, so the numbers the
 * gap register quotes could no longer be reproduced from the tree. A builder with a test that compares it against the
 * artifact's own ABI is a builder that cannot fall behind the circuit silently.
 */

import type { PupRegister } from "../../dist/src/index.js";

/**
 * The protocol package's values, loaded from its compiled output.
 *
 * The type comes from the source path and the value from the compiled one, because this package's build sits one
 * directory deeper than its source: from `zk/src/` two levels up is the repository root, and from `zk/dist/src/` it
 * is this package's own dist. `test/pup-registration.test.ts` does the same, for the same reason.
 */
const core = (await import(new URL("../../../dist/src/index.js", import.meta.url).href)) as typeof import("../../dist/src/index.js");
const { didFromEntropy, deviceKeyHash, entropyCommitment, entropyNullifier, fieldOfBytes, hexToField, PUP_TREE_DEPTH } = core;

/** The parameters the circuit's ABI declares, as the artifact records them. */
export function artifactParameters(artifact: { abi?: { parameters?: { name: string }[] } }): string[] {
  return (artifact.abi?.parameters ?? []).map((parameter) => parameter.name);
}

export interface PupWitnessInputs {
  entropy: number[];
  entropy_len: number;
  salt: string;
  left: string;
  left_index: number;
  left_path: string[];
  left_present: boolean;
  right: string;
  right_index: number;
  right_path: string[];
  right_present: boolean;
  root: string;
  size: number;
  nullifier: string;
  device_key_hash: string;
  did_hi: string;
  did_lo: string;
  commitment: string;
}

/**
 * The witness for one absence, over a thirty-two byte source.
 *
 * The circuit signs exactly thirty-two bytes (`entropy_len == 32` is its own assertion), so a shorter source is
 * refused here rather than padded into a statement about a source the caller never had.
 */
export function pupWitnessInputs(options: {
  entropy: Uint8Array;
  salt: Uint8Array;
  deviceKey: string;
  register: PupRegister;
}): PupWitnessInputs {
  const { entropy, salt, deviceKey, register } = options;
  if (entropy.length !== 32) {
    throw new Error(`this circuit signs a thirty-two byte source, got ${entropy.length}`);
  }
  const did = didFromEntropy(entropy);
  const hex = did.slice("did:seshat:".length);
  const commitment = entropyCommitment(entropy, salt, deviceKey);
  const proof = register.absenceProof(commitment);
  const field = (value: string): string => hexToField(value).toString();
  const path = (side: { path: string[] } | null): string[] =>
    Array.from({ length: PUP_TREE_DEPTH }, (_, index) => (side ? field(side.path[index] as string) : "0"));
  return {
    entropy: Array.from(entropy),
    entropy_len: entropy.length,
    salt: salt.length === 0 ? "0" : fieldOfBytes(salt).toString(),
    left: proof.left ? field(proof.left.commitment) : "0",
    left_index: proof.left ? proof.left.index : 0,
    left_path: path(proof.left),
    left_present: proof.left !== null,
    right: proof.right ? field(proof.right.commitment) : "0",
    right_index: proof.right ? proof.right.index : 0,
    right_path: path(proof.right),
    right_present: proof.right !== null,
    root: register.rootField().toString(),
    size: register.size(),
    nullifier: field(entropyNullifier(entropy)),
    device_key_hash: field(deviceKey),
    did_hi: BigInt(`0x${hex.slice(0, 32)}`).toString(),
    did_lo: BigInt(`0x${hex.slice(32)}`).toString(),
    commitment: field(commitment),
  };
}

export { deviceKeyHash };
