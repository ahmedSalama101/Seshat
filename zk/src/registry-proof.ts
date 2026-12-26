// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The prover and the verifier a registration uses, on the two sides of the gate (R-063, SPEC §12.60).
 *
 * Both are here rather than in the protocol package because the proving system is: `@aztec/bb.js` and the circuit
 * artifact live in this package, and the package that defines a passport has no business depending on either. The
 * protocol package takes a prover through `setPupProver` and a verifier through `pupProofVerifier`, so a registry
 * started without them refuses registrations rather than trusting a proof it cannot check.
 *
 * What the prover is given is what the circuit needs and nothing else: the agent's entropy, the salt its DID fixes,
 * the device key hash, and the neighbours the registry published for the commitment. The DID's two halves are
 * derived from the DID here because the circuit asserts them against sha3-256 of the entropy - which is the
 * assertion that stops a proof about one source from registering another DID.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";
import type { PupProofVerifier, PupProver } from "../../dist/src/index.js";

/**
 * The circuit's public inputs, in the artifact's order, and the DID's two halves.
 *
 * Written here rather than imported because this package's compiled output sits one directory deeper than its
 * source: a runtime import of the protocol package would resolve to the wrong place from `dist/`. The order is not
 * a convention either side may drift on, so the protocol package's own test reads the order out of the artifact and
 * `test/pup-registration.test.ts` proves a real proof against a real registry - if the two disagreed, that proof
 * would not verify.
 */
const PUBLIC_INPUTS = ["root", "size", "nullifier", "device_key_hash", "did_hi", "did_lo", "commitment"] as const;

function didHalves(did: string): { did_hi: string; did_lo: string } {
  const match = /^did:seshat:([0-9a-f]{64})$/.exec(did);
  if (match === null) throw new Error(`a DID is did:seshat: followed by 64 lowercase hex characters, got ${did}`);
  const hex = match[1] as string;
  return { did_hi: BigInt(`0x${hex.slice(0, 32)}`).toString(), did_lo: BigInt(`0x${hex.slice(32)}`).toString() };
}
import { ensureCrsDir, SRS_SIZE } from "./crs.js";

// The artifact lives beside the package, not beside the compiled file: this module is in dist/src at run time, so
// the path climbs two directories rather than one.
const here = new URL("../../", import.meta.url).pathname;
const artifactPath = join(here, "artifacts", "pup_absence.json");

let backend: { api: Barretenberg; crsDir: string } | null = null;

async function backendFor(): Promise<Barretenberg> {
  const crsDir = ensureCrsDir();
  if (backend !== null && backend.crsDir === crsDir) return backend.api;
  if (backend !== null) await backend.api.destroy();
  process.env.CRS_PATH = crsDir;
  const api = await Barretenberg.new({ crsPath: crsDir, srsSize: SRS_SIZE });
  backend = { api, crsDir };
  return api;
}

/** Release the proving backend. A process that is done registering can call this. */
export async function closePupProver(): Promise<void> {
  if (backend !== null) await backend.api.destroy();
  backend = null;
}

function field(value: string): string {
  return BigInt(`0x${value}`).toString();
}

/** Prove that this source is absent from the register the registry published, and that its DID is its hash. */
export const provePupAbsence: PupProver = async (input) => {
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { bytecode: string };
  const { did_hi, did_lo } = didHalves(input.did);
  const witnessInput = {
    entropy: Array.from(input.entropy).concat(Array.from({ length: Math.max(0, 32 - input.entropy.length) }, () => 0)),
    entropy_len: input.entropy.length,
    salt: input.saltField,
    left: input.register.left === null ? "0" : field(input.register.left.commitment),
    left_index: input.register.left === null ? 0 : input.register.left.index,
    left_path: (input.register.left?.path ?? Array.from({ length: 8 }, () => "0")).map(field),
    left_present: input.register.left !== null,
    right: input.register.right === null ? "0" : field(input.register.right.commitment),
    right_index: input.register.right === null ? 0 : input.register.right.index,
    right_path: (input.register.right?.path ?? Array.from({ length: 8 }, () => "0")).map(field),
    right_present: input.register.right !== null,
    root: field(input.register.root),
    size: input.register.size,
    nullifier: field(input.nullifier),
    device_key_hash: field(input.deviceKeyHash),
    did_hi,
    did_lo,
    commitment: field(input.commitment),
  };
  const noir = new Noir(artifact as never);
  const { witness } = await noir.execute(witnessInput);
  const api = await backendFor();
  const honk = new UltraHonkBackend(artifact.bytecode, api);
  const proof = await honk.generateProof(witness);
  return { proof: Buffer.from(proof.proof).toString("base64") };
};

/**
 * Verify a registration's proof against the public inputs the registry computed for it.
 *
 * The inputs are the registry's, not the caller's: it built them from its own register root and size, the DID the
 * passport claims and the device key in that passport's C1. A proof about any other statement fails here.
 */
export const registryPupVerifier: PupProofVerifier = async ({ proof, publicInputs }) => {
  if (publicInputs.length !== PUBLIC_INPUTS.length) {
    throw new Error(
      `a proof of unique possession carries ${PUBLIC_INPUTS.length} public inputs, this statement has ${publicInputs.length}`,
    );
  }
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { bytecode: string };
  const api = await backendFor();
  const honk = new UltraHonkBackend(artifact.bytecode, api);
  return await honk.verifyProof({ proof: new Uint8Array(proof), publicInputs });
};
