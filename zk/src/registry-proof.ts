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
import { didHalves, PUP_PROOF_PUBLIC_INPUTS, type PupProofVerifier, type PupProver } from "../../dist/src/index.js";
import { ensureCrsDir, SRS_SIZE } from "./crs.js";

const here = new URL("..", import.meta.url).pathname;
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
    salt: field(Buffer.from(input.salt).toString("hex")),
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
  if (publicInputs.length !== PUP_PROOF_PUBLIC_INPUTS.length) {
    throw new Error(
      `a proof of unique possession carries ${PUP_PROOF_PUBLIC_INPUTS.length} public inputs, this statement has ${publicInputs.length}`,
    );
  }
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { bytecode: string };
  const api = await backendFor();
  const honk = new UltraHonkBackend(artifact.bytecode, api);
  return await honk.verifyProof({ proof: new Uint8Array(proof), publicInputs });
};
