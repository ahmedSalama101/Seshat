#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Prove and verify one PUP absence, and print what it cost.
 *
 *   node scripts/measure-pup.mjs
 *
 * The witness comes from the protocol package's register, not from a fixture: if the leaf, the node or the
 * order disagreed with the circuit, this would not prove at all. The negative case is run too, because a
 * circuit that proves everything proves nothing.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";
import { deviceKeyHash, entropyCommitment, PupRegister } from "../../dist/src/index.js";
import { artifactParameters, pupWitnessInputs } from "../dist/src/pup-witness-inputs.js";

const root = new URL("..", import.meta.url).pathname;
const artifact = JSON.parse(readFileSync(join(root, "artifacts", "pup_absence.json"), "utf8"));

const deviceKey = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });
const register = new PupRegister();
for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
  register.add(entropyCommitment(new TextEncoder().encode(seed), new Uint8Array(), deviceKey));
}
// A thirty-two byte source, because that is the source this circuit signs: the DID is sha3-256 of exactly these bytes.
const entropy = new Uint8Array(
  await crypto.subtle.digest("SHA-256", new TextEncoder().encode("seshat-witness-absent")),
);
const inputs = pupWitnessInputs({ entropy, salt: new TextEncoder().encode("witness-salt"), deviceKey, register });
// The builder and the circuit are held together here as well as in the test: a parameter the artifact declares and
// this witness does not carry fails before anything is proved.
const declared = artifactParameters(artifact);
const missing = declared.filter((name) => !(name in inputs));
if (missing.length > 0) throw new Error(`the witness is missing ${missing.join(", ")}, which the artifact declares`);

const api = await Barretenberg.new({ skipSrsInit: true });
try {
  const noir = new Noir(artifact);
  const backend = new UltraHonkBackend(artifact.bytecode, api);
  const stats = await backend.getCircuitStats?.();
  const proveMs = [];
  const verifyMs = [];
  let bytes = 0;
  let verified = false;
  for (let i = 0; i < 3; i += 1) {
    const t0 = Date.now();
    const { witness } = await noir.execute(inputs);
    const generated = await backend.generateProof(witness);
    proveMs.push(Date.now() - t0);
    bytes = generated.proof.length;
    const t1 = Date.now();
    verified = await backend.verifyProof(generated);
    verifyMs.push(Date.now() - t1);
    if (!verified) throw new Error("the proof did not verify");
  }
  // The negative case: the same witness with the root moved must not prove.
  const tampered = await noir.execute({ ...inputs, root: (BigInt(inputs.root) + 1n).toString() }).then(
    () => false,
    () => true,
  );
  process.stdout.write(
    JSON.stringify(
      {
        circuit: "pup_absence",
        gates: stats?.numGates ?? null,
        // Read from the artifact rather than typed: the numbers here are the size of the circuit that is committed, and
        // a hard-coded one stops being true the moment the circuit changes. The opcode count is not derivable from
        // the artifact - `nargo info --package pup_absence` prints it - so this script does not claim one.
        artifact_bytes: readFileSync(join(root, "artifacts", "pup_absence.json")).length,
        artifact_bytecode_bytes: artifact.bytecode ? artifact.bytecode.length / 2 : null,
        leaves: register.size(),
        proof_bytes: bytes,
        prove_ms: proveMs,
        verify_ms: verifyMs,
        verified,
        tampered_root_refused: tampered,
        tampered_device_key_refused: await noir
          .execute({ ...inputs, device_key_hash: (BigInt(inputs.device_key_hash) + 1n).toString() })
          .then(() => false, () => true),
        // The DID binding, measured the same way: a witness whose first half is not the hash of the entropy does not
        // solve, which is the assertion that closes the squatting finding.
        tampered_did_half_refused: await noir
          .execute({ ...inputs, did_hi: (BigInt(inputs.did_hi) + 1n).toString() })
          .then(() => false, () => true),
      },
      null,
      1,
    ) + "\n",
  );
} finally {
  await api.destroy();
}
process.exit(0);
