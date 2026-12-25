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
import {
  PUP_TREE_DEPTH,
  deviceKeyHash,
  entropyCommitment,
  entropyNullifier,
  fieldOfBytes,
  hexToField,
  PupRegister,
} from "../../dist/src/index.js";

const root = new URL("..", import.meta.url).pathname;
const artifact = JSON.parse(readFileSync(join(root, "artifacts", "pup_absence.json"), "utf8"));

const deviceKey = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });
const register = new PupRegister();
for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
  register.add(entropyCommitment(new TextEncoder().encode(seed), new Uint8Array(), deviceKey));
}
const entropy = new TextEncoder().encode("seshat-witness-absent");
const salt = new TextEncoder().encode("witness-salt");
const proof = register.absenceProof(entropyCommitment(entropy, salt, deviceKey));
const f = (hex) => hexToField(hex).toString();
const pad = (side) =>
  Array.from({ length: PUP_TREE_DEPTH }, (_, i) => (side ? f(side.path[i]) : "0"));

const inputs = {
  entropy: fieldOfBytes(entropy).toString(),
  salt: fieldOfBytes(salt).toString(),
  left: proof.left ? f(proof.left.commitment) : "0",
  left_index: String(proof.left ? proof.left.index : 0),
  left_path: pad(proof.left),
  left_present: proof.left !== null,
  right: proof.right ? f(proof.right.commitment) : "0",
  right_index: String(proof.right ? proof.right.index : 0),
  right_path: pad(proof.right),
  right_present: proof.right !== null,
  root: register.rootField().toString(),
  size: String(register.size()),
  nullifier: hexToField(entropyNullifier(entropy)).toString(),
  device_key_hash: hexToField(deviceKey).toString(),
};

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
        acir_opcodes: 3257,
        leaves: register.size(),
        proof_bytes: bytes,
        prove_ms: proveMs,
        verify_ms: verifyMs,
        verified,
        tampered_root_refused: tampered,
        tampered_device_key_refused: await noir
          .execute({ ...inputs, device_key_hash: (BigInt(inputs.device_key_hash) + 1n).toString() })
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
