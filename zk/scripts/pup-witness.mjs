#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Write the Prover.toml for `circuits/pup_absence` from a register the protocol package built.
 *
 *   node scripts/pup-witness.mjs                      (a five-leaf register, frozen)
 *   node scripts/pup-witness.mjs --tamper root        (the same witness with the root moved, for the negative case)
 *
 * The witness is the other half of the circuit: the entropy and salt stay private, the two neighbours carry
 * their paths, and the root, the size and the nullifier are the statement. If the two sides disagreed on the
 * leaf, the node or the order, `nargo execute` would refuse the witness and the agreement test would fail
 * here rather than in a proof.
 */

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  PUP_TREE_DEPTH,
  deviceKeyHash,
  entropyCommitment,
  entropyNullifier,
  didFromEntropy,
  fieldOfBytes,
  hexToField,
  PupRegister,
} from "../../dist/src/index.js";

const root = new URL("..", import.meta.url).pathname;
const deviceKey = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });
const register = new PupRegister();
// `--empty` writes the other witness the circuit has to accept: the first registration at a registry that holds
// nothing, where there are no neighbours to bracket with and the root has to be the empty tree's own.
const empty = process.argv.includes("--empty");
if (!empty) {
  for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
    register.add(entropyCommitment(new TextEncoder().encode(seed), new Uint8Array(), deviceKey));
  }
}

const entropy = new TextEncoder().encode("0123456789abcdef0123456789abcdef");
const salt = new TextEncoder().encode("witness-salt");
const commitment = entropyCommitment(entropy, salt, deviceKey);
const proof = register.absenceProof(commitment);

const tamper = process.argv.includes("--tamper") ? process.argv[process.argv.indexOf("--tamper") + 1] : null;
const rootField = register.rootField();
const field = (hex) => hexToField(hex).toString();

// The entropy is the circuit's private input as bytes, not as a field element: the circuit hashes those bytes to
// check the DID, and a field element has already lost them (32 bytes do not fit in one). The commitment is still
// built from `fieldOfBytes`, which the circuit recomputes from the same bytes.
const entropyBytes = Array.from(entropy);
if (entropyBytes.length > 32) throw new Error(`the circuit signs a source of at most thirty-two bytes, got ${entropyBytes.length}`);
while (entropyBytes.length < 32) entropyBytes.push(0);
const didHex = didFromEntropy(entropy).slice("did:seshat:".length);
const didHalves = [didHex.slice(0, 32), didHex.slice(32)];
const lines = [
  `entropy = [${entropyBytes.join(", ")}]`,
  `entropy_len = "${entropy.length}"`,
  `salt = "${fieldOfBytes(salt).toString()}"`,
  `left = "${proof.left ? field(proof.left.commitment) : "0"}"`,
  `left_index = "${proof.left ? proof.left.index : 0}"`,
  `left_path = [${Array.from({ length: PUP_TREE_DEPTH }, (_, i) => `"${proof.left ? field(proof.left.path[i]) : "0"}"`).join(", ")}]`,
  `left_present = ${proof.left ? "true" : "false"}`,
  `right = "${proof.right ? field(proof.right.commitment) : "0"}"`,
  `right_index = "${proof.right ? proof.right.index : 0}"`,
  `right_path = [${Array.from({ length: PUP_TREE_DEPTH }, (_, i) => `"${proof.right ? field(proof.right.path[i]) : "0"}"`).join(", ")}]`,
  `right_present = ${proof.right ? "true" : "false"}`,
  `root = "${(tamper === "root" ? rootField + 1n : rootField).toString()}"`,
  `size = "${register.size()}"`,
  `nullifier = "${(tamper === "nullifier" ? hexToField(entropyNullifier(entropy)) + 1n : hexToField(entropyNullifier(entropy))).toString()}"`,
  `device_key_hash = "${(tamper === "device" ? hexToField(deviceKey) + 1n : hexToField(deviceKey)).toString()}"`,
  `did_hi = "${BigInt("0x" + didHalves[0]).toString()}"`,
  `did_lo = "${BigInt("0x" + didHalves[1]).toString()}"`,
  `commitment = "${field(commitment)}"`,
];
writeFileSync(join(root, "circuits", "pup_absence", "Prover.toml"), lines.join("\n") + "\n");
process.stdout.write(`wrote witness for ${commitment} against root ${register.root()} (${register.size()} leaves)\n`);
