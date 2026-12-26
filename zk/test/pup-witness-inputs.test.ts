// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The witness the circuit takes, held against the circuit's own ABI (R-063, SPEC §12.60).
 *
 * The measuring script that quotes this circuit's cost drifted once: the circuit grew the DID's two halves, the
 * entropy's length and the commitment, and the script kept sending the older, smaller input, so the numbers in the
 * gap register could not be reproduced from the tree. These tests make that failure impossible to repeat silently -
 * the builder has to cover exactly what the artifact declares - and they check the DID binding the builder computes
 * against node's own sha3-256.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { artifactParameters, pupWitnessInputs } from "../src/pup-witness-inputs.js";

const core = (await import(new URL("../../../dist/src/index.js", import.meta.url).href)) as typeof import("../../dist/src/index.js");
const { deviceKeyHash, entropyCommitment, PupRegister } = core;

const artifact = JSON.parse(
  // Up two from the compiled test (dist/test) is the package root, where the artifacts are.
  readFileSync(new URL("../../artifacts/pup_absence.json", import.meta.url).pathname, "utf8"),
) as { abi?: { parameters?: { name: string }[] }; bytecode: string };

const DEVICE = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });

function registerWith(seeds: string[]): InstanceType<typeof PupRegister> {
  const register = new PupRegister();
  for (const seed of seeds) register.add(entropyCommitment(new TextEncoder().encode(seed), new Uint8Array(), DEVICE));
  return register;
}

function source(seed: string): Uint8Array {
  return new Uint8Array(createHash("sha3-256").update(seed).digest());
}

test("the witness carries exactly the parameters the circuit's ABI declares", () => {
  const declared = artifactParameters(artifact);
  assert.ok(declared.length > 0, "the artifact declares no parameters, so this test would prove nothing");
  const entropy = source("abi");
  const register = registerWith(["a", "b", "c"]);
  const inputs = pupWitnessInputs({ entropy, salt: new TextEncoder().encode("salt"), deviceKey: DEVICE, register });
  assert.deepEqual(
    Object.keys(inputs).sort(),
    [...declared].sort(),
    "the witness and the circuit disagree about what the circuit takes",
  );
});

test("the DID's two halves are sha3-256 of the entropy, which is the binding the circuit asserts", () => {
  const entropy = source("did-binding");
  const hex = createHash("sha3-256").update(entropy).digest("hex");
  const inputs = pupWitnessInputs({
    entropy,
    salt: new Uint8Array(),
    deviceKey: DEVICE,
    register: registerWith(["a"]),
  });
  assert.equal(BigInt(inputs.did_hi), BigInt(`0x${hex.slice(0, 32)}`));
  assert.equal(BigInt(inputs.did_lo), BigInt(`0x${hex.slice(32)}`));
});

test("a source that is not thirty-two bytes is refused by name, not padded into a statement about another source", () => {
  for (const length of [0, 1, 31, 33]) {
    assert.throws(
      () =>
        pupWitnessInputs({
          entropy: new Uint8Array(length).fill(7),
          salt: new Uint8Array(),
          deviceKey: DEVICE,
          register: registerWith(["a"]),
        }),
      /signs a thirty-two byte source/,
    );
  }
});

test("the witness brackets the commitment the register does not hold", () => {
  const register = registerWith(["a", "b", "c"]);
  const entropy = source("absent");
  const salt = new TextEncoder().encode("salt");
  const commitment = entropyCommitment(entropy, salt, DEVICE);
  assert.equal(register.has(commitment), false, "the fixture registered this source, so there is no absence to prove");
  const inputs = pupWitnessInputs({ entropy, salt, deviceKey: DEVICE, register });
  assert.equal(inputs.size, 3);
  assert.equal(inputs.left_present || inputs.right_present, true, "a register with leaves brackets the absent commitment");
});
