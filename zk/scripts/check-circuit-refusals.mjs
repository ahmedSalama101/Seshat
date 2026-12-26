#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Run the circuit against the witnesses a prover would forge, and refuse them at the constraint level.
 *
 * `verifyAbsence` in the protocol package refuses three shapes the review found: a commitment that is in the
 * register with a lower-indexed sibling as its only neighbour, a padding slot standing in as a neighbour, and a
 * one-sided proof whose neighbour is not the extreme leaf. The circuit is what a verifier ultimately trusts, so
 * the same three have to fail there - and they have to fail because a constraint says so, not because a helper
 * declined to build the witness.
 *
 * Every witness here is built from a source the circuit can hash, and the DID's two halves are derived from that
 * same source: the binding assertion is what would otherwise refuse a forgery before the constraint under test is
 * reached, and a test that passed for the wrong reason would prove nothing.
 *
 * Needs `nargo` on PATH (or NOIR_HOME naming the directory that holds it). Prints one line per case and exits
 * non-zero if any forgery solves.
 */

import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const nargo = process.env.NOIR_HOME ? join(process.env.NOIR_HOME, "nargo") : "nargo";
const circuit = new URL("../circuits/pup_absence", import.meta.url).pathname;

const {
  PUP_TREE_DEPTH,
  deviceKeyHash,
  didFromEntropy,
  entropyCommitment,
  entropyNullifier,
  fieldOfBytes,
  hexToField,
  PupRegister,
} = await import("../../dist/src/index.js");

const DEVICE_KEY = deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });
const field = (hex) => (hex === "0" || /^0+$/.test(hex) ? "0" : hexToField(hex).toString());

/** The register the committed witness is about. */
const register = new PupRegister();
// Thirty-two byte sources: the circuit hashes one block and the DID derivation refuses anything shorter, so every
// source a witness here is built from has to be that length.
const source = (label) => new TextEncoder().encode(label.padEnd(32, ".").slice(0, 32));
for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
  register.add(entropyCommitment(source(seed), new Uint8Array(), DEVICE_KEY));
}

const zeroPath = Array.from({ length: PUP_TREE_DEPTH }, () => "0");
const pathOf = (neighbour) =>
  Array.from({ length: PUP_TREE_DEPTH }, (_, i) => (neighbour === null ? "0" : field(neighbour.path[i])));

/** One witness, built from a source, the commitment it makes and the neighbours a prover would offer. */
function witness(options) {
  const entropy = options.entropy;
  const salt = options.salt ?? new Uint8Array();
  const commitment = entropyCommitment(entropy, salt, DEVICE_KEY);
  const didHex = didFromEntropy(entropy).slice("did:seshat:".length);
  const bytes = Array.from(entropy);
  while (bytes.length < 32) bytes.push(0);
  const lines = [
    `entropy = [${bytes.join(", ")}]`,
    `entropy_len = "${entropy.length}"`,
    `salt = "${salt.length === 0 ? "0" : fieldOfBytes(salt).toString()}"`,
    `left = "${options.left === null ? "0" : field(options.left.commitment)}"`,
    `left_index = "${options.left === null ? 0 : options.left.index}"`,
    `left_path = [${(options.left === null ? zeroPath : pathOf(options.left)).map((value) => `"${value}"`).join(", ")}]`,
    `left_present = ${options.left !== null}`,
    `right = "${options.right === null ? "0" : field(options.right.commitment)}"`,
    `right_index = "${options.right === null ? 0 : options.right.index}"`,
    `right_path = [${(options.right === null ? zeroPath : pathOf(options.right)).map((value) => `"${value}"`).join(", ")}]`,
    `right_present = ${options.right !== null}`,
    `root = "${field(options.root ?? register.root())}"`,
    `size = "${options.size ?? register.size()}"`,
    `nullifier = "${field(entropyNullifier(entropy))}"`,
    `device_key_hash = "${field(DEVICE_KEY)}"`,
    `did_hi = "${BigInt(`0x${didHex.slice(0, 32)}`).toString()}"`,
    `did_lo = "${BigInt(`0x${didHex.slice(32)}`).toString()}"`,
    `commitment = "${field(commitment)}"`,
  ];
  return lines.join("\n") + "\n";
}

/** Run one witness through the circuit in a copy of the package. Returns { solved, message }. */
function execute(label, toml) {
  const dir = mkdtempSync(join(tmpdir(), `seshat-circuit-${label}-`));
  cpSync(circuit, dir, { recursive: true });
  writeFileSync(join(dir, "Prover.toml"), toml);
  try {
    execFileSync(nargo, ["execute", "--package", "pup_absence"], { cwd: dir, encoding: "utf8", stdio: "pipe" });
    return { solved: true, message: "" };
  } catch (error) {
    const output = `${error.stdout ?? ""}${error.stderr ?? ""}`;
    const assertion = /Assertion failed: ([^\n]+)/.exec(output);
    return { solved: false, message: assertion ? assertion[1] : output.split("\n").filter(Boolean).slice(-1)[0] ?? "refused" };
  }
}

const cases = [];

// The witness the circuit was proved with: a source below every leaf, with the first leaf as its only neighbour.
{
  const entropy = source("witness-source");
  const salt = new TextEncoder().encode("witness-salt");
  const commitment = entropyCommitment(entropy, salt, DEVICE_KEY);
  const proof = register.absenceProof(commitment);
  cases.push({ label: "honest", toml: witness({ entropy, salt, left: proof.left, right: proof.right }), expect: "solves" });
}

// The padding: a zero leaf at index 200 is in the tree like any other, and sorts below everything.
{
  const entropy = new TextEncoder().encode("0123456789abcdef0123456789abcdef");
  const salt = new TextEncoder().encode("witness-salt");
  const forged = witness({
    entropy,
    salt,
    left: { commitment: "0".repeat(64), index: 200, path: zeroPath.map(() => "0") },
    right: null,
  });
  cases.push({ label: "padding-neighbour", toml: forged, expect: "refused", names: /outside the register/ });
}

// A one-sided proof whose neighbour is not the last leaf: the shape that let a commitment in the register be
// shown absent. The neighbour is the first leaf and the commitment has to sort above it, so the source is chosen
// until its commitment does - and its DID is derived from that same source, so the binding holds and the
// ordering constraint is what refuses the witness.
{
  const first = register.neighbourAt(0);
  let chosen = null;
  for (let seed = 0; seed < 256 && chosen === null; seed += 1) {
    const entropy = source(`forged-entropy-${seed}`);
    const commitment = BigInt(`0x${entropyCommitment(entropy, new Uint8Array(), DEVICE_KEY)}`);
    if (commitment > BigInt(`0x${first.commitment}`)) chosen = { entropy };
  }
  if (chosen === null) throw new Error("no source produced a commitment above the first leaf");
  const forged = witness({ entropy: chosen.entropy, left: first, right: null });
  cases.push({ label: "one-sided-not-last", toml: forged, expect: "refused", names: /sorts after the last leaf/ });
}

// The shape the defect actually allowed, end to end: a leaf that is in the register, with its own preimage,
// presented as absent with a lower-indexed leaf as its only neighbour. Every input here is real - the source is
// the one the register was built from, the path is the register's own - so nothing but a constraint can refuse it.
{
  const entries = [];
  for (const seed of ["seshat-witness-a", "seshat-witness-b", "seshat-witness-c", "seshat-witness-d", "seshat-witness-e"]) {
    const entropy = source(seed);
    entries.push({ entropy, commitment: entropyCommitment(entropy, new Uint8Array(), DEVICE_KEY) });
  }
  const asField = (hex) => BigInt(hex.startsWith("0x") ? hex : `0x${hex}`);
  entries.sort((a, b) => (asField(a.commitment) < asField(b.commitment) ? -1 : 1));
  const target = entries[entries.length - 1];
  if (!register.has(target.commitment)) throw new Error("the leaf chosen for the forgery is not in the register");
  const forged = witness({ entropy: target.entropy, left: register.neighbourAt(0), right: null });
  cases.push({ label: "in-the-register", toml: forged, expect: "refused", names: /sorts after the last leaf/ });
}

let failures = 0;
for (const testCase of cases) {
  const result = execute(testCase.label, testCase.toml);
  const wantSolved = testCase.expect === "solves";
  const ok = wantSolved ? result.solved : !result.solved && (testCase.names === undefined || testCase.names.test(result.message));
  if (!ok) failures += 1;
  process.stdout.write(`${ok ? "PASS" : "FAIL"} ${testCase.label}: ${result.solved ? "solved" : `refused (${result.message})`}\n`);
}
process.exit(failures === 0 ? 0 : 1);
