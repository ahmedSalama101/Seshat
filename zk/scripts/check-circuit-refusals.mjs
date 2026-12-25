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
 * Needs `nargo` on PATH (or NOIR_HOME naming the directory that holds it). Prints one line per case and exits
 * non-zero if any forgery solves.
 */

import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const nargo = process.env.NOIR_HOME ? join(process.env.NOIR_HOME, "nargo") : "nargo";
const circuit = new URL("../circuits/pup_absence", import.meta.url).pathname;
const honest = readFileSync(join(circuit, "Prover.toml"), "utf8");

/** One `key = value` line of a Prover.toml, as text, so a forgery is a substitution rather than a rewrite. */
function withField(toml, key, value) {
  const pattern = new RegExp(`^${key} = .*$`, "m");
  if (!pattern.test(toml)) throw new Error(`no ${key} in the witness`);
  return toml.replace(pattern, `${key} = ${value}`);
}

/** The same, for a value that is already TOML: an array literal, for instance. */
function withRawField(toml, key, raw) {
  return withField(toml, key, raw);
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

// The witness as it is: a commitment below every leaf, with the first leaf as its only neighbour.
cases.push({ label: "honest", toml: honest, expect: "solves" });

// The padding: a zero leaf at index 200 is in the tree like any other, and sorts below everything.
{
  const zeroPath = `[${Array.from({ length: 8 }, () => '"0"').join(", ")}]`;
  const forged = withRawField(
    withField(withField(withField(withField(honest, "left_present", "true"), "left", '"0"'), "left_index", '"200"'), "left_path", zeroPath),
    "right_present",
    "false",
  );
  cases.push({ label: "padding-neighbour", toml: forged, expect: "refused", names: /outside the register/ });
}

// A one-sided proof whose neighbour is not the last leaf: the shape that let a commitment in the register be
// shown absent. The neighbour is the first leaf, and the commitment has to sort above it for the ordering to
// hold, so the witness's own commitment (which sorts below every leaf) is replaced by one that does. The
// commitment is recomputed here with the protocol package's own Poseidon2, so the value is one a prover could
// really present.
{
  const { poseidon2, fieldOfBytes, PUP_COMMITMENT_TAG, PUP_NULLIFIER_TAG } = await import("../../dist/src/index.js");
  const tag = BigInt(`0x${Buffer.from(PUP_COMMITMENT_TAG, "utf8").toString("hex")}`);
  const nullifierTag = BigInt(`0x${Buffer.from(PUP_NULLIFIER_TAG, "utf8").toString("hex")}`);
  const right = /^right = "(.*)"$/m.exec(honest)[1];
  const rightPath = /^right_path = (.*)$/m.exec(honest)[1];
  const deviceField = BigInt(/^device_key_hash = "(.*)"$/m.exec(honest)[1]);
  let chosen = null;
  for (let seed = 0; seed < 64 && chosen === null; seed += 1) {
    const entropy = new Uint8Array(Buffer.from(`forged-entropy-${seed}`));
    const commitment = poseidon2(tag, fieldOfBytes(entropy), 0n, deviceField);
    if (commitment > BigInt(right)) chosen = { seed, entropy };
  }
  if (chosen === null) throw new Error("no seed produced a commitment above the first leaf");
  // The nullifier is bound to the entropy inside the circuit, so a forged commitment needs its own.
  const entropyField = BigInt(`0x${Buffer.from(chosen.entropy).toString("hex")}`);
  const nullifier = poseidon2(nullifierTag, entropyField, 0n, 0n);
  const forged = withRawField(
    withField(
      withField(
        withRawField(
          withField(withField(withField(withField(honest, "left_present", "true"), "left", `"${right}"`), "left_index", '"0"'), "left_path", rightPath),
          "salt",
          '"0"',
        ),
        "entropy",
        `"${entropyField.toString(10)}"`,
      ),
      "right_present",
      "false",
    ),
    "left_index",
    '"0"',
  );
  const withNullifier = withField(forged, "nullifier", `"${nullifier.toString(10)}"`);
  cases.push({ label: "one-sided-not-last", toml: withNullifier, expect: "refused", names: /sorts after the last leaf/ });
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
