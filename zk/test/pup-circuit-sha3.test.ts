// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The sha3-256 the circuit computes, against the one node computes (R-063, SPEC §12.60).
 *
 * The circuit asserts that the two halves of the DID are the halves of sha3-256 over the entropy it was given, which
 * is what stops a proof about one source from registering another DID. nargo 1.1.0's standard library has no sha3, so
 * the permutation is written out in `circuits/pup_absence/src/main.nr`; a hand-written hash in the trusted base is a
 * hash that has to be checked against a reference rather than believed.
 *
 * The check runs the circuit itself and reads the verdict, because the digest is not a public output: a prover
 * supplies the halves, and the circuit refuses the ones that are not its own hash. So for each source the circuit is
 * run once with node's halves, which must be accepted, and twice with one half changed, which must be refused. A
 * circuit computing a different digest would fail the first run; one that computed nothing would pass all three.
 *
 * The source is thirty-two bytes in every case because the circuit signs exactly that - `entropy_len == 32` is its
 * own assertion - and the refusal for other lengths is asserted here rather than left to the reader.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { Noir } from "@noir-lang/noir_js";
import { FIELD_MODULUS } from "../src/log-root.js";
/**
 * The protocol package's own commitment and nullifier, from its compiled output: the witness has to carry the pair
 * the circuit will recompute, and building them any other way would test a second implementation of the tags.
 */
const core = (await import(new URL("../../../dist/src/index.js", import.meta.url).href)) as typeof import("../../dist/src/index.js");

const here = new URL("../../", import.meta.url).pathname;
const artifact = JSON.parse(readFileSync(join(here, "artifacts", "pup_absence.json"), "utf8")) as {
  bytecode: string;
  abi: unknown;
};

const ZERO_PATH = Array.from({ length: 8 }, () => "0");
// A device key hash with distinct bytes: the protocol refuses a leaf whose device hash is a repeated pattern, because
// a leaf that named no device would be a claim about the entropy alone.
// Reduced into the field: a device key hash is a field element, so a raw digest is only a hash once it is below the
// modulus. The circuit takes it as a field, and the protocol's own leaf builder refuses one that is not.
const DEVICE_KEY_HASH = (
  BigInt(`0x${createHash("sha3-256").update("a device key").digest("hex")}`) % FIELD_MODULUS
)
  .toString(16)
  .padStart(64, "0");
// No salt, and the field the leaf builder makes of none: a thirty-two byte salt is folded in two chunks, so it is not
// the field zero, and the circuit would be given a salt the commitment was not built with.
const SALT_BYTES = new Uint8Array(0);
const SALT_FIELD = "0";

/** A value this package writes as hex without a prefix, as the field decimal the circuit takes. */
function asField(value: string): string {
  return BigInt(`0x${value}`).toString();
}

/** The DID's two halves as the circuit takes them, from the hash node computes. */
function halvesOf(entropy: Uint8Array): { did_hi: string; did_lo: string; hex: string } {
  const hex = createHash("sha3-256").update(entropy).digest("hex");
  return {
    hex,
    did_hi: BigInt(`0x${hex.slice(0, 32)}`).toString(),
    did_lo: BigInt(`0x${hex.slice(32)}`).toString(),
  };
}

function witnessFor(
  entropy: Uint8Array,
  halves: { did_hi: string; did_lo: string },
  pairEntropy: Uint8Array = entropy,
): Record<string, unknown> {
  // The commitment and nullifier are built over `pairEntropy`, which is the source itself except in the length test:
  // there the point is the circuit's own refusal of the length, so the pair is built over a valid source and the
  // length is the only thing wrong with the witness.
  const commitment = core.entropyCommitment(pairEntropy, SALT_BYTES, DEVICE_KEY_HASH);
  const nullifier = core.entropyNullifier(pairEntropy);
  return {
    // The circuit's input is a fixed thirty-two byte array, so a source of another length is given as its first
    // thirty-two bytes (or padded) with `entropy_len` stating the length it really is.
    entropy: Array.from(entropy.slice(0, 32)).concat(Array.from({ length: Math.max(0, 32 - entropy.length) }, () => 0)),
    entropy_len: entropy.length,
    salt: SALT_FIELD,
    left: "0",
    left_index: 0,
    left_path: ZERO_PATH,
    left_present: false,
    right: "0",
    right_index: 0,
    right_path: ZERO_PATH,
    right_present: false,
    root: asField(core.PUP_EMPTY_ROOT),
    size: 0,
    nullifier: asField(nullifier),
    device_key_hash: asField(DEVICE_KEY_HASH),
    did_hi: halves.did_hi,
    did_lo: halves.did_lo,
    commitment: asField(commitment),
  };
}

/** Run the circuit and answer whether it accepted, with the reason when it did not. */
async function run(witness: Record<string, unknown>): Promise<{ accepted: boolean; reason: string }> {
  try {
    await new Noir(artifact as never).execute(witness as never);
    return { accepted: true, reason: "" };
  } catch (error) {
    return { accepted: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

const SOURCES: { name: string; entropy: Uint8Array }[] = [
  { name: "thirty-two zero bytes", entropy: new Uint8Array(32) },
  { name: "thirty-two 0xff bytes", entropy: new Uint8Array(32).fill(0xff) },
  { name: "0x00 through 0x1f", entropy: Uint8Array.from({ length: 32 }, (_, index) => index) },
  {
    name: "a fixed pseudo-random source",
    entropy: Uint8Array.from({ length: 32 }, (_, index) => (index * 37 + 11) % 256),
  },
];

test("the circuit accepts the halves of the hash node computes, for every source", async () => {
  for (const source of SOURCES) {
    const halves = halvesOf(source.entropy);
    const verdict = await run(witnessFor(source.entropy, halves));
    assert.equal(verdict.accepted, true, `${source.name}: the circuit refused node's hash: ${verdict.reason}`);
  }
});

test("a half that is not the hash of the source is refused, so the first test is about the hash and not about the shape", async () => {
  for (const source of SOURCES) {
    const halves = halvesOf(source.entropy);
    // One bit in the first half, and one in the second: a circuit that compared only one of them would pass one of
    // these, and the DID it let through would be a different DID than the one the passport claims.
    const flippedHigh = { ...halves, did_hi: (BigInt(halves.did_hi) ^ 1n).toString() };
    const flippedLow = { ...halves, did_lo: (BigInt(halves.did_lo) ^ 1n).toString() };
    for (const [which, candidate] of [
      ["the first half", flippedHigh],
      ["the second half", flippedLow],
    ] as const) {
      const verdict = await run(witnessFor(source.entropy, candidate));
      assert.equal(verdict.accepted, false, `${source.name}: the circuit accepted ${which} changed`);
      assert.match(verdict.reason, /is not the hash of this entropy/);
    }
  }
});

test("a source that is not thirty-two bytes is refused by the circuit itself", async () => {
  for (const length of [0, 1, 31, 33]) {
    const entropy = new Uint8Array(length).fill(7);
    const halves = halvesOf(entropy);
    const verdict = await run(witnessFor(entropy, halves, new Uint8Array(32).fill(9)));
    assert.equal(verdict.accepted, false, `a ${length}-byte source was accepted`);
    assert.match(verdict.reason, /thirty-two byte source|non-empty byte string/);
  }
});
