// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The prover. Imported by nobody on the verify path.
 *
 * KRS-006 §7.4 puts proof generation at the agent: the verifier asks for a claim, the agent computes
 * the proof over its own layer, and the verifier receives π. That is what this module does, and it is
 * why there is no proving service anywhere in this package - a phone proves its own claims, at the cost
 * measured in docs/PERFORMANCE.md.
 *
 * Proving needs the reference string; verification does not. `checkCrs` runs first and refuses rather
 * than proving with bytes that do not match the pin.
 */

import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";
import type { ClaimStatement, LogWindow, ZkClaim } from "./claim.js";
import { CIRCUIT_FOR_CLAIM, encodeInputs, loadArtifact } from "./circuit.js";
import { checkCrs, defaultCrsDir, SRS_SIZE } from "./crs.js";
import { bytesToField, fieldToBytes } from "./log-root.js";

export interface ProveOptions {
  /** Where the vendored reference string is. Defaults to the package's own `crs/`. */
  crsDir?: string;
}

/** Refuse a window the circuit cannot state, before any proving work is done. */
function checkWindow(window: LogWindow): void {
  for (const entry of window.entries) {
    if (entry.time < window.start || entry.time > window.end) {
      throw new Error(`entry ${entry.id} is at ${entry.time}, outside the window ${window.start}..${window.end}`);
    }
    if (entry.id === "0" || entry.id === "") throw new Error("an entry needs an identity");
    if (!Number.isInteger(entry.kind) || entry.kind < 1 || entry.kind > 8) {
      throw new Error(`entry ${entry.id} has kind ${entry.kind}, and the declared kind space is 1 to 8`);
    }
    if (entry.quality !== undefined && (!Number.isInteger(entry.quality) || entry.quality < 0 || entry.quality > 100)) {
      throw new Error(`entry ${entry.id} carries quality ${entry.quality}, and a quality score is a whole number from 0 to 100`);
    }
  }
}

/** Refuse a quality claim over a window whose tasks do not all carry a score: that claim would be about zeros. */
function checkQualityWindow(window: LogWindow): void {
  const unscored = window.entries.filter((entry) => entry.kind === 1 && entry.quality === undefined);
  if (unscored.length > 0) {
    throw new Error(
      `a quality claim needs a score on every completed task, and ${unscored.length} of them carry none (${unscored.map((entry) => entry.id).join(", ")})`,
    );
  }
}

/**
 * Prove a claim over a window.
 *
 * Returns the proof, the public inputs and the root, with the statement the proof is about. The entries
 * stay here.
 */
export async function proveClaim(
  window: LogWindow,
  statement: ClaimStatement,
  options: ProveOptions = {},
): Promise<ZkClaim> {
  checkWindow(window);
  if (statement.claim === "quality-gte-Q") checkQualityWindow(window);
  const crs = checkCrs(options.crsDir ?? defaultCrsDir());
  if (!crs.ok) {
    throw new Error(`the reference string is not usable: ${crs.problems.join("; ")}`);
  }
  const circuit = CIRCUIT_FOR_CLAIM[statement.claim];
  const artifact = loadArtifact(circuit);
  const api = await Barretenberg.new({ crsPath: crs.dir, srsSize: SRS_SIZE });
  try {
    const noir = new Noir(artifact as never);
    const { witness, returnValue } = await noir.execute(encodeInputs(window, statement) as never);
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    const proof = await backend.generateProof(witness);
    const root = BigInt(returnValue as string);
    return {
      statement,
      proof: "0x" + Buffer.from(proof.proof).toString("hex"),
      publicInputs: proof.publicInputs.map((input) => "0x" + Buffer.from(input.replace(/^0x/, ""), "hex").toString("hex")),
      root: "0x" + Buffer.from(fieldToBytes(root)).toString("hex"),
      bytes: proof.proof.byteLength,
    };
  } finally {
    await api.destroy();
  }
}

/** The root a window commits to, computed with the same function the circuit uses. */
export async function windowRoot(window: LogWindow, issuerField: string, options: ProveOptions = {}): Promise<string> {
  // The same reference string the prover uses, checked and sized the same way. Without `srsSize` the library
  // falls back to its own default - 2^19 points, 16 MB - which on a runtime without the native binary is a
  // download, and a hash function that downloads is not a hash function this package can promise anything
  // about. A root that cannot be computed from the vendored bytes is refused rather than fetched.
  const crs = checkCrs(options.crsDir ?? defaultCrsDir());
  if (!crs.ok) {
    throw new Error(`the reference string is not usable: ${crs.problems.join("; ")}`);
  }
  const api = await Barretenberg.new({ crsPath: crs.dir, srsSize: SRS_SIZE });
  try {
    const { rootOf } = await import("./log-root.js");
    const root = await rootOf(api, window.entries, issuerField);
    return "0x" + Buffer.from(fieldToBytes(root)).toString("hex");
  } finally {
    await api.destroy();
  }
}

export { bytesToField };
