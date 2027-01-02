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
import { checkCrs, defaultCrsDir, ensureCrsDir, SRS_SIZE } from "./crs.js";
import { bytesToField, fieldToBytes } from "./log-root.js";

/**
 * The prover's backends: created once, and bounded.
 *
 * `proveClaim` used to open a backend on every call and destroy it afterwards, so every proof paid the
 * reference string's init again - the same cost the verifier's own cache documents as 78-89 ms against 6 ms
 * with a key already in hand. One backend serves one proof at a time: the library's instance is a wasm module
 * with per-call state, and two proofs interleaving inside one instance is not something this package can
 * promise. A deployment with more cores raises `SESHAT_ZK_BACKENDS` rather than hoping.
 *
 * The default is one. On a single core a second backend buys nothing - the proofs share the core either way -
 * and on more cores the right number is the number of proofs the machine can actually run at once.
 */
const backends = {
  crsDir: "",
  created: 0,
  idle: [] as Barretenberg[],
  waiting: [] as ((api: Barretenberg) => void)[],
};

/** How many backends may exist at once. `SESHAT_ZK_BACKENDS`, one by default. */
function backendLimit(): number {
  const raw = Number(process.env.SESHAT_ZK_BACKENDS ?? 1);
  return Number.isInteger(raw) && raw >= 1 ? raw : 1;
}

/** What the pool has done, for a test that has to see the reuse rather than trust it. */
export function proverBackendStats(): { created: number; idle: number; waiting: number; limit: number } {
  return { created: backends.created, idle: backends.idle.length, waiting: backends.waiting.length, limit: backendLimit() };
}

async function acquireBackend(crsDir: string): Promise<{ api: Barretenberg; release: () => void }> {
  if (backends.crsDir !== crsDir) {
    for (const api of backends.idle) await api.destroy();
    backends.idle = [];
    backends.created = 0;
    backends.crsDir = crsDir;
  }
  const release = (api: Barretenberg): void => {
    const next = backends.waiting.shift();
    if (next !== undefined) next(api);
    else backends.idle.push(api);
  };
  const idle = backends.idle.pop();
  if (idle !== undefined) return { api: idle, release: () => release(idle) };
  if (backends.created < backendLimit()) {
    // Reserve the slot before awaiting: two callers that both read `created` first would both open a backend,
    // which is the one thing the limit exists to prevent.
    backends.created += 1;
    try {
      process.env.CRS_PATH = crsDir;
      const api = await Barretenberg.new({ crsPath: crsDir, srsSize: SRS_SIZE });
      return { api, release: () => release(api) };
    } catch (error) {
      backends.created -= 1;
      throw error;
    }
  }
  return await new Promise<{ api: Barretenberg; release: () => void }>((resolve) => {
    backends.waiting.push((api) => resolve({ api, release: () => release(api) }));
  });
}

/** Release the cached backends. A process that is done proving can call this. */
export async function closeProver(): Promise<void> {
  for (const api of backends.idle) await api.destroy();
  backends.idle = [];
  backends.created = 0;
}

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
  // The backend is pointed at the seeded cache, never at the vendored directory: the library writes the
  // decompressed points and a lock file beside the ones it reads, and a vendored directory that grew two files
  // nobody pinned is a directory `checkCrs` refuses - which is how one proof made `registry serve` refuse to
  // start on a machine that had proved anything. The verifier has always done this; the prover did not.
  const backendDir = ensureCrsDir(undefined, options.crsDir);
  const circuit = CIRCUIT_FOR_CLAIM[statement.claim];
  const artifact = loadArtifact(circuit);
  const { api, release } = await acquireBackend(backendDir);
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
    release();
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
  const { api, release } = await acquireBackend(ensureCrsDir(undefined, options.crsDir));
  try {
    const { rootOf } = await import("./log-root.js");
    const root = await rootOf(api, window.entries, issuerField);
    return "0x" + Buffer.from(fieldToBytes(root)).toString("hex");
  } finally {
    release();
  }
}

export { bytesToField };
