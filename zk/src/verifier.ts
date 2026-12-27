// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The verifier: a proof, a committed verification key, and the statement it is about.
 *
 * Nothing here imports the prover and nothing here fetches anything. The verification key in
 * `artifacts/` is committed, so no key is derived at verification time; the reference string is the
 * package's own pinned copy, so verification works with no network and no `~/.bb-crs` - which is the
 * property the papers rely on when they say a passport verifies offline (KRS-006 §7.2 Def. 10, and the
 * offline mode R-026 already holds).
 *
 * One thing measured rather than assumed: bb.js initialises the reference string for a verification as
 * well as for a proof, so a verifier does need those bytes on disk. It needs them locally, from this
 * package, and never over a network.
 *
 * What a verdict says: whose log, which window, which threshold, the root the proof commits to, whether
 * that root is the one this verifier pinned, and why the source it names is trusted. It never says the
 * entries were fine; it says the statement holds for that log.
 */

import { Barretenberg } from "@aztec/bb.js";
import type { ZkClaim, ZkClaimVerdict } from "./claim.js";
import { CIRCUIT_FOR_CLAIM, loadVerificationKey, PUBLIC_INPUT_COUNT } from "./circuit.js";
import { ensureCrsDir, SRS_SIZE } from "./crs.js";
import { bytesToField, fieldToBytes } from "./log-root.js";

export interface VerifyOptions {
  /**
   * The root this verifier holds for the issuer's log over that window - from the log's signed head, a
   * pinned snapshot, or a registry it already trusts. Supplying it is what turns "a proof about some
   * log" into "a proof about the log I asked about".
   */
  expectedRoot?: string;
  /** Why that root is trusted, in the caller's words. Reported back unchanged. */
  trustedBecause?: string;
  /** Where the pinned reference string is cached. Defaults to `~/.cache/seshat-zk/crs`. */
  crsDir?: string;
}

/** The settings the proof was generated with. A proof made for another target does not verify here. */
const VERIFY_SETTINGS = {
  ipaAccumulation: false,
  oracleHashType: "poseidon2" as const,
  disableZk: false,
  optimizedSolidityVerifier: false,
};

/**
 * One backend per process, per reference-string directory.
 *
 * The first call pays the reference-string init; every later call reuses it. Measured before caching:
 * 78-89 ms per verification against 6 ms with a key already in hand, which is a fourfold margin given
 * away on a per-call init and the kind of thing that breaks on a slower device.
 */
let backend: { api: Barretenberg; crsDir: string } | null = null;

async function backendFor(crsDir: string): Promise<Barretenberg> {
  if (backend && backend.crsDir === crsDir) return backend.api;
  if (backend) await backend.api.destroy();
  process.env.CRS_PATH = crsDir;
  const api = await Barretenberg.new({ crsPath: crsDir, srsSize: SRS_SIZE });
  backend = { api, crsDir };
  return api;
}

/** Release the cached backend. A long-running process that is done verifying can call this. */
export async function closeVerifier(): Promise<void> {
  if (backend) await backend.api.destroy();
  backend = null;
}

function hexField(value: string): Uint8Array {
  return fieldToBytes(BigInt(value.startsWith("0x") ? value : "0x" + value));
}

export async function verifyClaim(claim: ZkClaim, options: VerifyOptions = {}): Promise<ZkClaimVerdict> {
  const circuit = CIRCUIT_FOR_CLAIM[claim.statement.claim];
  const expectedInputs = PUBLIC_INPUT_COUNT[circuit];
  const verdict: ZkClaimVerdict = {
    claim: claim.statement.claim,
    issuer: claim.statement.issuer,
    window: { start: claim.statement.windowStart, end: claim.statement.windowEnd },
    threshold:
      claim.statement.claim === "tasks-gt-N"
        ? claim.statement.minTasks ?? null
        : claim.statement.claim === "quality-gte-Q"
          ? claim.statement.minQuality ?? null
          : claim.statement.claim === "collab-count-gt-N"
            ? claim.statement.minCollabs ?? null
            : claim.statement.claim === "domain-proficiency-gte"
              ? claim.statement.minProficiency ?? null
              : claim.statement.claim === "economic-value-gte-V"
                ? claim.statement.minValue ?? null
                : claim.statement.claim === "success-rate-gte-R"
                  ? claim.statement.minRate ?? null
                  : claim.statement.claim === "unique-clients-gt-N"
                    ? claim.statement.minClients ?? null
                    : null,
    root: claim.root,
    verified: false,
    rootMatches: null,
    trustedBecause: options.trustedBecause ?? "no source was named by the caller",
    reason: "",
  };

  if (claim.publicInputs.length !== expectedInputs) {
    verdict.reason = `a ${claim.statement.claim} proof carries ${expectedInputs} public inputs, this one carries ${claim.publicInputs.length}`;
    return verdict;
  }
  // The statement in the clear must be the statement the proof is about.
  const [issuerInput, startInput, endInput] = claim.publicInputs;
  const rootInput = claim.publicInputs[claim.publicInputs.length - 1];
  if (bytesToField(hexField(issuerInput)) !== BigInt(claim.statement.issuerField)) {
    verdict.reason = "the issuer in the statement is not the issuer the proof commits to";
    return verdict;
  }
  if (Number(bytesToField(hexField(startInput))) !== claim.statement.windowStart || Number(bytesToField(hexField(endInput))) !== claim.statement.windowEnd) {
    verdict.reason = "the window in the statement is not the window the proof commits to";
    return verdict;
  }
  if (claim.statement.claim === "tasks-gt-N") {
    const threshold = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (threshold !== (claim.statement.minTasks ?? 0)) {
      verdict.reason = "the threshold in the statement is not the threshold the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "quality-gte-Q") {
    const score = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (score !== (claim.statement.minQuality ?? 0)) {
      verdict.reason = "the quality score in the statement is not the score the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "collab-count-gt-N") {
    const threshold = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (threshold !== (claim.statement.minCollabs ?? 0)) {
      verdict.reason = "the collaboration threshold in the statement is not the threshold the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "unique-clients-gt-N") {
    const threshold = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (threshold !== (claim.statement.minClients ?? 0)) {
      verdict.reason = "the client threshold in the statement is not the threshold the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "success-rate-gte-R") {
    const rate = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (rate !== (claim.statement.minRate ?? 0)) {
      verdict.reason = "the rate in the statement is not the rate the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "economic-value-gte-V") {
    const total = Number(bytesToField(hexField(claim.publicInputs[3])));
    if (total !== (claim.statement.minValue ?? 0)) {
      verdict.reason = "the total in the statement is not the total the proof commits to";
      return verdict;
    }
  }
  if (claim.statement.claim === "domain-proficiency-gte") {
    if (claim.statement.domainField === undefined) {
      verdict.reason = "a domain-proficiency claim names the domain as a field element";
      return verdict;
    }
    const domain = bytesToField(hexField(claim.publicInputs[3]));
    if (domain !== BigInt(claim.statement.domainField)) {
      verdict.reason = "the domain in the statement is not the domain the proof commits to";
      return verdict;
    }
    const score = Number(bytesToField(hexField(claim.publicInputs[4])));
    if (score !== (claim.statement.minProficiency ?? 0)) {
      verdict.reason = "the proficiency score in the statement is not the score the proof commits to";
      return verdict;
    }
  }
  if (bytesToField(hexField(rootInput)) !== BigInt(claim.root)) {
    verdict.reason = "the root in the claim is not the root among its public inputs";
    return verdict;
  }
  if (options.expectedRoot !== undefined) {
    verdict.rootMatches = BigInt(options.expectedRoot) === BigInt(claim.root);
    if (!verdict.rootMatches) {
      verdict.reason = `the proof commits to root ${claim.root}, not the ${options.expectedRoot} this verifier holds for that log and window`;
      return verdict;
    }
  }

  // The library initialises the reference string for a verification too, and caches the decompressed
  // points beside it, so verification reads the pinned bytes from a writable copy - never from the
  // network. `ensureCrsDir` seeds that copy from the package and checks it against the pins.
  // The library's own reader takes CRS_PATH from the environment rather than from the option, so the
  // path is set here: the pinned cache, never the library's default under the home directory, and
  // never a download.
  const api = await backendFor(ensureCrsDir(options.crsDir));
  {
    const vk = loadVerificationKey(circuit);
    const fields: Uint8Array[] = [];
    const proofBytes = Buffer.from(claim.proof.replace(/^0x/, ""), "hex");
    for (let i = 0; i < proofBytes.length; i += 32) fields.push(Uint8Array.from(proofBytes.subarray(i, i + 32)));
    const result = await api.circuitVerify({
      verificationKey: Uint8Array.from(Buffer.from(vk, "hex")),
      publicInputs: claim.publicInputs.map(hexField),
      proof: fields,
      settings: VERIFY_SETTINGS,
    });
    verdict.verified = result.verified;
    verdict.reason = result.verified
      ? `the statement holds for this log over this window${verdict.rootMatches === true ? ", and the root is the one this verifier holds" : ""}`
      : "the proof does not verify against the circuit's key";
    return verdict;
  }
}
