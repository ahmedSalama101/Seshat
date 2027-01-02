// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `@seshat/zk` - zero-knowledge claims over a Seshat log, composed with the core verifier.
 *
 * The core package does not depend on this one and never imports it: an implementer who verifies
 * passports without ZK claims inherits neither 4 MB of wasm nor a reference string. Compose it where a
 * claim arrives:
 *
 *     import { verifyClaim } from "@seshat/zk";
 *     const verdict = await verifyClaim(claim, { expectedRoot: pinnedHead, trustedBecause: "the guild's signed log head" });
 *
 * Proving is the agent's own operation (KRS-006 §7.4), so `proveClaim` lives here too, on the same
 * package but on the other side of the wall: the verifier does not import it.
 */

export { closeProver, proveClaim, proverBackendStats, windowRoot, type ProveOptions } from "./prover.js";
export { verifyClaim, closeVerifier, type VerifyOptions } from "./verifier.js";
export { checkCrs, defaultCrsDir, ensureCrsDir, mergePins, pinnedHashes, CRS_FILES, SRS_SIZE, type CrsCheck } from "./crs.js";
export { fetchPinnedCrs } from "./crs-fetch.js";
export type { PinnedCrs } from "./crs-fetch.js";
export { MAX_ENTRIES, rootOf, leafOf, p2, FIELD_MODULUS, fieldToBytes, bytesToField } from "./log-root.js";
export { CIRCUIT_FOR_CLAIM, PUBLIC_INPUT_COUNT, loadArtifact, loadVerificationKey, artifactDigest, type CircuitName } from "./circuit.js";
export type { LogEntry, LogWindow, ClaimStatement, ZkClaim, ZkClaimVerdict } from "./claim.js";
