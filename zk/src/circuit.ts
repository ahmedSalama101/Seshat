// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The compiled circuits and their verification keys, loaded from `artifacts/`.
 *
 * The ACIR bytecode is what the prover runs; the verification key is what the verifier checks against,
 * committed so that verification needs neither the circuit's proving material nor the reference string.
 * A key that changed without the bytecode changing would be a different circuit, so a test pins the
 * hash of each pair.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { ClaimStatement, LogEntry, LogWindow } from "./claim.js";
import { laneOf, MAX_ENTRIES, valueOf } from "./log-root.js";

export type CircuitName =
  | "no_p0"
  | "tasks_gt_n"
  | "quality_gte"
  | "collab_gt_n"
  | "domain_prof_gte"
  | "economic_value_gte"
  | "success_rate_gte"
  | "unique_clients_gt_n"
  | "no_open_dispute"
  | "claim_proficiency"
  | "claim_guild_member"
  | "claim_gratis_tier"
  | "claim_uptime"
  | "claim_human_verified";

/** Which circuit answers which claim. */
export const CIRCUIT_FOR_CLAIM: Record<ClaimStatement["claim"], CircuitName> = {
  "no-P0-incident": "no_p0",
  "tasks-gt-N": "tasks_gt_n",
  "quality-gte-Q": "quality_gte",
  "collab-count-gt-N": "collab_gt_n",
  "domain-proficiency-gte": "domain_prof_gte",
  "economic-value-gte-V": "economic_value_gte",
  "success-rate-gte-R": "success_rate_gte",
  "unique-clients-gt-N": "unique_clients_gt_n",
  "no-open-dispute": "no_open_dispute",
};

/** The number of public inputs each circuit takes, the root included. */
export const PUBLIC_INPUT_COUNT: Record<CircuitName, number> = {
  no_p0: 4,
  tasks_gt_n: 5,
  quality_gte: 5,
  collab_gt_n: 5,
  domain_prof_gte: 6,
  economic_value_gte: 5,
  success_rate_gte: 5,
  unique_clients_gt_n: 5,
  no_open_dispute: 4,
  claim_proficiency: 5,
  claim_guild_member: 4,
  claim_gratis_tier: 5,
  claim_uptime: 5,
  claim_human_verified: 4,
};

export function artifactsDir(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "..", "..", "artifacts");
}

/** The compiled circuit, as nargo wrote it. */
export function loadArtifact(name: CircuitName): { bytecode: string } & Record<string, unknown> {
  return JSON.parse(readFileSync(join(artifactsDir(), `${name}.json`), "utf8"));
}

/** The verification key for a circuit, hex. */
export function loadVerificationKey(name: CircuitName): string {
  const parsed = JSON.parse(readFileSync(join(artifactsDir(), `${name}.vk.json`), "utf8")) as { key: string };
  return parsed.key;
}

/** The circuit's inputs, from a window and the statement the proof will be about. */
export function encodeInputs(window: LogWindow, statement: ClaimStatement): Record<string, unknown> {
  if (window.entries.length > MAX_ENTRIES) {
    throw new Error(`a window holds at most ${MAX_ENTRIES} entries; this one has ${window.entries.length}`);
  }
  const pad = <T>(values: T[], empty: T): T[] =>
    Array.from({ length: MAX_ENTRIES }, (_, i) => (i < values.length ? values[i] : empty));
  const ids = window.entries.map((entry: LogEntry) => entry.id);
  const inputs: Record<string, unknown> = {
    entry_ids: pad(ids, "0"),
    entry_kind: pad(window.entries.map((entry) => entry.kind), 0),
    entry_severity: pad(window.entries.map((entry) => laneOf(entry)), 0),
    entry_time: pad(window.entries.map((entry) => entry.time), 0),
    present: pad(window.entries.map(() => true), false),
    entry_value: pad(window.entries.map((entry) => String(valueOf(entry))), "0"),
    log_issuer: statement.issuerField,
    window_start: String(window.start),
    window_end: String(window.end),
  };
  if (statement.claim === "tasks-gt-N") inputs.min_tasks = String(statement.minTasks ?? 0);
  if (statement.claim === "quality-gte-Q") inputs.min_quality = String(statement.minQuality ?? 0);
  if (statement.claim === "collab-count-gt-N") inputs.min_collabs = String(statement.minCollabs ?? 0);
  if (statement.claim === "economic-value-gte-V") inputs.min_value = String(statement.minValue ?? 0);
  if (statement.claim === "success-rate-gte-R") inputs.min_rate = String(statement.minRate ?? 0);
  if (statement.claim === "unique-clients-gt-N") inputs.min_clients = String(statement.minClients ?? 0);
  if (statement.claim === "domain-proficiency-gte") {
    if (statement.domainField === undefined) throw new Error("a domain-proficiency claim names the domain as a field element");
    inputs.domain = statement.domainField;
    inputs.min_proficiency = String(statement.minProficiency ?? 0);
  }
  return inputs;
}

/** The hash of a circuit's bytecode and key, so a change to either is visible in a test. */
export function artifactDigest(name: CircuitName): { bytecode: string; key: string } {
  const artifact = loadArtifact(name);
  const key = loadVerificationKey(name);
  return {
    bytecode: createHash("sha256").update(artifact.bytecode).digest("hex"),
    key: createHash("sha256").update(key).digest("hex"),
  };
}
