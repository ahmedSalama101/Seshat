// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The two claims this package proves, and the shape a verdict takes.
 *
 * KRS-006 §7.3 names the claim library: `claim:tasks-gt-N` and `claim:no-P0-incident` among the seven.
 * The private input is the log; the public output is π and the truth of the statement (§7.2 Def. 10).
 * This build makes the statement say which log, which window and which threshold, because a proof that
 * says only "some log" cannot be checked against the log the verifier asked about - the extra public
 * input is the statement, never the entries.
 */

/** An entry in the issuer's log. `kind` is 1 for a task, 2 for an incident. `severity` 0 is P0. */
export interface LogEntry {
  id: string;
  /**
   * The declared kind space: 1 a completed task, 2 an incident, 3 a verified collaboration, 4 a guild
   * assessment of a domain, 5 a failed task, 6 a client served, 7 a dispute opened, 8 a dispute closed.
   */
  kind: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  severity: 0 | 1 | 2 | 3;
  time: number;
  /**
   * A completed task's quality score, 0..100.
   *
   * It rides in the leaf's `severity` lane, which a task entry does not otherwise use, so one leaf and
   * one root answer the task count and the quality score together. Absent, the lane holds `severity`
   * and the entry counts as a task with quality 0, which is why a quality claim refuses a window whose
   * task entries do not carry one.
   */
  quality?: number;
  /**
   * The number the claim about this entry is about: an amount in minor units, a client, a dispute.
   *
   * It rides in the leaf's fifth lane. Absent, it is zero, so an entry written before the lane existed
   * hashes as it did.
   */
  value?: number;
}

/** The window a statement is about, and the entries the prover holds for it. */
export interface LogWindow {
  entries: LogEntry[];
  start: number;
  end: number;
}

/** What a proof asserts, in the clear. */
export interface ClaimStatement {
  claim:
    | "no-P0-incident"
    | "tasks-gt-N"
    | "quality-gte-Q"
    | "collab-count-gt-N"
    | "domain-proficiency-gte"
    | "economic-value-gte-V"
    | "success-rate-gte-R"
    | "unique-clients-gt-N"
    | "no-open-dispute";
  /** The log issuer, as a field element in decimal. */
  issuerField: string;
  /** The same issuer as a reader names it: a DID, a registry name, a guild. */
  issuer: string;
  windowStart: number;
  windowEnd: number;
  /** `tasks-gt-N` only: the threshold the proof is about. */
  minTasks?: number;
  /** `quality-gte-Q` only: the score the window's assessed quality has to reach. */
  minQuality?: number;
  /** `collab-count-gt-N` only: the number of verified collaborations the window has to exceed. */
  minCollabs?: number;
  /** `domain-proficiency-gte` only: the domain as a reader names it. */
  domain?: string;
  /** `domain-proficiency-gte` only: the same domain as a field element, which is what the circuit takes. */
  domainField?: string;
  /** `domain-proficiency-gte` only: the score the latest assessment of that domain has to reach. */
  minProficiency?: number;
  /** `economic-value-gte-V` only: the total, in minor units, the window's completed tasks have to reach. */
  minValue?: number;
  /** `success-rate-gte-R` only: the rate, in whole percent, completed over completed plus failed. */
  minRate?: number;
  /** `unique-clients-gt-N` only: the number of distinct clients the window has to exceed. */
  minClients?: number;
}

/** A proof, and the statement it is about. */
export interface ZkClaim {
  statement: ClaimStatement;
  /** The proof, hex. */
  proof: string;
  /** The public inputs, hex, in the order the circuit takes them. The last is the log root. */
  publicInputs: string[];
  /** The log root the proof commits to, hex. */
  root: string;
  bytes: number;
}

/** What a verifier reports. */
export interface ZkClaimVerdict {
  claim: ClaimStatement["claim"];
  /** Whose log the proof is about. */
  issuer: string;
  window: { start: number; end: number };
  threshold: number | null;
  /** The root the proof commits to, hex. */
  root: string;
  verified: boolean;
  /** Whether the root is the one the caller pinned for this issuer and window; null when none was given. */
  rootMatches: boolean | null;
  /** Why the source the statement names is one this verifier accepts. */
  trustedBecause: string;
  reason: string;
}
