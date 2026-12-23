// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A record of the verifications that happened, that cannot become a record of who asked (SPEC §12.25,
 * R-048).
 *
 * R-048 asks for every verification request to be logged "together with the requesting party's
 * identity". The papers want an audit trail; what that phrasing produces in practice is a file that
 * says which party asked about which agent and when, and a file like that is worth stealing. So this
 * module keeps the audit trail and drops the surveillance:
 *
 *   - **The fact and the outcome.** Every entry records when a verification happened, which agent it was
 *     about, what the verdict was, how strong the passport was, and which checks failed. That is what an
 *     auditor needs to see that verification ran and what it said.
 *   - **No requester identity by default.** An entry records `requester: null` unless the requester
 *     asked to be named, in which case it records the DID they gave. The choice is theirs, made at the
 *     call, and the entry says which of the two it was (`named` or `anonymous`) so nobody has to infer
 *     it from a null.
 *   - **Nothing else.** The member set is closed, the same way the action log's is: an entry that
 *     carried the request's claims, the subject's data or a free-text note would be a place for exactly
 *     the record this module exists to avoid.
 *
 * Entries are chained the way the action log's are - each hashes the one before it - so a log that is
 * tampered with shows it. A log an operator can quietly edit is not an audit trail; it is a story.
 */

import { hashOf } from "./canonical.js";
import type { CheckResult } from "./verify.js";

/** The log's own name and version, hashed into every entry. */
export const VERIFICATION_LOG_VERSION = "seshat-verification-log-v1";

/** The outcomes a verification can have, as the verdicts already name them. */
export const VERIFICATION_OUTCOMES = ["valid", "valid-unchecked", "invalid"] as const;
export type VerificationOutcome = (typeof VERIFICATION_OUTCOMES)[number];

/** What one entry records, and the whole of what it may record. */
export interface VerificationEntryBody {
  seq: number;
  at: string;
  /** The agent the verification was about: the fact, not the asker. */
  subject: string;
  outcome: VerificationOutcome;
  strength: string;
  /** The ids of the checks that failed, sorted, so a reader sees what went wrong without the details. */
  failed_checks: string[];
  /** The DID of the party that asked, when they asked to be named, and null otherwise. */
  requester: string | null;
  /** Which of the two the field above is. Stated rather than inferred from a null. */
  requester_basis: "named" | "anonymous";
  prev: string | null;
}

export interface VerificationEntry extends VerificationEntryBody {
  hash: string;
}

const ALLOWED_MEMBERS = new Set([
  "seq",
  "at",
  "subject",
  "outcome",
  "strength",
  "failed_checks",
  "requester",
  "requester_basis",
  "prev",
  "hash",
]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** The hash of an entry: everything but the hash itself. */
export function verificationHash(body: VerificationEntryBody): string {
  return hashOf({ v: VERIFICATION_LOG_VERSION, ...body });
}

/** What is wrong with an entry's shape, as a list. */
export function validateVerificationEntry(entry: unknown): string[] {
  const issues: string[] = [];
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return ["the entry must be an object"];
  const e = entry as Record<string, unknown>;
  if (!Number.isSafeInteger(e.seq) || (e.seq as number) < 0) issues.push("seq must be a non-negative integer");
  if (typeof e.at !== "string" || !ISO_DATETIME.test(e.at)) issues.push("at must be an RFC 3339 timestamp with an offset");
  if (typeof e.subject !== "string" || e.subject.length === 0) issues.push("subject must be the agent the verification was about");
  if (typeof e.outcome !== "string" || !(VERIFICATION_OUTCOMES as readonly string[]).includes(e.outcome)) {
    issues.push(`outcome must be one of ${VERIFICATION_OUTCOMES.join(", ")}`);
  }
  if (typeof e.strength !== "string" || e.strength.length === 0) issues.push("strength must be the verdict's strength");
  if (!Array.isArray(e.failed_checks) || e.failed_checks.some((id) => typeof id !== "string")) {
    issues.push("failed_checks must be an array of check ids");
  }
  if (e.requester_basis !== "named" && e.requester_basis !== "anonymous") {
    issues.push("requester_basis must be named or anonymous");
  }
  if (e.requester_basis === "anonymous" && e.requester !== null) {
    // The whole point of the module: an entry cannot carry a requester and claim it did not.
    issues.push("an anonymous entry must not carry a requester: the log records who asked only when they asked to be named");
  }
  if (e.requester_basis === "named" && (typeof e.requester !== "string" || e.requester.length === 0)) {
    issues.push("a named entry must carry the requester's DID");
  }
  if (e.prev !== null && typeof e.prev !== "string") issues.push("prev must be a hash or null");
  for (const key of Object.keys(e)) {
    if (!ALLOWED_MEMBERS.has(key)) {
      issues.push(`${key} is not a member of a verification entry: the log records the fact and the outcome, not the request`);
    }
  }
  return issues;
}

export interface RecordVerificationOptions {
  entries: readonly VerificationEntry[];
  /** The verdict being recorded. Only the fields below are read from it. */
  verdict: { subject: string; outcome: VerificationOutcome; strength: string; failedChecks: string[] };
  /** The party that asked, and only when they asked to be named. */
  requester?: string | null;
  /** True when the requester asked to be named. Without it, nothing identifying is recorded. */
  named?: boolean;
  now: Date;
}

/**
 * Append one verification to a log.
 *
 * The requester is recorded only when `named` is true *and* a requester is supplied; a caller that
 * passes a requester without saying the party agreed to be named gets an anonymous entry, which is the
 * safe direction to be wrong in.
 */
export function recordVerification(options: RecordVerificationOptions): VerificationEntry {
  const head = options.entries.at(-1) ?? null;
  const named = options.named === true && typeof options.requester === "string" && options.requester.length > 0;
  const body: VerificationEntryBody = {
    seq: head ? head.seq + 1 : 0,
    at: options.now.toISOString(),
    subject: options.verdict.subject,
    outcome: options.verdict.outcome,
    strength: options.verdict.strength,
    failed_checks: [...options.verdict.failedChecks].sort(),
    requester: named ? (options.requester as string) : null,
    requester_basis: named ? "named" : "anonymous",
    prev: head ? head.hash : null,
  };
  const issues = validateVerificationEntry(body);
  if (issues.length > 0) throw new Error(`the verification cannot be recorded: ${issues.join("; ")}`);
  return { ...body, hash: verificationHash(body) };
}

export interface VerificationLogVerdict {
  valid: boolean;
  length: number;
  head: string | null;
  checks: CheckResult[];
  errors: string[];
}

/** Verify the log as a chain: contiguous, each entry hashing the one before it, each shape valid. */
export function verifyVerificationLog(entries: readonly VerificationEntry[]): VerificationLogVerdict {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict: VerificationLogVerdict = { valid: false, length: entries.length, head: entries.at(-1)?.hash ?? null, checks, errors };
  if (entries.length === 0) {
    checks.push({ id: "verification-log", status: "skipped", detail: "the log is empty: no verification has been recorded" });
    return verdict;
  }
  let previous: VerificationEntry | null = null;
  for (const [index, entry] of entries.entries()) {
    const issues = validateVerificationEntry(entry);
    if (issues.length > 0) {
      checks.push({ id: "verification-log", status: "fail", detail: `entry ${index}: ${issues.join("; ")}` });
      errors.push(`verification-log: entry ${index}`);
      return verdict;
    }
    if (entry.seq !== index) {
      checks.push({ id: "verification-log", status: "fail", detail: `entry ${index} has seq ${entry.seq}: the log has a gap or a repeat` });
      errors.push(`verification-log: entry ${index} out of order`);
      return verdict;
    }
    if ((previous?.hash ?? null) !== entry.prev) {
      checks.push({ id: "verification-log", status: "fail", detail: `entry ${index} does not link to the entry before it` });
      errors.push(`verification-log: entry ${index} does not chain`);
      return verdict;
    }
    const recomputed = verificationHash({
      seq: entry.seq,
      at: entry.at,
      subject: entry.subject,
      outcome: entry.outcome,
      strength: entry.strength,
      failed_checks: entry.failed_checks,
      requester: entry.requester,
      requester_basis: entry.requester_basis,
      prev: entry.prev,
    });
    if (recomputed !== entry.hash) {
      checks.push({ id: "verification-log", status: "fail", detail: `entry ${index} was edited after it was written` });
      errors.push(`verification-log: entry ${index} hash`);
      return verdict;
    }
    previous = entry;
  }
  const named = entries.filter((entry) => entry.requester_basis === "named").length;
  checks.push({
    id: "verification-log",
    status: "pass",
    detail: `${entries.length} verification(s), each chaining to the one before it; ${named} named the party that asked and ${entries.length - named} did not`,
  });
  verdict.valid = true;
  return verdict;
}

/**
 * What the log says without saying who asked.
 *
 * The counts an auditor wants - how many verifications ran, how many passed, which checks failed most -
 * computed from the entries with the requester field ignored entirely, so a summary cannot become a
 * side channel for the identities the log does not hold.
 */
export function summariseVerifications(entries: readonly VerificationEntry[]): {
  total: number;
  by_outcome: Record<string, number>;
  most_failed_checks: { check: string; count: number }[];
  named_requests: number;
} {
  const byOutcome: Record<string, number> = {};
  const failures = new Map<string, number>();
  for (const entry of entries) {
    byOutcome[entry.outcome] = (byOutcome[entry.outcome] ?? 0) + 1;
    for (const check of entry.failed_checks) failures.set(check, (failures.get(check) ?? 0) + 1);
  }
  return {
    total: entries.length,
    by_outcome: byOutcome,
    most_failed_checks: [...failures.entries()]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .map(([check, count]) => ({ check, count })),
    named_requests: entries.filter((entry) => entry.requester_basis === "named").length,
  };
}
