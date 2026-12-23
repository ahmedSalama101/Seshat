// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The verification log (SPEC §12.25, R-048).
 *
 * The audit trail without the surveillance: the fact, the outcome and what failed, never who asked -
 * unless they asked to be named. The tests hold that boundary in both directions, the closed member set,
 * and the chain that makes the log tamper-evident.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  recordVerification,
  summariseVerifications,
  validateVerificationEntry,
  verificationHash,
  verifyVerificationLog,
  type VerificationEntry,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
const SUBJECT = "did:seshat:agent-under-test";

function record(entries: VerificationEntry[], overrides: { requester?: string; named?: boolean; outcome?: "valid" | "invalid" | "valid-unchecked"; failed?: string[] } = {}): VerificationEntry {
  return recordVerification({
    entries,
    verdict: {
      subject: SUBJECT,
      outcome: overrides.outcome ?? "valid",
      strength: "strong",
      failedChecks: overrides.failed ?? [],
    },
    ...(overrides.requester !== undefined ? { requester: overrides.requester } : {}),
    ...(overrides.named !== undefined ? { named: overrides.named } : {}),
    now: NOW,
  });
}

test("an entry records the fact and the outcome, and nothing about who asked", () => {
  const entry = record([]);
  assert.equal(entry.subject, SUBJECT);
  assert.equal(entry.outcome, "valid");
  assert.equal(entry.requester, null);
  assert.equal(entry.requester_basis, "anonymous");
  assert.deepEqual(Object.keys(entry).sort(), ["at", "failed_checks", "hash", "outcome", "prev", "requester", "requester_basis", "seq", "strength", "subject"]);
});

test("a requester is recorded only when they asked to be named", () => {
  const anonymous = record([], { requester: "did:seshat:asker" });
  assert.equal(anonymous.requester, null, "a requester passed without agreement to be named is not recorded");
  assert.equal(anonymous.requester_basis, "anonymous");
  const named = record([], { requester: "did:seshat:asker", named: true });
  assert.equal(named.requester, "did:seshat:asker");
  assert.equal(named.requester_basis, "named");
  // Claiming to be anonymous while carrying a requester is refused, not quietly cleaned up.
  const issues = validateVerificationEntry({ ...named, requester_basis: "anonymous" });
  assert.match(issues.join(" "), /an anonymous entry must not carry a requester/);
});

test("the member set is closed, so the log cannot become the request", () => {
  const entry = record([]);
  for (const member of ["claims", "presentation", "note", "client_name"]) {
    assert.match(validateVerificationEntry({ ...entry, [member]: "x" }).join(" "), /not a member of a verification entry/, member);
  }
  assert.deepEqual(validateVerificationEntry(entry), []);
});

test("the log is a chain, and an edited entry shows", () => {
  const first = record([]);
  const second = record([first], { outcome: "invalid", failed: ["revocation", "layer-credentials"] });
  const log = [first, second];
  assert.equal(verifyVerificationLog(log).valid, true);
  assert.equal(second.prev, first.hash);
  assert.deepEqual(second.failed_checks, ["layer-credentials", "revocation"], "sorted, so two readers see the same entry");

  const edited = [{ ...first, outcome: "invalid" as const }, second];
  const verdict = verifyVerificationLog(edited);
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /verification-log/);

  const relinked = [{ ...first, outcome: "invalid" as const, hash: verificationHash({ ...first, outcome: "invalid" }) }, second];
  assert.equal(verifyVerificationLog(relinked).valid, false, "a rewritten hash breaks the link after it");
});

test("a dropped entry leaves a gap, and an empty log is reported as empty", () => {
  const first = record([]);
  const second = record([first]);
  const third = record([first, second]);
  const holed = [first, third];
  assert.equal(verifyVerificationLog(holed).valid, false);
  const empty = verifyVerificationLog([]);
  assert.equal(empty.valid, false);
  assert.equal(empty.checks[0]?.status, "skipped");
});

test("the summary counts what happened without saying who asked", () => {
  const first = record([]);
  const second = record([first], { outcome: "invalid", failed: ["revocation"], requester: "did:seshat:asker", named: true });
  const third = record([first, second], { outcome: "invalid", failed: ["revocation"] });
  const summary = summariseVerifications([first, second, third]);
  assert.equal(summary.total, 3);
  assert.deepEqual(summary.by_outcome, { valid: 1, invalid: 2 });
  assert.deepEqual(summary.most_failed_checks, [{ check: "revocation", count: 2 }]);
  assert.equal(summary.named_requests, 1);
  // Nothing in the summary is an identifier.
  assert.equal(JSON.stringify(summary).includes("did:seshat:asker"), false);
});
