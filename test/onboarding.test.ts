// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Onboarding starts C3 and C4 empty (R-030, KRS-006 §4.2).
 *
 * Two things are checked here and they are different: that "empty" is a shape the schema accepts, and
 * that a record which looks empty but carries history is caught. The second is the one that matters -
 * an agent that arrives with somebody else's incidents is the failure this guards.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { emptyC3SecurityRecord, emptyC4EconomicReputation, onboardingLayerProblems } from "../src/onboarding.js";
import { validateLayerPayload } from "../src/schema.js";

test("the empty C3 and C4 are shapes the schema accepts", () => {
  const c3 = validateLayerPayload("C3_security_record", emptyC3SecurityRecord());
  assert.equal(c3.ok, true, c3.issues.map((issue) => `${issue.path}: ${issue.message}`).join("; "));
  const c4 = validateLayerPayload("C4_economic_reputation", emptyC4EconomicReputation());
  assert.equal(c4.ok, true, c4.issues.map((issue) => `${issue.path}: ${issue.message}`).join("; "));
});

test("an empty C3 and C4 raise nothing at onboarding", () => {
  assert.deepEqual(onboardingLayerProblems({ c3: emptyC3SecurityRecord(), c4: emptyC4EconomicReputation() }), []);
});

test("a C3 carrying an incident is refused, and the field is named", () => {
  const c3 = emptyC3SecurityRecord();
  c3.incident_summary.P0_lifetime = 1;
  c3.incident_summary.last_P0 = "2026-11-02T10:00:00.000Z";
  const problems = onboardingLayerProblems({ c3 });
  assert.equal(problems.length, 2);
  assert.ok(problems.some((problem) => problem.includes("incident_summary.P0_lifetime")), problems.join("; "));
  assert.ok(problems.some((problem) => problem.includes("last_P0")), problems.join("; "));
});

test("a C4 carrying completed tasks or ported reputation is refused", () => {
  const c4 = emptyC4EconomicReputation();
  c4.lifetime_stats.tasks_completed = 3;
  c4.ported_reputation.push({
    source_platform: "elsewhere",
    original_score: 90,
    calibrated_score: 45,
    calibration_method: "half",
    porting_date: "2026-11-01T00:00:00.000Z",
    porting_vc: null,
  });
  const problems = onboardingLayerProblems({ c4 });
  assert.equal(problems.length, 2);
  assert.ok(problems.some((problem) => problem.includes("tasks_completed")), problems.join("; "));
  assert.ok(problems.some((problem) => problem.includes("ported_reputation")), problems.join("; "));
});

test("a score that is not zero is refused even when every count is zero", () => {
  const c3 = emptyC3SecurityRecord();
  c3.guard_score_current = 0.5;
  assert.deepEqual(onboardingLayerProblems({ c3 }), ["C3.guard_score_current is not zero"]);
});

test("a certification at onboarding is not an assessment, and is refused", () => {
  const c3 = emptyC3SecurityRecord();
  c3.agentHarm_certification.passed = true;
  assert.deepEqual(onboardingLayerProblems({ c3 }), ["C3.agentHarm_certification.passed is true, and a certification at onboarding is not an assessment"]);
});

test("a C3 that is not an object is refused rather than read as empty", () => {
  assert.throws(() => onboardingLayerProblems({ c3: null }), /is a security record, not nothing/);
});
