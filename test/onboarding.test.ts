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

/**
 * The review's attack: a lifetime count written as text.
 *
 * `"5000"` is not zero, but a check that only asks `typeof value === "number"` reads it as empty, so a C4
 * that arrives with five thousand completed tasks and nine hundred thousand of economic value passed
 * onboarding with no problem at all. The record below is the honest empty one with two fields relabelled,
 * which is the smallest change that carries history, and the honest record next to it has to stay empty.
 */
test("a C4 whose lifetime counts are strings is refused, and each field is named", () => {
  const c4 = emptyC4EconomicReputation() as unknown as Record<string, unknown>;
  const stats = (c4.lifetime_stats as Record<string, unknown>);
  stats.tasks_completed = "5000";
  stats.total_economic_value_generated = "900000";
  const problems = onboardingLayerProblems({ c4 });
  assert.deepEqual(problems, [
    "C4.lifetime_stats.tasks_completed is not zero",
    "C4.lifetime_stats.total_economic_value_generated is not zero",
  ]);
  // The honest record with numbers in the same fields raises nothing, so the refusal is about the value
  // and not about the fields being present.
  assert.deepEqual(onboardingLayerProblems({ c4: emptyC4EconomicReputation() }), []);
});

test("a C3 whose scores are strings is refused rather than read as zero", () => {
  const c3 = emptyC3SecurityRecord() as unknown as Record<string, unknown>;
  c3.gratis_score_current = "0";
  c3.guard_score_current = "5";
  const problems = onboardingLayerProblems({ c3 });
  assert.deepEqual(problems, [
    "C3.gratis_score_current is not zero",
    "C3.guard_score_current is not zero",
  ]);
  assert.deepEqual(onboardingLayerProblems({ c3: emptyC3SecurityRecord() }), []);
});
