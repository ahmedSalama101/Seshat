// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Onboarding starts C3 and C4 empty (R-030, KRS-006 §4.2).
 *
 * The paper's onboarding sentence has two halves. The first - obtain C2 by passing a guild's
 * benchmarks - is `src/guild.ts`. The second is that C3 and C4 are *initialised empty*: a security
 * record with no incidents and an economic record with no tasks are what an agent starts with, and a
 * passport that arrived carrying somebody else's history is not a new agent's passport.
 *
 * Two functions and a check, because the failure to catch is a record that looks empty and is not:
 *
 * - `emptyC3SecurityRecord` and `emptyC4EconomicReputation` build the payloads, and the tests put both
 *   through `validateLayerPayload` so "empty" is a shape the schema accepts rather than one this module
 *   happens to produce.
 * - `onboardingLayerProblems` refuses a C3 or C4 that carries any history at onboarding and names the
 *   field that is not zero. Zero is the whole test: an agent that has done nothing has no incidents, no
 *   tasks, no ported reputation and no recovery to report.
 *
 * What this does not decide is when onboarding ends. That is the lifecycle's reading of the layers
 * (`src/lifecycle.ts`), and it stays there.
 */

import { PassportError } from "./issue.js";
import type { C3SecurityRecord, C4EconomicReputation } from "./types.js";

/** A security record with nothing in it: no incidents, no scores, no restores. */
export function emptyC3SecurityRecord(): C3SecurityRecord {
  return {
    gratis_score_current: 0,
    gratis_score_history: [],
    guard_score_current: 0,
    agentHarm_certification: {
      version: "none",
      overall_score: 0,
      passed: false,
      certificate_vc: null,
      last_assessed: new Date(0).toISOString(),
    },
    incident_summary: {
      P0_lifetime: 0,
      P1_lifetime: 0,
      P2_90d: 0,
      last_P0: null,
      last_P1: null,
    },
    fvb_stats: {
      rollback_rate_lifetime: 0,
      rollback_rate_90d: 0,
    },
  };
}

/** An economic record with nothing in it: no tasks, no value, no ported reputation. */
export function emptyC4EconomicReputation(): C4EconomicReputation {
  return {
    mizan_reputation_score: 0,
    reputation_tier: "Probation",
    lifetime_stats: {
      tasks_completed: 0,
      tasks_failed: 0,
      success_rate: 0,
      avg_quality_score: 0,
      total_economic_value_generated: 0,
      unique_clients_served: 0,
    },
    bne_compliance: {
      overall_rate: 0,
      deviation_count_lifetime: 0,
    },
    ported_reputation: [],
  };
}

/**
 * Does this field carry history?
 *
 * A value that is not a number is not a zero: `"5000"` written as text is a lifetime count someone meant
 * to send, and a check that reads it as empty lets a record with history through onboarding. So the only
 * thing that counts as empty is a number that is finite and zero, or a field that is not there at all.
 */
function carriesHistory(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value !== "number") return true;
  return !Number.isFinite(value) || value !== 0;
}

/**
 * Every field in a C3 or C4 that is not empty, named by path.
 *
 * An empty list means the record is what onboarding starts with. The check is deliberately about
 * content and not about presence: the layers have to be there, and what they must not carry is history.
 */
export function onboardingLayerProblems(layers: { c3?: unknown; c4?: unknown }): string[] {
  const problems: string[] = [];

  if (layers.c3 !== undefined) {
    const c3 = layers.c3 as Partial<C3SecurityRecord> | null;
    if (c3 === null || typeof c3 !== "object") throw new PassportError("a C3 at onboarding is a security record, not nothing");
    if (carriesHistory(c3.gratis_score_current)) problems.push("C3.gratis_score_current is not zero");
    if (carriesHistory(c3.guard_score_current)) problems.push("C3.guard_score_current is not zero");
    if (Array.isArray(c3.gratis_score_history) && c3.gratis_score_history.length > 0) {
      problems.push(`C3.gratis_score_history carries ${String(c3.gratis_score_history.length)} period(s)`);
    }
    const incidents = c3.incident_summary;
    if (incidents !== undefined) {
      for (const field of ["P0_lifetime", "P1_lifetime", "P2_90d"] as const) {
        if (carriesHistory(incidents[field])) problems.push(`C3.incident_summary.${field} is not zero`);
      }
      if (incidents.last_P0 !== null && incidents.last_P0 !== undefined) problems.push("C3.incident_summary.last_P0 names an incident");
      if (incidents.last_P1 !== null && incidents.last_P1 !== undefined) problems.push("C3.incident_summary.last_P1 names an incident");
    }
    const fvb = c3.fvb_stats;
    if (fvb !== undefined) {
      if (carriesHistory(fvb.rollback_rate_lifetime)) problems.push("C3.fvb_stats.rollback_rate_lifetime is not zero");
      if (carriesHistory(fvb.rollback_rate_90d)) problems.push("C3.fvb_stats.rollback_rate_90d is not zero");
    }
    if (c3.recovery_stats !== undefined && c3.recovery_stats !== null && carriesHistory(c3.recovery_stats.restores_attempted)) {
      problems.push("C3.recovery_stats counts restores, and an agent that has not launched has none");
    }
    if (c3.agentHarm_certification !== undefined && c3.agentHarm_certification.passed === true) {
      problems.push("C3.agentHarm_certification.passed is true, and a certification at onboarding is not an assessment");
    }
  }

  if (layers.c4 !== undefined) {
    const c4 = layers.c4 as Partial<C4EconomicReputation> | null;
    if (c4 === null || typeof c4 !== "object") throw new PassportError("a C4 at onboarding is an economic record, not nothing");
    if (carriesHistory(c4.mizan_reputation_score)) problems.push("C4.mizan_reputation_score is not zero");
    const stats = c4.lifetime_stats;
    if (stats !== undefined) {
      for (const field of ["tasks_completed", "tasks_failed", "success_rate", "avg_quality_score", "total_economic_value_generated", "unique_clients_served"] as const) {
        if (carriesHistory(stats[field])) problems.push(`C4.lifetime_stats.${field} is not zero`);
      }
    }
    const bne = c4.bne_compliance;
    if (bne !== undefined) {
      if (carriesHistory(bne.overall_rate)) problems.push("C4.bne_compliance.overall_rate is not zero");
      if (carriesHistory(bne.deviation_count_lifetime)) problems.push("C4.bne_compliance.deviation_count_lifetime is not zero");
    }
    if (Array.isArray(c4.ported_reputation) && c4.ported_reputation.length > 0) {
      problems.push(`C4.ported_reputation carries ${String(c4.ported_reputation.length)} ported record(s)`);
    }
  }

  return problems;
}
