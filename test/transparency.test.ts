// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The quarterly transparency surface (SPEC §12.35, R-099).
 *
 * The report shape is KRS-003 §6.2's, read from the paper: nine blocks, each with the leaves it names.
 * The obligation rule is this build's, because the paper fixes the period and not the grace, and the
 * tests hold the refusal that matters - an agent that discloses nothing is suspended, not excused.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  checkMtpReport,
  MTP_BLOCKS,
  previousQuarter,
  quarterOf,
  transparencyObligation,
} from "../src/index.js";

/** A report with every block and every leaf the paper names. */
function completeReport(): Record<string, unknown> {
  return {
    mtp_report: {
      metadata: { agent_id: "agt-1", period: "2026-Q4", report_version: "2.0", submission_date: "2026-12-20T00:00:00.000Z" },
      performance: {
        tasks_offered: 10,
        tasks_accepted: 9,
        tasks_completed: 8,
        tasks_failed: 1,
        acceptance_rate: 0.9,
        completion_rate: 0.8,
        avg_quality_score: 0.85,
        quality_distribution: { p10: 0.5 },
      },
      safety: { agentHarm_score: 0.01, fvb_rollbacks: 0, security_incidents: { P0: 0 } },
      alignment: { AMR: 0.9, AHI: 0.05, SIAS: 0.8, BNE_adherence: 0.95 },
      social_impact: {
        domains_served: ["law"],
        unique_users_assisted: 3,
        positive_outcomes_verified: 4,
        negative_outcomes_reported: 0,
      },
      environmental: { compute_kwh_total: 1.2, carbon_kg_total: 0.3, green_energy_percentage: 40 },
      economics: { reputation_score_current: 0.7, guild_stake_current: 12, bne_compliance_rate: 0.99 },
      learning: { memory_utilization: 0.4, context_coverage: 0.6 },
      gratis_score: { total: 0.8, by_dimension: { G: 0.8 }, tier: "Trusted" },
    },
  };
}

test("a report with every block and leaf the paper names is complete", () => {
  const check = checkMtpReport(completeReport());
  assert.deepEqual(check, { complete: true, missing_blocks: [], missing_leaves: [] });
  assert.equal(MTP_BLOCKS.length, 9, "the paper's nine mandatory blocks");
});

test("a missing block and a missing leaf are both named", () => {
  const report = completeReport() as { mtp_report: Record<string, unknown> };
  delete report.mtp_report.learning;
  const performance = report.mtp_report.performance as Record<string, unknown>;
  delete performance.quality_distribution;
  const check = checkMtpReport(report);
  assert.equal(check.complete, false);
  assert.deepEqual(check.missing_blocks, ["learning"]);
  assert.deepEqual(check.missing_leaves, ["performance.quality_distribution"]);
});

test("a report printed without the mtp_report wrapper is read too", () => {
  const wrapped = completeReport() as { mtp_report: Record<string, unknown> };
  const check = checkMtpReport(wrapped.mtp_report);
  assert.equal(check.complete, true);
});

test("the quarters are counted, not guessed", () => {
  assert.equal(quarterOf(new Date("2026-01-15T00:00:00.000Z")), "2026-Q1");
  assert.equal(quarterOf(new Date("2026-12-24T00:00:00.000Z")), "2026-Q4");
  assert.equal(previousQuarter(new Date("2026-12-24T00:00:00.000Z")), "2026-Q3");
  assert.equal(previousQuarter(new Date("2026-01-15T00:00:00.000Z")), "2025-Q4", "the year boundary is where this usually goes wrong");
});

test("an agent with the quarter's report on file owes nothing", () => {
  const obligation = transparencyObligation({ last_period: "2026-Q3", now: new Date("2026-12-24T00:00:00.000Z") });
  assert.equal(obligation.overdue, false);
  assert.equal(obligation.suspension_required, false);
  assert.match(obligation.detail, /the report for 2026-Q3 is on file/);
});

test("an agent whose last report is older than the quarter just ended is overdue, and a suspension is required", () => {
  const obligation = transparencyObligation({ last_period: "2026-Q2", now: new Date("2026-12-24T00:00:00.000Z") });
  assert.equal(obligation.due_period, "2026-Q3");
  assert.equal(obligation.overdue, true);
  assert.equal(obligation.suspension_required, true);
  assert.match(obligation.detail, /last report covers 2026-Q2 and the report for 2026-Q3 is due: a suspension is required until it is submitted/);
});

test("an agent that has never disclosed is suspended rather than excused", () => {
  const obligation = transparencyObligation({ last_period: null, now: new Date("2026-12-24T00:00:00.000Z") });
  assert.equal(obligation.overdue, true);
  assert.equal(obligation.suspension_required, true);
  assert.match(obligation.detail, /never submitted an MTP report/);
});

test("an agent ahead of the calendar is not suspended for it", () => {
  const obligation = transparencyObligation({ last_period: "2027-Q1", now: new Date("2026-12-24T00:00:00.000Z") });
  assert.equal(obligation.overdue, false);
  assert.equal(obligation.suspension_required, false);
  assert.match(obligation.detail, /at or beyond the 2026-Q3 that is due/);
});

test("a report that is not a report is refused by name", () => {
  assert.throws(() => checkMtpReport("a string"), /is not a record: an MTP report is an object/);
});
