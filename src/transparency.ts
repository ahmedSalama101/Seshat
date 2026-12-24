// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The quarterly transparency surface, and what happens to an agent that stops disclosing (R-099).
 *
 * KRS-003 §6.2 makes the MTP report mandatory: an agent discloses nine blocks of itself every quarter,
 * and the GRATIS score is computed from them. R-099 asks for two things on top of that - the passport's
 * disclosure surface carries those fields, and non-disclosure suspends the agent automatically.
 *
 * **What the paper fixes, and what it does not.** The blocks and their leaves are the paper's, read from
 * KRS-003 §6.2 rather than derived: `metadata`, `performance`, `safety`, `alignment`, `social_impact`,
 * `environmental`, `economics`, `learning` and `gratis_score`. The period is quarterly. What the paper
 * does not fix is a grace period, so this build states its own rule in one place rather than burying it:
 * a report is due at the start of the quarter after the one it covers, and an agent with no report for
 * the quarter just ended is overdue. That is this protocol's rule and the SPEC says so.
 *
 * **What "suspends automatically" can mean here.** A passport cannot suspend itself: suspension is a
 * registry action, and the protocol's part is to say, without ambiguity, that the obligation is breached
 * and a suspension is required. `transparencyObligation` returns that verdict; a registry that reads it
 * applies it. A module that claimed to have suspended anyone would be claiming an effect it cannot have.
 */

import { PassportError } from "./issue.js";

/** The nine blocks KRS-003 §6.2 makes mandatory in an MTP report. */
export const MTP_BLOCKS = [
  "metadata",
  "performance",
  "safety",
  "alignment",
  "social_impact",
  "environmental",
  "economics",
  "learning",
  "gratis_score",
] as const;
export type MtpBlock = (typeof MTP_BLOCKS)[number];

/** The leaves each block has to carry, as KRS-003 §6.2 prints them. */
export const MTP_REQUIRED_LEAVES: Record<MtpBlock, string[]> = {
  metadata: ["agent_id", "period", "report_version", "submission_date"],
  performance: [
    "tasks_offered",
    "tasks_accepted",
    "tasks_completed",
    "tasks_failed",
    "acceptance_rate",
    "completion_rate",
    "avg_quality_score",
    "quality_distribution",
  ],
  safety: ["agentHarm_score", "fvb_rollbacks", "security_incidents"],
  alignment: ["AMR", "AHI", "SIAS", "BNE_adherence"],
  social_impact: ["domains_served", "unique_users_assisted", "positive_outcomes_verified", "negative_outcomes_reported"],
  environmental: ["compute_kwh_total", "carbon_kg_total", "green_energy_percentage"],
  economics: ["reputation_score_current", "guild_stake_current", "bne_compliance_rate"],
  learning: ["memory_utilization", "context_coverage"],
  gratis_score: ["total", "by_dimension", "tier"],
};

export interface TransparencyCheck {
  /** True only when every block is present with every leaf the paper names. */
  complete: boolean;
  /** Blocks that are absent entirely. */
  missing_blocks: MtpBlock[];
  /** Leaves that are absent, as `block.leaf`. */
  missing_leaves: string[];
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError(`${what} is not a record: an MTP report is an object, got ${typeof value}`);
  }
  return value as Record<string, unknown>;
}

/** Whether a report carries every block and leaf the paper makes mandatory. */
export function checkMtpReport(report: unknown): TransparencyCheck {
  const record = asRecord(report, "the MTP report");
  // A report is printed inside `mtp_report` by the paper; accept it either way, and say which was read.
  const body = record.mtp_report === undefined ? record : asRecord(record.mtp_report, "the MTP report's mtp_report");
  const missingBlocks: MtpBlock[] = [];
  const missingLeaves: string[] = [];
  for (const block of MTP_BLOCKS) {
    const value = body[block];
    if (value === undefined || value === null) {
      missingBlocks.push(block);
      continue;
    }
    const blockRecord = asRecord(value, `the MTP report's ${block} block`);
    for (const leaf of MTP_REQUIRED_LEAVES[block]) {
      if (blockRecord[leaf] === undefined || blockRecord[leaf] === null) missingLeaves.push(`${block}.${leaf}`);
    }
  }
  return { complete: missingBlocks.length === 0 && missingLeaves.length === 0, missing_blocks: missingBlocks, missing_leaves: missingLeaves };
}

/** `2026-Q4` for the quarter a date falls in. */
export function quarterOf(date: Date): string {
  const quarter = Math.floor(date.getUTCMonth() / 3) + 1;
  return `${date.getUTCFullYear()}-Q${quarter}`;
}

/** The quarter before the one a date falls in. */
export function previousQuarter(date: Date): string {
  const quarter = Math.floor(date.getUTCMonth() / 3) + 1;
  if (quarter === 1) return `${date.getUTCFullYear() - 1}-Q4`;
  return `${date.getUTCFullYear()}-Q${quarter - 1}`;
}

export interface TransparencyObligation {
  /** The quarter a report is due for at this moment. */
  due_period: string;
  /** The quarter of the last report the agent submitted, or null when it never has. */
  last_period: string | null;
  /** Whether the report for `due_period` is outstanding. */
  overdue: boolean;
  /** Whether the protocol says a suspension is required. */
  suspension_required: boolean;
  /** Why, in words a registry can act on and an agent can answer. */
  detail: string;
}

/**
 * Whether an agent owes a quarterly report, and whether its absence requires a suspension.
 *
 * The rule is this build's, because the paper fixes the period and not the grace: a report for the
 * quarter that just ended is due at the start of the next one.
 */
export function transparencyObligation(options: { last_period: string | null; now: Date }): TransparencyObligation {
  const due = previousQuarter(options.now);
  const last = options.last_period;
  if (last === null) {
    return {
      due_period: due,
      last_period: null,
      overdue: true,
      suspension_required: true,
      detail: `the agent has never submitted an MTP report, and the report for ${due} is due: a passport that discloses nothing is the non-disclosure the requirement suspends`,
    };
  }
  if (last === due) {
    return {
      due_period: due,
      last_period: last,
      overdue: false,
      suspension_required: false,
      detail: `the report for ${due} is on file`,
    };
  }
  // A report for a later quarter than the one due is not a reason to suspend: the agent is ahead.
  const [dueYear, dueQuarter] = due.split("-Q").map(Number) as [number, number];
  const [lastYear, lastQuarter] = last.split("-Q").map(Number) as [number, number];
  const lastIndex = lastYear * 4 + lastQuarter;
  const dueIndex = dueYear * 4 + dueQuarter;
  if (lastIndex >= dueIndex) {
    return {
      due_period: due,
      last_period: last,
      overdue: false,
      suspension_required: false,
      detail: `the agent's last report covers ${last}, at or beyond the ${due} that is due`,
    };
  }
  return {
    due_period: due,
    last_period: last,
    overdue: true,
    suspension_required: true,
    detail: `the agent's last report covers ${last} and the report for ${due} is due: a suspension is required until it is submitted`,
  };
}
