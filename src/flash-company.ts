// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A flash company that records a real Shapley distribution (R-085).
 *
 * R-085 says a passport must carry a `flash_companies_history`: company id, role, final Shapley value,
 * dissolution type, reputation delta and timestamp. The field is in C5 (see `FlashCompanyEntry`). What
 * makes the field worth carrying is that the number in it is computed rather than claimed, and that is
 * what this module does.
 *
 * KRS-039 makes a flash company a cooperative game: a set of agents, a characteristic function `v` that
 * says what every subset could earn on its own, and a distribution of what the whole coalition earns.
 * The Shapley value is the unique distribution satisfying efficiency, symmetry, the null-player property
 * and additivity - and those four are exactly what the tests hold, because a distribution that misses
 * one of them is a number somebody picked.
 *
 * **Dynamic Shapley.** The paper's own contribution is the observation that `v` changes while the
 * company runs, so it defines `phi_i^dyn(t) = phi_i(v_0) + integral of phi-dot`. This build computes it
 * the honest way: the company is a sequence of intervals, each with its own characteristic function, and
 * the distribution awarded at dissolution is the sum of the interval distributions. That is the integral
 * evaluated over the intervals the caller recorded, not a smoothing of them.
 *
 * **What this is not.** A reference company proves the arithmetic and the record, not that a market of
 * flash companies exists. The characteristic function is supplied by the caller, because what a
 * coalition can earn is a fact about the world and not something this repository can measure.
 */

import { PassportError } from "./issue.js";
import type { FlashCompanyEntry } from "./types.js";

/** What a subset of the company could earn on its own. The caller supplies it; the paper does not model it. */
export type CharacteristicFunction = (subset: readonly string[]) => number;

/** Beyond this many members the exact computation is 2^n and the caller should think again. */
export const MAX_EXACT_MEMBERS = 12;

export interface ShapleyOptions {
  /** A label for the interval, carried into the record so a reader knows which round this was. */
  interval?: string;
}

function assertCoalition(members: readonly string[]): void {
  if (!Array.isArray(members) || members.length === 0) {
    throw new PassportError("a flash company has at least one member");
  }
  if (members.length > MAX_EXACT_MEMBERS) {
    throw new PassportError(
      `an exact Shapley value over ${members.length} members is 2^${members.length} subsets: this build computes up to ${MAX_EXACT_MEMBERS}, and a sampled value would be a different number wearing the same name`,
    );
  }
  const seen = new Set<string>();
  for (const member of members) {
    if (typeof member !== "string" || member.length === 0) {
      throw new PassportError("every member of a flash company has a DID");
    }
    if (seen.has(member)) {
      throw new PassportError(`${member} appears twice in the coalition: one agent, one share`);
    }
    seen.add(member);
  }
}

function subsets<T>(items: readonly T[]): T[][] {
  const out: T[][] = [];
  for (let mask = 0; mask < 1 << items.length; mask += 1) {
    const subset: T[] = [];
    for (let index = 0; index < items.length; index += 1) {
      if (mask & (1 << index)) subset.push(items[index] as T);
    }
    out.push(subset);
  }
  return out;
}

function factorial(n: number): number {
  let result = 1;
  for (let index = 2; index <= n; index += 1) result *= index;
  return result;
}

/**
 * The exact Shapley value of every member.
 *
 * `phi_i = sum over S not containing i of |S|!(n-|S|-1)!/n! * (v(S + i) - v(S))`, evaluated over every
 * subset. The values sum to `v(N)`, a member who adds nothing to any coalition gets nothing, and two
 * members who add the same amount to every coalition get the same - the three properties the tests hold.
 */
export function shapleyDistribution(
  members: readonly string[],
  value: CharacteristicFunction,
  options: ShapleyOptions = {},
): Record<string, number> {
  assertCoalition(members);
  if (typeof value !== "function") {
    throw new PassportError("a flash company needs a characteristic function: what a coalition could earn is not guessable");
  }
  const n = members.length;
  const others = (member: string) => members.filter((candidate) => candidate !== member);
  const result: Record<string, number> = {};

  for (const member of members) {
    let total = 0;
    for (const subset of subsets(others(member))) {
      const size = subset.length;
      const weight = (factorial(size) * factorial(n - size - 1)) / factorial(n);
      const without = value(subset);
      const with_ = value([...subset, member]);
      const marginal = with_ - without;
      if (!Number.isFinite(marginal)) {
        throw new PassportError(
          `the characteristic function returned ${JSON.stringify(marginal)} as the marginal value of ${member} in ${options.interval ?? "this interval"}`,
        );
      }
      total += weight * marginal;
    }
    result[member] = total;
  }
  return result;
}

/** One interval of a company's life, with the characteristic function that held during it. */
export interface CompanyInterval {
  /** A label for the interval, e.g. `2026-12-14T09:00Z`. */
  at: string;
  value: CharacteristicFunction;
}

export interface FlashCompanyRecord {
  company_id: string;
  members: string[];
  /** The intervals the company ran through, oldest first. */
  intervals: CompanyInterval[];
}

/**
 * A company's final distribution: the sum of its intervals' Shapley values.
 *
 * This is the paper's `phi_i^dyn` evaluated over the intervals that were recorded rather than over a
 * smooth curve nobody measured.
 */
export function dynamicShapley(company: FlashCompanyRecord): Record<string, number> {
  if (typeof company.company_id !== "string" || company.company_id.length === 0) {
    throw new PassportError("a flash company record names the company");
  }
  assertCoalition(company.members);
  if (!Array.isArray(company.intervals) || company.intervals.length === 0) {
    throw new PassportError(
      "a company with no intervals has no distribution: a company that ran for no time awarded nothing",
    );
  }
  const total: Record<string, number> = Object.fromEntries(company.members.map((member) => [member, 0]));
  for (const interval of company.intervals) {
    if (typeof interval.at !== "string" || Number.isNaN(Date.parse(interval.at))) {
      throw new PassportError(`an interval has to carry an RFC 3339 instant, got ${JSON.stringify(interval.at)}`);
    }
    const distribution = shapleyDistribution(company.members, interval.value, { interval: interval.at });
    for (const member of company.members) {
      total[member] = (total[member] ?? 0) + (distribution[member] ?? 0);
    }
  }
  return total;
}

export interface DissolutionOptions {
  company_id: string;
  member: string;
  role: string;
  /** How the company ended. */
  dissolution_type: FlashCompanyEntry["dissolution_type"];
  /** How the member's reputation moved, in whatever unit the caller tracks. */
  reputation_delta: number;
  /** When the distribution was recorded. */
  timestamp: string;
}

/**
 * Turn a company's final distribution into the entry a passport carries.
 *
 * The member has to be in the company: a history entry for an agent that was not there is a claim with
 * nothing behind it.
 */
export function flashCompanyEntry(company: FlashCompanyRecord, options: DissolutionOptions): FlashCompanyEntry {
  const distribution = dynamicShapley(company);
  if (!company.members.includes(options.member)) {
    throw new PassportError(
      `${options.member} is not a member of ${company.company_id}: a history entry for an agent that was not there is a claim with nothing behind it`,
    );
  }
  if (Number.isNaN(Date.parse(options.timestamp))) {
    throw new PassportError(`a distribution's timestamp has to be RFC 3339, got ${JSON.stringify(options.timestamp)}`);
  }
  if (!Number.isFinite(options.reputation_delta)) {
    throw new PassportError("a reputation delta is a number, and may be negative");
  }
  return {
    company_id: options.company_id,
    role: options.role,
    final_shapley_value: distribution[options.member] ?? 0,
    dissolution_type: options.dissolution_type,
    reputation_delta: options.reputation_delta,
    timestamp: options.timestamp,
  };
}
