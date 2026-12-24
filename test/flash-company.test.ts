// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A flash company that records a real Shapley distribution (SPEC §12.40, R-085).
 *
 * The tests hold the axioms, because a distribution that misses one of them is a number somebody picked:
 * efficiency (the shares add to what the coalition earned), symmetry (equal contributors get equal
 * shares), the null-player property (a member who adds nothing gets nothing), and additivity across the
 * intervals a company ran through.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  dynamicShapley,
  flashCompanyEntry,
  MAX_EXACT_MEMBERS,
  shapleyDistribution,
  type FlashCompanyRecord,
} from "../src/index.js";

/** Shapley weights are fractions, so equality is to within floating point. */
function close(actual: number | undefined, expected: number, what = ""): void {
  assert.ok(
    typeof actual === "number" && Math.abs(actual - expected) < 1e-9,
    `${what}: expected ${expected}, got ${String(actual)}`,
  );
}

const A = "did:seshat:a";
const B = "did:seshat:b";
const C = "did:seshat:c";

test("the shares add up to what the coalition earned", () => {
  const value = (subset: readonly string[]) => subset.length * 10;
  const distribution = shapleyDistribution([A, B, C], value);
  const total = Object.values(distribution).reduce((sum, share) => sum + share, 0);
  assert.ok(Math.abs(total - value([A, B, C])) < 1e-9, `efficiency: ${total} must equal ${value([A, B, C])}`);
  for (const member of [A, B, C]) close(distribution[member], 10, member);
});

test("two members who add the same to every coalition get the same share", () => {
  const value = (subset: readonly string[]) => (subset.includes(A) ? 100 : 0) + subset.length;
  const distribution = shapleyDistribution([A, B, C], value);
  close(distribution[B], distribution[C] ?? NaN, "symmetry: B and C are interchangeable here");
  assert.ok((distribution[A] ?? 0) > (distribution[B] ?? 0), "A carries the coalition and earns more");
});

test("a member who adds nothing to any coalition gets nothing", () => {
  const value = (subset: readonly string[]) => (subset.includes(A) || subset.includes(B) ? 50 : 0);
  const distribution = shapleyDistribution([A, B, C], value);
  close(distribution[C], 0, "the null player earns the null share");
  close(distribution[A], 25);
  close(distribution[B], 25);
});

test("a company's final distribution is the sum over the intervals it ran through", () => {
  const company: FlashCompanyRecord = {
    company_id: "flash-1",
    members: [A, B],
    intervals: [
      { at: "2026-12-14T09:00:00.000Z", value: (subset) => subset.length * 4 },
      { at: "2026-12-14T10:00:00.000Z", value: (subset) => (subset.includes(A) ? 30 : 0) },
    ],
  };
  const distribution = dynamicShapley(company);
  // First interval: v = |S| * 4, so each member's marginal is 4 in every coalition it can join.
  // Second: v = 30 when A is present, so A carries all of it and B's marginal is zero throughout.
  close(distribution[A], 4 + 30, "the interval shares add up");
  close(distribution[B], 4 + 0);
});

test("a member's history entry carries the value the distribution awarded, and nothing invented", () => {
  const company: FlashCompanyRecord = {
    company_id: "flash-1",
    members: [A, B],
    intervals: [{ at: "2026-12-14T09:00:00.000Z", value: (subset) => subset.length * 10 }],
  };
  const entry = flashCompanyEntry(company, {
    company_id: "flash-1",
    member: A,
    role: "analyst",
    dissolution_type: "completed",
    reputation_delta: 0.02,
    timestamp: "2026-12-14T11:00:00.000Z",
  });
  assert.deepEqual(entry, {
    company_id: "flash-1",
    role: "analyst",
    final_shapley_value: 10,
    dissolution_type: "completed",
    reputation_delta: 0.02,
    timestamp: "2026-12-14T11:00:00.000Z",
  });
});

test("an agent that was not in the company has no history entry", () => {
  const company: FlashCompanyRecord = {
    company_id: "flash-1",
    members: [A, B],
    intervals: [{ at: "2026-12-14T09:00:00.000Z", value: (subset) => subset.length }],
  };
  assert.throws(
    () =>
      flashCompanyEntry(company, {
        company_id: "flash-1",
        member: C,
        role: "analyst",
        dissolution_type: "completed",
        reputation_delta: 0,
        timestamp: "2026-12-14T11:00:00.000Z",
      }),
    /is not a member of flash-1: a history entry for an agent that was not there is a claim with nothing behind it/,
  );
});

test("a coalition too large to compute exactly is refused rather than sampled", () => {
  const members = Array.from({ length: MAX_EXACT_MEMBERS + 1 }, (_, index) => `did:seshat:m${index}`);
  assert.throws(
    () => shapleyDistribution(members, (subset) => subset.length),
    /an exact Shapley value over 13 members is 2\^13 subsets/,
  );
});

test("a company or a coalition that says nothing is refused by name", () => {
  assert.throws(() => shapleyDistribution([], (subset) => subset.length), /has at least one member/);
  assert.throws(() => shapleyDistribution([A, A], (subset) => subset.length), /appears twice in the coalition/);
  assert.throws(() => shapleyDistribution([A], undefined as never), /needs a characteristic function/);
  assert.throws(
    () => dynamicShapley({ company_id: "", members: [A], intervals: [] }),
    /names the company/,
  );
  assert.throws(
    () => dynamicShapley({ company_id: "flash-1", members: [A], intervals: [] }),
    /a company that ran for no time awarded nothing/,
  );
});
