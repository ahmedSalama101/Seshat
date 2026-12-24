// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Passport coverage, measured (SPEC §12.39, R-096).
 *
 * The tests hold the number and the refusal to produce one: an empty population is not 0% and not 100%,
 * a doubled agent does not pad the denominator, and a full passport that does not verify is not full.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { COVERAGE_THRESHOLD, LAYER_KEYS, measureCoverage, type CoveredAgent } from "../src/index.js";

const ALL = [...LAYER_KEYS];

function agent(did: string, overrides: Partial<CoveredAgent> = {}): CoveredAgent {
  return { did, layers: ALL, verified: true, ...overrides };
}

test("a population where everyone holds a full passport is 100%, and Gate 3 holds", () => {
  const report = measureCoverage([agent("did:a"), agent("did:b", { core: true }), agent("did:c", { core: true })], {
    population: "the two core agents and one other",
  });
  assert.equal(report.measurable, true);
  assert.equal(report.total, 3);
  assert.equal(report.full, 3);
  assert.equal(report.coverage, 1);
  assert.equal(report.meets_threshold, true);
  assert.equal(report.core_total, 2);
  assert.equal(report.core_full, 2);
  assert.equal(report.gate3_met, true);
  assert.deepEqual(report.gaps, []);
  assert.equal(COVERAGE_THRESHOLD, 0.95);
});

test("one gap in twenty is exactly the threshold, and one more is not", () => {
  const nineteen = Array.from({ length: 19 }, (_, index) => agent(`did:full-${index}`));
  const atThreshold = measureCoverage([...nineteen, agent("did:short", { layers: ALL.slice(0, 6) })], { population: "twenty agents" });
  assert.equal(atThreshold.coverage, 0.95);
  assert.equal(atThreshold.meets_threshold, true, "95% is the requirement's number, not a hair above it");
  assert.deepEqual(atThreshold.gaps, ["did:short"]);

  const eighteen = nineteen.slice(0, 18);
  const below = measureCoverage([...eighteen, agent("did:short", { layers: ALL.slice(0, 6) }), agent("did:short-2", { layers: ALL.slice(0, 5) })], {
    population: "twenty agents",
  });
  assert.ok((below.coverage ?? 0) < COVERAGE_THRESHOLD);
  assert.equal(below.meets_threshold, false);
  assert.equal(below.gaps.length, 2);
});

test("a full passport that does not verify does not count as full", () => {
  const report = measureCoverage([agent("did:a"), agent("did:b", { verified: false })], { population: "two agents" });
  assert.equal(report.full, 1);
  assert.deepEqual(report.gaps, ["did:b"]);
});

test("Gate 3 is absolute: one core agent short fails it even at 99% coverage", () => {
  const agents = [
    ...Array.from({ length: 99 }, (_, index) => agent(`did:full-${index}`)),
    agent("did:core-short", { core: true, layers: ALL.slice(0, 6) }),
  ];
  const report = measureCoverage(agents, { population: "one hundred agents" });
  assert.equal(report.coverage, 0.99);
  assert.equal(report.meets_threshold, true);
  assert.equal(report.gate3_met, false);
  assert.equal(report.core_full, 0);
});

test("a population with no core agents does not pass Gate 3 by default", () => {
  const report = measureCoverage([agent("did:a")], { population: "one agent" });
  assert.equal(report.core_total, 0);
  assert.equal(report.gate3_met, false, "Gate 3 is about core agents, and none were named");
});

test("an empty population is not measurable, and says so instead of printing a percentage", () => {
  const report = measureCoverage([], { population: "the registry's records" });
  assert.equal(report.measurable, false);
  assert.equal(report.coverage, null);
  assert.equal(report.meets_threshold, false);
  assert.equal(report.gate3_met, false);
  assert.match(report.caveat, /a percentage of nobody is not a measurement/);
});

test("the number says what population it is about, in its own words", () => {
  const report = measureCoverage([agent("did:a")], { population: "the twelve agents the caller could see" });
  assert.equal(report.population, "the twelve agents the caller could see");
  assert.match(report.caveat, /says nothing about agents outside that list/);
});

test("a doubled agent does not pad the denominator, and a bad layer is refused", () => {
  assert.throws(
    () => measureCoverage([agent("did:a"), agent("did:a")], { population: "two agents" }),
    /appears twice in the population: a doubled agent doubles the denominator and hides a gap/,
  );
  assert.throws(
    () => measureCoverage([agent("did:a", { layers: ["C9" as never] })], { population: "one agent" }),
    /which is not a passport layer/,
  );
  assert.throws(() => measureCoverage([agent("did:a")], { population: "  " }), /names the population it measured/);
});
