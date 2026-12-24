// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The totals sentence in docs/PAPER-GAPS.md, counted rather than typed (SPEC §19.4 is the prose; this
 * is the check).
 *
 * The sentence had drifted from its own rows twice, once claiming 46 met where the rows said 54. A
 * scoreboard that does not add up is worse than none, and it is the number anyone quotes without
 * checking, so the file's own sentence is now compared with the file's own rows on every run.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { countRows, drift, formatTotals, readTotals, rewriteTotals } from "../src/scoreboard.js";

const PATH = "docs/PAPER-GAPS.md";

test("the scoreboard in docs/PAPER-GAPS.md matches its own rows", () => {
  const markdown = readFileSync(PATH, "utf8");
  assert.deepEqual(
    drift(markdown),
    [],
    "the totals sentence and the requirement rows disagree; run node scripts/scoreboard.mjs to rewrite the sentence from the rows",
  );
  const counts = countRows(markdown);
  assert.equal(counts.total, 105, "the file carries one row per requirement");
  const sentence = readTotals(markdown);
  assert.ok(sentence, "the file has to carry a totals sentence");
  assert.equal(sentence.total, counts.total);
});

/** A file with the sentence the rows imply, and the rows to match, for the checks below. */
function fixture(): string {
  return [
    "| Requirement | Level | Status | Evidence |",
    "| --- | --- | --- | --- |",
    "| R-001 | MUST | MET | a |",
    "| R-002 | MUST | MET | b |",
    "| R-003 | SHOULD | PARTIAL | c |",
    "| R-004 | MUST | MISSING | d |",
    "",
    formatTotals({ total: 4, counts: { MET: 2, PARTIAL: 1, DIVERGING: 0, MISSING: 1, FUTURE: 0 } }),
    "",
    "Prose after the sentence.",
    "",
  ].join("\n");
}

test("a hand-edited total is caught, and named", () => {
  const markdown = fixture();
  assert.deepEqual(drift(markdown), [], "the fixture starts honest");
  const tampered = markdown.replace(" 2 met,", " 3 met,");
  const problems = drift(tampered);
  assert.equal(problems.length, 1);
  assert.equal(problems[0], "the sentence says 3 met, and the rows give 2");
});

test("rewriting the sentence from the rows produces one the check accepts", () => {
  const tampered = fixture().replace(
    /\*\*Totals over the 4 requirements:[\s\S]*?future\.\*\*/,
    formatTotals({ total: 9, counts: { MET: 9, PARTIAL: 0, DIVERGING: 0, MISSING: 0, FUTURE: 0 } }),
  );
  assert.notDeepEqual(drift(tampered), [], "the tampered file has to disagree first");
  assert.deepEqual(drift(rewriteTotals(tampered)), [], "and agree once the sentence is rewritten from the rows");
});

test("a row with a status the file does not use is an error, not a silent count", () => {
  const broken = fixture().replace("| R-004 | MUST | MISSING |", "| R-004 | MUST | METISH |");
  assert.throws(() => countRows(broken), /which is not one of MET, PARTIAL, DIVERGING, MISSING, FUTURE/);
});
