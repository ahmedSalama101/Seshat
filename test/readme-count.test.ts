// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The README's test count is written from the suite, not typed (SPEC §12.44's docs half).
 *
 * The sentence moved on every pull request that added a test and conflicted on every rebase, four times
 * in one afternoon. These tests hold the mechanism: the number is read from the runner's own summary,
 * the sentence is rewritten in place, and the rest of the README is left byte for byte alone.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { countFromTap, drift, orphanedCompiledTests, readmeTestCount, rewriteTestCount } from "../src/readme-count.js";

const README = "before\n**The test suite** is 1108 tests. The adversarial reviews' attacks are re-run.\nafter\n";

test("the count is read from the runner's own summary line", () => {
  assert.equal(countFromTap("# tests 12\n# pass 12\n# fail 0\n"), 12);
  assert.equal(countFromTap("ok 1 - a\nnot ok 2 - b\n# tests 2\n"), 2);
  assert.equal(countFromTap("# pass 12\n"), null, "no summary line is not a count of zero");
});

test("the sentence is rewritten in place, and nothing else in the README moves", () => {
  const rewritten = rewriteTestCount(README, 1109);
  assert.equal(rewritten, "before\n**The test suite** is 1109 tests. The adversarial reviews' attacks are re-run.\nafter\n");
  assert.equal(readmeTestCount(rewritten), 1109);
});

test("a README without the sentence is refused rather than silently left stale", () => {
  assert.throws(() => rewriteTestCount("no count here\n", 5), /no "\*\*The test suite\*\* is N tests\." sentence/);
  assert.deepEqual(drift("no count here\n", 5), ['README.md has no "**The test suite** is N tests." sentence']);
});

test("drift says which two numbers disagree, and agrees when they do not", () => {
  assert.deepEqual(drift(README, 1108), []);
  assert.deepEqual(drift(README, 1109), ["README.md says the suite is 1108 tests and it is 1109"]);
});

test("a compiled test with no source beside it is named rather than run", () => {
  const compiled = ["dist/test/alpha.test.js", "dist/test/stale.test.js"];
  const sources = ["alpha.test.ts", "beta.test.ts"];
  assert.deepEqual(orphanedCompiledTests(compiled, sources), ["dist/test/stale.test.js"]);
  assert.deepEqual(orphanedCompiledTests(compiled, ["alpha.test.ts", "stale.test.ts"]), []);
});
