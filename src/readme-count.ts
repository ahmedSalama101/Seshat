// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Keeping the README's test count honest by counting rather than typing.
 *
 * The README says how many tests the suite is. That number moved on every pull request that added a
 * test, and because every such pull request edited the same sentence, every rebase conflicted on it -
 * four times in one afternoon. A number that has to be retyped on each rebase is a number that will
 * eventually be retyped wrong, and it is the first figure anybody reads.
 *
 * So the sentence is now written from the suite's own output: `scripts/test-count.mjs` runs the suite
 * with the TAP reporter, reads the `# tests N` line, and either rewrites the sentence or - with
 * `--check`, which is what CI runs - fails when the file and the suite disagree.
 *
 * This is a docs check, not part of the protocol surface, and is deliberately not exported from
 * `src/index.ts`, exactly like `src/scoreboard.ts`.
 */

/** The sentence in README.md that carries the number, matched so it can be replaced exactly. */
const SENTENCE = /\*\*The test suite\*\* is (\d+) tests\./;

/** What the README currently claims, or null when the sentence is missing. */
export function readmeTestCount(markdown: string): number | null {
  const match = SENTENCE.exec(markdown);
  return match === null ? null : Number(match[1]);
}

/**
 * The number of tests a TAP run reported, from its `# tests N` summary line.
 *
 * The summary is the runner's own count, not a count of the lines a reader can see: a test file that
 * fails to load appears as a subtest of the file, and subtests nest, so counting `ok` lines would be a
 * different number that drifts on its own.
 */
export function countFromTap(tap: string): number | null {
  const match = /^# tests (\d+)$/m.exec(tap);
  return match === null ? null : Number(match[1]);
}

/** Replace the number in the sentence, leaving the rest of the README byte for byte alone. */
export function rewriteTestCount(markdown: string, actual: number): string {
  if (!Number.isInteger(actual) || actual < 0) {
    throw new Error(`a test count is a whole number, got ${JSON.stringify(actual)}`);
  }
  if (!SENTENCE.test(markdown)) {
    throw new Error('README.md has no "**The test suite** is N tests." sentence to rewrite');
  }
  return markdown.replace(SENTENCE, `**The test suite** is ${actual} tests.`);
}

/** What is wrong, in a sentence, or nothing when the README and the suite agree. */
export function drift(markdown: string, actual: number): string[] {
  const stated = readmeTestCount(markdown);
  if (stated === null) return ['README.md has no "**The test suite** is N tests." sentence'];
  if (stated === actual) return [];
  return [`README.md says the suite is ${stated} tests and it is ${actual}`];
}

/**
 * Compiled tests with no source beside them.
 *
 * A stale `dist/test/*.test.js` left by another branch runs, fails to import what its source would
 * have, and reports a failure the working tree cannot explain: it has cost real time twice. The
 * script refuses to run rather than count a file that is not part of this tree.
 */
export function orphanedCompiledTests(compiled: string[], sources: string[]): string[] {
  const known = new Set(sources.map((name) => name.replace(/\.ts$/, ".js")));
  return compiled.filter((name) => !known.has(name.replace(/^dist\/test\//, "")));
}
