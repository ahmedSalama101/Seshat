// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Keeping `docs/PAPER-GAPS.md`'s totals sentence honest.
 *
 * The file has one line that says how many requirements are met, partial, diverging, missing and
 * future, and 105 rows that each say what one requirement's status is. The sentence has drifted from
 * the rows twice - once claiming 46 met against 54 rows marked met - which is the one number anybody
 * quotes without checking, so it is now counted rather than typed.
 *
 * This is not part of the protocol surface and is deliberately not exported from `src/index.ts`: it is
 * a docs check, called by `scripts/scoreboard.mjs` and by a test that fails when the sentence and the
 * rows disagree.
 */

/** The status words a row may carry, and the word the sentence uses for each. */
export const STATUSES = ["MET", "PARTIAL", "DIVERGING", "MISSING", "FUTURE"] as const;
export type Status = (typeof STATUSES)[number];

export interface Scoreboard {
  /** How many requirement rows the file has. */
  total: number;
  /** One count per status, every status present even at zero. */
  counts: Record<Status, number>;
}

export interface TotalsSentence {
  total: number;
  met: number;
  partial: number;
  diverging: number;
  missing: number;
  future: number;
  /** The whole matched sentence, so a caller can replace exactly what it read. */
  text: string;
  index: number;
}

const ROW = /^\| (R-\d{3}) \| [A-Z]+ \| ([A-Z]+) \|/;
const SENTENCE =
  /\*\*Totals over the (\d+) requirements: (\d+) met, (\d+) partial, (\d+) diverging on purpose,\s*\n(\d+) missing, (\d+) future\.\*\*/;

/** Count the requirement rows, refusing a row whose status word is not one of the five. */
export function countRows(markdown: string): Scoreboard {
  const counts: Record<Status, number> = { MET: 0, PARTIAL: 0, DIVERGING: 0, MISSING: 0, FUTURE: 0 };
  let total = 0;
  for (const line of markdown.split("\n")) {
    const match = ROW.exec(line);
    if (!match) continue;
    const status = match[2] as Status;
    if (!STATUSES.includes(status)) {
      throw new Error(`row ${match[1]} carries status ${JSON.stringify(status)}, which is not one of ${STATUSES.join(", ")}`);
    }
    counts[status] += 1;
    total += 1;
  }
  return { total, counts };
}

/** The sentence as the file currently writes it, or null when it is missing or unreadable. */
export function readTotals(markdown: string): TotalsSentence | null {
  const match = SENTENCE.exec(markdown);
  if (!match) return null;
  return {
    total: Number(match[1]),
    met: Number(match[2]),
    partial: Number(match[3]),
    diverging: Number(match[4]),
    missing: Number(match[5]),
    future: Number(match[6]),
    text: match[0],
    index: match.index,
  };
}

/** The sentence the rows imply. */
export function formatTotals(scoreboard: Scoreboard): string {
  const { total, counts } = scoreboard;
  return (
    `**Totals over the ${total} requirements: ${counts.MET} met, ${counts.PARTIAL} partial, ${counts.DIVERGING} diverging on purpose,\n` +
    `${counts.MISSING} missing, ${counts.FUTURE} future.**`
  );
}

/** Where the sentence disagrees with the rows, in words. Empty when they agree. */
export function drift(markdown: string): string[] {
  const scoreboard = countRows(markdown);
  const sentence = readTotals(markdown);
  if (sentence === null) return ["the totals sentence is missing: the file has to carry one"];
  const expected: Record<string, [number, number]> = {
    requirements: [sentence.total, scoreboard.total],
    met: [sentence.met, scoreboard.counts.MET],
    partial: [sentence.partial, scoreboard.counts.PARTIAL],
    diverging: [sentence.diverging, scoreboard.counts.DIVERGING],
    missing: [sentence.missing, scoreboard.counts.MISSING],
    future: [sentence.future, scoreboard.counts.FUTURE],
  };
  const problems: string[] = [];
  for (const [name, [said, counted]] of Object.entries(expected)) {
    if (said !== counted) problems.push(`the sentence says ${said} ${name}, and the rows give ${counted}`);
  }
  return problems;
}

/** Rewrite the sentence to what the rows say. Returns the text unchanged when they already agree. */
export function rewriteTotals(markdown: string): string {
  const sentence = readTotals(markdown);
  const formatted = formatTotals(countRows(markdown));
  if (sentence === null) throw new Error("the totals sentence is missing: nothing to rewrite");
  return markdown.slice(0, sentence.index) + formatted + markdown.slice(sentence.index + sentence.text.length);
}
