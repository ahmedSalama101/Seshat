// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Every claim the build answers is named in the specification, and the paper's seven are the seven.
 *
 * The paper (KRS-006 §7.3, R-044) names seven claims. This build answers fifteen: the four log claims a
 * client asks for once C4 exists, the paper's `domain-proficiency-gte` answered from a guild's attestation
 * instead of the agent's own log, two claims another party signs, and the uniqueness proof KRS-006 §5.3
 * requires outside the library. A build that answers questions the paper does not ask is not drift; a
 * build that answers them without saying so is, because the next reader has to guess which document is
 * authoritative.
 *
 * The table is read rather than searched. An earlier version of this test asked whether the section
 * *contained* a name, and a name in the prose above the table was enough to pass with its row deleted. So
 * the rows are parsed, each row's circuit is compared to the circuits the package actually ships, and the
 * eight extension rows are compared by name to the list below.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { CLAIM_TYPES, parseClaimRequest, validateClaim } from "../src/index.js";

const spec = readFileSync(new URL("../../docs/SPEC.md", import.meta.url), "utf8");

/** KRS-006 §7.3, as §12.19 quotes it. Written out here so a change to either side is visible. */
const PAPER_CLAIMS = ["tasks-gt", "quality-gte", "no-P0-incident", "domain-proficiency-gte", "collab-count-gt", "active-guild-member", "gratis-tier-gte"];

/**
 * The eight rows the build answers that the paper's seven-claim library does not name.
 *
 * `domain-proficiency-gte, answered from an attestation` is the paper's own claim answered a second way - from a guild's
 * attestation rather than the agent's log - and it is counted here because it is a row the paper does not
 * have, not a second name for one it does.
 */
const BUILD_EXTENSIONS = [
  "economic-value-gte-V",
  "success-rate-gte-R",
  "unique-clients-gt-N",
  "no-open-dispute",
  "domain-proficiency-gte, answered from an attestation",
  "uptime-gte-U",
  "human-verified",
  "PUP absence (pup_absence)",
];

/** The §12.19 table, as rows of cells, between its own heading and the paragraph that follows it. */
function tableRows(): string[][] {
  const start = spec.indexOf("**The library, row by row.**");
  assert.ok(start > 0, "§12.19 no longer has a table of the claims");
  const end = spec.indexOf("**What every row shares", start);
  assert.ok(end > start, "the table's closing paragraph moved");
  return spec
    .slice(start, end)
    .split("\n")
    .filter((line) => line.startsWith("|") && !line.startsWith("| ---") && !line.startsWith("| claim or proof"))
    .map((line) => line.split("|").slice(1, -1).map((cell) => cell.trim()));
}

/** A cell like `` `no_p0` `` read as `no_p0`; a name cell may carry a suffix after the code span. */
function bare(cell: string): string {
  return cell.replace(/`/g, "").trim();
}

test("the claim library is exactly the paper's seven", () => {
  assert.deepEqual(Object.keys(CLAIM_TYPES).sort(), [...PAPER_CLAIMS].sort());
});

test("the eight the paper does not name are refused by the library, not answered by it", () => {
  // The split §12.19 states: `src/claims.ts` is the paper's seven, and the other eight are asked of the
  // ZK package as statements. A parser that quietly answered one would make the specification wrong.
  for (const request of ["claim:economic-value-gte-1000", "claim:unique-clients-gt-5", "claim:no-open-dispute", "claim:human-verified"]) {
    // The parser refuses it by name: the error's message is the shape, and its details say which names it
    // does hold, so a reader is told what exists rather than only that this does not.
    let refusal: { message: string; details?: string[] } | undefined;
    try {
      parseClaimRequest(request);
    } catch (error) {
      refusal = error as { message: string; details?: string[] };
    }
    assert.ok(refusal, `${request} was parsed as a claim type`);
    assert.match(refusal.message, /not a claim request/);
    assert.match((refusal.details ?? []).join(" "), /is not one of the claims the papers name/, `${request} was refused for another reason`);
  }
  // And a claim object carrying one of those types is refused rather than validated against nothing.
  const problems = validateClaim({ iss: "did:web:issuer", sub: "did:web:agent", claim: "economic-value-gte", value: "1000", basis_hash: "00", at: "2026-01-01T00:00:00Z" });
  assert.ok(problems.length > 0, "a claim of a type the library does not hold was accepted");
  // The paper's own are still answered, so the refusal above is about the split and not about the parser.
  assert.deepEqual(parseClaimRequest("claim:quality-gte-0.8"), { type: "quality-gte", value: "0.8" });
});

test("the table names every circuit the ZK package ships, one row each", { skip: !existsSync(new URL("../../zk/circuits", import.meta.url)) ? "the zk package is not present in this checkout" : false }, () => {
  const circuits = readdirSync(new URL("../../zk/circuits", import.meta.url)).filter((name) => !name.includes(".") && name !== "signed_claim");
  const rows = tableRows();
  const inTable = rows.map((cells) => bare(cells[1] as string)).sort();
  assert.deepEqual(inTable, circuits.sort(), "the table's circuit column and the circuits the package ships disagree");
  assert.equal(rows.length, 15, `the table has ${rows.length} rows; the section says fifteen`);
});

test("every extension row is three cells, and the eight are the eight", () => {
  const start = spec.indexOf("The seven the paper names, and the eight the build adds");
  assert.ok(start > 0, "the specification does not say which of its claims the paper does not name");
  const section = spec.slice(start, spec.indexOf("### 12.20", start));
  const rows = section
    .split("\n")
    .filter((entry) => entry.startsWith("| ") && !entry.startsWith("| ---") && !entry.startsWith("| what the build adds"));
  const names = rows.map((line) => bare((line.split("|")[1] as string).trim()));
  assert.deepEqual(names.sort(), [...BUILD_EXTENSIONS].sort(), "the extension rows are not the eight this test expects");
  // Each row has three cells: the name, why it is here, and what it does not say. A row that only names the
  // claim is a row that leaves the reader guessing what it covers.
  for (const line of rows) {
    assert.equal(line.split("|").length - 2, 3, `a row is not three cells: ${line}`);
  }
  // And the paper's own seven are still quoted there, in the sentence that names them, so the comparison is
  // possible from the document alone.
  const quoted = spec.slice(spec.indexOf("names seven claims:", start), spec.indexOf("The table above answers fifteen", start));
  assert.ok(quoted.length > 0, "the section no longer quotes the paper's seven");
  for (const name of PAPER_CLAIMS) {
    assert.ok(quoted.includes(name), `${name} is in the paper's seven and not quoted in the section`);
  }
});

test("the section says which of the fifteen the library answers and which are statements", () => {
  const start = spec.indexOf("**The library is the paper's seven; the other eight are statements");
  assert.ok(start > 0, "§12.19 does not say that the eight are asked as statements rather than as claim: strings");
  const paragraph = spec.slice(start, spec.indexOf("| claim or proof", start));
  assert.match(paragraph, /parseClaimRequest/, "the paragraph does not name the parser that refuses them");
  assert.match(paragraph, /@seshat\/zk/, "the paragraph does not name where the eight are asked instead");
});
