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
 * The table is read as a mapping rather than as a bag of names. An earlier version asked whether the
 * section *contained* a name, and a name in the prose above the table was enough to pass with its row
 * deleted; the version after that compared two sets of names, so swapping two rows' circuits passed. This
 * one compares claim to circuit, pair by pair, against the list below.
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
 * The fifteen rows of §12.19's table, as claim to circuit.
 *
 * The pair is the thing that matters: `no-P0-incident` is `no_p0` and `tasks-gt-N` is `tasks_gt_n`, and a
 * table that said otherwise would be describing a different build. `domain-proficiency-gte, issuer-signed`
 * is the paper's own claim answered a second way, and `PUP absence (pup_absence)` is a proof over the
 * uniqueness register rather than a claim in the library.
 */
const EXPECTED_ROWS: [string, string][] = [
  ["no-P0-incident", "no_p0"],
  ["tasks-gt-N", "tasks_gt_n"],
  ["quality-gte-Q", "quality_gte"],
  ["collab-count-gt-N", "collab_gt_n"],
  ["domain-proficiency-gte", "domain_prof_gte"],
  ["economic-value-gte-V", "economic_value_gte"],
  ["success-rate-gte-R", "success_rate_gte"],
  ["unique-clients-gt-N", "unique_clients_gt_n"],
  ["no-open-dispute", "no_open_dispute"],
  ["domain-proficiency-gte, issuer-signed", "claim_proficiency"],
  ["active-guild-member", "claim_guild_member"],
  ["gratis-tier-gte", "claim_gratis_tier"],
  ["uptime-gte-U", "claim_uptime"],
  ["human-verified", "claim_human_verified"],
  ["PUP absence (KRS-006 §5.3)", "pup_absence"],
];

/** The eight rows the build answers that the paper's seven-claim library does not name. */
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

/**
 * Which of the eight the request parser refuses, and the request that shows it.
 *
 * `domain-proficiency-gte` is the exception and is listed as one: the name is a claim type in the library,
 * so `claim:domain-proficiency-gte-0.9@welding` parses, and what makes that row a second answer is the
 * circuit (`claim_proficiency`) rather than the string. §12.19 says "seven of the other eight" for this
 * reason, and this list is what holds that sentence to the code.
 */
const EXTENSION_REQUESTS: [string, string | null][] = [
  ["economic-value-gte-V", "claim:economic-value-gte-1000"],
  ["success-rate-gte-R", "claim:success-rate-gte-0.9"],
  ["unique-clients-gt-N", "claim:unique-clients-gt-5"],
  ["no-open-dispute", "claim:no-open-dispute"],
  ["domain-proficiency-gte, answered from an attestation", null],
  ["uptime-gte-U", "claim:uptime-gte-99"],
  ["human-verified", "claim:human-verified"],
  ["PUP absence (pup_absence)", "claim:pup-absence"],
];

/** A cell like `` `no_p0` `` read as `no_p0`. */
function bare(cell: string): string {
  return cell.replace(/`/g, "").replace(/\s+/g, " ").trim();
}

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

test("the claim library is exactly the paper's seven", () => {
  assert.deepEqual(Object.keys(CLAIM_TYPES).sort(), [...PAPER_CLAIMS].sort());
});

test("the table maps each claim to its own circuit, row by row", { skip: !existsSync(new URL("../../zk/circuits", import.meta.url)) ? "the zk package is not present in this checkout" : false }, () => {
  const rows = tableRows();
  const pairs = rows.map((cells) => [bare(cells[0] as string), bare(cells[1] as string)] as [string, string]);
  // Pair by pair and in order: a swapped circuit, a renamed claim, a row that moved and a row that went
  // missing each show up as the pair that differs rather than as two sets of the same size.
  assert.deepEqual(pairs, EXPECTED_ROWS, "the table's claim-to-circuit rows are not the ones this test expects");
  const circuits = readdirSync(new URL("../../zk/circuits", import.meta.url)).filter((name) => !name.includes(".") && name !== "signed_claim").sort();
  assert.deepEqual(rows.map((cells) => bare(cells[1] as string)).sort(), circuits, "the table's circuits and the circuits the package ships disagree");
  // Every row says what the proof establishes; a row whose last cell is empty describes a circuit by name
  // only.
  for (const cells of rows) {
    assert.equal(cells.length, 5, `a row is not five cells: ${cells.join(" | ")}`);
    for (const cell of cells) assert.ok(cell.length > 0, `a cell is empty in the row for ${bare(cells[0] as string)}`);
  }
});

test("seven of the eight the paper does not name are refused by the library, and the eighth is the paper's own claim", () => {
  for (const [row, request] of EXTENSION_REQUESTS) {
    if (request === null) {
      // The exception: the name exists in the library, so the parser answers it. What makes the row a
      // second answer is the circuit, not the string - and §12.19 says so.
      assert.deepEqual(parseClaimRequest("claim:domain-proficiency-gte-0.9@welding"), { type: "domain-proficiency-gte", value: "0.9", domain: "welding" });
      continue;
    }
    let refusal: { message: string; details?: string[] } | undefined;
    try {
      parseClaimRequest(request);
    } catch (error) {
      refusal = error as { message: string; details?: string[] };
    }
    assert.ok(refusal, `${row}: ${request} was parsed as a claim type`);
    assert.match(refusal.message, /not a claim request/, `${row} was refused for another reason`);
    assert.match((refusal.details ?? []).join(" "), /is not one of the claims the papers name/, `${row} was refused without naming the library`);
  }
  // A claim object carrying one of the seven refused types is refused rather than validated against nothing.
  const problems = validateClaim({ iss: "did:web:issuer", sub: "did:web:agent", claim: "economic-value-gte", value: "1000", basis_hash: "00", at: "2026-01-01T00:00:00Z" });
  assert.ok(problems.length > 0, "a claim of a type the library does not hold was accepted");
});

test("every extension row is three filled cells, and the eight are the eight", () => {
  const start = spec.indexOf("The seven the paper names, and the eight the build adds");
  assert.ok(start > 0, "the specification does not say which of its claims the paper does not name");
  const section = spec.slice(start, spec.indexOf("### 12.20", start));
  const rows = section
    .split("\n")
    .filter((entry) => entry.startsWith("| ") && !entry.startsWith("| ---") && !entry.startsWith("| what the build adds"));
  const names = rows.map((line) => bare((line.split("|")[1] as string).trim()));
  assert.deepEqual(names, BUILD_EXTENSIONS, "the extension rows are not the eight this test expects, in order");
  for (const line of rows) {
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    assert.equal(cells.length, 3, `a row is not three cells: ${line}`);
    // Why it is here, and what it does not say: an emptied cell leaves the reader with a name and no
    // coverage.
    for (const cell of cells) assert.ok(cell.length > 0, `an empty cell in the extension row: ${line}`);
  }
  // And the paper's own seven are still quoted there, in the sentence that names them.
  const quoted = spec.slice(spec.indexOf("names seven claims:", start), spec.indexOf("The table above answers fifteen", start));
  assert.ok(quoted.length > 0, "the section no longer quotes the paper's seven");
  for (const name of PAPER_CLAIMS) {
    assert.ok(quoted.includes(name), `${name} is in the paper's seven and not quoted in the section`);
  }
});

test("the section says which of the fifteen the library answers and which are statements", () => {
  const start = spec.indexOf("**The library is the paper's seven;");
  assert.ok(start > 0, "§12.19 does not say that the eight are asked as statements rather than as claim: strings");
  const paragraph = spec.slice(start, spec.indexOf("| claim or proof", start));
  assert.match(paragraph, /seven of the other eight/, "the paragraph no longer says seven of the eight are outside the library");
  assert.match(paragraph, /parseClaimRequest/, "the paragraph does not name the parser that refuses them");
  assert.match(paragraph, /@seshat\/zk/, "the paragraph does not name where the eight are asked instead");
  assert.match(paragraph, /domain-proficiency-gte/, "the paragraph does not name the one row the parser cannot tell apart");
});
