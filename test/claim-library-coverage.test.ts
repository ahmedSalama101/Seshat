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
 * So this test holds both ends: `CLAIM_TYPES` is exactly the paper's seven, and every circuit the ZK
 * package ships has a row in the specification.
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import { CLAIM_TYPES } from "../src/index.js";

const spec = readFileSync(new URL("../../docs/SPEC.md", import.meta.url), "utf8");

/** KRS-006 §7.3, as §12.19 quotes it. Written out here so a change to either side is visible. */
const PAPER_CLAIMS = ["tasks-gt", "quality-gte", "no-P0-incident", "domain-proficiency-gte", "collab-count-gt", "active-guild-member", "gratis-tier-gte"];

/** The eight rows the build answers that the paper's seven-claim library does not name. */
const BUILD_EXTENSIONS = [
  "economic-value-gte-V",
  "success-rate-gte-R",
  "unique-clients-gt-N",
  "no-open-dispute",
  "uptime-gte-U",
  "human-verified",
  "pup_absence",
];

test("the claim library is exactly the paper's seven", () => {
  assert.deepEqual(Object.keys(CLAIM_TYPES).sort(), [...PAPER_CLAIMS].sort());
});

test("every circuit the ZK package ships has a row in the specification", () => {
  const circuits = readdirSync(new URL("../../zk/circuits", import.meta.url)).filter((name) => !name.endsWith(".json") && !name.endsWith(".md"));
  // `signed_claim` is the circuit the five issuer-signed claims share; the table names the claims, and
  // names this circuit in the paragraph after it.
  const named = circuits.filter((circuit) => circuit !== "signed_claim");
  assert.ok(named.length >= 14, `only ${named.length} circuits found; the list moved`);
  const missing = named.filter((circuit) => !spec.includes(`\`${circuit}\``));
  assert.deepEqual(missing, [], `circuits with no row in docs/SPEC.md: ${missing.join(", ")}`);
});

test("the eight claims the paper does not name are written down, with what each does not say", () => {
  const start = spec.indexOf("The seven the paper names, and the eight the build adds");
  assert.ok(start > 0, "the specification does not say which of its claims the paper does not name");
  const section = spec.slice(start, spec.indexOf("### 12.20", start));
  for (const name of BUILD_EXTENSIONS) {
    assert.ok(section.includes(`\`${name}\``), `${name} is answered by this build and not listed as an extension`);
  }
  // Each extension row has three cells: the name, why it is here, and what it does not say. A row that
  // only names the claim is a row that leaves the reader guessing what it covers.
  for (const line of section.split("\n").filter((entry) => entry.startsWith("| `"))) {
    assert.equal(line.split("|").length - 2, 3, `a row is not three cells: ${line}`);
  }
  // And the paper's own seven are still quoted there, so the comparison is possible from the document.
  for (const name of PAPER_CLAIMS) {
    assert.ok(section.includes(name), `${name} is in the paper's seven and not quoted in the section`);
  }
});
