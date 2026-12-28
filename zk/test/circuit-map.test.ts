// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The hand-kept map of claim to circuit, held to the circuits that exist.
 *
 * `CIRCUIT_FOR_CLAIM` and `CircuitName` are written by hand, and the specification says so rather than claiming
 * the names are read off the circuits. What makes a hand-written map safe is this test: every circuit named has a
 * directory under `circuits/`, every directory is named, and each circuit's public-input count is stated so a
 * circuit whose inputs move is a failure here instead of a proof that fails at run time.
 */

import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import { CIRCUIT_FOR_CLAIM, PUBLIC_INPUT_COUNT, type CircuitName } from "../src/circuit.js";

const here = dirname(fileURLToPath(import.meta.url));
const circuitsDir = join(here, "..", "..", "circuits");

/** `signed_claim` is the library the issuer-signed circuits import, not a circuit of its own. */
const LIBRARY = "signed_claim";

/**
 * The circuits the log-claim map does not reach, because they are asked a different way: the five an issuer
 * signs and the uniqueness proof. Named here rather than inferred, so a sixth one has to be added on purpose.
 */
const NOT_LOG_CLAIMS = ["claim_proficiency", "claim_guild_member", "claim_gratis_tier", "claim_uptime", "claim_human_verified", "pup_absence"];

test("every claim the package answers names a circuit that exists, and every circuit is accounted for", () => {
  const shipped = readdirSync(circuitsDir).filter((name) => !name.includes(".") && name !== LIBRARY);
  const named = new Set<string>(Object.values(CIRCUIT_FOR_CLAIM));
  for (const circuit of named) {
    assert.ok(shipped.includes(circuit), `CIRCUIT_FOR_CLAIM names ${circuit}, and circuits/ does not have it`);
  }
  const unaccounted = shipped.filter((circuit) => !named.has(circuit) && !NOT_LOG_CLAIMS.includes(circuit));
  assert.deepEqual(unaccounted, [], `circuits that are neither a log claim nor one of the named others: ${unaccounted.join(", ")}`);
  // And the others are real: a name in that list that no longer ships is a stale exemption.
  const stale = NOT_LOG_CLAIMS.filter((circuit) => !shipped.includes(circuit));
  assert.deepEqual(stale, [], `exemptions for circuits that do not ship: ${stale.join(", ")}`);
});

test("every circuit has a public-input count, and the counts are the circuits' own", () => {
  const counted = Object.keys(PUBLIC_INPUT_COUNT).sort();
  // `pup_absence` is a pair-absence proof over the register, not a claim over a log or an attestation, so its
  // inputs are stated by `registry-proof.ts` rather than by the claim table.
  const shipped = readdirSync(circuitsDir)
    .filter((name) => !name.includes(".") && name !== LIBRARY && name !== "pup_absence")
    .sort();
  assert.deepEqual(counted, shipped, "PUBLIC_INPUT_COUNT and the claim circuits that ship disagree");
  for (const [circuit, count] of Object.entries(PUBLIC_INPUT_COUNT)) {
    assert.ok(Number.isInteger(count) && count > 0, `${circuit} has a public-input count of ${count}`);
  }
  // A circuit that is in the map but not in the type would be unreachable code, not a circuit.
  const typed: CircuitName[] = [...namedCircuits()];
  assert.deepEqual([...new Set(typed)].sort(), shipped, "CircuitName and the claim circuits that ship disagree");
});

function* namedCircuits(): Iterable<CircuitName> {
  yield* Object.values(CIRCUIT_FOR_CLAIM) as CircuitName[];
  yield* Object.keys(PUBLIC_INPUT_COUNT) as CircuitName[];
}
