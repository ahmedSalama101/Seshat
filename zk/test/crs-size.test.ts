// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string is the vendored one, and its size is a decision rather than a default.
 *
 * The library asks for 2^19 points when nobody says otherwise: 16 MB of compressed BN254 G1 plus 4 MB of
 * Grumpkin, downloaded on a runtime without the native binary. This package vendors 2^17 and refuses to
 * read anything else, so the number has to be stated and held - a change here is a change to what every
 * installer downloads.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import { CRS_FILES, SRS_SIZE, pinnedHashes } from "../src/crs.js";

const here = dirname(fileURLToPath(import.meta.url));
const packageRoot = join(here, "..", "..");

test("the vendored reference string is 2^17 points, and the number is written down", () => {
  assert.equal(SRS_SIZE, 2 ** 17, "the reference string size moved; what every installer downloads moved with it");
  const source = readFileSync(join(packageRoot, "src", "crs.ts"), "utf8");
  // The decision has to say what it costs, not only what it is.
  assert.match(source, /2\^19/, "the comment no longer says what the library would have asked for");
  assert.match(source, /outgrows/, "the comment no longer says what the smaller string costs");
});

test("the three files the package reads are the three it pins", () => {
  const pinned = pinnedHashes(join(packageRoot, "crs"));
  assert.deepEqual(Object.keys(pinned).sort(), [...CRS_FILES].sort());
  for (const [file, hash] of Object.entries(pinned)) {
    assert.match(hash, /^[0-9a-f]{64}$/, `${file} is pinned to something that is not a sha-256 digest`);
  }
});

test("every circuit the package ships has an artifact and a verification key", () => {
  // `signed_claim` is the library the five issuer-signed circuits import, not a circuit of its own, so it
  // has no artifact and no key.
  const circuits = readdirSync(join(packageRoot, "circuits")).filter((name) => !name.includes(".") && name !== "signed_claim");
  assert.ok(circuits.length >= 15, `only ${circuits.length} circuits found; the list moved`);
  const artifacts = new Set(readdirSync(join(packageRoot, "artifacts")));
  const missing = circuits.filter((circuit) => !artifacts.has(`${circuit}.json`) || !artifacts.has(`${circuit}.vk.json`));
  assert.deepEqual(missing, [], `circuits with no artifact or verification key: ${missing.join(", ")}`);
});
