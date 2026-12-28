// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string is the vendored one, its size is a decision, and its bytes are the bytes it pins.
 *
 * The library asks for 2^19 points when nobody says otherwise: 16 MB of compressed BN254 G1 plus 4 MB of
 * Grumpkin, downloaded on a runtime without the native binary. This package vendors 2^17 and does not fetch,
 * so the number has to be stated and held - a change here is a change to what every installer downloads.
 *
 * The hashes are computed here rather than read from the file that states them. `SHA256SUMS` is a claim
 * about the bytes beside it, and a test that only checked the pins were well-formed would pass over a file
 * whose bytes were replaced. The last test says what the pin cannot do, because that is the part a reader
 * would otherwise assume.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import test from "node:test";
import { CRS_FILES, SRS_SIZE, checkCrs, pinnedHashes } from "../src/crs.js";

const here = dirname(fileURLToPath(import.meta.url));
const packageRoot = join(here, "..", "..");
const crsDir = join(packageRoot, "crs");

test("the vendored reference string is 2^17 points", () => {
  assert.equal(SRS_SIZE, 2 ** 17, "the reference string size moved; what every installer downloads moved with it");
});

test("each of the three files hashes to its pin, and together they are the bytes the spec states", () => {
  const pinned = pinnedHashes(crsDir);
  assert.deepEqual(Object.keys(pinned).sort(), [...CRS_FILES].sort(), "the pins and the files the package reads disagree");
  let total = 0;
  for (const name of CRS_FILES) {
    const data = readFileSync(join(crsDir, name));
    total += data.byteLength;
    const digest = createHash("sha256").update(data).digest("hex");
    assert.equal(digest, pinned[name], `${name} hashes to ${digest}, not the pinned ${pinned[name]}`);
  }
  assert.equal(total, 8388736, `the vendored reference string is ${total} bytes; the specification says 8,388,736`);
});

test("the pin catches a changed byte in the directory it travels with", () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-crs-pin-"));
  try {
  for (const name of CRS_FILES) copyFileSync(join(crsDir, name), join(dir, name));
  copyFileSync(join(crsDir, "SHA256SUMS"), join(dir, "SHA256SUMS"));
  assert.equal(checkCrs(dir).ok, true, "a faithful copy of the vendored bytes was refused");

  const target = join(dir, CRS_FILES[0]);
  const bytes = readFileSync(target);
  bytes[0] = (bytes[0] as number) ^ 0xff;
  writeFileSync(target, bytes);
  const broken = checkCrs(dir);
  assert.equal(broken.ok, false, "a file whose first byte moved was accepted");
  assert.match(broken.problems.join(" "), /hashes to [0-9a-f]{64}, not the pinned/, "the refusal does not name the hash");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the pin travels with the bytes, so replacing both is not caught - and that is why the committed copy is the anchor", () => {
  // Stated as a test because it is the limit of what `checkCrs` can do from inside one directory: it compares
  // the bytes to the `SHA256SUMS` sitting next to them, and a directory that carries both its own bytes and
  // its own pins is consistent with itself. What a reader can check is the copy committed to this repository,
  // which git can diff; nothing in the package can check where a directory came from.
  const dir = mkdtempSync(join(tmpdir(), "seshat-crs-swap-"));
  try {
  for (const name of CRS_FILES) copyFileSync(join(crsDir, name), join(dir, name));
  const target = join(dir, CRS_FILES[0]);
  const bytes = readFileSync(target);
  bytes[0] = (bytes[0] as number) ^ 0xff;
  writeFileSync(target, bytes);
  const replaced = CRS_FILES.map((name) => `${createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")}  ${name}`).join("\n") + "\n";
  writeFileSync(join(dir, "SHA256SUMS"), replaced);
  assert.equal(checkCrs(dir).ok, true, "checkCrs now catches a directory that replaced its bytes and its pins; update this test and the comment in src/crs.ts");
  } finally {
    rmSync(dir, { recursive: true, force: true });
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
