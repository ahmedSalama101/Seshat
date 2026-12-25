#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Refresh the vendored reference string, or check the one in the tree.
 *
 *   node scripts/fetch-crs.mjs --verify-only    check crs/ against crs/SHA256SUMS, write nothing
 *   node scripts/fetch-crs.mjs                  download from Aztec, check the pins, write crs/
 *
 * This is a maintainer's tool. Nothing at runtime calls it and nothing at runtime downloads a CRS: the
 * package proves with the bytes in crs/ or refuses. The two Aztec hosts below are a bootstrap path, and
 * after the first fetch the bytes are immutable - a changed hash is a refusal, not an update.
 */

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const HOSTS = ["https://crs.aztec-cdn.foundation", "https://crs.aztec-labs.com"];
const FILES = ["bn254_g1_compressed.dat", "bn254_g2.dat"];
const REMOTE = { "bn254_g1_compressed.dat": "g1_compressed.dat", "bn254_g2.dat": "g2.dat" };
const dir = new URL("../crs/", import.meta.url).pathname;
const verifyOnly = process.argv.includes("--verify-only");

function pinned() {
  const out = {};
  for (const line of readFileSync(join(dir, "SHA256SUMS"), "utf8").split("\n")) {
    const m = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
    if (m) out[m[2]] = m[1];
  }
  return out;
}

function hash(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

if (verifyOnly) {
  const pins = pinned();
  let bad = 0;
  for (const name of FILES) {
    let bytes;
    try {
      bytes = readFileSync(join(dir, name));
    } catch {
      process.stderr.write(`${name}: missing\n`);
      bad++;
      continue;
    }
    const digest = hash(bytes);
    if (digest !== pins[name]) {
      process.stderr.write(`${name}: ${digest}, pinned ${pins[name]}\n`);
      bad++;
    } else {
      process.stdout.write(`${name}: ${bytes.byteLength} bytes, ${digest}\n`);
    }
  }
  process.exit(bad === 0 ? 0 : 1);
}

let pins;
let bootstrap = false;
try {
  pins = pinned();
} catch {
  // First run in a fresh tree: there is nothing to check against yet. The pins written here are the
  // ones the pull request has to justify; every later run checks against them.
  pins = {};
  bootstrap = true;
}
for (const name of FILES) {
  const path = join(dir, name);
  try {
    const bytes = readFileSync(path);
    if (bootstrap) {
      pins[name] = hash(bytes);
      process.stdout.write(`${name}: present, pinning ${pins[name]} (bootstrap)\n`);
      continue;
    }
    if (hash(bytes) === pins[name]) {
      process.stdout.write(`${name}: already present and matching the pin\n`);
      continue;
    }
  } catch {}
  let fetched = null;
  for (const host of HOSTS) {
    try {
      const response = await fetch(`${host}/${REMOTE[name]}`);
      if (!response.ok) throw new Error(`${response.status}`);
      fetched = Buffer.from(await response.arrayBuffer());
      break;
    } catch (error) {
      process.stderr.write(`${host}/${name}: ${error.message}\n`);
    }
  }
  if (!fetched) throw new Error(`${name}: no host served it`);
  const digest = hash(fetched);
  if (bootstrap) {
    pins[name] = digest;
  } else if (digest !== pins[name]) {
    throw new Error(`${name}: fetched bytes hash to ${digest}, not the pinned ${pins[name]} - refusing to write them`);
  }
  writeFileSync(path, fetched);
  process.stdout.write(`${name}: fetched ${fetched.byteLength} bytes, ${digest}\n`);
}
if (bootstrap) {
  // Merged, not replaced: the file also pins the grumpkin reference string, which this tool does not fetch, and
  // a refresh that wrote only the two files it downloaded dropped that pin from the tree.
  const { mergePins } = await import("../dist/src/crs.js");
  let existing = "";
  try {
    existing = readFileSync(join(dir, "SHA256SUMS"), "utf8");
  } catch {}
  const merged = mergePins(existing, pins, FILES);
  writeFileSync(join(dir, "SHA256SUMS"), merged);
  for (const name of FILES) {
    if (!merged.includes(`${pins[name]}  ${name}`)) {
      throw new Error(`${name}: the merged SHA256SUMS does not carry its pin, so the refresh would have lost it`);
    }
  }
  process.stdout.write(`crs/SHA256SUMS written - review these hashes in the pull request\n`);
}
