#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Put a first C7 layer in the directory the refresh watches (R-093).
 *
 *   node scripts/c7-seed.mjs --dir <layers> --did <did>[,<did>...] [--force]
 *
 * The refresh loop refreshes the layers that are in its directory and invents none, which is the right shape for a
 * monitor: it is not the party that decides a subject exists. The consequence on a fresh deployment is that
 * `/data/c7` is empty, the loop starts, and it has nothing to keep fresh - a machine that looks healthy and does no
 * work. This is the missing step, made explicit and runnable.
 *
 * What it writes is a **starting point, not a measurement**: the payload comes from the package's own sample
 * builder, so its values are the sample's. A deployment that means its C7 to say something about a real subject
 * replaces it with its monitor's layer. The script says that in its output rather than in a comment nobody reads.
 *
 * It refuses to overwrite a layer that is already there unless `--force` is given, because the layer in the
 * directory may be the only record of a subject's liveness, and a seed that quietly replaced it would be a
 * refresh that rewound.
 */

import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sampleC7 } from "../dist/src/sample.js";

function argument(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name} needs a value`);
  return value;
}

const dir = argument("dir", null);
const didArgument = argument("did", null);
const force = process.argv.includes("--force");
if (dir === null) throw new Error("--dir is required: it is the directory the refresh watches");
if (didArgument === null) throw new Error("--did is required: name the subject the layer is about, comma-separated for more than one");

/** The file name a subject's layer is kept under: the DID without the colons, so it is one path segment. */
function idFor(did) {
  const name = did.replace(/^did:/, "").replace(/[^a-zA-Z0-9._-]+/g, "-");
  if (name === "" || name === "." || name === "..") throw new Error(`--did ${did} does not make a file name`);
  return name;
}

mkdirSync(dir, { recursive: true });
const now = new Date();
const written = [];
const skipped = [];
for (const did of didArgument.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "")) {
  if (!/^did:seshat:[0-9a-f]{64}$/.test(did)) throw new Error(`--did ${did} is not a did:seshat identifier`);
  const id = idFor(did);
  const path = join(dir, `${id}.json`);
  if (existsSync(path) && !force) {
    skipped.push(`${id} (already there; --force replaces it)`);
    continue;
  }
  writeFileSync(path, `${JSON.stringify(sampleC7({ did }, now), null, 2)}\n`);
  written.push(id);
}

for (const id of written) process.stdout.write(`wrote ${join(dir, `${id}.json`)}\n`);
for (const id of skipped) process.stdout.write(`left ${id}\n`);
if (written.length > 0) {
  process.stdout.write(
    "The values are the package's sample: this is a starting point for the refresh loop, not a measurement of the subject. Replace it with the layer your monitor issues.\n",
  );
}
// A dotfile is the refresh loop's bookkeeping, not a layer: `.refresh-state.json` sits in this directory too.
process.stdout.write(`${readdirSync(dir).filter((name) => !name.startsWith(".") && name.endsWith(".json")).length} layer(s) in ${dir}\n`);
