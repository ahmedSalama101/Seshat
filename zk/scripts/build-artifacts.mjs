#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Rebuild `artifacts/` from `circuits/`, and record the verification key for each circuit.
 *
 *   nargo compile --package no_p0        (in zk/circuits/no_p0)
 *   nargo compile --package tasks_gt_n
 *   node scripts/build-artifacts.mjs
 *
 * The ACIR bytecode is copied from each circuit's `target/`; the verification key is derived once here
 * and committed, so a verifier never has to derive it - and never needs the reference string to check a
 * proof, because the key already holds the points.
 */

import { createHash } from "node:crypto";
import { copyFileSync, writeFileSync } from "node:fs";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";

const root = new URL("..", import.meta.url).pathname;
const api = await Barretenberg.new({ skipSrsInit: true });
try {
  for (const name of ["no_p0", "tasks_gt_n", "quality_gte", "collab_gt_n", "domain_prof_gte", "economic_value_gte", "success_rate_gte", "unique_clients_gt_n", "no_open_dispute", "claim_proficiency", "claim_guild_member", "claim_gratis_tier", "claim_uptime", "claim_human_verified", "pup_absence"]) {
    const built = join(root, "circuits", name, "target", `${name}.json`);
    const artifact = JSON.parse(readFileSync(built, "utf8"));
    copyFileSync(built, join(root, "artifacts", `${name}.json`));
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    const vk = await backend.getVerificationKey();
    const hex = Buffer.from(vk).toString("hex");
    writeFileSync(join(root, "artifacts", `${name}.vk.json`), JSON.stringify({ key: hex }, null, 2) + "\n");
    const stats = await backend.getCircuitStats?.();
    // The artifact's digest, because the protocol package pins it: `PUP_ARTIFACT_SHA256` in src/zk-loader.ts is
    // the number a rebuilt artifact has to match, and a rebuild that prints it is a rebuild that can be pinned.
    const digest = createHash("sha256").update(readFileSync(join(root, "artifacts", `${name}.json`))).digest("hex");
    process.stdout.write(`${name}: key ${hex.length / 2} bytes${stats ? `, gates ${stats.numGates}` : ""}\n`);
    process.stdout.write(`${name}: artifact sha256 ${digest}\n`);
  }
} finally {
  await api.destroy();
}
process.exit(0);
