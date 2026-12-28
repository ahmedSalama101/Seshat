// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a registry and a client refuse to run without (R-063, SPEC §12.60).
 *
 * The proving system is not a dependency of the protocol package, so both sides load it at run time and both check
 * what it is checked against first: the circuit artifact, and the reference string whose points a proof is verified
 * with. A reference string that does not match its pin is not a slower verification, it is a different curve.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { checkZkFiles, loadClientPupProver, loadRegistryPupVerifier, PUP_ARTIFACT_SHA256 } from "../src/zk-loader.js";

const ZK = join(process.cwd(), "zk");

/**
 * The core package has no dependency on `zk/` on purpose, so its suite has to run in a checkout that does not
 * contain the sibling package. These tests read its artifacts and its reference string, so they say they are
 * skipped rather than failing with ENOENT; the ZK job is where they run.
 */
const zkPresent = existsSync(join(ZK, "artifacts", "pup_absence.json"));
const withoutZk = zkPresent ? false : "the zk package is not present in this checkout";

function scratch(): string {
  return mkdtempSync(join(tmpdir(), "seshat-zk-loader-"));
}

test("the reference string and the artifact are checked against their pins, and a moved byte is a refusal", { skip: withoutZk }, async () => {
  const real = checkZkFiles({ root: ZK, artifact: join(ZK, "artifacts", "pup_absence.json"), crs: join(ZK, "crs") });
  assert.equal(real.ok, true, real.errors.join("; "));

  const dir = scratch();
  try {
    mkdirSync(join(dir, "crs"), { recursive: true });
    mkdirSync(join(dir, "artifacts"), { recursive: true });
    writeFileSync(join(dir, "artifacts", "pup_absence.json"), "{}\n");
    writeFileSync(join(dir, "crs", "points.dat"), "the real points\n");
    writeFileSync(join(dir, "crs", "SHA256SUMS"), `${"0".repeat(64)}  points.dat\n`);
    const wrong = checkZkFiles({ root: dir, artifact: join(dir, "artifacts", "pup_absence.json"), crs: join(dir, "crs") });
    assert.equal(wrong.ok, false);
    assert.match(wrong.errors.join(" "), /hashes to [0-9a-f]{64}, and the committed pin says 0{64}/);

    // A file in the reference string's directory that no pin covers is a refusal too: an unpinned point is a point
    // nobody agreed to.
    writeFileSync(join(dir, "crs", "points.dat"), "the real points\n");
    const digest = createHash("sha256").update("the real points\n").digest("hex");
    writeFileSync(join(dir, "crs", "SHA256SUMS"), `${digest}  points.dat\n`);
    writeFileSync(join(dir, "crs", "extra.dat"), "nobody pinned this\n");
    const extra = checkZkFiles({ root: dir, artifact: join(dir, "artifacts", "pup_absence.json"), crs: join(dir, "crs") });
    assert.equal(extra.ok, false);
    assert.match(extra.errors.join(" "), /extra\.dat is in the reference string's directory and no pin covers it/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a registry refuses to start without a verifier, and says what is missing", async () => {
  const dir = scratch();
  try {
    // An environment with no zk package at all: the registry cannot verify, so it does not start.
    await assert.rejects(
      loadRegistryPupVerifier({ SESHAT_ZK_ROOT: dir, SESHAT_ZK_ENTRY: join(dir, "nothing.js"), SESHAT_CRS_DIR: join(dir, "crs") }),
      /cannot verify a proof of unique possession/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a client refuses to build a registration without a prover, and the real one loads", async () => {
  // The zk package is not a dependency of this one, so a job that has not built it is a job without a prover. That
  // is the refusal below, and it is asserted rather than skipped: the load itself is what the ZK job runs.
  if (!existsSync(join(ZK, "dist", "src", "registry-proof.js"))) {
    await assert.rejects(
      loadClientPupProver({ SESHAT_ZK_ROOT: ZK, SESHAT_CRS_DIR: join(ZK, "crs") }),
      /the proving system is not installed|cannot build a proof of unique possession/,
    );
    return;
  }
  const prover = await loadClientPupProver({ SESHAT_ZK_ROOT: ZK, SESHAT_CRS_DIR: join(ZK, "crs") });
  assert.equal(typeof prover, "function");
  const verifier = await loadRegistryPupVerifier({ SESHAT_ZK_ROOT: ZK, SESHAT_CRS_DIR: join(ZK, "crs") });
  assert.equal(typeof verifier, "function");
});

test("an artifact whose bytes moved is refused for its own reason, with the reference string left alone", { skip: withoutZk }, () => {
  // The reference string here is the real one, pinned and untouched, so the only thing that can fail is the artifact:
  // a check that reported the reference string would be pointing at the wrong file (R-063, N9).
  const dir = scratch();
  try {
    mkdirSync(join(dir, "artifacts"), { recursive: true });
    writeFileSync(join(dir, "artifacts", "pup_absence.json"), "{}\n");
    const checked = checkZkFiles({
      root: dir,
      artifact: join(dir, "artifacts", "pup_absence.json"),
      crs: join(ZK, "crs"),
    });
    assert.equal(checked.ok, false);
    assert.equal(checked.errors.length, 1, checked.errors.join("; "));
    assert.match(checked.errors[0] ?? "", /hashes to [0-9a-f]{64}, and the pinned artifact digest is [0-9a-f]{64}/);
    assert.match(checked.errors[0] ?? "", /the circuit's bytes decide what a proof means/);
    assert.doesNotMatch(checked.errors[0] ?? "", /reference string|SHA256SUMS/, "the artifact failed, not the points");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the committed artifact is the one the pin names", { skip: withoutZk }, () => {
  const digest = createHash("sha256").update(readFileSync(join(ZK, "artifacts", "pup_absence.json"))).digest("hex");
  assert.equal(digest, PUP_ARTIFACT_SHA256, "the artifact in this tree is not the one src/zk-loader.ts pins: rebuild it and update the pin together");
});
