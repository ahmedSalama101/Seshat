// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Seeding the directory the C7 refresh watches (R-093).
 *
 * The refresh refreshes the layers in its directory and invents none, so a fresh deployment has an empty directory
 * and a loop that runs healthy and does no work. `scripts/c7-seed.mjs` is the step that puts a first layer there,
 * and what it must get right is small and worth holding: the file it writes is one the refresh can read, it does
 * not overwrite a layer that is already there, and it refuses a name that is not a DID rather than writing a file
 * named after nothing.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readTargets } from "../src/refresh-daemon.js";
import { execFileSyncResultForTest } from "./fixtures/io.js";

const DID = `did:seshat:${"b".repeat(64)}`;

function seed(args: string[]): { status: number | null; stdout: string; stderr: string } {
  return execFileSyncResultForTest(process.execPath, ["scripts/c7-seed.mjs", ...args]);
}

function directory(): string {
  return mkdtempSync(join(tmpdir(), "seshat-c7-seed-"));
}

test("the layer a seed writes is one the refresh reads as a target", () => {
  const dir = directory();
  try {
    const result = seed(["--dir", dir, "--did", DID]);
    assert.equal(result.status, 0, result.stderr);
    const files = readdirSync(dir).filter((name) => name.endsWith(".json"));
    assert.equal(files.length, 1, `the seed wrote ${files.join(", ") || "nothing"}`);

    const read = readTargets(dir);
    assert.equal(read.failed.length, 0, JSON.stringify(read.failed));
    assert.equal(read.targets.length, 1, "the refresh does not see the layer the seed wrote");
    assert.ok(read.targets[0]?.layer.timestamp, "the layer has no timestamp, so the refresh cannot tell if it is due");

    // And it says what it wrote is a starting point rather than a measurement.
    assert.match(result.stdout, /starting point for the refresh loop, not a measurement/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a seed leaves a layer that is already there, and replaces it only when told to", () => {
  const dir = directory();
  try {
    assert.equal(seed(["--dir", dir, "--did", DID]).status, 0);
    const path = join(dir, readdirSync(dir).find((name) => name.endsWith(".json")) as string);
    const before = readFileSync(path, "utf8");

    const again = seed(["--dir", dir, "--did", DID]);
    assert.equal(again.status, 0, again.stderr);
    assert.match(again.stdout, /already there; --force replaces it/);
    assert.equal(readFileSync(path, "utf8"), before, "a second seed rewrote a layer that was already there");

    writeFileSync(path, `${JSON.stringify({ ...JSON.parse(before), availability: "the monitor's own answer" }, null, 2)}\n`);
    const forced = seed(["--dir", dir, "--did", DID, "--force"]);
    assert.equal(forced.status, 0, forced.stderr);
    assert.notEqual(readFileSync(path, "utf8"), before, "--force did not replace the layer");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a name that is not a did:seshat identifier is refused, and nothing is written", () => {
  const dir = directory();
  try {
    for (const bad of ["did:seshat:nope", "did:web:example.com", "seshat:abc"]) {
      const result = seed(["--dir", dir, "--did", bad]);
      assert.notEqual(result.status, 0, `${bad} was accepted`);
      assert.match(result.stderr, /is not a did:seshat identifier/);
    }
    assert.deepEqual(readdirSync(dir), [], "a refused seed wrote a file anyway");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the state file the refresh keeps in the same directory is not counted as a layer", () => {
  const dir = directory();
  try {
    // A volume whose only file is the state left by a previous boot has no layer, and a seed that counted the
    // state as one would decide there was nothing to do.
    writeFileSync(join(dir, ".refresh-state.json"), `${JSON.stringify({ "some-target": "2026-12-30T00:00:00.000Z" }, null, 2)}\n`);
    const result = seed(["--dir", dir, "--did", DID]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /wrote /, "the seed read the state file as a layer and did nothing");
    assert.match(result.stdout, /1 layer\(s\) in /, result.stdout);

    // And the refresh reads one target, with nothing failed: the state file is not a layer it cannot parse.
    const read = readTargets(dir);
    assert.equal(read.targets.length, 1, JSON.stringify(read.targets.map((target) => target.id)));
    assert.deepEqual(read.failed, [], "the refresh reported the state file as a layer it could not read");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
