// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The four things the cryptography review asked for, each with the check that keeps it true.
 *
 * Three of them are properties of the source rather than of one call: "every signature verification names its
 * algorithm" and "no protocol value comes from the free PRNG" are rules about all of `src/`, and a test that
 * exercises one call site says nothing about the next one somebody writes.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { didFromEntropy } from "../src/didseshat.js";
import { acquireRegistryServeLock, REGISTRY_SERVE_LOCK } from "../src/registry-lock.js";

// This file runs compiled, from `dist/test/`, so the repository root is two levels up.
const repo = fileURLToPath(new URL("../..", import.meta.url));

/** Every `.ts` file under `src/`, recursively. */
function sourceFiles(directory: string = join(repo, "src")): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const child = join(directory, entry.name);
    if (entry.isDirectory()) found.push(...sourceFiles(child));
    else if (entry.name.endsWith(".ts")) found.push(child);
  }
  return found;
}

test("every compactVerify names the algorithms it accepts", () => {
  const offenders: string[] = [];
  let calls = 0;
  for (const file of sourceFiles()) {
    const text = readFileSync(file, "utf8");
    let from = 0;
    for (;;) {
      const at = text.indexOf("compactVerify(", from);
      if (at === -1) break;
      from = at + 1;
      calls += 1;
      // The call's own text, up to the end of the argument list. Enough to see an options object that follows the
      // key; a call that carries no algorithms has none of the 400 characters after its key either.
      const window = text.slice(at, at + 600);
      if (!/\balgorithms\s*:/.test(window)) {
        const line = text.slice(0, at).split("\n").length;
        offenders.push(`${file.slice(repo.length)}:${line}`);
      }
    }
  }
  assert.equal(offenders.length, 0, `compactVerify without algorithms: ${offenders.join(", ")}`);
  // A guard that found no calls would pass for the wrong reason.
  assert.ok(calls >= 50, `expected the verifications to be here, found ${calls}`);
});

test("no protocol value comes from Math.random", () => {
  const offenders: string[] = [];
  for (const file of sourceFiles()) {
    const lines = readFileSync(file, "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      if (line.includes("Math.random(")) offenders.push(`${file.slice(repo.length)}:${index + 1}`);
    }
  }
  assert.deepEqual(offenders, [], `Math.random is not a cryptographic source: ${offenders.join(", ")}`);
});

test("entropy is exactly 32 bytes, the same as the Python implementation", () => {
  const did = didFromEntropy(new Uint8Array(32).fill(7));
  assert.match(did, /^did:seshat:[0-9a-f]{64}$/);
  // Longer is the case that used to pass here and was refused there, which made the two implementations disagree
  // about which identifiers exist.
  for (const length of [31, 33, 64]) {
    assert.throws(
      () => didFromEntropy(new Uint8Array(length).fill(7)),
      /entropy must be exactly 32 bytes/,
      `${length} bytes must be refused`,
    );
  }
});

test("the serve lock refuses a token that is not the one it wrote, including one that differs by a byte", () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-lock-"));
  try {
    const lock = acquireRegistryServeLock(dir);
    lock.assertHeld(dir);
    const path = join(dir, REGISTRY_SERVE_LOCK);
    const token = readFileSync(path, "utf8");

    // One character different, same length.
    const flipped = token.slice(0, -2) + (token.at(-2) === "a" ? "b" : "a") + "\n";
    writeFileSync(path, flipped);
    assert.throws(() => lock.assertHeld(dir), /no longer held/);

    // A prefix of the real token: the comparison is over the whole value, not over its beginning.
    writeFileSync(path, token.slice(0, 10));
    assert.throws(() => lock.assertHeld(dir), /no longer held/);

    writeFileSync(path, token);
    lock.assertHeld(dir);
    lock.release();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
