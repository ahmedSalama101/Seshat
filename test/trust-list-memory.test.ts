// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readTrustListMemory, saveTrustListMemory } from "../src/trust-list-memory.js";

const ONE = `did:seshat:${"1".repeat(64)}`;
const TWO = `did:seshat:${"2".repeat(64)}`;
const A = "a".repeat(64);
const B = "b".repeat(64);

test("saved trust-list memory migrates numeric entries and preserves newer or conflicting observations", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-list-memory-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "seen.json");
  writeFileSync(file, JSON.stringify({ [ONE]: 2, [TWO]: 5 }));
  const initial = readTrustListMemory(file);
  assert.deepEqual(initial.get(ONE), { serial: 2, digest: null });
  const newer = new Map(initial);
  newer.set(ONE, { serial: 4, digest: A });
  saveTrustListMemory(file, newer, initial);
  const stale = new Map(initial);
  stale.set(ONE, { serial: 3, digest: A });
  assert.throws(() => saveTrustListMemory(file, stale, initial), /older than held serial/);
  stale.set(ONE, { serial: 4, digest: B });
  assert.throws(() => saveTrustListMemory(file, stale, initial), /same serial.*different signed content/);
  assert.deepEqual(readTrustListMemory(file).get(ONE), { serial: 4, digest: A });
  assert.deepEqual(readTrustListMemory(file).get(TWO), { serial: 5, digest: null });
});
