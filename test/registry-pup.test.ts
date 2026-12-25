// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry's own PUP register, read over the wire (R-063).
 *
 * A registry that will only admit an agent which proved its entropy source absent has to publish what the
 * proof is about: the root and size it holds, and the neighbours a commitment would sit between. These tests
 * hold the two read routes and the empty case, which is the one a new registry is in.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PUP_EMPTY_ROOT, verifyAbsence, type AbsenceProof } from "../src/index.js";

const NOW = new Date("2026-12-26T10:00:00.000Z");

async function withRegistry<T>(body: (url: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-pup-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry.url);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a new registry publishes the empty-tree root and an emptiness proof that checks", async () => {
  await withRegistry(async (url) => {
    const root = (await (await fetch(`${url}/pup/root`)).json()) as { root: string; size: number; leaf_version: number };
    assert.equal(root.size, 0);
    assert.equal(root.root, PUP_EMPTY_ROOT, "a registry that has admitted nobody publishes the empty tree's root");
    assert.equal(root.leaf_version, 3);

    const commitment = "a".repeat(64);
    const proof = (await (await fetch(`${url}/pup/proof?commitment=${commitment}`)).json()) as AbsenceProof;
    assert.equal(proof.commitment, commitment);
    assert.equal(proof.size, 0);
    assert.equal(proof.left, null);
    assert.equal(proof.right, null);
    const verdict = verifyAbsence(proof, { root: root.root, size: root.size });
    assert.equal(verdict.valid, true, verdict.detail);
  });
});

test("a commitment that is not a field element in hex is refused, and a route that cannot answer says why", async () => {
  await withRegistry(async (url) => {
    const bad = await fetch(`${url}/pup/proof?commitment=nope`);
    assert.equal(bad.status, 400);
    const body = (await bad.json()) as { error: string };
    assert.match(body.error, /32-byte field element in lowercase hex/);

    const missing = await fetch(`${url}/pup/proof`);
    assert.equal(missing.status, 400);
  });
});
