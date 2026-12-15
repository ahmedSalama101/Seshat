// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The ninth review pass: concurrency and the unauthenticated routes.
 *
 * The tests here are the ones that have to fail on the build before the fix, and they are written
 * to fail *reliably* rather than when the scheduler happens to cooperate: a race is driven with
 * concurrent requests in a loop, and the assertion is the property, not one interleaving of it.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  decodeStatusListCredential,
  RegistryClient,
  startRegistryServer,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(
  body: (registry: RunningRegistry, clock: { set(at: Date): void }) => Promise<T>,
  options: { maxRegistrations?: number; statusListRefreshSeconds?: number } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "oap-review9-"));
  let now = NOW;
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => now,
    // The point of these tests is the concurrency, not the per-client rate limit, and a burst of
    // eight readers twenty-five times over would hit it and answer 429.
    rateLimit: false,
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
    ...(options.statusListRefreshSeconds !== undefined
      ? { statusListRefreshSeconds: options.statusListRefreshSeconds }
      : {}),
  });
  try {
    return await body(registry, {
      set: (at: Date) => {
        now = at;
      },
    });
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The serial of the list this registry serves, and the credential itself. */
async function servedList(registry: RunningRegistry): Promise<{ serial: number; credential: string }> {
  const response = await fetch(`${registry.url}/statuslist`);
  const credential = await response.text();
  return { serial: Number(decodeStatusListCredential(credential).credentialSubject.serial), credential };
}

test("concurrent status-list requests never serve a serial that goes backwards", async () => {
  // Ninth pass, finding 3: the re-sign was not serialised and the cache kept whichever signing
  // finished last, so two concurrent requests took two serials and the lower one could land after
  // the higher one. A verifier holding the higher serial then refused the registry's own list as a
  // replay for the whole refresh window.
  await withRegistry(async (registry, clock) => {
    const seen: number[] = [];
    let round = 0;
    // The cache is served for the refresh window, so each round moves the clock past it: every round
    // therefore has to re-sign, and eight readers arrive at once while the cache is empty.
    const advance = (): void => {
      round += 1;
      clock.set(new Date(NOW.getTime() + round * 61_000));
    };
    assert.ok((await servedList(registry)).serial >= 1);
    for (let attempt = 0; attempt < 25; attempt += 1) {
      advance();
      const burst = await Promise.all(
        Array.from({ length: 8 }, async () => (await servedList(registry)).serial),
      );
      seen.push(...burst);
      for (let index = 1; index < seen.length; index += 1) {
        assert.ok(
          (seen[index] as number) >= (seen[index - 1] as number),
          `serial went backwards: ${seen.join(", ")} - a verifier that saw ${seen[index - 1]} refuses ${seen[index]} as a replay`,
        );
      }
      assert.equal(
        new Set(burst).size,
        1,
        `eight concurrent readers of the same list were served ${JSON.stringify(burst)}: one re-sign, one serial`,
      );
    }
  });
});
