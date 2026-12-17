// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The request limit, and the two ways the first version of it could be walked around.
 *
 * 1. A fixed window could be spent twice across the boundary: 120 requests at 59.9 s and 120
 *    more at 60.1 s, which is exactly the burst the limit exists to stop. The counter is a
 *    sliding window now, and the first test spends a budget across a boundary to prove it.
 * 2. `X-Forwarded-For` was ignored, which was safe but made the registry useless behind a proxy:
 *    every client looked like the proxy. Believing it unconditionally would be worse, because a
 *    client would then choose its own key. It is believed only from an address the operator
 *    named, and both halves of that are tested.
 */

import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  httpRequest,
  type RateLimitOptions,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

interface Fixture {
  registry: RunningRegistry;
  dir: string;
  /** Move the limiter's clock. */
  at(ms: number): void;
}

async function withLimits<T>(
  options: { max: number; windowMs?: number; trustedProxies?: string[] },
  body: (fixture: Fixture) => Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-rate-"));
  let clock = 0;
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    rateLimit: {
      windowMs: options.windowMs ?? 60_000,
      max: options.max,
      ...(options.trustedProxies ? { trustedProxies: options.trustedProxies } : {}),
      nowMs: () => clock,
    },
  });
  try {
    return await body({
      registry,
      dir,
      at(ms: number) {
        clock = ms;
      },
    });
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function hit(registry: RunningRegistry, forwardedFor?: string): Promise<number> {
  const response = await httpRequest(`${registry.url}/health`, {
    accept: "application/json",
    ...(forwardedFor ? { headers: { "x-forwarded-for": forwardedFor } } : {}),
  });
  return response.status;
}

test("a budget cannot be spent twice across a window boundary", async () => {
  await withLimits({ max: 2, windowMs: 60_000 }, async (fixture) => {
    fixture.at(59_000);
    assert.equal(await hit(fixture.registry), 200);
    assert.equal(await hit(fixture.registry), 200);

    // A fixed window would have reset at 60 s and allowed two more here. A sliding one still
    // counts the requests from a second ago.
    fixture.at(61_000);
    assert.equal(await hit(fixture.registry), 429);

    // Once the first two age out of the window, the client may go again.
    fixture.at(119_500);
    assert.equal(await hit(fixture.registry), 200);
  });
});

test("a refusal says how long to wait, and the limit it applied", async () => {
  await withLimits({ max: 1, windowMs: 30_000 }, async (fixture) => {
    fixture.at(0);
    assert.equal(await hit(fixture.registry), 200);
    fixture.at(5_000);
    const response = await httpRequest(`${fixture.registry.url}/health`, { accept: "application/json" });
    assert.equal(response.status, 429);
    const body = JSON.parse(response.body) as { error: string; retry_after_seconds: number; limit: number };
    assert.equal(body.error, "too many requests");
    assert.equal(body.limit, 1);
    assert.equal(body.retry_after_seconds, 25);
    assert.equal(response.headers["retry-after"], "25");
  });
});

test("a client cannot dodge the limit by inventing an X-Forwarded-For", async () => {
  await withLimits({ max: 2 }, async (fixture) => {
    fixture.at(0);
    assert.equal(await hit(fixture.registry, "10.0.0.1"), 200);
    assert.equal(await hit(fixture.registry, "10.0.0.2"), 200);
    // Three different claimed addresses, one real client: the third is refused.
    assert.equal(await hit(fixture.registry, "10.0.0.3"), 429);
  });
});

test("behind a declared proxy the header is believed, so clients do not share one bucket", async () => {
  await withLimits({ max: 2, trustedProxies: ["127.0.0.1"] }, async (fixture) => {
    fixture.at(0);
    assert.equal(await hit(fixture.registry, "10.0.0.1"), 200);
    assert.equal(await hit(fixture.registry, "10.0.0.1"), 200);
    // Same proxy, different client: its own budget.
    assert.equal(await hit(fixture.registry, "10.0.0.2"), 200);
    // The first client is still out of budget.
    assert.equal(await hit(fixture.registry, "10.0.0.1"), 429);
  });
});

test("a proxy list that does not match the peer is not a licence to believe the header", async () => {
  await withLimits({ max: 1, trustedProxies: ["10.0.0.0/8"] }, async (fixture) => {
    fixture.at(0);
    // The test connects from 127.0.0.1, which is not in 10.0.0.0/8, so the header is ignored.
    assert.equal(await hit(fixture.registry, "10.9.9.9"), 200);
    assert.equal(await hit(fixture.registry, "10.9.9.8"), 429);
  });
});

test("a trusted proxy entry that is not an address is refused when the server starts", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-rate-bad-"));
  try {
    await assert.rejects(
      () =>
        startRegistryServer({
          dir,
          port: 0,
          now: () => NOW,
          rateLimit: { windowMs: 60_000, max: 10, trustedProxies: ["proxy.internal"] },
        }),
      /trusted proxy must be an IP address/,
    );
    await assert.rejects(
      () =>
        startRegistryServer({
          dir,
          port: 0,
          now: () => NOW,
          rateLimit: { windowMs: 60_000, max: 10, trustedProxies: ["10.0.0.0/33"] },
        }),
      /prefix length from 0 to 32/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
