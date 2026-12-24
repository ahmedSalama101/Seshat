// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The clock that fires the live refresh (R-093, SPEC §12.46).
 *
 * What is worth testing here is not that a timer exists but what the loop refuses: a clock that steps
 * backwards, a tick that claims an instant the clock does not read, and a target whose refresh throws
 * taking the others down with it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  LiveRefreshScheduler,
  sampleC7,
  SAMPLE_SCRIBE,
  type C7LiveOperational,
} from "../src/index.js";

const BASE = new Date("2026-12-23T09:00:00.000Z");

function layer(stampedAt: Date): C7LiveOperational {
  return { ...sampleC7(SAMPLE_SCRIBE, stampedAt), timestamp: stampedAt.toISOString() };
}

test("a layer inside its window is left alone, and one past it is refreshed with the clock's stamp", async () => {
  const fresh = layer(new Date(BASE.getTime() - 60_000));
  const stale = layer(new Date(BASE.getTime() - 10 * 60_000));
  const seen: string[] = [];
  let clock = BASE;
  const scheduler = new LiveRefreshScheduler({
    now: () => clock,
    targets: () => [
      { id: "fresh", layer: fresh },
      { id: "stale", layer: stale, update: { availability: 0.5 } },
    ],
    refresh: (target, next) => {
      seen.push(target.id);
      return next;
    },
  });

  const report = await scheduler.tick();
  assert.deepEqual(report.skipped, ["fresh"]);
  assert.deepEqual(report.refreshed.map((entry) => entry.id), ["stale"]);
  assert.deepEqual(seen, ["stale"]);
  const refreshedLayer = report.refreshed[0]?.layer as C7LiveOperational;
  assert.equal(refreshedLayer.timestamp, BASE.toISOString(), "the stamp is the clock's, to the second it read");
  assert.equal(refreshedLayer.availability, 0.5, "the update the caller asked for is applied");

  // A second tick at the same instant finds nothing due: the layer it just wrote is fresh.
  const again = await scheduler.tick();
  assert.deepEqual(again.refreshed, []);
  assert.deepEqual(again.skipped.sort(), ["fresh", "stale"]);
});

test("a tick for an instant the clock does not read is refused, so a timestamp cannot be written by hand", async () => {
  const scheduler = new LiveRefreshScheduler({
    now: () => BASE,
    targets: () => [],
    refresh: (_target, next) => next,
  });
  await assert.rejects(() => scheduler.tick(new Date(BASE.getTime() + 60_000)), /asked for .* while the clock reads/);
});

test("a clock that steps backwards halts the scheduler rather than stamping a layer that looks fresh", async () => {
  let clock = BASE;
  const scheduler = new LiveRefreshScheduler({
    now: () => clock,
    targets: () => [{ id: "live", layer: layer(new Date(BASE.getTime() - 10 * 60_000)) }],
    refresh: (_target, next) => next,
  });
  await scheduler.tick();
  clock = new Date(BASE.getTime() - 1000);
  await assert.rejects(() => scheduler.tick(), /the clock went backwards/);
  assert.match(String(scheduler.halted), /the clock went backwards/);
  // And it stays halted: a supervisor restarting it would need a clock it can trust first.
  await assert.rejects(() => scheduler.tick(), /this scheduler halted/);
});

test("one target whose refresh throws does not stop the others, and the failure is reported by name", async () => {
  const clock = BASE;
  const failures: string[] = [];
  const scheduler = new LiveRefreshScheduler({
    now: () => clock,
    targets: () => [
      { id: "broken", layer: layer(new Date(BASE.getTime() - 10 * 60_000)) },
      { id: "working", layer: layer(new Date(BASE.getTime() - 10 * 60_000)) },
    ],
    refresh: (target, next) => {
      if (target.id === "broken") throw new Error("the monitor returned a reading outside the layer's ranges");
      return next;
    },
    onFailed: (id) => failures.push(id),
  });
  const report = await scheduler.tick();
  assert.deepEqual(report.failed.map((entry) => entry.id), ["broken"]);
  assert.deepEqual(report.refreshed.map((entry) => entry.id), ["working"]);
  assert.deepEqual(failures, ["broken"]);
  assert.match(String(report.failed[0]?.error), /outside the layer's ranges/);
});

test("the timer runs the loop and stops when it is stopped", async () => {
  let clock = BASE;
  let ticks = 0;
  const scheduler = new LiveRefreshScheduler({
    now: () => clock,
    intervalMs: 5,
    targets: () => [{ id: "live", layer: layer(new Date(BASE.getTime() - 10 * 60_000)) }],
    refresh: (_target, next) => {
      ticks += 1;
      return next;
    },
  });
  scheduler.start();
  scheduler.start(); // idempotent: a supervisor calling twice does not double the rate
  await new Promise((resolve) => setTimeout(resolve, 40));
  scheduler.stop();
  assert.ok(ticks >= 1, `the timer should have refreshed at least once, saw ${ticks}`);
  const afterStop = ticks;
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(ticks, afterStop, "nothing fires after stop()");
  void clock;
});
