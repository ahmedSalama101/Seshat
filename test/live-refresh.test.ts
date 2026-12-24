// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C7 refreshing every five minutes (SPEC §12.46, R-093).
 *
 * The verifier already refuses a stale live layer. These tests hold the other end: when a refresh is due,
 * what the refreshed layer is, and why a refresh that does not move the timestamp forward is refused.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  ageSeconds,
  assertServeable,
  C7_REFRESH_SECONDS,
  isRefreshDue,
  refreshed,
  refreshDueAt,
  type C7LiveOperational,
} from "../src/index.js";

const T0 = new Date("2026-12-14T09:00:00.000Z");

function layer(overrides: Partial<C7LiveOperational> = {}): C7LiveOperational {
  return {
    timestamp: T0.toISOString(),
    availability: 0.99,
    current_load: 0.4,
    available_capacity: 12,
    current_sla: { availability_target: 0.995, latency_p99_ms: 300, quality_floor: 0.8 },
    temporary_restrictions: [],
    maintenance_windows: [],
    routing_hints: { preferred_domains: ["oncology"], current_specializations: [], collaboration_openness: 0.5 },
    ...overrides,
  };
}

test("the refresh window is the verifier's own five minutes, and due at the boundary", () => {
  assert.equal(C7_REFRESH_SECONDS, 300);
  assert.equal(refreshDueAt(layer()).toISOString(), "2026-12-14T09:05:00.000Z");
  assert.equal(isRefreshDue(layer(), new Date("2026-12-14T09:04:59.000Z")), false);
  assert.equal(isRefreshDue(layer(), new Date("2026-12-14T09:05:00.000Z")), true);
  assert.equal(ageSeconds(layer(), new Date("2026-12-14T09:02:30.000Z")), 150);
});

test("serving a layer past its window is refused with the age and the instant it stopped being live", () => {
  assert.doesNotThrow(() => assertServeable(layer(), new Date("2026-12-14T09:05:00.000Z")));
  assert.throws(
    () => assertServeable(layer(), new Date("2026-12-14T09:06:00.000Z")),
    /C7 data is 360s old and stopped being live at 2026-12-14T09:05:00.000Z/,
  );
});

test("a refresh moves the timestamp forward and carries everything else", () => {
  const next = refreshed(layer(), { current_load: 0.7 }, new Date("2026-12-14T09:04:00.000Z"));
  assert.equal(next.timestamp, "2026-12-14T09:04:00.000Z");
  assert.equal(next.current_load, 0.7);
  assert.equal(next.availability, 0.99, "a field the update did not touch is carried forward");
  assert.deepEqual(next.routing_hints.preferred_domains, ["oncology"]);
  assert.equal(isRefreshDue(next, new Date("2026-12-14T09:04:00.000Z")), false);
});

test("a refresh that does not move forward is refused, and the caller cannot set the timestamp", () => {
  assert.throws(
    () => refreshed(layer(), {}, T0),
    /a refresh moves the timestamp forward/,
  );
  assert.throws(
    () => refreshed(layer(), {}, new Date("2026-12-14T08:59:00.000Z")),
    /a refresh moves the timestamp forward/,
  );
  assert.throws(
    () => refreshed(layer(), { timestamp: "2026-12-14T09:04:00.000Z" } as never, new Date("2026-12-14T09:04:00.000Z")),
    /the refreshed timestamp is the refresher's, not the caller's/,
  );
});

test("a refresh cannot carry a value the original layer could not have held", () => {
  assert.throws(() => refreshed(layer(), { availability: 1.4 }, new Date("2026-12-14T09:04:00.000Z")), /availability is a fraction in \[0, 1\]/);
  assert.throws(() => refreshed(layer(), { available_capacity: -1 }, new Date("2026-12-14T09:04:00.000Z")), /available_capacity is a non-negative number/);
  assert.throws(
    () => refreshed(layer(), { routing_hints: { preferred_domains: [], current_specializations: [], collaboration_openness: 2 } }, new Date("2026-12-14T09:04:00.000Z")),
    /collaboration_openness is a fraction in \[0, 1\]/,
  );
});

test("a timestamp that is not a date is refused rather than treated as due", () => {
  const broken = layer({ timestamp: "not-a-date" });
  assert.throws(() => refreshDueAt(broken), /C7 timestamp is not a date/);
  assert.throws(() => isRefreshDue(broken, T0), /C7 timestamp is not a date/);
});
