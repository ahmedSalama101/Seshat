// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Refreshing C7 every five minutes (R-093).
 *
 * KRS-000 FR-009.3 says the live operational layer refreshes automatically every five minutes, and the
 * verifier already refuses a C7 older than that (`LIVE_FRESHNESS_SECONDS`, the `live-freshness` check). What
 * was missing is the other end: nothing produced the next layer. This module is that end - the arithmetic
 * of when a refresh is due, what the refreshed layer is, and what makes a refresh a refresh rather than a
 * rewrite.
 *
 * **The rules, each with the reason it exists.**
 *
 * - A refresh moves the timestamp strictly forward. A layer re-signed with the same instant is the same
 *   claim wearing a new signature, and one signed with an earlier instant is a rollback that would make a
 *   stale layer look fresh.
 * - The timestamp is the refresher's, not the caller's. It is set from the clock passed in, so an update
 *   cannot claim an instant the refresher did not observe.
 * - The refreshed layer is checked before it is returned: the same ranges the schema enforces, so a refresh
 *   cannot smuggle in a value the original layer could not have carried.
 * - Serving is separate from refreshing. `assertServeable` refuses to hand out a layer past its window and
 *   says how old it is, which is what an operator's endpoint needs to answer with.
 *
 * **What this cannot do.** It cannot run a clock. Nothing here fires on its own: the caller - an operator's
 * scheduler - decides when to call `refreshed`, and the layer's freshness is only as good as that scheduler.
 * The protocol can say when a refresh is due and refuse a bad one; it cannot promise that anyone ran it.
 */

import type { C7LiveOperational } from "./types.js";
import { LIVE_FRESHNESS_SECONDS } from "./verify.js";
import { PassportError } from "./issue.js";

/** How long a C7 layer stays live: the same five minutes the verifier enforces. */
export const C7_REFRESH_SECONDS = LIVE_FRESHNESS_SECONDS;

/** When the layer's timestamp says it stops being live. */
export function refreshDueAt(layer: C7LiveOperational): Date {
  const stamped = Date.parse(layer.timestamp);
  if (Number.isNaN(stamped)) {
    throw new PassportError(`C7 timestamp is not a date: ${JSON.stringify(layer.timestamp)}`);
  }
  return new Date(stamped + C7_REFRESH_SECONDS * 1000);
}

/** How old the layer is, in seconds, at this instant. Negative when the timestamp is in the future. */
export function ageSeconds(layer: C7LiveOperational, now: Date): number {
  const stamped = Date.parse(layer.timestamp);
  if (Number.isNaN(stamped)) {
    throw new PassportError(`C7 timestamp is not a date: ${JSON.stringify(layer.timestamp)}`);
  }
  return (now.getTime() - stamped) / 1000;
}

/**
 * Whether a refresh is due.
 *
 * Due at the boundary, not after it: a layer whose five minutes are up is due at the instant they are up,
 * which is what makes "every five minutes" a schedule rather than a ceiling.
 */
export function isRefreshDue(layer: C7LiveOperational, now: Date): boolean {
  return ageSeconds(layer, now) >= C7_REFRESH_SECONDS;
}

/** Refuse to serve a layer past its window, naming how old it is and when it was due. */
export function assertServeable(layer: C7LiveOperational, now: Date): void {
  const age = ageSeconds(layer, now);
  if (age > C7_REFRESH_SECONDS) {
    throw new PassportError(
      `C7 data is ${Math.round(age)}s old and stopped being live at ${refreshDueAt(layer).toISOString()}`,
      ["refresh the layer before serving it: a stale live layer is worse than none, because it looks live"],
    );
  }
}

/** The fields a refresh may change. Everything else is carried forward unchanged. */
export type C7Update = Partial<Omit<C7LiveOperational, "timestamp">>;

/**
 * The next layer: the previous one with the update applied and the timestamp moved to `now`.
 *
 * The timestamp comes from the clock, never from the update, and has to be strictly later than the one it
 * replaces.
 */
export function refreshed(layer: C7LiveOperational, update: C7Update, now: Date): C7LiveOperational {
  const previous = Date.parse(layer.timestamp);
  if (Number.isNaN(previous)) {
    throw new PassportError(`C7 timestamp is not a date: ${JSON.stringify(layer.timestamp)}`);
  }
  if (now.getTime() <= previous) {
    throw new PassportError(
      `a refresh moves the timestamp forward: this one would go from ${layer.timestamp} to ${now.toISOString()}`,
      ["a layer re-signed at the same instant is the same claim wearing a new signature, and an earlier one is a rollback"],
    );
  }
  if ("timestamp" in (update as Record<string, unknown>)) {
    throw new PassportError("the refreshed timestamp is the refresher's, not the caller's");
  }
  const next: C7LiveOperational = {
    ...layer,
    ...update,
    timestamp: now.toISOString(),
  };
  assertRanges(next);
  return next;
}

/** The ranges the schema enforces, so a refresh cannot carry a value the original layer could not. */
function assertRanges(layer: C7LiveOperational): void {
  const fractions: [keyof C7LiveOperational, number][] = [
    ["availability", layer.availability],
    ["current_load", layer.current_load],
  ];
  for (const [field, value] of fractions) {
    if (!(typeof value === "number" && value >= 0 && value <= 1)) {
      throw new PassportError(`${String(field)} is a fraction in [0, 1], got ${JSON.stringify(value)}`);
    }
  }
  if (!(typeof layer.available_capacity === "number" && layer.available_capacity >= 0)) {
    throw new PassportError(`available_capacity is a non-negative number, got ${JSON.stringify(layer.available_capacity)}`);
  }
  const openness = layer.routing_hints?.collaboration_openness;
  if (!(typeof openness === "number" && openness >= 0 && openness <= 1)) {
    throw new PassportError(`routing_hints.collaboration_openness is a fraction in [0, 1], got ${JSON.stringify(openness)}`);
  }
}
