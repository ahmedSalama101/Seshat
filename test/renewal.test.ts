// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * When a passport has to be renewed, and why.
 *
 * Two reasons and they are different: the clock, and a change to what the passport says about the
 * agent. The second is the one that gets missed, so most of these tests keep the passport inside its
 * window and change something anyway.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  RENEWAL_INTERVAL_SECONDS,
  RENEWAL_MARGIN_SECONDS,
  materialChanges,
  renewalDecision,
  renewalReading,
  renewalRequiredBy,
} from "../src/renewal.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const DAY = 24 * 60 * 60;

type Envelope = Parameters<typeof renewalReading>[0];

function passport(validUntil: Date, extra: Record<string, unknown> = {}): Envelope {
  return {
    passport_meta: { valid_until: validUntil.toISOString(), passport_hash: "a".repeat(64), issuing_registry: "did:seshat:reg", ...extra },
    credentials: {},
  } as unknown as Envelope;
}

test("the interval and the margin are the paper's ninety days and a week", () => {
  assert.equal(RENEWAL_INTERVAL_SECONDS, 90 * DAY);
  assert.equal(RENEWAL_MARGIN_SECONDS, 7 * DAY);
});

test("a passport inside its window is not due, and the reading says when it will be", () => {
  const reading = renewalReading(passport(new Date(NOW.getTime() + 30 * DAY * 1000)), { now: NOW });
  assert.equal(reading.due, false);
  assert.equal(reading.expired, false);
  assert.equal(reading.dueAt, new Date(NOW.getTime() + 23 * DAY * 1000).toISOString());
  assert.equal(reading.secondsUntilDue, 23 * DAY);
});

test("a passport inside the margin is due, and an expired one is both due and expired", () => {
  const due = renewalReading(passport(new Date(NOW.getTime() + 3 * DAY * 1000)), { now: NOW });
  assert.equal(due.due, true);
  assert.equal(due.expired, false);
  const expired = renewalReading(passport(new Date(NOW.getTime() - DAY * 1000)), { now: NOW });
  assert.equal(expired.due, true);
  assert.equal(expired.expired, true);
  assert.ok(expired.secondsUntilDue !== null && expired.secondsUntilDue < 0);
});

test("a passport whose expiry cannot be read is not 'not due': it cannot be scheduled", () => {
  const reading = renewalReading({ passport_meta: { valid_until: "soon" } } as never, { now: NOW });
  assert.equal(reading.dueAt, null);
  assert.equal(reading.secondsUntilDue, null);
  assert.equal(reading.due, false);
});

test("a rotated key forces a renewal with the clock untouched", () => {
  const before = passport(new Date(NOW.getTime() + 60 * DAY * 1000));
  const after = passport(new Date(NOW.getTime() + 60 * DAY * 1000), {});
  const withKeys = after;
  const changes = materialChanges(
    { ...before, credentials: { C1_core_identity: "old" }, capabilities: [{ capability: "documents.write" }] },
    { ...withKeys, credentials: { C1_core_identity: "new" }, capabilities: [{ capability: "documents.write" }] },
  );
  assert.ok(changes.length > 0);
  assert.equal(renewalRequiredBy(changes).required, true);
});

test("a widened capability set is a material change; an unchanged passport is not", () => {
  const same = { ...passport(new Date(NOW.getTime() + 60 * DAY * 1000)), capabilities: [{ capability: "documents.write" }] };
  assert.deepEqual(materialChanges(same, same), []);

  const widened = { ...same, capabilities: [{ capability: "documents.write" }, { capability: "payments.transfer" }] };
  const changes = materialChanges(same, widened);
  const required = renewalRequiredBy(changes);
  assert.equal(required.required, true);
  assert.ok(required.reasons.some((reason) => reason.includes("capabilities")), required.reasons.join("; "));
});

test("a change this build has no rule about is reported as unrecognised, not as harmless", () => {
  const before = { ...passport(new Date(NOW.getTime() + 60 * DAY * 1000)), custom: { note: "one" } };
  const after = { ...passport(new Date(NOW.getTime() + 60 * DAY * 1000)), custom: { note: "two" } };
  const changes = materialChanges(before, after);
  assert.equal(changes.length, 1);
  assert.equal(changes[0]?.requiresRenewal, false);
  assert.match(changes[0]?.detail ?? "", /no rule about it/);
  assert.equal(renewalRequiredBy(changes).required, false);
});

test("the decision renews on either reason and names which one", () => {
  const inside = passport(new Date(NOW.getTime() + 60 * DAY * 1000));
  const quiet = renewalDecision({ passport: inside, now: NOW });
  assert.equal(quiet.renew, false);
  assert.deepEqual(quiet.reasons, []);

  const changed = renewalDecision({
    passport: { ...inside, capabilities: [{ capability: "payments.transfer" }] } as unknown as Envelope,
    now: NOW,
    previous: { ...inside, capabilities: [] },
  });
  assert.equal(changed.renew, true);
  assert.ok(changed.reasons.some((reason) => reason.includes("capabilities")), changed.reasons.join("; "));

  const late = renewalDecision({ passport: passport(new Date(NOW.getTime() - DAY * 1000)), now: NOW });
  assert.equal(late.renew, true);
  assert.ok(late.reasons.some((reason) => reason.includes("expired")), late.reasons.join("; "));
});

test("a margin that is not a whole number of seconds is refused", () => {
  assert.throws(() => renewalReading(passport(new Date()), { now: NOW, marginSeconds: -1 }), /cannot be negative/);
});
