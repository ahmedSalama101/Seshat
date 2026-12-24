// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What verification still does when the world is on fire (SPEC §12.37, R-097).
 *
 * The property under test is not "verification never fails" - that is an operator's promise. It is that a
 * degraded answer never reads like a complete one, and that stale revocation evidence is refused rather
 * than treated as fresh.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { degradationPlan, P0_OFFLINE_GUARANTEES, P0_SERVICE_DEPENDENT } from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const BOUND = 900;

test("a reachable registry is a full verification, and says the revocation check ran", () => {
  const plan = degradationPlan({ registryReachable: true, revocationAsOf: null, maxRevocationAgeSeconds: BOUND, now: NOW });
  assert.equal(plan.mode, "full");
  assert.equal(plan.usable, true);
  assert.deepEqual(plan.skipped, []);
  assert.ok(plan.ran.includes("revocation was checked against the registry"));
  assert.match(plan.headline, /FULL/);
});

test("an unreachable registry with fresh pinned evidence degrades, and names what it could not do", () => {
  const plan = degradationPlan({
    registryReachable: false,
    revocationAsOf: "2026-12-14T08:55:00.000Z",
    maxRevocationAgeSeconds: BOUND,
    now: NOW,
  });
  assert.equal(plan.mode, "degraded");
  assert.equal(plan.usable, true, "the offline checks still answer");
  assert.equal(plan.revocationAgeSeconds, 300);
  assert.deepEqual(plan.skipped.map((entry) => entry.check), ["revocation-freshness"]);
  assert.match(plan.skipped[0]?.why ?? "", /revocation is as of 2026-12-14T08:55:00\.000Z, 300s old and within the 900s bound/);
  assert.match(plan.headline, /DEGRADED/);
});

test("stale pinned evidence is refused, with the age in the refusal", () => {
  const plan = degradationPlan({
    registryReachable: false,
    revocationAsOf: "2026-12-14T07:00:00.000Z",
    maxRevocationAgeSeconds: BOUND,
    now: NOW,
  });
  assert.equal(plan.mode, "refused");
  assert.equal(plan.usable, false);
  assert.equal(plan.revocationAgeSeconds, 7200);
  assert.match(plan.skipped[0]?.why ?? "", /7200s old and the bound is 900s/);
  assert.match(plan.headline, /REFUSED/);
});

test("no pinned evidence at all is refused rather than assumed clean", () => {
  const plan = degradationPlan({ registryReachable: false, revocationAsOf: null, maxRevocationAgeSeconds: BOUND, now: NOW });
  assert.equal(plan.mode, "refused");
  assert.equal(plan.usable, false);
  assert.equal(plan.revocationAgeSeconds, null);
  assert.match(plan.headline, /no revocation evidence is held/);
});

test("every mode still lists the checks that need no service", () => {
  for (const registryReachable of [true, false]) {
    const plan = degradationPlan({
      registryReachable,
      revocationAsOf: registryReachable ? null : "2026-12-14T08:59:00.000Z",
      maxRevocationAgeSeconds: BOUND,
      now: NOW,
    });
    for (const guarantee of P0_OFFLINE_GUARANTEES) {
      assert.ok(plan.ran.includes(guarantee), `${guarantee} has to run in ${plan.mode}`);
    }
  }
  assert.equal(P0_OFFLINE_GUARANTEES.length, 5);
  assert.ok(P0_SERVICE_DEPENDENT.some((line) => line.includes("revoked")));
});

test("the bound is the caller's, and a bound of zero refuses anything not checked this instant", () => {
  const plan = degradationPlan({
    registryReachable: false,
    revocationAsOf: "2026-12-14T08:59:59.000Z",
    maxRevocationAgeSeconds: 0,
    now: NOW,
  });
  assert.equal(plan.mode, "refused");
});

test("a plan that cannot be judged is refused by name", () => {
  assert.throws(
    () => degradationPlan({ registryReachable: false, revocationAsOf: null, maxRevocationAgeSeconds: -1, now: NOW }),
    /freshness bound for revocation evidence is a number of seconds/,
  );
  assert.throws(
    () => degradationPlan({ registryReachable: false, revocationAsOf: "yesterday", maxRevocationAgeSeconds: BOUND, now: NOW }),
    /pinned revocation evidence has to carry an RFC 3339 instant/,
  );
});
