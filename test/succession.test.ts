// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The succession gate (SPEC §12.36, R-095).
 *
 * Three rules and the three ways each one refuses: both professionals or nothing, the guild's 48 hours
 * actually elapsed, and the agent still serving while it is succeeded.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  checkSuccession,
  SUCCESSION_OBJECTION_SECONDS,
  type ProfessionalConsent,
  type SuccessionPlan,
} from "../src/index.js";

const NOTIFIED = "2026-12-14T09:00:00.000Z";

function consent(professional: string, scope: ProfessionalConsent["scope"] = "succession-memory-transfer"): ProfessionalConsent {
  return { professional, granted_at: "2026-12-14T08:00:00.000Z", scope };
}

function plan(overrides: Partial<SuccessionPlan> = {}): SuccessionPlan {
  return {
    predecessor: "did:seshat:predecessor",
    successor: "did:seshat:successor",
    guild: "did:seshat:guild",
    layers: ["L1", "L2"],
    consents: [consent("did:seshat:alice"), consent("did:seshat:bob")],
    notified_at: NOTIFIED,
    predecessor_in_service: true,
    ...overrides,
  };
}

/** A moment after the window has closed. */
const AFTER_WINDOW = new Date(Date.parse(NOTIFIED) + (SUCCESSION_OBJECTION_SECONDS + 1) * 1000);

test("a plan with both consents, a closed window and the agent still serving may proceed", () => {
  const verdict = checkSuccession(plan(), { now: AFTER_WINDOW });
  assert.equal(verdict.permitted, true, JSON.stringify(verdict.blocks));
  assert.equal(verdict.gated, true);
  assert.equal(verdict.objection_open, false);
  assert.equal(verdict.objection_closes_in_seconds, 0);
});

test("one professional's permission is not both", () => {
  const verdict = checkSuccession(plan({ consents: [consent("did:seshat:alice")] }), { now: AFTER_WINDOW });
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /needs the explicit permission of both professionals, and this plan carries one from a distinct professional/);
});

test("one professional signing twice is still one professional", () => {
  const verdict = checkSuccession(
    plan({ consents: [consent("did:seshat:alice"), consent("did:seshat:alice")] }),
    { now: AFTER_WINDOW },
  );
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /carries one from a distinct professional/);
});

test("a consent to something else is not a consent to this", () => {
  const verdict = checkSuccession(
    plan({ consents: [consent("did:seshat:alice"), consent("did:seshat:bob", "something-else" as ProfessionalConsent["scope"])] }),
    { now: AFTER_WINDOW },
  );
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /is scoped to "something-else", not to a succession memory transfer/);
});

test("the guild's window is open until it closes, however complete the consents", () => {
  const oneHourIn = new Date(Date.parse(NOTIFIED) + 3600 * 1000);
  const verdict = checkSuccession(plan(), { now: oneHourIn });
  assert.equal(verdict.permitted, false);
  assert.equal(verdict.objection_open, true);
  assert.equal(verdict.objection_closes_in_seconds, SUCCESSION_OBJECTION_SECONDS - 3600);
  assert.match(verdict.blocks.join("\n"), /objection window is open for another 169200s/);

  const exactlyAtClose = new Date(Date.parse(NOTIFIED) + SUCCESSION_OBJECTION_SECONDS * 1000);
  assert.equal(checkSuccession(plan(), { now: exactlyAtClose }).permitted, true, "the window is closed at its own instant");
});

test("an agent taken out of service to be succeeded is refused", () => {
  const verdict = checkSuccession(plan({ predecessor_in_service: false }), { now: AFTER_WINDOW });
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /keeps the agent serving throughout its own succession/);
});

test("a plan moving no memory that needs permission is not gated, but still waits out the window", () => {
  const verdict = checkSuccession(plan({ layers: ["L3"], consents: [] }), { now: AFTER_WINDOW });
  assert.equal(verdict.gated, false);
  assert.equal(verdict.permitted, true, "L3 is on-chain and is not the memory this rule protects");

  const early = checkSuccession(plan({ layers: ["L3"], consents: [] }), { now: new Date(Date.parse(NOTIFIED) + 1000) });
  assert.equal(early.permitted, false, "the guild's window applies to the succession, not only to the memory");
});

test("a plan that is not a plan is refused by name", () => {
  assert.throws(() => checkSuccession(plan({ predecessor: "" }), { now: AFTER_WINDOW }), /names the agent being succeeded/);
  assert.throws(() => checkSuccession(plan({ successor: "" }), { now: AFTER_WINDOW }), /names the agent taking over/);
  assert.throws(
    () => checkSuccession(plan({ successor: "did:seshat:predecessor" }), { now: AFTER_WINDOW }),
    /the predecessor and the successor are the same DID/,
  );
  assert.throws(() => checkSuccession(plan({ notified_at: "yesterday" }), { now: AFTER_WINDOW }), /notified_at has to be an RFC 3339 timestamp/);
  assert.throws(
    () => checkSuccession(plan({ consents: [{ professional: "did:seshat:alice", granted_at: "soon", scope: "succession-memory-transfer" }] }), { now: AFTER_WINDOW }),
    /the consent from did:seshat:alice has to be an RFC 3339 timestamp/,
  );
});
