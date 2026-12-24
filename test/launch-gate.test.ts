// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The launch gate (SPEC §12.38, R-100).
 *
 * Three clauses, three refusals: no verification at all, a verification shallower than the price
 * requires, and a new expert with no community behind them. Plus the one that makes the gate worth
 * having - a professional vouching for their own expertise is not a verification.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { checkLaunch, requiredDepth, VERIFICATION_DEPTHS, type LaunchPlan } from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

function plan(overrides: Partial<LaunchPlan> = {}): LaunchPlan {
  return {
    creator: "did:seshat:creator",
    price: 500,
    verifications: [{ verifier: "did:seshat:guild", depth: "guild-verified", at: "2026-11-01T00:00:00.000Z" }],
    endorsements: [],
    ...overrides,
  };
}

test("the depth scales with the price, and says which depth a price requires", () => {
  assert.equal(requiredDepth(0), "peer-endorsed");
  assert.equal(requiredDepth(99), "peer-endorsed");
  assert.equal(requiredDepth(100), "guild-verified");
  assert.equal(requiredDepth(9_999), "guild-verified");
  assert.equal(requiredDepth(10_000), "independently-audited");
  assert.equal(VERIFICATION_DEPTHS.length, 4);
  assert.throws(() => requiredDepth(-1), /price has to be a number of at least 0/);
});

test("a creator verified at the depth the price requires may launch", () => {
  const verdict = checkLaunch(plan(), { now: NOW });
  assert.equal(verdict.permitted, true, JSON.stringify(verdict.blocks));
  assert.equal(verdict.depth_required, "guild-verified");
  assert.equal(verdict.depth_held, "guild-verified");
});

test("a launch with no verification of the creator is refused", () => {
  const verdict = checkLaunch(plan({ verifications: [], endorsements: [] }), { now: NOW });
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /holds no verification from anybody else, and this agent's price of 500 requires guild-verified/);
});

test("a verification shallower than the price requires is refused, naming both depths", () => {
  const verdict = checkLaunch(
    plan({ price: 50_000, verifications: [{ verifier: "did:seshat:peer", depth: "peer-endorsed", at: "2026-11-01T00:00:00.000Z" }] }),
    { now: NOW },
  );
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /deepest verification is peer-endorsed, and this agent's price of 50000 requires independently-audited/);
});

test("a professional vouching for their own expertise is not a verification", () => {
  const verdict = checkLaunch(
    plan({ verifications: [{ verifier: "did:seshat:creator", depth: "independently-audited", at: "2026-11-01T00:00:00.000Z" }], endorsements: [] }),
    { now: NOW },
  );
  assert.equal(verdict.permitted, false);
  assert.equal(verdict.depth_held, null);
  assert.match(verdict.blocks.join("\n"), /signed by the creator: a professional vouching for their own expertise/);
});

test("a new expert needs the community behind them, and one voice is not the community", () => {
  const oneVoice = checkLaunch(
    plan({
      price: 50,
      verifications: [{ verifier: "did:seshat:peer", depth: "peer-endorsed", at: "2026-11-01T00:00:00.000Z" }],
      endorsements: [{ from: "did:seshat:friend", at: "2026-11-02T00:00:00.000Z" }],
    }),
    { now: NOW },
  );
  assert.equal(oneVoice.permitted, false);
  assert.match(oneVoice.blocks.join("\n"), /1 distinct endorsement\(s\), and 2 are required/);

  const twoVoices = checkLaunch(
    plan({
      price: 50,
      verifications: [{ verifier: "did:seshat:peer", depth: "peer-endorsed", at: "2026-11-01T00:00:00.000Z" }],
      endorsements: [
        { from: "did:seshat:friend", at: "2026-11-02T00:00:00.000Z" },
        { from: "did:seshat:colleague", at: "2026-11-03T00:00:00.000Z" },
      ],
    }),
    { now: NOW },
  );
  assert.equal(twoVoices.permitted, true, JSON.stringify(twoVoices.blocks));
});

test("a creator endorsing themselves adds nothing, and says so", () => {
  const verdict = checkLaunch(
    plan({
      price: 50,
      verifications: [{ verifier: "did:seshat:peer", depth: "peer-endorsed", at: "2026-11-01T00:00:00.000Z" }],
      endorsements: [
        { from: "did:seshat:creator", at: "2026-11-02T00:00:00.000Z" },
        { from: "did:seshat:colleague", at: "2026-11-03T00:00:00.000Z" },
      ],
    }),
    { now: NOW },
  );
  assert.equal(verdict.permitted, false);
  assert.match(verdict.blocks.join("\n"), /an endorsement from the creator is not an endorsement by the community/);
});

test("a guild-verified creator needs no endorsement network", () => {
  const verdict = checkLaunch(plan(), { now: NOW });
  assert.equal(verdict.permitted, true);
});

test("a plan that cannot be judged is refused by name", () => {
  assert.throws(() => checkLaunch(plan({ creator: "" }), { now: NOW }), /names the creating professional/);
  assert.throws(
    () => checkLaunch(plan({ verifications: [{ verifier: "did:x", depth: "vibes" as never, at: "2026-11-01T00:00:00.000Z" }] }), { now: NOW }),
    /"vibes" is not one of self-declared, peer-endorsed, guild-verified, independently-audited/,
  );
  assert.throws(
    () => checkLaunch(plan({ verifications: [{ verifier: "did:x", depth: "guild-verified", at: "soon" }] }), { now: NOW }),
    /a creator verification has to carry an RFC 3339 instant/,
  );
});
