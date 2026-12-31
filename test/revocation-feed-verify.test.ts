// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A verifier that is configured with a revocation feed consults it, and fails closed (R-037).
 *
 * The record and the feed existed and no verification read them, which is the same as no revocation
 * for anyone relying on a verdict: a skipped check reads as a clean passport. These tests hold the
 * three refusals that make consulting meaningful - unreadable, backwards, stale - plus the one that
 * makes it useful, a subject the feed names.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  RevocationFeed,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyPassport,
  type FeedEntry,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function passportFor(): Promise<{ passport: PassportEnvelope; did: string }> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  return { passport, did: identity.did };
}

function feedWith(records: { sub: string; at: Date; effectiveAt: string; record?: string }[]): RevocationFeed {
  const feed = new RevocationFeed();
  for (const item of records) {
    feed.append(item.record ?? `record-for-${item.sub}`, { sub: item.sub, at: item.at, effectiveAt: item.effectiveAt });
  }
  return feed;
}

function snapshotOf(feed: RevocationFeed): { entries: FeedEntry[]; head: ReturnType<RevocationFeed["head"]> } {
  return { entries: feed.list(), head: feed.head() };
}

test("a configured feed is consulted, and a subject it does not name passes the check", async () => {
  const { passport, did } = await passportFor();
  const feed = feedWith([{ sub: "did:seshat:someone-else", at: NOW, effectiveAt: NOW.toISOString() }]);
  const result = await verifyPassport(passport, {
    now: NOW,
    revocationFeed: { snapshot: snapshotOf(feed) },
  });
  const check = result.checks.find((entry) => entry.id === "revocation-feed");
  assert.ok(check, `the check exists: ${result.checks.map((c) => c.id).join(", ")}`);
  assert.equal(check.status, "pass", check.detail);
  assert.match(check.detail, /consulted the feed at serial 1/);
  assert.equal(result.checks.some((entry) => entry.id === "revocation-feed" && entry.status === "fail"), false);
  assert.ok(did.length > 0);
});

test("a subject the feed names is refused, and the refusal says which entry", async () => {
  const { passport, did } = await passportFor();
  const feed = feedWith([
    { sub: "did:seshat:someone-else", at: NOW, effectiveAt: NOW.toISOString() },
    { sub: did, at: NOW, effectiveAt: NOW.toISOString() },
  ]);
  const result = await verifyPassport(passport, { now: NOW, revocationFeed: { snapshot: snapshotOf(feed) } });
  assert.equal(result.valid, false);
  const check = result.checks.find((entry) => entry.id === "revocation-feed");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /revoked by the feed at serial 2/);
});

test("a feed that cannot be read fails the check rather than skipping it", async () => {
  const { passport } = await passportFor();
  const result = await verifyPassport(passport, {
    now: NOW,
    revocationFeed: { snapshot: null, unreachableReason: "connection refused by the registry" },
  });
  assert.equal(result.valid, false, "an unreadable feed is not a clean passport");
  const check = result.checks.find((entry) => entry.id === "revocation-feed");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /could not be read: connection refused by the registry/);
});

test("a stale head is refused, with the age and the bound", async () => {
  const { passport } = await passportFor();
  const old = new Date(NOW.getTime() - 3600 * 1000);
  const feed = feedWith([{ sub: "did:seshat:someone-else", at: old, effectiveAt: old.toISOString() }]);
  const result = await verifyPassport(passport, { now: NOW, revocationFeed: { snapshot: snapshotOf(feed) } });
  assert.equal(result.valid, false);
  const check = result.checks.find((entry) => entry.id === "revocation-feed");
  assert.match(check?.detail ?? "", /is 3600s old and this verifier accepts 900s/);
});

test("a head behind the pinned one is refused, and so is a rewritten entry", async () => {
  const { passport } = await passportFor();
  const feed = feedWith([
    { sub: "did:seshat:a", at: NOW, effectiveAt: NOW.toISOString() },
    { sub: "did:seshat:b", at: NOW, effectiveAt: NOW.toISOString() },
  ]);
  const head = feed.head();
  const shorter = feedWith([{ sub: "did:seshat:a", at: NOW, effectiveAt: NOW.toISOString() }]);

  const behind = await verifyPassport(passport, {
    now: NOW,
    revocationFeed: { snapshot: snapshotOf(shorter), pinnedHead: head },
  });
  assert.equal(behind.valid, false);
  assert.match(
    behind.checks.find((entry) => entry.id === "revocation-feed")?.detail ?? "",
    /has gone backwards/,
  );

  const rewrittenEntries = feed.list();
  const rewritten = [
    { ...(rewrittenEntries[0] as FeedEntry), record: "a different record" },
    rewrittenEntries[1] as FeedEntry,
  ];
  const rewrittenResult = await verifyPassport(passport, {
    now: NOW,
    revocationFeed: { snapshot: { entries: rewritten, head }, pinnedHead: head },
  });
  assert.equal(rewrittenResult.valid, false);
  assert.match(
    rewrittenResult.checks.find((entry) => entry.id === "revocation-feed")?.detail ?? "",
    /does not hash to its own content|history was rewritten/,
  );
});

test("a verifier with no feed says so rather than implying it looked", async () => {
  const { passport } = await passportFor();
  const result = await verifyPassport(passport, { now: NOW });
  const check = result.checks.find((entry) => entry.id === "revocation-feed");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /configured with no revocation feed/);
});

test("a consulted feed makes the verdict say so, as a field rather than a word", async () => {
  // A relying party's minimum policy is a field it can check. `valid-unchecked` is the word for "no
  // revocation path ran"; a feed that was read and passed is a revocation check, and the verdict says
  // both things in machine-readable form.
  const { passport } = await passportFor();
  const feed = feedWith([{ sub: "did:seshat:someone-else", at: NOW, effectiveAt: NOW.toISOString() }]);
  const withFeed = await verifyPassport(passport, { now: NOW, revocationFeed: { snapshot: snapshotOf(feed) } });
  assert.equal(withFeed.revocation_consulted, true);
  assert.equal(withFeed.policy.revocation_paths.feed, true);
  // A consulted feed is a revocation check, so the revocation half is not why this is unchecked: the fixture
  // names no home registry and carries no binding, and that is the remaining reason. (F1, F5)
  assert.equal(withFeed.status, "valid-unchecked");
  assert.equal(withFeed.registry_binding_key_source, undefined, "no binding was checked, so no key source is recorded");

  const without = await verifyPassport(passport, { now: NOW });
  assert.equal(without.revocation_consulted, false);
  assert.equal(without.policy.revocation_paths.feed, false);
  assert.equal(without.status, "valid-unchecked", "nothing consulted is still said in the word");
});
