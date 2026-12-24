// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * How fast a revocation travels, and how a verifier tells how stale its copy is (SPEC §12.34, R-037, R-038).
 *
 * Two halves, and the tests hold both: the bound is a property of one record's own two instants, and
 * the feed is a chain a verifier can pin, catch up from, and prove has not gone backwards.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  propagationTiming,
  REVOCATION_PROPAGATION_SECONDS,
  RevocationFeed,
  type FeedHead,
} from "../src/index.js";

const MADE_AT = "2026-12-14T09:00:00.000Z";

test("a record that takes effect inside fifteen minutes is within the bound", () => {
  const timing = propagationTiming({ iat: MADE_AT, effective_at: "2026-12-14T09:15:00.000Z" });
  assert.equal(REVOCATION_PROPAGATION_SECONDS, 900);
  assert.equal(timing.seconds, 900);
  assert.equal(timing.within, true);
  assert.match(timing.detail, /within the 900s bound/);
});

test("a revocation scheduled to bite next week is refused, and the refusal carries the number", () => {
  const timing = propagationTiming({ iat: MADE_AT, effective_at: "2026-12-21T09:00:00.000Z" });
  assert.equal(timing.within, false);
  assert.equal(timing.seconds, 7 * 86400);
  assert.match(timing.detail, /takes effect at 2026-12-21T09:00:00\.000Z, 604800s later/);
  assert.match(timing.detail, /604800s later: 603900s beyond the 900s bound/);
});

test("a record that acts before it exists is refused, and says which instant", () => {
  const timing = propagationTiming({ iat: MADE_AT, effective_at: "2026-12-14T08:59:00.000Z" });
  assert.equal(timing.within, false);
  assert.equal(timing.seconds, -60);
  assert.match(timing.detail, /60s before it was made/);
  assert.throws(() => propagationTiming({ iat: "yesterday", effective_at: MADE_AT }), /iat has to be an RFC 3339 timestamp/);
  assert.throws(() => propagationTiming({ iat: MADE_AT, effective_at: "soon" }), /effective_at has to be an RFC 3339 timestamp/);
});

test("the feed chains its entries, and a head reproduces from the chain", () => {
  const feed = new RevocationFeed();
  const at = new Date("2026-12-14T09:00:00.000Z");
  const first = feed.append("record-a", { sub: "did:seshat:aaa", at, effectiveAt: "2026-12-14T09:05:00.000Z" });
  const second = feed.append("record-b", { sub: "did:seshat:bbb", at, effectiveAt: "2026-12-14T09:06:00.000Z" });
  assert.equal(first.serial, 1);
  assert.equal(second.serial, 2);
  assert.notEqual(first.hash, second.hash);

  const head = feed.head();
  assert.equal(head.serial, 2);
  assert.deepEqual(feed.verifyHead(feed.list(), head), { ok: true, detail: "the chain reproduces the head at serial 2" });
  assert.equal(feed.since(1).length, 1, "a verifier catching up asks for what it does not have");
});

test("a truncated, reordered or edited feed does not reproduce its head", () => {
  const feed = new RevocationFeed();
  const at = new Date("2026-12-14T09:00:00.000Z");
  feed.append("record-a", { sub: "did:seshat:aaa", at, effectiveAt: "2026-12-14T09:05:00.000Z" });
  feed.append("record-b", { sub: "did:seshat:bbb", at, effectiveAt: "2026-12-14T09:06:00.000Z" });
  const head = feed.head();
  const entries = feed.list();

  const short = feed.verifyHead(entries.slice(0, 1), head);
  assert.equal(short.ok, false);
  assert.match(short.detail, /the copy is 1 entr\(ies\) short/);

  const edited = feed.verifyHead([{ ...entries[0]!, record: "record-z" }, entries[1]!], head);
  assert.equal(edited.ok, false);
  assert.match(edited.detail, /does not hash to its own content/);

  const gapped = feed.verifyHead([entries[1]!], head);
  assert.equal(gapped.ok, false);
  assert.match(gapped.detail, /a feed entry is missing/);
});

test("a head can be pinned across time: today's copy is not older than yesterday's", () => {
  const feed = new RevocationFeed();
  const at = new Date("2026-12-14T09:00:00.000Z");
  feed.append("record-a", { sub: "did:seshat:aaa", at, effectiveAt: "2026-12-14T09:05:00.000Z" });
  const yesterday: FeedHead = feed.head();
  feed.append("record-b", { sub: "did:seshat:bbb", at, effectiveAt: "2026-12-14T09:06:00.000Z" });
  const today = feed.head();

  assert.deepEqual(RevocationFeed.isAtLeastAsFresh(today, yesterday), {
    ok: true,
    detail: "this head is at serial 2, at or beyond the pinned 1",
  });
  const backwards = RevocationFeed.isAtLeastAsFresh(yesterday, today);
  assert.equal(backwards.ok, false);
  assert.match(backwards.detail, /the feed has gone backwards by 1 entr\(ies\)/);
});

test("a record past its effective instant that the feed has not carried is named", () => {
  const feed = new RevocationFeed();
  const at = new Date("2026-12-14T09:00:00.000Z");
  feed.append("record-a", { sub: "did:seshat:aaa", at, effectiveAt: "2026-12-14T09:05:00.000Z" });
  const known = [
    { record: "record-a", sub: "did:seshat:aaa", effectiveAt: "2026-12-14T09:05:00.000Z" },
    { record: "record-b", sub: "did:seshat:bbb", effectiveAt: "2026-12-14T09:06:00.000Z" },
    { record: "record-c", sub: "did:seshat:ccc", effectiveAt: "2026-12-15T09:00:00.000Z" },
  ];
  const late = feed.unpropagated(known, new Date("2026-12-14T10:00:00.000Z"));
  assert.equal(late.length, 1, "the carried record and the one not yet due are both fine");
  assert.equal(late[0]?.sub, "did:seshat:bbb");
  assert.match(late[0]?.detail ?? "", /took effect at 2026-12-14T09:06:00\.000Z, 3240s ago, and this feed has not carried the record/);
});

test("a feed refuses an entry that says nothing", () => {
  const feed = new RevocationFeed();
  const at = new Date("2026-12-14T09:00:00.000Z");
  assert.throws(() => feed.append("", { sub: "did:seshat:aaa", at, effectiveAt: MADE_AT }), /carries a signed record, and this one is empty/);
  assert.throws(() => feed.append("record-a", { sub: "", at, effectiveAt: MADE_AT }), /names the DID its record revokes/);
  assert.throws(() => feed.append("record-a", { sub: "did:seshat:aaa", at, effectiveAt: "soon" }), /needs the instant its record takes effect/);
});
