// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference council (R-038).
 *
 * The gap between a council deciding and its record reaching a feed is the part the protocol cannot see: a council
 * that sat on a decision for a week and one that published in a second produce the same record. What the reference
 * council does is stop hiding it - the record is dated at the decision, carried at the publication, and the
 * difference is reported - so the number exists to be asked about even though no reader can check it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { generateAgentIdentity } from "../src/index.js";
import { RevocationFeed, readFeedForVerification } from "../src/revocation-feed.js";
import { RevocationCouncil } from "../src/council.js";

const SUBJECT = `did:seshat:${"f".repeat(64)}`;
const DECIDED = new Date("2026-12-30T12:00:00.000Z");
const PUBLISHED = new Date("2026-12-30T15:30:00.000Z");

function council(now: Date) {
  const identity = generateAgentIdentity();
  const feed = new RevocationFeed();
  const instance = new RevocationCouncil({
    signer: {
      did: identity.did,
      keyId: `${identity.did}#assertion-1`,
      privateKeyJwk: identity.keys.assertion.privateKeyJwk as unknown as Record<string, unknown>,
    },
    feed,
    now: () => now,
  });
  return { instance, feed };
}

test("the record is dated when the council decided, not when it published", async () => {
  const { instance, feed } = council(PUBLISHED);
  const publication = await instance.decide({ subject: SUBJECT, authority: "governance", reason: "terms-violation", decidedAt: DECIDED });

  const claims = JSON.parse(Buffer.from(publication.record.split(".")[1] as string, "base64url").toString("utf8")) as { iat: string };
  assert.equal(claims.iat, DECIDED.toISOString(), "the record is dated the publication instant, so the gap it is asked about is erased");
  assert.equal(publication.iat, DECIDED.toISOString());

  const entry = feed.list()[0];
  assert.ok(entry, "the feed carried nothing");
  assert.equal(entry.carriedAt, PUBLISHED.toISOString(), "the feed entry does not record when it was published");
  assert.equal(entry.sub, SUBJECT);
});

test("the gap between deciding and publishing is reported, and a reader sees the decision instant", async () => {
  const { instance, feed } = council(PUBLISHED);
  const publication = await instance.decide({ subject: SUBJECT, authority: "governance", reason: "terms-violation", decidedAt: DECIDED });

  assert.equal(publication.gapSeconds, 3.5 * 3600, `the gap was reported as ${publication.gapSeconds}s`);
  assert.equal(publication.serial, 1);

  // A verifier reading the feed refuses the subject, and the bound it applies runs from the record's own instant -
  // which is the decision, three and a half hours before the feed carried it.
  const reading = readFeedForVerification({ snapshot: { entries: feed.list(), head: feed.head() } }, SUBJECT, PUBLISHED);
  assert.equal(reading.status, "fail", reading.detail);
  assert.equal(reading.revokedAtSerial, 1);
});

test("a publication before the decision is refused rather than reported as a negative gap", async () => {
  const { instance } = council(DECIDED);
  const later = new Date(DECIDED.getTime() + 60_000);
  await assert.rejects(
    () => instance.decide({ subject: SUBJECT, authority: "governance", reason: "terms-violation", decidedAt: later }),
    /cannot be published at .* before the council decided at/,
  );
});
