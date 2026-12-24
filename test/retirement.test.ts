// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Retirement intent and the credential behind the peer window (SPEC §12.49, R-086).
 *
 * The rule under test is the one that makes the credential mean something: it cannot be issued before the
 * seven-day peer evaluation window closes, and it needs every reviewer the window named.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  generateAgentIdentity,
  issueRetirementIntent,
  issueSuccessionCredential,
  openPeerWindow,
  PEER_REVIEWER_COUNT,
  PEER_WINDOW_SECONDS,
  readRetirementIntent,
  verifyRetirementIntent,
  verifySuccessionCredential,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const AFTER = new Date(NOW.getTime() + PEER_WINDOW_SECONDS * 1000 + 1000);

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

async function setup() {
  const agent = party();
  const guild = party();
  const reviewers = [party().did, party().did, party().did];
  const intent = await issueRetirementIntent({ reason: "the practice is being handed on", signer: agent, now: NOW });
  const window = openPeerWindow(intent, { reviewers, now: NOW });
  return { agent, guild, reviewers, intent, window };
}

test("the window is the paper's: three reviewers and seven days", async () => {
  const { window } = await setup();
  assert.equal(PEER_REVIEWER_COUNT, 3);
  assert.equal(PEER_WINDOW_SECONDS, 7 * 86_400);
  assert.equal(window.closes_at, new Date(NOW.getTime() + 7 * 86_400 * 1000).toISOString());
  assert.equal(window.reviewers.length, 3);
  assert.throws(() => openPeerWindow("x.y.z", { reviewers: ["a", "b"], now: NOW }), /has 3 reviewers, and this one names 2/);
  assert.throws(() => openPeerWindow("x.y.z", { reviewers: ["a", "b", "a"], now: NOW }), /one agent reviewing twice is one review/);
});

test("an intent is announced by the agent for itself, on the paper's D1", async () => {
  const { agent, intent } = await setup();
  const verdict = await verifyRetirementIntent(intent, { publicKeyJwk: publicOf(agent.privateKeyJwk), subject: agent.did, now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.claims?.trigger, "D1");
  assert.equal(readRetirementIntent(intent).sub, agent.did);

  const other = party();
  const notOwn = await verifyRetirementIntent(intent, { publicKeyJwk: publicOf(agent.privateKeyJwk), subject: other.did, now: NOW });
  assert.equal(notOwn.valid, false);
  assert.match(notOwn.checks.find((check: { id: string }) => check.id === "announcer")?.detail ?? "", /only the agent announces its own retirement/);
});

test("a credential cannot be issued inside the window, and can once it closes", async () => {
  const { agent, guild, reviewers, intent, window } = await setup();
  const reviews = reviewers.map((reviewer) => ({ reviewer, verdict: "accept" as const }));

  await assert.rejects(
    () => issueSuccessionCredential({ intent, window, reviews, signer: guild, now: new Date(NOW.getTime() + 1000) }),
    /the peer evaluation window closes at .* and this credential is dated/,
  );

  const credential = await issueSuccessionCredential({ intent, window, reviews, signer: guild, now: AFTER });
  const verdict = await verifySuccessionCredential(credential, { publicKeyJwk: publicOf(guild.privateKeyJwk), intent, window, now: AFTER });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.claims?.sub, agent.did);
  assert.equal(verdict.claims?.reviews.length, 3);
});

test("the window needs all three reviewers, and none of them may reject", async () => {
  const { guild, reviewers, intent, window } = await setup();
  await assert.rejects(
    () => issueSuccessionCredential({ intent, window, reviews: [{ reviewer: reviewers[0] as string, verdict: "accept" }], signer: guild, now: AFTER }),
    /the window is not closed: .* did not review/,
  );
  await assert.rejects(
    () =>
      issueSuccessionCredential({
        intent,
        window,
        reviews: [
          { reviewer: reviewers[0] as string, verdict: "accept" },
          { reviewer: reviewers[1] as string, verdict: "reject" },
          { reviewer: reviewers[2] as string, verdict: "accept" },
        ],
        signer: guild,
        now: AFTER,
      }),
    /rejected the file: a credential is what a passed evaluation produces/,
  );
  await assert.rejects(
    () => issueSuccessionCredential({ intent, window, reviews: [{ reviewer: "did:seshat:stranger", verdict: "accept" }], signer: guild, now: AFTER }),
    /reviewed, and the window did not name it/,
  );
});

test("a credential for another intent, or dated inside the window, is refused on re-check", async () => {
  const { guild, reviewers, intent, window } = await setup();
  const other = await issueRetirementIntent({ reason: "another announcement", signer: party(), now: NOW });
  const reviews = reviewers.map((reviewer) => ({ reviewer, verdict: "accept" as const }));
  const credential = await issueSuccessionCredential({ intent, window, reviews, signer: guild, now: AFTER });

  const wrongIntent = await verifySuccessionCredential(credential, { publicKeyJwk: publicOf(guild.privateKeyJwk), intent: other, window, now: AFTER });
  assert.equal(wrongIntent.valid, false);
  assert.equal(wrongIntent.checks.find((check: { id: string }) => check.id === "binding")?.status, "fail");

  const earlyWindow = { ...window, closes_at: new Date(AFTER.getTime() + 1000).toISOString() };
  const early = await verifySuccessionCredential(credential, { publicKeyJwk: publicOf(guild.privateKeyJwk), intent, window: earlyWindow, now: AFTER });
  assert.equal(early.valid, false);
  assert.equal(early.checks.find((check: { id: string }) => check.id === "after_window")?.status, "fail");
});
