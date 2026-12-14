// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Revocation freshness: the verifier's own policy, not the issuer's expiry.
 *
 * A status list carries its own `exp`, and until now that was the only limit on how old a
 * list a verifier would accept. That is the issuer deciding how stale an answer the relying
 * party must live with, which is backwards: the party taking the risk is the one that gets to
 * say "no older than ten minutes". These tests prove the rule exists, that it refuses a list
 * that is inside its own validity window but too old for the policy, and that it does not
 * refuse a list that is fresh.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  cardsFromPassports,
  generateAgentIdentity,
  issueStatusListCredential,
  MemoryStatusListFetcher,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyPassport,
  verifyStatusListCredential,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const TWO_HOURS_AGO = new Date(NOW.getTime() - 2 * 60 * 60 * 1000);

interface Fixture {
  issuer: AgentIdentity;
  listId: string;
  credential: string;
  cards: Record<string, string>;
}

/**
 * A list published two hours ago that is still inside its own 24-hour validity window: the
 * exact case a freshness policy exists for.
 */
async function staleButValidList(): Promise<Fixture> {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({
      serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    revoked: [],
    now: TWO_HOURS_AGO,
    validForSeconds: 24 * 60 * 60,
  });
  const issuerPassport = await assemblePassport({
    subjectDid: issuer.did,
    now: TWO_HOURS_AGO,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, TWO_HOURS_AGO),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  return { issuer, listId, credential, cards: cardsFromPassports(issuerPassport) };
}

async function passportAgainst(fixture: Fixture): Promise<PassportEnvelope> {
  const subject = generateAgentIdentity();
  return await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    // The list's issuer is the home registry the passport declares: a DID with no declared home
    // would be picking its own revocation authority.
    homeRegistry: fixture.listId.split("#")[0] as string,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
        credentialStatus: statusEntry(fixture.listId, 0),
      },
    ],
  });
}

test("a list that is inside its own validity window is refused when the verifier's policy says it is too old", async () => {
  const fixture = await staleButValidList();

  // No policy: the list's own exp is the only limit, so a two-hour-old list is accepted.
  const noPolicy = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
  });
  assert.equal(noPolicy.valid, true, noPolicy.errors.join("\n"));
  assert.equal(noPolicy.list?.ageSeconds, 2 * 60 * 60, "the list's age is reported, not just its expiry");

  // A ten-minute policy: the same list is stale, and the reason names the numbers.
  const strict = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
    maxAgeSeconds: 10 * 60,
  });
  assert.equal(strict.valid, false);
  assert.equal(strict.list, null, "a list that fails its freshness check is not used at all");
  const reason = strict.errors.join("\n");
  assert.match(reason, /stale/);
  assert.match(reason, /7200s old/);
  assert.match(reason, /no older than 600s/);

  // A three-hour policy: the same list passes, so the rule is the number, not the list.
  const relaxed = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
    maxAgeSeconds: 3 * 60 * 60,
  });
  assert.equal(relaxed.valid, true, relaxed.errors.join("\n"));
});

test("a passport is invalid when its status list is stale by the verifier's policy", async () => {
  const fixture = await staleButValidList();
  const passport = await passportAgainst(fixture);
  const fetcher = new MemoryStatusListFetcher({ [fixture.listId]: fixture.credential });
  const withCards: PassportEnvelope = { ...passport, issuers: fixture.cards };

  const withoutPolicy = await verifyPassport(withCards, { statusLists: fetcher, now: NOW });
  assert.equal(withoutPolicy.valid, true, withoutPolicy.errors.join("\n"));

  const withPolicy = await verifyPassport(withCards, {
    statusLists: fetcher,
    now: NOW,
    maxStatusListAgeSeconds: 10 * 60,
  });
  assert.equal(withPolicy.valid, false);
  const layerErrors = withPolicy.layers.flatMap((layer) => layer.errors);
  assert.ok(
    layerErrors.some((error) => /status-list: status list .* is stale/.test(error)),
    layerErrors.join("\n"),
  );
  assert.ok(
    withPolicy.checks.some((check) => check.id === "status-lists" && check.status === "fail"),
    "the passport-level reading fails too, not only the layer",
  );
});

test("a fresh list passes a strict policy, so the rule does not simply refuse everything", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: new Date(NOW.getTime() - 30 * 1000),
    validForSeconds: 24 * 60 * 60,
  });
  const issuerPassport = await assemblePassport({
    subjectDid: issuer.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  const verdict = await verifyStatusListCredential({
    credential,
    ctx: { cards: cardsFromPassports(issuerPassport) },
    now: NOW,
    maxAgeSeconds: 10 * 60,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.list?.ageSeconds, 30);
});

test("a policy that is not a positive number of seconds is a configuration error, not a pass", async () => {
  const fixture = await staleButValidList();
  for (const broken of [0, -60, Number.NaN]) {
    const verdict = await verifyStatusListCredential({
      credential: fixture.credential,
      ctx: { cards: fixture.cards },
      now: NOW,
      maxAgeSeconds: broken,
    });
    assert.equal(verdict.valid, false, `maxAgeSeconds=${String(broken)} must not pass`);
    assert.match(verdict.errors.join("\n"), /freshness policy is not a positive number of seconds/);
  }
});

test("a list that is not valid yet is refused", async () => {
  const fixture = await staleButValidList();
  const future = await issueStatusListCredential({ serial: 1,
    issuerDid: fixture.issuer.did,
    issuerKey: fixture.issuer.keys.verification,
    id: fixture.listId,
    size: 64,
    now: new Date(NOW.getTime() + 60 * 60 * 1000),
    validForSeconds: 24 * 60 * 60,
  });
  const verdict = await verifyStatusListCredential({
    credential: future,
    ctx: { cards: fixture.cards },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("\n"), /not valid until/);
});
