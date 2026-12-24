// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Phase 4 of the migration protocol: the state the agent leaves behind (SPEC §12.47, R-032).
 *
 * The property that matters is that a voluntary suspension cannot be mistaken for a sanction, and that the
 * choice belongs to the agent.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  chooseSourceState,
  generateAgentIdentity,
  SOURCE_STATES,
  verifySourceStatus,
  type SourceState,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function agent(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

test("the paper offers two states, and both are recorded with their meaning", async () => {
  assert.deepEqual([...SOURCE_STATES], ["suspended_voluntarily", "inactive"]);
  const who = agent();
  for (const state of SOURCE_STATES) {
    const record = await chooseSourceState({
      sourcePlatform: "https://a.example",
      destinationPlatform: "https://b.example",
      state,
      signer: who,
      now: NOW,
    });
    const verdict = await verifySourceStatus(record, { publicKeyJwk: publicOf(who.privateKeyJwk), now: NOW, subject: who.did });
    assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
    assert.equal(verdict.claims?.may_act_in_source, false, "in neither state does the agent act in the source");
    assert.equal(verdict.claims?.history_retained, true, "in both states the history stays");
    assert.equal(verdict.claims?.reason, "migration");
  }
});

test("a third state, or the sanction word, is refused at issue", async () => {
  const who = agent();
  await assert.rejects(
    () => chooseSourceState({ sourcePlatform: "a", destinationPlatform: "b", state: "deleted" as SourceState, signer: who, now: NOW }),
    /the source state is one of suspended_voluntarily, inactive/,
  );
  await assert.rejects(
    () => chooseSourceState({ sourcePlatform: "a", destinationPlatform: "b", state: "suspended" as SourceState, signer: who, now: NOW }),
    /a voluntary suspension is not the sanction state/,
  );
});

test("a record that claims the sanction state is refused even with a good signature", async () => {
  const who = agent();
  const record = await chooseSourceState({
    sourcePlatform: "https://a.example",
    destinationPlatform: "https://b.example",
    state: "inactive",
    signer: who,
    now: NOW,
  });
  const claims = JSON.parse(Buffer.from(record.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  claims.state = "suspended";
  const { CompactSign } = await import("jose");
  const { canonicalize } = await import("../src/index.js");
  const forged = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-source-status+jws", kid: who.keyId })
    .sign(who.privateKeyJwk);

  const verdict = await verifySourceStatus(forged, { publicKeyJwk: publicOf(who.privateKeyJwk), now: NOW, subject: who.did });
  assert.equal(verdict.valid, false);
  const state = verdict.checks.find((entry: { id: string }) => entry.id === "state");
  assert.equal(state?.status, "fail");
  assert.match(state?.detail ?? "", /a voluntary suspension is suspended_voluntarily/);
});

test("the choice belongs to the agent, not to a platform", async () => {
  const who = agent();
  const platform = agent();
  const record = await chooseSourceState({
    sourcePlatform: "https://a.example",
    destinationPlatform: "https://b.example",
    state: "inactive",
    signer: platform,
    now: NOW,
  });
  const verdict = await verifySourceStatus(record, { publicKeyJwk: publicOf(platform.privateKeyJwk), now: NOW, subject: who.did });
  assert.equal(verdict.valid, false);
  const chooser = verdict.checks.find((entry: { id: string }) => entry.id === "chooser");
  assert.equal(chooser?.status, "fail");
  assert.match(chooser?.detail ?? "", /the choice belongs to the agent/);
});

test("a migration from a platform to itself is refused", async () => {
  const who = agent();
  await assert.rejects(
    () => chooseSourceState({ sourcePlatform: "https://a.example", destinationPlatform: "https://a.example", state: "inactive", signer: who, now: NOW }),
    /the source and destination are the same here/,
  );
});
