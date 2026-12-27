// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-097 wired into the verification path: at what level a verdict was reached, and why.
 *
 * The rules under test are the ones that make "never stopped" mean something: refusal is the default
 * when the revocation evidence cannot carry the answer, degradation is allowed only while the pinned
 * evidence is inside its bound, a caller that says nothing about its services gets the verdict it
 * always got, and a degraded run is never stronger than the same passport verified whole.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { assemblePassport, generateAgentIdentity, sampleC1, SAMPLE_SCRIBE, verifyPassport } from "../src/index.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const BOUND = 900;

async function passport(): Promise<string> {
  const identity = generateAgentIdentity();
  const assembled = await assemblePassport({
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
  return JSON.stringify(assembled);
}

const BASE = { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW } as const;

/** Status order, weakest first, so "never stronger than" is a comparison rather than a word. */
const STATUS_RANK: Record<string, number> = { invalid: 0, "valid-unchecked": 1, valid: 2 };

test("a caller that says nothing about its services gets the verdict it always got", async () => {
  const envelope = await passport();
  const quiet = await verifyPassport(envelope, { ...BASE });
  assert.equal(quiet.degradation, undefined);
  assert.equal(quiet.checks.some((check) => check.id === "degradation"), false);
});

test("a reachable registry runs the full set, and the verdict matches the quiet path", async () => {
  const envelope = await passport();
  const quiet = await verifyPassport(envelope, { ...BASE });
  const full = await verifyPassport(envelope, {
    ...BASE,
    serviceState: { registryReachable: true, revocationAsOf: null, maxRevocationAgeSeconds: BOUND },
  });
  assert.equal(full.degradation?.mode, "full");
  assert.equal(full.degradation?.usable, true);
  assert.equal(full.status, quiet.status);
  assert.equal(full.valid, quiet.valid);
  assert.match(full.degradation?.headline ?? "", /^FULL/);
});

test("fresh pinned evidence degrades the verdict instead of refusing it, and says what was skipped", async () => {
  const envelope = await passport();
  const degraded = await verifyPassport(envelope, {
    ...BASE,
    serviceState: {
      registryReachable: false,
      revocationAsOf: new Date(NOW.getTime() - 60_000).toISOString(),
      maxRevocationAgeSeconds: BOUND,
    },
  });
  assert.equal(degraded.degradation?.mode, "degraded");
  assert.equal(degraded.degradation?.usable, true);
  assert.equal(degraded.degradation?.revocationAgeSeconds, 60);
  assert.ok((degraded.degradation?.skipped ?? []).some((entry) => entry.check === "revocation-freshness"), "the reduced check is named");
  assert.match(degraded.headline, /degraded/);
  // The passport itself is fine; what is reduced is the revocation claim, and the status says so.
  assert.equal(degraded.status, "valid-unchecked");
  assert.equal(degraded.revocation_consulted, false);
});

test("no evidence at all refuses the verdict, and the refusal is the headline", async () => {
  const envelope = await passport();
  const refused = await verifyPassport(envelope, {
    ...BASE,
    serviceState: { registryReachable: false, revocationAsOf: null, maxRevocationAgeSeconds: BOUND },
  });
  assert.equal(refused.degradation?.mode, "refused");
  assert.equal(refused.degradation?.usable, false);
  assert.equal(refused.valid, false);
  assert.equal(refused.status, "invalid");
  assert.match(refused.headline, /^INVALID — refused/);
  assert.ok(refused.errors.some((error) => error.includes("degradation")), refused.errors.join("; "));
});

test("evidence older than the bound is refused, and the age is reported", async () => {
  const envelope = await passport();
  const stale = await verifyPassport(envelope, {
    ...BASE,
    serviceState: {
      registryReachable: false,
      revocationAsOf: new Date(NOW.getTime() - (BOUND + 60) * 1000).toISOString(),
      maxRevocationAgeSeconds: BOUND,
    },
  });
  assert.equal(stale.degradation?.mode, "refused");
  assert.equal(stale.degradation?.revocationAgeSeconds, BOUND + 60);
  assert.equal(stale.status, "invalid");
});

test("a degraded run is never stronger than the same passport verified whole", async () => {
  const envelope = await passport();
  const full = await verifyPassport(envelope, {
    ...BASE,
    serviceState: { registryReachable: true, revocationAsOf: null, maxRevocationAgeSeconds: BOUND },
  });
  const degraded = await verifyPassport(envelope, {
    ...BASE,
    serviceState: {
      registryReachable: false,
      revocationAsOf: new Date(NOW.getTime() - 60_000).toISOString(),
      maxRevocationAgeSeconds: BOUND,
    },
  });
  const refused = await verifyPassport(envelope, {
    ...BASE,
    serviceState: { registryReachable: false, revocationAsOf: null, maxRevocationAgeSeconds: BOUND },
  });
  assert.ok(
    STATUS_RANK[degraded.status]! <= STATUS_RANK[full.status]!,
    `degraded ${degraded.status} is stronger than full ${full.status}`,
  );
  assert.ok(STATUS_RANK[refused.status]! <= STATUS_RANK[degraded.status]!);
  assert.equal(degraded.strength, full.strength, "the identity strength is a different fact from the revocation claim");
});
