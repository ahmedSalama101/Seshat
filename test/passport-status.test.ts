// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A passport's own claim about its standing (SPEC §8 check 3, §9.2).
 *
 * `passport_meta.revocation_status` is written as `active` by every issuer and validated as one of
 * three values, and until now nothing read it: a passport that declared itself suspended verified
 * exactly like an active one. These tests hold the one-way rule that makes reading it safe. A passport
 * that says it is out of service is refused; one that says it is active gains nothing from saying so,
 * because the status lists are what decide that.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function passport(): Promise<PassportEnvelope> {
  const identity = generateAgentIdentity();
  return await assemblePassport({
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
}

test("a passport that declares itself active verifies, and the check says what it is worth", async () => {
  const verdict = await verifyPassport(await passport(), { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "passport-status");
  assert.equal(check?.status, "pass");
  assert.match(check?.detail ?? "", /its own claim and not a revocation check/);
});

test("a passport that declares itself revoked, or suspended, is refused", async () => {
  for (const status of ["revoked", "suspended"] as const) {
    const base = await passport();
    const declared = { ...base, passport_meta: { ...base.passport_meta, revocation_status: status } };
    const verdict = await verifyPassport(declared, { now: NOW });
    assert.equal(verdict.valid, false, `a passport declaring itself ${status} must not verify`);
    const check = verdict.checks.find((entry) => entry.id === "passport-status");
    assert.equal(check?.status, "fail");
    assert.match(check?.detail ?? "", new RegExp(`declares itself ${status}`));
  }
});
