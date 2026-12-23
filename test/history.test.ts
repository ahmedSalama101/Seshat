// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The passport version active at a past time (SPEC §12.23, R-055).
 *
 * A series is a chain, and the chain is what is checked: each version names the hash of the one it
 * replaces, no two versions are active at once, and a hole is refused rather than read. Retrieval then
 * answers from the series the caller holds, and says which side of it an instant falls on when nothing
 * covers it - "before the first version" and "after the last" are different facts.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  verifySeries,
  versionAt,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

/** A series of passports for one identity, each superseding the last. */
async function series(count = 3): Promise<{ identity: AgentIdentity; passports: PassportEnvelope[] }> {
  const identity = generateAgentIdentity();
  const passports: PassportEnvelope[] = [];
  for (let index = 0; index < count; index += 1) {
    const at = new Date(NOW.getTime() + index * 30 * 86_400_000);
    const passport = await assemblePassport({
      subjectDid: identity.did,
      now: at,
      validForSeconds: 30 * 86_400,
      ...(index > 0 ? { previous: passports[index - 1] as PassportEnvelope, assertionKey: identity.keys.assertion } : {}),
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, at),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
        },
      ],
    });
    passports.push(passport);
  }
  return { identity, passports };
}

test("a series links each version to the one before it", async () => {
  const { passports } = await series();
  const verdict = verifySeries(passports);
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.windows.length, 3);
  assert.match(verdict.checks[0]?.detail ?? "", /each naming the hash of the one before it/);
});

test("the version active at an instant is the one whose window covers it", async () => {
  const { passports } = await series();
  const middle = passports[1]?.passport_meta.issued_at as string;
  const reading = versionAt(passports, middle);
  assert.equal(reading.window?.passport_hash, passports[1]?.passport_meta.passport_hash);
  assert.match(reading.because, /was active from/);
});

test("an instant before the first version, or after the last, says which side it falls on", async () => {
  const { passports } = await series();
  const before = versionAt(passports, new Date(Date.parse(passports[0]?.passport_meta.issued_at as string) - 86_400_000).toISOString());
  assert.equal(before.window, null);
  assert.match(before.because, /before the first version/);
  const after = versionAt(passports, new Date(Date.parse(passports[2]?.passport_meta.valid_until as string) + 86_400_000).toISOString());
  assert.equal(after.window, null);
  assert.match(after.because, /after the last version/);
});

test("a hole in the series is refused rather than read", async () => {
  const { passports } = await series();
  const holed = [passports[0] as PassportEnvelope, passports[2] as PassportEnvelope];
  const verdict = verifySeries(holed);
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /does not link to the one before it/);
  assert.match(verdict.checks[0]?.detail ?? "", /the history has a hole in it/);
});

test("two versions active at the same time are refused", async () => {
  const { identity, passports } = await series(1);
  const first = passports[0] as PassportEnvelope;
  // A second version issued before the first one stops being valid.
  const early = await assemblePassport({
    subjectDid: identity.did,
    now: new Date(Date.parse(first.passport_meta.issued_at) + 86_400_000),
    validForSeconds: 30 * 86_400,
    previous: first,
    assertionKey: identity.keys.assertion,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, new Date(Date.parse(first.passport_meta.issued_at) + 86_400_000)),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const verdict = verifySeries([first, early]);
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /overlap/);
});

test("an empty series is reported as nothing to read, not as valid", async () => {
  const verdict = verifySeries([]);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks[0]?.status, "skipped");
  const reading = versionAt([], NOW);
  assert.equal(reading.window, null);
  assert.match(reading.because, /no version with a readable issue date/);
});
