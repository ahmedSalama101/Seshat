// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A renewal keeps the status entry, because dropping it is silent and fatal.
 *
 * The status entry is where a verifier checks whether this DID was revoked. `registry register --out` renews the
 * passport to carry the document the registry published, and the renewal used to write a C1 without the entry the
 * previous one carried: the registry then refused the version it had just handed back ("the passport declares no
 * status entry") and `registry verify` called it "not the passport registered for this DID". Found by walking the
 * outsider path; this is the test that keeps it from coming back.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  decodeLayerCredential,
  generateAgentIdentity,
  renewPassport,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const LATER = new Date(NOW.getTime() + 3600 * 1000);
const LIST = "https://registry.example/statuslist";

function statusOf(passport: { credentials: Record<string, unknown> }): unknown {
  const decoded = decodeLayerCredential(passport.credentials.C1_core_identity as string) as { credentialStatus?: unknown };
  return decoded.credentialStatus ?? null;
}

async function firstWithStatus(index: number) {
  const identity = generateAgentIdentity();
  const first = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(LIST, index),
      },
    ],
  });
  return { identity, first };
}

test("a renewal carries the status entry the previous version declared", async () => {
  const { identity, first } = await firstWithStatus(3);
  const second = await renewPassport({
    previous: first,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Scribe 2.0" }, LATER),
    identity,
    now: LATER,
  });
  assert.deepEqual(statusOf(second), statusEntry(LIST, 3));
});

test("a renewal that names a new entry uses that one, and one that names null drops it on purpose", async () => {
  const { identity, first } = await firstWithStatus(3);
  const moved = await renewPassport({
    previous: first,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Scribe 2.0" }, LATER),
    identity,
    now: LATER,
    credentialStatus: statusEntry(LIST, 9),
  });
  assert.deepEqual(statusOf(moved), statusEntry(LIST, 9));
  const dropped = await renewPassport({
    previous: moved,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Scribe 3.0" }, LATER),
    identity,
    now: LATER,
    credentialStatus: null,
  });
  assert.equal(statusOf(dropped), null);
});
