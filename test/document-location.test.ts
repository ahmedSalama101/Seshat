// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-005: the passport names the document a verifier fetches, and it can only do so after the registry
 * has spoken.
 *
 * The location is set at registration rather than at issue, because at issue there is no registry yet
 * and a URL guessed then is a promise about a server nobody asked. Carrying it costs a new version,
 * and that is the point: the link is the registry's claim, so it is written after the registry makes
 * it, in a version that links to the one before.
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
  verifyPassport,
  type C1CoreIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-23T18:00:00.000Z");

async function issued() {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
    ],
  });
  return { identity, passport, c1 };
}

test("the document the registry published is carried into a new version that links to the last one (R-005)", async () => {
  const { identity, passport, c1 } = await issued();
  const published = `https://registry.example/did/seshat/${identity.did.slice("did:seshat:".length)}`;

  const renewed = await renewPassport({
    previous: passport,
    c1: { ...c1, did_document_url: published },
    identity,
    now: NOW,
  });

  const renewedC1 = decodeLayerCredential(renewed.credentials.C1_core_identity as string).layer as C1CoreIdentity;
  assert.equal(renewedC1.did_document_url, published);
  // A new version, not an edit: the one before is named, so the change is on the record.
  assert.equal(renewed.passport_meta.previous_version_hash, passport.passport_meta.passport_hash);
  assert.notEqual(renewed.passport_meta.passport_hash, passport.passport_meta.passport_hash);

  // And it still verifies, which is the only thing that makes carrying the link worth a version.
  const verdict = await verifyPassport(renewed, { now: NOW });
  assert.equal(verdict.valid, true, verdict.errors?.join("; "));
});

test("a location that is not a fetchable URL is refused rather than carried (R-005)", async () => {
  const { identity, passport, c1 } = await issued();
  await assert.rejects(
    () => renewPassport({ previous: passport, c1: { ...c1, did_document_url: "/did/seshat/abc" }, identity, now: NOW }),
    (error: unknown) =>
      error instanceof Error &&
      /did_document_url/.test(error.message + JSON.stringify((error as { details?: string[] }).details ?? [])),
  );
});
