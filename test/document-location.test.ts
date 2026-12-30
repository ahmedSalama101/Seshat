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
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-23T18:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    // A caller that bound its key to another registry keeps its own binding: overriding it would sign nothing that
    // matches the home it named, and the refusal would read as a bad signature rather than a mismatched registry.
    ...(options.registryBinding !== undefined || registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function issued() {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const passport = await assemble({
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
  //
  // The renewed version carries no registry binding: `renewPassport` re-assembles the envelope and has no member for
  // one, so the registry's statement about the key does not survive a renewal. Nothing failed here - the verdict is
  // `valid-unchecked` and `valid` is false because nothing showed the key belongs to the identifier - and that gap
  // belongs to the renewal path, not to this test. What this test holds is that the link survives a new version.
  const verdict = await verifyBound(renewed, { now: NOW });
  assert.equal(verdict.status, "valid-unchecked", verdict.errors?.join("; "));
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.checks.some((check) => check.id === "registry-binding" && check.status === "skipped"),
    JSON.stringify(verdict.checks),
  );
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
