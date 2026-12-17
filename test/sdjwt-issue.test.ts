// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Selective layers at issuance, and a passport that carries them whole.
 *
 * The point of these tests is the fail-closed rule and the reconstruction: a passport must carry
 * every disclosure of a layer it presents, a claim the holder kept back must not verify as an absent
 * claim, and a layer whose disclosures are put back must hash to the layer the issuer signed.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  issueLayerCredential,
  materializeSdLayer,
  SESHAT_VERSION,
  SESHAT_VERSION_SELECTIVE,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  parseSdJwt,
  serializeSdJwt,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function selectivePassport(): Promise<PassportEnvelope> {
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
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
        selective: ["declared_capabilities", "base_model_disclosure"],
        required: ["declared_capabilities"],
      },
    ],
  });
}

test("a passport with a selective layer is written as v0.4, and the layer carries its disclosures", async () => {
  const passport = await selectivePassport();
  assert.equal(passport.passport_meta.seshat_version, SESHAT_VERSION_SELECTIVE);
  const credential = passport.credentials.C2_technical_qualifications as string;
  assert.ok(credential.includes("~"), "the credential is an SD-JWT");
  const parsed = parseSdJwt(credential);
  assert.equal(parsed.disclosures.length, 2, "one disclosure per disclosable claim");
});

test("the disclosures put back reconstruct the layer the issuer hashed", async () => {
  const passport = await selectivePassport();
  const credential = passport.credentials.C2_technical_qualifications as string;
  const materialized = materializeSdLayer(credential);
  assert.deepEqual(materialized.problems, []);
  assert.deepEqual(materialized.hidden, [], "a passport carries every disclosure");
  assert.equal(materialized.selective, true);
  const payload = materialized.payload.layer as unknown as Record<string, unknown>;
  assert.ok(payload.declared_capabilities, "the disclosed claim is back");
  assert.ok(payload.base_model_disclosure);
  assert.ok(payload.credentials, "the claims that were never selective are untouched");
  assert.equal(materialized.payload.seshat.sd_version, "1");
  assert.deepEqual(materialized.payload.seshat.required, ["declared_capabilities"]);
});

test("a passport with a selective layer verifies, and says the disclosures resolved", async () => {
  const passport = await selectivePassport();
  const result = await verifyPassport(passport, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  const layer = result.layers.find((entry) => entry.layer === "C2_technical_qualifications");
  assert.ok(layer, "the layer is in the verdict");
  const sd = layer.checks.find((check) => check.id === "sd-digests");
  assert.ok(sd, "the layer carries an sd-digests check");
  assert.equal(sd.status, "pass", sd.detail);
  const hash = layer.checks.find((check) => check.id === "layer-hash");
  assert.equal(hash?.status, "pass", "the reconstructed layer hashes to what the issuer signed");
});

test("a disclosure the holder kept back is a failure, not an absent claim", async () => {
  const passport = await selectivePassport();
  const credential = passport.credentials.C2_technical_qualifications as string;
  const parsed = parseSdJwt(credential);
  const trimmed = serializeSdJwt({ issuerJwt: parsed.issuerJwt, disclosures: parsed.disclosures.slice(0, 1) });
  const doctored: PassportEnvelope = {
    ...passport,
    credentials: { ...passport.credentials, C2_technical_qualifications: trimmed },
  };
  const result = await verifyPassport(doctored, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  assert.equal(result.valid, false);
  const layer = result.layers.find((entry) => entry.layer === "C2_technical_qualifications");
  const sd = layer?.checks.find((check) => check.id === "sd-digests");
  assert.equal(sd?.status, "fail");
  assert.match(sd?.detail ?? "", /1 claim\(s\) were kept back/);
  assert.ok(
    result.errors.some((error) => /layer credential\(s\) failed: C2_technical_qualifications/.test(error)),
    result.errors.join("; "),
  );
});

test("a selective layer inside a v0.3 passport is refused, so an old reader cannot pass it", async () => {
  const passport = await selectivePassport();
  const doctored: PassportEnvelope = {
    ...passport,
    passport_meta: { ...passport.passport_meta, seshat_version: SESHAT_VERSION },
  };
  const result = await verifyPassport(doctored, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  assert.equal(result.valid, false);
  assert.ok(
    result.errors.some((error) => /carries 1 selective layer\(s\)/.test(error)),
    result.errors.join("; "),
  );
});

test("making a claim disclosable that the layer does not carry is refused at issuance", async () => {
  const identity = generateAgentIdentity();
  await assert.rejects(
    assemblePassport({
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
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW),
          issuerDid: identity.did,
          issuerRole: "guild",
          issuerKey: identity.keys.verification,
          selective: ["not_a_claim"],
        },
      ],
    }),
    /has no claim "not_a_claim"/,
  );
});

for (const outcome of ["success", "failure"] as const) {
  test(`selective issuance leaves the caller's input unchanged after ${outcome}`, async () => {
    const identity = generateAgentIdentity();
    const layer = sampleC2(SAMPLE_SCRIBE, NOW);
    const initial = structuredClone(layer);
    const options = { subjectDid: identity.did, issuerDid: identity.did, issuerRole: "guild" as const,
      layer: "C2_technical_qualifications" as const, payload: layer, issuerKey: identity.keys.verification, now: NOW };
    if (outcome === "failure") {
      await assert.rejects(issueLayerCredential({ ...options, selective: ["declared_capabilities", "does_not_exist"] }), /does_not_exist/);
      assert.deepEqual(layer, initial);
      return;
    }
    for (let index = 0; index < 2; index += 1) {
      const issued = await issueLayerCredential({ ...options, selective: ["declared_capabilities", "base_model_disclosure"] });
      assert.deepEqual(materializeSdLayer(issued).payload.layer, initial);
      assert.deepEqual(layer, initial);
    }
  });
}
