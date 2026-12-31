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
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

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
        payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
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
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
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
  const result = await verifyPassport(doctored, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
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

test("a selective layer inside a 1.0 passport is refused, so an old reader cannot pass it", async () => {
  const passport = await selectivePassport();
  // Both members, because they are one claim: leaving the outer one at 1.1 is the separate
  // disagreement check, and this test is about the layer the version is supposed to describe.
  const doctored: PassportEnvelope = {
    ...passport,
    seshat_passport_version: SESHAT_VERSION,
    passport_meta: { ...passport.passport_meta, seshat_version: SESHAT_VERSION },
  };
  const result = await verifyPassport(doctored, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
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
          payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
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
    const layer = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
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

/**
 * The envelope member and the metadata are one claim written twice. A file that says 1.0 outside
 * and 1.1 inside is read differently by a reader that stops at the outer member and one that
 * parses the metadata, so both places have to agree and disagreement has to be refused.
 */
test("a selective passport says 1.1 in both places, and a disagreement is refused either way", async () => {
  const passport = await selectivePassport();
  assert.equal(passport.seshat_passport_version, SESHAT_VERSION_SELECTIVE, "the envelope member moves");
  assert.equal(passport.passport_meta.seshat_version, SESHAT_VERSION_SELECTIVE, "and so does the metadata");
  // A 1.1 passport carries no registry binding, so its verdict is unchecked and not valid; the version is the
  // subject here, and it is asserted above. (SECURITY: F1, F5)
  const selectiveVerdict = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(selectiveVerdict.status, "valid-unchecked");
  assert.equal(selectiveVerdict.valid, false);

  const outerOld = { ...passport, seshat_passport_version: SESHAT_VERSION };
  const outerVerdict = await verifyPassport(outerOld, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(outerVerdict.valid, false, "an envelope that says 1.0 around 1.1 metadata is refused");
  assert.equal(
    outerVerdict.checks.find((check) => check.id === "envelope-format")?.status,
    "fail",
  );

  const outerNew = {
    ...passport,
    passport_meta: { ...passport.passport_meta, seshat_version: SESHAT_VERSION },
    seshat_passport_version: SESHAT_VERSION_SELECTIVE,
  };
  const innerVerdict = await verifyPassport(outerNew, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(innerVerdict.valid, false, "and so is 1.1 around 1.0 metadata");
  assert.equal(
    innerVerdict.checks.find((check) => check.id === "envelope-format")?.status,
    "fail",
  );
});

test("a plain passport is 1.0 in both places", async () => {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  });
  assert.equal(passport.seshat_passport_version, SESHAT_VERSION);
  assert.equal(passport.passport_meta.seshat_version, SESHAT_VERSION);
  // A 1.0 passport carries no registry binding by definition - a binding is written only in 1.2 - so the verdict is
  // unchecked and not valid. What this test is about is the version, and it is asserted above. (SECURITY: F1, F5)
  const verdict = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(verdict.status, "valid-unchecked");
  assert.equal(verdict.valid, false);
});

/**
 * What can be made disclosable, exactly. SPEC §19.2 said "claims" without saying which shapes those
 * are, so an implementer could reasonably have read it as a JSON path or as per-element disclosure of
 * an array. The mechanism here is one disclosure per top-level member of `layer`: a nested path is
 * refused by name rather than silently disclosed, and an array member travels whole, so its elements
 * are not individually hideable.
 */
test("only a top-level member of a layer can be made disclosable", async () => {
  const identity = generateAgentIdentity();
  const payload = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);

  // A nested path is not a claim this mechanism can move: the member `declared_limitations` holds an
  // object, and naming a path into it is refused rather than quietly disclosing the whole object.
  await assert.rejects(
    () => issueLayerCredential({
      layer: "C2_technical_qualifications",
      payload,
      subjectDid: identity.did,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now: NOW,
      selective: ["declared_limitations.not_suitable_for"],
    }),
    /has no claim/,
  );

  // An array member is one disclosure holding the whole array.
  const issued = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
    selective: ["declared_limitations"],
  });
  const parsed = parseSdJwt(issued);
  assert.equal(parsed.disclosures.length, 1, "one member, one disclosure, whatever it holds");
  const disclosed = JSON.parse(Buffer.from(parsed.disclosures[0] as string, "base64url").toString("utf8")) as unknown[];
  assert.equal(disclosed[1], "declared_limitations");
  assert.equal(typeof disclosed[2], "object");
  const rebuilt = materializeSdLayer(issued);
  assert.deepEqual(
    (rebuilt.payload.layer as unknown as Record<string, unknown>).declared_limitations,
    (sampleC2(SAMPLE_SCRIBE, NOW, identity.did) as unknown as Record<string, unknown>).declared_limitations,
  );
});
