// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The interoperability path (SPEC §12.17, R-068 and R-069).
 *
 * A Seshat presentation inside an OpenID4VP exchange, and a Seshat verifier reading one. The tests
 * hold the envelope's rules: the submission answers this definition and no other, every descriptor is
 * answered once and nothing extra arrives, the credential is verified by the passport code rather than
 * a shortcut, the claims the definition asked for are actually disclosed, and the holder binding names
 * this verifier and this challenge.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  SD_JWT_VC_FORMAT,
  assemblePassport,
  buildPresentationDefinition,
  buildPresentationSubmission,
  evaluatePresentation,
  generateAgentIdentity,
  presentPassport,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
const VERIFIER = "did:seshat:verifier";
const NONCE = "challenge-for-the-openid4vc-tests";
const OPTIONS = {
  now: NOW,
  allowUncheckedStatusList: true,
  allowUncheckedRevocation: true,
  allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
} as const;

async function selectivePassport(): Promise<{ identity: AgentIdentity; passport: PassportEnvelope }> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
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
  return { identity, passport };
}

async function exchange(claims: string[] = ["declared_capabilities"]) {
  const { identity, passport } = await selectivePassport();
  const definition = buildPresentationDefinition({
    id: "definition-1",
    layer: "C2_technical_qualifications",
    claims,
    purpose: "check the agent's declared capabilities",
  });
  const submission = buildPresentationSubmission({ id: "submission-1", definition });
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER,
    nonce: NONCE,
    now: NOW,
  });
  return { definition, submission, vpToken: { [submission.descriptor_map[0]!.id]: document } };
}

test("a presentation inside an OpenID4VP exchange verifies, and the checks say what was checked", async () => {
  const { definition, submission, vpToken } = await exchange();
  const verdict = await evaluatePresentation({ vpToken, submission, definition, aud: VERIFIER, nonce: NONCE, verify: OPTIONS });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  const ids = verdict.checks.map((check) => check.id);
  for (const id of ["pe-definition", "pe-descriptor-map", "pe-format", "presentation", "pe-claims"]) {
    assert.ok(ids.includes(id), id);
  }
  assert.ok(verdict.presentation, "the presentation verdict is carried, not summarized");
  assert.equal(verdict.presentation?.valid, true);
});

test("the definition asks in the format the ecosystem names, and says which algorithms", async () => {
  const definition = buildPresentationDefinition({ id: "d", layer: "C2_technical_qualifications", claims: ["declared_capabilities"] });
  const descriptor = definition.input_descriptors[0]!;
  assert.equal(descriptor.constraints.limit_disclosure, "required");
  assert.equal(descriptor.constraints.format?.[SD_JWT_VC_FORMAT]?.["kb-jwt_alg_values"]?.[0], "EdDSA");
  assert.deepEqual(descriptor.constraints.fields[0]?.path, ["$.declared_capabilities", "$.layer.declared_capabilities"]);
});

test("a submission for another definition says nothing about this one", async () => {
  const { definition, submission, vpToken } = await exchange();
  const other = { ...submission, definition_id: "definition-from-somebody-else" };
  const verdict = await evaluatePresentation({ vpToken, submission: other, definition, aud: VERIFIER, nonce: NONCE, verify: OPTIONS });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /pe-definition/);
});

test("a descriptor the submission does not answer is a refusal, not a partial pass", async () => {
  const { definition, submission, vpToken } = await exchange();
  const empty = { ...submission, descriptor_map: [] };
  const verdict = await evaluatePresentation({ vpToken, submission: empty, definition, aud: VERIFIER, nonce: NONCE, verify: OPTIONS });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /pe-descriptor-map/);
});

test("an entry the definition did not ask for is refused, so a wallet cannot widen the disclosure", async () => {
  const { definition, submission, vpToken } = await exchange();
  const widened = { ...submission, descriptor_map: [...submission.descriptor_map, { id: "extra", format: SD_JWT_VC_FORMAT, path: "$" }] };
  const verdict = await evaluatePresentation({ vpToken, submission: widened, definition, aud: VERIFIER, nonce: NONCE, verify: OPTIONS });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors[0] ?? "", /did not ask for/);
});

test("a requested claim that was kept back is not satisfied by the credential", async () => {
  const { definition, submission, vpToken } = await exchange(["base_model_disclosure"]);
  const verdict = await evaluatePresentation({ vpToken, submission, definition, aud: VERIFIER, nonce: NONCE, verify: OPTIONS });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /keeps back base_model_disclosure/);
});

test("a presentation made for another verifier or another challenge is refused", async () => {
  const { definition, submission, vpToken } = await exchange();
  const wrongAudience = await evaluatePresentation({ vpToken, submission, definition, aud: "did:seshat:somebody-else", nonce: NONCE, verify: OPTIONS });
  assert.equal(wrongAudience.valid, false);
  const wrongNonce = await evaluatePresentation({ vpToken, submission, definition, aud: VERIFIER, nonce: "another-challenge", verify: OPTIONS });
  assert.equal(wrongNonce.valid, false);
  assert.match(wrongNonce.errors.join(" "), /presentation/);
});
