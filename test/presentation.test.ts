// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Presentations: showing some of a passport.
 *
 * A presentation is one SD-JWT+KB per layer. These tests hold what a verifier can and cannot learn
 * from one: the claims the holder opened, the claims it kept back, the key binding that makes the
 * presentation the holder's, and the passport-level facts a presentation simply cannot carry.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  evaluateAcceptancePolicy,
  generateAgentIdentity,
  parseSdJwt,
  presentPassport,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  serializeSdJwt,
  verifyPassport,
  verifyPresentation,
  inspectPresentation,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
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
  // Only a passport homed at the fixture registry gets its binding: a test that names another home is about that
  // home, and a binding from a different registry would be refused rather than skipped.
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string" && options.homeRegistry === undefined
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Parameters<typeof verifyPassport>[0], options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const VERIFIER = "did:seshat:verifier";
const NONCE = "verifier-challenge-for-tests";

async function selectivePassport(homeRegistry?: string): Promise<{ identity: AgentIdentity; passport: PassportEnvelope }> {
  const identity = generateAgentIdentity();
  const passport = await assemble({
    subjectDid: identity.did,
    now: NOW,
    ...(homeRegistry !== undefined ? { homeRegistry } : {}),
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

// The presentation carries the passport's registry binding, so the verifier is given the key it is checked with:
// a relying party that trusts one registry holds exactly this. (SECURITY: F1, F5)
const OPTIONS = {
  now: NOW,
  allowUncheckedStatusList: true,
  allowUncheckedRevocation: true,
  registryBindingKeys: BINDING_KEYS,
} as const;

test("a presentation shows the claims the holder opened and keeps the rest back", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });

  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, true, result.errors.join("; "));
  const kb = result.presentationChecks.find((check) => check.id === "kb-jwt:C2_technical_qualifications");
  assert.equal(kb?.status, "pass", kb?.detail);
  const required = result.presentationChecks.find((check) => check.id === "sd-required:C2_technical_qualifications");
  assert.equal(required?.status, "pass", required?.detail);
});

test("a presentation cannot reproduce the passport hash, and says so rather than guessing", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  const hash = result.checks.find((check) => check.id === "passport-hash");
  assert.equal(hash?.status, "skipped");
  assert.match(hash?.detail ?? "", /cannot be reproduced/);
});

test("a required claim kept back fails the presentation", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: [] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, false);
  const required = result.presentationChecks.find((check) => check.id === "sd-required:C2_technical_qualifications");
  assert.equal(required?.status, "fail");
  assert.match(required?.detail ?? "", /declared_capabilities/);
});

test("a presentation made for another verifier does not verify for this one", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: "did:seshat:someone-else", nonce: NONCE,
    now: NOW,
  });
  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, false);
  const kb = result.presentationChecks.find((check) => check.id === "kb-jwt:C2_technical_qualifications");
  assert.equal(kb?.status, "fail");
  assert.match(kb?.detail ?? "", /rather than this verifier/);
});

test("a disclosure added after the binding was made breaks it", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const presented = document.layers.C2_technical_qualifications as string;
  const parsed = parseSdJwt(presented);
  const original = parseSdJwt(passport.credentials.C2_technical_qualifications as string);
  const extra = original.disclosures.find((disclosure) => !parsed.disclosures.includes(disclosure));
  assert.ok(extra, "the credential has a disclosure the presentation did not include");
  const tampered = {
    ...document,
    layers: {
      ...document.layers,
      C2_technical_qualifications: serializeSdJwt({
        issuerJwt: parsed.issuerJwt,
        disclosures: [...parsed.disclosures, extra],
        keyBindingJwt: parsed.keyBindingJwt,
      }),
    },
  };
  const result = await verifyPresentation(tampered, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, false);
  const kb = result.presentationChecks.find((check) => check.id === "kb-jwt:C2_technical_qualifications");
  assert.equal(kb?.status, "fail");
  assert.match(kb?.detail ?? "", /sd_hash does not match/);
});

test("a presentation without C1 is refused: it would be credentials about nobody in particular", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const withoutC1 = { ...document, layers: { C2_technical_qualifications: document.layers.C2_technical_qualifications } };
  await assert.rejects(verifyPresentation(withoutC1 as typeof document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE }), /must carry C1/);
});

test("a failed mandatory presentation check produces invalid status even when revocation is unchecked", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: [] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, false);
  assert.equal(result.status, "invalid");
  assert.equal(evaluateAcceptancePolicy(result, {}, { now: NOW }).decision, "reject");
});

test("the outer audience must match the verifier even when all layer bindings do", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({
    passport,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE,
    now: NOW,
  });
  const result = await verifyPresentation({ ...document, aud: "did:seshat:someone-else" }, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.presentationChecks.find((check) => check.id === "kb-jwt:C1_core_identity")?.status, "pass");
  assert.equal(result.valid, false);
  assert.equal(result.status, "invalid");
  assert.equal(result.presentationChecks.find((check) => check.id === "audience")?.status, "fail");
});

test("the policy engine rejects a false validity flag even if the status string is optimistic", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({ passport, holderKey: identity.keys.verification, aud: VERIFIER, nonce: NONCE, now: NOW,
    disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] } });
  const result = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  assert.equal(result.valid, true);
  // The rule reads the status, not the boolean: an `invalid` verdict is refused whatever the flag beside it says, and
  // an unchecked one is a question the policy has to ask for by name. Reading `valid` made every policy refuse a 1.0
  // passport it never asked about. (SECURITY: F1, F5)
  const refused = evaluateAcceptancePolicy({ ...result, valid: true, status: "invalid" }, {}, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "verdict");
  const unchecked = evaluateAcceptancePolicy({ ...result, valid: false, status: "valid-unchecked" }, {}, { now: NOW });
  assert.equal(unchecked.decision, "accept", JSON.stringify(unchecked.violations));
});

test("a presentation preserves its subject's signed home registry", async () => {
  const home = generateAgentIdentity().did;
  const { identity, passport } = await selectivePassport(home);
  const presentation = await presentPassport({ passport, holderKey: identity.keys.verification,
    aud: VERIFIER, nonce: NONCE, now: NOW, disclose: { C1_core_identity: [], C2_technical_qualifications: ["declared_capabilities"] } });
  const result = await verifyPresentation(presentation, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, aud: VERIFIER, nonce: NONCE });
  // The home registry survives the disclosure - that is what this test is about - and the binding is not checked
  // because this presentation carries none. Skipped, not failed: a presentation without a binding says so rather
  // than pretending the key was tied to the identifier. (SECURITY: F1, F5)
  const binding = result.checks.find((check) => check.id === "registry-binding");
  assert.equal(binding?.status, "skipped");
  assert.match(binding?.detail ?? "", /no binding|neither the passport nor|holds no key for it/);
  assert.equal(result.homeRegistry, home);
  // The home registry survives the disclosure, which is what this test is about. The presentation is not valid:
  // nothing tied this key to the identifier, and a presentation is the same passport with fewer claims - so it is
  // refused, and the check that was skipped names itself. (SECURITY: F1, F5)
  assert.equal(result.valid, false);
  // Unchecked, not invalid: nothing was found wrong, and nothing showed whose key it is. The presentation keeps the
  // passport's word and the boolean says it is not a valid verdict. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", result.errors.join("; "));
});

test("a presentation has no challenge only after explicit opt-in, which is visible in its report", async () => {
  const { identity, passport } = await selectivePassport();
  const draft = { passport, holderKey: identity.keys.verification, aud: VERIFIER, now: NOW,
    disclose: { C1_core_identity: [] } };
  await assert.rejects(presentPassport(draft), /verifier-supplied nonce/);
  const document = await presentPassport({ ...draft, allowNoChallenge: true });
  const strict = await verifyPresentation(document, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, aud: VERIFIER });
  assert.equal(strict.status, "invalid");
  const explicit = await verifyPresentation(document, {
    allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    now: NOW,
    aud: VERIFIER,
    allowNoChallenge: true,
    registryBindingKeys: BINDING_KEYS,
  });
  assert.equal(explicit.valid, true);
  const notice = explicit.presentationChecks.find((check) => check.id === "verifier-nonce");
  assert.equal(notice?.status, "skipped");
  assert.match(notice.detail, /no-challenge mode/);
});

test("normal verification refuses a presentation without a caller-supplied audience", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({ passport, holderKey: identity.keys.verification, aud: VERIFIER,
    nonce: NONCE, now: NOW, disclose: { C1_core_identity: [] } });
  for (const options of [{ ...OPTIONS, nonce: NONCE }, { ...OPTIONS, nonce: NONCE, aud: " " }]) {
    // An untyped JavaScript caller can omit the audience despite the library's TypeScript contract.
    await assert.rejects(Reflect.apply(verifyPresentation, undefined, [document, options]), /caller-supplied audience/);
  }
});


test("explicit presentation inspection marks audience unchecked and returns no verification verdict", async () => {
  const { identity, passport } = await selectivePassport();
  const document = await presentPassport({ passport, holderKey: identity.keys.verification, aud: VERIFIER,
    nonce: NONCE, now: NOW, disclose: { C1_core_identity: [] } });
  const inspected = await inspectPresentation(document, { ...OPTIONS, nonce: NONCE });
  assert.equal(inspected.audience, "unchecked");
  assert.equal(inspected.otherChecksPassed, true);
  assert.equal(inspected.presentationChecks.find((check) => check.id === "audience")?.status, "skipped");
  assert.equal("valid" in inspected, false);
  const changed = await inspectPresentation({ ...document, aud: "other-recipient" }, { ...OPTIONS, nonce: NONCE });
  assert.equal(changed.otherChecksPassed, false, "the signed audience must still match the declared audience");
});
