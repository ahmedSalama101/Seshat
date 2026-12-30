// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The owner link, and the human behind the agent (SPEC §12.10).
 *
 * A verified-identity credential says a licensed provider checked that a real person stands behind a
 * DID. It lives in that person's own passport and carries the proof of the check, never the documents.
 * These tests hold the walk - agent names owner, owner's passport carries the credential, credential
 * signed by a provider the verifier configured - and the rule that an agent without a verified owner
 * still verifies while the verdict says what it could not check.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  ASSURANCE_LEVELS,
  VERIFIED_IDENTITY_TYP,
  assemblePassport,
  generateAgentIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  validateVerifiedIdentityClaim,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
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
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

/** A passport for one identity, carrying whatever extra C1 members the case needs. */
async function passportFor(identity: AgentIdentity, extra: Record<string, unknown> = {}): Promise<PassportEnvelope> {
  return await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: { ...sampleC1(identity, SAMPLE_SCRIBE, NOW), ...extra } as never,
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

/** The provider's C1 credential, which is the card a verifier holds when it configures a provider. */
async function providerCard(provider: AgentIdentity): Promise<string> {
  const passport = await passportFor(provider);
  const card = passport.credentials.C1_core_identity;
  assert.equal(typeof card, "string");
  return card as string;
}

interface Claim {
  iss?: string;
  sub?: string;
  assurance_level?: string;
  verified_at?: string;
  regime?: string;
  [key: string]: unknown;
}

/** Sign a verified-identity credential the way a provider does, with the key its kid names. */
async function credential(
  provider: AgentIdentity,
  claim: Claim,
  overrides: { typ?: string; alg?: string; key?: AgentIdentity } = {},
): Promise<string> {
  const signer = overrides.key ?? provider;
  const full: Claim = {
    iss: provider.did,
    assurance_level: "documentary-and-liveness",
    verified_at: "2026-12-01T10:00:00.000Z",
    ...claim,
  };
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(full)))
    .setProtectedHeader({
      alg: overrides.alg ?? "EdDSA",
      typ: overrides.typ ?? VERIFIED_IDENTITY_TYP,
      kid: `${provider.did}#${signer.keys.verification.keyId}`,
    })
    .sign(signer.keys.verification.privateKeyJwk);
}

interface World {
  agent: PassportEnvelope;
  owner: PassportEnvelope;
  ownerDid: string;
  provider: AgentIdentity;
  providers: Record<string, string>;
}

/** The happy chain: a provider, a human it verified, and an agent that human owns. */
async function world(options: { ownerMember?: "owner_did" | "creator_did"; claim?: Claim } = {}): Promise<World> {
  const provider = generateAgentIdentity();
  const human = generateAgentIdentity();
  const agentIdentity = generateAgentIdentity();
  const jws = await credential(provider, { sub: human.did, ...options.claim });
  const owner = await passportFor(human, { verified_identity: { jws } });
  const agent = await passportFor(
    agentIdentity,
    options.ownerMember === "creator_did"
      ? { creator_did: human.did }
      : { owner_did: human.did },
  );
  return { agent, owner, ownerDid: human.did, provider, providers: { [provider.did]: await providerCard(provider) } };
}

test("a credential from a configured provider verifies the human behind the agent", async () => {
  const w = await world();
  const verdict = await verifyBound(w.agent, { now: NOW, ownerPassport: w.owner, identityProviders: w.providers });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  const check = verdict.checks.find((entry) => entry.id === "owner-identity");
  assert.equal(check?.status, "pass");
  assert.match(check?.detail ?? "", /verified human at assurance documentary-and-liveness/);
  assert.equal(verdict.owner?.did, w.ownerDid);
  assert.equal(verdict.owner?.source, "owner_did");
  assert.equal(verdict.owner?.verified, true);
  assert.equal(verdict.owner?.provider, w.provider.did);
  assert.ok(verdict.strengthReasons.some((line) => /is a verified human/.test(line)));
});

test("with no owner_did the creator is read as the owner, and the verdict says which it used", async () => {
  const w = await world({ ownerMember: "creator_did" });
  const verdict = await verifyBound(w.agent, { now: NOW, ownerPassport: w.owner, identityProviders: w.providers });
  assert.equal(verdict.owner?.did, w.ownerDid);
  assert.equal(verdict.owner?.source, "creator_did");
  const link = verdict.checks.find((entry) => entry.id === "owner-link");
  assert.match(link?.detail ?? "", /no owner_did was stated, so the creator is read as the owner/);
});

test("an owner nobody supplied still verifies, and the verdict says the link was not walked", async () => {
  const w = await world();
  const verdict = await verifyBound(w.agent, { now: NOW });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "owner-identity");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /no passport for/);
  assert.equal(verdict.owner?.verified, false);
  assert.equal(verdict.owner?.did, w.ownerDid);
  assert.ok(verdict.strengthReasons.some((line) => /named and not verified/.test(line)));
});

test("an owner with no credential verifies, at the lower strength", async () => {
  const w = await world();
  const human = generateAgentIdentity();
  const ownerWithout = await passportFor(human);
  const owned = await passportFor(generateAgentIdentity(), { owner_did: human.did });
  const verdict = await verifyBound(owned, { now: NOW, ownerPassport: ownerWithout, identityProviders: w.providers });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "owner-identity");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /carries no verified-identity credential/);
  assert.equal(verdict.owner?.verified, false);
});

test("a credential from a provider the verifier did not configure establishes nothing", async () => {
  const w = await world();
  const verdict = await verifyBound(w.agent, { now: NOW, ownerPassport: w.owner });
  assert.equal(verdict.valid, false);
  const check = verdict.checks.find((entry) => entry.id === "owner-identity");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /holds no card for it/);
});

test("a credential about somebody else is not evidence about this owner", async () => {
  const w = await world();
  const stranger = generateAgentIdentity();
  const jws = await credential(w.provider, { sub: stranger.did });
  const human = generateAgentIdentity();
  const owner = await passportFor(human, { verified_identity: { jws } });
  const agent = await passportFor(generateAgentIdentity(), { owner_did: human.did });
  const verdict = await verifyBound(agent, { now: NOW, ownerPassport: owner, identityProviders: w.providers });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((entry) => entry.id === "owner-identity")?.detail ?? "", /is about .* and the owner is/);
});

test("a forged signature or a wrong typ is refused", async () => {
  const w = await world();
  const human = generateAgentIdentity();
  const cases: Array<[string, string]> = [
    ["forged signature", await credential(w.provider, { sub: human.did }, { key: generateAgentIdentity() })],
    ["wrong typ", await credential(w.provider, { sub: human.did }, { typ: "JWT" })],
  ];
  for (const [name, jws] of cases) {
    const owner = await passportFor(human, { verified_identity: { jws } });
    const agent = await passportFor(generateAgentIdentity(), { owner_did: human.did });
    const verdict = await verifyBound(agent, { now: NOW, ownerPassport: owner, identityProviders: w.providers });
    assert.equal(verdict.valid, false, `${name} must not verify`);
    assert.equal(verdict.checks.find((entry) => entry.id === "owner-identity")?.status, "fail", name);
  }
});

test("a claim carrying anything about the person is refused, because the file would become the record", () => {
  const base = {
    iss: generateAgentIdentity().did,
    sub: generateAgentIdentity().did,
    assurance_level: "enhanced",
    verified_at: "2026-12-01T10:00:00Z",
  };
  assert.deepEqual(validateVerifiedIdentityClaim(base), []);
  for (const member of ["name", "document_number", "date_of_birth", "photo"]) {
    const issues = validateVerifiedIdentityClaim({ ...base, [member]: "x" });
    assert.equal(issues.length, 1, member);
    assert.match(issues[0] as string, /not a member of a verified-identity claim/);
  }
  assert.equal(validateVerifiedIdentityClaim({ ...base, assurance_level: "selfie" }).length, 1);
  assert.equal(validateVerifiedIdentityClaim({ ...base, verified_at: "2026-12-01" }).length, 1);
  assert.equal(ASSURANCE_LEVELS.length, 3);
});

test("owner_did must be a bare DID, not a DID URL", async () => {
  const identity = generateAgentIdentity();
  // Issuance refuses it, so a passport cannot be minted with an unreadable owner link in the first place.
  await assert.rejects(
    () => passportFor(identity, { owner_did: `${identity.did}#key-1` }),
    (error: Error) => /owner_did/.test(JSON.stringify(error)),
  );
  const good = await passportFor(identity, { owner_did: generateAgentIdentity().did });
  const verdict = await verifyBound(good, { now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
});
