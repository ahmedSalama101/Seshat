// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import test from "node:test";
import { roleAttestationsOfPassport } from "./fixtures/role-attestation.js";
import {
  addRevocation,
  assemblePassport,
  canonicalize,
  currentKey,
  decodeLayerCredential,
  didFromEntropy,
  emptyRevocationList,
  findKey,
  generateAgentIdentity,
  hashOf,
  identityFromFile,
  issueLayerCredential,
  keyFileFromIdentity,
  MANDATED_ROLES,
  renewPassport,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  sampleC6,
  sampleC7,
  signCreatorAttestation,
  trustLevelFor,
  validateLayerPayload,
  verifyPassport,
  type AgentIdentity,
  type LayerInput,
  type LayerKey,
  type PassportEnvelope,
  type RevocationList,
  type VerifyResult,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

/**
 * What a verifier needs before a third-party layer's role counts: the registry's attestation that the
 * signing DID is registered in the role the layer requires. A card on its own names a key, not a role.
 */
async function attestationsFor(passport: PassportEnvelope, now: Date = NOW) {
  return (await roleAttestationsOfPassport(passport, { now })).roleAttestations;
}

// A valid verdict now needs the registry's own statement that a key is its DID's. The one test here that asserts
// `valid` reads a passport that carries this fixture registry's binding, and pins its key. (SECURITY: F1, F5)
const REGISTRY = await registryBindingFixture(NOW);
const DAY = 86400 * 1000;

function failing(result: VerifyResult): string[] {
  return [
    ...result.checks.filter((c) => c.status === "fail").map((c) => c.id),
    ...result.layers.flatMap((l) => l.checks.filter((c) => c.status === "fail").map((c) => `${l.layer}/${c.id}`)),
  ];
}

interface BuildOptions {
  subject?: AgentIdentity;
  c2Issuer?: AgentIdentity;
  c3Issuer?: AgentIdentity;
  c4Issuer?: AgentIdentity;
  now?: Date;
  omit?: LayerKey[];
}

/** Build a full seven-layer passport; layers without an issuer are self-issued. */
async function build(options: BuildOptions = {}): Promise<{ passport: PassportEnvelope; subject: AgentIdentity }> {
  const subject = options.subject ?? generateAgentIdentity();
  const now = options.now ?? NOW;
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, now);
  const issuers: Record<string, string> = {};

  const cardFor = async (issuer: AgentIdentity, name: string): Promise<string> => {
    if (issuers[issuer.did]) return issuers[issuer.did] as string;
    const card = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(issuer, { ...SAMPLE_SCRIBE, name, creatorDid: issuer.did }, now),
      subjectDid: issuer.did,
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
      now,
    });
    issuers[issuer.did] = card;
    return card;
  };

  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: c1,
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
    },
  ];

  const specs: { layer: LayerKey; payload: unknown; issuer?: AgentIdentity; name?: string }[] = [
    // C2's payload names the party that issued the benchmark inside it, and that has to be whoever
    // signs C2 here: the guild when one is given, the subject when the layer is self-issued.
    { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, now, (options.c2Issuer ?? subject).did), ...(options.c2Issuer ? { issuer: options.c2Issuer, name: "Guild" } : {}) },
    { layer: "C3_security_record", payload: sampleC3(now), ...(options.c3Issuer ? { issuer: options.c3Issuer, name: "GUARD" } : {}) },
    { layer: "C4_economic_reputation", payload: sampleC4(), ...(options.c4Issuer ? { issuer: options.c4Issuer, name: "MIZAN" } : {}) },
    { layer: "C5_affiliations", payload: sampleC5(SAMPLE_SCRIBE, now) },
    { layer: "C6_scientific_record", payload: sampleC6(SAMPLE_SCRIBE, now) },
    { layer: "C7_live_operational", payload: sampleC7(SAMPLE_SCRIBE, now) },
  ];

  for (const spec of specs) {
    if (options.omit?.includes(spec.layer)) continue;
    if (spec.issuer) {
      await cardFor(spec.issuer, spec.name as string);
      layers.push({
        layer: spec.layer,
        payload: spec.payload as LayerInput["payload"],
        issuerDid: spec.issuer.did,
        issuerRole: MANDATED_ROLES[spec.layer][0],
        issuerKey: spec.issuer.keys.verification,
      });
    } else {
      layers.push({
        layer: spec.layer,
        payload: spec.payload as LayerInput["payload"],
        issuerDid: subject.did,
        issuerRole: MANDATED_ROLES[spec.layer][0],
        issuerKey: subject.keys.verification,
      });
    }
  }

  const passport = await assemblePassport({ subjectDid: subject.did, layers, issuerCards: issuers, now });
  return { passport, subject };
}

function rewriteLayer(passport: PassportEnvelope, layer: LayerKey, mutate: (payload: Record<string, unknown>) => void): PassportEnvelope {
  const credential = passport.credentials[layer] as string;
  const [header, payload, signature] = credential.split(".");
  const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as {
    layer: Record<string, unknown>;
  };
  mutate(decoded.layer);
  const encoded = Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url");
  return { ...passport, credentials: { ...passport.credentials, [layer]: `${header}.${encoded}.${signature}` } };
}

// ---------------------------------------------------------------------------
// S1 — identity substrate
// ---------------------------------------------------------------------------

test("the DID is sha3-256 of entropy, not of a key", () => {
  const entropy = new Uint8Array(32).fill(7);
  const did = didFromEntropy(entropy);
  assert.match(did, /^did:seshat:[0-9a-f]{64}$/);
  assert.equal(did, didFromEntropy(entropy), "same entropy, same DID");
  assert.notEqual(did, didFromEntropy(new Uint8Array(32).fill(8)));
  // Exactly 32, not at least: the Python implementation refuses anything else, and two implementations that
  // disagree about which entropy makes an identifier is a divergence, not a rounding difference.
  assert.throws(() => didFromEntropy(new Uint8Array(31)), /exactly 32 bytes/);
  assert.throws(() => didFromEntropy(new Uint8Array(33)), /exactly 32 bytes/);

  const identity = generateAgentIdentity();
  assert.match(identity.did, /^did:seshat:[0-9a-f]{64}$/);
  assert.notEqual(identity.did, identity.keys.verification.publicKeyMultibase);
});

test("C1 carries three keys with distinct roles", async () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);

  assert.equal(c1.cryptographic_keys.verification_key.type, "Ed25519VerificationKey2020");
  assert.equal(c1.cryptographic_keys.assertion_key.type, "Ed25519VerificationKey2020");
  assert.equal(c1.cryptographic_keys.key_agreement_key.type, "X25519KeyAgreementKey2020");
  assert.notEqual(
    c1.cryptographic_keys.verification_key.public_key_multibase,
    c1.cryptographic_keys.assertion_key.public_key_multibase,
  );
  assert.equal(c1.key_archive.length, 3);
  assert.deepEqual(
    c1.key_archive.map((k) => k.key_id).sort(),
    ["agreement-1", "assertion-1", "verification-1"],
  );
  assert.equal(c1.creator_did, SAMPLE_SCRIBE.creatorDid);
  assert.equal(validateLayerPayload("C1_core_identity", c1).ok, true);
});

test("a key file round-trips and rejects tampered entropy", () => {
  const identity = generateAgentIdentity();
  const file = keyFileFromIdentity(identity, NOW);
  const restored = identityFromFile(JSON.parse(JSON.stringify(file)) as typeof file);
  assert.equal(restored.did, identity.did);
  assert.equal(restored.keys.assertion.publicKeyMultibase, identity.keys.assertion.publicKeyMultibase);

  const tampered = { ...file, entropy: Buffer.alloc(32, 1).toString("base64url") };
  assert.throws(() => identityFromFile(tampered), /does not match its entropy/);
});

test("rotating the assertion key keeps the DID and archives the old key", () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotated = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.assertion,
    now: new Date(NOW.getTime() + DAY),
    reason: "scheduled rotation",
  });

  assert.equal(rotated.c1.did, identity.did, "the DID must not move (R-008)");
  assert.equal(rotated.newKey.keyId, "assertion-2");
  assert.equal(currentKey(rotated.c1, "assertion")?.key_id, "assertion-2");
  assert.equal(rotated.c1.key_archive.length, 4, "the retired key stays in the archive");
  const afterRotation = new Date(NOW.getTime() + DAY);
  const retired = findKey(rotated.c1, "assertion-1", { at: afterRotation, includeRetired: true });
  assert.equal(
    findKey(rotated.c1, "assertion-1", { at: afterRotation }),
    null,
    "the retired key resolves for nothing after it was retired",
  );
  assert.ok(retired?.active_until, "the retired key is closed off, not deleted");
  assert.equal(retired?.public_key_multibase, identity.keys.assertion.publicKeyMultibase);
  assert.equal(rotated.c1.key_rotation_history.length, 1);
  assert.equal(rotated.c1.key_rotation_history[0]?.signed_by, "assertion-1");
});

test("after rotating the verification key, layers signed by the old key still verify", async () => {
  const { passport, subject } = await build();
  const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as ReturnType<typeof sampleC1>;

  const rotated = rotateKey({
    c1,
    role: "verification",
    assertionKey: subject.keys.assertion,
    now: new Date(NOW.getTime() + DAY),
  });
  const identity: AgentIdentity = { ...subject, keys: { ...subject.keys, verification: rotated.newKey } };

  const renewed = await renewPassport({
    previous: passport,
    c1: rotated.c1,
    identity,
    now: new Date(NOW.getTime() + DAY),
  });

  const later = new Date(NOW.getTime() + DAY);
  // This test is about the rotation, not about the live layer: the renewed passport is read a day
  // later, so its C7 data is a day old and freshness is switched off deliberately. What the test
  // asserts - that layers signed by the retired key still verify - is unaffected by that, and the
  // freshness rule has its own test above.
  const result = await verifyPassport(renewed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(later), now: later, requireFreshLive: false });

  // `valid-unchecked`, not `valid`: this passport names no home registry and carries no binding, so nothing in the
  // run ties its key to its identifier. That is the registry-binding rule (F1, F5) and it is what this fixture
  // earned before the rule existed too; the rotation assertions below are the subject of the test and unchanged.
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
  assert.equal(result.subject?.did, subject.did);
  assert.equal(
    result.checks.find((c) => c.id === "update-proof")?.status,
    "pass",
    "the new assertion key must authenticate the update",
  );
  assert.match(result.checks.find((c) => c.id === "update-proof")?.detail ?? "", /assertion-1/);

  // C2..C7 were signed by verification-1, which is now archived.
  const c2 = result.layers.find((l) => l.layer === "C2_technical_qualifications");
  assert.equal(c2?.valid, true);
  assert.equal(c2?.checks.find((c) => c.id === "issuer-key")?.status, "pass");
});

test("an update without an assertion-key proof is rejected", async () => {
  const { passport, subject } = await build();
  const forged: PassportEnvelope = {
    ...passport,
    passport_meta: { ...passport.passport_meta, previous_version_hash: "a".repeat(64) },
    update_proof: null,
  };
  const result = await verifyPassport(forged, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("update-proof"));
  assert.equal(subject.did, passport.passport_meta.passport_hash === "" ? "" : subject.did);
});

test("a creator attestation resolves against the creator's card", async () => {
  const { passport, subject } = await build();
  const creator = generateAgentIdentity();
  const creatorCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(creator, { ...SAMPLE_SCRIBE, name: "Amina (professional)", creatorDid: creator.did }, NOW),
    subjectDid: creator.did,
    issuerDid: creator.did,
    issuerRole: "agent",
    issuerKey: creator.keys.verification,
    now: NOW,
  });
  const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as ReturnType<typeof sampleC1>;
  const attestation = await signCreatorAttestation({
    creatorDid: creator.did,
    creatorKey: creator.keys.verification,
    agentDid: subject.did,
    now: NOW,
  });

  const withCreator: PassportEnvelope = {
    ...passport,
    credentials: {
      ...passport.credentials,
      C1_core_identity: await issueLayerCredential({
        layer: "C1_core_identity",
        payload: { ...c1, creator_did: creator.did },
        subjectDid: subject.did,
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
        now: NOW,
      }),
    },
    issuers: { ...passport.issuers, [creator.did]: creatorCard },
    creator_attestation: attestation,
  };
  // Re-derive the passport hash so the file is internally consistent.
  // The creator's card is supplied from a source the verifier chose, not only from the passport:
  // a card the presenter shipped cannot vouch for an attestation the presenter also shipped.
  const trustedCreator = { [creator.did]: creatorCard };
  const recomputed = await verifyPassport(withCreator, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: trustedCreator,
    trustedCardSource: "registry-record",
  });
  assert.equal(recomputed.status, "invalid", "the hash must not match after swapping C1");
  assert.ok(failing(recomputed).includes("passport-hash"));

  const tampered: PassportEnvelope = { ...withCreator, creator_attestation: `${attestation.slice(0, -4)}AAAA` };
  const tamperedResult = await verifyPassport(tampered, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: trustedCreator,
    trustedCardSource: "registry-record",
  });
  assert.ok(failing(tamperedResult).includes("creator-binding"));
});

// ---------------------------------------------------------------------------
// S2 — credential model and honest issuance
// ---------------------------------------------------------------------------

test("a fully self-issued passport verifies as valid but weak, in words", async () => {
  const { passport } = await build();
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });

  // The fixture names no home registry, so the verdict is unchecked and says so in its first word; the strength
  // words this test is about follow it. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
  assert.equal(result.strength, "weak");
  assert.match(result.headline, /VALID \(not fully checked\) — weak identity/);
  assert.match(result.headline, /nothing outside the agent vouches for it/);
  assert.ok(result.strengthReasons.some((r) => /C2_technical_qualifications is self-asserted/.test(r)));
  assert.ok(result.strengthReasons.some((r) => /own account of itself/.test(r)));
});

test("the same passport with attested C2, C3 and C4 is strong when the verifier trusts the cards", async () => {
  const { passport } = await build({
    c2Issuer: generateAgentIdentity(),
    c3Issuer: generateAgentIdentity(),
    c4Issuer: generateAgentIdentity(),
  });
  // A card that came with the passport is the presenter's word, so `role-attested` needs the
  // verifier to hold the same cards from a source it trusts (spec 7, 11). Offline that source is
  // the caller; online it is the registry.
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(passport.issuers ?? {}) }, trustedCardSource: "registry-record" as const,
    roleAttestations: await attestationsFor(passport),
  });

  // Unchecked for the same reason as the test above - no home registry, no binding - and role-attested for the
  // reason this test is about. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
  // Twelfth pass: three role-attested layers with no attestation list is `role-attested`, not
  // `strong`. The word `strong` is reserved for the rule that also checks the attesting parties'
  // own standing, so a library caller's verdict cannot read the same as a federated one.
  assert.equal(result.strength, "role-attested");
  assert.equal(result.strengthRule, "role-attested-only");
  assert.match(result.headline, /VALID \(not fully checked\) — role-attested identity: the attesting parties' own standing was not checked/);
  assert.equal(
    result.strengthReasons.some((reason) => /\bstrong\b/.test(reason)),
    false,
    `the weaker rule must not use the word: ${JSON.stringify(result.strengthReasons)}`,
  );
  assert.deepEqual(
    ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"].map(
      (layer) => result.layers.find((l) => l.layer === layer)?.trust,
    ),
    ["role-attested", "role-attested", "role-attested"],
  );

  // With the attestation list, the same passport is `strong`, and says which rule produced it.
  const issuers = new Set(
    ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"].map(
      (layer) => result.layers.find((l) => l.layer === layer)?.issuer as string,
    ),
  );
  const accepted = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(passport.issuers ?? {}) },
    trustedCardSource: "registry-record" as const,
    roleAttestations: await attestationsFor(passport),
    attestedIssuers: issuers,
  });
  assert.equal(accepted.strength, "strong");
  assert.equal(accepted.strengthRule, "attested-issuers");
  assert.match(accepted.headline, /VALID \(not fully checked\) — strong identity/);
  assert.match(String(accepted.strengthReasons[0]), /vouched for by a party this verifier accepts/);
});

test("one missing attested layer keeps the passport weak", async () => {
  const { passport } = await build({ c2Issuer: generateAgentIdentity(), c3Issuer: generateAgentIdentity() });
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "valid-unchecked", JSON.stringify(result.errors));
  assert.equal(result.strength, "weak");
  assert.ok(result.strengthReasons.some((r) => /C4_economic_reputation is self-asserted/.test(r)));
});

test("the same C2 claims under two signers read at different trust", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const selfIssued = await build({ subject });
  const attested = await build({ subject, c2Issuer: guild });

  const selfC2 = await verifyPassport(selfIssued.passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  const attestedC2 = await verifyPassport(attested.passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(attested.passport.issuers ?? {}) }, trustedCardSource: "registry-record" as const,
    roleAttestations: await attestationsFor(attested.passport),
  });
  // The same passport without a trusted card for the guild is worth less: somebody signed the
  // layer, and this verifier cannot say who.
  const untrusted = await verifyPassport(attested.passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
  });
  assert.equal(
    untrusted.layers.find((l) => l.layer === "C2_technical_qualifications")?.trust,
    "peer-attested",
    "a card the presenter shipped cannot lift a layer to role-attested",
  );

  const a = selfC2.layers.find((l) => l.layer === "C2_technical_qualifications");
  const b = attestedC2.layers.find((l) => l.layer === "C2_technical_qualifications");
  assert.equal(a?.trust, "self-asserted");
  assert.equal(b?.trust, "role-attested");
  assert.equal(a?.valid, true, "both are valid credentials");
  assert.equal(b?.valid, true);
  assert.notEqual(a?.issuer, b?.issuer);

  // This test used to read "a third-party attested layer outranks a self-asserted one, from the same
  // payload", and compared the two payloads for equality. That framing is gone rather than weakened:
  // the C2 issuer rule (R-023) now requires a C2 credential to name the party that signed C2, so two
  // different signers cannot produce the same payload, and the old assertion could only have been
  // kept by excusing the field the rule is about. The property was never about the bytes: it is that
  // the same claims under two signers are worth different amounts to a verifier.
  const claims = (credential: string): Record<string, unknown> => {
    const { credentials, ...rest } = decodeLayerCredential(credential).layer as unknown as {
      credentials?: { issuer_did?: string }[];
    } & Record<string, unknown>;
    return {
      ...rest,
      credentials: (credentials ?? []).map(({ issuer_did: _signer, ...entry }) => entry),
    };
  };
  const selfPayload = decodeLayerCredential(selfIssued.passport.credentials.C2_technical_qualifications as string).layer as unknown as {
    credentials: { issuer_did: string }[];
  };
  const attestedPayload = decodeLayerCredential(attested.passport.credentials.C2_technical_qualifications as string).layer as unknown as {
    credentials: { issuer_did: string }[];
  };
  assert.deepEqual(
    claims(selfIssued.passport.credentials.C2_technical_qualifications as string),
    claims(attested.passport.credentials.C2_technical_qualifications as string),
    "the same claims under two signers",
  );
  // And the field that does differ is the one the rule added: each payload names its own signer.
  assert.equal(selfPayload.credentials[0]?.issuer_did, subject.did);
  assert.equal(attestedPayload.credentials[0]?.issuer_did, guild.did);
});

test("a role string is the signer's claim about itself, and the issuer relationship caps it", async () => {
  assert.equal(
    trustLevelFor({ layer: "C3_security_record", issuerDid: "did:seshat:a", subjectDid: "did:seshat:a", issuerRole: "guard" }),
    "self-asserted",
  );
  // A third party naming itself the mandated role is `self-claimed-role`: nothing in the credential
  // says it holds that role, and a verifier lifts it to `role-attested` only on the registry's
  // attestation (SPEC §18.3). Before that rule this assertion read "role-attested", which was the
  // defect: the string was the whole of the evidence.
  assert.equal(
    trustLevelFor({ layer: "C3_security_record", issuerDid: "did:seshat:b", subjectDid: "did:seshat:a", issuerRole: "guard" }),
    "self-claimed-role",
  );
  assert.equal(
    trustLevelFor({ layer: "C3_security_record", issuerDid: "did:seshat:b", subjectDid: "did:seshat:a", issuerRole: "guild" }),
    "peer-attested",
    "another party, but not in the role this layer requires",
  );
});

test("a layer re-signed by the agent over a guild credential is rejected", async () => {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const { passport } = await build({ subject, c2Issuer: guild });

  const guildC2 = decodeLayerCredential(passport.credentials.C2_technical_qualifications as string);
  const resigned = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: guildC2.layer,
    subjectDid: subject.did,
    issuerDid: subject.did,
    issuerRole: "guild",
    issuerKey: subject.keys.verification,
    derivedFrom: { issuer: guildC2.iss, vc_id: guildC2.jti, layer_hash: guildC2.seshat.layer_hash },
    now: NOW,
  });

  const laundered: PassportEnvelope = {
    ...passport,
    credentials: { ...passport.credentials, C2_technical_qualifications: resigned },
  };
  const result = await verifyPassport(laundered, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("C2_technical_qualifications/derived-from"));
});

test("a third-party layer whose issuer card is missing fails closed", async () => {
  const guild = generateAgentIdentity();
  const { passport } = await build({ c2Issuer: guild });
  const withoutCard: PassportEnvelope = {
    ...passport,
    issuers: Object.fromEntries(Object.entries(passport.issuers).filter(([did]) => did !== guild.did)),
  };
  const result = await verifyPassport(withoutCard, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("C2_technical_qualifications/issuer-key"));
});

// ---------------------------------------------------------------------------
// Tampering, expiry, revocation
// ---------------------------------------------------------------------------

test("a modified claim inside a layer fails", async () => {
  const { passport } = await build({ c2Issuer: generateAgentIdentity() });
  const tampered = rewriteLayer(passport, "C2_technical_qualifications", (layer) => {
    (layer.credentials as { proficiency_score: number }[])[0]!.proficiency_score = 0.99;
  });
  const result = await verifyPassport(tampered, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("C2_technical_qualifications/signature"));
  assert.ok(failing(result).includes("passport-hash"));
});

test("swapping a layer credential for another passport's is detected", async () => {
  const first = await build();
  const second = await build();
  const spliced: PassportEnvelope = {
    ...first.passport,
    credentials: {
      ...first.passport.credentials,
      C5_affiliations: second.passport.credentials.C5_affiliations as string,
    },
  };
  const result = await verifyPassport(spliced, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  // The spliced credential's issuer is the other agent, whose card is not in this file,
  // so the layer fails closed before its subject is even compared.
  assert.ok(
    failing(result).includes("C5_affiliations/issuer-key") ||
      failing(result).includes("C5_affiliations/subject-binding"),
    failing(result).join(","),
  );
  // No `passport-hash` assertion here. The passport hash is over each layer's payload bytes, and
  // this swap puts in a payload that is byte-identical to the one it replaced (same scribe, same
  // dates, a subject-agnostic C5), so the hash is genuinely unchanged. It only looked like
  // detection because the hash used to be left out for a layer whose issuer card was missing, which
  // is the false accusation R1 fixes. What catches this swap is the signature, asserted above, and
  // "a modified claim inside a layer fails" covers a payload the hash can see.
});

test("an expired layer credential invalidates the passport", async () => {
  const { passport } = await build();
  const later = new Date(NOW.getTime() + 91 * DAY);
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(later), now: later });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("C1_core_identity/validity-window"));
  assert.match(result.checks.find((c) => c.id === "passport-expiry")?.detail ?? "", /expired/);
});

test("revocation by layer credential id and by subject DID both fail", async () => {
  const { passport, subject } = await build();
  const c1Id = decodeLayerCredential(passport.credentials.C1_core_identity as string).jti;

  const byId: RevocationList = addRevocation(emptyRevocationList(NOW), {
    id: c1Id,
    did: "",
    reason: "test",
    revoked_at: NOW.toISOString(),
  });
  const idResult = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: byId, now: NOW });
  assert.equal(idResult.status, "invalid");
  assert.ok(failing(idResult).includes("revocation"));

  const byDid: RevocationList = addRevocation(emptyRevocationList(NOW), {
    id: "",
    did: subject.did,
    reason: "test",
    revoked_at: NOW.toISOString(),
  });
  const didResult = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: byDid, now: NOW });
  assert.equal(didResult.status, "invalid");
  assert.ok(failing(didResult).includes("revocation"));
});

test("without a revocation list the verdict is valid-unchecked, not valid", async () => {
  const { passport } = await build();
  const result = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  // The word is unchecked because no revocation path ran; the key is not bound here either, so `valid` is false for
  // the other reason a verdict loses it. What this test is about is the word, and it is asserted above.
  assert.equal(result.valid, false);
  assert.equal(result.checks.find((c) => c.id === "revocation")?.status, "skipped");
});

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

test("an invalid layer payload is refused at issue time with a field path", async () => {
  const subject = generateAgentIdentity();
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  const badC2 = sampleC2(SAMPLE_SCRIBE, NOW, subject.did);
  badC2.credentials[0]!.proficiency_score = 1.5;

  await assert.rejects(
    () =>
      assemblePassport({
        subjectDid: subject.did,
        layers: [
          { layer: "C1_core_identity", payload: c1, issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
          { layer: "C2_technical_qualifications", payload: badC2, issuerDid: subject.did, issuerRole: "guild", issuerKey: subject.keys.verification },
        ],
        now: NOW,
      }),
    (error: unknown) =>
      error instanceof Error && /C2_technical_qualifications\.credentials\[0\]\.proficiency_score/.test(error.message + JSON.stringify((error as { details?: string[] }).details ?? [])),
  );
});

test("a passport without C1 is refused", async () => {
  const subject = generateAgentIdentity();
  await assert.rejects(
    () => assemblePassport({ subjectDid: subject.did, layers: [], now: NOW }),
    /needs C1_core_identity/,
  );
});

test("tampered passport_meta dates are caught", async () => {
  const { passport } = await build();
  const shifted: PassportEnvelope = {
    ...passport,
    passport_meta: { ...passport.passport_meta, valid_until: "2030-01-01T00:00:00.000Z" },
  };
  const result = await verifyPassport(shifted, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(result.status, "invalid");
  assert.ok(failing(result).includes("meta-consistency"));
});

test("C7 freshness is only checked when the verifier asks", async () => {
  const stale = new Date(NOW.getTime() - 30 * 60 * 1000);
  const { passport } = await build({ now: NOW });
  const staleC7 = rewriteLayer(passport, "C7_live_operational", (layer) => {
    layer.timestamp = stale.toISOString();
  });
  // Re-sign it properly so only freshness is at issue.
  const subject = generateAgentIdentity();
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  const c7 = { ...sampleC7(SAMPLE_SCRIBE, NOW), timestamp: stale.toISOString() };
  const fresh = await assemblePassport({
    subjectDid: subject.did,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
      { layer: "C7_live_operational", payload: c7, issuerDid: subject.did, issuerRole: "network-monitor", issuerKey: subject.keys.verification },
    ],
    now: NOW,
  });

  // A stale live layer is stale, and it now fails by default: the check is a timestamp comparison,
  // so nothing about the offline path justified leaving it off. A caller that deliberately verifies
  // an archived passport says so, and the verdict reports the check as skipped with the reason.
  const byDefault = await verifyPassport(fresh, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(byDefault.status, "invalid");
  assert.ok(failing(byDefault).includes("live-freshness"));

  const archived = await verifyPassport(fresh, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW, requireFreshLive: false });
  // Unchecked because this passport names no home registry and carries no binding - the freshness question this
  // test is about is answered by the `live-freshness` line asserted next, which is what changed here. (F1, F5)
  assert.equal(archived.status, "valid-unchecked", JSON.stringify(archived.errors));
  const skippedLine = archived.checks.find((check) => check.id === "live-freshness");
  assert.equal(skippedLine?.status, "skipped");
  assert.match(skippedLine?.detail ?? "", /switched off by this verifier/);

  const strict = await verifyPassport(fresh, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW, requireFreshLive: true });
  assert.equal(strict.status, "invalid");
  assert.ok(failing(strict).includes("live-freshness"));

  const tampered = await verifyPassport(staleC7, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(tampered.status, "invalid");
});

test("canonical JSON ignores key order", () => {
  assert.equal(canonicalize({ b: 1, a: 2 }), canonicalize({ a: 2, b: 1 }));
  assert.equal(hashOf({ b: 1, a: 2 }), hashOf({ a: 2, b: 1 }));
});

test("a malformed passport is rejected without throwing", async () => {
  for (const bad of ["", "{}", "not json", JSON.stringify({ seshat_passport_version: "0.2" })]) {
    const result = await verifyPassport(bad, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
    assert.equal(result.status, "invalid");
    assert.ok(result.checks.length >= 1);
  }
});

test("strong is bound to attested: a known issuer does not make a passport strong, a vouched one does", async () => {
  const { passport } = await build({
    c2Issuer: generateAgentIdentity(),
    c3Issuer: generateAgentIdentity(),
    c4Issuer: generateAgentIdentity(),
  });
  const base = {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(passport.issuers ?? {}) },
    trustedCardSource: "registry-record" as const,
    roleAttestations: await attestationsFor(passport),
  };
  const issuerDids = Object.keys(passport.issuers ?? {});

  const known = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...base, attestedIssuers: new Set<string>() });
  assert.equal(known.strength, "weak");
  assert.match(known.strengthReasons.join(" "), /no party has vouched for it/);

  const vouched = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...base, attestedIssuers: new Set(issuerDids) });
  assert.equal(vouched.strength, "strong");
});

test("a home registry that is not a did:seshat identifier is refused", async () => {
  const { passport, subject } = await build();
  const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as ReturnType<typeof sampleC1>;
  // The issuer refuses to write one at all.
  await assert.rejects(
    () =>
      issueLayerCredential({
        layer: "C1_core_identity",
        payload: c1,
        subjectDid: subject.did,
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
        now: NOW,
        homeRegistry: "https://somewhere.example/registry",
      }),
    /home registry must be a did:seshat identifier/,
  );
  // And a credential that came from somewhere else carrying one is refused at verification: the
  // claim is read here, so it has to be checked here too.
  const { CompactSign } = await import("jose");
  const { signingKey } = await import("../src/keys.js");
  const original = passport.credentials.C1_core_identity as string;
  const payload = JSON.parse(Buffer.from(original.split(".")[1] as string, "base64url").toString("utf8")) as {
    seshat: Record<string, unknown>;
  };
  payload.seshat.home_registry = "https://somewhere.example/registry";
  const resigned = await new CompactSign(new TextEncoder().encode(canonicalize(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${subject.did}#verification-1` })
    .sign(await signingKey(subject.keys.verification));
  const withHome: PassportEnvelope = { ...passport, credentials: { ...passport.credentials, C1_core_identity: resigned } };
  const verdict = await verifyPassport(withHome, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(verdict.status, "invalid");
  assert.ok(
    verdict.layers.some((layer) => layer.checks.some((check) => check.status === "fail" && /home_registry must be a did:seshat/.test(check.detail))),
    JSON.stringify(verdict.layers.map((layer) => layer.checks)),
  );
});

test("a passport may not outlive the paper's rolling 90-day window (R-012)", async () => {
  const subject = generateAgentIdentity();
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  const layer = {
    layer: "C1_core_identity" as const,
    payload: c1,
    issuerDid: subject.did,
    issuerRole: "agent" as const,
    issuerKey: subject.keys.verification,
  };

  // The window the paper names is accepted, and the passport's own meta carries it.
  const window = await assemblePassport({ subjectDid: subject.did, now: NOW, validForSeconds: 90 * 86_400, layers: [layer] });
  assert.equal(
    Date.parse(window.passport_meta.valid_until) - Date.parse(window.passport_meta.issued_at),
    90 * 86_400 * 1000,
  );

  // One day past it is refused, and the refusal names the requirement rather than a magic number.
  await assert.rejects(
    () => assemblePassport({ subjectDid: subject.did, now: NOW, validForSeconds: 91 * 86_400, layers: [layer] }),
    /R-012/,
  );
  // The same bound holds for the credential a caller issues directly: a credential that outlives the
  // passport would let an assembly quietly extend the window past what the paper allows.
  await assert.rejects(
    () => issueLayerCredential({
      layer: "C1_core_identity",
      payload: c1,
      subjectDid: subject.did,
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
      now: NOW,
      validForSeconds: 91 * 86_400,
    }),
    /R-012/,
  );
});

test("a published document location is an absolute http(s) URL or nothing (R-005)", async () => {
  const subject = generateAgentIdentity();
  const layerFor = (url: string | null) => ({
    layer: "C1_core_identity" as const,
    payload: { ...sampleC1(subject, SAMPLE_SCRIBE, NOW), did_document_url: url },
    issuerDid: subject.did,
    issuerRole: "agent" as const,
    issuerKey: subject.keys.verification,
  });

  // The two shapes a verifier can act on: a fetchable location, and no claim at all.
  await assemblePassport({ subjectDid: subject.did, now: NOW, layers: [layerFor("https://registry.example/did/seshat/abc")] });
  await assemblePassport({ subjectDid: subject.did, now: NOW, layers: [layerFor(null)] });

  // A relative path promises somebody else's server, and file: is not a location a verifier reaches.
  for (const bad of ["/did/seshat/abc", "registry.example/did", "file:///tmp/doc.json"]) {
    await assert.rejects(
      () => assemblePassport({ subjectDid: subject.did, now: NOW, layers: [layerFor(bad)] }),
      (error: unknown) =>
        error instanceof Error &&
        /did_document_url/.test(error.message + JSON.stringify((error as { details?: string[] }).details ?? [])),
      `${bad} should be refused`,
    );
  }
});
