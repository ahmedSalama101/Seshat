// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The complete signed fixtures: whole passports, a rotated DID document, three card-provenance
 * passports that differ only in where the card came from, and a status list with a negative.
 *
 * Everything here is deterministic: the identities come from fixed seeds rather than a random
 * generator, so regenerating the vectors produces the same bytes and the runner can recompute a
 * signature instead of trusting the file.
 */

import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const ED_PKCS8 = "302e020100300506032b657004220420";
const X_PKCS8 = "302e020100300506032b656e04220420";

/** A deterministic identity: fixed entropy, one key per role derived from a fixed seed. */
export function fixedIdentity(impl, label) {
  const entropy = createHash("sha256").update(`seshat conformance identity ${label}`).digest();
  const keys = {};
  for (const role of ["verification", "assertion", "agreement"]) {
    const seed = createHash("sha256").update(`seshat conformance key ${label} ${role}`).digest();
    const privateKey = createPrivateKey({
      key: Buffer.concat([Buffer.from(role === "agreement" ? X_PKCS8 : ED_PKCS8, "hex"), seed]),
      format: "der",
      type: "pkcs8",
    });
    const publicKey = createPublicKey(privateKey);
    const raw = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
    keys[role] = {
      key_id: `${role}-1`,
      public_key_multibase: impl.publicKeyToMultibase(new Uint8Array(raw), role),
      publicKeyJwk: publicKey.export({ format: "jwk" }),
      privateKeyJwk: privateKey.export({ format: "jwk" }),
    };
  }
  return impl.identityFromFile({
    seshat_key_version: 2,
    did: impl.didFromEntropy(new Uint8Array(entropy)),
    entropy: entropy.toString("base64url"),
    keys,
    created_at: "2026-01-01T00:00:00.000Z",
  });
}

/**
 * A UUID-shaped credential id derived from what the credential says, and a salt derived the same way,
 * so regenerating the vectors produces the same bytes. `issueLayerCredential` otherwise mints a fresh
 * UUID and a fresh salt per credential, which made "regenerate and diff" useless as a check.
 */
export function stableCredentialId(...parts) {
  const hex = createHash("sha256").update(parts.join("\u0000")).digest("hex");
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

/** The salt for one disclosure, derived from the claim and the layer it belongs to. */
export function stableSalt(layer, claim) {
  return createHash("sha256").update(`seshat conformance salt ${layer} ${claim}`).digest().subarray(0, 16).toString("base64url");
}

/** An identity's own card: the C1 credential it signs about itself. */
export async function cardOf(impl, identity, now) {
  return await impl.issueLayerCredential({
    layer: "C1_core_identity",
    payload: impl.sampleC1(identity, impl.SAMPLE_SCRIBE, now),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now,
    credentialId: stableCredentialId("card", identity.did, now.toISOString()),
  });
}

const ROLES = [
  // C2 names the party that issues the benchmark inside it, and that has to be the party that signs
  // C2 (R-023), so the sample takes the issuer's DID rather than the profile's fixed guild.
  ["C2_technical_qualifications", "guild", (impl, now, issuer) => impl.sampleC2(impl.SAMPLE_SCRIBE, now, issuer.did)],
  ["C3_security_record", "guard", (impl, now) => impl.sampleC3(now)],
  ["C4_economic_reputation", "registry", (impl) => impl.sampleC4()],
  ["C5_affiliations", "authorised-entity", (impl, now) => impl.sampleC5(impl.SAMPLE_SCRIBE, now)],
  ["C6_scientific_record", "science-guild", (impl, now) => impl.sampleC6(impl.SAMPLE_SCRIBE, now)],
  ["C7_live_operational", "network-monitor", (impl, now) => impl.sampleC7(impl.SAMPLE_SCRIBE, now)],
];

/** A seven-layer passport. `issuerCards` decides whether the third-party cards travel with it. */
export async function fullPassport(impl, { now, issuerCards = true, selective = null }) {
  const subject = fixedIdentity(impl, "subject");
  const layers = [{
    layer: "C1_core_identity",
    payload: impl.sampleC1(subject, impl.SAMPLE_SCRIBE, now),
    issuerDid: subject.did,
    issuerRole: "agent",
    issuerKey: subject.keys.verification,
    credentialId: stableCredentialId("layer", "C1_core_identity", subject.did, now.toISOString()),
  }];
  const cards = {};
  for (const [layer, role, sample] of ROLES) {
    const issuer = fixedIdentity(impl, `issuer-${role}`);
    cards[issuer.did] = await cardOf(impl, issuer, now);
    layers.push({
      layer,
      payload: sample(impl, now, issuer),
      issuerDid: issuer.did,
      issuerRole: role,
      issuerKey: issuer.keys.verification,
      credentialId: stableCredentialId("layer", layer, issuer.did, now.toISOString()),
      ...(selective && selective.layer === layer
        ? {
            selective: selective.claims,
            salts: Object.fromEntries(selective.claims.map((claim) => [claim, stableSalt(layer, claim)])),
          }
        : {}),
    });
  }
  const passport = await impl.assemblePassport({
    subjectDid: subject.did,
    now,
    layers,
    ...(issuerCards ? { issuerCards: cards } : {}),
  });
  return { passport, subject, cards };
}

export async function writeFixtures(impl, dir, nowIso = "2026-03-10T00:00:00.000Z") {
  const now = new Date(nowIso);
  const files = [];
  const write = (name, value) => {
    writeFileSync(join(dir, name), `${JSON.stringify(value, null, 2)}\n`);
    files.push(name);
  };
  const layerTrust = (verdict) =>
    Object.fromEntries(verdict.layers.map((layer) => [layer.layer, { trust: layer.trust, valid: layer.valid }]));

  // 1. A complete 1.0 passport: seven layers, the third-party cards travelling with it.
  const full = await fullPassport(impl, { now });
  const fullVerdict = await impl.verifyPassport(full.passport, { now });
  write("passport-v1.0.json", {
    kind: "passport",
    now: now.toISOString(),
    note: "a complete passport: seven layers, each signed by its own issuer, with the third-party cards carried in `issuers`. Those cards are the presenter's copies, so no third-party layer is role-attested and the passport is valid but weak",
    passport: full.passport,
    expected: {
      seshat_version: full.passport.passport_meta.seshat_version,
      file_version: full.passport.seshat_passport_version,
      passport_hash: full.passport.passport_meta.passport_hash,
      subject_did: full.subject.did,
      status: fullVerdict.status,
      strength: fullVerdict.strength,
      strength_rule: fullVerdict.strengthRule,
      layers: layerTrust(fullVerdict),
      check_ids: fullVerdict.checks.map((check) => check.id).sort(),
    },
  });

  // 1b. The same passport declaring itself revoked, and again declaring itself suspended. The claim
  // is the passport's own, so reading it can only refuse: a passport that says it is out of service is
  // refused, and one that says `active` gains nothing from saying so.
  for (const status of ["revoked", "suspended"]) {
    const declared = { ...full.passport, passport_meta: { ...full.passport.passport_meta, revocation_status: status } };
    const declaredVerdict = await impl.verifyPassport(declared, { now });
    write(`passport-status-${status}.json`, {
      kind: "passport-status",
      now: now.toISOString(),
      note: `the same complete passport, with \`passport_meta.revocation_status\` saying \`${status}\`. The field is the passport's own claim about itself and no signature covers it, so reading it can only ever refuse: an agent that declares itself out of service is taken at its word, and one that declares itself active gains nothing, because the status lists are what decide that`,
      passport: declared,
      declared_status: status,
      expected: {
        status: declaredVerdict.status,
        must_refuse: "passport-status",
        check_ids: declaredVerdict.checks.map((check) => check.id).sort(),
      },
    });
  }

  // 2. The same passport with one layer issued as an SD-JWT: the wire version moves to 1.1.
  const selective = await fullPassport(impl, { now, selective: { layer: "C2_technical_qualifications", claims: ["declared_capabilities"] } });
  const selectiveVerdict = await impl.verifyPassport(selective.passport, { now });
  write("passport-v1.1-selective.json", {
    kind: "passport-selective",
    now: now.toISOString(),
    note: "the same seven layers, with C2 issued as an SD-JWT: its `declared_capabilities` member moved into a disclosure. The passport version is 1.1, and a reader that cannot read the selective layer must refuse the file rather than read the layer with that member missing",
    passport: selective.passport,
    layer: "C2_technical_qualifications",
    expected: {
      seshat_version: selective.passport.passport_meta.seshat_version,
      file_version: selective.passport.seshat_passport_version,
      status: selectiveVerdict.status,
      sd_version: impl.decodeLayerCredential((selective.passport.credentials.C2_technical_qualifications ?? "").split("~")[0]).seshat.sd_version,
      // Counted from the credential, not stated: the note and the token disagreed about how many
      // disclosures the layer carries.
      disclosure_count: (selective.passport.credentials.C2_technical_qualifications ?? "")
        .split("~")
        .slice(1)
        .filter((part) => part !== "").length,
    },
  });

  // 3. A DID document after an assertion-key rotation, with a real proof.
  const rotator = fixedIdentity(impl, "rotator");
  const c1 = impl.sampleC1(rotator, impl.SAMPLE_SCRIBE, now);
  const rotationInstant = new Date("2026-03-11T00:00:00.000Z");
  // The successor key comes from a seed rather than from the generator's randomness, so the document
  // and its proof are the same bytes every time the vectors are written.
  const successor = fixedIdentity(impl, "rotator-successor").keys.assertion;
  const rotated = impl.rotateKey({
    c1,
    role: "assertion",
    assertionKey: rotator.keys.assertion,
    now: rotationInstant,
    newKey: { ...successor, keyId: "assertion-2" },
  });
  const document = await impl.didDocumentFromC1({ c1: rotated.c1, assertionKey: rotated.newKey, now: rotationInstant });
  write("did-document-post-rotation.json", {
    kind: "did-document-rotation",
    now: now.toISOString(),
    note: "the document reissued after the assertion key rotated. Its proof is made by the new key, the retired key stays in verificationMethod and is listed in `seshat.retired_keys`, and the retired key must not verify the document",
    document,
    did: rotator.did,
    retired_key: `${rotator.did}#assertion-1`,
    proving_key: `${rotator.did}#assertion-2`,
    retired_key_multibase: rotator.keys.assertion.publicKeyMultibase,
    new_key_multibase: rotated.newKey.publicKeyMultibase,
  });

  // 3b. A DID document that carries optional service entries (DID-METHOD §3 requirement 8).
  const serviceOwner = fixedIdentity(impl, "service-owner");
  const serviceDocument = await impl.didDocumentFromC1({
    c1: impl.sampleC1(serviceOwner, impl.SAMPLE_SCRIBE, now),
    assertionKey: serviceOwner.keys.assertion,
    now,
    services: [
      {
        id: `${serviceOwner.did}#agent-endpoint`,
        type: "SeshatAgentEndpoint",
        serviceEndpoint: "https://agents.example/seshat/v1",
      },
      {
        id: `${serviceOwner.did}#payment-rail`,
        type: ["SeshatPaymentRail"],
        serviceEndpoint: { uri: "https://pay.example/v1", rail: "sepa-credit-transfer" },
      },
    ],
  });
  const tamperedService = JSON.parse(JSON.stringify(serviceDocument));
  tamperedService.service[0].serviceEndpoint = "https://attacker.example/seshat/v1";
  const duplicateService = JSON.parse(JSON.stringify(serviceDocument));
  duplicateService.service[1].id = duplicateService.service[0].id;
  write("did-document-service.json", {
    kind: "did-document-service",
    now: now.toISOString(),
    note: "a DID document with two optional service entries. The proof signs the canonical document with `proof` removed, so the service entries are covered like every other member: a document whose endpoint was changed after signing does not verify, and a document that reuses a fragment or names another DID's service is refused",
    document: serviceDocument,
    did: serviceOwner.did,
    assertion_public_key_jwk: serviceOwner.keys.assertion.publicKeyJwk,
    signing_input: impl.didDocumentSigningInput(serviceDocument),
    tampered: tamperedService,
    duplicate: duplicateService,
  });

  // 3c. A deactivated DID, resolved the way W3C DID Resolution's Resolve algorithm says it must be.
  //
  // The vector is written from the library's own answer, so what it pins is what this build does; the runner
  // applies the algorithm's step 5.2 to the same inputs and refuses an answer that differs. A second
  // implementation therefore cannot pass this vector by returning the document with a flag beside it.
  const deactivationOwner = fixedIdentity(impl, "deactivated-owner");
  const deactivationDocument = await impl.didDocumentFromC1({
    c1: impl.sampleC1(deactivationOwner, impl.SAMPLE_SCRIBE, now),
    assertionKey: deactivationOwner.keys.assertion,
    now,
  });
  const deactivationMetadata = { deactivated: true };
  const deactivationSource = {
    name: "conformance",
    async get(did) {
      return did === deactivationOwner.did ? deactivationDocument : null;
    },
    async getResolution(did) {
      return did === deactivationOwner.did ? { document: deactivationDocument, metadata: deactivationMetadata } : null;
    },
  };
  const deactivationResult = await new impl.SeshatResolver({ sources: [deactivationSource], cache: false }).resolve(deactivationOwner.did);
  write("did-resolution-deactivated.json", {
    kind: "did-resolution-deactivated",
    now: now.toISOString(),
    note: "W3C DID Resolution, the Resolve algorithm, step 5.2: a deactivated DID resolves to didDocument null, didDocumentMetadata carrying deactivated true, and no media type - there is no representation to describe. This build used to return the document with the flag beside it; the assertion that required that was changed because the standard is normative. `deactivated: true` is what tells this apart from notFound, which returns no document metadata at all",
    did: deactivationOwner.did,
    document: deactivationDocument,
    document_metadata: deactivationMetadata,
    expected: {
      didDocument: deactivationResult.didDocument,
      didDocumentMetadata: deactivationResult.didDocumentMetadata,
      didResolutionMetadata: deactivationResult.didResolutionMetadata,
    },
  });

  // 4. Three passports that differ only in where the third-party cards came from.
  const presented = await impl.verifyPassport(full.passport, { now });
  const configured = await impl.verifyPassport(full.passport, { now, trustedCards: full.cards, trustedCardSource: "own-list" });
  const noSource = await impl.verifyPassport(full.passport, { now, trustedCards: full.cards });
  const stripped = await fullPassport(impl, { now, issuerCards: false });
  const shape = (verdict) => ({
    status: verdict.status,
    strength: verdict.strength,
    strength_rule: verdict.strengthRule,
    C2_trust: verdict.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust ?? null,
  });
  write("card-provenance.json", {
    kind: "card-provenance",
    now: now.toISOString(),
    note: "one passport, three provenances. Presenter-carried cards cap every third-party layer at peer-attested; the same bytes supplied by the verifier as its own list are a source, so the layer is self-claimed-role - the signer named the role and no registry attested it (SPEC 18.3), which is the step role-attested needs on top; a card map with no declared source is ignored, which is the presenter case again",
    passport: full.passport,
    cards: full.cards,
    expected: { presenter: shape(presented), configured: shape(configured), no_source: shape(noSource) },
    stripped_issuer_count: Object.keys(stripped.passport.issuers ?? {}).length,
  });

  // 5. A signed status list with a set bit, and an otherwise identical list that has expired.
  const listIssuer = fixedIdentity(impl, "list-issuer");
  const listCard = await cardOf(impl, listIssuer, now);
  const validList = await impl.issueStatusListCredential({
    issuerDid: listIssuer.did,
    issuerKey: listIssuer.keys.verification,
    size: 131072,
    revoked: [17],
    serial: 1,
    now,
  });
  const expiredList = await impl.issueStatusListCredential({
    issuerDid: listIssuer.did,
    issuerKey: listIssuer.keys.verification,
    size: 131072,
    revoked: [17],
    serial: 1,
    now: new Date("2026-01-01T00:00:00.000Z"),
    validForSeconds: 60,
  });
  write("status-list-valid-and-negative.json", {
    kind: "status-list",
    now: now.toISOString(),
    note: "a signed status list whose bit 17 is set and bit 18 is clear, and the same list issued with a one-minute lifetime in the past: otherwise valid, and refused for its expiry",
    credential: validList,
    issuer_did: listIssuer.did,
    issuer_card: listCard,
    set_index: 17,
    clear_index: 18,
    negative: { credential: expiredList, must_refuse: "expired" },
  });

  // 6. A complete SD-JWT issuance and presentation: the credential, its disclosures, the holder's
  // key binding, and what a verifier is supposed to conclude.
  const holder = fixedIdentity(impl, "presenter");
  const holderCard = await cardOf(impl, holder, now);
  // C2 belongs to a guild, not to the agent (R-034), so the fixture has one: the passport carries
  // the guild's card and the payload names the guild, which is what a verifier resolves.
  const guild = fixedIdentity(impl, "sdjwt-guild");
  const guildCard = await cardOf(impl, guild, now);
  const issued = await impl.assemblePassport({
    subjectDid: holder.did,
    now,
    issuerCards: { [guild.did]: guildCard },
    layers: [{
      layer: "C1_core_identity",
      payload: impl.sampleC1(holder, impl.SAMPLE_SCRIBE, now),
      issuerDid: holder.did,
      issuerRole: "agent",
      issuerKey: holder.keys.verification,
      credentialId: stableCredentialId("layer", "C1_core_identity", holder.did, now.toISOString()),
    }, {
      layer: "C2_technical_qualifications",
      payload: impl.sampleC2(impl.SAMPLE_SCRIBE, now, guild.did),
      issuerDid: guild.did,
      issuerRole: "guild",
      issuerKey: guild.keys.verification,
      selective: ["declared_capabilities", "base_model_disclosure"],
      required: ["declared_capabilities"],
      credentialId: stableCredentialId("layer", "C2_technical_qualifications", holder.did, now.toISOString()),
      salts: {
        declared_capabilities: stableSalt("C2_technical_qualifications", "declared_capabilities"),
        base_model_disclosure: stableSalt("C2_technical_qualifications", "base_model_disclosure"),
      },
    }],
  });
  const verifier = "did:seshat:conformance-verifier";
  const nonce = "conformance-nonce-0001";
  const presentation = await impl.presentPassport({
    passport: issued,
    disclose: { C2_technical_qualifications: ["declared_capabilities"] },
    holderKey: holder.keys.verification,
    aud: verifier,
    nonce,
    now,
  });
  // The guild's card, as a source the verifier names: a presentation carries no issuer chain.
  const presentationVerdict = await impl.verifyPresentation(presentation, {
    aud: verifier,
    nonce,
    now,
    trustedCards: { [guild.did]: guildCard },
    trustedCardSource: "own-list",
  });
  write("sdjwt-issuance-and-presentation.json", {
    kind: "sdjwt-presentation",
    now: now.toISOString(),
    note: "one selective layer, issued with two disclosable claims, presented with one of them opened and the other kept back; the C1 layer carries one disclosure of its own. The verifier learns the opened claim, the fact that one was hidden, and the holder's key binding for this verifier and nonce",
    issuer_credential: issued.credentials.C2_technical_qualifications,
    disclosure_count: issued.credentials.C2_technical_qualifications.split("~").slice(1).filter((part) => part !== "").length,
    presentation_disclosures_by_layer: Object.fromEntries(
      Object.entries(presentation.layers).map(([layerName, token]) => [
        layerName,
        typeof token === "string" ? (token.endsWith("~") ? token.split("~").length - 2 : token.split("~").length - 1) : 0,
      ]),
    ),
    disclosed_claim: "declared_capabilities",
    hidden_claim: "base_model_disclosure",
    presentation,
    audience: verifier,
    nonce,
    // The card of the party that issued the presented credential: the guild, now that C2 belongs to a
    // guild rather than to the agent (R-034). A verifier resolves the layer's key from it.
    issuer_card: guildCard,
    expected: {
      status: presentationVerdict.status,
      presentation_checks: presentationVerdict.presentationChecks.map((check) => [check.id, check.status]),
      layer_checks: (presentationVerdict.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.checks ?? [])
        .map((check) => [check.id, check.status]),
    },
  });

  // 7. A complete passport with a 3-of-3 quorum of ordinary signatures (SPEC 20). The statement
  // is about the assembly, the signers are DIDs the passport declares, and their cards are supplied
  // beside the passport because a card the passport carries does not authenticate a quorum signer.
  const quorumSubject = fixedIdentity(impl, "quorum-subject");
  const quorumSigners = ["a", "b", "c"].map((tag) => fixedIdentity(impl, `quorum-signer-${tag}`));
  const quorumBase = await impl.assemblePassport({
    subjectDid: quorumSubject.did,
    now,
    layers: [{
      layer: "C1_core_identity",
      payload: impl.sampleC1(quorumSubject, impl.SAMPLE_SCRIBE, now),
      issuerDid: quorumSubject.did,
      issuerRole: "agent",
      issuerKey: quorumSubject.keys.verification,
      credentialId: stableCredentialId("layer", "C1_core_identity", quorumSubject.did, now.toISOString()),
    }],
  });
  const declared = {
    ...quorumBase,
    passport_meta: {
      ...quorumBase.passport_meta,
      threshold: { k: 3, n: 3, signers: quorumSigners.map((signer) => signer.did) },
    },
  };
  const statement = impl.thresholdStatement(declared);
  const shares = [];
  for (const signer of quorumSigners) {
    shares.push(await impl.signThresholdShare({ statement, signerDid: signer.did, key: signer.keys.verification, now }));
  }
  const quorumPassport = { ...declared, passport_signature: { statement, shares } };
  const signerCards = {};
  for (const signer of quorumSigners) signerCards[signer.did] = await cardOf(impl, signer, now);
  const quorumVerdict = await impl.verifyPassport(quorumPassport, {
    now,
    trustedCards: signerCards,
    trustedCardSource: "conformance vector",
  });
  const quorum = await impl.verifyThresholdQuorum(quorumPassport, { cards: signerCards });
  write("quorum-envelope.json", {
    kind: "quorum-envelope",
    now: now.toISOString(),
    note: "a complete passport whose quorum is three ordinary Ed25519 signatures over one statement, not a threshold signature. The statement bytes are base64url of canonical JSON of {seshat_version, passport_hash, valid_until}; every share signs exactly those bytes; a share counts once per declared signer and only with a card the verifier obtained itself",
    passport: quorumPassport,
    statement,
    signer_cards: signerCards,
    expected: {
      met: quorum.met,
      counted: quorum.counted,
      k: quorum.k,
      n: quorum.n,
      status: quorumVerdict.status,
      quorum_check: (quorumVerdict.checks.find((check) => check.id === "threshold-quorum") ?? {}).status,
    },
  });

  // 8. The threshold scheme (SPEC 20.5): one signature from a group key, and the cases a verifier
  // can and cannot refuse. The group secret is fixed, so the group public key is reproducible, but
  // FROST nonces and the dealer's higher coefficients are random: regenerating these vectors produces
  // different signatures that are equally valid. CI checks the committed bytes (`run.mjs`), and
  // `conformance:update` is the only thing that rewrites them.
  const frostSecret = createHash("sha256").update("seshat conformance frost group v1").digest();
  // The group secret is a scalar, and the library refuses one outside the group order. Clearing the
  // top four bits of the last byte keeps it well inside the order and stays deterministic.
  frostSecret[frostSecret.length - 1] &= 0x0f;
  const frostRoster = ["monitor-a", "monitor-b", "monitor-c"];
  const frostGroup = impl.dealQuorumGroup({
    k: 2,
    n: 3,
    participants: frostRoster,
    secret: new Uint8Array(frostSecret),
  });
  const frostKey = impl.publicKeyToMultibase(frostGroup.groupPublicKey, "verification");
  const frostBase = {
    ...quorumBase,
    passport_meta: { ...quorumBase.passport_meta, threshold: { k: 2, n: 3, signers: frostRoster } },
  };
  const frostStatement = impl.quorumStatement(frostBase);
  const frostSigners = frostRoster.slice(0, 2);
  const frostRounds = frostSigners.map((participant) => impl.commitQuorumShare(frostGroup, participant));
  const frostCommitments = frostRounds.map((round) => round.commitment);
  const frostShares = {};
  for (const [index, participant] of frostSigners.entries()) {
    frostShares[participant] = impl.signQuorumShare({
      group: frostGroup,
      participant,
      nonces: frostRounds[index].nonces,
      commitments: frostCommitments,
      statement: frostStatement,
    });
  }
  const frostSignature = impl.aggregateQuorumSignature({
    group: frostGroup,
    commitments: frostCommitments,
    shares: frostShares,
    statement: frostStatement,
  });
  const frostEnvelope = {
    scheme: impl.QUORUM_SCHEME_FROST,
    statement: frostStatement,
    group_key: frostKey,
    signature: frostSignature,
  };
  const frostPassport = { ...frostBase, passport_signature: frostEnvelope };
  const frostVerdict = await impl.verifyPassport(frostPassport, { now, quorumGroups: { [frostKey]: { k: 2, n: 3 } } });
  write("quorum-frost.json", {
    kind: "quorum-frost",
    level: "wire",
    now: now.toISOString(),
    note: "a passport whose quorum is one FROST signature over the same statement the counted path signs. The group key is configuration the verifier already accepts, never a member of the passport: a passport that named its own group key would attest only itself. The signature is an ordinary RFC 8032 Ed25519 signature, so any Ed25519 verifier checks it without knowing FROST",
    passport: frostPassport,
    group_key: frostKey,
    statement: frostStatement,
    quorum_groups: { [frostKey]: { k: 2, n: 3 } },
    expected: {
      met: true,
      quorum_scheme: "frost",
      counted: [],
      quorum_check: (frostVerdict.checks.find((check) => check.id === "threshold-quorum") ?? {}).status,
      status: frostVerdict.status,
    },
  });

  // 9. The same envelope under a group key the verifier has retired.
  const retiredAt = "2026-02-01T00:00:00.000Z";
  const retiredVerdict = await impl.verifyPassport(frostPassport, {
    now,
    quorumGroups: { [frostKey]: { k: 2, n: 3, retired_at: retiredAt } },
  });
  const retiredQuorum = await impl.verifyThresholdQuorum(frostPassport, {
    quorumGroups: { [frostKey]: { k: 2, n: 3, retired_at: retiredAt } },
  });
  write("quorum-frost-retired-key.json", {
    kind: "quorum-frost-retired-key",
    level: "wire",
    now: now.toISOString(),
    note: "the same envelope, under a group key this verifier retired at the stated instant. A retired key authorises nothing, and the refusal is a failure rather than a shortfall: the passport presents an assurance that is explicitly out of service",
    passport: frostPassport,
    group_key: frostKey,
    retired_at: retiredAt,
    quorum_groups: { [frostKey]: { k: 2, n: 3, retired_at: retiredAt } },
    expected: {
      met: false,
      quorum_scheme: "frost",
      quorum_check: (retiredVerdict.checks.find((check) => check.id === "threshold-quorum") ?? {}).status,
      problem: retiredQuorum.problems[0] ?? null,
    },
  });

  // 10. The same signature under another passport's statement.
  const otherStatement = Buffer.from("a different passport assembly", "utf8").toString("base64url");
  const wrongPassport = {
    ...frostBase,
    passport_signature: { ...frostEnvelope, statement: otherStatement },
  };
  const wrongVerdict = await impl.verifyPassport(wrongPassport, { now, quorumGroups: { [frostKey]: { k: 2, n: 3 } } });
  const wrongQuorum = await impl.verifyThresholdQuorum(wrongPassport, { quorumGroups: { [frostKey]: { k: 2, n: 3 } } });
  write("quorum-frost-wrong-statement.json", {
    kind: "quorum-frost-wrong-statement",
    level: "wire",
    now: now.toISOString(),
    note: "an envelope whose statement is not this passport's. The verifier computes the statement from the passport and never trusts the one carried, so a signature over another assembly is a failure and not a shortfall: it attests some other passport",
    passport: wrongPassport,
    group_key: frostKey,
    other_statement: otherStatement,
    quorum_groups: { [frostKey]: { k: 2, n: 3 } },
    expected: {
      met: false,
      quorum_scheme: "frost",
      quorum_check: (wrongVerdict.checks.find((check) => check.id === "threshold-quorum") ?? {}).status,
      problem: wrongQuorum.problems[0] ?? null,
    },
  });

  // 11. A duplicate participant at assembly time (protocol-level, not a wire check).
  write("quorum-frost-duplicate-share.json", {
    kind: "quorum-frost-duplicate-share",
    level: "signer",
    // A signer-side property, marked rather than skipped quietly. It cannot become a verification
    // vector: reusing a nonce pair does not produce an invalid signature, it produces a valid one that
    // leaks the signing share, so a verifier sees a good signature and has nothing to refuse. The
    // proof is the signer's own test, named here so a reader can find it.
    signerOnly: {
      why: "reusing a nonce pair produces a valid signature that leaks the share; a verifier sees nothing wrong, so this is a property of the signer and the test that proves it is the signer's own",
      test: "the same participant cannot be counted twice while the signature is assembled",
      file: "test/frost.test.ts",
    },
    note: "one participant's round-one commitments presented twice, which is how a coordinator would try to count one signer as two. This is refused while the signature is assembled, before anything reaches the wire, so no verifier ever sees it. The vector carries the group secret because a re-run has to deal the same group; it is throwaway material",
    group_secret: Buffer.from(frostSecret).toString("hex"),
    policy: { min: 2, max: 3 },
    roster: frostRoster,
    participant: frostSigners[0],
    statement: frostStatement,
    nonces: frostRounds[0].nonces,
    commitments: [frostCommitments[0], frostCommitments[0]],
    expected: { aggregate: "refused" },
  });

  // 12. The limitation, pinned (protocol-level): a two-share signature verifies under a group key
  // dealt 3-of-3, because the threshold is a property of the ceremony and not of the bytes.
  const threeOfThree = impl.dealQuorumGroup({
    k: 3,
    n: 3,
    participants: frostRoster,
    secret: new Uint8Array(frostSecret),
  });
  const threeKey = impl.publicKeyToMultibase(threeOfThree.groupPublicKey, "verification");
  write("quorum-frost-shortfall.json", {
    kind: "quorum-frost-shortfall",
    level: "verifier",
    note: "a verification vector, from the bytes alone: this signature was aggregated from two shares and verifies under the group key of a group dealt 3-of-3, because the threshold is a property of the ceremony and not of the bytes. A verifier checks the signature it was handed and cannot see a shortfall, which is why a FROST verdict says quorum_scheme frost and never claims a count. No signing session is re-run here: the group key is in the vector and the check is a plain Ed25519 verification",
    group_secret: Buffer.from(frostSecret).toString("hex"),
    roster: frostRoster,
    policy_signed: { min: 2, max: 3 },
    policy_declared: { min: 3, max: 3 },
    statement: frostStatement,
    signature: frostSignature,
    group_key_2_of_3: frostKey,
    group_key_3_of_3: threeKey,
    expected: {
      // Two facts, and only the second is a verifier's: the ceremony produced one key from one secret,
      // and the signature verifies under it. A verifier holds one key and one signature and never
      // learns how many shares stood behind them.
      group_keys_equal: frostKey === threeKey,
      verifies_under_declared_key: impl.verifyQuorumSignature({
        statement: frostStatement,
        signature: frostSignature,
        groupPublicKey: threeOfThree.groupPublicKey,
      }),
      count_claimed: false,
    },
  });

  return files;
}
