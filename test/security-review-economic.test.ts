// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The economic attacks of `docs/SECURITY-REVIEW-ECONOMIC.md`, written the way the two earlier
 * reviews wrote theirs: each test **makes the attack succeed**, so the suite stays green and
 * every claim can be replayed with `npm test`. The comment above each test states the behaviour
 * that would be correct, i.e. what the assertion becomes after a fix.
 *
 * The lens is economic and it is the one the first two reviews did not take. No attack here
 * breaks cryptography, and none of them needs a forged signature. Every one is a party doing
 * exactly what the protocol permits, cheaply, in its own interest: buying registrations instead
 * of earning attestations, paying counterparties who never existed, and choosing the shape of a
 * Sybil ring so that the one check designed to catch it never runs.
 *
 * Nothing in this file changes `src/`, and every proof of concept runs against throwaway keys and
 * registries this file starts on loopback.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  clientCommitment,
  createWorkAgreement,
  decodeCompletionAttestation,
  credentialsHash as credentialsHashOf,
  didDocumentFromC1,
  generateAgentIdentity,
  issueCompletionAttestation,
  issueLayerCredential,
  issueTierCredential,
  newCommitmentNonce,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  signWorkAgreement,
  statusEntry,
  summarizeWorkRecord,
  verifyCompletionAttestation,
  verifyPassport,
  verifyTierCredential,
  type AgentIdentity,
  type AttestationVerdict,
  type LayerInput,
  type PassportEnvelope,
  type RunningRegistry,
  type WorkTerms,
  issueIssuerVouch,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";
import { httpRequest } from "../src/http.js";
import { registrationPossession } from "../src/registration.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const DAY = 86400 * 1000;

// ---------------------------------------------------------------------------
// Helpers. Every identity below is a throwaway, and every registry is started in this file.
// ---------------------------------------------------------------------------

interface Harness {
  registry: RunningRegistry;
  close(): Promise<void>;
}

async function harness(options: { maxRegistrations?: number; vouchBudget?: number } = {}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-econ-"));
  const registry = await startRegistryServer({
    // Bare reservations: the weaker path on purpose.
    requireSignedReservations: false,

    dir,
    port: 0,
    now: () => NOW,
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
    ...(options.vouchBudget !== undefined ? { vouchBudget: options.vouchBudget } : {}),
  });
  return {
    registry,
    close: async () => {
      await registry.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** A DID's own C1 credential: the only thing a `did:seshat` can prove about itself. */
async function card(identity: AgentIdentity, name: string): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
}

/** A passport with only C1: no home, no issuer cards, nothing anybody else signed. */
async function barePassport(identity: AgentIdentity): Promise<PassportEnvelope> {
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
    ],
  });
}

/** Reserve this DID's status bit at `registry` and return the passport that declares it. */
async function homedPassport(
  registry: RunningRegistry,
  identity: AgentIdentity,
): Promise<{ passport: PassportEnvelope; index: number }> {
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  return { passport, index };
}

async function registerAt(
  registry: RunningRegistry,
  identity: AgentIdentity,
  passport: PassportEnvelope,
  kind: "agent" | "issuer",
): Promise<{ status: number; body: Record<string, unknown> }> {
  const document = await didDocumentFromC1({
    c1: sampleC1(identity, SAMPLE_SCRIBE, NOW),
    assertionKey: identity.keys.assertion,
    now: NOW,
    homeRegistry: registry.registryDid,
    passportHash: passport.passport_meta.passport_hash,
  });
  return await new RegistryClient(registry.url).register({
    passport,
    didDocument: document,
    kind,
    identity,
    // Review 2's rule, which landed on main after this file was written: the proof names the
    // document it authorises, not only the passport.
    possession: await registrationPossession({
      passport,
      identity,
      didDocument: document,
      kind,
      homeRegistry: registry.registryDid,
      now: NOW,
    }),
  });
}

function workTerms(client: string, worker: string, taskId: string, price = "50000.00"): WorkTerms {
  return {
    client_did: client,
    worker_did: worker,
    task: { task_id: taskId, title: "Advisory retainer", description: "Advice, delivered." },
    acceptance_criteria: ["Delivered"],
    price: { amount: price, currency: "USD" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  };
}

/** Both parties sign, and the client attests completion. Two throwaway DIDs, no work at all. */
async function fakeCompletion(
  client: AgentIdentity,
  worker: AgentIdentity,
  taskId: string,
  options: { price?: string; outcome?: "completed" | "completed-late" | "partial" } = {},
): Promise<string> {
  let agreement = createWorkAgreement(workTerms(client.did, worker.did, taskId, options.price));
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  return await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    ...(options.outcome ? { outcome: options.outcome } : {}),
    now: NOW,
  });
}

async function attestationVerdict(
  attestation: string,
  cards: Record<string, string>,
): Promise<AttestationVerdict> {
  return await verifyCompletionAttestation({ attestation, ctx: { cards }, now: NOW });
}

/**
 * A passport whose C2, C3 and C4 are all signed by one DID in three mandated roles, with that
 * DID's card either shipped (`shipCard`) or left out. Everything else is identical, and
 * `issuers` sits outside `credentials_hash`, so a registry's record binds both the same way.
 */
async function threeHatPassport(options: {
  registry: RunningRegistry;
  agent: AgentIdentity;
  index: number;
  issuer: AgentIdentity;
  issuerCard: string;
  shipCard: boolean;
}): Promise<PassportEnvelope> {
  const { registry, agent, index, issuer, issuerCard, shipCard } = options;
  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(agent, SAMPLE_SCRIBE, NOW),
      issuerDid: agent.did,
      issuerRole: "agent",
      issuerKey: agent.keys.verification,
      credentialStatus: statusEntry(registry.listId, index),
    },
    {
      layer: "C2_technical_qualifications",
      payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.did),
      issuerDid: issuer.did,
      issuerRole: "guild",
      issuerKey: issuer.keys.verification,
    },
    {
      layer: "C3_security_record",
      payload: sampleC3(NOW),
      issuerDid: issuer.did,
      issuerRole: "guard",
      issuerKey: issuer.keys.verification,
    },
    {
      layer: "C4_economic_reputation",
      payload: sampleC4(),
      issuerDid: issuer.did,
      issuerRole: "registry",
      issuerKey: issuer.keys.verification,
    },
  ];
  return await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    ...(shipCard ? { issuerCards: { [issuer.did]: issuerCard } } : {}),
    layers,
  });
}

interface OnlineFacts {
  valid: boolean;
  offline: { strength: string; headline: string; strengthReasons: string[] };
  registry: {
    credentials_match: boolean;
    issuers: { did: string; registered: boolean; role: string | null }[];
    cards_added: string[];
  };
}

// ---------------------------------------------------------------------------
// 1. Can trust be bought? The price of a "strong" passport
// ---------------------------------------------------------------------------

/**
 * §1 of the review. `strong` means C2, C3 and C4 are each present and each `role-attested`, and
 * §7.1 says a layer is `role-attested` when its issuer's card came from a source the verifier
 * trusts — online, that means the issuer is *registered* at the verifier's registry. Registration
 * is open, unauthenticated apart from a possession proof the registrant signs with its own key,
 * and free. Nothing checks that a registered DID is a guild, a guard or a registry; nothing
 * records a role that is then checked; and nothing checks that the three mandated roles were
 * played by three different parties. `MANDATED_ROLES` is consulted per layer, so one DID can be
 * guild for C2, guard for C3 and registry for C4 in the same passport.
 *
 * So the price of `strong` is: one extra DID and two `POST`s to one open registry. The same
 * passport is `weak` offline, which is the point — the registry's free registration is the entire
 * distance between "nothing outside the agent vouches for it" and "strong identity".
 *
 * Correct behaviour: the registry's word that a DID is *known* should not double as its word that
 * the DID is a guild. Either a registration carries a role an operator grants, or `strong`
 * requires the three mandated roles to be three distinct parties with three separate registration
 * decisions, or §7.1 stops treating a bare registration as a trusted card source.
 */
test("one DID holding all three mandated roles does not make a strong passport", async () => {
  const h = await harness();
  try {
    // One throwaway DID plays guild, guard and registry. Three roles, one party.
    const issuer = generateAgentIdentity();
    const agent = generateAgentIdentity();

    const issuerHomed = await homedPassport(h.registry, issuer);
    assert.equal((await registerAt(h.registry, issuer, issuerHomed.passport, "issuer")).status, 201);
    const agentHomed = await homedPassport(h.registry, agent);

    const issuerCard = await card(issuer, "Three Hats Ltd");
    const passport = await threeHatPassport({
      registry: h.registry,
      agent,
      index: agentHomed.index,
      issuer,
      issuerCard,
      shipCard: false,
    });

    // Offline, with only the passport and no issuer cards, those three layers do not verify at
    // all: a layer whose issuer's key cannot be resolved fails closed. The registry's free
    // registration is what turns that into a verdict a verifier acts on.
    const offline = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });
    assert.equal(offline.headline, "INVALID");
    assert.match(offline.errors.join(" "), /layer-credentials/);

    assert.equal((await registerAt(h.registry, agent, passport, "agent")).status, 201);
    const facts = (await new RegistryClient(h.registry.url).verify(passport)) as unknown as OnlineFacts;

    assert.equal(facts.valid, true);
    assert.equal(facts.offline.strength, "weak", "one party in three roles is not three attestations");
    // §18.3 closed the half of this the review named: a layer is `role-attested` only when the
    // registry that holds its issuer attests the role, and this registry recorded no role at all. So
    // none of the three can be role-attested, whoever signed it. (This assertion read
    // /distinct parties/ until the rule: the layers were role-attested and only the strength rule
    // noticed the shared party.)
    assert.equal(
      offline.layers.filter(
        (layer) => layer.present && ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"].includes(layer.layer) && layer.trust === "role-attested",
      ).length,
      0,
      "a registration that records no role cannot make a layer role-attested",
    );

    // The registry recorded the issuer with no role at all, and that is enough: `role-attested`
    // comes from the registration, not from the role anybody claimed.
    assert.deepEqual(
      facts.registry.issuers.map((entry) => ({ role: entry.role, registered: entry.registered })),
      [
        { role: null, registered: true },
        { role: null, registered: true },
      ],
    );
    // Three mandated roles, one party.
    assert.equal(offline.layers.filter((layer) => layer.present && layer.issuer === issuer.did).length, 3);
  } finally {
    await h.close();
  }
});

/**
 * §2 of the review, and the sharper half of "can trust be bought": the price of `strong` is not
 * only a registration, it is *withholding your evidence*. `enrichWithKnownCards` fills in the
 * cards a passport did not ship, and `verifyOnline` builds `trustedCards` from `cards_added` —
 * the cards the registry had to *add*. So an issuer the presenter shipped a card for is never in
 * `trustedCards`, `presenterCards` still holds it, and §7.1 caps that layer at `peer-attested`.
 *
 * The two passports here are byte-identical except for `issuers`, which sits outside
 * `credentials_hash` on purpose (src/issue.ts), so one registration binds both. The honest one,
 * which ships a genuine card so it still verifies offline, is `weak` online. The one with the
 * evidence stripped is `strong`. Same registry, same record, same issuer, same key.
 *
 * Correct behaviour: a card the registry *confirms* should count as a card the registry supplied.
 * `cards_added` is the wrong signal — it measures what was missing, not what is known — so a
 * layer whose presented card matches the registry's record should be `role-attested` and the
 * report should say the registry confirmed it.
 */
test("shipping a genuine issuer card does not make a passport weaker online than stripping it", async () => {
  const h = await harness();
  try {
    const issuer = generateAgentIdentity();
    const agent = generateAgentIdentity();
    const issuerHomed = await homedPassport(h.registry, issuer);
    assert.equal((await registerAt(h.registry, issuer, issuerHomed.passport, "issuer")).status, 201);
    const agentHomed = await homedPassport(h.registry, agent);

    const issuerCard = await card(issuer, "Three Hats Ltd");
    const shipped = await threeHatPassport({
      registry: h.registry,
      agent,
      index: agentHomed.index,
      issuer,
      issuerCard,
      shipCard: true,
    });
    // The same passport with the card map emptied. `issuers` is outside the registry's binding
    // (src/issue.ts), so one registration covers both: same credentials, same hash.
    const stripped: PassportEnvelope = { ...shipped, issuers: {} };
    assert.equal(shipped.passport_meta.passport_hash, stripped.passport_meta.passport_hash);
    assert.equal(credentialsHashOf(shipped), credentialsHashOf(stripped));
    assert.equal((await registerAt(h.registry, agent, stripped, "agent")).status, 201);

    const client = new RegistryClient(h.registry.url);
    const withCard = (await client.verify(shipped)) as unknown as OnlineFacts;
    const withoutCard = (await client.verify(stripped)) as unknown as OnlineFacts;

    // Both are the registered passport, and both are accepted online.
    assert.equal(withCard.registry.credentials_match, true);
    assert.equal(withoutCard.registry.credentials_match, true);
    assert.equal(withCard.valid, true);
    assert.equal(withoutCard.valid, true);

    // The one that disclosed its issuer is the one marked down.
    // A card the registry confirms is a card the registry supplied: disclosing it costs nothing.
    // (Both are weak now for another reason, ECONOMIC 2: one DID holds all three roles. What this
    // test pins is that disclosing the card changes nothing.)
    assert.equal(withCard.offline.strength, withoutCard.offline.strength);
    // Disclosing the card costs nothing, and now it buys nothing either: with no role in the
    // registry's record, neither passport can reach role-attested (SPEC §18.3), so the difference the
    // review measured between shipping a card and stripping it is gone rather than merely inverted.
    assert.equal(
      withoutCard.offline.strengthReasons.some((reason) => /role-attested identity/.test(reason)),
      false,
      `a registration with no role cannot buy role-attested standing: ${withoutCard.offline.strengthReasons.join("; ")}`,
    );
    assert.equal(withCard.offline.strengthReasons.some((reason) => /role-attested identity/.test(reason)), false);

    // And offline the two properties are mutually exclusive: the passport that is strong online
    // does not verify at all without a registry, because its issuer's key cannot be resolved.
    const shippedOffline = await verifyBound(shipped, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });
    const strippedOffline = await verifyBound(stripped, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });
    assert.equal(shippedOffline.strength, "weak");
    assert.equal(strippedOffline.headline, "INVALID");
  } finally {
    await h.close();
  }
});

// ---------------------------------------------------------------------------
// 2. The tier credential: trust without identity, and without an authority
// ---------------------------------------------------------------------------

/**
 * §3 of the review. Review 1 found that a *forged* authority card bought a `platinum` tier, and
 * the fix made a card prove itself (`verifyRegistryCard`). A real card for a DID the attacker owns
 * proves itself perfectly. `verifyTierCredential` takes `ctx.cards` from its caller, checks that
 * each card is self-consistent, and has no equivalent of §7.1's card-source rule: no
 * `trustedCards`, no registry lookup, no `issuer-card-source` check, no cap. `seshat tier verify`
 * takes the authority as a `--authority <passport>` file the presenter supplies.
 *
 * So the tier credential — the one mechanism built to prove something the verifier cannot check
 * for itself — is the one place in the system where a presenter-supplied card is worth full
 * value. Two throwaway DIDs, one signature each, and a verifier that asked for `platinum` gets
 * `platinum`.
 *
 * Correct behaviour: the same rule §7.1 applies to layers. A tier credential whose authority card
 * came with the passport should be reported as unverified authority, not as a tier; a verifier
 * that wants the tier should have to supply the authority's card from a source it chose, exactly
 * as it must for a layer.
 */
test("a self-made authority mints a platinum tier, and the verifier does not accept it", async () => {
  const worker = generateAgentIdentity();
  const authority = generateAgentIdentity();
  const client = generateAgentIdentity();

  const workerPassport = await barePassport(worker);
  // The "authority" is a DID generated two lines ago. It has no registration, no trust list, no
  // history, and it is the only party that has ever said anything about tiers.
  const authorityPassport = await barePassport(authority);
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "platinum",
    now: NOW,
  });

  const verdict = await verifyTierCredential({
    credential: issued.credential,
    // The card map the presenter hands over: its own two passports, nothing else.
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    expectedSubject: worker.did,
    requiredTier: "platinum",
    // This test is about who the authority is, so the completion requirement is switched off here
    // and exercised on its own below.
    requireAttestation: false,
    now: NOW,
  });

  // The credential is genuine and the authority's key is real. Neither says who the authority is,
  // so the tier requirement fails: `authority-card-source` is the check that asks (SPEC 13.3).
  assert.equal(verdict.valid, false);
  assert.equal(verdict.tier, null, "an authority the verifier cannot name leaves no tier to rely on");
  assert.equal(verdict.authorityLevel, "peer-attested");
  assert.equal(verdict.checks.find((check) => check.id === "authority-card-source")?.status, "skipped");
  assert.ok(verdict.errors.some((error) => /peer-attested/.test(error)));

  // The verifier's own copy of the same card makes the same credential usable. The rule is about
  // where the card came from, not about the credential.
  const trusted = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    trustedCards: { [authority.did]: cardsFromPassports(authorityPassport)[authority.did] as string },
    expectedSubject: worker.did,
    requiredTier: "platinum",
    requireAttestation: false,
    now: NOW,
  });
  assert.equal(trusted.valid, true, trusted.errors.join("; "));
  assert.equal(trusted.authorityLevel, "role-attested");
});

/**
 * §3b. Even when the authority is genuine, the credential does not have to back anything.
 * `seshat.attestation_id` is nullable, `verifyTierCredential` only compares it when the caller passes
 * `expectedAttestationId`, and nothing looks the attestation up. So a platinum tier credential
 * that backs no completion, no agreement and no work at all verifies.
 *
 * Correct behaviour: a tier credential should name the completion it rests on, and a verifier
 * asked to accept a tier should be able to require that the attestation it names exists, verifies
 * and is about the same worker. Otherwise "vouched for by a platinum client" is a claim with no
 * subject matter.
 */
test("a platinum tier credential that names no completion is refused", async () => {
  const worker = generateAgentIdentity();
  const authority = generateAgentIdentity();
  const workerPassport = await barePassport(worker);
  const authorityPassport = await barePassport(authority);

  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: generateAgentIdentity().did,
    tier: "platinum",
    attestationId: null,
    now: NOW,
  });

  // The authority's card from a source the verifier chose, so the only thing left to fail is the
  // one this test is about: a tier credential that names no completion at all.
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    trustedCards: { [authority.did]: cardsFromPassports(authorityPassport)[authority.did] as string },
    expectedSubject: worker.did,
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.tier, null);
  assert.equal(verdict.attestationId, null);
  assert.equal(verdict.checks.find((check) => check.id === "attestation-required")?.status, "fail");

  // A verifier that says, in the open, that it does not require the completion still gets the
  // credential, and its verdict records that it did not check.
  const lenient = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    trustedCards: { [authority.did]: cardsFromPassports(authorityPassport)[authority.did] as string },
    expectedSubject: worker.did,
    requiredTier: "gold",
    requireAttestation: false,
    now: NOW,
  });
  assert.equal(lenient.valid, true);
  assert.equal(lenient.checks.find((check) => check.id === "attestation-required")?.status, "skipped");
});

/**
 * §4. One real client's vouching, counted for as many workers as the authority will issue for.
 * The commitment is `sha3-256("seshat:tier:" + client + ":" + worker + ":" + nonce)` — the worker is
 * an input, so one client's single relationship produces a *different, unlinkable* commitment for
 * every worker it is reused on. That is documented as a privacy property ("the same client across
 * different workers is not linkable") and it is also the economic hole: a verifier holding a
 * hundred platinum credentials from one authority cannot tell whether they came from a hundred
 * clients or from one, and the authority has no per-client budget, no state and no cost.
 *
 * So the value of one real platinum client is unbounded, which is the same as saying the tier
 * signal is worth nothing once anybody can ask for it repeatedly.
 *
 * Correct behaviour: a tier credential should be bound to something countable — one attestation,
 * one agreement, one nonce the client has not spent — so that one client's vouching cannot be
 * replayed across a farm. `attestation_id` exists for exactly this and is optional.
 */
test("one client's tier cannot be minted for a hundred workers: each credential needs its own completion", async () => {
  const authority = generateAgentIdentity();
  const client = generateAgentIdentity();
  const authorityPassport = await barePassport(authority);
  const clientPassport = await barePassport(client);
  const trustedCards = { [authority.did]: cardsFromPassports(authorityPassport)[authority.did] as string };

  // One real completion, for one worker. That is the one credential a verifier can check.
  const realWorker = generateAgentIdentity();
  const realPassport = await barePassport(realWorker);
  const attestation = await fakeCompletion(client, realWorker, "task-real");
  const real = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: realWorker.did,
    clientDid: client.did,
    tier: "platinum",
    attestationId: decodeCompletionAttestation(attestation).jti as string,
    now: NOW,
  });
  const accepted = await verifyTierCredential({
    credential: real.credential,
    ctx: { cards: { ...cardsFromPassports(authorityPassport, realPassport), ...cardsFromPassports(clientPassport) } },
    trustedCards,
    attestation,
    nonce: real.nonce,
    expectedSubject: realWorker.did,
    requiredTier: "platinum",
    now: NOW,
  });
  assert.equal(accepted.valid, true, accepted.errors.join("; "));

  // Ninety-nine more, from the same client, with no completion behind any of them: all refused.
  const nonce = newCommitmentNonce();
  const commitments = new Set<string>();
  for (let i = 0; i < 99; i += 1) {
    // A nonce per pair, each one strong on its own: the scheme refuses a weak salt by name.
    const pairNonce = newCommitmentNonce();
    const worker = generateAgentIdentity();
    const workerPassport = await barePassport(worker);
    const issued = await issueTierCredential({
      authorityDid: authority.did,
      authorityKey: authority.keys.verification,
      workerDid: worker.did,
      clientDid: client.did,
      tier: "platinum",
      nonce: pairNonce,
      now: NOW,
    });
    const verdict = await verifyTierCredential({
      credential: issued.credential,
      ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
      trustedCards,
      expectedSubject: worker.did,
      requiredTier: "platinum",
      now: NOW,
    });
    assert.equal(verdict.valid, false, "a tier credential with no completion behind it is one signature");
    assert.equal(verdict.checks.find((check) => check.id === "attestation-required")?.status, "fail");
    commitments.add(verdict.commitment as string);
  }
  assert.equal(commitments.size, 99, "the commitments stay unlinkable, and that is not what stopped them");

  // The commitment is still a per-worker value: the privacy property survives, and it was never
  // what made the credential worth anything.
  assert.equal(
    clientCommitment(client.did, realWorker.did, nonce),
    clientCommitment(client.did, realWorker.did, nonce),
  );
});

// ---------------------------------------------------------------------------
// 3. The work loop: what a purchased attestation is worth, and what notices
// ---------------------------------------------------------------------------

/** A worker's passport carrying the given attestations, with every party's card shipped. */
async function farmPassport(options: {
  worker: AgentIdentity;
  clients: AgentIdentity[];
  attestations: string[];
  selfSignedC4?: boolean;
}): Promise<PassportEnvelope> {
  const { worker, clients, attestations } = options;
  const cards: Record<string, string> = {};
  for (const client of clients) cards[client.did] = await card(client, "Client");
  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
      issuerDid: worker.did,
      issuerRole: "agent",
      issuerKey: worker.keys.verification,
    },
  ];
  if (options.selfSignedC4) {
    layers.push({
      layer: "C4_economic_reputation",
      payload: sampleC4(),
      issuerDid: worker.did,
      issuerRole: "registry",
      issuerKey: worker.keys.verification,
    });
  }
  return await assemblePassport({
    subjectDid: worker.did,
    // A valid verdict needs the registry's own statement that the key is this DID's; the tests that read `valid` in
    // this file get one, and the ones that do not are unaffected. (SECURITY: F1, F5)
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingForKey(worker.did, worker.keys.verification.publicKeyMultibase),
    now: NOW,
    issuerCards: cards,
    attestations,
    layers,
  });
}

/**
 * §5 of the review: independence is assumed, and the check that is supposed to prove it is
 * satisfiable with one decoy. `independence` is `skipped` when no counterparty attestations are
 * supplied, and `pass` as soon as *any* are supplied and no loop is found — the count in the
 * message is the only thing that changes. So a farm adds one attestation between two of its own
 * DIDs (which is not a loop, because the pair never attests back) and the report upgrades from
 * "independence not checked" to "checked against 1 counterparty attestation(s); no loop found".
 *
 * Five clients, one worker, five purchased attestations, and a pass on the one check whose name
 * says the evidence is independent.
 *
 * Correct behaviour: `pass` should require positive evidence of independence — distinct
 * registration histories, distinct counterparties with their own records, a cost — not merely the
 * absence of a cycle in whatever the caller happened to hand over. A check that cannot establish
 * independence should stay `skipped`, and the decoy should not move it.
 */
test("poc: one decoy attestation turns 'independence not checked' into 'independence pass' on a star farm", async () => {
  const worker = generateAgentIdentity();
  const clients = Array.from({ length: 5 }, () => generateAgentIdentity());

  // Five colluding clients attest the worker's work. None of them ever attests another one of
  // them, so there is no cycle for a strongly connected component to find.
  const attestations: string[] = [];
  for (let i = 0; i < clients.length; i += 1) {
    attestations.push(await fakeCompletion(clients[i] as AgentIdentity, worker, `task-${i}`));
  }
  // The decoy: one of the farm's own DIDs attests another one. Not a cycle, not about the worker.
  const decoy = await fakeCompletion(clients[0] as AgentIdentity, clients[1] as AgentIdentity, "decoy");

  const passport = await farmPassport({ worker, clients, attestations });

  const withoutEvidence = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });
  const withDecoy = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    now: NOW,
    allowUncheckedRevocation: true,
    counterpartAttestations: [decoy],
  });

  const check = (result: typeof withoutEvidence) => result.checks.find((entry) => entry.id === "independence");

  assert.equal(check(withoutEvidence)?.status, "skipped");
  assert.match(check(withoutEvidence)?.detail ?? "", /independence cannot be ruled out|no counterparty/i);

  assert.equal(check(withDecoy)?.status, "pass");
  assert.match(check(withDecoy)?.detail ?? "", /no loop found/);

  // And nothing about the work record changed: five attestations, five "clients", all counted.
  assert.equal(withDecoy.work?.counted, 5);
  assert.equal(new Set(withDecoy.work?.attestations.map((entry) => entry.issuer)).size, 5);
  assert.equal(withDecoy.work?.circular.length, 0);
  assert.equal(withDecoy.work?.bestTrust, "peer-attested");
});

/**
 * §5b. The shape matters more than the check. The protocol's independence rule is a strongly
 * connected component with more than one member (§12.4), so it catches rings and nothing else. A
 * *ring* of five costs five DIDs and five agreements and is discounted the moment a verifier is
 * handed the other four edges — edges no verifier has a way to obtain, because a passport carries
 * only the attestations that point at its subject and nothing publishes the rest. A *star* of five
 * costs the same five DIDs and five agreements and is never discounted, even by a verifier that
 * holds every edge.
 *
 * So the attack the protocol defends against is the more expensive one, and the cheap one it does
 * not defend against is strictly better for the attacker: it produces five counted attestations
 * from five distinct "clients" instead of zero.
 *
 * Correct behaviour: a rule that catches rings and not stars is not an independence rule. Either
 * drop the claim, or make independence something a verifier can establish positively (a
 * counterparty that exists in a registry with its own history, a paid agreement, a third-party
 * witness), and state in §12.4 that a star is the shape a Sybil farm will actually use.
 */
test("poc: a ring of five is discounted and a star of five is not, at the same price", async () => {
  // Ring: A->B->C->D->E->A. B is the worker we care about; its passport carries A->B.
  const ring = Array.from({ length: 5 }, () => generateAgentIdentity());
  const ringAttestations: string[] = [];
  for (let i = 0; i < 5; i += 1) {
    ringAttestations.push(
      await fakeCompletion(
        ring[i] as AgentIdentity,
        ring[(i + 1) % 5] as AgentIdentity,
        `ring-${i}`,
      ),
    );
  }
  const ringCards = cardsFromPassports(...(await Promise.all(ring.map((identity) => barePassport(identity)))));
  const ringVerdicts: AttestationVerdict[] = [];
  for (const attestation of ringAttestations) ringVerdicts.push(await attestationVerdict(attestation, ringCards));
  const ringRecord = summarizeWorkRecord([ringVerdicts[0] as AttestationVerdict], {
    context: ringVerdicts.slice(1),
  });
  assert.equal(ringRecord.counted, 0);
  assert.equal(ringRecord.circular.length, 1);
  assert.match(ringRecord.circular[0]?.reason ?? "", /5 DIDs attest each other in a loop/);

  // Star: five clients attest one worker. Every edge the verifier could ever hold is supplied.
  const worker = generateAgentIdentity();
  const clients = Array.from({ length: 5 }, () => generateAgentIdentity());
  const starAttestations: string[] = [];
  for (let i = 0; i < clients.length; i += 1) {
    starAttestations.push(await fakeCompletion(clients[i] as AgentIdentity, worker, `star-${i}`));
  }
  const starCards = cardsFromPassports(
    await barePassport(worker),
    ...(await Promise.all(clients.map((identity) => barePassport(identity)))),
  );
  const starVerdicts: AttestationVerdict[] = [];
  for (const attestation of starAttestations) starVerdicts.push(await attestationVerdict(attestation, starCards));
  // Hand the verifier every edge that exists, including the ones about the clients themselves.
  const starRecord = summarizeWorkRecord([starVerdicts[0] as AttestationVerdict], {
    context: starVerdicts.slice(1),
  });
  assert.equal(starRecord.counted, 1);
  assert.equal(starRecord.circular.length, 0);

  // Both farms cost five DIDs and five agreements. One is worth zero, the other five.
  assert.equal(ring.length, clients.length);
});

/**
 * §6. An attestation is not bound to the passport by anything a verifier recomputes. It is bound
 * by `sub`, which stops *resale* to another worker (see the test below), and by nothing that stops
 * *duplication* inside the passport it belongs to. `attachAttestation` dedupes by `jti`; the
 * verification path does not, so a presenter who edits the envelope can carry the same signed
 * attestation as many times as it likes and the work record counts every copy.
 *
 * The report does say "from 1 client(s)", so the client count is honest. The volume is not, and
 * volume is the number a reader takes from "20 counted completion attestations".
 *
 * Correct behaviour: `summarizeWorkRecord` should count distinct `jti` values, and a passport that
 * carries the same attestation twice should say so rather than counting it twice.
 */
test("poc: one signed attestation, carried twenty times, is counted twenty times", async () => {
  const worker = generateAgentIdentity();
  const client = generateAgentIdentity();
  const one = await fakeCompletion(client, worker, "task-once", { price: "250000.00" });
  const passport = await farmPassport({
    worker,
    clients: [client],
    attestations: Array.from({ length: 20 }, () => one),
  });

  const result = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });
  assert.equal(result.work?.present, 20);
  assert.equal(result.work?.valid, 20);
  assert.equal(result.work?.counted, 20);
  // One client, twenty pieces of work that never happened, from one signature.
  assert.equal(new Set(result.work?.attestations.map((entry) => entry.issuer)).size, 1);
  assert.equal(result.checks.find((entry) => entry.id === "work-record")?.status, "pass");
  assert.match(result.work?.explanation[0] ?? "", /20 counted completion attestation\(s\) from 1 client/);
});

/**
 * §7. Paying a counterparty to attest work that never happened, and what the protocol does about
 * it. Nothing. That is documented (§12.5) and it is the right call for a two-party object with no
 * payment rail — but it has an economic consequence the documents do not draw: an attestation is
 * worth exactly one line in a report, because §12.3 caps it at `peer-attested` and `strong`
 * requires `role-attested`. So the market for bought attestations has no buyers, and the market
 * for bought *registrations* has all of them (§1).
 *
 * This test asserts both halves: five purchased attestations for five pieces of work that never
 * happened all verify, the report reads "peer-attested", and the passport is still weak.
 *
 * Correct behaviour: nothing to fix in the protocol, but §12.3 and §12.5 should say that a
 * purchased attestation and an earned one are indistinguishable by construction, so the only
 * thing that can price one is a market the protocol does not have. If attestations are ever meant
 * to carry value, they need something a verifier can check that costs the client money.
 */
test("poc: five purchased attestations for work that never happened verify, and buy nothing", async () => {
  const worker = generateAgentIdentity();
  const clients = Array.from({ length: 5 }, () => generateAgentIdentity());
  const attestations: string[] = [];
  for (let i = 0; i < clients.length; i += 1) {
    // The client sets the price, the outcome and the quality score. Nothing cross-checks any of it.
    attestations.push(
      await fakeCompletion(clients[i] as AgentIdentity, worker, `invented-${i}`, {
        price: "500000.00",
        outcome: "completed",
      }),
    );
  }
  const passport = await farmPassport({ worker, clients, attestations, selfSignedC4: true });
  const result = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });

  assert.equal(result.valid, true);
  assert.equal(result.work?.counted, 5);
  assert.equal(result.work?.bestTrust, "peer-attested");
  // The verdict a relying party acts on does not move.
  assert.equal(result.strength, "weak");
  assert.match(result.headline, /weak identity/);
  // And nothing anywhere records that money moved, or that it did not.
  const serialized = JSON.stringify(result);
  assert.equal(/payment|paid|settled|escrow/i.test(serialized), false);
});

// ---------------------------------------------------------------------------
// 4. Resale: what an attestation is bound to, and what it is not
// ---------------------------------------------------------------------------

/**
 * §8 of the review, and the finding this section was not expecting. Reselling a real client's
 * attestation to another worker **works at the verification layer**. `attachAttestation` refuses
 * an attestation whose `sub` is not the passport's subject, and that refusal is what the design
 * points at — but `attachAttestation` is a helper in the *issuing* path, and a hostile presenter
 * does not call it. `verifyPassport` reads `envelope.attestations` and verifies each entry on its
 * own terms: signature, agreement, `issuer-is-client`, `subject-is-worker`. Every one of those is
 * about the attestation's own embedded agreement, so an attestation about DID X is perfectly valid
 * — and is counted — inside a passport belonging to DID Y.
 *
 * So a worker that never did the work carries somebody else's work record, and the report reads
 * "1 counted completion attestation(s) from 1 client(s)" with no indication that the client, the
 * agreement and the subject of the evidence are all somebody else. The client count is honest; the
 * *subject* of the evidence is not checked at all.
 *
 * Correct behaviour: `work-record` should fail any attestation whose `sub` is not the passport's
 * subject, and `summarizeWorkRecord` should never count one. That is one comparison, in the place
 * the verifier already has both DIDs.
 */
test("an attestation about another DID is refused, not counted in this passport's work record", async () => {
  const realClient = generateAgentIdentity();
  const workerA = generateAgentIdentity();
  const workerB = generateAgentIdentity();
  const real = await fakeCompletion(realClient, workerA, "real-task", { price: "120000.00" });

  // The documented route refuses the resale, and it still does.
  const workerBPassport = await barePassport(workerB);
  assert.throws(() => attachAttestation(workerBPassport, real), /this passport belongs to/);

  // A presenter does not have to use that route: assemble the envelope by hand, with the client's
  // card and the agreement's own worker card, and the work record must still refuse to count work
  // that belongs to workerA.
  const resold = await farmPassport({
    worker: workerB,
    clients: [realClient, workerA],
    attestations: [real],
  });
  const verdict = await verifyBound(resold, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, allowUncheckedRevocation: true });

  assert.equal(verdict.subject?.did, workerB.did);
  assert.equal(verdict.work?.attestations[0]?.subject, workerA.did, "the attestation is about workerA");
  assert.equal(verdict.work?.attestations[0]?.valid, false, "it does not verify for workerB's passport");
  assert.ok(
    verdict.work?.attestations[0]?.checks.some(
      (check) => check.id === "about-this-passport" && check.status === "fail",
    ),
    "the verdict says why: the attestation is about another DID",
  );
  assert.equal(verdict.work?.counted, 0, "no completion attestation is counted");
  assert.equal(verdict.checks.find((entry) => entry.id === "work-record")?.status, "fail");
  assert.equal(verdict.valid, false);

  // And online: a registry that verifies the passport reaches the same verdict.
  const h = await harness();
  try {
    await registerAt(h.registry, workerB, (await homedPassport(h.registry, workerB)).passport, "agent");
    const bound = await assemblePassport({
      subjectDid: workerB.did,
      now: NOW,
      homeRegistry: h.registry.registryDid,
      issuerCards: resold.issuers,
      attestations: [real],
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(workerB, SAMPLE_SCRIBE, NOW),
          issuerDid: workerB.did,
          issuerRole: "agent",
          issuerKey: workerB.keys.verification,
          credentialStatus: statusEntry(h.registry.listId, (await new RegistryClient(h.registry.url).reserve(workerB.did, { identity: workerB, now: NOW })).body.status_list_index as number),
        },
      ],
    });
    const online = (await new RegistryClient(h.registry.url).verify(bound)) as unknown as OnlineFacts;
    assert.equal(online.valid, false, "the registry does not accept the resale either");
  } finally {
    await h.close();
  }
});

/**
 * §8b. Even with that fixed, resale would have no market, because the counterfeit is cheaper than
 * the resale. A client DID is two hashes and one keypair; its attestation is byte-for-byte as
 * valid as a real client's, and no check distinguishes them.
 *
 * Correct behaviour: none needed for the resale itself. What is needed is for the documents to stop
 * implying an attestation is a scarce good. §12.5 says "nothing stops two colluding DIDs from
 * attesting each other"; the missing sentence is that nothing stops one DID, either, and a DID
 * costs nothing.
 */
test("poc: a counterfeit client's attestation is indistinguishable from a real one", async () => {
  const realClient = generateAgentIdentity();
  const workerA = generateAgentIdentity();
  const workerB = generateAgentIdentity();
  const real = await fakeCompletion(realClient, workerA, "real-task", { price: "120000.00" });

  const counterfeitClient = generateAgentIdentity();
  const counterfeit = await fakeCompletion(counterfeitClient, workerB, "real-task", { price: "120000.00" });
  const counterfeitCards = cardsFromPassports(await barePassport(workerB), await barePassport(counterfeitClient));
  const realCards = cardsFromPassports(await barePassport(workerA), await barePassport(realClient));
  const counterfeitVerdict = await attestationVerdict(counterfeit, counterfeitCards);
  const realVerdict = await attestationVerdict(real, realCards);

  assert.equal(counterfeitVerdict.valid, true);
  assert.equal(realVerdict.valid, true);
  assert.equal(counterfeitVerdict.trust, realVerdict.trust);
  assert.deepEqual(
    counterfeitVerdict.checks.map((entry) => `${entry.id}:${entry.status}`),
    realVerdict.checks.map((entry) => `${entry.id}:${entry.status}`),
  );
});

// ---------------------------------------------------------------------------
// 5. Scarcity: the one resource the protocol has, and what it costs to burn it
// ---------------------------------------------------------------------------

/**
 * §9 of the review. A registry's status list is fixed at 131072 bits, a reservation is one bit,
 * `POST /status/reserve` is unauthenticated, a reservation never expires, and no route releases
 * one. Review 1 §6 found that reservations were unbounded and that the 131073rd broke the list;
 * the fix bounded them and answers 507. What the fix did not add is a way to get a bit back, an
 * authentication requirement, or an expiry — and so it turned an outage into a permanent,
 * unauthenticated, zero-cost exhaustion of the registry's only scarce resource.
 *
 * The capacity here is 3 rather than 131072 so the test is cheap; the arithmetic at the real size
 * is 131072 reservations at 120 a minute from one address, about 18 hours, or as long as it takes
 * from a handful of addresses.
 *
 * Correct behaviour: reservations should expire unless a registration follows, or require the
 * operator's token, or be reclaimable by the operator. A registry whose only scarce resource can
 * be consumed for free by anyone, for ever, has no registration policy at all.
 */
test("an unauthenticated party cannot permanently exhaust a registry's registration capacity", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-econ-cap-"));
  let now = new Date(NOW.getTime());
  let registry = await startRegistryServer({
    // Bare reservations: the weaker path on purpose.
    requireSignedReservations: false,
 dir, port: 0, maxRegistrations: 3, now: () => now });
  try {
    const client = new RegistryClient(registry.url);
    for (let i = 0; i < 3; i += 1) {
      const reserved = await client.reserve(generateAgentIdentity().did);
      assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    }
    // The registry is full. Nothing was registered: three reservations by nobody.
    const refused = await client.reserve(generateAgentIdentity().did);
    assert.equal(refused.status, 507);
    // The refusal names the limit that stopped it. It used to name the status list's bits; the list
    // grows in blocks now, so the limit is the live-record bound the operator set (ninth pass).
    assert.match(String(refused.body.error), /which is its limit \(--max-registrations 3\)/);

    // Within the reservation's life the victim cannot reserve either.
    const victim = generateAgentIdentity();
    assert.equal((await client.reserve(victim.did, { identity: victim, now: NOW })).status, 507);

    // A release route exists, and it is the operator's: without the token it refuses, and it does
    // not exist under any other name.
    const unauthenticated = await fetch(`${registry.url}/status/release`, {
      method: "POST",
      body: JSON.stringify({ did: victim.did }),
    });
    assert.equal(unauthenticated.status, 401);
    for (const [method, path] of [
      ["DELETE", "/status/reserve"],
      ["POST", "/status/expire"],
    ] as const) {
      const response = await fetch(`${registry.url}${path}`, { method });
      assert.equal(response.status, 404, `${method} ${path}`);
    }

    // `/health` does not report the reservations, so an operator still sees a healthy registry:
    // the fix is the expiry and the release route, not a new health signal.
    const health = (await (await fetch(`${registry.url}/health`)).json()) as { agents: number; issuers: number };
    assert.deepEqual({ agents: health.agents, issuers: health.issuers }, { agents: 0, issuers: 0 });

    // And it survives a restart: the reservations are in the store, not in memory.
    await registry.close();
    registry = await startRegistryServer({
    // Bare reservations: the weaker path on purpose.
    requireSignedReservations: false,
 dir, port: 0, maxRegistrations: 3, now: () => now });
    assert.equal((await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW })).status, 507);

    // Past the reservation's life they are released, and the victim gets a bit: the denial is
    // temporary, which is the difference between a nuisance and a closed registry.
    now = new Date(NOW.getTime() + 901 * 1000);
    const after = await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW });
    assert.equal(after.status, 200, JSON.stringify(after.body));
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * §10 of the review. Squatting a DID is worth it, and it is not the squatter who pays. Review 2 §5
 * found that the first registration wins for ever and that the holder has no route back; this is
 * the price. The squatter spends one keypair, one reservation and one registration — two `POST`s —
 * and gets the registry's record, the DID document resolution and the `home-binding` answer for a
 * DID it has no key to. The holder spends its identity: its own passport is refused at that
 * registry for ever, and the only remedy is an operator editing the store by hand.
 *
 * Squatting is not a way to acquire anything: the squatter cannot sign as the victim, so its
 * record is worthless to it. It is pure griefing, and griefing is negative-sum, which is exactly
 * why it is cheap and why nobody is paying to stop it. Note also that the record does not say who
 * registered it, so a verifier resolving the DID has no signal that the registrant is not the
 * holder.
 *
 * Correct behaviour: at a minimum, an operator route to clear a record, and a registration record
 * that distinguishes the registrant from the holder (a signed first-registration timestamp, a
 * challenge the holder can answer later). Otherwise the price of an identity at an open registry
 * is "be early", and being early is worth more to an attacker than to an owner.
 *
 * What closed it: R-063 makes a proof of unique possession a condition of registration, and the
 * proof's commitment is bound to the DID in the C1, so a squatter's registration is refused before
 * any record is written. The test below keeps the two-POST measurement and asserts the refusal.
 */
test("poc: squatting a DID costs two POSTs, and R-063 makes those two POSTs buy nothing", async () => {
  const h = await harness();
  try {
    const victim = generateAgentIdentity();
    const squatter = generateAgentIdentity();
    const client = new RegistryClient(h.registry.url);

    // Two calls, with keys the squatter generated a moment ago and a C1 it signed itself. The reservation below is
    // signed by the holder's identity, not the squatter's, because a reservation is a claim the DID's own key makes;
    // the squatter's second call is the registration, and that is the one R-063 refuses.
    const reserved = await client.reserve(victim.did, { identity: victim, now: NOW });
    assert.equal(reserved.status, 200);
    const index = reserved.body.status_list_index as number;
    const squatterPassport = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: h.registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...sampleC1(squatter, SAMPLE_SCRIBE, NOW), did: victim.did },
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: squatter.keys.verification,
          credentialStatus: statusEntry(h.registry.listId, index),
        },
      ],
    });
    const squatterDocument = await didDocumentFromC1({
      c1: { ...sampleC1(squatter, SAMPLE_SCRIBE, NOW), did: victim.did },
      assertionKey: squatter.keys.assertion,
      now: NOW,
      homeRegistry: h.registry.registryDid,
    });

    // This is what the finding above measured: before R-063 the two POSTs above were enough, because nothing in
    // the registration asked the registrant to prove it held the DID's source. The registration now carries a
    // proof of unique possession whose commitment is bound to the DID in the C1, and a squatter cannot make one
    // for entropy it does not hold, so the same two POSTs are refused and write nothing. The finding's remedy -
    // "be early is the price of an identity" - is what R-063 removes; what remains is that a refusal is free.
    const squatted = await client.register({
      passport: squatterPassport,
      didDocument: squatterDocument,
      possession: await registrationPossession({
        passport: squatterPassport,
        identity: { ...squatter, did: victim.did } as AgentIdentity,
        didDocument: squatterDocument,
        homeRegistry: h.registry.registryDid,
        now: NOW,
      }),
    });
    assert.equal(squatted.status, 422, JSON.stringify(squatted.body));
    assert.match(String(squatted.body.error), /proof of unique possession/);
    assert.equal(h.registry.store.get(victim.did), null, "the refused squat wrote nothing");

    // The holder arrives with everything: its own keys, its own passport, its own document, its own proof. The
    // DID it owns is still free, so the squat cost it nothing but the squatter's two calls.
    const victimHomed = await homedPassport(h.registry, victim);
    const registered = await registerAt(h.registry, victim, victimHomed.passport, "agent");
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // And its passport verifies at its own home, because the record there is its own.
    const verdict = (await client.verify(victimHomed.passport)) as unknown as OnlineFacts;
    assert.equal(verdict.valid, true, JSON.stringify(verdict.registry));
  } finally {
    await h.close();
  }
});

// ---------------------------------------------------------------------------
// The three levels: known, attested, accepted (SPEC 14.5)
// ---------------------------------------------------------------------------

interface LevelFacts {
  registry: {
    issuers: { did: string; level: string; attested_by: string[] }[];
    attested: boolean;
    accepted: boolean;
  };
}

async function levelsWorld(vouchBudget?: number) {
  const h = await harness(vouchBudget !== undefined ? { vouchBudget } : {});
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const issuerHomed = await homedPassport(h.registry, issuer);
  assert.equal((await registerAt(h.registry, issuer, issuerHomed.passport, "issuer")).status, 201);
  const issuerWithCard = Object.assign(issuer, { card: issuerHomed.passport.credentials.C1_core_identity as string });
  const agentHomed = await homedPassport(h.registry, agent);
  const passport = await threeHatPassport({
    registry: h.registry,
    agent,
    index: agentHomed.index,
    issuer,
    issuerCard: await card(issuer, "Three Hats Ltd"),
    shipCard: false,
  });
  assert.equal((await registerAt(h.registry, agent, passport, "agent")).status, 201);
  const client = new RegistryClient(h.registry.url);
  const facts = async (accepted?: string[]) =>
    (await client.verify(passport, accepted ? { acceptedAttesters: accepted } : {})) as unknown as LevelFacts;
  // A vouch commits to the voucher's own card now, so every voucher carries the C1 it registered
  // with - the same credential the registry holds for it.
  const newVoucher = async () => {
    const voucher = generateAgentIdentity();
    const homed = await homedPassport(h.registry, voucher);
    assert.equal((await registerAt(h.registry, voucher, homed.passport, "agent")).status, 201);
    const card = homed.passport.credentials.C1_core_identity as string;
    return Object.assign(voucher, { card }) as typeof voucher & { card: string };
  };
  return { h, client, issuer: issuerWithCard, facts, newVoucher };
}

test("registration alone is known, not attested: it claims nothing", async () => {
  const w = await levelsWorld();
  try {
    const facts = await w.facts();
    assert.equal(facts.registry.issuers.find((entry) => entry.did === w.issuer.did)?.level, "known");
    assert.deepEqual(facts.registry.issuers.find((entry) => entry.did === w.issuer.did)?.attested_by, []);
    assert.equal(facts.registry.attested, false);
    assert.equal(facts.registry.accepted, false);
  } finally {
    await w.h.close();
  }
});

test("a vouch from a registered party makes an issuer attested, and accepted only under the verifier's own list", async () => {
  const w = await levelsWorld();
  try {
    const voucher = await w.newVoucher();
    const vouch = await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: w.issuer.did, role: "guild", now: NOW });
    assert.equal((await w.client.vouch(vouch)).status, 201);

    const attested = await w.facts();
    assert.equal(attested.registry.issuers.find((entry) => entry.did === w.issuer.did)?.level, "attested");
    assert.deepEqual(attested.registry.issuers.find((entry) => entry.did === w.issuer.did)?.attested_by, [voucher.did]);
    assert.equal(attested.registry.attested, true);
    assert.equal(attested.registry.accepted, false, "the registry's default list is itself, not this voucher");

    // A caller naming that voucher cannot widen the registry's policy. Before the twelfth pass it
    // could: the body's `accepted_attesters` replaced the operator's list outright, so the party
    // being verified named its own voucher and turned accepted:false into accepted:true.
    const widened = await w.facts([voucher.did]);
    assert.equal(widened.registry.issuers.find((entry) => entry.did === w.issuer.did)?.level, "attested");
    assert.equal(widened.registry.accepted, false, "a caller cannot widen the operator's attester policy");
    const answered = widened as unknown as {
      accepted_attesters: string[];
      accepted_attesters_source: string;
      accepted_attesters_policy: string[];
    };
    assert.deepEqual(answered.accepted_attesters, [], "the narrowed set is the intersection, and the operator accepts only itself");
    assert.equal(answered.accepted_attesters_source, "caller-narrowed-by-policy");
    assert.deepEqual(answered.accepted_attesters_policy, [w.h.registry.registryDid], "the policy that decided is the operator's");

    // A caller naming somebody the operator already accepts keeps that name: narrowing, not replacing.
    const same = await w.facts([w.h.registry.registryDid]);
    assert.equal(
      (same as unknown as { accepted_attesters_source: string }).accepted_attesters_source,
      "caller-narrowed",
    );
    // And a caller naming a stranger changes nothing about the level.
    const other = await w.facts([generateAgentIdentity().did]);
    assert.equal(other.registry.issuers.find((entry) => entry.did === w.issuer.did)?.level, "attested");
  } finally {
    await w.h.close();
  }
});

test("an unregistered party, a self-vouch and a forged vouch attest nothing", async () => {
  const w = await levelsWorld();
  try {
    const stranger = generateAgentIdentity();
    const strangerCard = await card(stranger, "A Stranger");
    const fromStranger = await issueIssuerVouch({ voucher: stranger, voucherCard: strangerCard, subjectDid: w.issuer.did, now: NOW });
    assert.equal((await w.client.vouch(fromStranger)).status, 422, "only a registered DID may vouch");
    const selfVouch = await issueIssuerVouch({ voucher: w.issuer, voucherCard: w.issuer.card, subjectDid: w.issuer.did, now: NOW });
    assert.equal((await w.client.vouch(selfVouch)).status, 422, "a DID cannot vouch for itself");
    const voucher = await w.newVoucher();
    const forged = (await issueIssuerVouch({ voucher: stranger, voucherCard: strangerCard, subjectDid: w.issuer.did, now: NOW })).replace(
      /^[^.]+\.[^.]+/,
      (await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: w.issuer.did, now: NOW })).split(".").slice(0, 2).join("."),
    );
    assert.equal((await w.client.vouch(forged)).status, 422, "a vouch signed by someone else does not verify");
    assert.equal((await w.facts()).registry.attested, false);
  } finally {
    await w.h.close();
  }
});

test("a vouch spends a budget that does not refill", async () => {
  const w = await levelsWorld(1);
  try {
    const voucher = await w.newVoucher();
    assert.equal((await w.client.vouch(await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: w.issuer.did, now: NOW }))).status, 201);
    const second = generateAgentIdentity();
    assert.equal((await registerAt(w.h.registry, second, (await homedPassport(w.h.registry, second)).passport, "issuer")).status, 201);
    const over = await w.client.vouch(await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: second.did, now: NOW }));
    assert.equal(over.status, 403);
    assert.match(String(over.body.error), /spent its budget/);
  } finally {
    await w.h.close();
  }
});

test("a vouch for an issuer that is later revoked is a permanent strike, and a struck voucher attests nobody", async () => {
  const w = await levelsWorld();
  try {
    const voucher = await w.newVoucher();
    assert.equal((await w.client.vouch(await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: w.issuer.did, now: NOW }))).status, 201);
    assert.equal((await w.facts()).registry.attested, true);
    assert.equal((await w.client.revoke(w.issuer.did, w.h.registry.store.adminToken)).status, 200);

    // The voucher cannot vouch for anyone else any more, and the standing is on the record.
    const next = generateAgentIdentity();
    assert.equal((await registerAt(w.h.registry, next, (await homedPassport(w.h.registry, next)).passport, "issuer")).status, 201);
    const again = await w.client.vouch(await issueIssuerVouch({ voucher, voucherCard: voucher.card, subjectDid: next.did, now: NOW }));
    assert.equal(again.status, 403);
    assert.match(String(again.body.error), /strike/);
    const record = JSON.parse((await httpRequest(`${w.h.registry.url}/vouches/${w.issuer.did}`)).body) as {
      vouches: { voucher_strikes: number }[];
    };
    assert.equal(record.vouches[0]?.voucher_strikes, 1);
  } finally {
    await w.h.close();
  }
});

test("the registry operator's own vouch is the anchor, and is accepted by default", async () => {
  const w = await levelsWorld();
  try {
    assert.equal((await w.client.vouchAnchor(w.issuer.did, "wrong-token")).status, 401);
    assert.equal((await w.client.vouchAnchor(w.issuer.did, w.h.registry.store.adminToken, "guild")).status, 201);
    const facts = await w.facts();
    assert.equal(facts.registry.issuers.find((entry) => entry.did === w.issuer.did)?.level, "accepted");
    assert.equal(facts.registry.accepted, true);
  } finally {
    await w.h.close();
  }
});
