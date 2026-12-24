// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The nine attacks in `docs/SECURITY-REVIEW.md`, re-run as attacks that must now fail.
 *
 * `test/security-review.test.ts` on the `security-review` branch is written the other way round:
 * it makes each attack succeed, so the review's claims can be replayed. These tests are the same
 * attacks with the assertion flipped, and they are the acceptance test for the fixes: if one of
 * them passes, the attack works again.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  attachAttestation,
  createWorkAgreement,
  credentialsHash,
  decodeLayerCredential,
  didDocumentForRegistration,
  didDocumentFromC1,
  generateAgentIdentity,
  issueCompletionAttestation,
  issueLayerCredential,
  issueStatusListCredential,
  issueTierCredential,
  MemoryStatusListFetcher,
  RegistryClient,
  renewPassport,
  registrationPossession,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  SAMPLE_SCRIBE,
  signWorkAgreement,
  statusEntry,
  verifyPassport,
  verifyTierCredential,
  type AgentIdentity,
  type C1CoreIdentity,
  type LayerInput,
  type PassportEnvelope,
  type RunningRegistry,
  type WorkTerms,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(
  body: (registry: RunningRegistry) => Promise<T>,
  options: { maxRegistrations?: number } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-fixes-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
  });
  try {
    return await body(registry);
  } finally {
    // Bounded, and the reason is a real one: `server.close()` waits for open connections, and a
    // keep-alive socket the registry is holding keeps that promise pending until the socket ends.
    // Under load this file timed out at the runner's own limit twice with no failing assertion,
    // which is a test waiting on something unbounded rather than a flake (tenth pass).
    await within(registry.close(), 15_000, `the registry on ${dir} did not close within 15s`);
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Fail a test that would otherwise wait for ever, naming what it was waiting for. */
async function within<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(what)), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function cardPayloadFor(did: string, keys: AgentIdentity): C1CoreIdentity {
  return { ...sampleC1(keys, SAMPLE_SCRIBE, NOW), did };
}

async function forgedCardFor(did: string, attacker: AgentIdentity): Promise<string> {
  return issueLayerCredential({
    layer: "C1_core_identity",
    payload: cardPayloadFor(did, attacker),
    subjectDid: did,
    issuerDid: did,
    issuerRole: "agent",
    issuerKey: attacker.keys.verification,
    now: NOW,
  });
}

async function passportFor(
  registry: RunningRegistry,
  identity: AgentIdentity,
  extraLayers: LayerInput[] = [],
  issuerCards: Record<string, string> = {},
): Promise<{ passport: PassportEnvelope; index: number }> {
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    issuerCards,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
      ...extraLayers,
    ],
  });
  return { passport, index };
}

async function registerAt(
  registry: RunningRegistry,
  passport: PassportEnvelope,
  identity: AgentIdentity,
  extra: { kind?: "agent" | "issuer"; issuerRole?: string } = {},
): Promise<{ status: number; body: Record<string, unknown> }> {
  // The proof of possession names the role, so the document has to be built with the same one.
  const didDocument = await didDocumentForRegistration(passport, identity, NOW, {
    ...(extra.kind ? { kind: extra.kind } : {}),
    ...(extra.issuerRole ? { issuerRole: extra.issuerRole } : {}),
  });
  return await new RegistryClient(registry.url).register({
    passport,
    didDocument,
    identity,
    ...(extra.kind ? { kind: extra.kind } : {}),
    ...(extra.issuerRole ? { issuerRole: extra.issuerRole as never } : {}),
  });
}

// 1. A forged issuer card must not make a self-made passport strong.
test("a forged issuer card is refused, not trusted", async () => {
  const attacker = generateAgentIdentity();
  const victimGuild = generateAgentIdentity().did;
  const fakeCard = await forgedCardFor(victimGuild, attacker);
  const passport = await assemblePassport({
    subjectDid: attacker.did,
    now: NOW,
    issuerCards: { [victimGuild]: fakeCard },
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(attacker, SAMPLE_SCRIBE, NOW),
        issuerDid: attacker.did,
        issuerRole: "agent",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, victimGuild),
        issuerDid: victimGuild,
        issuerRole: "guild",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C3_security_record",
        payload: sampleC3(NOW),
        issuerDid: victimGuild,
        issuerRole: "guard",
        issuerKey: attacker.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: victimGuild,
        issuerRole: "registry",
        issuerKey: attacker.keys.verification,
      },
    ],
  });
  const result = await verifyPassport(passport, { now: NOW });
  // The forged card is self-consistent - its signature verifies against the key it carries - so
  // the passport is still structurally valid. What it cannot be is strong: a card the presenter
  // shipped says nothing about the DID it names.
  assert.notEqual(result.strength, "strong", result.headline);
  const c2 = result.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.notEqual(c2?.trust, "role-attested");
  // The card is self-consistent - its signature does verify against the key it carries - so the
  // fix is not "the signature fails". It is that a card the presenter shipped proves nothing
  // about the DID it names, so the layer cannot be worth more than peer-attested.
  const sourceCheck = c2?.checks.find((check) => check.id === "issuer-card-source");
  assert.equal(sourceCheck?.status, "skipped", JSON.stringify(c2?.checks));
});

// 2. A registry's own card for a registered issuer must beat the presenter's.
test("a registry uses its own card for a registered issuer and reports the conflict", async () => {
  await withRegistry(async (registry) => {
    const guild = generateAgentIdentity();
    const realGuild = await passportFor(registry, guild);
    const registration = await registerAt(registry, realGuild.passport, guild, {
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.equal(registration.status, 201, JSON.stringify(registration.body));

    const attacker = generateAgentIdentity();
    const fakeCard = await forgedCardFor(guild.did, attacker);
    const built = await passportFor(
      registry,
      attacker,
      [
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
          issuerDid: guild.did,
          issuerRole: "guild",
          issuerKey: attacker.keys.verification,
        },
      ],
      { [guild.did]: fakeCard },
    );
    // Registration itself now refuses it: the registry swaps in the guild's real card, the C2
    // layer stops verifying against it, and the passport does not register at all.
    const registered = await registerAt(registry, built.passport, attacker);
    assert.equal(registered.status, 422, JSON.stringify(registered.body));
    assert.match(String(registered.body.error), /passport does not verify/);
    const refused = (await new RegistryClient(registry.url).verify(built.passport)) as {
      valid: boolean;
      offline: { strength: string };
    };
    assert.equal(refused.valid, false);
    assert.notEqual(refused.offline.strength, "strong");
  });
});

// 3. Nobody can replace a registration they do not hold the key for.
test("a registration cannot be taken over by a party without the DID's key", async () => {
  await withRegistry(async (registry) => {
    const victim = generateAgentIdentity();
    const victimPassport = await passportFor(registry, victim);
    assert.equal((await registerAt(registry, victimPassport.passport, victim)).status, 201);

    const attacker = generateAgentIdentity();
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: cardPayloadFor(victim.did, attacker),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: attacker.keys.verification,
          credentialStatus: statusEntry(registry.listId, victimPassport.index),
        },
      ],
    });
    const document = await didDocumentFromC1({
      c1: cardPayloadFor(victim.did, attacker),
      assertionKey: attacker.keys.assertion,
      now: NOW,
      homeRegistry: registry.registryDid,
      passportHash: forged.passport_meta.passport_hash,
    });
    // The attacker signs a possession proof of their own: it verifies, and it is still not an
    // authorisation, because the key it names is not the one the record is registered under.
    const takeover = await new RegistryClient(registry.url).register({
      passport: forged,
      didDocument: document,
      identity: { ...attacker, did: victim.did } as never,
    });
    assert.equal(takeover.status, 409, JSON.stringify(takeover.body));
    assert.match(String(takeover.body.error), /already registered/);

    const after = await new RegistryClient(registry.url).document(victim.did);
    assert.ok(
      after?.verificationMethod.some(
        (key) => key.publicKeyMultibase === victim.keys.verification.publicKeyMultibase,
      ),
      "resolution still answers with the holder's key",
    );
    const victimVerdict = (await new RegistryClient(registry.url).verify(victimPassport.passport)) as {
      valid: boolean;
      registry: { credentials_match: boolean };
    };
    assert.equal(victimVerdict.registry.credentials_match, true);
    assert.equal(victimVerdict.valid, true, "the holder is not locked out of its own identity");
  });
});

// 4. A status list the subject signed about itself is not a revocation check.
test("a deactivated agent cannot verify against a status list it signed itself", async () => {
  await withRegistry(async (registry) => {
    const agent = generateAgentIdentity();
    const built = await passportFor(registry, agent);
    assert.equal((await registerAt(registry, built.passport, agent)).status, 201);
    assert.equal(
      (await new RegistryClient(registry.url).deactivate(agent.did, registry.store.adminToken, "gone")).status,
      200,
    );

    const ownListId = "http://attacker.example/statuslist";
    const ownList = await issueStatusListCredential({
      serial: 1,
      issuerDid: agent.did,
      issuerKey: agent.keys.verification,
      id: ownListId,
      size: 64,
      revoked: [],
      now: NOW,
    });
    const renewed = await renewPassport({
      previous: built.passport,
      c1: sampleC1(agent, SAMPLE_SCRIBE, NOW),
      identity: agent,
      now: NOW,
      credentialStatus: statusEntry(ownListId, 0),
    });
    const bypass = await verifyPassport(renewed, {
      now: NOW,
      statusLists: new MemoryStatusListFetcher({ [ownListId]: ownList }),
    });
    assert.equal(bypass.valid, false, "a subject's own list clears nothing");
    const statusCheck = bypass.checks.find((check) => check.id === "status-list");
    assert.notEqual(statusCheck?.status, "pass", JSON.stringify(bypass.checks));
  });
});

// 5. A work record added after registration breaks the binding.
test("a forged work record on a registered passport no longer matches the binding", async () => {
  await withRegistry(async (registry) => {
    const worker = generateAgentIdentity();
    const built = await passportFor(registry, worker);
    assert.equal((await registerAt(registry, built.passport, worker)).status, 201);

    const client = generateAgentIdentity();
    const terms: WorkTerms = {
      client_did: client.did,
      worker_did: worker.did,
      task: { task_id: "task-2026-0042", title: "audit", description: "audit the thing" },
      acceptance_criteria: ["done"],
      price: { amount: "10", currency: "USD" },
      deadline: "2026-12-20T00:00:00.000Z",
      created_at: "2026-12-01T00:00:00.000Z",
    };
    let agreement = createWorkAgreement(terms);
    agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
    agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
    const attestation = await issueCompletionAttestation({
      agreement,
      clientDid: client.did,
      clientKey: client.keys.verification,
      now: NOW,
    });
    const clientCard = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(client, SAMPLE_SCRIBE, NOW),
      subjectDid: client.did,
      issuerDid: client.did,
      issuerRole: "agent",
      issuerKey: client.keys.verification,
      now: NOW,
    });
    const augmented = attachAttestation(built.passport, attestation, { cards: { [client.did]: clientCard } });
    assert.notEqual(
      credentialsHash(augmented),
      credentialsHash(built.passport),
      "the binding covers the work record",
    );
    const verdict = (await new RegistryClient(registry.url).verify(augmented)) as {
      valid: boolean;
      registry: { credentials_match: boolean };
    };
    assert.equal(verdict.registry.credentials_match, false);
    assert.equal(verdict.valid, false);
  });
});

// 6. A malformed passport gets a verdict, not an exception.
test("a credential with no iat gets INVALID rather than a thrown RangeError", async () => {
  const agent = generateAgentIdentity();
  const c1 = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(agent, SAMPLE_SCRIBE, NOW),
    subjectDid: agent.did,
    issuerDid: agent.did,
    issuerRole: "agent",
    issuerKey: agent.keys.verification,
    now: NOW,
  });
  // Strip `iat`/`nbf`/`exp` from the credential's payload and keep its signature: the signature
  // no longer covers it, which the verifier reports as a failed layer rather than throwing.
  const [header, payload, signature] = c1.split(".");
  const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as Record<string, unknown>;
  delete decoded.iat;
  delete decoded.nbf;
  delete decoded.exp;
  const stripped = `${header}.${Buffer.from(JSON.stringify(decoded)).toString("base64url")}.${signature}`;
  const passport = {
    seshat_passport_version: "0.3",
    passport_meta: {
      seshat_version: "0.3",
      schema_did: "urn:seshat:schema:passport:v0.3",
      issued_at: NOW.toISOString(),
      last_updated: NOW.toISOString(),
      valid_until: NOW.toISOString(),
      issuing_registry: null,
      passport_hash: "0".repeat(64),
      previous_version_hash: null,
      revocation_status: "active",
      revocation_registry: null,
    },
    credentials: { C1_core_identity: stripped },
    issuers: {},
    attestations: [],
    update_proof: null,
    creator_attestation: null,
  };
  const result = await verifyPassport(passport as never, { now: NOW });
  assert.equal(result.valid, false);
  assert.ok(result.checks.length > 0, "the verifier answered with checks, not an exception");
});

// 7. Reservations stop at the list's capacity, cleanly.
test("a full registry refuses a reservation instead of publishing a list that throws", async () => {
  await withRegistry(
    async (registry) => {
      const first = generateAgentIdentity();
      const second = generateAgentIdentity();
      const third = generateAgentIdentity();
      const client = new RegistryClient(registry.url);
      assert.equal((await client.reserve(first.did, { identity: first, now: NOW })).status, 200);
      assert.equal((await client.reserve(second.did, { identity: second, now: NOW })).status, 200);
      const refused = await client.reserve(third.did, { identity: third, now: NOW });
      assert.equal(refused.status, 507, JSON.stringify(refused.body));
      assert.equal(refused.body.capacity, 2);
      // Every index handed out still has a bit in the list the registry publishes.
      const list = await fetch(`${registry.url}/statuslist`);
      assert.equal(list.status, 200);
      const issued = await client.reserve(first.did, { identity: first, now: NOW });
      assert.equal(issued.status, 200, "a DID that already holds a bit is not refused");
    },
    { maxRegistrations: 2 },
  );
});

// 8. A tier credential is only worth the authority's real key.
test("a tier credential signed by a key the authority does not hold is refused", async () => {
  const attacker = generateAgentIdentity();
  const authority = generateAgentIdentity();
  const worker = generateAgentIdentity();
  // The authority's card, as its own passport carries it: the real key archive.
  const realCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(authority, SAMPLE_SCRIBE, NOW),
    subjectDid: authority.did,
    issuerDid: authority.did,
    issuerRole: "agent",
    issuerKey: authority.keys.verification,
    now: NOW,
  });
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: attacker.keys.verification,
    workerDid: worker.did,
    clientDid: attacker.did,
    tier: "platinum",
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: realCard } },
    expectedSubject: worker.did,
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(verdict.valid, false, "a key the authority never held cannot vouch for a tier");
  assert.notEqual(verdict.tier, "platinum");
  // The residual, stated rather than hidden: `ctx.cards` is trusted input. A caller that passes
  // a card it did not get from the authority is trusting the party that handed it over, and no
  // amount of signature checking inside this function can tell that card from a real one,
  // because a did:seshat identifier commits to entropy and not to a key.
});

// 9. A passport cannot make a registry fetch a URL of its choosing.
test("POST /verify does not fetch a status list from an origin the passport chose", async () => {
  const hits: string[] = [];
  const listener = createServer((request, response) => {
    hits.push(request.url ?? "");
    response.writeHead(404);
    response.end("no");
  });
  await within(
    listenForTest(listener),
    10_000,
    "the listener did not start within 10s",
  );
  const address = listener.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    await withRegistry(async (registry) => {
      const attacker = generateAgentIdentity();
      const elsewhere = generateAgentIdentity().did;
      const internal = `http://127.0.0.1:${port}/latest/meta-data/iam/security-credentials/`;
      const passport = await assemblePassport({
        subjectDid: attacker.did,
        now: NOW,
        homeRegistry: elsewhere,
        layers: [
          {
            layer: "C1_core_identity",
            payload: sampleC1(attacker, SAMPLE_SCRIBE, NOW),
            issuerDid: attacker.did,
            issuerRole: "agent",
            issuerKey: attacker.keys.verification,
            credentialStatus: statusEntry(internal, 0),
          },
        ],
      });
      await new RegistryClient(registry.url).verify(passport);
      assert.deepEqual(hits, [], "the registry did not make the request the passport asked for");
    });
  } finally {
    // `close()` waits for connections to end, so a socket the registry left open would hold this
    // callback for ever. Close them, then bound the wait anyway.
    (listener as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
    await within(
      closeServerForTest(listener),
      10_000,
      "the listener did not close within 10s",
    );
  }
});

// 3b. Ninth pass: the takeover above, done properly. The attacker never touches a victim key; it
//     ships a C1 of its own for the victim's DID that retires the record's key and names its own as
//     the successor, and the successor path accepted it because the retired entry was matched by
//     key id and the presented card was taken at its word.
test("a self-issued card cannot hand a DID's key to a successor the record never named", async () => {
  await withRegistry(async (registry) => {
    const victim = generateAgentIdentity();
    const victimPassport = await passportFor(registry, victim);
    assert.equal((await registerAt(registry, victimPassport.passport, victim)).status, 201);

    const attacker = generateAgentIdentity();
    const attackerVerification = { ...attacker.keys.verification, keyId: "verification-2" };
    const base = sampleC1(attacker, SAMPLE_SCRIBE, NOW);
    // The presented card: the victim's DID, the attacker's keys, and an archive that retires the
    // record's verification key and promotes the attacker's key to the same role one generation up.
    const forgedPayload: C1CoreIdentity = {
      ...base,
      did: victim.did,
      cryptographic_keys: {
        ...base.cryptographic_keys,
        verification_key: {
          ...base.cryptographic_keys.verification_key,
          public_key_multibase: attacker.keys.verification.publicKeyMultibase,
        },
      },
      key_archive: [
        {
          key_id: "verification-1",
          role: "verification",
          type: "Ed25519VerificationKey2020",
          public_key_multibase: victim.keys.verification.publicKeyMultibase,
          active_from: new Date(NOW.getTime() - 86_400_000).toISOString(),
          active_until: new Date(NOW.getTime() - 3_600_000).toISOString(),
          revoked_at: null,
        },
        {
          key_id: "verification-2",
          role: "verification",
          type: "Ed25519VerificationKey2020",
          public_key_multibase: attacker.keys.verification.publicKeyMultibase,
          active_from: new Date(NOW.getTime() - 3_600_000).toISOString(),
          active_until: null,
          revoked_at: null,
        },
        ...base.key_archive.filter((entry) => entry.role !== "verification"),
      ],
    };
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: forgedPayload,
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: attackerVerification,
          credentialStatus: statusEntry(registry.listId, victimPassport.index),
        },
      ],
    });
    const document = await didDocumentFromC1({
      c1: forgedPayload,
      assertionKey: attacker.keys.assertion,
      now: NOW,
      homeRegistry: registry.registryDid,
      passportHash: forged.passport_meta.passport_hash,
    });
    const possession = await registrationPossession({
      passport: forged,
      identity: { ...attacker, did: victim.did, keys: { ...attacker.keys, verification: attackerVerification } },
      didDocument: document,
      homeRegistry: registry.registryDid,
      now: NOW,
    });

    const takeover = await new RegistryClient(registry.url).register({
      passport: forged,
      didDocument: document,
      possession,
    });
    assert.equal(takeover.status, 409, JSON.stringify(takeover.body));
    assert.match(String(takeover.body.error), /already registered/);

    const after = await new RegistryClient(registry.url).document(victim.did);
    assert.ok(
      after?.verificationMethod.some((key) => key.publicKeyMultibase === victim.keys.verification.publicKeyMultibase),
      "resolution still answers with the holder's key",
    );
    const verdict = (await new RegistryClient(registry.url).verify(victimPassport.passport)) as {
      valid: boolean;
      registry: { credentials_match: boolean };
    };
    assert.equal(verdict.valid, true, "the holder is not locked out of its own identity");
  });
});
