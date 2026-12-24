// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The attacks in `docs/SECURITY-REVIEW-2.md`, re-run as attacks that must now fail.
 *
 * `test/security-review-2.test.ts` on the `security-review-2` branch is written the other way
 * round: each test there makes the attack succeed. These are the same attacks with the assertion
 * flipped, and they are the acceptance test for the fixes.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { CompactSign, importJWK } from "jose";
import {
  assemblePassport,
  canonicalize,
  didDocumentForRegistration,
  didDocumentFromC1,
  generateAgentIdentity,
  hashOf,
  issueLayerCredential,
  monitorRegistries,
  registrationPossession,
  RegistryClient,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  statusEntry,
  verifyEquivocationProof,
  verifyFederatedPassport,
  verifyRegistrationPossession,
  type AgentIdentity,
  type EquivocationProof,
  type PassportEnvelope,
  type RegistryEndpoint,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

function endpointOf(registry: RunningRegistry): RegistryEndpoint {
  return { did: registry.registryDid, url: registry.url };
}

async function registerHere(registry: RunningRegistry, identity: AgentIdentity): Promise<PassportEnvelope> {
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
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
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const registered = await client.register({ passport, didDocument: document, identity });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return passport;
}

async function withRegistry<T>(
  body: (registry: RunningRegistry) => Promise<T>,
  options: { trust?: RegistryEndpoint[] } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-review2-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    ...(options.trust ? { trust: options.trust } : {}),
  });
  try {
    return await body(registry);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

// 1. A throwaway registry's own log entry is not evidence about somebody else's DID.
test("a stranger's log entry cannot manufacture an equivocation proof", async () => {
  const victim = generateAgentIdentity();
  const dir = mkdtempSync(join(tmpdir(), "seshat-review2-honest-"));
  const honourRegistry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  const honour = await (async () => {
    const passport = await registerHere(honourRegistry, victim);
    const entry = (await (await fetch(`${honourRegistry.url}/log`)).json()) as {
      entries: { index: number; entry: Record<string, unknown>; leaf: string }[];
      head: string;
      root: string;
      tree_size: number;
    };
    return { registry: honourRegistry, passport, entry };
  })();

  // A registry the victim has nothing to do with, with a log entry saying it registered the DID.
  const attacker = generateAgentIdentity();
  const { merkleRoot, leafHash, auditPath, signTreeHead } = await import("../src/log.js");
  const forgedEntry = {
    type: "registration" as const,
    registry: attacker.did,
    did: victim.did,
    at: NOW.toISOString(),
    kind: "agent" as const,
    home_registry: attacker.did,
    credentials_hash: "f".repeat(64),
  };
  const leaves = [leafHash(forgedEntry)];
  const head = await signTreeHead({
    registryDid: attacker.did,
    key: attacker.keys.verification,
    treeSize: 1,
    root: merkleRoot(leaves),
    now: NOW,
  });
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(attacker, SAMPLE_SCRIBE, NOW),
    subjectDid: attacker.did,
    issuerDid: attacker.did,
    issuerRole: "agent",
    issuerKey: attacker.keys.verification,
    now: NOW,
  });
  const listener = createServer((request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    if (request.url?.endsWith("/card")) return response.end(JSON.stringify({ c1_credential: card }));
    // It has no record for the victim, which is the point: a log entry alone is not a registration.
    return response.end(JSON.stringify({ error: "notFound" }));
  });
  await listenForTest(listener);
  const address = listener.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    const honest = honour.entry.entries[0] as { index: number; entry: Record<string, unknown>; leaf: string };
    const proof = {
      type: "SeshatEquivocationProof",
      did: victim.did,
      claims: [
        {
          registry: honour.registry.registryDid,
          url: honour.registry.url,
          tree_head: honour.entry.head,
          tree_size: honour.entry.tree_size,
          root: honour.entry.root,
          index: honest.index,
          entry: honest.entry,
          audit_path: auditPath(honest.index, [honest.leaf]),
        },
        {
          registry: attacker.did,
          url: `http://127.0.0.1:${port}`,
          tree_head: head,
          tree_size: 1,
          root: merkleRoot(leaves),
          index: 0,
          entry: forgedEntry,
          audit_path: auditPath(0, leaves),
        },
      ],
    } as unknown as EquivocationProof;

    // On its own terms the proof does not hold: the attacker's registry has no such record.
    const alone = await verifyEquivocationProof(proof, { now: NOW });
    assert.equal(alone.valid, false);
    assert.match(alone.errors.join(" "), /holds no record|not the registration/);

    // And a verifier that trusts only the victim's registry does not even look at it.
    const verdict = (await new RegistryClient(honour.registry.url).verifyWithEvidence(honour.passport, [
      proof,
    ])) as { valid: boolean; evidence: { refused: boolean; checks: { id: string; status: string }[] } };
    assert.equal(verdict.valid, true, "an honest passport stays valid");
    assert.equal(verdict.evidence.refused, false);
    assert.notEqual(verdict.evidence.checks.find((check) => check.id === "equivocation")?.status, "fail");
  } finally {
    await closeServerForTest(listener);
    await honourRegistry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// 2. A captured possession proof cannot be replayed with another document or role.
test("a captured possession proof cannot re-register a DID with another document", async () => {
  await withRegistry(async (registry) => {
    const victim = generateAgentIdentity();
    const client = new RegistryClient(registry.url);
    const reserved = await client.reserve(victim.did, { identity: victim, now: NOW });
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(victim, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: victim.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, victim, NOW);
    assert.equal((await client.register({ passport, didDocument: document, identity: victim })).status, 201);
    const captured = (document as unknown as { seshat_possession: string }).seshat_possession;

    // The attacker holds the proof, not the key, and brings a document and a role of their own.
    const attacker = generateAgentIdentity();
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...sampleC1(attacker, SAMPLE_SCRIBE, NOW), did: victim.did },
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: attacker.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const forgedDocument = await didDocumentFromC1({
      c1: { ...sampleC1(attacker, SAMPLE_SCRIBE, NOW), did: victim.did },
      assertionKey: attacker.keys.assertion,
      now: NOW,
      homeRegistry: registry.registryDid,
      passportHash: forged.passport_meta.passport_hash,
    });
    const takeover = await client.register({
      passport: forged,
      didDocument: forgedDocument,
      possession: captured,
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.notEqual(takeover.status, 201, JSON.stringify(takeover.body));

    const after = await client.document(victim.did);
    assert.ok(
      after?.verificationMethod.some((key) => key.publicKeyMultibase === victim.keys.verification.publicKeyMultibase),
      "resolution still answers with the holder's key",
    );
  });
});

// 2b. The statement itself refuses a document, a kind and a role it does not name.
test("a possession proof only authorises the document, kind and role it names", async () => {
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
    ],
  });
  const document = { id: identity.did, other: "one" };
  const possession = await registrationPossession({
    passport,
    identity,
    didDocument: document,
    kind: "agent",
    issuerRole: null,
    now: NOW,
  });
  const card = passport.credentials.C1_core_identity as string;
  const good = await verifyRegistrationPossession({
    possession,
    did: identity.did,
    passport,
    authorizingCard: card,
    didDocument: document,
    kind: "agent",
    issuerRole: null,
    now: NOW,
  });
  assert.equal(good.valid, true, good.errors.join("; "));

  const otherDocument = await verifyRegistrationPossession({
    possession,
    did: identity.did,
    passport,
    authorizingCard: card,
    didDocument: { id: identity.did, other: "two" },
    now: NOW,
  });
  assert.equal(otherDocument.valid, false);
  assert.match(otherDocument.errors.join(" "), /different DID document/);

  const otherRole = await verifyRegistrationPossession({
    possession,
    did: identity.did,
    passport,
    authorizingCard: card,
    didDocument: document,
    kind: "issuer",
    issuerRole: "guild",
    now: NOW,
  });
  assert.equal(otherRole.valid, false);

  // A statement dated in the future authorises nothing.
  const future = await registrationPossession({
    passport,
    identity,
    didDocument: document,
    now: new Date(NOW.getTime() + 3600_000),
  });
  const fromTheFuture = await verifyRegistrationPossession({
    possession: future,
    did: identity.did,
    passport,
    authorizingCard: card,
    didDocument: document,
    now: NOW,
  });
  assert.equal(fromTheFuture.valid, false);
  assert.match(fromTheFuture.errors.join(" "), /in the future/);
});

// 3. Federation does not forget that issuers have to be known.
test("a passport refused at its home for an unknown issuer is refused through a trust list too", async () => {
  const dirA = mkdtempSync(join(tmpdir(), "seshat-review2-home-"));
  const dirB = mkdtempSync(join(tmpdir(), "seshat-review2-peer-"));
  const home = await startRegistryServer({ dir: dirA, port: 0, now: () => NOW });
  const peer = await startRegistryServer({ dir: dirB, port: 0, now: () => NOW, trust: [endpointOf(home)] });
  try {
    const guild = generateAgentIdentity();
    const worker = generateAgentIdentity();
    const client = new RegistryClient(home.url);
    const reserved = await client.reserve(worker.did, { identity: worker, now: NOW });
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: worker.did,
      now: NOW,
      homeRegistry: home.registryDid,
      issuerCards: {
        [guild.did]: await issueLayerCredential({
          layer: "C1_core_identity",
          payload: sampleC1(guild, SAMPLE_SCRIBE, NOW),
          subjectDid: guild.did,
          issuerDid: guild.did,
          issuerRole: "agent",
          issuerKey: guild.keys.verification,
          now: NOW,
        }),
      },
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
          issuerDid: worker.did,
          issuerRole: "agent",
          issuerKey: worker.keys.verification,
          credentialStatus: statusEntry(home.listId, index),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
          issuerDid: guild.did,
          issuerRole: "guild",
          issuerKey: guild.keys.verification,
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, worker, NOW);
    assert.equal((await client.register({ passport, didDocument: document, identity: worker })).status, 201);

    const atHome = (await client.verify(passport)) as { valid: boolean; registry: { unknown_issuers: string[] } };
    assert.equal(atHome.valid, false);
    assert.deepEqual(atHome.registry.unknown_issuers, [guild.did]);

    const throughPeer = (await new RegistryClient(peer.url).verify(passport)) as {
      valid: boolean;
      registry: { unknown_issuers: string[]; issuers: { did: string; registered: boolean }[] };
    };
    assert.equal(
      throughPeer.valid,
      false,
      `the same passport cannot be valid one way and invalid the other: ${JSON.stringify(throughPeer.registry)}`,
    );
    const guildAtPeer = throughPeer.registry.issuers.find((entry) => entry.did === guild.did);
    assert.equal(guildAtPeer?.registered, false, "the peer does not pretend to know the guild either");
  } finally {
    await home.close();
    await peer.close();
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
  }
});

// 4. The conformance suite is not in the test suite; it is run by `npm run conformance`. This
// test only checks the thing that made it blind: the runner must consult the implementation.
test("the conformance runner checks the implementation, not only itself", async () => {
  const { readFileSync } = await import("node:fs");
  const runner = readFileSync(join(process.cwd(), "conformance", "run.mjs"), "utf8");
  assert.match(runner, /dist\/src\/index\.js/, "the runner imports the implementation");
  assert.match(runner, /impl\.hashOf/, "a hash vector is checked against the implementation");
  assert.match(runner, /verifyTrustListCredential/, "the trust list vector is checked by the implementation");
  const pkg = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  assert.doesNotMatch(pkg.scripts.conformance ?? "", /generate\.mjs/, "conformance must not regenerate what it checks");
  assert.match(pkg.scripts["conformance:update"] ?? "", /generate\.mjs/);
});

// 5. A contested DID is recorded and reported, and does not become a denial of service.
test("a squatted DID is recorded as contested, and the record still verifies", async () => {
  await withRegistry(async (registry) => {
    const victim = generateAgentIdentity();
    const passport = await registerHere(registry, victim);

    const squatter = generateAgentIdentity();
    const reserved = await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW });
    const index = reserved.body.status_list_index as number;
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...sampleC1(squatter, SAMPLE_SCRIBE, NOW), did: victim.did },
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: squatter.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const document = await didDocumentFromC1({
      c1: { ...sampleC1(squatter, SAMPLE_SCRIBE, NOW), did: victim.did },
      assertionKey: squatter.keys.assertion,
      now: NOW,
      homeRegistry: registry.registryDid,
      passportHash: forged.passport_meta.passport_hash,
    });
    // The squatter signs a possession proof of its own: it verifies, and it is still not an
    // authorisation, because the key it names is not the one the record is registered under.
    const squatterPossession = await registrationPossession({
      passport: forged,
      identity: { ...squatter, did: victim.did } as never,
      didDocument: document,
      now: NOW,
    });
    const attempt = await new RegistryClient(registry.url).register({
      passport: forged,
      didDocument: document,
      possession: squatterPossession,
    });
    assert.equal(attempt.status, 409, JSON.stringify(attempt.body));
    assert.equal(attempt.body.contested, true, "the refusal says the claim was recorded");

    const record = (await (await fetch(`${registry.url}/registry/${victim.did}`)).json()) as { contested: boolean };
    assert.equal(record.contested, true);

    // And the holder's own passport still verifies: a contest is a report, not a verdict, because
    // anyone can file one.
    const verdict = (await new RegistryClient(registry.url).verify(passport)) as {
      valid: boolean;
      registry: { subject_contested: boolean };
    };
    assert.equal(verdict.registry.subject_contested, true);
    assert.equal(verdict.valid, true);
  });
});

// 6. Malformed requests answer 4xx, not 500.
test("malformed requests answer 4xx", async () => {
  await withRegistry(async (registry) => {
    const malformed = await fetch(`${registry.url}/ui/agent/%E0%A4%A`);
    assert.equal(malformed.status, 400);
    const badJson = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{",
    });
    assert.equal(badJson.status, 400);
    const badIndex = await fetch(`${registry.url}/log/entry/1e0`);
    assert.equal(badIndex.status, 400);
    // Ninth pass, low: `/vouches/` decoded its DID outside a try, so a malformed escape answered 500
    // with the internal message "URI malformed" while `/card/`, `/registry/` and `/ui/agent/` all
    // guarded theirs. A malformed request is the caller's error, not the registry's.
    const badVouch = await fetch(`${registry.url}/vouches/%E0%A4%A`);
    assert.equal(badVouch.status, 400, "a malformed percent-escape in /vouches is a 400, not a 500");
    const badVouchBody = (await badVouch.json()) as { error?: string };
    assert.doesNotMatch(String(badVouchBody.error), /URI malformed/, "and it does not leak the internal message");
    const head = await fetch(`${registry.url}/health`, { method: "HEAD" });
    assert.equal(head.status, 200);
  });
});
