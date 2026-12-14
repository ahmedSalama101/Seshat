// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry, as a running service: registered issuers, registered agents, a published
 * status list, DID resolution over HTTPS, and online verification.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  HttpDidSource,
  PangeaResolver,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  startRegistryServer,
  statusEntry,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "oap-registry-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function passportFor(identity: AgentIdentity, options: { listId?: string; index?: number } = {}): Promise<PassportEnvelope> {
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
        ...(options.listId ? { credentialStatus: statusEntry(options.listId, options.index ?? 0) } : {}),
      },
    ],
  });
}

test("the registry starts, answers health, and publishes its own DID", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const health = await client.health();
    assert.equal(health.ok, true);
    assert.equal(health.registry_did, registry.registryDid);
    assert.equal(health.list_id, registry.listId);
    assert.match(registry.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  });
});

test("an agent registers, and its DID document resolves over HTTPS", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const passport = await passportFor(identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);

    const registered = await client.register({ passport, didDocument: document });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    assert.equal(registered.body.registered, true);
    assert.equal(registered.body.did, identity.did);
    assert.equal(typeof registered.body.status_list_index, "number");

    // The registry's own route is the HTTPS resolution profile from the DID method.
    const resolver = new PangeaResolver({ sources: [new HttpDidSource(registry.url)] });
    const resolved = await resolver.resolve(identity.did);
    assert.equal(resolved.didResolutionMetadata.error, undefined);
    assert.equal(resolved.didDocument?.id, identity.did);
    assert.equal(resolved.didDocument?.verificationMethod.length, 3);
  });
});

test("a passport that does not verify is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const passport = await passportFor(identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    // Swap a layer credential for another agent's: the passport no longer verifies.
    const other = generateAgentIdentity();
    const otherPassport = await passportFor(other);
    const broken: PassportEnvelope = {
      ...passport,
      credentials: { ...passport.credentials, C1_core_identity: otherPassport.credentials.C1_core_identity as string },
    };
    const result = await client.register({ passport: broken, didDocument: document });
    assert.equal(result.status, 422);
  });
});

test("a DID document for another DID is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const other = generateAgentIdentity();
    const passport = await passportFor(identity);
    const otherPassport = await passportFor(other);
    const document = await didDocumentForRegistration(otherPassport, other, NOW);
    const result = await client.register({ passport, didDocument: document });
    assert.equal(result.status, 422);
    assert.match(JSON.stringify(result.body), /not did:pangea:/);
  });
});

test("online verification fills in an issuer card the passport did not ship", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const guild = generateAgentIdentity();
    const worker = generateAgentIdentity();

    const guildPassport = await passportFor(guild);
    const guildDocument = await didDocumentForRegistration(guildPassport, guild, NOW);
    assert.equal((await client.register({ passport: guildPassport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild" })).status, 201);

    const workerPassport = await passportFor(worker, { listId: registry.listId, index: 1 });
    const workerDocument = await didDocumentForRegistration(workerPassport, worker, NOW);
    const registered = await client.register({ passport: workerPassport, didDocument: workerDocument });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // A passport whose C2 is signed by the guild but which does not carry the guild's card.
    const withGuildLayer = await assemblePassport({
      subjectDid: worker.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
          issuerDid: worker.did,
          issuerRole: "agent",
          issuerKey: worker.keys.verification,
          credentialStatus: statusEntry(registry.listId, 1),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW),
          issuerDid: guild.did,
          issuerRole: "guild",
          issuerKey: guild.keys.verification,
        },
      ],
    });

    const offline = await verifyPassport(withGuildLayer, { now: NOW, allowUncheckedRevocation: true });
    assert.equal(offline.valid, false, "without the guild's card the layer cannot be checked");

    const online = (await client.verify(withGuildLayer)) as {
      valid: boolean;
      registry: { cards_added: string[]; unknown_issuers: string[]; subject_registered: boolean };
      offline: { valid: boolean };
    };
    assert.deepEqual(online.registry.cards_added, [guild.did]);
    assert.equal(online.registry.subject_registered, true);
    assert.deepEqual(online.registry.unknown_issuers, []);
    assert.equal(online.offline.valid, true, "with the registry's card the passport verifies");
    assert.equal(online.valid, true);
  });
});

test("an unregistered issuer is reported as unknown, and the passport is not valid online", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const guild = generateAgentIdentity();
    const worker = generateAgentIdentity();

    const workerPassport = await passportFor(worker, { listId: registry.listId, index: 1 });
    const workerDocument = await didDocumentForRegistration(workerPassport, worker, NOW);
    assert.equal((await client.register({ passport: workerPassport, didDocument: workerDocument })).status, 201);

    const withStrangerIssuer = await assemblePassport({
      subjectDid: worker.did,
      now: NOW,
      issuerCards: { [guild.did]: (await passportFor(guild)).credentials.C1_core_identity as string },
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
          issuerDid: worker.did,
          issuerRole: "agent",
          issuerKey: worker.keys.verification,
          credentialStatus: statusEntry(registry.listId, 1),
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, NOW),
          issuerDid: guild.did,
          issuerRole: "guild",
          issuerKey: guild.keys.verification,
        },
      ],
    });

    const online = (await client.verify(withStrangerIssuer)) as {
      valid: boolean;
      registry: { unknown_issuers: string[] };
      offline: { valid: boolean };
    };
    assert.equal(online.offline.valid, true, "the passport itself is fine");
    assert.deepEqual(online.registry.unknown_issuers, [guild.did]);
    assert.equal(online.valid, false, "but the registry does not know the issuer");
  });
});

test("revocation at the registry makes online verification fail", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const passport = await passportFor(identity, { listId: registry.listId, index: 0 });
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await client.register({ passport, didDocument: document });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    const index = registered.body.status_list_index as number;

    const before = (await client.verify(passport)) as { valid: boolean };
    assert.equal(before.valid, true);

    // Revocation needs the admin token, which lives next to the store.
    const { readFileSync } = await import("node:fs");
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    const unauthorised = await client.revoke(identity.did, "wrong-token");
    assert.equal(unauthorised.status, 401);
    const revoked = await client.revoke(identity.did, token, "test revocation");
    assert.equal(revoked.status, 200);

    const after = (await client.verify(passport)) as {
      valid: boolean;
      registry: { subject_revoked: boolean };
      offline: { errors: string[]; layers: { layer: string; errors: string[] }[] };
    };
    assert.equal(after.registry.subject_revoked, true);
    assert.equal(after.valid, false);
    const layerErrors = after.offline.layers.flatMap((layer) => layer.errors);
    assert.ok(layerErrors.some((error) => /status-list: revoked/.test(error)), layerErrors.join("\n"));
    assert.equal(index >= 0, true);
  });
});

test("a passport carrying a status entry for another list is not waved through", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const passport = await passportFor(identity, { listId: "http://example.invalid/statuslist", index: 0 });
    const document = await didDocumentForRegistration(passport, identity, NOW);
    assert.equal((await client.register({ passport, didDocument: document })).status, 201);
    const online = (await client.verify(passport)) as { valid: boolean; offline: { layers: { errors: string[] }[] } };
    assert.equal(online.valid, false, "a list the registry does not hold cannot be checked, so it fails");
  });
});

test("the registry keeps its state on disk and reloads it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-registry-persist-"));
  try {
    const first = await startRegistryServer({ dir, port: 0, now: () => NOW });
    const identity = generateAgentIdentity();
    const passport = await passportFor(identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await new RegistryClient(first.url).register({ passport, didDocument: document });
    assert.equal(registered.status, 201);
    const registryDid = first.registryDid;
    await first.close();

    const second = await startRegistryServer({ dir, port: 0, now: () => NOW });
    try {
      assert.equal(second.registryDid, registryDid, "the registry keeps its own identity across restarts");
      assert.ok(second.store.get(identity.did), "the registration survived the restart");
    } finally {
      await second.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
