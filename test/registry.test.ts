// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry, as a running service: registered issuers, registered agents, a published
 * status list, DID resolution over HTTPS, and online verification.
 */

import { fixturePupVerifier, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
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
  SeshatResolver,
  RegistryClient,
  PUP_EMPTY_ROOT,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  statusEntry,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Reserve this DID's bit, then build a passport that declares it — the order a client has to
 * follow now that a passport must say where its status lives.
 */
async function passportFor(
  registry: RunningRegistry,
  identity: AgentIdentity,
  options: { name?: string } = {},
): Promise<{ passport: PassportEnvelope; index: number }> {
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    // A DID reserved at this registry is homed here, and the registry signs the binding that says so: without it the
    // registry's own verdict about a passport it holds would be unchecked. (SECURITY: F1, F5)
    homeRegistry: registry.registryDid,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, options.name ? { ...SAMPLE_SCRIBE, name: options.name } : SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  return { passport, index };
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
    const { passport } = await passportFor(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);

    const registered = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    assert.equal(registered.body.registered, true);
    assert.equal(registered.body.did, identity.did);
    assert.equal(typeof registered.body.status_list_index, "number");

    // The registry's own route is the HTTPS resolution profile from the DID method.
    const resolver = new SeshatResolver({ sources: [new HttpDidSource(registry.url)] });
    const resolved = await resolver.resolve(identity.did);
    assert.equal(resolved.didResolutionMetadata.error, undefined);
    assert.equal(resolved.didDocument?.id, identity.did);
    assert.equal(resolved.didDocument?.verificationMethod.length, 3);
  });
});

test("the first registration on an empty register is logged with the root and the commitment it admitted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-"));
  const records: Record<string, unknown>[] = [];
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    logger: (record: Record<string, unknown>) => records.push(record),
    pupProofVerifier: fixturePupVerifier,
  });
  try {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const { passport } = await passportFor(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // The acceptance rested on this registry having admitted nobody, and the record says what the register
    // looked like: the empty-tree root, and the commitment it took.
    const logged = records.filter((record) => record.msg === "pup-registered" && record.empty_register === true);
    assert.equal(logged.length, 1, JSON.stringify(records.map((record) => record.msg)));
    const entry = logged[0] as {
      register_root_before: string;
      register_root: string;
      register_size: number;
      commitment: string;
      subject: string;
      registry_did: string;
    };
    assert.equal(entry.register_root_before, PUP_EMPTY_ROOT, "the acceptance was against the empty tree, and the record says so");
    assert.equal(entry.register_size, 1, "and the register holds one commitment afterwards");
    assert.equal(entry.subject, identity.did);
    assert.equal(entry.registry_did, registry.registryDid);
    assert.match(String(entry.commitment), /^[0-9a-f]{64}$/);

    // A second registration is not the empty case, so it writes no such record.
    const other = generateAgentIdentity();
    const second = await passportFor(registry, other);
    const secondDocument = await didDocumentForRegistration(second.passport, other, NOW);
    assert.equal(
      (await client.register({ passport: second.passport, didDocument: secondDocument, identity: other, now: NOW })).status,
      201,
    );
    assert.equal(
      records.filter((record) => record.msg === "pup-registered" && record.empty_register === true).length,
      1,
      "a second registration is not the empty case, and its record says so",
    );
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a passport that does not verify is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const { passport } = await passportFor(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    // Swap a layer credential for another agent's: the passport no longer verifies.
    const other = generateAgentIdentity();
    const otherPassport = (await passportFor(registry, other)).passport;
    const broken: PassportEnvelope = {
      ...passport,
      credentials: { ...passport.credentials, C1_core_identity: otherPassport.credentials.C1_core_identity as string },
    };
    const result = await client.register({ passport: broken, didDocument: document, identity, now: NOW });
    assert.equal(result.status, 422);
  });
});

test("a DID document for another DID is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const other = generateAgentIdentity();
    const { passport } = await passportFor(registry, identity);
    const otherPassport = (await passportFor(registry, other)).passport;
    const document = await didDocumentForRegistration(otherPassport, other, NOW);
    const result = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(result.status, 422);
    assert.match(JSON.stringify(result.body), /not did:seshat:/);
  });
});

test("online verification fills in an issuer card the passport did not ship", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const guild = generateAgentIdentity();
    const worker = generateAgentIdentity();

    const guildPassport = (await passportFor(registry, guild)).passport;
    // The possession proof names the role the registration will use.
    const guildDocument = await didDocumentForRegistration(guildPassport, guild, NOW, {
      kind: "issuer",
      issuerRole: "guild",
    });
    assert.equal((await client.register({ passport: guildPassport, didDocument: guildDocument, kind: "issuer", issuerRole: "guild", identity: guild, now: NOW })).status, 201);

    // A passport whose C2 is signed by the guild but which does not carry the guild's card.
    const workerReservation = await client.reserve(worker.did, { identity: worker, now: NOW });
    const workerIndex = workerReservation.body.status_list_index as number;
    const withGuildLayer = await assemblePassport({
      subjectDid: worker.did,
      homeRegistry: registry.registryDid,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
          issuerDid: worker.did,
          issuerRole: "agent",
          issuerKey: worker.keys.verification,
          credentialStatus: statusEntry(registry.listId, workerIndex),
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
    const workerDocument = await didDocumentForRegistration(withGuildLayer, worker, NOW);
    // Registration fills in the guild's card too, which is what a registry is for.
    const registered = await client.register({ passport: withGuildLayer, didDocument: workerDocument, identity: worker, now: NOW });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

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

    const guildCard = (await passportFor(registry, guild)).passport.credentials.C1_core_identity as string;
    const reservation = await client.reserve(worker.did, { identity: worker, now: NOW });
    const workerIndex = reservation.body.status_list_index as number;
    const withStrangerIssuer = await assemblePassport({
      subjectDid: worker.did,
      homeRegistry: registry.registryDid,
      now: NOW,
      issuerCards: { [guild.did]: guildCard },
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
          issuerDid: worker.did,
          issuerRole: "agent",
          issuerKey: worker.keys.verification,
          credentialStatus: statusEntry(registry.listId, workerIndex),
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

    const strangerDocument = await didDocumentForRegistration(withStrangerIssuer, worker, NOW);
    assert.equal((await client.register({ passport: withStrangerIssuer, didDocument: strangerDocument, identity: worker, now: NOW })).status, 201);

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
    const { passport } = await passportFor(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await client.register({ passport, didDocument: document, identity, now: NOW });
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

test("a passport that declares another registry's list is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    // Reserve a bit here, then declare someone else's list: this registry could not take the
    // DID out of circulation, which is exactly what the entry is for.
    await client.reserve(identity.did, { identity: identity, now: NOW });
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
          credentialStatus: statusEntry("http://example.invalid/statuslist", 0),
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const result = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(result.status, 422);
    assert.match(JSON.stringify(result.body), /example\.invalid/);
  });
});

test("a passport with no status entry at all is refused at registration", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    await client.reserve(identity.did, { identity: identity, now: NOW });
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
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const result = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(result.status, 422);
    assert.match(JSON.stringify(result.body), /declares no status entry/);
  });
});

test("a DID that never reserved a bit cannot register", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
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
          credentialStatus: statusEntry(registry.listId, 7),
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const result = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(result.status, 422);
    assert.match(JSON.stringify(result.body), /no reserved status entry/);
  });
});

test("the registry keeps its state on disk and reloads it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-persist-"));
  try {
    const first = await startRegistryServer({ dir, port: 0, now: () => NOW });
    const identity = generateAgentIdentity();
    const { passport } = await passportFor(first, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await new RegistryClient(first.url).register({ passport, didDocument: document, identity, now: NOW });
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

test("a revocation records which of the three authorities acted (R-036)", async () => {
  await withRegistry(async (registry, dir) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const { passport } = await passportFor(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    assert.equal((await client.register({ passport, didDocument: document, identity, now: NOW })).status, 201);

    const { readFileSync } = await import("node:fs");
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    const revoked = await client.revoke(identity.did, token, "governance decision");
    assert.equal(revoked.status, 200);
    // The operator's token is governance, and the answer says so rather than leaving a reader to
    // infer it from the fact that somebody had the token.
    assert.equal((revoked.body as { authority?: string }).authority, "governance");

    const stored = JSON.parse(readFileSync(join(dir, "registry.json"), "utf8")) as {
      records: Record<string, { revoked: boolean; revoked_authority: string | null; revoked_reason: string | null }>;
      log: { type: string; authority?: string | null }[];
    };
    const record = stored.records[identity.did];
    assert.equal(record?.revoked, true);
    assert.equal(record?.revoked_authority, "governance");
    assert.equal(record?.revoked_reason, "governance decision");

    // And the log carries it, so a monitor reading the log learns it without the record.
    const revocation = (stored.log ?? []).filter((entry) => entry.type === "revocation").at(-1);
    assert.equal(revocation?.authority, "governance");
  });
});
