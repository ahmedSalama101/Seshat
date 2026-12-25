// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Two registries that share no store, federating a transfer (SPEC §12.28, R-059).
 *
 * R-059's four phases were exercised against one in-process pair of objects. A federation claim that has only
 * ever run against one instance is a claim nobody has tested, so this boots two registries on their own
 * directories and their own ports, registers the agent at one, and has the destination check the source's export
 * against the source's card **fetched over the wire** rather than against anything the request carried.
 *
 * The refusal case is the one that matters: a destination that does not name the source must not be able to
 * accept the transfer by being handed some other card, which is exactly what an attacker who runs their own
 * registry would present.
 */

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fetchForTest as fetch, startRegistryForTest as startRegistry } from "./fixtures/io.js";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  issueExportCredential,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyExportCredential,
} from "../src/index.js";
import { loadOrCreateRegistryIdentity, REGISTRY_KEYS_FILE } from "../src/registry.js";

const NOW = new Date("2026-12-25T03:00:00.000Z");

/** A registry card, as its own `/card` route publishes it. */
async function cardOf(url: string): Promise<{ did: string; c1_credential: string }> {
  const response = await fetch(`${url}/card`, undefined, 30_000);
  assert.equal(response.status, 200, `GET /card answered ${response.status}`);
  return (await response.json()) as { did: string; c1_credential: string };
}

test("two registries with separate stores: the destination verifies the export against the source's card, over the wire", async () => {
  const dirA = mkdtempSync(join(tmpdir(), "seshat-fed-a-"));
  const dirB = mkdtempSync(join(tmpdir(), "seshat-fed-b-"));
  const a = await startRegistry({ dir: dirA, port: 0, now: () => NOW });
  const b = await startRegistry({ dir: dirB, port: 0, now: () => NOW });
  try {
    // The agent registers at the source and nowhere else.
    const agent = generateAgentIdentity();
    // Two registries in one test, on a runner shared with the rest of the suite: the deadlines are the network's
    // problem, not the claim's, so they are generous here rather than tight.
    const clientA = new RegistryClient(a.url, { timeoutMs: 30_000 });
    const reserved = await clientA.reserve(agent.did, { identity: agent, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const passport = await assemblePassport({
      subjectDid: agent.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(agent, SAMPLE_SCRIBE, NOW),
          issuerDid: agent.did,
          issuerRole: "agent",
          issuerKey: agent.keys.verification,
          credentialStatus: statusEntry(a.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    const registered = await clientA.register({ passport, didDocument: await didDocumentForRegistration(passport, agent, NOW), identity: agent });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    // The destination has never seen this agent, and says so.
    const unknown = await fetch(`${b.url}/resolve/${encodeURIComponent(agent.did)}`, undefined, 30_000);
    assert.equal(unknown.status, 404, "the destination knew about an agent it was never told about");

    // The source signs the export with its own registry key, and the destination gets the source's card from
    // the source - not from the export, and not from whoever asked for the transfer.
    const sourceIdentity = loadOrCreateRegistryIdentity(dirA);
    const cardA = await cardOf(a.url);
    const cardB = await cardOf(b.url);
    assert.notEqual(cardA.did, cardB.did, "two registries that share a DID are one registry");

    const exported = await issueExportCredential({
      registry: { did: sourceIdentity.did, keyId: `${sourceIdentity.did}#${sourceIdentity.keys.verification.keyId}`, privateKeyJwk: sourceIdentity.keys.verification.privateKeyJwk as Record<string, unknown> },
      subject: agent.did,
      sourceNetwork: { did: cardA.did, name: "Alpha" },
      passport: { hash: "a".repeat(64), version: "urn:seshat:schema:passport:v1.0" },
      history: { head: "b".repeat(64), length: 1 },
      now: NOW,
    });

    const accepted = await verifyExportCredential({ credential: exported, registryCard: cardA.c1_credential, subject: agent.did });
    assert.equal(accepted.valid, true, accepted.errors.join("; "));
    assert.equal(accepted.claim?.iss, cardA.did);

    // The refusal that matters: the destination is handed a card that is not the source's, which is what an
    // attacker running their own registry would present. The signature no longer checks out against the card.
    const refused = await verifyExportCredential({ credential: exported, registryCard: cardB.c1_credential, subject: agent.did });
    assert.equal(refused.valid, false);
    assert.match(refused.errors.join("; "), /does not verify|not the signer|signature/i);

    // And an export signed by the destination cannot speak for the source either: the card decides who signs.
    const destinationIdentity = loadOrCreateRegistryIdentity(dirB);
    const forged = await issueExportCredential({
      registry: { did: destinationIdentity.did, keyId: `${destinationIdentity.did}#${destinationIdentity.keys.verification.keyId}`, privateKeyJwk: destinationIdentity.keys.verification.privateKeyJwk as Record<string, unknown> },
      subject: agent.did,
      sourceNetwork: { did: cardB.did, name: "Beta" },
      passport: { hash: "a".repeat(64), version: "urn:seshat:schema:passport:v1.0" },
      history: { head: "b".repeat(64), length: 1 },
      now: NOW,
    });
    const notTheSource = await verifyExportCredential({ credential: forged, registryCard: cardA.c1_credential, subject: agent.did });
    assert.equal(notTheSource.valid, false);
  } finally {
    await a.close();
    await b.close();
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
  }
});

test("a replica serves the primary's card and has no key of its own, so it cannot sign as the primary", async () => {
  const dirA = mkdtempSync(join(tmpdir(), "seshat-fed-primary-"));
  const dirR = mkdtempSync(join(tmpdir(), "seshat-fed-replica-"));
  const token = "replication-token-for-the-replica";
  const primary = await startRegistry({ dir: dirA, port: 0, now: () => NOW, replication: { token } as never });
  const primaryIdentity = loadOrCreateRegistryIdentity(dirA);
  const replica = await startRegistry({
    dir: dirR,
    port: 0,
    now: () => NOW,
    replication: {
      replica: {
        primaryUrl: primary.url,
        primaryDid: primary.registryDid,
        primaryKey: primaryIdentity.keys.verification.publicKeyMultibase as string,
        token,
        pollSeconds: 1,
      },
    },
  });
  try {
    // Give the replica one poll to install the primary's checkpoint.
    const deadline = Date.now() + 15_000;
    let card = await cardOf(replica.url);
    while (card.c1_credential === undefined && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      card = await cardOf(replica.url);
    }

    // The card a replica publishes is the primary's, byte for byte: it is serving the primary's signature, not
    // one of its own.
    const primaryCard = await cardOf(primary.url);
    assert.equal(card.did, primary.registryDid, "the replica published a card for another registry");
    assert.equal(card.c1_credential, primaryCard.c1_credential, "the replica's card is not the primary's card");

    // And it holds no registry key of its own: the only way to be sure it cannot sign as the primary is that it
    // has nothing to sign with. The primary's directory has one; the replica's does not.
    assert.equal(existsSync(join(dirA, REGISTRY_KEYS_FILE)), true, "the primary has no key file");
    assert.equal(existsSync(join(dirR, REGISTRY_KEYS_FILE)), false, "the replica created a registry key, so it can sign as itself and claim to be the primary");
  } finally {
    await replica.close();
    await primary.close();
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirR, { recursive: true, force: true });
  }
});
