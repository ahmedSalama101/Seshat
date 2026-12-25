// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry over DIDComm (R-054).
 *
 * One route, the message type deciding what is answered, and the reply packed the way the request
 * came. A plaintext ping is answered in plaintext; an envelope is answered in an envelope addressed to
 * the sender's own key-agreement key, signed by the registry when the sender proved itself first.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import {
  assemblePassport,
  createMessage,
  didDocumentForRegistration,
  generateAgentIdentity,
  packAnoncrypt,
  packAuthcrypt,
  packPlaintext,
  publicJwkFromMultibase,
  RegistryClient,
  sampleC1,
  SAMPLE_SCRIBE,
  statusEntry,
  unpack,
  type DidcommMessage,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-didcomm-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function registryCard(registry: RunningRegistry): Promise<{ did: string; c1_credential: string }> {
  const response = await fetch(`${registry.url}/card`);
  assert.equal(response.status, 200);
  return (await response.json()) as { did: string; c1_credential: string };
}

function agreementKeyOf(card: string): Record<string, unknown> {
  const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as {
    layer: { cryptographic_keys: { key_agreement_key: { public_key_multibase: string } } };
  };
  const multibase = body.layer.cryptographic_keys.key_agreement_key.public_key_multibase;
  return publicJwkFromMultibase(multibase) as unknown as Record<string, unknown>;
}

test("a plaintext ping is answered in plaintext, on the same thread", async () => {
  await withRegistry(async (registry) => {
    const card = await registryCard(registry);
    const agent = generateAgentIdentity();
    const ping = createMessage({
      type: "https://didcomm.org/trust-ping/2.0/ping",
      from: agent.did,
      to: [card.did],
      body: { response_requested: true },
      now: NOW,
    });
    const response = await fetch(`${registry.url}/didcomm`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message: packPlaintext(ping) }),
    });
    assert.equal(response.status, 200, JSON.stringify(await response.clone().json()));
    const packed = ((await response.json()) as { message: string }).message;
    const reply = JSON.parse(packed) as DidcommMessage;
    assert.equal(reply.type, "https://didcomm.org/trust-ping/2.0/ping-response");
    assert.equal(reply.from, card.did);
    assert.deepEqual(reply.to, [agent.did]);
    assert.equal(reply.thid, ping.id, "the reply is on the request's thread");
  });
});

test("an anoncrypted request from a DID this registry does not know is answered in plaintext, because there is no key to encrypt to", async () => {
  await withRegistry(async (registry) => {
    const card = await registryCard(registry);
    const agent = generateAgentIdentity();
    const request = createMessage({
      type: "https://didcomm.org/seshat/1.0/resolve",
      from: agent.did,
      to: [card.did],
      body: { did: agent.did },
      now: NOW,
    });
    const packed = await packAnoncrypt(request, [{ kid: `${card.did}#agreement-1`, publicKeyJwk: agreementKeyOf(card.c1_credential) }]);
    const response = await fetch(`${registry.url}/didcomm`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message: packed }),
    });
    assert.equal(response.status, 200, JSON.stringify(await response.clone().json()));
    const replyPacked = ((await response.json()) as { message: string }).message;
    // The reply is encrypted to the sender, so the sender's own key opens it. An unregistered DID has
    // no record here, so the registry answers in plaintext: it has no key of the sender's to encrypt to.
    const reply = JSON.parse(replyPacked) as DidcommMessage;
    assert.equal(reply.type, "https://didcomm.org/seshat/1.0/resolve-response");
    assert.deepEqual(reply.body, { did: agent.did, found: false });
  });
});

test("a message type this registry does not answer is refused by name", async () => {
  await withRegistry(async (registry) => {
    const card = await registryCard(registry);
    const agent = generateAgentIdentity();
    const unknown = createMessage({
      type: "https://didcomm.org/example/1.0/nothing",
      from: agent.did,
      to: [card.did],
      body: {},
      now: NOW,
    });
    const response = await fetch(`${registry.url}/didcomm`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message: packPlaintext(unknown) }),
    });
    assert.equal(response.status, 422);
    assert.match(((await response.json()) as { error: string }).error, /does not answer/);
  });
});

test("a registered agent's authcrypt message is answered with an authcrypt reply it can open", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const agent = generateAgentIdentity();
    const reserved = await client.reserve(agent.did, { identity: agent, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const index = reserved.body.status_list_index as number;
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
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const document = await didDocumentForRegistration(passport, agent, NOW);
    const registered = await client.register({ passport, didDocument: document, identity: agent });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    const card = await registryCard(registry);
    const registryAgreement = agreementKeyOf(card.c1_credential);
    const request = createMessage({
      type: "https://didcomm.org/seshat/1.0/resolve",
      from: agent.did,
      to: [card.did],
      body: { did: agent.did },
      now: NOW,
    });
    const packed = await packAuthcrypt(
      request,
      { kid: `${agent.did}#${agent.keys.agreement.keyId}`, privateKeyJwk: agent.keys.agreement.privateKeyJwk as Record<string, unknown> },
      [{ kid: `${card.did}#${card.did}#agreement-1`.replace(`${card.did}#${card.did}#`, `${card.did}#`), publicKeyJwk: registryAgreement }],
    );
    const response = await fetch(`${registry.url}/didcomm`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message: packed }),
    });
    assert.equal(response.status, 200, JSON.stringify(await response.clone().json()));
    const body = (await response.json()) as { message: string; mode: string };
    assert.equal(body.mode, "authcrypt", "an authcrypt request is answered in the same mode");

    const reply = await unpack(body.message, {
      recipientKeyJwk: agent.keys.agreement.privateKeyJwk as Record<string, unknown>,
      resolveSenderKey: (kid) => (kid.split("#")[0] === card.did ? registryAgreement : null),
    });
    assert.equal(reply.message.type, "https://didcomm.org/seshat/1.0/resolve-response");
    assert.equal(reply.authenticated, true, "1PU authenticates the sender by the key agreement itself");
    const resolved = reply.message.body as { did: string; found: boolean; record?: { did: string } };
    assert.equal(resolved.found, true);
    assert.equal(resolved.record?.did, agent.did);
  });
});
