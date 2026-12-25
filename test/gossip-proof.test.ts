// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Monitors exchange equivocation proofs (SPEC §16.6).
 *
 * A head report is an observation and is never relayed. A proof carries its evidence, so it may be:
 * every receiver checks it against its own anchors and its own cards, and the carrier is never part
 * of what a verifier trusts. These tests build a real proof from two real registries and check that
 * it survives the trip, and that a report which does not check out for the receiver is refused.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import {
  assemblePassport,
  didDocumentForRegistration,
  GOSSIP_EQUIVOCATION_REPORT_TYPE,
  generateAgentIdentity,
  GossipStore,
  monitorRegistries,
  registryEndpoint,
  RegistryClient,
  sampleC1,
  SAMPLE_SCRIBE,
  signGossipEquivocationReport,
  statusEntry,
  verifyGossipEquivocationReport,
  type AgentIdentity,
  type EquivocationProof,
  type GossipPeerKey,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function registerHere(home: RunningRegistry, identity: AgentIdentity): Promise<PassportEnvelope> {
  const client = new RegistryClient(home.url);
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: home.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(home.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const registered = await client.register({ passport, didDocument: document, identity });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return passport;
}

interface TwoHomes {
  a: RunningRegistry;
  b: RunningRegistry;
  identity: AgentIdentity;
  proof: EquivocationProof;
  card: string;
  close: () => Promise<void>;
}

/** A DID registered at two registries, and the proof a monitor produces about it. */
async function twoHomes(): Promise<TwoHomes> {
  const dirs: string[] = [];
  const registries: RunningRegistry[] = [];
  const start = async (): Promise<RunningRegistry> => {
    const dir = mkdtempSync(join(tmpdir(), "seshat-gossip-proof-"));
    dirs.push(dir);
    const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
    registries.push(registry);
    return registry;
  };
  const a = await start();
  const b = await start();
  const identity = generateAgentIdentity();
  const atA = await registerHere(a, identity);
  await registerHere(b, identity);
  const monitor = await monitorRegistries({
    registries: [registryEndpoint(a.registryDid, a.url), registryEndpoint(b.registryDid, b.url)],
    now: NOW,
    didCards: { [identity.did]: atA.credentials.C1_core_identity as string },
  });
  assert.equal(monitor.findings.length, 1, monitor.errors.join("; "));
  return {
    a,
    b,
    identity,
    proof: monitor.findings[0] as EquivocationProof,
    card: atA.credentials.C1_core_identity as string,
    close: async () => {
      for (const registry of registries) await registry.close();
      for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
    },
  };
}

function peerKey(identity: AgentIdentity): GossipPeerKey {
  const key = identity.keys.verification;
  return { did: identity.did, keyId: key.keyId, publicKeyMultibase: key.publicKeyMultibase };
}

test("a monitor signs a proof it verified, and a peer verifies it against its own trust", async () => {
  const homes = await twoHomes();
  try {
    const observer = generateAgentIdentity();
    const receiver = generateAgentIdentity();
    const report = await signGossipEquivocationReport({
      observer,
      proof: homes.proof,
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      observedAt: NOW,
    });
    assert.equal(report.observer, observer.did);
    assert.equal(report.subject, homes.identity.did);
    assert.equal(report.signature.split(".").length, 3);

    const verdict = await verifyGossipEquivocationReport(report, {
      peer: peerKey(observer),
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      now: NOW,
    });
    assert.equal(verdict.valid, true, verdict.errors.join("; "));
    assert.equal(verdict.report?.subject, homes.identity.did);
    assert.deepEqual(verdict.proof?.registries.sort(), [homes.a.registryDid, homes.b.registryDid].sort());

    // The report is only meaningful for the peer that signed it.
    const stranger = await verifyGossipEquivocationReport(report, {
      peer: peerKey(receiver),
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      now: NOW,
    });
    assert.equal(stranger.valid, false);
    assert.match(stranger.errors[0] ?? "", /observer is not the configured peer/);
  } finally {
    await homes.close();
  }
});

test("a monitor refuses to sign a proof that does not verify", async () => {
  const homes = await twoHomes();
  try {
    const observer = generateAgentIdentity();
    const forged = { ...homes.proof, did: generateAgentIdentity().did };
    await assert.rejects(
      () =>
        signGossipEquivocationReport({
          observer,
          proof: forged,
          trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
          didCardFor: async () => homes.card,
          observedAt: NOW,
        }),
      /will not sign it/,
    );
  } finally {
    await homes.close();
  }
});

test("a receiver refuses a proof it cannot authorise, even when the sender signed it", async () => {
  const homes = await twoHomes();
  try {
    const observer = generateAgentIdentity();
    const report = await signGossipEquivocationReport({
      observer,
      proof: homes.proof,
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      observedAt: NOW,
    });
    // The receiver holds no card for the DID, so neither registration is authorised for it: the
    // sender's check is not adopted.
    const verdict = await verifyGossipEquivocationReport(report, {
      peer: peerKey(observer),
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => null,
      now: NOW,
    });
    assert.equal(verdict.valid, false);
    assert.match(verdict.errors[0] ?? "", /not authorised/);
  } finally {
    await homes.close();
  }
});

test("a store keeps one copy of a proof and serves it unless sharing is turned off", async () => {
  const homes = await twoHomes();
  const dir = mkdtempSync(join(tmpdir(), "seshat-gossip-store-proof-"));
  try {
    const observer = generateAgentIdentity();
    const report = await signGossipEquivocationReport({
      observer,
      proof: homes.proof,
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      observedAt: NOW,
    });
    const store = new GossipStore({
      dir,
      observer: peerKey(generateAgentIdentity()),
      peers: new Map([[observer.did, peerKey(observer)]]),
      watch: new Map([
        [homes.a.registryDid, null],
        [homes.b.registryDid, null],
      ]),
      didCardFor: () => async () => homes.card,
      now: () => NOW,
    });
    assert.equal((await store.acceptProof(observer.did, report)).outcome, "accepted");
    assert.equal((await store.acceptProof(observer.did, report)).outcome, "duplicate");
    assert.equal(store.proofs().length, 1);
    assert.equal(store.feed(0).proofs.length, 1);
    assert.equal(store.sharingProofs(), true);

    const quiet = new GossipStore({
      dir: mkdtempSync(join(tmpdir(), "seshat-gossip-store-quiet-")),
      observer: peerKey(generateAgentIdentity()),
      peers: new Map([[observer.did, peerKey(observer)]]),
      watch: new Map([
        [homes.a.registryDid, null],
        [homes.b.registryDid, null],
      ]),
      didCardFor: () => async () => homes.card,
      shareProofs: false,
      now: () => NOW,
    });
    await quiet.acceptProof(observer.did, report);
    assert.equal(quiet.proofs().length, 1, "the proof is still held for the operator");
    assert.equal(quiet.feed(0).proofs.length, 0, "but it is not served to peers");
    assert.equal(quiet.sharingProofs(), false);
  } finally {
    await homes.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a report with a field added or a signature from another key is refused", async () => {
  const homes = await twoHomes();
  try {
    const observer = generateAgentIdentity();
    const report = await signGossipEquivocationReport({
      observer,
      proof: homes.proof,
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      observedAt: NOW,
    });
    const extra = await verifyGossipEquivocationReport({ ...report, extra: true }, {
      peer: peerKey(observer),
      trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
      didCardFor: async () => homes.card,
      now: NOW,
    });
    assert.equal(extra.valid, false);
    assert.match(extra.errors[0] ?? "", /declared fields/);

    const tampered = await verifyGossipEquivocationReport(
      { ...report, subject: generateAgentIdentity().did },
      {
        peer: peerKey(observer),
        trustedRegistries: [homes.a.registryDid, homes.b.registryDid],
        didCardFor: async () => homes.card,
        now: NOW,
      },
    );
    assert.equal(tampered.valid, false);
    assert.match(tampered.errors[0] ?? "", /does not cover this proof/);
    assert.equal(GOSSIP_EQUIVOCATION_REPORT_TYPE, "seshat-gossip-equivocation+jws");
  } finally {
    await homes.close();
  }
});
