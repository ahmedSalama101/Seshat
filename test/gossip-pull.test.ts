// SPDX-License-Identifier: Apache-2.0
import { fetchForTest as fetch, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import * as seshat from "../src/index.js";

test("a monitor exposes a configured peer pull service", () => {
  assert.equal(typeof Reflect.get(seshat, "startGossipMonitor"), "function");
});

const NOW = new Date("2026-12-14T10:00:00.000Z");
const clock = () => NOW;

async function headOrigin(head: string, t: TestContext): Promise<string> {
  const server = createServer((req, res) => {
    assert.equal(req.url, "/log/head");
    res.end(JSON.stringify({ head }));
  });
  await listenForTest(server);
  t.after(() => closeServerForTest(server));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

const pinned = (identity: seshat.AgentIdentity, url: string) => ({ did: identity.did, url,
  keyId: identity.keys.verification.keyId, publicKeyMultibase: identity.keys.verification.publicKeyMultibase });

test("configured peers pull heads, verify locally and retain a same-size conflict without publication", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "seshat-monitor-pull-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const registry = seshat.generateAgentIdentity();
  const a = seshat.generateAgentIdentity();
  const b = seshat.generateAgentIdentity();
  const registryCard = await seshat.issueLayerCredential({ layer: "C1_core_identity", payload: seshat.sampleC1(registry, seshat.SAMPLE_SCRIBE, NOW),
    issuerDid: registry.did, subjectDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW });
  const watch = async (character: string) => ({ did: registry.did, registryCard, url: await headOrigin(await seshat.signTreeHead({
    registryDid: registry.did, key: registry.keys.verification, treeSize: 1, root: character.repeat(64), now: NOW,
  }), t) });
  const aServer = await seshat.startGossipMonitor({ dir: join(root, "a"), identity: a, port: 0, pollSeconds: 3600,
    now: clock, watch: [await watch("a")], peers: [pinned(b, "http://127.0.0.1:1")] });
  t.after(() => aServer.close());
  await aServer.sync();
  assert.equal(aServer.store.feed(0).reports.length, 1);
  assert.equal((await fetch(`${aServer.url}${seshat.GOSSIP_HEADS_PATH}?since=0`)).status, 401);
  assert.equal((await fetch(`${aServer.url}${seshat.GOSSIP_HEADS_PATH}`, { method: "POST" })).status, 401);
  const notices: string[] = [];
  const bOptions = { dir: join(root, "b"), identity: b, port: 0, pollSeconds: 3600, now: clock,
    watch: [await watch("b")], peers: [pinned(a, aServer.url)], onNotice: (entry: { kind: string }) => notices.push(entry.kind) };
  const bServer = await seshat.startGossipMonitor(bOptions);
  try {
    await bServer.sync();
    assert.deepEqual(notices, ["conflict"]);
    const evidence = bServer.store.conflicts()[0];
    assert.equal(evidence?.registry, registry.did);
    assert.deepEqual(evidence?.reports.map((item) => item.root), ["b".repeat(64), "a".repeat(64)]);
    assert.deepEqual(bServer.store.feed(0).reports, []);
    assert.equal(aServer.store.conflicts().length, 0, "the receiving monitor did not send evidence back to its peer");
    assert.ok(existsSync(join(root, "b", "gossip-peer-cursors.json")));
  } finally { await bServer.close(); }
  const reopened = await seshat.startGossipMonitor(bOptions);
  t.after(() => reopened.close());
  await reopened.sync();
  assert.deepEqual(notices, ["conflict"], "peer cursors survive restart");
});

test("one peer cannot spend a whole sweep, and the peers after it are still read", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "seshat-monitor-budget-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const registry = seshat.generateAgentIdentity();
  const registryCard = await seshat.issueLayerCredential({ layer: "C1_core_identity", payload: seshat.sampleC1(registry, seshat.SAMPLE_SCRIBE, NOW),
    issuerDid: registry.did, subjectDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW });
  const watch = async (character: string) => ({ did: registry.did, registryCard, url: await headOrigin(await seshat.signTreeHead({
    registryDid: registry.did, key: registry.keys.verification, treeSize: 1, root: character.repeat(64), now: NOW,
  }), t) });
  const a = seshat.generateAgentIdentity();
  const b = seshat.generateAgentIdentity();
  // The peers a and b will serve are known before they start: a monitor only answers configured peers.
  const tightId = seshat.generateAgentIdentity();
  const roomyId = seshat.generateAgentIdentity();
  const served = [pinned(tightId, "http://127.0.0.1:1"), pinned(roomyId, "http://127.0.0.1:1")];
  const aServer = await seshat.startGossipMonitor({ dir: join(root, "a"), identity: a, port: 0, pollSeconds: 3600,
    now: clock, watch: [await watch("a")], peers: served });
  const bServer = await seshat.startGossipMonitor({ dir: join(root, "b"), identity: b, port: 0, pollSeconds: 3600,
    now: clock, watch: [await watch("b")], peers: served });
  t.after(() => aServer.close());
  t.after(() => bServer.close());
  await aServer.sync();
  await bServer.sync();

  // Two fetches is the registry head plus one peer: the second peer gets a notice rather than
  // being skipped silently, and a later sweep with room reads it.
  const notices: { kind: string; source: string; detail: string }[] = [];
  const tight = await seshat.startGossipMonitor({ dir: join(root, "tight"), identity: tightId, port: 0,
    pollSeconds: 3600, now: clock, watch: [], peers: [pinned(a, aServer.url), pinned(b, bServer.url)],
    maxFetchesPerSweep: 1, onNotice: (entry: { kind: string; source: string; detail: string }) => notices.push(entry) });
  t.after(() => tight.close());
  await tight.sync();
  // The peer that could not be read says so; it is not skipped in silence, and the sweep itself
  // finished rather than failing on the budget.
  const starved = notices.filter((entry) => /outbound fetch budget for this sweep is spent/.test(entry.detail));
  assert.equal(starved.length, 1, JSON.stringify(notices));
  assert.ok(starved[0]!.source === a.did || starved[0]!.source === b.did);

  const roomyNotices: string[] = [];
  const roomy = await seshat.startGossipMonitor({ dir: join(root, "roomy"), identity: roomyId, port: 0,
    pollSeconds: 3600, now: clock, watch: [], peers: [pinned(a, aServer.url), pinned(b, bServer.url)],
    onNotice: (entry: { detail: string }) => roomyNotices.push(entry.detail) });
  t.after(() => roomy.close());
  await roomy.sync();
  assert.deepEqual(roomyNotices, [], "with room in the budget no peer is turned away");
});

test("a peer cannot be configured on off-loopback plaintext transport", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-monitor-transport-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const peer = seshat.generateAgentIdentity();
  await assert.rejects(seshat.startGossipMonitor({ dir, identity: seshat.generateAgentIdentity(), port: 0, watch: [],
    peers: [pinned(peer, "http://example.invalid")] }), /requires HTTPS/);
});

test("publishing a particular split view is a separate operator action", () => {
  assert.equal(typeof Reflect.get(seshat, "publishGossipConflict"), "function");
});

test("explicit publication sends one held pair to one configured peer without relaying its original observers", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "seshat-publication-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const registry = seshat.generateAgentIdentity();
  const publisher = seshat.generateAgentIdentity();
  const witness = seshat.generateAgentIdentity();
  const receiver = seshat.generateAgentIdentity();
  const registryCard = await seshat.issueLayerCredential({ layer: "C1_core_identity", payload: seshat.sampleC1(registry, seshat.SAMPLE_SCRIBE, NOW),
    issuerDid: registry.did, subjectDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW });
  const watch = { did: registry.did, url: "http://127.0.0.1:1", registryCard };
  const dest = await seshat.startGossipMonitor({ dir: join(root, "dest"), identity: receiver, port: 0, pollSeconds: 3600, now: clock,
    watch: [watch], peers: [pinned(publisher, "http://127.0.0.1:1")] });
  t.after(() => dest.close());
  const dir = join(root, "source");
  const peer = pinned(receiver, dest.url);
  const observed = pinned(witness, "http://127.0.0.1:1");
  const store = new seshat.GossipStore({ dir, observer: pinned(publisher, "http://127.0.0.1:1"), peers: new Map([[witness.did, observed]]),
    watch: new Map([[registry.did, registryCard]]), now: clock });
  const head = async (character: string, observer: seshat.AgentIdentity) => seshat.signGossipHeadReport({ observer, observedAt: NOW,
    head: await seshat.signTreeHead({ registryDid: registry.did, key: registry.keys.verification, treeSize: 5, root: character.repeat(64), now: NOW }),
  });
  const local = await head("a", publisher);
  const other = await head("b", publisher);
  await assert.rejects(dest.store.acceptPublishedConflict(publisher.did, [local, { ...other, anchored: true }]), /not an independently anchored split view/);
  assert.deepEqual(dest.store.conflicts(), []);
  assert.equal(dest.store.feed(0).cursor, 0, "an invalid second report does not commit the first");
  await store.acceptLocal(local);
  await store.acceptPeer(witness.did, await head("b", witness));
  assert.deepEqual(dest.store.conflicts(), []);
  const options = { dir, identity: publisher, peers: [peer], watch: [watch], now: clock,
    peerDid: receiver.did, registry: registry.did, treeSize: 5 };
  await assert.rejects(seshat.publishGossipConflict({ ...options, publishConflict: false }), /explicit operator approval/);
  await assert.rejects(seshat.publishGossipConflict({ ...options, publishConflict: true, treeSize: 6 }), /no such local/);
  assert.deepEqual(dest.store.conflicts(), []);
  await seshat.publishGossipConflict({ ...options, publishConflict: true });
  const received = dest.store.conflicts()[0]?.reports ?? [];
  assert.deepEqual(received.map((report) => report.root), ["a".repeat(64), "b".repeat(64)]);
  assert.deepEqual(received.map((report) => report.observer), [publisher.did, publisher.did]);
  assert.deepEqual(dest.store.feed(0).reports, []);
});
