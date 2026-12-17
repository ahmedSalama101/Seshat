// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import * as oap from "../src/index.js";

test("a monitor exposes a configured peer pull service", () => {
  assert.equal(typeof Reflect.get(oap, "startGossipMonitor"), "function");
});

const NOW = new Date("2026-12-14T10:00:00.000Z");
const clock = () => NOW;

async function headOrigin(head: string, t: TestContext): Promise<string> {
  const server = createServer((req, res) => {
    assert.equal(req.url, "/log/head");
    res.end(JSON.stringify({ head }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeIdleConnections(); }));
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

const pinned = (identity: oap.AgentIdentity, url: string) => ({ did: identity.did, url,
  keyId: identity.keys.verification.keyId, publicKeyMultibase: identity.keys.verification.publicKeyMultibase });

test("configured peers pull heads, verify locally and retain a same-size conflict without publication", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "oap-monitor-pull-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const registry = oap.generateAgentIdentity();
  const a = oap.generateAgentIdentity();
  const b = oap.generateAgentIdentity();
  const registryCard = await oap.issueLayerCredential({ layer: "C1_core_identity", payload: oap.sampleC1(registry, oap.SAMPLE_SCRIBE, NOW),
    issuerDid: registry.did, subjectDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW });
  const watch = async (character: string) => ({ did: registry.did, registryCard, url: await headOrigin(await oap.signTreeHead({
    registryDid: registry.did, key: registry.keys.verification, treeSize: 1, root: character.repeat(64), now: NOW,
  }), t) });
  const aServer = await oap.startGossipMonitor({ dir: join(root, "a"), identity: a, port: 0, pollSeconds: 3600,
    now: clock, watch: [await watch("a")], peers: [pinned(b, "http://127.0.0.1:1")] });
  t.after(() => aServer.close());
  await aServer.sync();
  assert.equal(aServer.store.feed(0).reports.length, 1);
  assert.equal((await fetch(`${aServer.url}${oap.GOSSIP_HEADS_PATH}?since=0`)).status, 401);
  assert.equal((await fetch(`${aServer.url}${oap.GOSSIP_HEADS_PATH}`, { method: "POST" })).status, 404);
  const notices: string[] = [];
  const bOptions = { dir: join(root, "b"), identity: b, port: 0, pollSeconds: 3600, now: clock,
    watch: [await watch("b")], peers: [pinned(a, aServer.url)], onNotice: (entry: { kind: string }) => notices.push(entry.kind) };
  const bServer = await oap.startGossipMonitor(bOptions);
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
  const reopened = await oap.startGossipMonitor(bOptions);
  t.after(() => reopened.close());
  await reopened.sync();
  assert.deepEqual(notices, ["conflict"], "peer cursors survive restart");
});

test("a peer cannot be configured on off-loopback plaintext transport", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "oap-monitor-transport-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const peer = oap.generateAgentIdentity();
  await assert.rejects(oap.startGossipMonitor({ dir, identity: oap.generateAgentIdentity(), port: 0, watch: [],
    peers: [pinned(peer, "http://example.invalid")] }), /requires HTTPS/);
});
