// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import * as seshat from "../src/index.js";

test("a monitor has an independent report and evidence store", () => {
  assert.equal(typeof Reflect.get(seshat, "GossipStore"), "function");
});

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function fixture(t: TestContext, anchored = true, maxEvidenceHeads = 8, maxReportsPerRegistry = 8,
  extra: { maxFeedBytes?: number; maxProofBytes?: number } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "seshat-gossip-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const observer = seshat.generateAgentIdentity();
  const remote = seshat.generateAgentIdentity();
  const registry = seshat.generateAgentIdentity();
  const card = await seshat.issueLayerCredential({
    layer: "C1_core_identity", payload: seshat.sampleC1(registry, seshat.SAMPLE_SCRIBE, NOW), issuerDid: registry.did,
    subjectDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW,
  });
  const pin = (identity: seshat.AgentIdentity) => ({ did: identity.did, keyId: identity.keys.verification.keyId,
    publicKeyMultibase: identity.keys.verification.publicKeyMultibase });
  const options = { dir, observer: pin(observer), peers: new Map([[remote.did, pin(remote)]]), now: () => NOW,
    watch: new Map([[registry.did, anchored ? card : null]]), maxEvidenceHeads, maxReportsPerRegistry, ...extra };
  const make = async (size: number, root: string, source: "local" | "peer" = "local") => {
    const head = await seshat.signTreeHead({ registryDid: registry.did, key: registry.keys.verification, treeSize: size,
      root: root.repeat(64), now: NOW });
    return seshat.signGossipHeadReport({ observer: source === "local" ? observer : remote, head, observedAt: NOW });
  };
  return { open: () => new seshat.GossipStore(options), make, remote: remote.did, registry: registry.did };
}

test("a same-size anchored conflict keeps both signed views across restart and holds them out of the feed", async (t) => {
  const { open, make, remote } = await fixture(t);
  const first = await make(3, "a");
  const second = await make(3, "b", "peer");
  const store = open();
  assert.equal((await store.acceptLocal(first)).outcome, "accepted");
  assert.deepEqual(store.feed(0).reports, [first]);
  assert.equal((await store.acceptPeer(remote, second)).outcome, "conflict");
  assert.equal((await store.acceptPeer(remote, second)).outcome, "duplicate");
  const reopened = open();
  assert.deepEqual(reopened.conflicts()[0]?.reports, [first, second]);
  assert.deepEqual(reopened.feed(0).reports, []);
});

test("different sizes and unanchored same-size views do not produce evidence, and peer reports are not relayed", async (t) => {
  const unanchored = await fixture(t, false);
  const store = unanchored.open();
  const local = await unanchored.make(3, "a");
  await store.acceptLocal(local);
  await store.acceptPeer(unanchored.remote, await unanchored.make(3, "b", "peer"));
  assert.deepEqual(store.conflicts(), []);
  assert.deepEqual(store.feed(0).reports, [local]);
  const anchored = await fixture(t);
  const fresh = anchored.open();
  await fresh.acceptLocal(await anchored.make(3, "a"));
  await fresh.acceptPeer(anchored.remote, await anchored.make(4, "b", "peer"));
  assert.deepEqual(fresh.conflicts(), []);
});

test("when evidence fills its quota, older evidence stays and publication is held", async (t) => {
  const { open, make, remote } = await fixture(t, true, 2);
  const store = open();
  await store.acceptLocal(await make(3, "a"));
  await store.acceptPeer(remote, await make(3, "b", "peer"));
  const evidence = store.conflicts();
  await assert.rejects(store.acceptPeer(remote, await make(3, "c", "peer")), /quota reached/);
  assert.deepEqual(open().conflicts(), evidence);
  assert.throws(() => open().feed(0), /feed held/);
});

test("the local feed is paged and bounded, independent of peer receipts", async (t) => {
  const { open, make, remote } = await fixture(t, true, 8, 2);
  const store = open();
  await store.acceptLocal(await make(1, "a"));
  await store.acceptPeer(remote, await make(2, "b", "peer"));
  const afterPeer = store.feed(0).cursor;
  const local = await make(2, "b");
  await store.acceptLocal(local);
  assert.deepEqual(store.feed(afterPeer).reports, [local], "a local observation gets its own cursor");
  const later = await make(3, "c");
  await store.acceptLocal(later);
  const first = store.feed(0, 1);
  assert.equal(first.more, true);
  assert.deepEqual(first.reports, [local], "older observations were evicted");
  assert.deepEqual(store.feed(first.cursor).reports, [later]);
});

test("a page is bounded by bytes, and a report that does not fit moves to the next page", async (t) => {
  const { open, make } = await fixture(t, true, 8, 64, { maxFeedBytes: seshat.MIN_FEED_BYTES });
  const store = open();
  for (let size = 1; size <= 50; size += 1) await store.acceptLocal(await make(size, "a"));
  const page = store.feed(0);
  assert.ok(page.reports.length > 0, "one report always fits, so the cursor can always move");
  assert.ok(page.reports.length < 50, "the budget, not the count limit, decides how many fit");
  assert.ok(Buffer.byteLength(JSON.stringify(page), "utf8") <= seshat.MIN_FEED_BYTES,
    "the page fits the budget it was configured with");
  assert.equal(page.more, true);
  const rest = store.feed(page.cursor);
  assert.equal(page.reports.length + rest.reports.length, 50, "nothing is lost between pages");
});

test("a store cannot be configured past the page a puller accepts, or below one report", async (t) => {
  const { open: overPage } = await fixture(t, true, 8, 8, { maxFeedBytes: seshat.MAX_FEED_BYTES + 1 });
  assert.throws(() => overPage(), /feed page bytes must be between 1 and/);
  const { open: tinyPage } = await fixture(t, true, 8, 8, { maxFeedBytes: seshat.MIN_FEED_BYTES - 1 });
  assert.throws(() => tinyPage(), /a feed page must be at least/);
  const { open: overProofs } = await fixture(t, true, 8, 8, { maxProofBytes: seshat.MAX_FEED_PROOF_BYTES + 1 });
  assert.throws(() => overProofs(), /held-proof bytes must be between 1 and/);
});

test("the puller's cap is at least the largest page a store may serve", () => {
  assert.ok(seshat.PULLER_PAGE_MAX_BYTES > seshat.MAX_FEED_BYTES,
    "a page at the server's maximum must fit inside what the puller will read");
  assert.ok(seshat.MAX_FEED_PROOF_BYTES < seshat.MAX_FEED_BYTES, "proofs take a share of the page, not all of it");
});
