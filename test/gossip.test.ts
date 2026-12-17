// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import * as seshat from "../src/index.js";

test("monitors can sign and independently verify a head report", () => {
  assert.equal(typeof Reflect.get(seshat, "signGossipHeadReport"), "function");
  assert.equal(typeof Reflect.get(seshat, "verifyGossipHeadReport"), "function");
});

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function headFixture() {
  const registry = seshat.generateAgentIdentity();
  const observer = seshat.generateAgentIdentity();
  const card = await seshat.issueLayerCredential({
    layer: "C1_core_identity", payload: seshat.sampleC1(registry, seshat.SAMPLE_SCRIBE, NOW), subjectDid: registry.did,
    issuerDid: registry.did, issuerRole: "agent", issuerKey: registry.keys.verification, now: NOW,
  });
  const head = await seshat.signTreeHead({ registryDid: registry.did, key: registry.keys.verification,
    treeSize: 1, root: "a".repeat(64), now: NOW });
  const peer = { did: observer.did, keyId: observer.keys.verification.keyId,
    publicKeyMultibase: observer.keys.verification.publicKeyMultibase };
  return { registry, observer, card, head, peer };
}

test("receiver verification derives anchor status independently of the sender's signed label", async () => {
  const { registry, observer, card, head, peer } = await headFixture();
  const reported = await seshat.signGossipHeadReport({ observer, head, observedAt: NOW, registryCard: card });
  assert.equal(reported.anchored, true);
  const unanchored = await seshat.verifyGossipHeadReport(reported, { peer, watch: new Map([[registry.did, null]]), now: NOW });
  assert.equal(unanchored.valid, true);
  assert.equal(unanchored.anchoredByReceiver, false);
  const plain = await seshat.signGossipHeadReport({ observer, head, observedAt: NOW });
  assert.equal(plain.anchored, false);
  const receiverVerified = await seshat.verifyGossipHeadReport(plain, { peer, watch: new Map([[registry.did, card]]), now: NOW });
  assert.equal(receiverVerified.valid, true, receiverVerified.errors.join("; "));
  assert.equal(receiverVerified.anchoredByReceiver, true);
  assert.equal(receiverVerified.report?.head, head);
});

test("reports cannot change a signed field or name an unwatched registry or unconfigured peer", async () => {
  const { registry, observer, card, head, peer } = await headFixture();
  const report = await seshat.signGossipHeadReport({ observer, head, observedAt: NOW });
  const options = { peer, watch: new Map([[registry.did, card]]), now: NOW };
  for (const wrong of [{ ...report, anchored: true }, { ...report, tree_size: report.tree_size + 1 }, { ...report, extra: "field" }]) {
    assert.equal((await seshat.verifyGossipHeadReport(wrong, options)).valid, false);
  }
  assert.equal((await seshat.verifyGossipHeadReport(report, { ...options, watch: new Map() })).valid, false);
  assert.equal((await seshat.verifyGossipHeadReport(report, { ...options, peer: { ...peer, keyId: "verification-9" } })).valid, false);
});

test("an inconsistent configured registry anchor is a refusal, not an unanchored fallback", async () => {
  const { registry, observer, head, peer } = await headFixture();
  const stranger = await headFixture();
  const report = await seshat.signGossipHeadReport({ observer, head, observedAt: NOW });
  const verdict = await seshat.verifyGossipHeadReport(report, { peer, watch: new Map([[registry.did, stranger.card]]), now: NOW });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /configured registry card is invalid/);
});
