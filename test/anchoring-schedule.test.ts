// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Anchoring on a schedule rather than on every append (R-088).
 *
 * The anchor is a transaction, so one per action prices acting. These tests hold the behaviour that replaces
 * it: appends publish nothing, a fire publishes the current head once, a fire with nothing new publishes
 * nothing, and the per-append path is still there for a caller that wants it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  appendAction,
  appendAnchoredAction,
  generateAgentIdentity,
  LocalAnchor,
  ScheduledAnchoring,
  DEFAULT_ANCHOR_INTERVAL_MS,
  type ActionEntry,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

interface Lab {
  subject: AgentIdentity;
  witness: AgentIdentity;
  entries: ActionEntry[];
}

function lab(): Lab {
  return { subject: generateAgentIdentity(), witness: generateAgentIdentity(), entries: [] };
}

function witnessOf(l: Lab) {
  return { did: l.witness.did, keyId: l.witness.keys.verification.keyId, privateKeyJwk: l.witness.keys.verification.privateKeyJwk as Record<string, unknown> };
}

/** Append without anchoring: what the scheduled path expects a writer to do. */
async function append(l: Lab, kind: string, at: string, facts: Record<string, string> = { agreement_id: "agr-1", terms_hash: "sha3-256:aa" }): Promise<ActionEntry> {
  const entry = await appendAction({
    entries: l.entries,
    action: { at, kind, facts },
    subject: l.subject.did,
    witness: witnessOf(l),
  });
  l.entries.push(entry);
  return entry;
}

function schedulerFor(l: Lab, anchor: LocalAnchor, intervalMs?: number) {
  return new ScheduledAnchoring({
    anchor,
    did: l.subject.did,
    read: () => ({ head: l.entries.length === 0 ? null : (l.entries[l.entries.length - 1] as ActionEntry) }),
    now: () => NOW,
    ...(intervalMs === undefined ? {} : { intervalMs }),
  });
}

test("appending publishes nothing, and one fire publishes the head it finds", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  const scheduler = schedulerFor(l, anchor);

  await append(l, "work.agreement@1", "2026-12-01T10:00:00.000Z");
  await append(l, "work.completed@1", "2026-12-02T10:00:00.000Z", { agreement_id: "agr-1", attestation_id: "att-1" });
  await append(l, "payment.settled@1", "2026-12-03T10:00:00.000Z", { receipt_id: "rcp-1", rail: "x402" });
  assert.equal(anchor.all().length, 0, "an append wrote an anchor, which is the per-append behaviour this replaces");

  const receipt = await scheduler.anchorIfMoved();
  assert.notEqual(receipt, null, "the fire published nothing");
  assert.equal(anchor.all().length, 1, "one fire should publish exactly one anchor");
  const record = anchor.all()[0]?.record;
  assert.equal(record?.id.startsWith("did:seshat:") || record?.id.length > 0, true);
  assert.equal(scheduler.anchored?.length, 3, "the anchor should name the log's length, not the number of appends since the last fire");
  assert.equal(scheduler.anchored?.head, l.entries[2]?.hash, "the anchor should name the log's current head");
  assert.equal(scheduler.writeCount, 1);
});

test("a fire with nothing new publishes nothing, so an idle log costs nothing", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  const scheduler = schedulerFor(l, anchor);

  await append(l, "work.agreement@1", "2026-12-01T10:00:00.000Z");
  await scheduler.anchorIfMoved();
  const second = await scheduler.anchorIfMoved();
  const third = await scheduler.anchorIfMoved();
  assert.equal(second, null);
  assert.equal(third, null);
  assert.equal(anchor.all().length, 1, "an unchanged head was anchored again");
  assert.equal(scheduler.writeCount, 1);
});

test("an empty log publishes nothing", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  const scheduler = schedulerFor(l, anchor);
  assert.equal(await scheduler.anchorIfMoved(), null);
  assert.equal(anchor.all().length, 0);
});

test("after another append the next fire publishes the new head, and only that one", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  const scheduler = schedulerFor(l, anchor);

  await append(l, "work.agreement@1", "2026-12-01T10:00:00.000Z");
  await scheduler.anchorIfMoved();
  await append(l, "work.completed@1", "2026-12-02T10:00:00.000Z", { agreement_id: "agr-1", attestation_id: "att-1" });
  const receipt = await scheduler.anchorIfMoved();
  assert.notEqual(receipt, null);
  assert.equal(anchor.all().length, 2);
  assert.equal(scheduler.anchored?.length, 2);
  assert.equal(scheduler.anchored?.head, l.entries[1]?.hash);
});

test("the timer anchors on its own, and stop() ends it", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  const scheduler = schedulerFor(l, anchor, 10);
  await append(l, "work.agreement@1", "2026-12-01T10:00:00.000Z");

  scheduler.start();
  // Wait for the first fire rather than sleeping a fixed time: a fixed sleep is a flake on a loaded runner.
  const deadline = Date.now() + 2_000;
  while (anchor.all().length === 0 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(anchor.all().length, 1, "the timer never anchored");
  scheduler.stop();

  // And a stopped scheduler does not keep writing, even after appends that would otherwise be anchored.
  await append(l, "work.completed@1", "2026-12-02T10:00:00.000Z", { agreement_id: "agr-1", attestation_id: "att-1" });
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.equal(anchor.all().length, 1, "a stopped scheduler wrote again");
});

test("the per-append path is still there, and it publishes once per append", async () => {
  const l = lab();
  const anchor = new LocalAnchor();
  for (const [kind, at] of [
    ["work.agreement@1", "2026-12-01T10:00:00.000Z"],
    ["work.completed@1", "2026-12-02T10:00:00.000Z"],
  ] as const) {
    const appended = await appendAnchoredAction({
      entries: l.entries,
      action: { at, kind, facts: { agreement_id: "agr-1" } },
      subject: l.subject.did,
      witness: witnessOf(l),
      anchor,
    });
    l.entries.push(appended.entry);
  }
  assert.equal(anchor.all().length, 2, "the per-append path should publish one anchor per append");
  assert.equal(DEFAULT_ANCHOR_INTERVAL_MS, 60_000, "the default interval moved; an operator's cost moved with it");
});
