// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The monitor as a process: it ticks on a clock, signs each refreshed C7, hands it on, and answers what it
 * has done (SPEC §12.57, R-093).
 *
 * The loop and the freshness rule were built and tested; nothing ran them. These tests hold the parts a
 * running monitor adds - the credential it issues, the publish it performs, the failure it survives, and
 * the three routes an operator reads.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeLayerCredential,
  generateAgentIdentity,
  isRefreshDue,
  SAMPLE_SCRIBE,
  sampleC7,
  startMonitor,
  type C7LiveOperational,
  type MonitorTarget,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

function target(subject: string): MonitorTarget {
  return { id: subject, subject, layer: sampleC7(SAMPLE_SCRIBE, NOW) as C7LiveOperational };
}

test("a tick issues a C7 credential signed by the monitor, and publishes it", async () => {
  const monitor = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const published: { credential: string; id: string }[] = [];
  const service = await startMonitor({
    targets: () => [target(subject.did)],
    signer: { did: monitor.did, key: monitor.keys.verification },
    publish: (credential, entry) => {
      published.push({ credential, id: entry.id });
    },
    now: () => new Date("2026-12-14T10:06:00.000Z"),
    intervalMs: 3_600_000,
    port: 0,
  });
  try {
    const report = await service.service.tick();
    assert.deepEqual(report.refreshed.map((entry) => entry.id), [subject.did]);
    assert.equal(published.length, 1);

    const decoded = decodeLayerCredential(published[0].credential);
    assert.equal(decoded.seshat.layer, "C7_live_operational");
    assert.equal(decoded.iss, monitor.did);
    assert.equal(decoded.sub, subject.did);
    assert.equal(decoded.seshat.issuer_role, "network-monitor");
    // Five minutes after the layer it replaces, which is the window the requirement names.
    assert.equal(new Date(decoded.iat * 1000).toISOString(), "2026-12-14T10:06:00.000Z");
  } finally {
    await service.close();
  }
});

test("a layer inside its window is left alone, and a second tick does not re-sign it", async () => {
  const monitor = generateAgentIdentity();
  const subject = generateAgentIdentity();
  let published = 0;
  const service = await startMonitor({
    targets: () => [target(subject.did)],
    signer: { did: monitor.did, key: monitor.keys.verification },
    publish: () => {
      published += 1;
    },
    now: () => new Date("2026-12-14T10:06:00.000Z"),
    intervalMs: 3_600_000,
    port: 0,
  });
  try {
    const first = await service.service.tick();
    assert.equal(first.refreshed.length, 1);
    const second = await service.service.tick();
    assert.deepEqual(second.skipped, [subject.did]);
    assert.equal(published, 1);
  } finally {
    await service.close();
  }
});

test("a publish that throws is reported, not thrown, and the loop carries on", async () => {
  const monitor = generateAgentIdentity();
  const first = generateAgentIdentity();
  const second = generateAgentIdentity();
  const published: string[] = [];
  const service = await startMonitor({
    targets: () => [target(first.did), target(second.did)],
    signer: { did: monitor.did, key: monitor.keys.verification },
    publish: (credential, entry) => {
      if (entry.id === first.did) throw new Error("the registry is down");
      published.push(entry.id);
    },
    now: () => new Date("2026-12-14T10:06:00.000Z"),
    intervalMs: 3_600_000,
    port: 0,
  });
  try {
    const report = await service.service.tick();
    assert.deepEqual(published, [second.did]);
    assert.deepEqual(report.refreshed.map((entry) => entry.id), [second.did]);
    assert.equal(report.failed.length, 1);
    assert.match(report.failed[0].error, /the registry is down/);
  } finally {
    await service.close();
  }
});

test("the three routes answer liveness, what the last tick did, and a driven pass", async () => {
  const monitor = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const service = await startMonitor({
    targets: () => [target(subject.did)],
    signer: { did: monitor.did, key: monitor.keys.verification },
    publish: () => {},
    now: () => new Date("2026-12-14T10:06:00.000Z"),
    intervalMs: 3_600_000,
    port: 0,
  });
  try {
    const health = await fetch(`${service.url}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json() as { status: string }).status, "ok");

    const before = await (await fetch(`${service.url}/status`)).json() as { ticks: number; last_tick: unknown };
    assert.equal(before.ticks, 0);
    assert.equal(before.last_tick, null);

    const tick = await fetch(`${service.url}/tick`, { method: "POST" });
    assert.equal(tick.status, 200);
    assert.deepEqual((await tick.json() as { refreshed: string[] }).refreshed, [subject.did]);

    const after = await (await fetch(`${service.url}/status`)).json() as { ticks: number; published: number; last_tick: { refreshed: string[] } };
    assert.equal(after.ticks, 1);
    assert.equal(after.published, 1);
    assert.deepEqual(after.last_tick.refreshed, [subject.did]);

    const missing = await fetch(`${service.url}/register`, { method: "POST" });
    assert.equal(missing.status, 404, "a monitor does not register passports");
  } finally {
    await service.close();
  }
});

test("a refreshed layer is fresh by the rule the loop uses, and the old one is not", async () => {
  const monitor = generateAgentIdentity();
  const subject = generateAgentIdentity();
  let issued: C7LiveOperational | null = null;
  const service = await startMonitor({
    targets: () => [target(subject.did)],
    signer: { did: monitor.did, key: monitor.keys.verification },
    publish: (credential) => {
      issued = decodeLayerCredential(credential).layer as C7LiveOperational;
    },
    now: () => new Date("2026-12-14T10:06:00.000Z"),
    intervalMs: 3_600_000,
    port: 0,
  });
  try {
    await service.service.tick();
    assert.ok(issued !== null);
    const at = new Date("2026-12-14T10:07:00.000Z");
    assert.equal(isRefreshDue(issued as C7LiveOperational, at), false);
    assert.equal(isRefreshDue(sampleC7(SAMPLE_SCRIBE, NOW) as C7LiveOperational, at), true);
  } finally {
    await service.close();
  }
});

test("a monitor whose key is not a verification key refuses to start", async () => {
  const monitor = generateAgentIdentity();
  await assert.rejects(
    () =>
      startMonitor({
        targets: () => [],
        signer: { did: monitor.did, key: monitor.keys.assertion },
        publish: () => {},
        port: 0,
      }),
    /signed with a verification key/,
  );
});

test("a target with published sources is signed from what the monitor observed, and refused when nothing answered", async () => {
  const monitor = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const issued: C7LiveOperational[] = [];
  const answers: Record<string, { status: number; body: string }> = {
    "https://agent.example/health": { status: 200, body: JSON.stringify({ load: 0.5, capacity: 0.9 }) },
  };
  let clockNow = new Date(NOW.getTime() + 10 * 60 * 1000);
  const service = await startMonitor({
    now: () => clockNow,
    targets: () => [
      {
        ...target(subject.did),
        // The agent asserts nothing here: the numbers the monitor signs are the ones its own reading produced.
        sources: [{ label: "primary", url: "https://agent.example/health" }],
      },
    ],
    signer: { did: monitor.did, key: monitor.keys.verification },
    fetch: async (url: string) => {
      const answer = answers[url];
      if (answer === undefined) throw new Error(`no answer for ${url}`);
      return answer;
    },
    publish: (credential) => {
      issued.push(decodeLayerCredential(credential).layer as C7LiveOperational);
    },
  });
  try {
    const report = await service.service.tick();
    assert.equal(report.failed.length, 0, JSON.stringify(report.failed));
    assert.equal(issued.length, 1);
    assert.equal(issued[0]?.current_load, 0.5);
    assert.equal(issued[0]?.available_capacity, 0.9);
    assert.equal(issued[0]?.availability, 1);

    // The endpoint goes down. A monitor that observed nothing has nothing to sign, and the tick says which
    // source refused rather than signing the last numbers it saw.
    delete answers["https://agent.example/health"];
    clockNow = new Date(NOW.getTime() + 20 * 60 * 1000);
    const later = await service.service.tick();
    assert.equal(later.refreshed.length, 0);
    assert.equal(later.failed.length, 1);
    assert.match(later.failed[0]?.error ?? "", /none of the 1 source\(s\) answered/);
    assert.equal(issued.length, 1, "nothing was published for a target the monitor could not observe");
  } finally {
    await service.close();
  }
});
