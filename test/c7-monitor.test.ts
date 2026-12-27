// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C7 from an independent monitor.
 *
 * A self-reported availability number is worth what trust in the agent is worth. These tests are about
 * the difference: the reading has an issuer that is not the subject, a window, a sample count, and an
 * age, and each of those can be wrong on its own.
 */

import assert from "node:assert/strict";
import { createPrivateKey, sign as cryptoSign } from "node:crypto";
import test from "node:test";
import { C7_OBSERVATION_TYP, observeC7, readC7 } from "../src/c7-monitor.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const monitor: AgentIdentity = generateAgentIdentity();
const agent: AgentIdentity = generateAgentIdentity();
const otherMonitor: AgentIdentity = generateAgentIdentity();

const key = { keyId: monitor.keys.verification.keyId, privateKeyJwk: monitor.keys.verification.privateKeyJwk as unknown as Record<string, unknown> };
const resolveKey = (kid: string): Record<string, unknown> | null => {
  for (const identity of [monitor, otherMonitor, agent]) {
    if (kid === `${identity.did}#${identity.keys.verification.keyId}`) return identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
  }
  return null;
};

const window = { from: new Date("2026-12-14T09:00:00.000Z"), to: new Date("2026-12-14T10:00:00.000Z") };

function observation(overrides: { availability?: number; latencyP99Ms?: number; sampleCount?: number; subjectDid?: string; now?: Date } = {}): string {
  return observeC7({
    monitorDid: monitor.did,
    subjectDid: overrides.subjectDid ?? agent.did,
    window,
    availability: overrides.availability ?? 0.999,
    latencyP99Ms: overrides.latencyP99Ms ?? 120,
    sampleCount: overrides.sampleCount ?? 10_000,
    method: "seshat-c7-monitor-v1",
    temporaryRestrictions: ["read-only until 12:00"],
    key,
    now: overrides.now ?? NOW,
  });
}

test("an independent observation is read as a C7 layer, and says who observed", () => {
  const reading = readC7(observation(), { resolveKey, subjectDid: agent.did, now: NOW });
  assert.equal(reading.valid, true, reading.errors.join("; "));
  assert.equal(reading.claims?.iss, monitor.did);
  assert.equal(reading.layer?.availability, 0.999);
  assert.equal(reading.layer?.timestamp, NOW.toISOString());
  assert.deepEqual(reading.layer?.temporary_restrictions, ["read-only until 12:00"]);
});

test("an agent cannot be its own independent monitor", () => {
  assert.throws(
    () => observeC7({ monitorDid: agent.did, subjectDid: agent.did, window, availability: 1, latencyP99Ms: 10, sampleCount: 10, method: "x", key: { keyId: agent.keys.verification.keyId, privateKeyJwk: agent.keys.verification.privateKeyJwk as unknown as Record<string, unknown> }, now: NOW }),
    /own independent monitor/,
  );
});

test("a reading about another agent, or from a monitor this reader does not accept, is refused", () => {
  const wrongSubject = readC7(observation(), { resolveKey, subjectDid: otherMonitor.did, now: NOW });
  assert.equal(wrongSubject.valid, false);
  assert.ok(wrongSubject.errors.some((problem) => problem.includes("not ") && problem.includes(otherMonitor.did)), wrongSubject.errors.join("; "));

  const notAccepted = readC7(observation(), { resolveKey, subjectDid: agent.did, now: NOW, acceptMonitors: [otherMonitor.did] });
  assert.equal(notAccepted.valid, false);
  assert.ok(notAccepted.errors.some((problem) => problem.includes("does not accept")), notAccepted.errors.join("; "));
});

test("an old reading is not a reading of now", () => {
  const stale = readC7(observation(), { resolveKey, subjectDid: agent.did, now: new Date(NOW.getTime() + 600_000) });
  assert.equal(stale.valid, false);
  assert.ok(stale.errors.some((problem) => problem.includes("old and this reader accepts")), stale.errors.join("; "));
});

test("numbers that cannot be true are refused before they are compared with anything", () => {
  for (const [name, options] of [
    ["availability above one", { availability: 1.2 }],
    ["negative latency", { latencyP99Ms: -1 }],
    ["negative samples", { sampleCount: -5 }],
  ] as const) {
    assert.throws(() => observation(options as never), /availability is a fraction|positive number|whole number/, name);
  }
});

test("an observation signed by another key, or typed as something else, is refused", () => {
  const forged = observeC7({
    monitorDid: monitor.did,
    subjectDid: agent.did,
    window,
    availability: 1,
    latencyP99Ms: 1,
    sampleCount: 1,
    method: "x",
    key: { keyId: key.keyId, privateKeyJwk: otherMonitor.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const forgedReading = readC7(forged, { resolveKey, subjectDid: agent.did, now: NOW });
  assert.equal(forgedReading.valid, false);
  assert.ok(forgedReading.errors.includes("the observation's signature does not verify"), forgedReading.errors.join("; "));

  const [header, payload, signature] = observation().split(".");
  const retyped = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "JWT" })).toString("base64url");
  const reading = readC7(`${retyped}.${payload}.${signature}`, { resolveKey, subjectDid: agent.did, now: NOW });
  assert.equal(reading.valid, false);
  assert.ok(reading.errors.some((problem) => problem.includes(C7_OBSERVATION_TYP)), reading.errors.join("; "));
});

test("a reading edited after signing is refused", () => {
  const [header, payload, signature] = observation().split(".");
  const claims = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const improved = Buffer.from(JSON.stringify({ ...claims, availability: 1 })).toString("base64url");
  const reading = readC7(`${header}.${improved}.${signature}`, { resolveKey, subjectDid: agent.did, now: NOW });
  assert.equal(reading.valid, false);
  assert.ok(reading.errors.includes("the observation's signature does not verify"), reading.errors.join("; "));
});

test("a self-signed reading is refused even when the signature is valid", () => {
  // The agent signs an observation about itself: the signature checks out, and the reading is still not
  // independent. `observeC7` refuses to produce this, so it is built by hand the way an agent would.
  const claims = {
    iss: agent.did,
    subject: agent.did,
    observed_at: NOW.toISOString(),
    window: { from: window.from.toISOString(), to: window.to.toISOString() },
    availability: 1,
    latency_p99_ms: 5,
    sample_count: 100,
    method: "self",
    jti: "j-1",
  };
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: C7_OBSERVATION_TYP, kid: `${agent.did}#${agent.keys.verification.keyId}` })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: agent.keys.verification.privateKeyJwk as never, format: "jwk" }));
  const reading = readC7(`${header}.${payload}.${signature.toString("base64url")}`, { resolveKey, subjectDid: agent.did, now: NOW });
  assert.equal(reading.valid, false);
  assert.ok(reading.errors.some((problem) => problem.includes("not an independent reading")), reading.errors.join("; "));
});
