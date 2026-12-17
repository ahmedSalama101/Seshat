// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The update proof's authorization window.
 *
 * A proof is a signature by the *old* assertion key over `prev` and `next`, judged at the instant it
 * was made (`iat`) rather than at the wall clock, so a key retired after signing still authorised
 * what it signed. That is right, and on its own it left the window open at both ends: nothing bounded
 * how long a proof may last, nothing refused an `iat` in the future, nothing bound the protected
 * `kid` to the subject, and the key archive enforced only upper bounds, so a key could sign before it
 * existed.
 *
 * What these rules do not do: they do not stop a holder of a legitimately active assertion key from
 * backdating `iat` to an instant the key was active, and they cannot, offline, because the previous
 * version is not present to compare against. SPEC §8 says so rather than implying otherwise; §18.1 is
 * what orders versions.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  assemblePassport,
  emptyRevocationList,
  generateAgentIdentity,
  keyIdFor,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const seconds = (date: Date): number => Math.floor(date.getTime() / 1000);

async function firstVersion(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  });
}

/**
 * The second version, with an update proof the caller shapes: the two versions are real, and only the
 * proof's own members vary, so each assertion below isolates one rule.
 */
async function supersession(options: {
  identity: AgentIdentity;
  first: PassportEnvelope;
  iat: number;
  exp: number;
  kid?: string;
  c1?: ReturnType<typeof sampleC1>;
}): Promise<PassportEnvelope> {
  const { identity, first } = options;
  const second = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: options.c1 ?? sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  });
  const payload = {
    iss: identity.did,
    typ: "seshat-update-proof",
    prev: first.passport_meta.passport_hash,
    next: second.passport_meta.passport_hash,
    iat: options.iat,
    exp: options.exp,
  };
  const proof = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: options.kid ?? keyIdFor(identity.did, "assertion-1") })
    .sign(await (await import("../src/keys.js")).signingKey(identity.keys.assertion));
  return {
    ...second,
    passport_meta: { ...second.passport_meta, previous_version_hash: first.passport_meta.passport_hash },
    update_proof: proof,
  };
}

async function updateProofDetail(passport: PassportEnvelope): Promise<string> {
  const verdict = await verifyPassport(passport, { revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(verdict.status, "invalid", "the passport must be refused");
  return verdict.checks.find((check) => check.id === "update-proof")?.detail ?? "";
}

test("a key retired at the proof's own instant cannot have signed it", async () => {
  // SPEC §8.1: eligibility is judged at `iat`, and at equality the key is already retired. The
  // worked example used to say the verifier did not read `iat` and then signed with the retiring key
  // at the exact retirement instant, which the table refuses.
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  const rotation = new Date(NOW.getTime());
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const retired = {
    ...c1,
    key_archive: c1.key_archive.map((entry) =>
      entry.role === "assertion" ? { ...entry, active_until: rotation.toISOString() } : entry,
    ),
  };

  const atTheInstant = await supersession({
    identity, first, c1: retired,
    iat: seconds(rotation),
    exp: seconds(new Date(rotation.getTime() + 90 * DAY)),
  });
  assert.match(await updateProofDetail(atTheInstant), /retired|not a key/, "equality is already retired");

  const aSecondBefore = await supersession({
    identity, first, c1: retired,
    iat: seconds(new Date(rotation.getTime() - 1000)),
    exp: seconds(new Date(rotation.getTime() + 90 * DAY)),
  });
  const verdict = await verifyPassport(aSecondBefore, { revocations: emptyRevocationList(NOW), now: NOW });
  const updateProof = verdict.checks.find((check) => check.id === "update-proof");
  assert.equal(updateProof?.status, "pass", updateProof?.detail);
});

test("an update proof whose iat is in the future is refused", async () => {
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  const passport = await supersession({
    identity,
    first,
    iat: seconds(new Date(NOW.getTime() + 30 * DAY)),
    exp: seconds(new Date(NOW.getTime() + 60 * DAY)),
  });
  assert.match(await updateProofDetail(passport), /future/);
});

test("an update proof that lasts longer than the window is refused", async () => {
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  const passport = await supersession({
    identity,
    first,
    iat: seconds(new Date(NOW.getTime() - 400 * DAY)),
    exp: seconds(new Date(NOW.getTime() + 400 * DAY)),
  });
  assert.match(await updateProofDetail(passport), /window|at most/);
});

test("an update proof whose key id names another DID is refused", async () => {
  const identity = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const first = await firstVersion(identity);
  const passport = await supersession({
    identity,
    first,
    iat: seconds(NOW),
    exp: seconds(new Date(NOW.getTime() + 90 * DAY)),
    // The fragment is the subject's; the DID in front of it is not.
    kid: keyIdFor(stranger.did, "assertion-1"),
  });
  assert.match(await updateProofDetail(passport), /names|not the passport subject|another DID/);
});

test("a key cannot sign an update proof before it became active", async () => {
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  // The assertion key only becomes active in December; the proof claims November.
  const activeFrom = "2026-12-01T00:00:00.000Z";
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const archive = c1.key_archive.map((entry) =>
    entry.role === "assertion" ? { ...entry, active_from: activeFrom } : entry,
  );
  const passport = await supersession({
    identity,
    first,
    iat: seconds(new Date("2026-11-01T00:00:00.000Z")),
    exp: seconds(new Date("2027-01-01T00:00:00.000Z")),
    c1: { ...c1, key_archive: archive },
  });
  assert.match(await updateProofDetail(passport), /active|not yet/);
});
