// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The verdict's usable window (SPEC §8.2).
 *
 * A verdict is an answer about a moment. These tests are about the difference between "stale" and
 * "unusable": a verdict past its window is refused by the code that consumes it, and one that
 * states no window at all is refused too, because an answer of unknown age is not an answer.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  assertVerdictUsable,
  DEFAULT_VERDICT_CLOCK_SKEW_SECONDS,
  DEFAULT_VERDICT_MAX_AGE_SECONDS,
  evaluateAcceptancePolicy,
  generateAgentIdentity,
  parseAcceptancePolicy,
  sampleC1,
  sampleC2,
  sampleC4,
  SAMPLE_SCRIBE,
  verdictUsable,
  verdictWindowProblem,
  verifyPassport,
  type PassportEnvelope,
  type VerifyResult,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-19T10:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function passport(): Promise<PassportEnvelope> {
  const identity = generateAgentIdentity();
  return await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: identity.did,
        issuerRole: "registry",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

test("a verdict states how long it may be used, and where the window came from", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(verdict.verdict_window.checked_at, NOW.toISOString());
  assert.equal(verdict.verdict_window.max_age_seconds, DEFAULT_VERDICT_MAX_AGE_SECONDS);
  assert.equal(verdict.verdict_window.basis, "default");
  assert.equal(
    verdict.verdict_window.valid_until,
    new Date(NOW.getTime() + DEFAULT_VERDICT_MAX_AGE_SECONDS * 1000).toISOString(),
  );
});

test("a caller can state a different window, and the verdict says so", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, maxVerdictAgeSeconds: 600 });
  assert.equal(verdict.verdict_window.max_age_seconds, 600);
  assert.equal(verdict.verdict_window.basis, "caller");
});

test("the window is inclusive at its end and closed after it", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, maxVerdictAgeSeconds: 60 });
  const until = new Date(verdict.verdict_window.valid_until);
  assert.equal(verdictUsable(verdict, until), true);
  assert.equal(verdictUsable(verdict, new Date(until.getTime() + 1000)), false);
});

test("a verdict with no window is unusable, not assumed fresh", () => {
  const bare = { status: "valid" } as unknown as VerifyResult;
  assert.equal(verdictUsable(bare, NOW), false);
  assert.throws(() => assertVerdictUsable(bare, NOW), /states no usable-until window/);
});

test("an expired verdict is refused with the instants named", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  const later = new Date(NOW.getTime() + 120 * 1000);
  assert.throws(() => assertVerdictUsable(verdict, later), /usable until .* cannot be used at/);
});

test("a policy evaluated against an expired verdict is rejected by name", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  const policy = parseAcceptancePolicy({ name: "any valid passport" });
  const fresh = evaluateAcceptancePolicy(verdict, policy, { now: NOW });
  assert.equal(fresh.decision, "accept", JSON.stringify(fresh.violations));

  const late = evaluateAcceptancePolicy(verdict, policy, { now: new Date(NOW.getTime() + 120 * 1000) });
  assert.equal(late.decision, "reject");
  assert.equal(late.violations[0]?.rule, "verdict_window");
  assert.match(late.violations[0]?.detail ?? "", /has to be verified again/);
});

test("a policy evaluated against a verdict of unknown age is rejected", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  const stripped = { ...verdict } as Record<string, unknown>;
  delete stripped.verdict_window;
  const decision = evaluateAcceptancePolicy(stripped as unknown as VerifyResult, parseAcceptancePolicy({}), { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "verdict_window");
});

test("the window is bounded below, so a clock that steps backwards cannot reuse a verdict", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(verdict.verdict_window.clock_skew_seconds, DEFAULT_VERDICT_CLOCK_SKEW_SECONDS);
  assert.equal(
    verdict.verdict_window.not_before,
    new Date(NOW.getTime() - DEFAULT_VERDICT_CLOCK_SKEW_SECONDS * 1000).toISOString(),
  );

  // The upper bound alone would accept this: a clock that stepped back an hour still reads a time
  // before `valid_until`, so a verdict from an hour ago would answer today's question.
  const steppedBack = new Date(NOW.getTime() - 3600 * 1000);
  assert.equal(verdictUsable(verdict, steppedBack), false);
  assert.match(verdictWindowProblem(verdict, steppedBack) ?? "", /is behind it/);
  assert.throws(() => assertVerdictUsable(verdict, steppedBack), /clock reading .* is behind it/);

  const policy = parseAcceptancePolicy({ name: "any valid passport" });
  const decision = evaluateAcceptancePolicy(verdict, policy, { now: steppedBack });
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "verdict_window");
  assert.match(decision.violations[0]?.detail ?? "", /is behind it/);
});

test("the lower bound leaves room for ordinary skew between two machines", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  const justBehind = new Date(NOW.getTime() - (DEFAULT_VERDICT_CLOCK_SKEW_SECONDS - 1) * 1000);
  assert.equal(verdictUsable(verdict, justBehind), true);
  assert.equal(verdictUsable(verdict, NOW), true);
});

test("a stored verdict written before the lower bound existed still gets one", async () => {
  const verdict = await verifyBound(await passport(), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  const older = {
    ...verdict,
    verdict_window: { ...verdict.verdict_window },
  } as VerifyResult;
  const window = older.verdict_window as unknown as Record<string, unknown>;
  delete window.not_before;
  delete window.clock_skew_seconds;

  assert.equal(verdictUsable(older, new Date(NOW.getTime() - 3600 * 1000)), false);
  assert.equal(verdictUsable(older, NOW), true);
});
