// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The passport's lifecycle states (SPEC §12.21, R-028).
 *
 * The states are derived from what a passport carries, so nothing is added to the wire and nothing that
 * verified before stops verifying. The tests hold the derivation, the transition table including
 * R-031's way back from suspension, and that revocation is a one-way door.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  LIFECYCLE_STATES,
  LIFECYCLE_TRANSITIONS,
  assemblePassport,
  checkTransition,
  generateAgentIdentity,
  readLifecycle,
  sampleC1,
  sampleC2,
  sampleC4,
  SAMPLE_SCRIBE,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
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
    // A caller that bound its key to another registry keeps its own binding: overriding it would sign nothing that
    // matches the home it named, and the refusal would read as a bad signature rather than a mismatched registry.
    ...(options.registryBinding !== undefined || registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function cardFor(identity: ReturnType<typeof generateAgentIdentity>): Promise<string> {
  const own = await assemble({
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
    ],
  });
  return own.credentials.C1_core_identity as string;
}

async function passport(layers: "c1" | "c1c2" | "full"): Promise<PassportEnvelope> {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const build = async (extra: { layer: string; payload: unknown; issuer: typeof agent; role: string }[]) =>
    await assemble({
      subjectDid: agent.did,
      now: NOW,
      issuerCards: { [guild.did]: await cardFor(guild), [registry.did]: await cardFor(registry) },
      layers: [
        { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
        ...extra.map((entry) => ({
          layer: entry.layer as never,
          payload: entry.payload as never,
          issuerDid: entry.issuer.did,
          issuerRole: entry.role as never,
          issuerKey: entry.issuer.keys.verification,
        })),
      ],
    });
  if (layers === "c1") return await build([]);
  if (layers === "c1c2") return await build([{ layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuer: guild, role: "guild" }]);
  return await build([
    { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuer: guild, role: "guild" },
    { layer: "C4_economic_reputation", payload: sampleC4(), issuer: registry, role: "registry" },
  ]);
}

test("the state is read off the passport, in the paper's order", async () => {
  assert.equal(readLifecycle(await passport("c1")).state, "BOOTSTRAP");
  assert.equal(readLifecycle(await passport("c1c2")).state, "ONBOARDING");
  assert.equal(readLifecycle(await passport("full")).state, "ACTIVE");
});

test("a passport that supersedes another is UPDATING, and one that says it is suspended is SUSPENDED", async () => {
  const full = await passport("full");
  const superseding = { ...full, passport_meta: { ...full.passport_meta, previous_version_hash: "sha3-256:earlier" } };
  assert.equal(readLifecycle(superseding).state, "UPDATING");
  for (const status of ["suspended", "revoked"] as const) {
    const declared = { ...full, passport_meta: { ...full.passport_meta, revocation_status: status } };
    assert.equal(readLifecycle(declared).state, status === "suspended" ? "SUSPENDED" : "REVOKED");
  }
});

test("R-031's way back from suspension is a move the papers define", () => {
  const back = checkTransition("SUSPENDED", "ACTIVE");
  assert.equal(back.allowed, true, back.detail);
  assert.match(back.detail, /SUSPENDED → ACTIVE/);
});

test("revocation is a one-way door, and the refusal says what is allowed instead", () => {
  for (const to of LIFECYCLE_STATES) {
    const reading = checkTransition("REVOKED", to);
    assert.equal(reading.allowed, false, to);
  }
  const refused = checkTransition("ACTIVE", "BOOTSTRAP");
  assert.equal(refused.allowed, false);
  assert.match(refused.detail, /the moves are UPDATING, SUSPENDED, MIGRATING, REVOKED/);
});

test("every state is in the table, and only the paper's moves are allowed", () => {
  for (const state of LIFECYCLE_STATES) assert.ok(Array.isArray(LIFECYCLE_TRANSITIONS[state]), state);
  const named = Object.values(LIFECYCLE_TRANSITIONS).flat();
  for (const target of named) assert.ok((LIFECYCLE_STATES as readonly string[]).includes(target), target);
  // Nothing goes backwards except the remediation and update paths the papers name.
  assert.ok(!LIFECYCLE_TRANSITIONS.ACTIVE.includes("ONBOARDING"));
  assert.ok(!LIFECYCLE_TRANSITIONS.ONBOARDING.includes("BOOTSTRAP"));
});

test("reading a state changes no verdict: an ACTIVE passport still verifies", async () => {
  const full = await passport("full");
  const verdict = await verifyBound(full, { now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(readLifecycle(full).state, "ACTIVE");
});
