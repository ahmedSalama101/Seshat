// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The lifecycle is enforced, not only read (SPEC §12.21, R-028).
 *
 * The papers draw one line where there are two axes: the stage a passport has reached, and the
 * declaration that says whether it may be used. Reading them as one state produced a wrong answer for
 * a case the build already had - a suspended C1-only passport being lifted back to ACTIVE read as
 * SUSPENDED to BOOTSTRAP, which the single-line table rightly refuses - so the two axes are named and
 * checked separately. These tests hold the enforcement: a revoked passport has no renewal, a stage
 * only moves forward, and an ordinary revision in place is not a transition at all.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  issueLayerCredential,
  readLifecycle,
  renewPassport,
  sampleC1,
  sampleC2,
  sampleC4,
  SAMPLE_SCRIBE,
  stageOf,
  transitionProblems,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");
const LATER = new Date("2026-12-24T10:00:00.000Z");

async function passportWith(layers: "c1" | "c1c2" | "full"): Promise<{ passport: PassportEnvelope; agent: AgentIdentity; guild: AgentIdentity }> {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(guild, SAMPLE_SCRIBE, NOW),
    subjectDid: guild.did,
    issuerDid: guild.did,
    issuerRole: "agent",
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  const extra = [];
  if (layers !== "c1") {
    extra.push({
      layer: "C2_technical_qualifications" as const,
      payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
      issuerDid: guild.did,
      issuerRole: "guild" as const,
      issuerKey: guild.keys.verification,
    });
  }
  if (layers === "full") {
    extra.push({
      layer: "C4_economic_reputation" as const,
      payload: sampleC4(),
      issuerDid: guild.did,
      issuerRole: "registry" as const,
      issuerKey: guild.keys.verification,
    });
  }
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    issuerCards: { [guild.did]: card },
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      ...extra,
    ],
  });
  return { passport, agent, guild };
}

test("the stage is read without the version marker, so a renewal does not read as UPDATING", async () => {
  assert.equal(stageOf(await (await passportWith("c1")).passport), "BOOTSTRAP");
  assert.equal(stageOf(await (await passportWith("c1c2")).passport), "ONBOARDING");
  assert.equal(stageOf(await (await passportWith("full")).passport), "ACTIVE");

  const { passport } = await passportWith("full");
  const superseding = { ...passport, passport_meta: { ...passport.passport_meta, previous_version_hash: "sha3-256:earlier" } };
  assert.equal(readLifecycle(superseding).state, "UPDATING", "the reading still reports the version marker");
  assert.equal(stageOf(superseding), "ACTIVE", "and the stage underneath is still ACTIVE");
});

test("a revoked passport has no renewal, and the refusal says the machine has ended", async () => {
  const { passport, agent } = await passportWith("full");
  const revoked: PassportEnvelope = { ...passport, passport_meta: { ...passport.passport_meta, revocation_status: "revoked" } };
  await assert.rejects(
    () =>
      renewPassport({
        previous: revoked,
        c1: sampleC1(agent, SAMPLE_SCRIBE, LATER),
        identity: agent,
        now: LATER,
      }),
    /REVOKED has no moves/,
  );
});

test("a renewal that would move the stage backwards is refused", async () => {
  const { passport } = await passportWith("full");
  const earlier = await passportWith("c1c2");
  const problems = transitionProblems(passport, earlier.passport);
  assert.equal(problems.length, 1, problems.join("; "));
  assert.match(problems[0] as string, /moves the passport back from ACTIVE to ONBOARDING/);
});

test("moving forward, or staying where it is, is not a problem", async () => {
  const c1 = await passportWith("c1");
  const full = await passportWith("full");
  // A stage that advances is the paper's progression.
  assert.deepEqual(transitionProblems(c1.passport, full.passport), []);
  // Staying put is an ordinary revision, not a transition.
  assert.deepEqual(transitionProblems(full.passport, full.passport), []);
});

test("a renewal that keeps the passport where it is, is allowed and is still a linked version", async () => {
  const { passport, agent } = await passportWith("full");
  const renewed = await renewPassport({
    previous: passport,
    c1: sampleC1(agent, SAMPLE_SCRIBE, LATER),
    identity: agent,
    now: LATER,
  });
  assert.equal(renewed.passport_meta.previous_version_hash, passport.passport_meta.passport_hash);
  assert.equal(stageOf(renewed), "ACTIVE");
});

test("a suspended passport with one layer can be lifted back without reading as a move to BOOTSTRAP", async () => {
  const { passport, agent } = await passportWith("c1");
  const suspended: PassportEnvelope = { ...passport, passport_meta: { ...passport.passport_meta, revocation_status: "suspended" } };
  // The declaration says suspended and the stage says BOOTSTRAP: they are different axes, and lifting
  // the suspension leaves the stage where it was.
  assert.deepEqual(transitionProblems(suspended, passport), []);
  assert.equal(stageOf(suspended), "BOOTSTRAP");
  assert.equal(stageOf(passport), "BOOTSTRAP");
  void agent;
});
