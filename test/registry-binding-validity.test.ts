// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `valid` and the verdict word say the same thing (SECURITY: F1, F5).
 *
 * The `registry-binding` check is the one that answers "whose key is this". A passport that carries no binding, or
 * one signed by a registry whose key this verifier does not hold, is `valid-unchecked`: nothing was found wrong, and
 * nothing showed the key belongs to the identifier either. The word said so and the boolean did not, and the boolean
 * is what a caller reads without reading the word next to it - a forged passport is exactly as well-formed as an
 * honest one, so a reader that only looks at `valid` was told a forgery had passed.
 *
 * The pair is held together here: with a real binding `valid` is true, without one it is false while the status stays
 * `valid-unchecked`, and the check that was skipped names itself.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-30T12:00:00.000Z");

async function passportFor(binding: string | null): Promise<{ passport: PassportEnvelope; registryDid: string; keys: Record<string, Record<string, unknown>> }> {
  const registry = await registryBindingFixture(NOW);
  const subject = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: subject.did,
    homeRegistry: registry.registryDid,
    ...(binding === null ? {} : { registryBinding: binding }),
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
    ],
    now: NOW,
  });
  return { passport, registryDid: registry.registryDid, keys: registry.registryBindingKeys };
}

test("a passport whose key the registry bound is valid, and the check says so", async () => {
  const registry = await registryBindingFixture(NOW);
  const subject = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: subject.did,
    homeRegistry: registry.registryDid,
    registryBinding: await registry.bindingFor(subject),
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
    ],
    now: NOW,
  });
  const verdict = await verifyPassport(passport, { now: NOW, registryBindingKeys: registry.registryBindingKeys });
  const binding = verdict.checks.find((check) => check.id === "registry-binding");
  assert.equal(binding?.status, "pass", JSON.stringify(verdict.checks));
  // `valid` is true because the question this test is about was answered: the key is the registry's own statement
  // about this identifier. The word is still `valid-unchecked` here for the other reason a verdict earns it - this
  // passport declares no status list and this verifier was given no revocation path - and that is a different
  // question from whose key it is.
  assert.equal(verdict.valid, true);
  assert.equal(verdict.status, "valid-unchecked", JSON.stringify(verdict.checks));
});

test("without a binding the verdict is not valid, even though nothing failed", async () => {
  const { passport, keys } = await passportFor(null);
  const verdict = await verifyPassport(passport, { now: NOW, registryBindingKeys: keys });
  const binding = verdict.checks.find((check) => check.id === "registry-binding");
  // Nothing was found wrong: the check did not run, and it says which question went unanswered.
  assert.equal(binding?.status, "skipped", JSON.stringify(verdict.checks));
  assert.match(String(binding?.detail), /nothing shows that the key it signs with belongs to it|holds no key for it/);
  assert.equal(verdict.status, "valid-unchecked", JSON.stringify(verdict.checks));
  // The boolean agrees with the word: a reader that only looks at `valid` is not told a forgery passed.
  assert.equal(verdict.valid, false);
});
