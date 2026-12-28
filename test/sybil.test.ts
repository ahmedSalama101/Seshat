// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The three mechanisms combined (SPEC §12.51, R-066).
 *
 * The arithmetic is the paper's and is checked exactly; what the module refuses to do is present the result
 * as this build's own detection rate, so the tests hold the split as well as the number.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import {
  DETECTION_MECHANISMS,
  DETECTION_PARAMETERS,
  DETECTION_TARGET,
  detectionProbability,
} from "../src/index.js";

test("the paper's own parameters give 1 - 10^-6, to the digit", () => {
  const result = detectionProbability();
  assert.equal(result.epsilon, (1 - 0.95) * (1 - 0.99) * (1 - 0.998));
  assert.ok(Math.abs(result.epsilon - 1e-6) < 1e-18);
  assert.ok(Math.abs(result.probability - (1 - 1e-6)) < 1e-18);
  assert.equal(result.meets_target, true);
  assert.equal(DETECTION_TARGET, 1 - 1e-6);
});

test("all three mechanisms are built here, and the result says so", () => {
  const result = detectionProbability();
  assert.deepEqual(result.built_here, ["p1", "p2", "p3"]);
  assert.deepEqual(result.not_built_here, []);
  // This assertion used to read the other way, with `p1` absent and a reason saying the proving system did
  // not exist. It does: `zk/src/registry-proof.ts` exports a prover and a verifier, `src/zk-loader.ts`
  // loads them with no fallback, and `zk/test/pup-registration.test.ts` registers an agent with a real
  // proof. The correction is here because a result that reports a built mechanism as missing is a result a
  // reader stops checking.
  const proofOfPossession = DETECTION_MECHANISMS.find((mechanism) => mechanism.id === "p1");
  assert.equal(proofOfPossession?.built_here, true);
  assert.match(proofOfPossession?.why ?? "", /provePupAbsence/);
  // What is still not measured is the parameter, and the reason has to say that instead.
  assert.match(proofOfPossession?.why ?? "", /not measured|assumption/);
});

test("a weaker mechanism shows in the combination rather than being assumed away", () => {
  // Without proof of unique possession there is no p1 at all, and the other two alone do not reach the target.
  const withoutPossession = detectionProbability({ p1: 0, p2: 0.99, p3: 0.998 });
  assert.equal(withoutPossession.meets_target, false);
  assert.ok(withoutPossession.probability < DETECTION_TARGET);
  assert.ok(Math.abs(withoutPossession.epsilon - 0.01 * 0.002) < 1e-18);

  // The target needs all three: any one at zero leaves more than 10^-6 escaping.
  assert.equal(detectionProbability({ p1: 0.95, p2: 0, p3: 0.998 }).meets_target, false);
  assert.equal(detectionProbability({ p1: 0.95, p2: 0.99, p3: 0 }).meets_target, false);
});

test("the parameters are the paper's, and a probability outside [0, 1] is refused", () => {
  assert.deepEqual({ ...DETECTION_PARAMETERS }, { p1: 0.95, p2: 0.99, p3: 0.998 });
  assert.throws(() => detectionProbability({ p1: 1.2, p2: 0.99, p3: 0.998 }), /p1 is a probability in \[0, 1\]/);
});

/**
 * The wiring behind `p1`: the core names the zk package's prover and verifier, and nothing else.
 *
 * This is a text check and says so. The core package has no dependency on `zk/` on purpose, so it cannot
 * import the functions and this test cannot exercise them; what it holds is that the loader still asks for
 * both. The behaviour - a registry that refuses to start without a verifier, a prover that loads, a
 * registration with a real proof that is verified and one whose public inputs moved that is not - is tested
 * where the code is: `test/zk-loader.test.ts` loads both functions and asserts the refusals, and
 * `zk/test/pup-registration.test.ts` proves and verifies against the pinned reference string.
 */
test("the core's wiring names the zk package's prover and verifier, and their behaviour is tested where they live", { skip: !existsSync(new URL("../../zk/src/registry-proof.ts", import.meta.url)) ? "the zk package is not present in this checkout" : false }, () => {
  const root = new URL("../../", import.meta.url);
  const proof = readFileSync(new URL("zk/src/registry-proof.ts", root), "utf8");
  assert.match(proof, /export const provePupAbsence/, "the zk package exports no prover");
  assert.match(proof, /export const registryPupVerifier/, "the zk package exports no verifier");
  const registration = readFileSync(new URL("zk/test/pup-registration.test.ts", root), "utf8");
  assert.match(registration, /provePupAbsence/, "the zk package's registration test does not build a real proof");
  assert.match(registration, /registryPupVerifier/, "and does not verify it");
  // And the core loads them, with no fallback: a registry that cannot verify refuses to start.
  const loader = readFileSync(new URL("src/zk-loader.ts", root), "utf8");
  assert.match(loader, /registryPupVerifier/, "the loader does not ask the zk package for a verifier");
  assert.match(loader, /provePupAbsence/, "the loader does not ask the zk package for a prover");
});
