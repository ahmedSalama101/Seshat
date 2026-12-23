// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-091: the initial passport (C1 only) must be issued within 60 seconds of agent creation.
 *
 * The requirement is a bound on the machine, so the test is a bound and nothing tighter: it says the
 * work finishes inside the paper's window on any machine that can run the suite at all, rather than
 * pinning a duration that would fail on a loaded runner for reasons that have nothing to do with the
 * protocol. The work being measured is the whole bootstrap an agent performs locally: keygen, the C1
 * credential, and the passport file.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { assemblePassport, generateAgentIdentity, issueLayerCredential, sampleC1, SAMPLE_SCRIBE } from "../src/index.js";

const BOUND_MS = 60_000;

test("an agent goes from nothing to a C1-only passport inside the paper's 60 seconds (R-091)", async () => {
  const started = Date.now();
  const identity = generateAgentIdentity();
  const now = new Date();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, now);
  const credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: c1,
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now,
  });
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
    ],
  });
  const elapsed = Date.now() - started;

  // The bootstrap is C1 only, which is what makes the bound meaningful: nothing else is waited for.
  assert.deepEqual(Object.keys(passport.credentials), ["C1_core_identity"]);
  assert.equal(typeof credential, "string");
  assert.ok(elapsed < BOUND_MS, `bootstrap took ${elapsed} ms, over the ${BOUND_MS} ms the paper allows`);
});
