// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * How strong the identity behind a reference is (SPEC §12.24).
 *
 * With did:web resolvable, a passport can name a party whose identity rests on a domain rather than on
 * a hash. These tests hold the label and the verdict line: a reader is told which references are
 * domain-backed, and nothing is refused over it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  distinct,
  generateAgentIdentity,
  identityBasis,
  sampleC1,
  sampleC5,
  SAMPLE_SCRIBE,
  verifyPassport,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

test("a self-certifying identifier says so, and a domain-backed one says something else", () => {
  // `did:seshat` is not self-certifying: it commits to entropy, not to a key, and the registry is what says who
  // holds the key. Calling it self-certifying was the F1 finding. (SECURITY: F1)
  assert.equal(identityBasis("did:seshat:abc").basis, "registry-backed");
  assert.match(identityBasis("did:seshat:abc").detail, /registry that accepted it/);
  assert.equal(identityBasis("did:key:z6Mk").basis, "self-certifying");
  const web = identityBasis("did:web:partner.example");
  assert.equal(web.basis, "domain-backed");
  assert.match(web.detail, /as good as whoever answers for that domain/);
  assert.equal(identityBasis("did:ion:abc").basis, "unknown");
  assert.equal(identityBasis("").basis, "unknown");
});

test("distinct keeps the first appearance and drops blanks", () => {
  assert.deepEqual(distinct(["a", "b", "a", "", "c"]), ["a", "b", "c"]);
});

test("a passport naming only parties on the same basis says so, and does not claim they are self-certifying", async () => {
  const agent = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
    ],
  });
  const verdict = await verifyPassport(passport, { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "identity-basis");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /every party this passport names rests on the same basis/);
  assert.doesNotMatch(check?.detail ?? "", /self-certifying: the identifier itself says who holds the key/);
});

test("a passport naming a did:web says that party is domain-backed, and still verifies", async () => {
  const agent = generateAgentIdentity();
  const authorised = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    issuerCards: {},
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      {
        layer: "C5_affiliations",
        payload: { ...(sampleC5(SAMPLE_SCRIBE, NOW) as unknown as Record<string, unknown>), partner_did: "did:web:partner.example" } as never,
        issuerDid: authorised.did,
        issuerRole: "authorised-entity",
        issuerKey: authorised.keys.verification,
      },
    ],
  });
  const verdict = await verifyPassport(passport, { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "identity-basis");
  assert.match(check?.detail ?? "", /did:web:partner\.example is domain-backed/);
  assert.match(check?.detail ?? "", /Nothing here refuses a passport over it/);
  // The label is not a policy: whatever else the verdict says, it does not fail on this line.
  assert.notEqual(check?.status, "fail");
});
