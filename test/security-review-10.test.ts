// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The tenth review pass: the archive disagreeing with itself, the serve lock, card rollback, and the
 * equivocation veto.
 *
 * Each test here fails on the build before its fix; the property is asserted, not the mechanism.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  currentKey,
  didDocumentFromC1,
  findKey,
  generateAgentIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  validateLayerPayload,
  verifyPassport,
  emptyRevocationList,
  type C1CoreIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

test("an archive that names one key id twice is refused, and both resolvers agree it is unusable", async () => {
  // Tenth pass, finding 1: each entry was validated alone and never against its neighbours, so two
  // entries could claim `verification-1`. `findKey` took the first by id and `currentKey` the first
  // that was still current - different predicates - and one signed artefact read two ways in the
  // field that decides which key a signature is checked against.
  const identity = generateAgentIdentity();
  const base = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const other = generateAgentIdentity();
  const duplicated: C1CoreIdentity = {
    ...base,
    key_archive: [
      ...base.key_archive,
      {
        key_id: "verification-1",
        role: "verification",
        type: "Ed25519VerificationKey2020",
        public_key_multibase: other.keys.verification.publicKeyMultibase,
        active_from: NOW.toISOString(),
        active_until: null,
        revoked_at: null,
      },
    ],
  };

  const verdict = validateLayerPayload("C1_core_identity", duplicated);
  assert.equal(verdict.ok, false, "a key id that names two keys is not a valid archive");
  assert.ok(
    verdict.issues.some((issue) => /appears 2 times/.test(issue.message)),
    JSON.stringify(verdict.issues),
  );

  // And the resolvers refuse rather than disagree: no answer is better than two.
  assert.equal(findKey(duplicated, "verification-1", { at: NOW }), null, "findKey does not pick one");
  assert.equal(currentKey(duplicated, "verification"), null, "and neither does currentKey");
  await assert.rejects(
    () => didDocumentFromC1({ c1: duplicated, assertionKey: identity.keys.assertion, now: NOW }),
    /more than once/,
    "a DID document is not built from an archive that answers a key id twice",
  );
});

test("a role named twice as current is not resolved to either key", async () => {
  // The same defect one level up: two entries for the role, both current, different material.
  const identity = generateAgentIdentity();
  const other = generateAgentIdentity();
  const base = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const twoCurrent: C1CoreIdentity = {
    ...base,
    key_archive: [
      ...base.key_archive,
      {
        key_id: "verification-2",
        role: "verification",
        type: "Ed25519VerificationKey2020",
        public_key_multibase: other.keys.verification.publicKeyMultibase,
        active_from: NOW.toISOString(),
        active_until: null,
        revoked_at: null,
      },
    ],
  };
  assert.equal(
    currentKey(twoCurrent, "verification"),
    null,
    "two current keys for one role is not a question with an answer",
  );
});
