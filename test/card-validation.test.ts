// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A card goes through the same validator the passport path does.
 *
 * INTEROP review 3, F4. The five MUSTs were enforced in `validateLayerPayload`, which the
 * registry-card path never called, so the same bytes failed there and passed here. The field that
 * matters is the key record's role: `findKey` returns the record, and the work loop trusts its
 * `role`, so a record whose id says "assertion" and whose role says "verification" is a verification
 * key signing what only an assertion key should.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import { signingKey } from "../src/keys.js";
import {
  canonicalize,
  generateAgentIdentity,
  issueLayerCredential,
  sampleC1,
  SAMPLE_SCRIBE,
  validateLayerPayload,
  verifyRegistryCard,
  type C1CoreIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

test("a key record whose role disagrees with its key id is refused, by the schema and by the card", async () => {
  const identity = generateAgentIdentity();
  const honest = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  // The id says assertion-1; the role says verification. Every reader picks the field that suits it.
  const disagreeing: C1CoreIdentity = {
    ...honest,
    key_archive: honest.key_archive.map((record) =>
      record.key_id === "assertion-1" ? { ...record, role: "verification" as const } : record,
    ),
  };

  const validation = validateLayerPayload("C1_core_identity", disagreeing);
  assert.equal(validation.ok, false);
  assert.ok(
    validation.issues.some((issue) => /must agree/.test(issue.message)),
    JSON.stringify(validation.issues),
  );

  // The same payload, signed properly, so the only thing wrong with the card is what the schema says.
  const credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: honest,
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
  const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
    layer: C1CoreIdentity;
  };
  payload.layer = disagreeing;
  const forged = await new CompactSign(new TextEncoder().encode(canonicalize(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${identity.did}#verification-1` })
    .sign(await signingKey(identity.keys.verification));

  const verdict = await verifyRegistryCard(forged, identity.did);
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /must agree/);

  // The honest card still verifies, so the refusal is the disagreement and not the fixture.
  const ok = await verifyRegistryCard(credential, identity.did);
  assert.equal(ok.valid, true, ok.errors.join("; "));
});
