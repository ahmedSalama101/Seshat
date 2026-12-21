// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The recovery key (SPEC §3).
 *
 * A fourth key, declared at issuance, whose only power is to authorise a rotation of the assertion
 * key. These tests are mostly about what it cannot do: sign a passport update, an agreement, a
 * completion attestation, a payment receipt or a DID document. A key that can do everything is not a
 * recovery key, it is a second assertion key with a different name.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  createWorkAgreement,
  didDocumentFromC1,
  generateAgentIdentity,
  issueCompletionAttestation,
  issueLayerCredential,
  issuePaymentReceipt,
  recoveryUse,
  rotateKey,
  revokeKey,
  sampleC1,
  SAMPLE_SCRIBE,
  signUpdateProof,
  signWorkAgreement,
  verifyPassport,
  type AgentIdentity,
  type C1CoreIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-19T10:00:00.000Z");

function withRecovery(): AgentIdentity {
  return generateAgentIdentity({ recovery: true });
}

test("an identity can declare a recovery key, and one that does not is unchanged", () => {
  const identity = withRecovery();
  assert.equal(identity.keys.recovery?.role, "recovery");
  assert.equal(identity.keys.recovery?.keyId, "recovery-1");
  assert.equal(identity.keys.recovery?.publicKeyMultibase.startsWith("z"), true);
  const plain = generateAgentIdentity();
  assert.equal(plain.keys.recovery, undefined);
});

test("the recovery key authorises a rotation of the assertion key, and the history says so", () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotated = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  const last = rotated.c1.key_rotation_history.at(-1);
  assert.equal(last?.key_id, "assertion-1");
  assert.equal(last?.signed_by, "recovery-1");
  assert.equal(last?.reason, "recovery");
  assert.equal(rotated.c1.cryptographic_keys.assertion_key.public_key_multibase, rotated.newKey.publicKeyMultibase);
  // The retired key stays in the archive, so what it signed still verifies.
  assert.ok(rotated.c1.key_archive.some((entry) => entry.key_id === "assertion-1" && entry.active_until !== null));
  assert.ok(rotated.c1.key_archive.some((entry) => entry.key_id === "recovery-1" && entry.active_until === null));
});

test("a revoked recovery key authorises nothing", () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const revoked: C1CoreIdentity = {
    ...c1,
    key_archive: c1.key_archive.map((entry) =>
      entry.key_id === "recovery-1" ? { ...entry, revoked_at: NOW.toISOString() } : entry,
    ),
  };
  assert.throws(
    () => rotateKey({ c1: revoked, role: "assertion", assertionKey: identity.keys.recovery!, now: NOW }),
    /was revoked/,
  );
});

test("the recovery key signs no passport update, agreement, attestation, receipt or document", async () => {
  const identity = withRecovery();
  const recovery = identity.keys.recovery!;
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const worker = generateAgentIdentity();

  await assert.rejects(
    () => signUpdateProof({ subjectDid: identity.did, previousHash: "a".repeat(64), nextHash: "b".repeat(64), assertionKey: recovery }),
    /assertion key/,
  );
  await assert.rejects(
    () => didDocumentFromC1({ c1, assertionKey: recovery, now: NOW }),
    /assertion key/,
  );

  const agreement = createWorkAgreement({
    client_did: identity.did,
    worker_did: worker.did,
    task: { task_id: "t1", title: "x", description: "y" },
    acceptance_criteria: ["done"],
    price: { amount: "10.00", currency: "EUR" },
    deadline: new Date(NOW.getTime() + 86400000).toISOString(),
    created_at: NOW.toISOString(),
  });
  await assert.rejects(
    () => signWorkAgreement({ agreement, did: identity.did, key: recovery }),
    /assertion key/,
  );
  await assert.rejects(
    () => issueCompletionAttestation({ agreement, clientDid: identity.did, clientKey: recovery }),
    /verification key/,
  );
  await assert.rejects(
    () => issuePaymentReceipt({ agreement, did: identity.did, key: recovery, rail: "card", externalRef: "x" }),
    /assertion key/,
  );
});

test("a passport built on a recovery-authorised rotation still verifies", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotated = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: rotated.c1,
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const verdict = await verifyPassport(passport, { now: NOW });
  assert.equal(verdict.status === "invalid", false, verdict.errors.join("; "));
});

test("a rotation relabelled as a recovery is not one, because the recovery key did not sign it", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  // An ordinary rotation, authorised by the assertion key, then edited to claim the recovery key
  // authorised it. Before the entry carried a signature, this relabelling was invisible: the string
  // was the whole claim, and the registry wrote it into its log.
  const ordinary = rotateKey({
    c1,
    role: "verification",
    assertionKey: identity.keys.assertion,
    now: NOW,
    newKey: { ...identity.keys.verification, keyId: "verification-2" },
  });
  const last = ordinary.c1.key_rotation_history[ordinary.c1.key_rotation_history.length - 1]!;
  const relabelled: C1CoreIdentity = {
    ...ordinary.c1,
    key_rotation_history: [
      ...ordinary.c1.key_rotation_history.slice(0, -1),
      { ...last, signed_by: "recovery-1", reason: "recovery" },
    ],
  };
  const credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: relabelled,
    subjectDid: relabelled.did,
    issuerDid: relabelled.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
  assert.equal(recoveryUse(credential), null, "a relabelled rotation is not a recovery");
});

test("a recovery rotation edited after signing is not a recovery either", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotation = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  const last = rotation.c1.key_rotation_history[rotation.c1.key_rotation_history.length - 1]!;
  const edited: C1CoreIdentity = {
    ...rotation.c1,
    key_rotation_history: [
      ...rotation.c1.key_rotation_history.slice(0, -1),
      { ...last, rotated_at: "2026-01-01T00:00:00.000Z" },
    ],
  };
  const credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: edited,
    subjectDid: edited.did,
    issuerDid: edited.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
  assert.equal(recoveryUse(credential), null, "the signature covers the instant, so editing it breaks the claim");
});

test("recoveryUse reads only the latest rotation, and only a recovery-signed one", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const recoveryRotation = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  const ordinary = rotateKey({
    c1,
    role: "verification",
    assertionKey: identity.keys.assertion,
    now: NOW,
    newKey: { ...identity.keys.verification, keyId: "verification-2" },
  });
  const credential = async (payload: C1CoreIdentity): Promise<string> =>
    await issueLayerCredential({
      layer: "C1_core_identity",
      payload,
      subjectDid: payload.did,
      issuerDid: payload.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now: NOW,
    });
  assert.deepEqual(recoveryUse(await credential(recoveryRotation.c1)), {
    key_id: "recovery-1",
    rotated_at: NOW.toISOString(),
  });
  assert.equal(recoveryUse(await credential(ordinary.c1)), null);
  assert.equal(recoveryUse(null), null);
  assert.equal(recoveryUse("not a credential"), null);
});

test("a recovery key rotates the assertion key and nothing else", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  for (const role of ["verification", "agreement", "recovery"] as const) {
    assert.throws(
      () => rotateKey({ c1, role, assertionKey: identity.keys.recovery!, now: NOW }),
      /rotates the assertion key and nothing else/,
      `a recovery key must not authorise a ${role} rotation`,
    );
  }
  // The one thing it does sign still works.
  const rotated = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  assert.equal(rotated.newKey.keyId, "assertion-2");
});

test("a recovery key can be revoked on its own, and then authorises nothing", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const revoked = revokeKey({ c1, keyId: "recovery-1", now: NOW });
  const entry = revoked.c1.key_archive.find((row) => row.key_id === "recovery-1");
  assert.equal(entry?.revoked_at, NOW.toISOString());
  assert.equal(revoked.c1.cryptographic_keys.recovery_key, undefined, "the published member goes with it");
  // The other keys are untouched: revoking the recovery key is how a leaked one is retired without
  // disturbing the assertion key it exists to protect.
  assert.equal(revoked.c1.cryptographic_keys.assertion_key.public_key_multibase, c1.cryptographic_keys.assertion_key.public_key_multibase);
  assert.throws(() => revokeKey({ c1: revoked.c1, keyId: "recovery-1", now: NOW }), /already revoked/);
  assert.throws(() => revokeKey({ c1, keyId: "recovery-9", now: NOW }), /not a key of this DID/);
  // And it can no longer authorise a rotation.
  assert.throws(
    () => rotateKey({ c1: revoked.c1, role: "assertion", assertionKey: identity.keys.recovery!, now: NOW }),
    /revoked at/,
  );
});

test("a rotation signed by a recovery key after it was revoked is not a recovery", async () => {
  const identity = withRecovery();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotation = rotateKey({
    c1,
    role: "assertion",
    assertionKey: identity.keys.recovery!,
    now: NOW,
    newKey: { ...identity.keys.assertion, keyId: "assertion-2" },
  });
  // The archive says the key was revoked before the rotation it signed, which a subject can write
  // into its own C1: the signature still verifies, and the claim still does not hold.
  const revoked: C1CoreIdentity = {
    ...rotation.c1,
    key_archive: rotation.c1.key_archive.map((row) =>
      row.key_id === "recovery-1" ? { ...row, revoked_at: "2026-01-01T00:00:00.000Z" } : row,
    ),
  };
  const credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: revoked,
    subjectDid: revoked.did,
    issuerDid: revoked.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
  assert.equal(recoveryUse(credential), null);
});
