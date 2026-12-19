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
