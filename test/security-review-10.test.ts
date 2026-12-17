// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The tenth review pass: the archive disagreeing with itself, the serve lock, card rollback, and the
 * equivocation veto.
 *
 * Each test here fails on the build before its fix; the property is asserted, not the mechanism.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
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
  // And the schema refuses it, rather than calling the card valid and leaving the resolvers to
  // disagree with the validation (eleventh pass, finding 2).
  const schema = validateLayerPayload("C1_core_identity", twoCurrent);
  assert.equal(schema.ok, false, "a card with two current keys for one role is not valid");
  assert.ok(
    schema.issues.some((issue) => /verification keys are current at once/.test(issue.message)),
    JSON.stringify(schema.issues),
  );
});

test("a stale serve lock does not refuse the documented way back from a crash", async () => {
  // Tenth pass, finding 2: restore refused any registry.serve.lock at all and read the file only to
  // quote the pid back, while a registry starting on the same directory tested liveness and took a
  // stale lock over. A lock naming a process that cannot exist refused the restore, --force did not
  // help, and the runbook points at restore as the way back.
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { backupRegistryDirectory, restoreRegistryBackup } = await import("../src/index.js");
  const DID = `did:seshat:${"b".repeat(64)}`;

  const source = mkdtempSync(join(tmpdir(), "seshat-serve-lock-src-"));
  writeFileSync(join(source, "registry.json"), JSON.stringify({ registry_did: DID, records: {} }));
  writeFileSync(join(source, "registry.keys.json"), JSON.stringify({ did: DID }));
  const backup = backupRegistryDirectory(source);

  // A pid that cannot be running: far above the kernel's pid_max default, so process.kill fails.
  const staleDir = mkdtempSync(join(tmpdir(), "seshat-serve-lock-stale-"));
  writeFileSync(join(staleDir, "registry.serve.lock"), "4194305:dead\n");
  await assert.doesNotReject(
    async () => await restoreRegistryBackup(backup, staleDir, { force: true }),
    "a lock whose process is gone is the leftover of a crash, and restore is the way back from one",
  );

  // A live process still refuses it: the rule is liveness, not existence.
  const liveDir = mkdtempSync(join(tmpdir(), "seshat-serve-lock-live-"));
  writeFileSync(join(liveDir, "registry.serve.lock"), `${process.pid}:live\n`);
  await assert.rejects(
    async () => await restoreRegistryBackup(backup, liveDir, { force: true }),
    /being served by a running registry/,
  );
});

test("a registration cannot move the record's card backwards to before a rotation", async () => {
  // Tenth pass, finding 3: replaying a rotation was refused, but a possession signed by the record's
  // current key presented with a card from *before* the rotation was accepted - the card simply did
  // not mention the rotation - and the retired key became current again.
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const {
    didDocumentForRegistration,
    RegistryClient,
    registrationPossession,
    rotateKey,
    renewPassport,
    statusEntry,
  } = await import("../src/index.js");

  const dir = mkdtempSync(join(tmpdir(), "seshat-rollback-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const victim = generateAgentIdentity();
    const reserved = await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW });
    const index = reserved.body.status_list_index as number;
    const first = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(victim, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: victim.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const firstDocument = await didDocumentForRegistration(first, victim, NOW);
    assert.equal(
      (await new RegistryClient(registry.url).register({ passport: first, didDocument: firstDocument, identity: victim })).status,
      201,
    );

    // The holder rotates and reports it with the key the record holds.
    const rotation = rotateKey({
      c1: sampleC1(victim, SAMPLE_SCRIBE, NOW),
      role: "verification",
      assertionKey: victim.keys.assertion,
      now: NOW,
    });
    const rotatedIdentity = { ...victim, keys: { ...victim.keys, verification: rotation.newKey } };
    const second = await renewPassport({
      previous: first,
      c1: rotation.c1,
      identity: rotatedIdentity,
      now: NOW,
      credentialStatus: statusEntry(registry.listId, index),
      homeRegistry: registry.registryDid,
    });
    const secondDocument = await didDocumentForRegistration(second, rotatedIdentity, NOW);
    const { seshat_possession: _carried, ...plainSecondDocument } = secondDocument as typeof secondDocument & {
      seshat_possession?: string;
    };
    assert.equal(
      (await new RegistryClient(registry.url).register({
        passport: second,
        didDocument: secondDocument,
        possession: await registrationPossession({
          passport: second,
          identity: victim,
          didDocument: plainSecondDocument,
          homeRegistry: registry.registryDid,
          now: NOW,
        }),
      })).status,
      201,
    );

    // Now the replay: the OLD card, which does not mention the rotation, signed by the record's
    // current key - which is exactly the material a compromised holder would have.
    const { seshat_possession: _carriedFirst, ...plainFirstDocument } = firstDocument as typeof firstDocument & {
      seshat_possession?: string;
    };
    const rollback = await new RegistryClient(registry.url).register({
      passport: first,
      didDocument: firstDocument,
      possession: await registrationPossession({
        passport: first,
        identity: rotatedIdentity,
        didDocument: plainFirstDocument,
        homeRegistry: registry.registryDid,
        now: NOW,
      }),
    });
    assert.equal(rollback.status, 409, `a card from before the rotation is not an extension: ${JSON.stringify(rollback.body)}`);
    assert.match(String(rollback.body.error), /extends the record's archive|un-retires/);

    // And the record still holds the rotated card.
    const card = (await (await fetch(`${registry.url}/card/${encodeURIComponent(victim.did)}`)).json()) as {
      c1_credential: string;
    };
    assert.equal(card.c1_credential, second.credentials.C1_core_identity, "the record's card is the rotated one");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
