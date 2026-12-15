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

test("a stale serve lock does not refuse the documented way back from a crash", async () => {
  // Tenth pass, finding 2: restore refused any registry.serve.lock at all and read the file only to
  // quote the pid back, while a registry starting on the same directory tested liveness and took a
  // stale lock over. A lock naming a process that cannot exist refused the restore, --force did not
  // help, and the runbook points at restore as the way back.
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { backupRegistryDirectory, restoreRegistryBackup } = await import("../src/index.js");
  const DID = `did:pangea:${"b".repeat(64)}`;

  const source = mkdtempSync(join(tmpdir(), "oap-serve-lock-src-"));
  writeFileSync(join(source, "registry.json"), JSON.stringify({ registry_did: DID, records: {} }));
  writeFileSync(join(source, "registry.keys.json"), JSON.stringify({ did: DID }));
  const backup = backupRegistryDirectory(source);

  // A pid that cannot be running: far above the kernel's pid_max default, so process.kill fails.
  const staleDir = mkdtempSync(join(tmpdir(), "oap-serve-lock-stale-"));
  writeFileSync(join(staleDir, "registry.serve.lock"), "4194305:dead\n");
  await assert.doesNotReject(
    async () => await restoreRegistryBackup(backup, staleDir, { force: true }),
    "a lock whose process is gone is the leftover of a crash, and restore is the way back from one",
  );

  // A live process still refuses it: the rule is liveness, not existence.
  const liveDir = mkdtempSync(join(tmpdir(), "oap-serve-lock-live-"));
  writeFileSync(join(liveDir, "registry.serve.lock"), `${process.pid}:live\n`);
  await assert.rejects(
    async () => await restoreRegistryBackup(backup, liveDir, { force: true }),
    /being served by a running registry/,
  );
});
