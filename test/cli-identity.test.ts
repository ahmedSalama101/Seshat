// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { spawnForTest as spawn, spawnSyncForTest as spawnSync, waitForChildForTest } from "./fixtures/io.js";
import { attachCard, CLI, freePort, publishedList, seshat, workspace, writeDraft, type Run } from "./fixtures/cli.js";
import {
  assemblePassport,
  createWorkAgreement,
  decodeLayerCredential,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  statusListFileName,
  type PassportEnvelope,
} from "../src/index.js";

test("keygen writes a private identity file and prints the DID with three keys", () => {
  const dir = workspace();
  try {
    const run = seshat(["keygen", "--out", dir]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /did {12}did:seshat:[0-9a-f]{64}/);
    assert.match(run.stdout, /key verification did:seshat:[0-9a-f]{64}#verification-1/);
    assert.match(run.stdout, /key assertion {4}did:seshat:[0-9a-f]{64}#assertion-1/);
    assert.match(run.stdout, /key agreement {4}did:seshat:[0-9a-f]{64}#agreement-1/);

    const keyPath = join(dir, "agent.keys.json");
    assert.equal(statSync(keyPath).mode & 0o777, 0o600, "identity file must not be world-readable");
    const stored = JSON.parse(readFileSync(keyPath, "utf8")) as { did: string; entropy: string; keys: object };
    assert.match(stored.did, /^did:seshat:[0-9a-f]{64}$/);
    assert.equal(typeof stored.entropy, "string");
    assert.deepEqual(Object.keys(stored.keys).sort(), ["agreement", "assertion", "verification"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("renew rotates a key and keeps the DID", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    // `--no-status`: this test is about the rotation, and a passport that declares a status entry needs a home
    // registry for that entry to be checkable at all - without one the verifier refuses the passport by name
    // ("a status is checked where the verifier looks, not where the presenter points"), which would make this a
    // test about status. The status path has its own test below.
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--no-status", "--out", passportPath]).status,
      0,
    );

    const before = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const beforeC1 = decodeLayerCredential(before.credentials.C1_core_identity as string).layer as { did: string };

    const renewedPath = join(dir, "passport.renewed.json");
    const renewed = seshat([
      "renew",
      "--keys",
      join(dir, "agent.keys.json"),
      "--passport",
      passportPath,
      "--out",
      renewedPath,
      "--rotate",
      "assertion",
    ]);
    assert.equal(renewed.status, 0, renewed.stderr);
    assert.match(renewed.stdout, /rotated assertion key -> .*#assertion-2/);
    assert.match(renewed.stdout, /did {6}did:seshat:[0-9a-f]{64} \(unchanged\)/);

    const after = JSON.parse(readFileSync(renewedPath, "utf8")) as PassportEnvelope;
    const afterC1 = decodeLayerCredential(after.credentials.C1_core_identity as string).layer as {
      did: string;
      key_archive: { key_id: string }[];
    };
    assert.equal(afterC1.did, beforeC1.did);
    assert.ok(afterC1.key_archive.some((k) => k.key_id === "assertion-2"));
    assert.equal(after.passport_meta.previous_version_hash, before.passport_meta.passport_hash);

    const listPath = join(dir, "revocations.json");
    writeFileSync(listPath, JSON.stringify(emptyRevocationList(), null, 2));
    const verified = seshat(["verify", renewedPath, "--revocations", listPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    // Exit 2, not 0: this passport names no home registry, so its verdict is unchecked and an unchecked verdict is
    // not a pass. What the test is about - the DID surviving the rotation and assertion-2 authenticating the update -
    // is asserted below and unchanged. (SECURITY: F1, F5)
    assert.equal(verified.status, 2, verified.stdout + verified.stderr);
    // The rotation retired assertion-1, so the update is authenticated by assertion-2.
    assert.match(verified.stdout, /PASS {2}update-proof .*assertion-2/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("renew --status puts a status entry into C1, which is what makes a DID revocable", () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", "urn:seshat:first:list#1", "--out", passportPath]).status,
      0,
    );

    const renewed = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", passportPath,
      "--status", "https://registry.example/statuslist#7",
      "--out", passportPath,
    ]);
    assert.equal(renewed.status, 0, renewed.stderr);
    assert.match(renewed.stdout, /status {3}https:\/\/registry\.example\/statuslist#7/);

    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string) as {
      credentialStatus?: { statusListCredential: string; statusListIndex: string; statusPurpose: string };
    };
    assert.equal(c1.credentialStatus?.statusListCredential, "https://registry.example/statuslist");
    assert.equal(c1.credentialStatus?.statusListIndex, "7");
    assert.equal(c1.credentialStatus?.statusPurpose, "revocation");

    // A passport that declares a list the verifier cannot reach is not a clean passport.
    const unreachable = seshat(["verify", passportPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(unreachable.status, 1, "an unreachable declared list fails closed");
    assert.match(unreachable.stdout, /INVALID/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the lost-assertion-key path: a recovery key rotates the assertion key, and can be revoked", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir, "--recovery"]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    const list = await publishedList(dir);
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", list.entry, "--out", passportPath]).status,
      0,
    );

    // The recovery path: the assertion key does not authorise this rotation, the recovery key does.
    const recoveredPath = join(dir, "passport.recovered.json");
    const recovered = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", passportPath,
      "--out", recoveredPath,
      "--rotate", "assertion",
      "--authorised-by", "recovery",
    ]);
    assert.equal(recovered.status, 0, recovered.stderr);
    const recoveredC1 = decodeLayerCredential(
      (JSON.parse(readFileSync(recoveredPath, "utf8")) as PassportEnvelope).credentials.C1_core_identity as string,
    ).layer as {
      did: string;
      key_archive: { key_id: string; revoked_at: string | null }[];
      cryptographic_keys: { recovery_key?: unknown };
      key_rotation_history: { signed_by: string; reason: string; proof?: { signature: string } }[];
    };
    const last = recoveredC1.key_rotation_history[recoveredC1.key_rotation_history.length - 1]!;
    assert.equal(last.signed_by, "recovery-1");
    assert.equal(last.reason, "recovery");
    assert.ok(last.proof?.signature, "the rotation carries a signature by the recovery key");

    // And the recovery key can be taken out of service on its own, without touching the others.
    const revokedPath = join(dir, "passport.retired.json");
    const revoked = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", recoveredPath,
      "--out", revokedPath,
      "--revoke", "recovery",
    ]);
    assert.equal(revoked.status, 0, revoked.stderr);
    assert.match(revoked.stdout, /revoked +did:seshat:[0-9a-f]{64}#recovery-1/);
    const retiredC1 = decodeLayerCredential(
      (JSON.parse(readFileSync(revokedPath, "utf8")) as PassportEnvelope).credentials.C1_core_identity as string,
    ).layer as {
      key_archive: { key_id: string; revoked_at: string | null }[];
      cryptographic_keys: { recovery_key?: unknown; assertion_key: unknown };
    };
    assert.equal(retiredC1.cryptographic_keys.recovery_key, undefined, "the published member goes with it");
    assert.ok(retiredC1.key_archive.find((row) => row.key_id === "recovery-1")?.revoked_at);
    assert.ok(retiredC1.cryptographic_keys.assertion_key, "the assertion key is untouched");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
