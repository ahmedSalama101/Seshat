// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A tier credential can be revoked, and the verifier is the one who checks it.
 *
 * The specification promised this from the first draft ("revocation of a tier credential is a
 * status list away") and the code did not do it: `verifyTierCredential` had no `credentialStatus`
 * handling and no fetcher, so a gold tier a client lost stayed good until it expired
 * (SECURITY-REVIEW-DOCS 7). These tests hold the two properties the fix has to keep:
 *
 *   - the entry checked is the one this credential carries, not one inferred from the authority,
 *     the worker or the position in some list;
 *   - a verifier that was given no way to reach the list refuses the credential rather than
 *     passing a tier it never checked.
 */

import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeTierCredential,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  issueTierCredential,
  statusListFileName,
  MemoryStatusListFetcher,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyTierCredential,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-15T00:00:00Z");

/** The authority's own card, the way any other test builds one. */
async function cardFor(identity: AgentIdentity, name: string, at: Date = NOW): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, at),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: at,
  });
}

async function authorityWithList(revoked: number[], at: Date = NOW) {
  const authority = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const client = generateAgentIdentity();
  const card = await cardFor(authority, "Tier Authority", at);
  const listId = `${authority.did}#statuslist`;
  const list = await issueStatusListCredential({
    issuerDid: authority.did,
    issuerKey: authority.keys.verification,
    revoked,
    now: at,
    serial: 1,
  });
  return { authority, worker, client, card, listId, list };
}

test("a tier credential whose own status bit is set is refused", async () => {
  const { authority, worker, client, card, listId, list } = await authorityWithList([7]);
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId, index: 7 },
    now: NOW,
  });

  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: card } },
    trustedCards: { [authority.did]: card },
    expectedSubject: worker.did,
    requireAttestation: false,
    statusFetcher: new MemoryStatusListFetcher({ [listId]: list }),
    now: NOW,
  });

  assert.equal(verdict.valid, false, "a revoked tier credential must not verify");
  assert.equal(verdict.tier, null);
  assert.match(verdict.errors.join("; "), /revoked: bit 7/);
  const check = verdict.checks.find((entry) => entry.id === "status-list");
  assert.equal(check?.status, "fail");
});

test("the status index is the credential's own, not one inferred for it", async () => {
  const { authority, worker, client, card, listId, list } = await authorityWithList([7]);
  const issue = (index: number) =>
    issueTierCredential({
      authorityDid: authority.did,
      authorityKey: authority.keys.verification,
      workerDid: worker.did,
      clientDid: client.did,
      tier: "gold",
      statusList: { listId, index },
      now: NOW,
    });
  const revoked = await issue(7);
  const clear = await issue(8);
  // Both credentials name the same list from the same authority and differ only in their index,
  // so anything that guessed an index would give both the same answer.
  const fetchList = new MemoryStatusListFetcher({ [listId]: list });
  const verify = (credential: string) =>
    verifyTierCredential({
      credential,
      ctx: { cards: { [authority.did]: card } },
      trustedCards: { [authority.did]: card },
      expectedSubject: worker.did,
      requireAttestation: false,
      statusFetcher: fetchList,
      now: NOW,
    });

  const revokedVerdict = await verify(revoked.credential);
  const clearVerdict = await verify(clear.credential);
  assert.equal(revokedVerdict.valid, false);
  assert.equal(clearVerdict.valid, true, "bit 8 is clear, so this credential is still good");
  assert.equal(decodeTierCredential(revoked.credential).credentialStatus?.statusListIndex, "7");
  assert.equal(decodeTierCredential(clear.credential).credentialStatus?.statusListIndex, "8");
});

test("issuance writes the entry, and a credential issued without one says so", async () => {
  const { authority, worker, client, listId } = await authorityWithList([7]);
  const withEntry = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId, index: 7 },
    now: NOW,
  });
  const entry = decodeTierCredential(withEntry.credential).credentialStatus;
  assert.equal(entry?.statusListCredential, listId);
  assert.equal(entry?.statusListIndex, "7");
  assert.equal(entry?.statusPurpose, "revocation");

  const withoutEntry = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    now: NOW,
  });
  assert.equal(decodeTierCredential(withoutEntry.credential).credentialStatus, undefined);
});

test("a declared status list the verifier cannot reach fails, it does not pass unexamined", async () => {
  const { authority, worker, client, card, listId } = await authorityWithList([7]);
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId, index: 7 },
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: card } },
    trustedCards: { [authority.did]: card },
    expectedSubject: worker.did,
    requireAttestation: false,
    now: NOW,
  });
  assert.equal(verdict.valid, false, "no fetcher means no check, and no check means no pass");
  assert.match(verdict.errors.join("; "), /has no way to reach it/);
});

test("a verifier can allow the unchecked entry, and the verdict then says it was not checked", async () => {
  const { authority, worker, client, card, listId } = await authorityWithList([7]);
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId, index: 7 },
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: card } },
    trustedCards: { [authority.did]: card },
    expectedSubject: worker.did,
    requireAttestation: false,
    allowUncheckedRevocation: true,
    now: NOW,
  });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "status-list");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /not checked \(explicitly allowed\)/);
});

test("a credential that declares no status list passes, and the verdict says nobody can revoke it", async () => {
  const { authority, worker, client, card } = await authorityWithList([7]);
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: card } },
    trustedCards: { [authority.did]: card },
    expectedSubject: worker.did,
    requireAttestation: false,
    now: NOW,
  });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "status-list");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /declares no status list/);
});

test("the command line checks the entry too, and refuses when it cannot reach the list", async () => {

  const { mkdirSync, mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { assemblePassport, statusListFileName } = await import("../src/index.js");
  // The reader here is the CLI, which verifies at the real clock and cannot be told an instant, so
  // everything this test signs is signed at the instant it starts: a status list signed at the
  // frozen NOW expired for that reader, and this test failed on 2026-12-16 with "status list
  // expired at 2026-12-16T00:00:00.000Z" instead of the revocation it is about.
  const AT = new Date();
  const { authority, worker, client, listId, list } = await authorityWithList([7], AT);
  const passport = await assemblePassport({
    subjectDid: authority.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(authority, { ...SAMPLE_SCRIBE, name: "Tier Authority", creatorDid: authority.did }, AT),
        issuerDid: authority.did,
        issuerRole: "agent",
        issuerKey: authority.keys.verification,
      },
    ],
    now: AT,
  });
  const dir = mkdtempSync(join(tmpdir(), "seshat-tier-status-"));
  const passportPath = join(dir, "authority.json");
  const credentialPath = join(dir, "tier.jws");
  const listsDir = join(dir, "lists");
  mkdirSync(listsDir);
  writeFileSync(join(listsDir, statusListFileName(listId)), list);
  writeFileSync(passportPath, JSON.stringify(passport, null, 2));
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId, index: 7 },
    now: AT,
  });
  writeFileSync(credentialPath, issued.credential);
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const run = (...extra: string[]) =>
    spawnSync(process.execPath, [cli, "tier", "verify", "--credential", credentialPath, "--authority", passportPath, ...extra], {
      encoding: "utf8",
      timeout: 30000,
    });

  const reachable = run("--status-lists", listsDir);
  assert.equal(reachable.status, 1, reachable.stderr || reachable.stdout);
  assert.match(reachable.stdout, /FAIL  status-list/);
  assert.match(reachable.stdout, /revoked: bit 7/);

  const unreachable = run();
  assert.equal(unreachable.status, 1, "a verifier with no way to reach the list refuses, it does not pass");
  assert.match(unreachable.stdout, /has no way to reach it/);

  const allowed = run("--allow-unchecked-revocation");
  assert.equal(allowed.status, 0, allowed.stderr || allowed.stdout);
  assert.match(allowed.stdout, /SKIP  status-list/);
  assert.equal(list.length > 0, true);
});

test("a status list signed by the worker does not revoke the authority's credential", async () => {
  // SECURITY-REVIEW-2 N3: the check passed no subject at all, so a credential naming a list the
  // worker signs was valid, and the worker's own bit was the one that counted. Only the authority
  // that issued the credential may withdraw it - and it may still sign its own list, which is the
  // mechanism, not a hole.
  const { authority, worker, client, card } = await authorityWithList([7]);
  const workerListId = `${worker.did}#statuslist`;
  const workerList = await issueStatusListCredential({
    issuerDid: worker.did,
    issuerKey: worker.keys.verification,
    revoked: [3],
    now: NOW,
    serial: 1,
  });
  const issued = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    statusList: { listId: workerListId, index: 3 },
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: { [authority.did]: card, [worker.did]: await cardFor(worker, "Worker") } },
    trustedCards: { [authority.did]: card },
    expectedSubject: worker.did,
    requireAttestation: false,
    statusFetcher: new MemoryStatusListFetcher({ [workerListId]: workerList }),
    now: NOW,
  });
  assert.equal(verdict.valid, false, "a list the worker signed cannot be the list that revokes the authority's claim");
  assert.match(verdict.errors.join("; "), /only the home registry's own list/);
});
