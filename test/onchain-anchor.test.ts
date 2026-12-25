// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A log's head published so tampering is detectable (SPEC §12.66, R-088).
 *
 * The whole log cannot go on a chain. What can is a commitment to its head and length, and these tests hold the
 * three ways a log can lie about itself afterwards: rewritten, shortened, extended.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  anchorCommitment,
  generateAgentIdentity,
  issueActionLogAnchor,
  LocalActionLog,
  verifyActionLogAnchor,
} from "../src/index.js";

const NOW = new Date("2026-12-25T04:30:00.000Z");

function logOf(identity: ReturnType<typeof generateAgentIdentity>, actions: number): LocalActionLog {
  const log = new LocalActionLog();
  for (let i = 0; i < actions; i += 1) {
    log.append({ action: { resource: "profile", action: "read" }, actor: identity.did, grant_hash: `${i}`.padStart(64, "0"), at: NOW.toISOString() });
  }
  return log;
}

function signerOf(identity: ReturnType<typeof generateAgentIdentity>) {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

test("a log matches its anchor, and the chain record is a 32-byte commitment to the head, length and DID", async () => {
  const identity = generateAgentIdentity();
  const log = logOf(identity, 3);
  const anchor = await issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(identity), now: NOW, ledger: "eip155:1:0xabc" });
  const verdict = await verifyActionLogAnchor({
    anchor,
    entries: log.all(),
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.commitment, anchorCommitment(verdict.claims!));
  assert.match(verdict.commitment!, /^[0-9a-f]{64}$/);
  assert.equal(verdict.claims?.length, 3);
  assert.equal(verdict.claims?.ledger, "eip155:1:0xabc");
});

test("a rewritten entry is caught, even when the head is rebuilt to match", async () => {
  const identity = generateAgentIdentity();
  const log = logOf(identity, 3);
  const anchor = await issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(identity), now: NOW });
  const entries = log.all().map((entry, index) => (index === 1 ? { ...entry, actor: "did:seshat:" + "9".repeat(64) } : entry));
  const verdict = await verifyActionLogAnchor({
    anchor,
    entries,
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /does not hash to the value it carries|head is/.test(error)), verdict.errors.join("; "));
});

test("a shortened log and an extended log are both refused, and the verdict says which happened", async () => {
  const identity = generateAgentIdentity();
  const log = logOf(identity, 3);
  const anchor = await issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(identity), now: NOW });
  const resolveKey = () => identity.keys.verification.publicKeyJwk as Record<string, unknown>;

  const shortened = await verifyActionLogAnchor({ anchor, entries: log.all().slice(0, 2), did: identity.did, resolveKey });
  assert.equal(shortened.valid, false);
  assert.ok(shortened.errors.some((error) => /entries were removed after the anchor/.test(error)), shortened.errors.join("; "));

  log.append({ action: { resource: "profile", action: "read" }, actor: identity.did, grant_hash: "f".repeat(64), at: NOW.toISOString() });
  const extended = await verifyActionLogAnchor({ anchor, entries: log.all(), did: identity.did, resolveKey });
  assert.equal(extended.valid, false);
  assert.ok(extended.errors.some((error) => /an entry was added after the anchor/.test(error)), extended.errors.join("; "));
});

test("an anchor signed for another DID, or over an empty log, is refused", async () => {
  const identity = generateAgentIdentity();
  const other = generateAgentIdentity();
  const log = logOf(identity, 2);
  const anchor = await issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(identity), now: NOW });
  const wrongDid = await verifyActionLogAnchor({
    anchor,
    entries: log.all(),
    did: other.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
  });
  assert.equal(wrongDid.valid, false);
  assert.match(wrongDid.errors.join("; "), /the anchor is about .*, and this log is/);

  await assert.rejects(
    () => issueActionLogAnchor({ entries: [], did: identity.did, signer: signerOf(identity), now: NOW }),
    /an anchor over an empty log anchors nothing/,
  );
  // And an anchor cannot be signed by somebody else on the subject's behalf.
  await assert.rejects(
    () => issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(other), now: NOW }),
    /an anchor is the subject's statement about its own log/,
  );
});

test("a tampered anchor leaves no commitment to publish", async () => {
  const identity = generateAgentIdentity();
  const log = logOf(identity, 2);
  const anchor = await issueActionLogAnchor({ entries: log.all(), did: identity.did, signer: signerOf(identity), now: NOW });
  const [header, payload, signature] = anchor.split(".") as [string, string, string];
  // The claims moved and the signature left as it was: the anchor no longer says what it was signed to say.
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { length: number };
  const moved = Buffer.from(JSON.stringify({ ...claims, length: claims.length + 1 })).toString("base64url");
  const verdict = await verifyActionLogAnchor({
    anchor: `${header}.${moved}.${signature}`,
    entries: log.all(),
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.commitment, null, "a commitment was handed out for an anchor that does not verify");
  assert.match(verdict.errors.join("; "), /does not verify against/);
});
