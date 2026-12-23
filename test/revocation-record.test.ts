// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The revocation record (SPEC §12.26, R-037).
 *
 * A status list says a bit is set. This says who set it, why, and when, in a statement a party can
 * carry to somebody who was not there. The tests are about the parts a reader has to be able to
 * check: the signature against a key the reader resolves, a reason from the published set, one of the
 * three authorities, and an instant that is not in the future.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  generateAgentIdentity,
  issueRevocationRecord,
  REVOCATION_AUTHORITIES,
  REVOCATION_REASONS,
  verifyRevocationRecord,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-23T18:00:00.000Z");

function signerFor(identity: AgentIdentity) {
  return {
    did: identity.did,
    keyId: identity.keys.verification.keyId,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

function resolverFor(identity: AgentIdentity) {
  const publicKey = identity.keys.verification.publicKeyJwk as Record<string, unknown>;
  return (keyId: string) => (keyId === identity.keys.verification.keyId ? publicKey : null);
}

test("a revocation record says who revoked, why, and when, and verifies against a key the reader resolves (R-037)", async () => {
  const authority = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const record = await issueRevocationRecord({
    subject: subject.did,
    authority: "governance",
    reason: "terms-violation",
    signer: signerFor(authority),
    now: NOW,
  });

  const verdict = await verifyRevocationRecord(record, {
    resolveKey: resolverFor(authority),
    now: NOW,
    authorityPolicy: { governance: [authority.did] },
  });

  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.sub, subject.did);
  assert.equal(verdict.claims?.iss, authority.did);
  assert.equal(verdict.claims?.authority, "governance");
  assert.equal(verdict.claims?.reason, "terms-violation");
  assert.equal(verdict.claims?.iat, NOW.toISOString());
});

test("a reason outside the published set is refused, and so is a fourth authority", async () => {
  const identity = generateAgentIdentity();
  await assert.rejects(
    () => issueRevocationRecord({ subject: identity.did, authority: "self", reason: "because" as never, signer: signerFor(identity), now: NOW }),
    /reason must be one of/,
  );
  await assert.rejects(
    () => issueRevocationRecord({ subject: identity.did, authority: "owner" as never, reason: "owner-request", signer: signerFor(identity), now: NOW }),
    /authority must be one of/,
  );
  // And every published code is accepted, so the set is the set and not a sample of it.
  for (const reason of REVOCATION_REASONS) {
    const record = await issueRevocationRecord({ subject: identity.did, authority: "self", reason, signer: signerFor(identity), now: NOW });
    const verdict = await verifyRevocationRecord(record, { resolveKey: resolverFor(identity), now: NOW });
    assert.equal(verdict.valid, true, `${reason}: ${verdict.errors.join("; ")}`);
  }
  assert.deepEqual([...REVOCATION_AUTHORITIES], ["self", "security", "governance"]);
});

test("a record signed by a key the reader cannot resolve is not evidence", async () => {
  const signer = generateAgentIdentity();
  const other = generateAgentIdentity();
  const record = await issueRevocationRecord({ subject: other.did, authority: "security", reason: "security-incident", signer: signerFor(signer), now: NOW });
  // A reader that holds no key for the kid the record names has nothing to check it against. (A
  // reader that holds a different key under the same kid gets a signature failure instead, which is
  // the same answer by a different route: this record is not evidence.)
  const verdict = await verifyRevocationRecord(record, { resolveKey: () => null, now: NOW });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /no key is held/);
});

test("an edited record fails its signature rather than being read", async () => {
  const signer = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const record = await issueRevocationRecord({ subject: subject.did, authority: "self", reason: "owner-request", signer: signerFor(signer), now: NOW });
  const [header, , signature] = record.split(".");
  const claims = JSON.parse(Buffer.from(record.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const forged = Buffer.from(JSON.stringify({ ...claims, reason: "key-compromise" })).toString("base64url");
  const verdict = await verifyRevocationRecord(`${header}.${forged}.${signature}`, { resolveKey: resolverFor(signer), now: NOW });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /signature does not check out/);
});

test("a record dated in the future, or effective before it was made, is refused", async () => {
  const signer = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const record = await issueRevocationRecord({ subject: subject.did, authority: "self", reason: "agent-retired", signer: signerFor(signer), now: NOW });
  const later = await verifyRevocationRecord(record, { resolveKey: resolverFor(signer), now: new Date(NOW.getTime() - 3_600_000) });
  assert.equal(later.valid, false);
  assert.match(later.errors.join("; "), /later than/);

  await assert.rejects(
    () =>
      issueRevocationRecord({
        subject: subject.did,
        authority: "self",
        reason: "agent-retired",
        signer: signerFor(signer),
        now: NOW,
        effectiveAt: new Date(NOW.getTime() - 1000),
      }),
    /cannot take effect before/,
  );
});

test("which party may revoke for which authority is the verifier's answer, and saying nothing says so (R-036)", async () => {
  const registry = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const record = await issueRevocationRecord({ subject: subject.did, authority: "governance", reason: "terms-violation", signer: signerFor(stranger), now: NOW });

  const unjudged = await verifyRevocationRecord(record, { resolveKey: resolverFor(stranger), now: NOW });
  assert.equal(unjudged.valid, true);
  assert.equal(unjudged.checks.find((c) => c.id === "record-authority-policy")?.status, "skipped");

  const refused = await verifyRevocationRecord(record, { resolveKey: resolverFor(stranger), now: NOW, authorityPolicy: { governance: [registry.did] } });
  assert.equal(refused.valid, false);
  assert.match(refused.errors.join("; "), /is not one of the parties this verifier accepts/);
});
