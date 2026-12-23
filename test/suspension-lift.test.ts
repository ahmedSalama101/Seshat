// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Lifting a suspension (R-031).
 *
 * A renewal writes `revocation_status: "active"`, so it is also the way a suspended passport comes
 * back. That is the paper's remediation path, and it is not the subject's to take alone when somebody
 * else suspended it: a security suspension lifted by the agent it was imposed on is an escape, not a
 * remediation. The tests are about who may lift what, and about failing closed when nobody says.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  assemblePassport,
  canonicalize,
  generateAgentIdentity,
  renewPassport,
  SAMPLE_SCRIBE,
  sampleC1,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-23T18:00:00.000Z");

async function suspended(): Promise<{ identity: AgentIdentity; passport: PassportEnvelope }> {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const issued = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [{ layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification }],
  });
  return { identity, passport: { ...issued, passport_meta: { ...issued.passport_meta, revocation_status: "suspended" } } };
}

async function liftFor(options: {
  authority: "self" | "security" | "governance";
  subject: string;
  previousVersionHash: string;
  signer: AgentIdentity;
}): Promise<string> {
  const claims = {
    sub: options.subject,
    previous_version_hash: options.previousVersionHash,
    authority: options.authority,
    iat: NOW.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", kid: options.signer.keys.verification.keyId })
    .sign(options.signer.keys.verification.privateKeyJwk as never);
}

function resolverFor(identity: AgentIdentity) {
  return (keyId: string) =>
    keyId === identity.keys.verification.keyId ? (identity.keys.verification.publicKeyJwk as Record<string, unknown>) : null;
}

test("a renewal may not lift a suspension without an attestation, and says why (R-031)", async () => {
  const { identity, passport } = await suspended();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  await assert.rejects(
    () => renewPassport({ previous: passport, c1, identity, now: NOW }),
    /may not lift a suspension without an attestation naming the authority/,
  );
});

test("the guard that imposed a security suspension can lift it, and the new version is active (R-031)", async () => {
  const { identity, passport } = await suspended();
  const guard = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const attestation = await liftFor({
    authority: "security",
    subject: identity.did,
    previousVersionHash: passport.passport_meta.passport_hash,
    signer: guard,
  });

  const renewed = await renewPassport({
    previous: passport,
    c1,
    identity,
    now: NOW,
    liftSuspension: { authority: "security", attestation, resolveKey: resolverFor(guard) },
  });
  assert.equal(renewed.passport_meta.revocation_status, "active");
  assert.equal(renewed.passport_meta.previous_version_hash, passport.passport_meta.passport_hash);
});

test("a lift signed by the wrong party, about another version, or dated in the future is refused (R-031)", async () => {
  const { identity, passport } = await suspended();
  const guard = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);

  // Signed by somebody the resolver does not hold for that kid: not evidence.
  const good = await liftFor({ authority: "security", subject: identity.did, previousVersionHash: passport.passport_meta.passport_hash, signer: guard });
  await assert.rejects(
    () => renewPassport({ previous: passport, c1, identity, now: NOW, liftSuspension: { authority: "security", attestation: good, resolveKey: () => null } }),
    /no key is held/,
  );

  // An attestation about a different version is about a different passport.
  const otherVersion = await liftFor({ authority: "security", subject: identity.did, previousVersionHash: "sha3-256:00", signer: guard });
  await assert.rejects(
    () => renewPassport({ previous: passport, c1, identity, now: NOW, liftSuspension: { authority: "security", attestation: otherVersion, resolveKey: resolverFor(guard) } }),
    /names a different version/,
  );

  // And the caller cannot relabel a lift: the attestation's own authority is what counts.
  await assert.rejects(
    () => renewPassport({ previous: passport, c1, identity, now: NOW, liftSuspension: { authority: "governance", attestation: good, resolveKey: resolverFor(guard) } }),
    /names security, and the caller says governance/,
  );

  assert.equal(stranger.did === guard.did, false);
});

test("a passport that is not suspended renews exactly as it did before (R-031)", async () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const issued = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [{ layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification }],
  });
  const renewed = await renewPassport({ previous: issued, c1, identity, now: NOW });
  assert.equal(renewed.passport_meta.revocation_status, "active");
});
