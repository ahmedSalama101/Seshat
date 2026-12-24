// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A role an authority stands behind (SPEC §12.13).
 *
 * A role string in a card is a label the card's own key wrote, and §10 says so plainly. These tests
 * hold the three rules that make an accreditation safe: the authority is the verifier's own, the
 * default is claim-only so nothing that verified yesterday stops verifying, and a policy that
 * requires an accreditation fails closed and says which of the two it judged on.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  ACCREDITABLE_ROLES,
  ROLE_ATTESTATION_TYP,
  assemblePassport,
  generateAgentIdentity,
  issueRoleAttestation,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  validateRoleAttestationClaim,
  verifyPassport,
  verifyRoleAccreditation,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function cardFor(identity: AgentIdentity): Promise<string> {
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  return passport.credentials.C1_core_identity as string;
}

const signer = (identity: AgentIdentity) => ({
  did: identity.did,
  keyId: `${identity.did}#${identity.keys.verification.keyId}`,
  privateKeyJwk: identity.keys.verification.privateKeyJwk,
});

test("an accreditation from a named authority is read as accredited, and says so", async () => {
  const authority = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const jws = await issueRoleAttestation({ authority: signer(authority), subject: guild.did, role: "guild", now: NOW });
  const reading = await verifyRoleAccreditation({
    subject: guild.did,
    role: "guild",
    attestations: [jws],
    authorities: { [authority.did]: await cardFor(authority) },
    now: NOW,
  });
  assert.equal(reading.status, "pass");
  assert.equal(reading.judged_on, "accredited");
  assert.equal(reading.authority, authority.did);
  assert.match(reading.detail, /accredits .* in the role guild/);
});

test("with no authority named, a role stays a claim and the reading says so", async () => {
  const authority = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const jws = await issueRoleAttestation({ authority: signer(authority), subject: guild.did, role: "guild", now: NOW });
  const reading = await verifyRoleAccreditation({ subject: guild.did, role: "guild", attestations: [jws], now: NOW });
  assert.equal(reading.status, "skipped");
  assert.equal(reading.judged_on, "claim-only");
  assert.match(reading.detail, /names no authority to check it against/);
});

test("a policy that requires an accreditation fails closed, and names what it judged on", async () => {
  const guild = generateAgentIdentity();
  const reading = await verifyRoleAccreditation({ subject: guild.did, role: "guild", attestations: [], require: true, now: NOW });
  assert.equal(reading.status, "fail");
  assert.equal(reading.judged_on, "claim-only");
  assert.match(reading.detail, /requires an accreditation .* none was presented/);
});

test("an accreditation from an authority nobody configured establishes nothing", async () => {
  const authority = generateAgentIdentity();
  const other = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const jws = await issueRoleAttestation({ authority: signer(authority), subject: guild.did, role: "guild", now: NOW });
  const reading = await verifyRoleAccreditation({
    subject: guild.did,
    role: "guild",
    attestations: [jws],
    authorities: { [other.did]: await cardFor(other) },
    now: NOW,
  });
  assert.equal(reading.status, "skipped");
  assert.match(reading.detail, /names no authority by that DID/);
});

test("an accreditation about somebody else, for another role, or lapsed, is not this role's", async () => {
  const authority = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const cards = { [authority.did]: await cardFor(authority) };
  const otherSubject = await issueRoleAttestation({ authority: signer(authority), subject: stranger.did, role: "guild", now: NOW });
  const otherRole = await issueRoleAttestation({ authority: signer(authority), subject: guild.did, role: "guard", now: NOW });
  const lapsed = await issueRoleAttestation({
    authority: signer(authority),
    subject: guild.did,
    role: "guild",
    now: NOW,
    expires: "2026-12-01T00:00:00.000Z",
  });
  for (const [name, jws] of [["another subject", otherSubject], ["another role", otherRole], ["lapsed", lapsed]] as const) {
    const reading = await verifyRoleAccreditation({ subject: guild.did, role: "guild", attestations: [jws], authorities: cards, now: NOW });
    assert.equal(reading.status, "skipped", name);
    assert.equal(reading.judged_on, "claim-only", name);
  }
});

test("a forged accreditation does not pass", async () => {
  const authority = generateAgentIdentity();
  const forger = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const jws = await issueRoleAttestation({ authority: signer(forger), subject: guild.did, role: "guild", now: NOW });
  const reading = await verifyRoleAccreditation({
    subject: guild.did,
    role: "guild",
    attestations: [jws],
    authorities: { [authority.did]: await cardFor(authority) },
    now: NOW,
  });
  assert.notEqual(reading.status, "pass");
});

test("the claim says which role, and nothing about the party holding it", () => {
  const base = { iss: generateAgentIdentity().did, sub: generateAgentIdentity().did, role: "guild", at: "2026-12-01T10:00:00Z" };
  assert.deepEqual(validateRoleAttestationClaim(base), []);
  for (const member of ["name", "members", "contact", "fee"]) {
    const issues = validateRoleAttestationClaim({ ...base, [member]: "x" });
    assert.equal(issues.length, 1, member);
    assert.match(issues[0] as string, /nothing about the party holding it/);
  }
  assert.equal(validateRoleAttestationClaim({ ...base, role: "wizard" }).length, 1);
  assert.equal(ROLE_ATTESTATION_TYP, "seshat-role-attestation+jws");
  assert.ok((ACCREDITABLE_ROLES as readonly string[]).includes("guard"));
});

test("a passport whose guild layer is a bare claim still verifies, and says the role is a claim", async () => {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const passport: PassportEnvelope = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2({ ...SAMPLE_SCRIBE, guildDid: guild.did }, NOW, guild.did),
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
      },
    ],
  });
  const verdict = await verifyPassport(passport, { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "role-accreditation");
  assert.equal(check?.status, "skipped", JSON.stringify(verdict.errors));
  assert.match(check?.detail ?? "", /claim and not an accreditation/);
  // And the same passport fails when the verifier's policy requires an accreditation.
  const strict = await verifyPassport(passport, { now: NOW, requireRoleAccreditation: true });
  assert.equal(strict.valid, false);
  assert.equal(strict.checks.find((entry) => entry.id === "role-accreditation")?.status, "fail");
});
