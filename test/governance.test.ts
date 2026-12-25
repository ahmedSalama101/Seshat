// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A schema change, its attestations, and the count a verifier can check (SPEC §12.65, R-073).
 *
 * The charter asks for a 75% supermajority of a DAO. This build cannot say who the DAO is; it can make the count
 * a fact. These tests hold the count: one member one vote, the change and the population both bound by the
 * signature, and the verifier's population rather than the proposer's.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  attestSchemaChange,
  countAttestations,
  generateAgentIdentity,
  issueSchemaChange,
  schemaChangeHash,
  verifySchemaChange,
  type Population,
  type SchemaChange,
} from "../src/index.js";

const NOW = new Date("2026-12-25T04:00:00.000Z");

/** The signer shape the governance functions take, from a generated identity. */
function signerOf(identity: ReturnType<typeof generateAgentIdentity>) {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}
const STEWARDS = Array.from({ length: 10 }, () => generateAgentIdentity());
const POPULATION: Population = {
  did: `did:seshat:${"d".repeat(64)}`,
  name: "the schema stewards",
  members: STEWARDS.map((identity) => identity.did),
};

function change(overrides: Partial<SchemaChange> = {}): SchemaChange {
  return {
    id: "urn:seshat:schema:passport:v1.1",
    summary: "adds the device key hash to the C1 disclosure set",
    document: "a".repeat(64),
    previous: "urn:seshat:schema:passport:v1.0",
    proposer: `did:seshat:${"e".repeat(64)}`,
    proposed_at: NOW.toISOString(),
    ...overrides,
  };
}

async function members(count: number) {
  const identities = STEWARDS.slice(0, count);
  const keys = new Map(STEWARDS.map((identity) => [identity.did, identity.keys.verification.publicKeyJwk as Record<string, unknown>]));
  return {
    identities,
    keys,
    resolveKey: (approver: string) => keys.get(approver) ?? null,
  };
}

test("eight of ten is a supermajority and seven is not, which is the rule the charter names", async () => {
  const { identities, resolveKey } = await members(8);
  const base = change();
  const approvals = await Promise.all(
    identities.map((identity) => attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(identity), now: NOW })),
  );
  const eight = await countAttestations({ change: { ...base, approvals }, population: POPULATION, resolveKey });
  assert.equal(eight.met, true);
  assert.equal(eight.count, 8);
  assert.equal(eight.needed, 8);

  const seven = await countAttestations({ change: { ...base, approvals: approvals.slice(0, 7) }, population: POPULATION, resolveKey });
  assert.equal(seven.met, false);
  assert.equal(seven.count, 7);
});

test("one member is one vote: the same approver twice is counted once and the second is refused by name", async () => {
  const { identities, resolveKey } = await members(1);
  const approver = signerOf(identities[0]!);
  const base = change();
  const once = await attestSchemaChange({ change: base, population: POPULATION, approver, now: NOW });
  const twice = await attestSchemaChange({ change: base, population: POPULATION, approver, now: NOW });
  const verdict = await countAttestations({ change: { ...base, approvals: [once, twice] }, population: POPULATION, resolveKey });
  assert.equal(verdict.count, 1);
  assert.equal(verdict.met, false);
  assert.match(verdict.refused[0]?.reason ?? "", /is already counted once/);
});

test("an attestation about another change, or for another population, is refused rather than counted", async () => {
  const { identities, resolveKey } = await members(1);
  const base = change();
  const other = change({ document: "b".repeat(64) });
  const aboutAnother = await attestSchemaChange({ change: other, population: POPULATION, approver: signerOf(identities[0]!), now: NOW });
  const forAnother = await attestSchemaChange({
    change: base,
    population: { ...POPULATION, did: `did:seshat:${"f".repeat(64)}` },
    approver: signerOf(identities[0]!),
    now: NOW,
  });
  const wrongSize = await attestSchemaChange({ change: base, population: { ...POPULATION, members: POPULATION.members.slice(0, 3) }, approver: signerOf(identities[0]!), now: NOW });

  const verdict = await countAttestations({ change: { ...base, approvals: [aboutAnother, forAnother, wrongSize] }, population: POPULATION, resolveKey });
  assert.equal(verdict.count, 0);
  assert.equal(verdict.met, false);
  assert.ok(verdict.refused.some((entry) => /it attests .*, and this change is/.test(entry.reason)));
  assert.ok(verdict.refused.some((entry) => /it names population/.test(entry.reason)));
  assert.ok(verdict.refused.some((entry) => /a change cannot be approved by an electorate chosen after the vote/.test(entry.reason)));
});

test("an attestation whose signature does not verify is refused, and so is one from an approver nobody holds a key for", async () => {
  const { identities, resolveKey } = await members(1);
  const base = change();
  // A signature by the wrong key over the right name: the claim says the member approved it, and the signature
  // is somebody else's. This is deterministic, unlike flipping a character of a base64url signature.
  const attacker = generateAgentIdentity();
  const forged = await attestSchemaChange({
    change: base,
    population: POPULATION,
    approver: {
      did: identities[0]!.did,
      keyId: `${identities[0]!.did}#${identities[0]!.keys.verification.keyId}`,
      privateKeyJwk: attacker.keys.verification.privateKeyJwk as Record<string, unknown>,
    },
    now: NOW,
  });

  const verdict = await countAttestations({ change: { ...base, approvals: [forged] }, population: POPULATION, resolveKey });
  assert.equal(verdict.count, 0);
  assert.match(verdict.refused[0]?.reason ?? "", /does not verify against .* key/);

  const stranger = generateAgentIdentity();
  const fromNobody = await attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(stranger), now: NOW });
  const unknown = await countAttestations({ change: { ...base, approvals: [fromNobody] }, population: POPULATION, resolveKey });
  assert.match(unknown.refused[0]?.reason ?? "", /no key is held for/);
});

/** The same stewards plus two the change's approvals were not signed for, for the "chosen after the vote" test. */
const twelveMembers = [...POPULATION.members, generateAgentIdentity().did, generateAgentIdentity().did];

test("an approval from outside the population is refused by name, however well it verifies", async () => {
  const { identities, keys } = await members(1);
  const base = change();
  // A stranger signs the right change for the right population size, with a key the verifier holds. A count
  // that takes a size rather than a membership list counts it, and one stranger is one vote towards a
  // supermajority of a body they do not belong to.
  const stranger = generateAgentIdentity();
  keys.set(stranger.did, stranger.keys.verification.publicKeyJwk as Record<string, unknown>);
  const outsider = await attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(stranger), now: NOW });
  const member = await attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(identities[0]!), now: NOW });

  const verdict = await countAttestations({
    change: { ...base, approvals: [outsider, member] },
    population: POPULATION,
    resolveKey: (approver: string) => keys.get(approver) ?? null,
  });
  assert.equal(verdict.count, 1);
  assert.deepEqual(verdict.approvers, [identities[0]!.did]);
  assert.ok(
    verdict.refused.some((entry) => entry.reason === `${stranger.did} is not a member of ${POPULATION.did}, so its approval is not a member's`),
    verdict.refused.map((entry) => entry.reason).join("; "),
  );
});

test("a change that carries its approvals verifies against the population the verifier names, and says which failed", async () => {
  const { identities, resolveKey } = await members(8);
  const base = change({ proposer: identities[0]!.did });
  const approvals = await Promise.all(
    identities.map((identity) => attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(identity), now: NOW })),
  );
  const signed = await issueSchemaChange({
    change: { ...base, approvals },
    signer: signerOf(identities[0]!),
  });
  const accepted = await verifySchemaChange({ jws: signed, population: POPULATION, resolveKey });
  assert.equal(accepted.valid, true, accepted.errors.join("; "));
  assert.equal(accepted.count?.count, 8);

  // The same change against a population of twelve counts none of those attestations: each was signed for a
  // population of ten, and a change cannot be approved by an electorate chosen after the vote.
  const larger = await verifySchemaChange({ jws: signed, population: { ...POPULATION, members: twelveMembers }, resolveKey });
  assert.equal(larger.valid, false);
  assert.match(larger.errors[0] ?? "", /0 of 12 approved it, and 9 are needed/);
  assert.equal(larger.count?.refused.length, 8);

  // Attested afresh by eight of twelve, the same change is short of the rule, and the verdict carries the numbers.
  const twelve: Population = { ...POPULATION, members: twelveMembers };
  const fresh = await Promise.all(
    identities.map((identity) => attestSchemaChange({ change: base, population: twelve, approver: signerOf(identity), now: NOW })),
  );
  const short = await countAttestations({ change: { ...base, approvals: fresh }, population: twelve, resolveKey });
  assert.equal(short.met, false);
  assert.equal(short.count, 8);
  assert.equal(short.needed, 9);
});

test("the hash an attestation is about is the change's claims and not the approvals it carries", () => {
  const base = change();
  assert.equal(schemaChangeHash(base), schemaChangeHash({ ...base, approvals: ["x.y.z"] }));
  assert.notEqual(schemaChangeHash(base), schemaChangeHash({ ...base, summary: "something else" }));
});
