// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The quorum signature (KRS-006 `passport_signature`), SPEC §20.
 *
 * A quorum of ordinary Ed25519 signatures, not a threshold signature. What these tests hold is the
 * counting: a share counts once per declared signer, an undeclared or unverifiable share never
 * counts, a quorum that is not met is recorded as skipped rather than passing or failing, and the
 * strength of the passport is not lifted by a partial quorum.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  aggregateQuorumSignature,
  commitQuorumShare,
  dealQuorumGroup,
  QUORUM_SCHEME_FROST,
  signQuorumShare,
} from "../src/frost.js";
import { publicKeyToMultibase } from "../src/didseshat.js";
import { formatVerifyReport } from "../src/report.js";
import type { FrostQuorumSignature } from "../src/types.js";
import {
  assemblePassport,
  evaluateAcceptancePolicy,
  generateAgentIdentity,
  parseAcceptancePolicy,
  rotateKey,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  signThresholdShare,
  thresholdStatement,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function cardFor(identity: AgentIdentity): Promise<string> {
  const card = await assemble({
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
  return card.credentials.C1_core_identity as string;
}

interface Fixture {
  passport: PassportEnvelope;
  identity: AgentIdentity;
  signers: AgentIdentity[];
  outsiders: AgentIdentity;
}

/** A passport and five signers, each with a card the passport ships so shares check offline. */
async function fixture(): Promise<Fixture> {
  const identity = generateAgentIdentity();
  const passport = await assemble({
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
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const signers = [generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity()];
  const issuers: Record<string, string> = {};
  for (const signer of signers) issuers[signer.did] = await cardFor(signer);
  const outsider = generateAgentIdentity();
  issuers[outsider.did] = await cardFor(outsider);
  return {
    passport: {
      ...passport,
      issuers,
      passport_meta: {
        ...passport.passport_meta,
        threshold: { k: 3, n: 5, signers: signers.map((signer) => signer.did) },
      },
    },
    identity,
    signers,
    outsiders: outsider,
  };
}

async function sharesFor(passport: PassportEnvelope, signers: AgentIdentity[]): Promise<{ kid: string; jws: string }[]> {
  const statement = thresholdStatement(passport);
  const shares = [];
  for (const signer of signers) {
    shares.push(await signThresholdShare({ statement, signerDid: signer.did, key: signer.keys.verification, now: NOW }));
  }
  return shares;
}

const OPTIONS = { now: NOW, allowUncheckedStatusList: true, allowUncheckedRevocation: true } as const;

test("three of five declared signers meet the quorum", async () => {
  const { passport, signers } = await fixture();
  const signed: PassportEnvelope = { ...passport, passport_signature: { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 3)) } };
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "pass", check?.detail);
  assert.match(check?.detail ?? "", /3 of 3 required/);
});

test("two of five is recorded as skipped, and a policy that asks for a quorum refuses it", async () => {
  const { passport, signers } = await fixture();
  const signed: PassportEnvelope = { ...passport, passport_signature: { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 2)) } };
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "skipped", "a missing assurance is not a failure of the passport");
  assert.match(check?.detail ?? "", /2 of 3 required/);

  const decision = evaluateAcceptancePolicy(result, { requireThresholdQuorum: true }, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.ok(decision.violations.some((violation) => violation.rule === "requireThresholdQuorum"), JSON.stringify(decision.violations));
});

test("a passport with no quorum signature at all is valid, and says it is attested per layer only", async () => {
  const { passport } = await fixture();
  const bare: PassportEnvelope = { ...passport, passport_meta: { ...passport.passport_meta, threshold: undefined } };
  const result = await verifyBound(bare, { ...OPTIONS, allowSelfIssuedLayers: SELF_ISSUED_LAYERS });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /per layer only/);
  assert.equal(result.valid, true);
});

test("a share from a DID the passport did not declare never counts", async () => {
  const { passport, signers, outsiders } = await fixture();
  const shares = await sharesFor(passport, signers.slice(0, 2));
  const intruder = await signThresholdShare({
    statement: thresholdStatement(passport),
    signerDid: outsiders.did,
    key: outsiders.keys.verification,
    now: NOW,
  });
  const signed: PassportEnvelope = { ...passport, passport_signature: { statement: thresholdStatement(passport), shares: [...shares, intruder] } };
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "skipped", "the intruder does not make up the third share");
  assert.match(check?.detail ?? "", /2 of 3 required/);
});

test("one signer cannot fill a quorum by signing twice", async () => {
  const { passport, signers } = await fixture();
  const first = signers[0] as AgentIdentity;
  const share = await signThresholdShare({ statement: thresholdStatement(passport), signerDid: first.did, key: first.keys.verification, now: NOW });
  const signed: PassportEnvelope = {
    ...passport,
    passport_signature: { statement: thresholdStatement(passport), shares: [share, share, share] },
  };
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /1 of 3 required/);
});

test("shares over another passport's statement are a failure, not a shortfall", async () => {
  const { passport, signers } = await fixture();
  const other: PassportEnvelope = { ...passport, passport_meta: { ...passport.passport_meta, valid_until: "2027-01-01T00:00:00.000Z" } };
  const signed: PassportEnvelope = {
    ...passport,
    passport_signature: { statement: thresholdStatement(other), shares: await sharesFor(other, signers.slice(0, 3)) },
  };
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /sign a different statement/);
});

test("a partial quorum does not lift the passport's strength", async () => {
  const { passport, signers } = await fixture();
  const withoutQuorum = await verifyBound(passport, { ...OPTIONS, allowSelfIssuedLayers: SELF_ISSUED_LAYERS });
  const withTwo: PassportEnvelope = { ...passport, passport_signature: { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 2)) } };
  const withPartial = await verifyBound(withTwo, { ...OPTIONS, allowSelfIssuedLayers: SELF_ISSUED_LAYERS });
  assert.equal(withPartial.strength, withoutQuorum.strength, "a quorum that is not met is not an assurance");
});

test("the subject named as a quorum signer is refused by DID", async () => {
  const { passport, identity, signers } = await fixture();
  passport.passport_meta.threshold = { k: 3, n: 3, signers: [identity.did, signers[0]!.did, signers[1]!.did] };
  passport.passport_signature = { statement: thresholdStatement(passport), shares: await sharesFor(passport, [identity, ...signers.slice(0, 2)]) };
  const result = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "fail");
  assert.ok(check?.detail.includes(identity.did));
  assert.match(check?.detail ?? "", /passport subject cannot be a quorum signer/);
});

test("signer cards carried in the passport do not authenticate a quorum", async () => {
  const { passport, signers } = await fixture();
  passport.passport_signature = { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 3)) };
  for (const options of [OPTIONS, { ...OPTIONS, trustedCards: passport.issuers }]) {
    const check = (await verifyBound(passport, options)).checks.find((entry) => entry.id === "threshold-quorum");
    assert.equal(check?.status, "skipped");
    assert.match(check?.detail ?? "", /no independently trusted card/);
  }
});

test("the relying party checks its own allowed signers, even when the verifier counted a quorum", async () => {
  const { passport, signers } = await fixture();
  passport.passport_signature = { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 3)) };
  const verdict = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  assert.equal(verdict.checks.find((entry) => entry.id === "threshold-quorum")?.status, "pass");
  const restrictedPolicy = { requireThresholdQuorum: true, trustedQuorumSigners: [signers[0]!.did, signers[1]!.did, signers[4]!.did] };
  const decision = evaluateAcceptancePolicy(verdict, restrictedPolicy, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.match(decision.violations[0]?.detail ?? "", /2 of 3 required signers are on the relying party's list/);
  const matchingPolicy = { ...restrictedPolicy, trustedQuorumSigners: signers.slice(0, 3).map((signer) => signer.did) };
  assert.equal(evaluateAcceptancePolicy(verdict, matchingPolicy, { now: NOW }).decision, "accept");
});

test("the relying party's quorum minimum applies to counted shares and the declared k", async () => {
  const { passport, signers } = await fixture();
  const allowed = signers.map((signer) => signer.did);
  const verify = async (k: number, n: number, count: number) => {
    passport.passport_meta.threshold = { k, n, signers: allowed.slice(0, n) };
    passport.passport_signature = { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, count)) };
    return await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  };
  const policy = { trustedQuorumSigners: allowed, minQuorumSigners: 3 };
  // A quorum weaker than the paper's 3-of-5 is now refused by the protocol before any relying party's policy is
  // consulted, which is the stronger place to catch it. The policy still has its own floor, checked below.
  const two = await verify(2, 2, 2);
  assert.equal(two.quorum?.met, false);
  assert.match(two.quorum?.problems.join(" ") ?? "", /KRS-006 §4\.1 fixes passport_signature as a 3-of-5 threshold/);
  assert.equal(evaluateAcceptancePolicy(two, policy, { now: NOW }).decision, "reject");
  const lowDeclared = await verify(2, 5, 3);
  assert.equal(lowDeclared.quorum?.met, false);
  assert.match(lowDeclared.quorum?.problems.join(" ") ?? "", /2 signers is weaker than the paper's 3/);
  assert.equal(evaluateAcceptancePolicy(lowDeclared, policy, { now: NOW }).decision, "reject");
  const three = await verify(3, 5, 3);
  assert.equal(evaluateAcceptancePolicy(three, policy, { now: NOW }).decision, "accept");
  assert.equal(evaluateAcceptancePolicy(three, { minQuorumSigners: 4 }, { now: NOW }).decision, "reject");
  const untrusted = evaluateAcceptancePolicy(three, { ...policy, trustedQuorumSigners: allowed.slice(1) }, { now: NOW });
  assert.equal(untrusted.decision, "reject");
  assert.match(untrusted.violations.find((row) => row.rule === "minQuorumSigners")?.detail ?? "", /2 counted signers/);
  assert.equal(parseAcceptancePolicy({ minQuorumSigners: 3 }).minQuorumSigners, 3);
  for (const value of [0, -1, 1.5, "3", Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => parseAcceptancePolicy({ minQuorumSigners: value }), /positive safe integer/);
  }
});

test("JSON quorum policy accepts only booleans and counts the enabled rule", async () => {
  const { passport, signers } = await fixture();
  passport.passport_signature = { statement: thresholdStatement(passport), shares: await sharesFor(passport, signers.slice(0, 3)) };
  const verdict = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const strict = parseAcceptancePolicy({ requireThresholdQuorum: true });
  assert.equal(evaluateAcceptancePolicy(verdict, strict, { now: NOW }).decision, "accept");
  assert.equal(evaluateAcceptancePolicy(verdict, { requireThresholdQuorum: true }, { now: NOW }).rules_checked, 3);
  const disabled = parseAcceptancePolicy({ requireThresholdQuorum: false });
  assert.equal(disabled.requireThresholdQuorum, false);
  assert.equal(evaluateAcceptancePolicy(verdict, disabled, { now: NOW }).rules_checked, 2);
  assert.throws(() => parseAcceptancePolicy({ requireThresholdQuorum: "true" }), /requireThresholdQuorum must be true or false/);
});

test("an authenticated share for a different statement fails even after its signer was counted", async () => {
  const { passport, signers } = await fixture();
  const correct = await sharesFor(passport, signers.slice(0, 3));
  const other: PassportEnvelope = { ...passport, passport_meta: { ...passport.passport_meta, valid_until: "2027-01-01T00:00:00.000Z" } };
  const different = await sharesFor(other, signers.slice(0, 1));
  for (const shares of [[...correct, ...different], [...different, ...correct]]) {
    passport.passport_signature = { statement: thresholdStatement(passport), shares };
    const result = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
    assert.equal(result.checks.find((entry) => entry.id === "threshold-quorum")?.status, "fail");
    assert.match(result.quorum?.problems.join(" ") ?? "", /signed a different statement/);
    assert.equal(result.valid, false);
  }
});

/**
 * Which clock judges a signer's key. A share carries no timestamp of its own, so the verifier can only
 * use the key the signer's card publishes as current when it reads it: a share signed by a key the
 * signer has since rotated away from is refused, however well the signature verifies. That is a real
 * difference from a layer signature, which is judged at the credential's `iat`, and it belongs in the
 * specification rather than in the reader's head.
 */
test("a quorum share signed by a key the signer has rotated away from is refused", async () => {
  const { passport, signers } = await fixture();
  const shares = await sharesFor(passport, signers.slice(0, 3));
  const withShares = { ...passport, passport_signature: { statement: thresholdStatement(passport), shares } };
  const met = await verifyBound(withShares, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  assert.equal(met.checks.find((check) => check.id === "threshold-quorum")?.status, "pass");

  // The first signer rotates its verification key, so its card publishes a new current key and keeps
  // the old one in the archive as retired. The share was signed by the old key: it still verifies as
  // a signature, and it no longer counts, because the verifier reads the key the card publishes now.
  const signer = signers[0] as AgentIdentity;
  const rotation = rotateKey({
    c1: sampleC1(signer, SAMPLE_SCRIBE, NOW),
    role: "verification",
    assertionKey: signer.keys.assertion,
    now: NOW,
  });
  const rotatedCard = await assemble({
    subjectDid: signer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: rotation.c1,
      issuerDid: signer.did,
      issuerRole: "agent",
      issuerKey: rotation.newKey,
    }],
  });
  const rotated = { ...(passport.issuers ?? {}) };
  rotated[signer.did] = rotatedCard.credentials.C1_core_identity as string;
  const refused = await verifyBound(
    { ...withShares, issuers: rotated },
    { ...OPTIONS, trustedCards: rotated, trustedCardSource: "own-list" },
  );
  const quorum = refused.checks.find((check) => check.id === "threshold-quorum");
  assert.notEqual(quorum?.status, "pass", quorum?.detail);
});

// ---------------------------------------------------------------------------
// The FROST scheme (SPEC §20, ADR 0007): one signature, no names, and the word that says so
// ---------------------------------------------------------------------------

/** A FROST envelope over a passport, from the first `count` participants of a dealt group. */
function frostEnvelope(
  passport: PassportEnvelope,
  group: ReturnType<typeof dealQuorumGroup>,
  count: number,
): PassportEnvelope["passport_signature"] {
  const statement = thresholdStatement(passport);
  const signers = group.participants.slice(0, count);
  const rounds = signers.map((participant) => commitQuorumShare(group, participant));
  const commitments = rounds.map((round) => round.commitment);
  const shares: Record<string, string> = {};
  for (const [index, participant] of signers.entries()) {
    shares[participant] = signQuorumShare({ group, participant, nonces: rounds[index].nonces, commitments, statement });
  }
  return {
    scheme: QUORUM_SCHEME_FROST,
    statement,
    group_key: publicKeyToMultibase(group.groupPublicKey, "verification"),
    signature: aggregateQuorumSignature({ group, commitments, shares, statement }),
  };
}

/**
 * A passport carrying a FROST envelope, with the declared threshold under the test's control.
 *
 * A FROST passport need not declare a threshold at all: the group's k and n are configuration, since
 * `passport_meta` is bearer-controlled and outside `passport_hash`. `declared` is here so a test can
 * show what happens when a passport declares one anyway.
 */
function frostSigned(
  passport: PassportEnvelope,
  group: ReturnType<typeof dealQuorumGroup>,
  count: number,
  declared?: { k: number; n: number },
): PassportEnvelope {
  return {
    ...passport,
    passport_meta: {
      ...passport.passport_meta,
      threshold: declared === undefined ? undefined : { ...declared, signers: [] },
    },
    passport_signature: frostEnvelope(passport, group, count),
  };
}

const GROUP_ROSTER = ["monitor-a", "monitor-b", "monitor-c"];

test("a FROST envelope verifies, and the verdict says frost rather than a count", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const signed = frostSigned(passport, group, 3);
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    ...OPTIONS,
    trustedCards: passport.issuers,
    trustedCardSource: "own-list",
    quorumGroups: { [groupKey]: { k: 3, n: 3 } },
  });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "pass", check?.detail);
  assert.match(check?.detail ?? "", /frost/);
  assert.doesNotMatch(check?.detail ?? "", /required signature/);
  assert.equal(result.quorum?.quorum_scheme, "frost");
  assert.deepEqual(result.quorum?.counted, [], "a FROST envelope names nobody");
  // The threshold is the configured one, not the passport's: the fixture's passport declares 3-of-5
  // in `passport_meta`, and a FROST verdict must ignore it.
  assert.equal(result.quorum?.k, 3);
  assert.equal(result.quorum?.n, 3);
  assert.match(formatVerifyReport(result), /QUORUM\s+frost/);
});

test("a FROST envelope's declared signer list decides nothing, and nonsense in it changes nothing", async () => {
  const { passport, identity } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const options = { ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" as const,
    quorumGroups: { [groupKey]: { k: 3, n: 3 } } };

  const good = frostSigned(passport, group, 3);
  const valid = await verifyBound(good, options);
  assert.equal(valid.quorum?.met, true);

  // Names that are not DIDs, one of them twice, and the subject among them: on the threshold scheme
  // this member is informational, so a FROST envelope carries it and the verdict does not move. If a
  // later change starts reading these names - for shape, for a count, for the report - this fails.
  const nonsense = {
    ...good,
    passport_meta: { ...good.passport_meta, threshold: { k: 3, n: 3, signers: ["not-a-did", "not-a-did", identity.did] } },
  };
  const ignored = await verifyBound(nonsense, options);
  assert.equal(ignored.quorum?.met, true, ignored.quorum?.problems.join("; "));
  assert.equal(ignored.quorum?.quorum_scheme, "frost");
  assert.deepEqual(ignored.quorum?.counted, [], "a FROST envelope names nobody, whatever the passport says");
  assert.deepEqual(ignored.quorum?.rejected, []);
  assert.equal(ignored.quorum?.k, 3, "the threshold is the configured one");
  assert.equal(ignored.quorum?.n, 3);
  assert.equal(formatVerifyReport(ignored), formatVerifyReport(valid), "the same verdict, word for word");

  // k and n in that member are still compared with the configured group key: a declaration that
  // disagrees is a failure, which is where a FROST threshold is actually decided (finding 6).
  const disagrees = {
    ...good,
    passport_meta: { ...good.passport_meta, threshold: { k: 5, n: 5, signers: ["not-a-did"] } },
  };
  const refused = await verifyBound(disagrees, options);
  assert.equal(refused.quorum?.met, false);
  assert.match(refused.quorum?.problems.join(" ") ?? "", /declares a 5-of-5 quorum/);
});

test("flipping the scheme byte downgrades nothing: an unknown scheme is a failure", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const options = { ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" as const,
    quorumGroups: { [groupKey]: { k: 3, n: 3 } } };
  const good = frostSigned(passport, group, 3);
  assert.equal((await verifyBound(good, options)).quorum?.met, true);

  // `scheme` is a member of the envelope that no signature covers, so flipping it must not change
  // what a reader is told: it cannot turn a threshold signature into "no shares, quorum not met".
  for (const scheme of ["frost-ed25519-v2", undefined, 42]) {
    const flipped = {
      ...good,
      passport_signature: { ...(good.passport_signature as unknown as Record<string, unknown>), scheme },
    } as PassportEnvelope;
    const result = await verifyBound(flipped, options);
    const check = result.checks.find((entry) => entry.id === "threshold-quorum");
    assert.equal(check?.status, "fail", `scheme ${JSON.stringify(scheme)} must fail, not be counted as zero shares`);
    assert.match(result.quorum?.problems.join(" ") ?? "", /which this build does not know/);
    assert.doesNotMatch(result.quorum?.problems.join(" ") ?? "", /0 of \d+ required/);
  }
});

test("a FROST envelope is refused when the verifier does not accept the group key", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const signed = frostSigned(passport, group, 3);
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list" });
  const check = result.checks.find((entry) => entry.id === "threshold-quorum");
  assert.equal(check?.status, "skipped", "an unaccepted group key is not a failure of the passport, it is an assurance nobody offered");
  assert.match(check?.detail ?? "", /not a group key this verifier accepts/);
  assert.equal(result.quorum?.met, false);
});

test("a FROST envelope under a retired group key is refused", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const signed = frostSigned(passport, group, 3);
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    ...OPTIONS,
    trustedCards: passport.issuers,
    trustedCardSource: "own-list",
    quorumGroups: { [groupKey]: { k: 3, n: 3, retired_at: "2026-12-01T00:00:00.000Z" } },
  });
  assert.equal(result.quorum?.met, false);
  assert.match(result.quorum?.problems.join(" ") ?? "", /retired at 2026-12-01/);
});

test("a FROST envelope over another statement is refused", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const envelope = frostEnvelope(passport, group, 3) as FrostQuorumSignature;
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const result = await verifyBound(
    { ...frostSigned(passport, group, 3), passport_signature: { ...envelope, statement: Buffer.from("another passport", "utf8").toString("base64url") } },
    { ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list", quorumGroups: { [groupKey]: { k: 3, n: 3 } } },
  );
  assert.equal(result.quorum?.met, false);
  assert.match(result.quorum?.problems.join(" ") ?? "", /different statement/);
});

test("a signature that does not verify under the accepted group key is refused", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const envelope = frostEnvelope(passport, group, 3) as FrostQuorumSignature;
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const other = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const result = await verifyBound(
    { ...frostSigned(passport, group, 3), passport_signature: { ...envelope, signature: Buffer.alloc(64, 1).toString("base64url") } },
    { ...OPTIONS, trustedCards: passport.issuers, trustedCardSource: "own-list", quorumGroups: { [groupKey]: { k: 3, n: 3 } } },
  );
  assert.equal(result.quorum?.met, false);
  assert.match(result.quorum?.problems.join(" ") ?? "", /does not verify under the group key/);
  assert.equal(publicKeyToMultibase(other.groupPublicKey, "verification") === groupKey, false);
});

test("a passport that declares a different threshold than the accepted key fails", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  // A signature under a group key this verifier knows is 3-of-3, with the passport claiming 5-of-5. The claim
  // is bearer-controlled, so the disagreement is a failure and not a note.
  const signed = frostSigned(passport, group, 3, { k: 5, n: 5 });
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    ...OPTIONS,
    trustedCards: passport.issuers,
    trustedCardSource: "own-list",
    quorumGroups: { [groupKey]: { k: 3, n: 3 } },
  });
  assert.equal(result.quorum?.met, false);
  assert.match(result.quorum?.problems.join(" ") ?? "", /declares a 5-of-5 quorum/);
  assert.equal(result.checks.find((entry) => entry.id === "threshold-quorum")?.status, "fail");
});

test("a group key configured without a threshold is refused rather than counted as a quorum of zero", async () => {
  const { passport } = await fixture();
  const group = dealQuorumGroup({ k: 3, n: 3, participants: GROUP_ROSTER });
  const groupKey = publicKeyToMultibase(group.groupPublicKey, "verification");
  const signed = frostSigned(passport, group, 3);
  const result = await verifyBound(signed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    ...OPTIONS,
    trustedCards: passport.issuers,
    trustedCardSource: "own-list",
    // Cast: a caller can reach this shape from JSON config, and the verifier must refuse it rather
    // than treat a missing threshold as k=0.
    quorumGroups: { [groupKey]: {} as unknown as { k: number; n: number } },
  });
  assert.equal(result.quorum?.met, false);
  assert.match(result.quorum?.problems.join(" ") ?? "", /is not a quorum/);
});
