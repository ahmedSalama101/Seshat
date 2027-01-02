// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The requirements the map listed as guarded only by a file that imports the code
 * (R-002, R-004, R-006, R-013, R-014, R-017, R-018), and R-026, which was held the same way by the zk
 * tests: it is the one requirement whose clause is about what verification does *not* do over a network.
 *
 * `scripts/requirements-map.mjs` puts a test file on a requirement's row when the file names the requirement
 * or imports the module its section points at, and the second is the weaker evidence: one import of
 * `src/schema.ts` reaches the checks for all seven layers, so a file lands on the row of every requirement
 * whose section names that module whether or not a line in it touches the clause. These seven were held that
 * way, and R-001 in the same state turned out to hide a thrown TypeError (#501).
 *
 * Each test below names its requirement and asserts the clause the specification states: the honest object
 * first, then one thing changed, and both the refusal and the honest pass. The refusal has to name the field,
 * because a check that fails without saying what it failed on is a check a reader cannot act on.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { registryAttesting } from "./fixtures/role-attestation.js";
import {
  assemblePassport,
  cardsFromPassports,
  generateAgentIdentity,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  SAMPLE_SCRIBE,
  trustLevelFor,
  validateLayerPayload,
  verifyPassport,
} from "../src/index.js";

const NOW = new Date("2026-12-30T12:00:00.000Z");

/** The first issue whose path ends with the field, so a refusal is checked by the field it names. */
function issueOn(result: { issues: { path: string; message: string }[] }, field: string) {
  return result.issues.find((issue) => issue.path === field || issue.path.endsWith(`.${field}`));
}

test("R-002: a layer signed by a role the layer does not admit is not counted as that layer", async () => {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const registry = generateAgentIdentity();

  // The role a layer admits is what makes a credential role-attested; any other role is peer-attested, which
  // is the level a credential from the right party with the wrong claim earns.
  // A role string is the signer's claim about itself: `self-claimed-role`, and a verifier lifts it to
  // `role-attested` only on the registry's attestation (SPEC §18.3). This assertion read
  // "role-attested" until that rule, which was the defect the rule fixes.
  assert.equal(
    trustLevelFor({ layer: "C2_technical_qualifications", issuerDid: guild.did, subjectDid: agent.did, issuerRole: "guild" }),
    "self-claimed-role",
  );
  assert.equal(
    trustLevelFor({ layer: "C2_technical_qualifications", issuerDid: guild.did, subjectDid: agent.did, issuerRole: "registry" }),
    "peer-attested",
    "a role C2 does not admit was counted as the role C2 asks for",
  );

  // And it is not counted toward strength either. Strength needs the issuers' cards from a source the
  // verifier names, so each issuer is given a passport of its own to make one, and then the same three
  // parties are assembled twice: once with the roles their layers ask for, once with C2's role moved off
  // the table. "role-attested" is the level the mandated roles earn; what R-002 is about is which level the
  // passport lands on when a role is not one the layer admits, so both sides are asserted exactly.
  const cardOf = async (identity: ReturnType<typeof generateAgentIdentity>) => {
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
    return cardsFromPassports(passport);
  };
  const trustedCards = { ...(await cardOf(guild)), ...(await cardOf(guard)), ...(await cardOf(registry)) };
  // The roles the three layers ask for, attested by one registry: a card names a key, and the registry
  // is the party that says which role that key holds (SPEC §18.3).
  const { roleAttestations } = await registryAttesting(
    [
      { did: guild.did, role: "guild" },
      { did: guard.did, role: "guard" },
      { did: registry.did, role: "registry" },
    ],
    { now: NOW },
  );
  const options = { trustedCards, trustedCardSource: "own-list" as const, roleAttestations };

  const layers = (c2Role: "guild" | "registry") => [
    { layer: "C1_core_identity" as const, payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent" as const, issuerKey: agent.keys.verification },
    { layer: "C2_technical_qualifications" as const, payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did), issuerDid: guild.did, issuerRole: c2Role, issuerKey: guild.keys.verification },
    { layer: "C3_security_record" as const, payload: sampleC3(NOW), issuerDid: guard.did, issuerRole: "guard" as const, issuerKey: guard.keys.verification },
    { layer: "C4_economic_reputation" as const, payload: sampleC4(), issuerDid: registry.did, issuerRole: "registry" as const, issuerKey: registry.keys.verification },
  ];
  const honest = await verifyPassport(await assemblePassport({ subjectDid: agent.did, now: NOW, layers: layers("guild") }), options);
  assert.equal(honest.strength, "role-attested", JSON.stringify(honest.strengthReasons));
  const moved = await verifyPassport(await assemblePassport({ subjectDid: agent.did, now: NOW, layers: layers("registry") }), options);
  assert.equal(moved.strength, "weak", `a C2 whose issuer claims a role the layer does not admit still counted as that layer: ${JSON.stringify(moved.strengthReasons)}`);
  assert.match(
    moved.strengthReasons.join(" "),
    /C2_technical_qualifications is peer-attested/,
    "the verdict did not say that C2 fell from the role its layer asks for to peer-attested",
  );
});

test("R-004: three slots holding one key are refused, because the roles are only separate if the keys are", () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  assert.equal(validateLayerPayload("C1_core_identity", c1).ok, true, "the honest C1 was refused");

  // The agreement slot carries the verification key's material, with its own key type so the refusal is about
  // the material and not about the type check that runs first.
  const same = JSON.parse(JSON.stringify(c1)) as Record<string, Record<string, Record<string, string>>>;
  const keys = same.cryptographic_keys as Record<string, Record<string, string>>;
  keys.key_agreement_key = {
    ...keys.key_agreement_key,
    public_key_multibase: keys.verification_key.public_key_multibase as string,
  };
  const result = validateLayerPayload("C1_core_identity", same);
  assert.equal(result.ok, false, "the same key material in two slots was accepted");
  assert.ok(
    issueOn(result, "cryptographic_keys"),
    `the refusal did not name the key block: ${JSON.stringify(result.issues)}`,
  );
  assert.match(
    result.issues.map((issue) => issue.message).join(" "),
    /three different keys/,
    "the refusal did not say that the keys must be three different keys",
  );
});

test("R-006: a passport with no creator_did is refused rather than read as 'no creator'", () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  assert.equal(validateLayerPayload("C1_core_identity", c1).ok, true, "the honest C1 was refused");

  const { creator_did: _dropped, ...withoutCreator } = c1 as unknown as Record<string, unknown>;
  const result = validateLayerPayload("C1_core_identity", withoutCreator);
  assert.equal(result.ok, false, "a C1 with no creator_did was accepted");
  assert.ok(
    issueOn(result, "creator_did"),
    `the refusal did not name creator_did: ${JSON.stringify(result.issues)}`,
  );
});

test("R-013: a C2 credential's figures are numbers, and a score outside [0, 1] is refused", () => {
  const guild = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, guild.did);
  assert.equal(validateLayerPayload("C2_technical_qualifications", c2).ok, true, "the honest C2 was refused");

  const asString = JSON.parse(JSON.stringify(c2)) as { credentials: Record<string, unknown>[] };
  asString.credentials[0]!.proficiency_score = "0.88";
  const stringScore = validateLayerPayload("C2_technical_qualifications", asString);
  assert.equal(stringScore.ok, false, "a proficiency score that is a string was accepted");
  assert.ok(
    issueOn(stringScore, "proficiency_score"),
    `the refusal did not name proficiency_score: ${JSON.stringify(stringScore.issues)}`,
  );

  const tooHigh = JSON.parse(JSON.stringify(c2)) as { credentials: Record<string, unknown>[] };
  tooHigh.credentials[0]!.proficiency_score = 1.4;
  assert.equal(
    validateLayerPayload("C2_technical_qualifications", tooHigh).ok,
    false,
    "a proficiency score above 1 was accepted",
  );
});

test("R-014: a C2 declares what it is not for, and a limitation that is not a list is refused", () => {
  const guild = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, guild.did);
  assert.equal(validateLayerPayload("C2_technical_qualifications", c2).ok, true, "the honest C2 was refused");

  const notAList = JSON.parse(JSON.stringify(c2)) as { declared_limitations: Record<string, unknown> };
  notAList.declared_limitations.not_suitable_for = "court filings";
  const result = validateLayerPayload("C2_technical_qualifications", notAList);
  assert.equal(result.ok, false, "a not_suitable_for that is one string was read as a list");
  assert.ok(
    issueOn(result, "not_suitable_for"),
    `the refusal did not name not_suitable_for: ${JSON.stringify(result.issues)}`,
  );

  // A capability the schema states as a number is not a string, so the declared capabilities are checked too.
  const badCapability = JSON.parse(JSON.stringify(c2)) as { declared_capabilities: Record<string, unknown> };
  badCapability.declared_capabilities.max_context_tokens = "200000";
  assert.equal(
    validateLayerPayload("C2_technical_qualifications", badCapability).ok,
    false,
    "a max_context_tokens that is a string was accepted",
  );
});

test("R-017: a ported reputation names the method it was calibrated under", () => {
  const c4 = sampleC4();
  assert.equal(validateLayerPayload("C4_economic_reputation", c4).ok, true, "the honest C4 was refused");

  const ported = JSON.parse(JSON.stringify(c4)) as { ported_reputation: Record<string, unknown>[] };
  ported.ported_reputation = [
    {
      source_platform: "another-registry",
      original_score: 0.7,
      calibrated_score: 0.6,
      porting_date: "2026-06-01T00:00:00.000Z",
      porting_vc: null,
    },
  ];
  const result = validateLayerPayload("C4_economic_reputation", ported);
  assert.equal(result.ok, false, "a ported reputation with no calibration method was accepted");
  assert.ok(
    issueOn(result, "calibration_method"),
    `the refusal did not name calibration_method: ${JSON.stringify(result.issues)}`,
  );

  ported.ported_reputation[0]!.calibration_method = "isotonic-v1";
  assert.equal(
    validateLayerPayload("C4_economic_reputation", ported).ok,
    true,
    "a ported reputation that names its method was refused",
  );
});

test("R-018: a guild membership carries the role the guild has a word for", () => {
  const c5 = sampleC5(SAMPLE_SCRIBE, NOW);
  assert.equal(validateLayerPayload("C5_affiliations", c5).ok, true, "the honest C5 was refused");

  const made = JSON.parse(JSON.stringify(c5)) as { guild_memberships: Record<string, unknown>[] };
  made.guild_memberships = [
    {
      guild_did: "did:seshat:guild",
      guild_name: "the scribes",
      membership_since: "2025-01-01T00:00:00.000Z",
      role: "owner",
      membership_vc: null,
    },
  ];
  const result = validateLayerPayload("C5_affiliations", made);
  assert.equal(result.ok, false, "a membership role the vocabulary does not have was accepted");
  assert.ok(
    issueOn(result, "role"),
    `the refusal did not name role: ${JSON.stringify(result.issues)}`,
  );
});

test("R-026: verification needs no call to the issuer, so a verifier with no network still decides", async () => {
  const identity = generateAgentIdentity();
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

  // The credentials carry their own signatures, so nothing has to be asked of the issuer. The stub stands in
  // for the network: a call is a failure of the clause, not a slow path, and the counter says which.
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls += 1;
    throw new Error("verification reached the network");
  }) as typeof globalThis.fetch;
  try {
    const verdict = await verifyPassport(passport);
    assert.equal(calls, 0, "offline verification made a network call");
    assert.ok(
      verdict.checks.some((check) => check.id === "layer-credentials" && check.status === "pass"),
      `the layer credential did not verify from the file alone: ${JSON.stringify(verdict.checks.filter((check) => check.status !== "pass"))}`,
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});
