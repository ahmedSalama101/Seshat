// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Cross-layer consistency (KRS-006 R-023).
 *
 * Each layer is verified on its own. These tests hold the one check that compares the layers to
 * each other: a field a layer uses to name another party by DID must carry a DID. The passport is
 * otherwise honest in each case - assembled and signed by the library itself - so what the check
 * reports is the only thing wrong with it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  crossLayerProblems,
  generateAgentIdentity,
  issueLayerCredential,
  isDid,
  validateLayerPayload,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function passportWith(
  identity: AgentIdentity,
  c5: ReturnType<typeof sampleC5> = sampleC5(SAMPLE_SCRIBE, NOW),
  c2: ReturnType<typeof sampleC2> = sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
  c4?: ReturnType<typeof sampleC4>,
  c3?: ReturnType<typeof sampleC3>,
): Promise<PassportEnvelope> {
  return await assemblePassport({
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
        payload: c2,
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C5_affiliations",
        payload: c5,
        issuerDid: identity.did,
        issuerRole: "authorised-entity",
        issuerKey: identity.keys.verification,
      },
      ...(c4 === undefined ? [] : [{
        layer: "C4_economic_reputation" as const,
        payload: c4,
        issuerDid: identity.did,
        issuerRole: "registry" as const,
        issuerKey: identity.keys.verification,
      }]),
      ...(c3 === undefined ? [] : [{
        layer: "C3_security_record" as const,
        payload: c3,
        issuerDid: identity.did,
        issuerRole: "guard" as const,
        issuerKey: identity.keys.verification,
      }]),
    ],
  });
}

test("layers that name each other by DID are consistent, and the verdict says so", async () => {
  const identity = generateAgentIdentity();
  const passport = await passportWith(identity);
  assert.deepEqual(crossLayerProblems(passport), []);

  const result = await verifyPassport(passport, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  const check = result.checks.find((entry) => entry.id === "cross-layer");
  assert.ok(check, "the verdict carries a cross-layer check");
  assert.equal(check.status, "pass", check.detail);
});

test("a guild named by something that is not a DID is refused, by path", async () => {
  const identity = generateAgentIdentity();
  const c5 = sampleC5(SAMPLE_SCRIBE, NOW);
  c5.guild_memberships[0]!.guild_did = "guild-acme";
  const passport = await passportWith(identity, c5);

  const problems = crossLayerProblems(passport);
  assert.equal(problems.length, 1);
  assert.match(problems[0]!, /C5\.guild_memberships\[0\]\.guild_did/);
  assert.match(problems[0]!, /rather than a DID/);
});

test("the verdict fails cross-layer for it, and the passport is not valid", async () => {
  const identity = generateAgentIdentity();
  const c5 = sampleC5(SAMPLE_SCRIBE, NOW);
  c5.peer_endorsements[0]!.endorser_did = "someone I know";
  const passport = await passportWith(identity, c5);

  const result = await verifyPassport(passport, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  const check = result.checks.find((entry) => entry.id === "cross-layer");
  assert.ok(check, "the verdict carries a cross-layer check");
  assert.equal(check.status, "fail");
  assert.match(check.detail, /C5\.peer_endorsements\[0\]\.endorser_did/);
  assert.equal(result.valid, false, "a passport whose layers contradict each other is not valid");
});

test("C2's issuer is held to the same rule", async () => {
  const identity = generateAgentIdentity();
  // A bare DID that is not the DID that signed C2: the field is well formed, and the claim inside it
  // is about a party who did not sign this layer (R-023).
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  c2.credentials[0]!.issuer_did = generateAgentIdentity().did;
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), c2);

  const problems = crossLayerProblems(passport);
  assert.equal(problems.length, 1);
  assert.match(problems[0]!, /C2\.credentials\[0\]\.issuer_did/);
  assert.match(problems[0]!, /but C2 was issued by/);
});

test("a qualification dated before the identity was created is refused, by path", async () => {
  const identity = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  c2.credentials[0]!.assessment_date = "2025-01-01T00:00:00.000Z";
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), c2);

  const problems = crossLayerProblems(passport);
  assert.equal(problems.length, 1);
  assert.match(problems[0]!, /C2\.credentials\[0\]\.assessment_date/);
  assert.match(problems[0]!, /before this identity was created/);
});

test("a security certification dated before the identity was created is refused, by path", async () => {
  const identity = generateAgentIdentity();
  const c3 = sampleC3(NOW);
  c3.agentHarm_certification.last_assessed = "2025-06-01T00:00:00.000Z";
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
      {
        layer: "C3_security_record",
        payload: c3,
        issuerDid: identity.did,
        issuerRole: "guard",
        issuerKey: identity.keys.verification,
      },
    ],
  });

  const problems = crossLayerProblems(passport);
  assert.equal(problems.length, 1);
  assert.match(problems[0]!, /C3\.agentHarm_certification\.last_assessed/);
});

test("the samples' own dates satisfy the rule, which is why they moved", async () => {
  const identity = generateAgentIdentity();
  const passport = await passportWith(identity);
  const c1 = passport.credentials.C1_core_identity as string;
  const created = (JSON.parse(Buffer.from(c1.split(".")[1]!, "base64url").toString()).layer as {
    created_at: string;
  }).created_at;
  for (const problem of crossLayerProblems(passport)) {
    assert.ok(!/before this identity was created/.test(problem), `sample dates predate ${created}: ${problem}`);
  }
});

test("a passport that carries only C1 has nothing to contradict", async () => {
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
  assert.deepEqual(crossLayerProblems(passport), []);
});

test("a pre-dating field inside a selective layer fails by path, not silently", async () => {
  const identity = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  c2.credentials[0]!.assessment_date = "2025-01-01T00:00:00.000Z";
  // The claim is made disclosable and the passport carries every disclosure, so the value arrives in
  // a disclosure rather than in the issuer's JWT. Reading the JWT alone found nothing to compare and
  // this check passed over the layer without saying so.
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
      {
        layer: "C2_technical_qualifications",
        payload: c2,
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
        selective: ["credentials", "declared_capabilities"],
        required: ["declared_capabilities"],
      },
    ],
  });
  assert.ok((passport.credentials.C2_technical_qualifications as string).includes("~"), "the layer is selective");

  const problems = crossLayerProblems(passport);
  assert.equal(problems.length, 1, problems.join("; "));
  assert.match(problems[0]!, /C2\.credentials\[0\]\.assessment_date/);
  assert.match(problems[0]!, /before this identity was created/);

  // And the verdict carries it, rather than reporting a passport with contradicting layers as valid.
  const result = await verifyPassport(passport, {
    now: NOW,
    allowUncheckedStatusList: true,
    allowUncheckedRevocation: true,
  });
  const check = result.checks.find((entry) => entry.id === "cross-layer");
  assert.equal(check?.status, "fail", check?.detail);
});

test("a DID prefix without the method and identifier does not pass the cross-layer check", async () => {
  const identity = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW);
  c2.credentials[0]!.issuer_did = "did:only-a-method";
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), c2);
  assert.match(crossLayerProblems(passport).join("; "), /C2\.credentials\[0\]\.issuer_did.*rather than a DID/);
});

test("credential references accept bare foreign DIDs, not malformed DIDs or DID URLs", async () => {
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const seshat = `did:seshat:${"a".repeat(64)}`;
  for (const did of [seshat, "did:web:example.org:people:Ahmed", "did:key:z6M123", "did:example:a%3Ab::b-d_e.f"]) {
    assert.equal(isDid(did), true, did);
    assert.equal(validateLayerPayload("C1_core_identity", { ...c1, creator_did: did }).ok, true, did);
  }
  for (const did of ["did:seshat:short", `did:seshat:${"A".repeat(64)}`, `${seshat}:suffix`, `${seshat}/path`,
    `${seshat}?query=1`, `${seshat}#key`, `${seshat}\n`, "did:Web:example.org", "did:web:",
    "did:web:example.org:", "did:web:example.org/path", "did:web:example.org#key", "did:example:bad%2", "did:example:a b"]) {
    assert.equal(isDid(did), false, JSON.stringify(did));
    const validation = validateLayerPayload("C1_core_identity", { ...c1, creator_did: did });
    assert.ok(validation.issues.some((issue) => issue.path.endsWith(".creator_did")), JSON.stringify(validation.issues));
  }
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW);
  c2.credentials[0]!.issuer_did = "did:seshat:short";
  const c5 = sampleC5(SAMPLE_SCRIBE, NOW);
  c5.guild_memberships[0]!.guild_did = "did:web:example.org#key";
  const passport = await passportWith(identity, c5, c2);
  const verdict = await verifyPassport(passport, { now: NOW, allowUncheckedStatusList: true, allowUncheckedRevocation: true });
  assert.equal(verdict.valid, false);
  const detail = verdict.checks.find((check) => check.id === "cross-layer")?.detail ?? "";
  assert.match(detail, /C2\.credentials\[0\]\.issuer_did/);
  assert.match(detail, /C5\.guild_memberships\[0\]\.guild_did/);
});

test("a malformed nested layer member keeps its schema verdict without aborting cross-layer verification", async () => {
  const identity = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  c2.credentials.push(null as never);
  const passport = await passportWith(identity);
  passport.credentials.C2_technical_qualifications = await issueLayerCredential({
    layer: "C2_technical_qualifications", payload: c2, issuerDid: identity.did, subjectDid: identity.did,
    issuerRole: "guild", issuerKey: identity.keys.verification, now: NOW,
  });
  assert.doesNotThrow(() => crossLayerProblems(passport));
  const verdict = await verifyPassport(passport, { now: NOW });
  assert.equal(verdict.status, "invalid");
  const layer = verdict.layers.find((item) => item.layer === "C2_technical_qualifications");
  assert.equal(layer?.checks.find((check) => check.id === "schema")?.status, "fail");
  assert.ok(verdict.checks.find((check) => check.id === "cross-layer"));
});

test("a layer credential signed before the identity existed is refused, by name (R-023)", async () => {
  const identity = generateAgentIdentity();
  const passport = await passportWith(identity);
  assert.deepEqual(crossLayerProblems(passport), [], "the honest passport is consistent");

  // The same layer, re-signed five days before C1 says this identity was created. A credential about
  // an agent that did not exist yet is a contradiction between the layer and the identity, and the
  // payload's own dates say nothing about it: only the credential's `iat` does.
  // SAMPLE_SCRIBE dates this identity to 2026-03-10, so anything before that predates it.
  const earlier = new Date("2026-01-01T00:00:00.000Z");
  // The payload carries no dated entries, so the only contradiction left is the one this test is about.
  // Any assessment date here would be a second, separate refusal: dated before the identity it belongs
  // to, or dated after the instant its own credential was signed. Both are refusals now, and neither is
  // what this test is measuring.
  const payload = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  payload.credentials = [];
  const backdated = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload,
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "guild",
    issuerKey: identity.keys.verification,
    now: earlier,
  });
  const tampered: PassportEnvelope = {
    ...passport,
    credentials: { ...passport.credentials, C2_technical_qualifications: backdated },
  };

  const problems = crossLayerProblems(tampered);
  assert.equal(problems.length, 1, problems.join("; "));
  assert.match(problems[0] as string, /^C2_technical_qualifications was issued at /);
  assert.match(problems[0] as string, /before this identity was created/);
});

test("a layer that records an event after it was signed is refused (R-023)", async () => {
  // The reading: a fact and the credential that records it are the same claim about when something
  // happened, so a fact dated after the signature is a credential attesting to the future.
  const identity = generateAgentIdentity();
  const c2 = sampleC2(SAMPLE_SCRIBE, NOW, identity.did);
  c2.credentials[0]!.assessment_date = new Date(NOW.getTime() + 30 * 24 * 3600 * 1000).toISOString();
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), c2);
  const problems = crossLayerProblems(passport).join("; ");
  assert.match(problems, /C2\.credentials\[0\]\.assessment_date is .*, which is after C2_technical_qualifications was issued at /);
  assert.match(problems, /a credential cannot record an event that had not happened when it was signed/);
});

test("a success rate that disagrees with its own counts is refused (R-023)", async () => {
  const identity = generateAgentIdentity();
  const c4 = sampleC4();
  c4.lifetime_stats.tasks_completed = 412;
  c4.lifetime_stats.tasks_failed = 9;
  c4.lifetime_stats.success_rate = 0.5;
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), undefined, c4);
  const problems = crossLayerProblems(passport).join("; ");
  assert.match(problems, /C4\.lifetime_stats\.success_rate is 0\.5 and 412 completed of 421 is 0\.9786/);
});

test("a GRATIS score that disagrees with the latest entry of its own history is refused (R-023)", async () => {
  const identity = generateAgentIdentity();
  const c3 = sampleC3();
  c3.gratis_score_history = [{ period: "Q4-2026", score: 0.91, tier: "Trusted" }];
  c3.gratis_score_current = 0.6;
  const passport = await passportWith(identity, sampleC5(SAMPLE_SCRIBE, NOW), undefined, undefined, c3);
  const problems = crossLayerProblems(passport).join("; ");
  assert.match(problems, /C3\.gratis_score_current is 0\.6 and the last entry of its own history \(Q4-2026\) is 0\.91/);
});
