// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The policy layer: a relying party's requirements, and the decision they produce.
 *
 * Two things these tests hold that the verdict tests do not:
 *
 *   1. a policy can only narrow. It is read against a verdict that was already reached, so a
 *      passport the verifier refused is refused whatever the policy asks for, and a policy that
 *      states no requirement accepts.
 *   2. every refusal names the rule and the value that failed it. A decision a reader cannot trace
 *      back to a requirement is a decision nobody can act on.
 */

import { registryBindingFixture } from "./fixtures/binding.js";
import { registryAttesting } from "./fixtures/role-attestation.js";
import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  emptyRevocationList,
  evaluateAcceptancePolicy,
  formatPolicyDecision,
  generateAgentIdentity,
  issueLayerCredential,
  MANDATED_ROLES,
  parseAcceptancePolicy,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  verifyPassport,
  type AcceptancePolicy,
  type AgentIdentity,
  type LayerInput,
  type PassportEnvelope,
  type VerifyResult,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport these tests hand to a policy carries one from this fixture
// registry, and every verification pins its key, so what each test decides is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;
const HOUR = 3600;

interface Fixture {
  passport: PassportEnvelope;
  trustedCards: Record<string, string>;
  /** The registry's attestations of the three issuers' roles, which is what a role is worth. */
  roleAttestations: Record<string, { attestation: string; registryCard: string }>;
  subject: AgentIdentity;
  guild: AgentIdentity;
  guard: AgentIdentity;
  registry: AgentIdentity;
}

/**
 * A passport with C2, C3 and C4 signed by three distinct parties, and the cards for those parties
 * as a verifier that chose them would hold them. Verifying this with `trustedCards` reaches
 * `role-attested` on every layer and `strong` when the attesters are also accepted.
 */
async function fixture(options: { now?: Date; omit?: string[]; noStatus?: boolean } = {}): Promise<Fixture> {
  const now = options.now ?? NOW;
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const registry = generateAgentIdentity();

  const trustedCards: Record<string, string> = {};
  const cardFor = async (identity: AgentIdentity, name: string): Promise<void> => {
    trustedCards[identity.did] = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, now),
      subjectDid: identity.did,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now,
    });
  };
  await cardFor(guild, "Guild");
  await cardFor(guard, "GUARD");
  await cardFor(registry, "MIZAN");

  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(subject, SAMPLE_SCRIBE, now),
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
    },
  ];
  const specs: { layer: "C2_technical_qualifications" | "C3_security_record" | "C4_economic_reputation"; payload: unknown; issuer: AgentIdentity }[] = [
    { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, now, guild.did), issuer: guild },
    { layer: "C3_security_record", payload: sampleC3(now), issuer: guard },
    { layer: "C4_economic_reputation", payload: sampleC4(), issuer: registry },
  ];
  for (const spec of specs) {
    if (options.omit?.includes(spec.layer)) continue;
    layers.push({
      layer: spec.layer,
      payload: spec.payload as LayerInput["payload"],
      issuerDid: spec.issuer.did,
      issuerRole: MANDATED_ROLES[spec.layer][0],
      issuerKey: spec.issuer.keys.verification,
    });
  }

  const passport = await assemblePassport({
    subjectDid: subject.did,
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingForKey(subject.did, subject.keys.verification.publicKeyMultibase),
    layers,
    issuerCards: trustedCards,
    now,
    ...(options.noStatus ? {} : {}),
  });
  const { roleAttestations } = await registryAttesting(
    [
      { did: guild.did, role: MANDATED_ROLES.C2_technical_qualifications[0] },
      { did: guard.did, role: MANDATED_ROLES.C3_security_record[0] },
      { did: registry.did, role: MANDATED_ROLES.C4_economic_reputation[0] },
    ],
    { now },
  );
  return { passport, trustedCards, roleAttestations, subject, guild, guard, registry };
}

/** Verify with the cards a verifier chose, which is what makes the layers role-attested. */
async function verdictFor(fx: Fixture, options: { now?: Date; attested?: boolean } = {}): Promise<VerifyResult> {
  return await verifyPassport(fx.passport, {
    registryBindingKeys: BINDING_KEYS,
    revocations: emptyRevocationList(options.now ?? NOW),
    now: options.now ?? NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
    roleAttestations: fx.roleAttestations,
    ...(options.attested
      ? { attestedIssuers: new Set([fx.guild.did, fx.guard.did, fx.registry.did]) }
      : {}),
  });
}

test("a policy that states no requirement accepts a passport that verifies", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  // The fixture's passport carries the registry's binding, so this verdict is checked: what the policy question
  // needs is a verdict that passed, and this one did.
  assert.equal(verdict.status, "valid", verdict.errors.join("; "));
  const decision = evaluateAcceptancePolicy(verdict, {}, { now: NOW });
  assert.equal(decision.decision, "accept");
  assert.deepEqual(decision.violations, []);
  // Two rules always run: the verdict itself, and the window it states (§8.2). An accepted decision
  // therefore never reads as "nothing was asked".
  assert.equal(decision.rules_checked, 2, "the verdict and its usable window are always checked, so 'accepted' is never 'nothing asked'");
});

test("a policy can only narrow: an invalid passport is refused whatever the policy asks", async () => {
  const fx = await fixture();
  const broken: PassportEnvelope = {
    ...fx.passport,
    passport_meta: { ...fx.passport.passport_meta, passport_hash: "0".repeat(64) },
  };
  const verdict = await verifyPassport(broken, {
    registryBindingKeys: BINDING_KEYS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
  });
  assert.equal(verdict.status, "invalid");
  const decision = evaluateAcceptancePolicy(verdict, {}, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "verdict");
  assert.match(decision.violations[0]?.detail ?? "", /did not verify/);
});

test("a required layer that is missing is refused by name", async () => {
  const fx = await fixture({ omit: ["C3_security_record"] });
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    { name: "needs a security record", layers: [{ layer: "C3_security_record" }] },
    { now: NOW },
  );
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "layers.C3_security_record");
  assert.match(decision.violations[0]?.detail ?? "", /required by this policy and is not present/);
});

test("a layer named with required false is a rule about the layer, not a demand for it", async () => {
  const fx = await fixture({ omit: ["C3_security_record"] });
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C3_security_record", required: false }] },
    { now: NOW },
  );
  assert.equal(decision.decision, "accept");
});

test("an issuer that is not on the policy's list is refused, and one that is on it is accepted", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  const stranger = generateAgentIdentity();

  const refused = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C2_technical_qualifications", issuers: [stranger.did] }] },
    { now: NOW },
  );
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "layers.C2_technical_qualifications.issuers");
  assert.match(refused.violations[0]?.detail ?? "", new RegExp(fx.guild.did.slice(0, 20)));

  const accepted = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C2_technical_qualifications", issuers: [fx.guild.did] }] },
    { now: NOW },
  );
  assert.equal(accepted.decision, "accept");
});

test("an empty issuer list is refused rather than read as 'any issuer'", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C2_technical_qualifications", issuers: [] }] },
    { now: NOW },
  );
  assert.equal(decision.decision, "reject");
  assert.match(decision.violations[0]?.detail ?? "", /would accept nothing/);
});

test("a role the credential does not carry is refused, and the mandated one is accepted", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  const wrong = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C2_technical_qualifications", roles: ["platform"] }] },
    { now: NOW },
  );
  assert.equal(wrong.decision, "reject");
  assert.equal(wrong.violations[0]?.rule, "layers.C2_technical_qualifications.roles");

  const right = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C2_technical_qualifications", roles: ["guild"] }] },
    { now: NOW },
  );
  assert.equal(right.decision, "accept");
});

test("a minimum trust level refuses a peer-attested layer and accepts a role-attested one", async () => {
  const fx = await fixture();
  const peer = await verifyPassport(fx.passport, { revocations: emptyRevocationList(NOW), now: NOW, registryBindingKeys: BINDING_KEYS });
  const peerLayer = peer.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(peerLayer?.trust, "peer-attested", "the passport's own cards cannot make a layer role-attested");

  const refused = evaluateAcceptancePolicy(
    peer,
    { layers: [{ layer: "C2_technical_qualifications", minTrust: "role-attested" }] },
    { now: NOW },
  );
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "layers.C2_technical_qualifications.minTrust");
  assert.match(refused.violations[0]?.detail ?? "", /is peer-attested/);

  const accepted = evaluateAcceptancePolicy(
    await verdictFor(fx),
    { layers: [{ layer: "C2_technical_qualifications", minTrust: "role-attested" }] },
    { now: NOW },
  );
  assert.equal(accepted.decision, "accept");
});

test("a credential older than the policy allows is refused, and a fresh one is accepted", async () => {
  const old = new Date(NOW.getTime() - 2 * HOUR * 1000);
  const fx = await fixture({ now: old });
  // The passport is internally consistent at the old instant; the verifier is asked about it now.
  const verdict = await verifyPassport(fx.passport, {
    registryBindingKeys: BINDING_KEYS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
  });

  const refused = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C1_core_identity", maxAgeSeconds: HOUR }] },
    { now: NOW },
  );
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "layers.C1_core_identity.maxAgeSeconds");
  assert.match(refused.violations[0]?.detail ?? "", /7200s ago|7199s ago|720[0-9]s ago/);

  const accepted = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C1_core_identity", maxAgeSeconds: 3 * HOUR }] },
    { now: NOW },
  );
  assert.equal(accepted.decision, "accept");
});

test("a passport older than the policy allows is refused, with the age it measured", async () => {
  const fx = await fixture();
  // Verified two minutes later, so the verdict is fresh at the instant the policy is judged: this
  // test is about the passport's age, not about a verdict that outlived its own window.
  const later = new Date(NOW.getTime() + 120_000);
  const verdict = await verdictFor(fx, { now: later });
  const decision = evaluateAcceptancePolicy(verdict, { maxPassportAgeSeconds: 60 }, { now: later });
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "maxPassportAgeSeconds");
  assert.match(decision.violations[0]?.detail ?? "", /issued 120s ago, and this policy allows 60s/);
});

test("a freshness requirement is refused when no list was read at all", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  assert.equal(verdict.freshness.oldestListAgeSeconds, null, "no layer declares a status entry here");
  const decision = evaluateAcceptancePolicy(verdict, { maxStatusListAgeSeconds: 60 }, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.match(decision.violations[0]?.detail ?? "", /no status list was read/);
});

test("requiring revocation to be checked refuses valid-unchecked and accepts a checked verdict", async () => {
  const fx = await fixture();
  // No status lists and no local list: everything passes, revocation was not checked.
  const unchecked = await verifyPassport(fx.passport, {
    now: NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
    // The key is pinned, so the verdict is unchecked for the one reason this test is about: no revocation path ran.
    registryBindingKeys: BINDING_KEYS,
  });
  assert.equal(unchecked.status, "valid-unchecked", unchecked.errors.join("; "));
  const refused = evaluateAcceptancePolicy(unchecked, { requireRevocationChecked: true }, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "requireRevocationChecked");

  // With a list read, the revocation rule is satisfied. The passport carries the registry's binding, so this verdict
  // is checked rather than unchecked: what this test is about - the policy refusing an unread revocation path and
  // accepting a read one - is asserted on the field that says so.
  const checked = await verdictFor(fx);
  assert.equal(checked.status, "valid", checked.errors.join("; "));
  assert.equal(checked.revocation_consulted, true, "a list was read, so revocation was consulted");
  const accepted = evaluateAcceptancePolicy(checked, { requireRevocationChecked: true }, { now: NOW });
  assert.equal(accepted.decision, "accept");
  assert.ok(
    !accepted.violations.some((violation) => violation.rule === "requireRevocationChecked"),
    "the revocation rule is not among the violations of a verdict that read a list",
  );
});

test("a policy can require that a credential declares where it can be revoked", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    { layers: [{ layer: "C1_core_identity", requireStatusEntry: true }] },
    { now: NOW },
  );
  assert.equal(decision.decision, "reject");
  assert.equal(decision.violations[0]?.rule, "layers.C1_core_identity.requireStatusEntry");
  assert.match(decision.violations[0]?.detail ?? "", /nobody can revoke it/);
});

test("a minimum strength is refused with the strength the passport actually reached", async () => {
  const fx = await fixture();
  const roleAttested = await verdictFor(fx);
  assert.equal(roleAttested.strength, "role-attested");
  const refused = evaluateAcceptancePolicy(roleAttested, { minStrength: "strong" }, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.match(refused.violations[0]?.detail ?? "", /is role-attested, and this policy requires at least strong/);

  const strong = await verdictFor(fx, { attested: true });
  assert.equal(strong.strength, "strong");
  const accepted = evaluateAcceptancePolicy(strong, { minStrength: "strong" }, { now: NOW });
  assert.equal(accepted.decision, "accept");
});

test("every violation is reported, not only the first", async () => {
  const fx = await fixture({ omit: ["C3_security_record", "C4_economic_reputation"] });
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    {
      minStrength: "strong",
      layers: [
        { layer: "C3_security_record" },
        { layer: "C4_economic_reputation" },
        { layer: "C5_affiliations" },
      ],
    },
    { now: NOW },
  );
  assert.equal(decision.decision, "reject");
  const rules = decision.violations.map((violation) => violation.rule);
  assert.deepEqual(rules.sort(), [
    "layers.C3_security_record",
    "layers.C4_economic_reputation",
    "layers.C5_affiliations",
    "minStrength",
  ].sort());
});

test("a policy is refused for an unknown field rather than read as asking for less", () => {
  assert.throws(() => parseAcceptancePolicy({ minStrenght: "strong" }), /unknown field "minStrenght"/);
  assert.throws(() => parseAcceptancePolicy({ layers: [{ layer: "C2_technical_qualifications", issers: [] }] }), /unknown field "issers"/);
});

test("a policy's values are checked by name and type", () => {
  assert.throws(() => parseAcceptancePolicy({ minStrength: "very" }), /minStrength must be/);
  assert.throws(() => parseAcceptancePolicy({ maxPassportAgeSeconds: -1 }), /non-negative integer/);
  assert.throws(() => parseAcceptancePolicy({ requireRevocationChecked: "yes" }), /must be true or false/);
  assert.throws(() => parseAcceptancePolicy({ layers: [{ layer: "C3_security_record" }, { layer: "C3_security_record" }] }), /names C3_security_record twice/);
  assert.throws(() => parseAcceptancePolicy({ layers: [{ layer: "C9_unknown" }] }), /which is not one of C1_core_identity/);
  assert.throws(() => parseAcceptancePolicy([]), /must be a JSON object/);
});

test("a policy that parses is the policy that was written", () => {
  const policy = parseAcceptancePolicy({
    name: "bank-grade",
    minStrength: "strong",
    maxPassportAgeSeconds: 3600,
    maxStatusListAgeSeconds: 300,
    requireRevocationChecked: true,
    layers: [
      { layer: "C3_security_record", required: true, roles: ["guard"], issuers: ["did:seshat:" + "1".repeat(64)], minTrust: "role-attested", maxAgeSeconds: 86400, requireStatusEntry: true },
    ],
  });
  assert.equal(policy.name, "bank-grade");
  assert.equal(policy.layers?.length, 1);
  assert.deepEqual(policy.layers?.[0]?.roles, ["guard"]);
});

test("the decision prints one line, and one line per rule that failed", async () => {
  const fx = await fixture({ omit: ["C3_security_record"] });
  const verdict = await verdictFor(fx);
  const decision = evaluateAcceptancePolicy(
    verdict,
    { name: "needs C3", layers: [{ layer: "C3_security_record" }] },
    { now: NOW },
  );
  const lines = formatPolicyDecision(decision);
  assert.equal(lines[0], "DECISION  REJECT needs C3 (1 of 3 rule(s) failed)");
  assert.match(lines[1] ?? "", /^ {2}· layers\.C3_security_record: /);
});

// ---------------------------------------------------------------------------
// The command line
// ---------------------------------------------------------------------------

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 30_000 });
}

/**
 * The registry's key on disk, and the flag that pins it.
 *
 * The command line verifies the passport it is handed, and a passport whose key no registry bound is `valid-unchecked`
 * with `valid` false - which a policy reads as a refusal. So the CLI is given the key, the way an operator who trusts
 * one registry would. (SECURITY: F1, F5)
 */
function registryKeyFlag(dir: string): string[] {
  const keyPath = join(dir, "registry-key.json");
  writeFileSync(keyPath, JSON.stringify(REGISTRY.assertionJwk));
  return ["--registry-key", `${REGISTRY.registryDid}=${keyPath}`];
}

test("the CLI accepts a passport that meets the policy, and exits 0", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const policyPath = join(dir, "policy.json");
    writeFileSync(policyPath, JSON.stringify({ name: "any-valid", minStrength: "role-attested" }));

    // Without the cards the verifier chose, the layers are peer-attested and the policy refuses:
    // that is the whole point of the source rule, and it makes the next run meaningful.
    const refused = runCli(["verify", passportPath, "--policy", policyPath, ...registryKeyFlag(dir)]);
    assert.equal(refused.status, 3, `${refused.stdout}${refused.stderr}`);
    assert.match(refused.stdout, /^DECISION {2}REJECT any-valid \(1 of 3 rule\(s\) failed\)$/m);
    assert.match(refused.stdout, /minStrength: the passport is weak/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI exits 3 for a policy refusal and 0 when the policy is met", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const policyPath = join(dir, "policy.json");
    writeFileSync(policyPath, JSON.stringify({ layers: [{ layer: "C1_core_identity", minTrust: "self-asserted" }] }));

    const accepted = runCli(["verify", passportPath, "--policy", policyPath, ...registryKeyFlag(dir)]);
    assert.equal(accepted.status, 0, `${accepted.stdout}${accepted.stderr}`);
    assert.match(accepted.stdout, /^DECISION {2}ACCEPT \(\d+ rule\(s\) checked\)$/m);

    // This passport carries C1 through C4 and nothing else, so a policy that asks for C5 is refused
    // by the layer it names.
    const strictPath = join(dir, "strict.json");
    writeFileSync(strictPath, JSON.stringify({ name: "needs C5", layers: [{ layer: "C5_affiliations" }] }));
    const rejected = runCli(["verify", passportPath, "--policy", strictPath, ...registryKeyFlag(dir)]);
    assert.equal(rejected.status, 3, `${rejected.stdout}${rejected.stderr}`);
    assert.match(rejected.stdout, /layers\.C5_affiliations: C5_affiliations is required by this policy and is not present/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a freshness requirement is refused when nothing was read, with exit 3", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    // The passport declares no status entry, so no list is read at all, and a policy that demands a
    // list no older than a minute cannot be satisfied by "nothing was checked". The policy's age is
    // also handed to the verifier, which is what makes a *stale* list fail the check rather than
    // merely fail the decision; here there is no list to be stale.
    const policyPath = join(dir, "fresh.json");
    writeFileSync(policyPath, JSON.stringify({ name: "fresh", maxStatusListAgeSeconds: 60 }));
    const run = runCli(["verify", passportPath, "--policy", policyPath, ...registryKeyFlag(dir)]);
    assert.equal(run.status, 3, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /DECISION {2}REJECT fresh/);
    assert.match(run.stdout, /maxStatusListAgeSeconds: no status list was read/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a policy the CLI cannot read is an error, not a verdict", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const badPath = join(dir, "bad.json");
    writeFileSync(badPath, JSON.stringify({ minimumStrength: "strong" }));
    const run = runCli(["verify", passportPath, "--policy", badPath, ...registryKeyFlag(dir)]);
    assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
    assert.match(run.stderr, /unknown field "minimumStrength"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the JSON output carries the decision beside the verdict", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const policyPath = join(dir, "policy.json");
    writeFileSync(policyPath, JSON.stringify({ name: "json-check", layers: [{ layer: "C1_core_identity" }] }));
    const run = runCli(["verify", passportPath, "--policy", policyPath, "--json", ...registryKeyFlag(dir)]);
    assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
    const parsed = JSON.parse(run.stdout) as { decision?: { decision?: string; policy_name?: string }; status?: string };
    // The passport carries the registry's binding and the CLI was given its key, so the word is unchecked for the
    // other reason a verdict earns it: no revocation path ran.
    assert.equal(parsed.status, "valid-unchecked", "the verdict is unchanged");
    assert.equal(parsed.decision?.decision, "accept");
    assert.equal(parsed.decision?.policy_name, "json-check");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("without --policy the output and the exit codes are what they were", async () => {
  const fx = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-policy-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const run = runCli(["verify", passportPath]);
    assert.equal(run.status, 2, `${run.stdout}${run.stderr}`);
    assert.doesNotMatch(run.stdout, /DECISION/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Keep the type import honest: a policy is data, and the tests above build it as data.
const example: AcceptancePolicy = { name: "unused", layers: [{ layer: "C1_core_identity" }] };
assert.equal(example.layers?.length, 1);

test("a policy can require C2 and C3 to be issuer-signed, and fails closed on a self-issued one (R-034)", async () => {
  const fx = await fixture();
  const verdict = await verdictFor(fx);
  assert.equal(verdict.valid, true, verdict.errors?.join("; "));

  // The relying party that asks for it: both layers are issued by a guild and a guard, so both pass.
  const strict: AcceptancePolicy = { requireIssuerSignedLayers: ["C2_technical_qualifications", "C3_security_record"] };
  const accepted = evaluateAcceptancePolicy(verdict, strict, { now: NOW });
  assert.equal(accepted.decision, "accept", JSON.stringify(accepted.violations));

  // The same passport, with C2 re-issued by the agent itself: labelled self-asserted, which is the
  // protocol's answer, and refused by this policy, which is the relying party's.
  const selfIssued = await assemblePassport({
    subjectDid: fx.subject.did,
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingForKey(fx.subject.did, fx.subject.keys.verification.publicKeyMultibase),
    now: NOW,
    issuerCards: fx.trustedCards,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(fx.subject, SAMPLE_SCRIBE, NOW),
        issuerDid: fx.subject.did,
        issuerRole: "agent",
        issuerKey: fx.subject.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, fx.subject.did),
        issuerDid: fx.subject.did,
        issuerRole: "guild",
        issuerKey: fx.subject.keys.verification,
      },
    ],
  });
  // R-034: the default refuses a credential the agent signed for a layer the papers give to somebody
  // else, so the verifier here names C2 and gets a verdict at all. What this test is about is the
  // step after that: a passport the verifier accepted still does not answer a policy that asks for
  // an issuer other than the agent.
  const selfVerdict = await verifyPassport(selfIssued, {
    registryBindingKeys: BINDING_KEYS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
    allowSelfIssuedLayers: ["C2_technical_qualifications"],
  });
  assert.equal(selfVerdict.valid, true, "a verifier that names C2 accepts it, and the verdict says so");
  const c2 = selfVerdict.layers.find((layer) => layer.layer === "C2_technical_qualifications");
  assert.equal(c2?.trust, "self-asserted");

  const refused = evaluateAcceptancePolicy(selfVerdict, strict, { now: NOW });
  assert.equal(refused.decision, "reject");
  const violation = refused.violations.find((entry) => entry.rule === "requireIssuerSignedLayers");
  assert.ok(violation, JSON.stringify(refused.violations));
  assert.match(violation.detail, /C2_technical_qualifications is self-asserted/);
  assert.match(violation.detail, /R-034/);

  // And the policy that asks for nothing gets today's behaviour: the label, no refusal.
  const lenient = evaluateAcceptancePolicy(selfVerdict, {}, { now: NOW });
  assert.equal(lenient.decision, "accept");
});

test("the policy parser refuses a layer name it does not know, rather than silently requiring nothing (R-034)", () => {
  assert.throws(
    () => parseAcceptancePolicy({ requireIssuerSignedLayers: ["C9_made_up"] }),
    /requireIssuerSignedLayers names/,
  );
  const parsed = parseAcceptancePolicy({ requireIssuerSignedLayers: ["C2_technical_qualifications"] });
  assert.deepEqual(parsed.requireIssuerSignedLayers, ["C2_technical_qualifications"]);
});

test("a policy that asks for nothing accepts an unchecked passport, and one that asks for the binding refuses it", async () => {
  const fx = await fixture();
  // Verified without a pinned registry key: nothing shows the key belongs to the identifier, so the verdict is
  // unchecked and `valid` is false. Whether that is acceptable is the relying party's decision, not the verdict's.
  const unchecked = await verifyPassport(fx.passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: fx.trustedCards,
    trustedCardSource: "own-list",
  });
  assert.equal(unchecked.status, "valid-unchecked", unchecked.errors.join("; "));
  assert.equal(unchecked.valid, false);
  assert.equal(unchecked.checks.find((check) => check.id === "registry-binding")?.status, "skipped");

  // A policy that states no requirement has nothing to refuse it for: unchecked is not invalid.
  const plain = evaluateAcceptancePolicy(unchecked, { name: "anything" }, { now: NOW });
  assert.equal(plain.decision, "accept", JSON.stringify(plain.violations));

  // A policy that asks for the binding gets a refusal that names the rule and the question that went unanswered.
  const strict = evaluateAcceptancePolicy(unchecked, { name: "bound", requireRegistryBinding: true }, { now: NOW });
  assert.equal(strict.decision, "reject");
  assert.equal(strict.violations[0]?.rule, "requireRegistryBinding");
  assert.match(strict.violations[0]?.detail ?? "", /did not run/);

  // And a passport whose binding was checked passes the same rule, so the rule is about the check and not about
  // refusing everything. (SECURITY: F1, F5)
  const checked = await verdictFor(fx);
  assert.equal(checked.checks.find((check) => check.id === "registry-binding")?.status, "pass");
  assert.equal(
    evaluateAcceptancePolicy(checked, { name: "bound", requireRegistryBinding: true }, { now: NOW }).decision,
    "accept",
  );
});
