// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Two-agent demo (v0.3).
 *
 * Agent A ("Scribe") is built through the library API in this process and issues every
 * layer itself. Agent B ("Cartographer") is built by shelling out to the `seshat` CLI, and
 * has its C2, C3 and C4 signed by three other parties. Same protocol, different code
 * paths, different trust.
 *
 * The point of the run: a verifier can tell the two apart without being told which is
 * which, because the trust level comes from who signed, not from what the passport says.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  issueRegistryAttestation,
  addRevocation,
  assemblePassport,
  decodeLayerCredential,
  emptyRevocationList,
  formatVerifyReport,
  generateAgentIdentity,
  identityFromFile,
  issueLayerCredential,
  keyFileFromIdentity,
  MANDATED_ROLES,
  parseRevocationList,
  renewPassport,
  rotateKey,
  SAMPLE_CARTOGRAPHER,
  SAMPLE_COURIER,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  sampleC6,
  sampleC7,
  verifyPassport,
  type AgentIdentity,
  type AgentKeyFile,
  type C1CoreIdentity,
  type IssuerRole,
  type LayerInput,
  type LayerKey,
  type PassportEnvelope,
  type RevocationList,
  type VerifyResult,
} from "../src/index.js";

const EXAMPLES = fileURLToPath(new URL("../../examples/", import.meta.url));
const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

function out(text = ""): void {
  process.stdout.write(`${text}\n`);
}

function rule(title: string): void {
  out();
  out("─".repeat(78));
  out(title);
  out("─".repeat(78));
}

function bullet(items: string[]): void {
  for (const item of items) out(`  · ${item}`);
}

function runCli(args: string[]): string {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`seshat ${args.join(" ")} failed (${String(result.status)}):\n${result.stderr}`);
  }
  return result.stdout.trimEnd();
}

function writeIdentity(dir: string, identity: AgentIdentity): string {
  const path = `${EXAMPLES}${dir}/agent.keys.json`;
  mkdirSync(`${EXAMPLES}${dir}`, { recursive: true });
  writeFileSync(path, JSON.stringify(keyFileFromIdentity(identity), null, 2), { mode: 0o600 });
  return path;
}

function readIdentity(dir: string): AgentIdentity {
  return identityFromFile(
    JSON.parse(readFileSync(`${EXAMPLES}${dir}/agent.keys.json`, "utf8")) as AgentKeyFile,
  );
}

/** Every layer, all signed by the agent itself. */
function selfIssuedLayers(identity: AgentIdentity, profile: typeof SAMPLE_SCRIBE, now: Date): LayerInput[] {
  const c1 = sampleC1(identity, profile, now);
  const layers: LayerInput[] = [
    { layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
  ];
  const payloads: [LayerKey, unknown][] = [
    ["C2_technical_qualifications", sampleC2(profile, now, identity.did)],
    ["C3_security_record", sampleC3(now)],
    ["C4_economic_reputation", sampleC4()],
    ["C5_affiliations", sampleC5(profile, now)],
    ["C6_scientific_record", sampleC6(profile, now)],
    ["C7_live_operational", sampleC7(profile, now)],
  ];
  for (const [layer, payload] of payloads) {
    layers.push({
      layer,
      payload: payload as LayerInput["payload"],
      issuerDid: identity.did,
      // The agent names the role the paper mandates, but it is still the agent signing.
      issuerRole: MANDATED_ROLES[layer][0],
      issuerKey: identity.keys.verification,
    });
  }
  return layers;
}

function failingChecks(result: VerifyResult): string {
  const failed = result.checks.filter((c) => c.status === "fail");
  const layerFailures = result.layers.flatMap((l) =>
    l.checks.filter((c) => c.status === "fail").map((c) => `${l.layer}/${c.id}: ${c.detail.split("\n")[0] ?? ""}`),
  );
  const all = [...failed.map((c) => `${c.id}: ${c.detail.split("\n")[0] ?? ""}`), ...layerFailures];
  return all.length === 0 ? "(no check failed)" : all.join("\n    ");
}

/** Change a claim inside a layer credential without re-signing it. */
function tamperLayer(passport: PassportEnvelope, layer: LayerKey): PassportEnvelope {
  const credential = passport.credentials[layer] as string;
  const [header, payload, signature] = credential.split(".");
  const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as {
    layer: { credentials: { proficiency_score: number }[] };
  };
  decoded.layer.credentials[0]!.proficiency_score = 0.99;
  const reencoded = Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url");
  return { ...passport, credentials: { ...passport.credentials, [layer]: `${header}.${reencoded}.${signature}` } };
}

export async function runDemo(): Promise<number> {
  rmSync(EXAMPLES, { recursive: true, force: true });
  mkdirSync(EXAMPLES, { recursive: true });

  // Up two from the compiled file (dist/demo) is the repository root, where package.json is.
  const { version } = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url).pathname, "utf8")) as { version: string };
  rule(`Seshat ${version} — seven layers, four issuers, one offline verdict`);

  // ---- Identities -----------------------------------------------------------
  out();
  out("1. Each agent gets a did:seshat identifier from entropy, plus three keys that rotate");
  out("   independently. The identifier never moves.");

  const scribe = generateAgentIdentity();
  writeIdentity("scribe", scribe);
  out(`   Scribe        ${scribe.did}`);
  out(`                 verification #${scribe.keys.verification.keyId}  assertion #${scribe.keys.assertion.keyId}  agreement #${scribe.keys.agreement.keyId}`);

  const cartographerKeygen = runCli(["keygen", "--out", `${EXAMPLES}cartographer`]);
  const cartographer = readIdentity("cartographer");
  out(`   Cartographer  ${cartographer.did}   (CLI subprocess)`);

  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const courier = generateAgentIdentity();
  const guildKeys = writeIdentity("guild", guild);
  const guardKeys = writeIdentity("guard", guard);
  const registryKeys = writeIdentity("registry", registry);
  writeIdentity("courier", courier);
  out();
  out("   Three parties that attest layers for other agents:");
  out(`     Guild         ${guild.did}`);
  out(`     GUARD         ${guard.did}`);
  out(`     MIZAN         ${registry.did}`);
  out();
  out("   CLI output from the Cartographer's keygen:");
  for (const line of cartographerKeygen.split("\n")) out(`     ${line}`);

  // ---- Scribe: everything self-issued ---------------------------------------
  out();
  out("2. Scribe issues all seven layers itself. It names the mandated role in each");
  out("   credential, and that changes nothing: the issuer and the subject are the same DID.");

  const now = new Date();
  const scribePassport = await assemblePassport({
    subjectDid: scribe.did,
    layers: selfIssuedLayers(scribe, SAMPLE_SCRIBE, now),
  });
  writeFileSync(`${EXAMPLES}scribe/passport.json`, `${JSON.stringify(scribePassport, null, 2)}\n`);

  // ---- Cartographer: third parties attest C2, C3, C4 ------------------------
  out();
  out("3. Cartographer is built by the CLI, and three other parties sign its C2, C3 and C4.");

  const cartographerDraft = {
    agent_name: SAMPLE_CARTOGRAPHER.name,
    agent_version: SAMPLE_CARTOGRAPHER.version,
    creator_did: SAMPLE_CARTOGRAPHER.creatorDid,
    layers: {
      C2_technical_qualifications: {
        issuer_role: "guild",
        issuer_keys: guildKeys,
        issuer_name: "Guild of Surveying Agents",
        payload: sampleC2(SAMPLE_CARTOGRAPHER, now, guild.did),
      },
      C3_security_record: {
        issuer_role: "guard",
        issuer_keys: guardKeys,
        issuer_name: "KEMET-GUARD",
        payload: sampleC3(now),
      },
      C4_economic_reputation: {
        issuer_role: "registry",
        issuer_keys: registryKeys,
        issuer_name: "MIZAN Registry",
        payload: sampleC4(),
      },
      C5_affiliations: { payload: sampleC5(SAMPLE_CARTOGRAPHER, now) },
      C6_scientific_record: { payload: sampleC6(SAMPLE_CARTOGRAPHER, now) },
      C7_live_operational: { payload: sampleC7(SAMPLE_CARTOGRAPHER, now) },
    },
  };
  writeFileSync(`${EXAMPLES}cartographer/passport.draft.json`, `${JSON.stringify(cartographerDraft, null, 2)}\n`);
  // `--no-status`: the demo has no registry, so these passports declare no status entry and
  // cannot be revoked. That is the honest shape for a demo that runs offline; a passport meant
  // to be registered always declares one, and the registry refuses one that does not.
  const issueOutput = runCli([
    "issue",
    "--keys",
    `${EXAMPLES}cartographer/agent.keys.json`,
    "--draft",
    `${EXAMPLES}cartographer/passport.draft.json`,
    "--out",
    `${EXAMPLES}cartographer/passport.json`,
    "--no-status",
  ]);
  const cartographerPassport = JSON.parse(
    readFileSync(`${EXAMPLES}cartographer/passport.json`, "utf8"),
  ) as PassportEnvelope;
  out();
  out("   CLI output:");
  for (const line of issueOutput.split("\n")) out(`     ${line}`);

  // ---- A revoked third agent ------------------------------------------------
  const courierPassport = await assemblePassport({
    subjectDid: courier.did,
    layers: selfIssuedLayers(courier, SAMPLE_COURIER, now),
  });
  writeFileSync(`${EXAMPLES}courier.passport.json`, `${JSON.stringify(courierPassport, null, 2)}\n`);
  const courierCredentialId = decodeLayerCredential(courierPassport.credentials.C1_core_identity as string).jti;
  const revocationList: RevocationList = addRevocation(emptyRevocationList(), {
    id: courierCredentialId,
    did: courier.did,
    reason: "governance-revoked: forged provenance record",
    revoked_at: new Date().toISOString(),
  });
  writeFileSync(`${EXAMPLES}revocations.json`, `${JSON.stringify(revocationList, null, 2)}\n`);
  const list = parseRevocationList(JSON.parse(readFileSync(`${EXAMPLES}revocations.json`, "utf8")) as unknown);

  /**
   * The demo's agents issue their own layers, and it says so on every verdict.
   *
   * A verifier refuses a non-C1 layer the subject signed for itself (R-034): a credential an agent issues about its
   * own qualifications is its own account of itself, not a third party's. That is the rule this demo is about, so it
   * names every layer here and the reports keep saying what the layers are worth - "self-asserted (agent)" and a weak
   * headline - rather than the demo being refused outright and showing nothing.
   */
  const SELF_ISSUED = [
    "C2_technical_qualifications",
    "C3_security_record",
    "C4_economic_reputation",
    "C5_affiliations",
    "C6_scientific_record",
    "C7_live_operational",
  ] as const;

  // ---- Exchange -------------------------------------------------------------
  rule("4. Exchange: each agent verifies the other from the passport file, offline");
  out("   Both agents issued their own layers here, and the verifier is told to accept that on purpose:");
  out("   a self-issued C2 is the agent's own account of itself, which is why the headline stays weak.");

  const scribeSees = await verifyPassport(cartographerPassport, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out("Scribe ← Cartographer's passport");
  out();
  out(formatVerifyReport(scribeSees));

  const cartographerSees = await verifyPassport(scribePassport, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out();
  out("Cartographer ← Scribe's passport");
  out();
  out(formatVerifyReport(cartographerSees));

  // A card proves a key, not an identity: nothing binds a card to the DID it names except a source
  // the verifier trusts. From the file alone a third-party layer is worth "peer-attested" even when
  // its signature checks out. Two things lift the same passport to "strong": the issuers' cards from
  // a source the verifier chose, and a registry's word that those issuers are parties somebody
  // vouched for. Cards alone give "role-attested" - the parties signed, but nobody said they stand.
  // The three parties this verifier accepts as able to accredit a role, written out here. They are not read from
  // the passport: a list taken from the passport would be the passport vouching for itself, and `strong` would mean
  // nothing. This is a verifier's configuration, which is where the rule says it belongs.
  const TRUSTED_ATTESTERS = [guild.did, guard.did, registry.did];
  // A role is worth what the registry that holds the DID says it is: a card names a key, and the
  // credential's own `issuer_role` is the signer's claim about itself. The demo plays the registry too,
  // so it registers the three parties in their roles and signs the attestations a real one would serve
  // with each card. Without them the layers are `self-claimed-role` and the passport is not strong.
  const demoRegistry = generateAgentIdentity();
  const demoRegistryCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(demoRegistry, SAMPLE_SCRIBE, new Date()),
    subjectDid: demoRegistry.did,
    issuerDid: demoRegistry.did,
    issuerRole: "agent",
    issuerKey: demoRegistry.keys.verification,
  });
  const roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  for (const [did, role] of [
    [guild.did, "guild"],
    [guard.did, "guard"],
    [registry.did, "registry"],
  ] as [string, "guild" | "guard" | "registry"][]) {
    roleAttestations[did] = {
      attestation: await issueRegistryAttestation({
        registryDid: demoRegistry.did,
        registryKey: demoRegistry.keys.verification,
        did,
        kind: "issuer",
        issuerRole: role,
      }),
      registryCard: demoRegistryCard,
    };
  }
  const withCards = await verifyPassport(cartographerPassport, {
    revocations: list,
    allowSelfIssuedLayers: [...SELF_ISSUED],
    trustedCards: cartographerPassport.issuers ?? {},
    trustedCardSource: "own-list",
    roleAttestations,
    attestedIssuers: new Set(TRUSTED_ATTESTERS),
  });
  out();
  out();
  out("Scribe <- the same passport, with the issuers' cards and this verifier's own list of accepted attesters:");
  out("   the list is the verifier's configuration, set in the demo beside this call, not read from the passport:");
  for (const did of TRUSTED_ATTESTERS) out(`     ${did}`);
  out();
  out(formatVerifyReport(withCards));

  out();
  out("Same protocol, same seven layers, same verifier. What differs is who signed, and whether");
  out("the verifier had a source for the card and a vouch for the party holding it:");
  out(`  Cartographer  ${scribeSees.headline}`);
  out(`  Scribe        ${cartographerSees.headline}`);

  // ---- Rotation -------------------------------------------------------------
  rule("5. Rotating a key: the DID stays, the old signature still verifies");

  const rotateOutput = runCli([
    "renew",
    "--keys",
    `${EXAMPLES}cartographer/agent.keys.json`,
    "--passport",
    `${EXAMPLES}cartographer/passport.json`,
    "--out",
    `${EXAMPLES}cartographer/passport.renewed.json`,
    "--rotate",
    "assertion",
    "--reason",
    "scheduled rotation",
  ]);
  const renewed = JSON.parse(
    readFileSync(`${EXAMPLES}cartographer/passport.renewed.json`, "utf8"),
  ) as PassportEnvelope;
  const renewedC1 = decodeLayerCredential(renewed.credentials.C1_core_identity as string).layer as C1CoreIdentity;
  const renewedResult = await verifyPassport(renewed, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });

  out();
  out("   CLI output:");
  for (const line of rotateOutput.split("\n")) out(`     ${line}`);
  out();
  out(`  DID before   ${cartographer.did}`);
  out(`  DID after    ${renewedC1.did}`);
  out(`  assertion    #${renewedC1.key_archive.filter((k) => k.role === "assertion").map((k) => k.key_id).join(" -> #")}`);
  out(`  verdict      ${renewedResult.headline}`);
  out(`  update proof ${renewedResult.checks.find((c) => c.id === "update-proof")?.detail ?? "?"}`);
  out(`  C2 trust     ${renewedResult.layers.find((l) => l.layer === "C2_technical_qualifications")?.trust} (unchanged: renewal did not re-sign it)`);

  // ---- Negative cases -------------------------------------------------------
  rule("6. The same verifier rejects what it should reject");

  const tampered = tamperLayer(cartographerPassport, "C2_technical_qualifications");
  const tamperedResult = await verifyPassport(tampered, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out("Tampered copy: proficiency_score 0.88 -> 0.99 inside the C2 credential, signature untouched.");
  out(`  verdict ${tamperedResult.headline}`);
  out(`  failed  ${failingChecks(tamperedResult)}`);

  const revokedResult = await verifyPassport(courierPassport, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out("Courier's passport, intact and correctly signed, but on the revocation list:");
  out(`  verdict ${revokedResult.headline}`);
  out(`  failed  ${failingChecks(revokedResult)}`);

  const noList = await verifyPassport(scribePassport, { allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out("Scribe's passport with no revocation list supplied:");
  out(`  verdict ${noList.status.toUpperCase()} (signature and expiry pass, revocation unchecked)`);

  const expired = await assemblePassport({
    subjectDid: scribe.did,
    layers: selfIssuedLayers(scribe, SAMPLE_SCRIBE, new Date(Date.now() - 2 * 86400 * 1000)),
    now: new Date(Date.now() - 2 * 86400 * 1000),
    validForSeconds: 60,
  });
  const expiredResult = await verifyPassport(expired, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out();
  out("Scribe's passport issued two days ago with a one-minute lifetime:");
  out(`  verdict ${expiredResult.headline}`);
  out(`  failed  ${failingChecks(expiredResult)}`);

  // ---- Re-signing someone else's layer --------------------------------------
  out();
  out("Cartographer re-signs the Guild's C2 with its own key, keeping the guild's name in it:");
  const guildC2 = decodeLayerCredential(cartographerPassport.credentials.C2_technical_qualifications as string);
  const resigndC2 = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: guildC2.layer,
    subjectDid: cartographer.did,
    issuerDid: cartographer.did,
    issuerRole: "guild",
    issuerKey: cartographer.keys.verification,
    derivedFrom: {
      issuer: guildC2.iss,
      vc_id: guildC2.jti,
      layer_hash: guildC2.seshat.layer_hash,
    },
  });
  const laundered: PassportEnvelope = {
    ...cartographerPassport,
    credentials: { ...cartographerPassport.credentials, C2_technical_qualifications: resigndC2 },
  };
  const launderedResult = await verifyPassport(laundered, { revocations: list, allowSelfIssuedLayers: [...SELF_ISSUED] });
  out(`  verdict ${launderedResult.headline}`);
  out(`  failed  ${failingChecks(launderedResult)}`);

  // ---- Verdict --------------------------------------------------------------
  rule("7. Result");
  const expectations: [string, boolean][] = [
    [
      "from the file alone, a third-party layer is peer-attested, not role-attested",
      scribeSees.layers.find((l) => l.layer === "C2_technical_qualifications")?.trust === "peer-attested",
    ],
    [
      "with the issuers' cards and the verifier's own list of accepted attesters, Cartographer's passport is strong",
      withCards.strength === "strong",
    ],
    ["Scribe's passport is valid but weak", cartographerSees.status !== "invalid" && cartographerSees.strength === "weak"],
    ["a guild-signed C2 outranks a self-signed one", withCards.layers.find((l) => l.layer === "C2_technical_qualifications")?.trust === "role-attested" && cartographerSees.layers.find((l) => l.layer === "C2_technical_qualifications")?.trust === "self-asserted"],
    ["rotation keeps the DID", renewedC1.did === cartographer.did],
    // Not `valid`: the demo's passport names no home registry, so nothing ties its key to its identifier and the
    // verdict is `valid-unchecked`. What this line is about - that renewing keeps the passport verifiable at all -
    // is the difference between `valid-unchecked` and `invalid`. (SECURITY: F1, F5)
    ["the renewed passport still verifies", renewedResult.status === "valid-unchecked"],
    ["tampered layer rejected", tamperedResult.status === "invalid"],
    ["revoked passport rejected", revokedResult.status === "invalid"],
    ["no revocation list means valid-unchecked", noList.status === "valid-unchecked"],
    ["expired passport rejected", expiredResult.status === "invalid"],
    ["re-signed guild layer rejected", launderedResult.status === "invalid"],
  ];
  out();
  for (const [label, ok] of expectations) out(`  ${ok ? "ok  " : "FAIL"}  ${label}`);
  const allGood = expectations.every(([, ok]) => ok);
  out();
  out(allGood ? `  all ${expectations.length} expectations held` : "  DEMO FAILED");
  out();
  return allGood ? 0 : 1;
}

const invokedDirectly =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];

if (invokedDirectly) {
  runDemo()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`demo failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
