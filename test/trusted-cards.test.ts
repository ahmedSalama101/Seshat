// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `seshat verify --trusted-cards`: the issuer cards an offline verifier holds itself.
 *
 * The rule this flag has to keep is the one in SPEC §7.1: a card is evidence of who issued a layer
 * only when the verifier got it from a source it chose. So the tests below are as much about what
 * the flag refuses to do as about what it does, and the important one is the last: pointing it at
 * the passport being verified must not launder the presenter's own copies.
 */

import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  verifyPassport,
  generateAgentIdentity,
  issueLayerCredential,
  MANDATED_ROLES,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  type AgentIdentity,
  type LayerInput,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { registryAttesting } from "./fixtures/role-attestation.js";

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

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 30_000 });
}

interface Fixture {
  passport: PassportEnvelope;
  issuerPassports: Record<string, PassportEnvelope>;
  guild: AgentIdentity;
  guard: AgentIdentity;
  registry: AgentIdentity;
}

/** An issuer's own passport, which is where a verifier's copy of that issuer's card comes from. */
async function issuerPassport(identity: AgentIdentity, name: string): Promise<PassportEnvelope> {
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
  return await assemble({
    subjectDid: identity.did,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
    now: NOW,
  }).then((passport) => ({ ...passport, credentials: { ...passport.credentials, C1_core_identity: card } }));
}

async function fixture(): Promise<Fixture> {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const registry = generateAgentIdentity();

  const issuerCards: Record<string, string> = {};
  const cardFor = async (identity: AgentIdentity, name: string): Promise<string> => {
    const card = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name, creatorDid: identity.did }, NOW),
      subjectDid: identity.did,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      now: NOW,
    });
    issuerCards[identity.did] = card;
    return card;
  };
  await cardFor(guild, "Guild");
  await cardFor(guard, "GUARD");
  await cardFor(registry, "MIZAN");

  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
    },
    {
      layer: "C2_technical_qualifications",
      payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
      issuerDid: guild.did,
      issuerRole: MANDATED_ROLES.C2_technical_qualifications[0],
      issuerKey: guild.keys.verification,
    },
    {
      layer: "C3_security_record",
      payload: sampleC3(NOW),
      issuerDid: guard.did,
      issuerRole: MANDATED_ROLES.C3_security_record[0],
      issuerKey: guard.keys.verification,
    },
    {
      layer: "C4_economic_reputation",
      payload: sampleC4(),
      issuerDid: registry.did,
      issuerRole: MANDATED_ROLES.C4_economic_reputation[0],
      issuerKey: registry.keys.verification,
    },
  ];
  const passport = await assemble({ subjectDid: subject.did, layers, issuerCards, now: NOW });

  return {
    passport,
    issuerPassports: {
      [guild.did]: await issuerPassport(guild, "Guild"),
      [guard.did]: await issuerPassport(guard, "GUARD"),
      [registry.did]: await issuerPassport(registry, "MIZAN"),
    },
    guild,
    guard,
    registry,
  };
}

function scratch(): string {
  return mkdtempSync(join(tmpdir(), "seshat-cards-"));
}

test("offline, without the flag, a third-party layer is peer-attested", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const run = runCli(["verify", passportPath]);
    assert.equal(run.status, 2, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /C2_technical_qualifications\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+peer-attested \(guild\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--trusted-cards with the issuers' own passports reaches role-attested", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const cardsDir = join(dir, "cards");
    mkdirSync(cardsDir);
    // A card names a key; the role a layer requires is worth what the registry's attestation, served
    // with the card, says it is (SPEC §18.3). `card fetch` writes these files in this shape.
    const { roleAttestations, registry } = await registryAttesting(
      [
        { did: fx.guild.did, role: "guild" },
        { did: fx.guard.did, role: "guard" },
      ],
      { now: NOW },
    );
    for (const [did, passport] of Object.entries(fx.issuerPassports)) {
      const held = roleAttestations[did];
      writeFileSync(
        join(cardsDir, `${did.slice(-12)}.json`),
        JSON.stringify(
          held === undefined
            ? passport
            : {
                did,
                c1_credential: passport.credentials.C1_core_identity,
                attestation: held.attestation,
                registry_card: { did: registry.did, c1_credential: held.registryCard },
              },
        ),
      );
    }

    const run = runCli(["verify", passportPath, "--trusted-cards", cardsDir]);
    assert.equal(run.status, 2, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /C2_technical_qualifications\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+role-attested \(guild\)/);
    assert.match(run.stdout, /C3_security_record\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+role-attested \(guard\)/);
    assert.match(run.stdout, /CARDS\s+caller-asserted: own-list/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the flag is what turns a policy's role-attested requirement into an acceptance", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const policyPath = join(dir, "policy.json");
    writeFileSync(
      policyPath,
      JSON.stringify({ name: "guild-signed", layers: [{ layer: "C2_technical_qualifications", minTrust: "role-attested" }] }),
    );
    const cardsDir = join(dir, "cards");
    mkdirSync(cardsDir);
    const { roleAttestations, registry } = await registryAttesting([{ did: fx.guild.did, role: "guild" }], { now: NOW });
    writeFileSync(
      join(cardsDir, "guild.json"),
      JSON.stringify({
        did: fx.guild.did,
        c1_credential: fx.issuerPassports[fx.guild.did]?.credentials.C1_core_identity,
        attestation: roleAttestations[fx.guild.did]?.attestation,
        registry_card: { did: registry.did, c1_credential: roleAttestations[fx.guild.did]?.registryCard },
      }),
    );

    // The passport carries the registry's binding, so the command is given the key it is checked against - the same
    // way an operator who trusts one registry pins it. (SECURITY: F1, F5)
    const keyPath = join(dir, "registry-key.json");
    writeFileSync(keyPath, JSON.stringify(REGISTRY.assertionJwk));
    const pinned = ["--registry-key", `${REGISTRY.registryDid}=${keyPath}`];
    const without = runCli(["verify", passportPath, "--policy", policyPath, ...pinned]);
    assert.equal(without.status, 3, `${without.stdout}${without.stderr}`);
    assert.match(without.stdout, /minTrust: C2_technical_qualifications is peer-attested/);

    const withCards = runCli(["verify", passportPath, "--policy", policyPath, "--trusted-cards", cardsDir, ...pinned]);
    assert.equal(withCards.status, 0, `${withCards.stdout}${withCards.stderr}`);
    assert.match(withCards.stdout, /DECISION {2}ACCEPT guild-signed/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a registry card file is read as one, and reaches role-attested on its own", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const cardPath = join(dir, "card.json");
    const card = fx.issuerPassports[fx.guild.did]?.credentials.C1_core_identity as string;
    const { roleAttestations, registry } = await registryAttesting([{ did: fx.guild.did, role: "guild" }], { now: NOW });
    writeFileSync(
      cardPath,
      JSON.stringify({
        did: fx.guild.did,
        c1_credential: card,
        attestation: roleAttestations[fx.guild.did]?.attestation,
        registry_card: { did: registry.did, c1_credential: roleAttestations[fx.guild.did]?.registryCard },
      }),
    );

    const run = runCli(["verify", passportPath, "--trusted-cards", cardPath]);
    assert.equal(run.status, 2, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /C2_technical_qualifications\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+role-attested \(guild\)/);
    assert.match(run.stdout, /C3_security_record\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+peer-attested \(guard\)/, "only the card that was supplied counts");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pointing the flag at the passport being verified does not launder its own cards", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    // The passport carries the three issuer cards in its `issuers` map. A flag that read them would
    // hand the presenter the source rule it exists to enforce.
    const run = runCli(["verify", passportPath, "--trusted-cards", passportPath]);
    assert.equal(run.status, 2, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /C2_technical_qualifications\s+did:seshat:[0-9a-f]+…[0-9a-f]+\s+peer-attested \(guild\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a directory with no cards in it is an error, not an empty source", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const empty = join(dir, "empty");
    mkdirSync(empty);
    const run = runCli(["verify", passportPath, "--trusted-cards", empty]);
    assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
    assert.match(run.stderr, /no card found/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--trusted-cards and --registry are refused together, since the registries are the source there", async () => {
  const fx = await fixture();
  const dir = scratch();
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(fx.passport));
    const cardsDir = join(dir, "cards");
    mkdirSync(cardsDir);
    writeFileSync(join(cardsDir, "guild.json"), JSON.stringify(fx.issuerPassports[fx.guild.did]));
    const run = runCli([
      "verify",
      passportPath,
      "--trusted-cards",
      cardsDir,
      "--registry",
      `did:seshat:${"2".repeat(64)}@http://127.0.0.1:1`,
    ]);
    assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
    assert.match(run.stderr, /--trusted-cards is for offline verification/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
