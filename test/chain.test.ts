// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A chain of passport versions (KRS-006 R-035): one DID's history, in order, and the root over it.
 *
 * `seshat verify` checks one passport, including the update proof that authorises it to supersede
 * another. Nothing checked the set: that the versions are one subject's, that each links to the one
 * before it, that none is missing, and that the metadata each carries matches its own bytes. That is
 * what these tests hold, plus the property that makes the root useful - a version can be proved to
 * be in the history from its leaf and a path, without the rest.
 */

import { registryBindingFixture } from "./fixtures/binding.js";
import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  chainAuditPath,
  chainMerkleRoot,
  credentialsHash,
  generateAgentIdentity,
  parseSdJwt,
  serializeSdJwt,
  verifyPassport,
  renewPassport,
  rootFromAuditPath,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  statusEntry,
  verifyPassportChain,
  versionHash,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const HOUR = 3600 * 1000;

// A valid verdict now needs the registry's own statement that a key is its DID's: without a binding the verdict is
// `valid-unchecked` and `valid` is false. Every version in this file is homed at one fixture registry that signed a
// binding for the subject's key, so a test about a chain is not also a test about whose key it is.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: PassportEnvelope, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function firstVersion(identity: AgentIdentity, selective = false): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingFor(identity),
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
        ...(selective ? { selective: ["declared_capabilities", "base_model_disclosure"] } : {}),
      },
    ],
  });
}

/**
 * Three versions of one identity, each superseding the one before it.
 *
 * Each renewal rotates a key, because that is what makes a new version a different passport:
 * `passport_hash` covers the layer payloads, so a renewal that changes none of them produces the
 * same hash, and a chain cannot tell those two apart. The test below that covers that case says so.
 */
async function chainOfThree(): Promise<{ identity: AgentIdentity; versions: PassportEnvelope[] }> {
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  const second = await renewPassport({
    previous: first,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Scribe 2.0" }, new Date(NOW.getTime() + HOUR)),
    identity,
    now: new Date(NOW.getTime() + HOUR),
  });
  const third = await renewPassport({
    previous: second,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Scribe 3.0" }, new Date(NOW.getTime() + 2 * HOUR)),
    identity,
    now: new Date(NOW.getTime() + 2 * HOUR),
  });
  return { identity, versions: [first, second, third] };
}

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const cli = join(process.cwd(), "dist", "src", "cli.ts".replace(".ts", ".js"));
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 30_000 });
}

test("three versions of one identity form a chain, ordered from the version that supersedes nothing", async () => {
  const { identity, versions } = await chainOfThree();
  // Supplied out of order on purpose: the order comes from the versions, not from the caller.
  const verdict = verifyPassportChain([versions[2] as PassportEnvelope, versions[0] as PassportEnvelope, versions[1] as PassportEnvelope]);
  assert.equal(verdict.valid, true, verdict.problems.join("; "));
  assert.equal(verdict.subject, identity.did);
  assert.equal(verdict.versions.length, 3);
  assert.deepEqual(
    verdict.versions.map((version) => version.passportHash),
    versions.map((version) => versionHash(version).hash),
    "the chain order is the order the versions were issued in",
  );
  assert.ok(verdict.root !== null && /^[0-9a-f]{64}$/.test(verdict.root));
});

test("a chain refuses a version whose metadata namespace is not the one this build reads", async () => {
  // The shell validator checked the outer version and the credentials and then threw away what
  // `validatePassportMeta` said, so a chain could certify a file whose outer marker and credentials
  // were paired with an obsolete metadata namespace: a reader that trusted the chain was reading a
  // passport nobody had checked.
  const { identity, versions } = await chainOfThree();
  const tampered = {
    ...(versions[1] as PassportEnvelope),
    passport_meta: { ...(versions[1] as PassportEnvelope).passport_meta, schema_did: "urn:seshat:schema:obsolete" },
  };
  const verdict = verifyPassportChain([versions[0] as PassportEnvelope, tampered, versions[2] as PassportEnvelope]);
  assert.equal(verdict.valid, false, "a version with an obsolete metadata namespace is not a version of this history");
  assert.ok(
    verdict.problems.some((problem) => /schema_did/.test(problem)),
    `the refusal names the metadata member: ${verdict.problems.join("; ")}`,
  );
});

test("a chain refuses a version that follows a revoked one, and names the move", async () => {
  // The write path refuses an illegal renewal (issue.ts asks the same question), but a passport can be
  // written by something other than this build. A verifier that only reads the state cannot refuse a
  // move; this one asks the machine about every step in the history it was handed (R-028).
  const { versions } = await chainOfThree();
  const second = versions[1] as PassportEnvelope;
  const revoked: PassportEnvelope = {
    ...second,
    passport_meta: { ...second.passport_meta, revocation_status: "revoked" },
  };
  const verdict = verifyPassportChain([versions[0] as PassportEnvelope, revoked, versions[2] as PassportEnvelope]);
  assert.equal(verdict.valid, false, "a version that follows a revoked one is not this history");
  assert.ok(
    verdict.problems.some((problem) => /version 3 is not a move the lifecycle defines/.test(problem) && /REVOKED has no moves/.test(problem)),
    `the refusal names the transition: ${verdict.problems.join("; ")}`,
  );
});

test("a chain refuses a version that moves the passport backwards a stage", async () => {
  const identity = generateAgentIdentity();
  const first = await assemblePassport({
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
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: identity.did, issuerRole: "registry", issuerKey: identity.keys.verification },
    ],
  });
  const second = await renewPassport({
    previous: first,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Second" }, new Date(NOW.getTime() + HOUR)),
    identity,
    now: new Date(NOW.getTime() + HOUR),
  });
  // A successor that carries only C1 is a move back from ACTIVE to BOOTSTRAP, whatever its hashes say.
  const renewed = await renewPassport({
    previous: second,
    c1: sampleC1(identity, { ...SAMPLE_SCRIBE, name: "Back" }, new Date(NOW.getTime() + 2 * HOUR)),
    identity,
    now: new Date(NOW.getTime() + 2 * HOUR),
  });
  const backwards: PassportEnvelope = {
    ...renewed,
    credentials: { C1_core_identity: renewed.credentials.C1_core_identity } as PassportEnvelope["credentials"],
  };
  const verdict = verifyPassportChain([first, second, backwards]);
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.problems.some((problem) => /not a move the lifecycle defines/.test(problem) && /only moves forward/.test(problem)),
    `the refusal names the stage: ${verdict.problems.join("; ")}`,
  );
});

test("a reissued credential set with the same payload is a revision, and the chain says so", async () => {
  // `passport_hash` covers the layer payloads, so a renewal that rotates no key and changes no claim
  // produces the same hash while the credential bytes and the status entry change underneath it.
  // That is a revision, not a version, and a chain that only reported "counted once" would hide the
  // one event it collapsed: the same claims, reissued under a new credential set.
  const identity = generateAgentIdentity();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const first = await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingFor(identity),
    now: NOW,
    layers: [{ layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification }],
  });
  // The renewal re-signs the same claims with a fresh credential: same payload, new bytes.
  const revised = await renewPassport({
    previous: first,
    c1,
    identity,
    now: new Date(NOW.getTime() + HOUR),
  });

  // The same claims under new bytes: one payload version, two credential revisions.
  assert.equal(versionHash(revised).hash, versionHash(first).hash, "the payload did not change");
  assert.notEqual(credentialsHash(revised), credentialsHash(first), "the credentials did");

  // The update proof that authorises it links the version to itself, which is what a revision is.
  //
  // The renewed passport carries no registry binding: `renewPassport` re-assembles the envelope from the layers and
  // has no member for one, so the registry's statement about the key is not carried into the new version. Nothing
  // failed here - the verdict is `valid-unchecked` because nothing showed the key belongs to the identifier - and the
  // boolean says so. The chain is what this test is about, and it is asserted below.
  const verified = await verifyBound(revised, { now: new Date(NOW.getTime() + HOUR) });
  assert.equal(verified.status, "valid-unchecked", verified.errors.join("; "));
  assert.equal(verified.valid, false);
  assert.ok(
    verified.checks.some((check) => check.id === "registry-binding" && check.status === "skipped"),
    JSON.stringify(verified.checks),
  );

  const verdict = verifyPassportChain([first, revised]);
  assert.equal(verdict.valid, true, verdict.problems.join("; "));
  assert.deepEqual(verdict.duplicates, [versionHash(first).hash], "one payload version, counted once");
  assert.deepEqual(verdict.revisions, [versionHash(first).hash], "and the pair was a revision, not a duplicate file");
});

test("the root is a commitment to the history, and a version can be proved into it from its path", async () => {
  const { versions } = await chainOfThree();
  const verdict = verifyPassportChain(versions);
  assert.equal(verdict.valid, true);
  for (const [index, version] of verdict.versions.entries()) {
    const path = chainAuditPath(verdict, version.passportHash);
    assert.ok(path !== null, "every version in the chain has a path");
    assert.equal(rootFromAuditPath(version.passportHash, path), verdict.root, "and the path recomputes the root");
  }
  // A version that is not in the history has no path at all.
  assert.equal(chainAuditPath(verdict, "0".repeat(64)), null);
});

test("the root of one version is that version's hash, and of none is null", () => {
  const hash = "a".repeat(64);
  assert.equal(chainMerkleRoot([hash]), hash);
  assert.equal(chainMerkleRoot([]), null);
  assert.notEqual(chainMerkleRoot([hash, "b".repeat(64)]), chainMerkleRoot(["b".repeat(64), hash]), "order is part of the root");
});

test("a missing version is refused rather than sorted into a plausible order", async () => {
  const { versions } = await chainOfThree();
  const verdict = verifyPassportChain([versions[0] as PassportEnvelope, versions[2] as PassportEnvelope]);
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.problems.some((problem) => /do not link into this chain/.test(problem)),
    verdict.problems.join("; "),
  );
});

test("a version whose metadata does not match its own bytes is refused", async () => {
  const { versions } = await chainOfThree();
  const tampered = {
    ...versions[1],
    passport_meta: { ...versions[1]?.passport_meta, passport_hash: "f".repeat(64) },
  } as PassportEnvelope;
  const verdict = verifyPassportChain([versions[0] as PassportEnvelope, tampered, versions[2] as PassportEnvelope]);
  assert.equal(verdict.valid, false);
  assert.ok(verdict.problems.some((problem) => /claims passport_hash/.test(problem)), verdict.problems.join("; "));
});

test("versions of two different identities are not one chain", async () => {
  const one = await chainOfThree();
  const other = await chainOfThree();
  const verdict = verifyPassportChain([one.versions[0] as PassportEnvelope, other.versions[0] as PassportEnvelope]);
  assert.equal(verdict.valid, false);
  assert.equal(verdict.subject, null);
  assert.ok(verdict.problems.some((problem) => /different subjects/.test(problem)), verdict.problems.join("; "));
});

test("a set with no start, or with two, is refused", async () => {
  const { versions } = await chainOfThree();
  const noStart = verifyPassportChain([versions[1] as PassportEnvelope, versions[2] as PassportEnvelope]);
  assert.equal(noStart.valid, false);
  assert.ok(noStart.problems.some((problem) => /no version in the set supersedes nothing/.test(problem)));

  const one = await chainOfThree();
  const twoStarts = verifyPassportChain([versions[0] as PassportEnvelope, one.versions[0] as PassportEnvelope]);
  assert.equal(twoStarts.valid, false);
  assert.ok(twoStarts.problems.some((problem) => /each supersede nothing|different subjects/.test(problem)));
});

test("the same version supplied twice is counted once, and the chain is still a chain", async () => {
  const { versions } = await chainOfThree();
  const verdict = verifyPassportChain([
    versions[0] as PassportEnvelope,
    versions[0] as PassportEnvelope,
    versions[1] as PassportEnvelope,
  ]);
  // Two files that hash the same are the same version: a renewal that changes no layer payload
  // produces the hash of the version before it, and no leaf can tell those files apart.
  assert.equal(verdict.valid, true, verdict.problems.join("; "));
  assert.equal(verdict.versions.length, 2);
  assert.deepEqual(verdict.duplicates, [verdict.versions[0]!.passportHash]);
});

test("the CLI reads a directory of versions and prints the root", async () => {
  const { identity, versions } = await chainOfThree();
  const dir = mkdtempSync(join(tmpdir(), "seshat-chain-"));
  try {
    versions.forEach((version, index) => writeFileSync(join(dir, `v${index}.json`), JSON.stringify(version)));
    const run = runCli(["chain", "verify", dir]);
    assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /^CHAIN {5}ok$/m);
    assert.match(run.stdout, new RegExp(`^SUBJECT {3}${identity.did}$`, "m"));
    assert.match(run.stdout, /^VERSIONS {2}3 of 3 supplied$/m);
    assert.match(run.stdout, /^ROOT {6}[0-9a-f]{64}$/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI refuses a set that is not a chain, and names the reason", async () => {
  const { versions } = await chainOfThree();
  const dir = mkdtempSync(join(tmpdir(), "seshat-chain-"));
  try {
    writeFileSync(join(dir, "v0.json"), JSON.stringify(versions[0]));
    writeFileSync(join(dir, "v2.json"), JSON.stringify(versions[2]));
    const run = runCli(["chain", "verify", dir]);
    assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
    assert.match(run.stdout, /^CHAIN {5}refused$/m);
    assert.match(run.stdout, /^PROBLEM {3}1 version\(s\) do not link into this chain/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("two files with the same passport_hash are one version, and the chain says how many it collapsed", async () => {
  const { versions } = await chainOfThree();
  const [first, second, third] = versions as [PassportEnvelope, PassportEnvelope, PassportEnvelope];
  // The same version supplied twice: a renewal that changes no layer payload hashes the same as the
  // version before it, and the chain cannot tell the two files apart. It counts them once.
  const verdict = verifyPassportChain([first, first, second, third]);
  assert.equal(verdict.valid, true, verdict.problems.join("; "));
  assert.equal(verdict.versions.length, 3, "the duplicated version is counted once");
  assert.deepEqual(verdict.duplicates, [verdict.versions[0]!.passportHash]);
  assert.equal(verdict.root, chainMerkleRoot(verdict.versions.map((version) => version.passportHash)));
});

test("a fully disclosed selective version has the same hash in chain and ordinary verification", async () => {
  const passport = await firstVersion(generateAgentIdentity(), true);
  const ordinary = await verifyBound(passport, { now: NOW, allowUncheckedRevocation: true });
  assert.equal(ordinary.checks.find((check) => check.id === "passport-hash")?.status, "pass");
  const chain = verifyPassportChain([passport]);
  assert.equal(chain.valid, true, chain.problems.join("; "));
  assert.equal(chain.root, ordinary.passportHash);
});

for (const fixture of ["missing disclosure", "malformed disclosure", "unreadable credential"] as const) {
  test(`a chain refuses a version whose materialization has a ${fixture}`, async () => {
    const passport = await firstVersion(generateAgentIdentity(), true);
    const key = "C2_technical_qualifications";
    const parsed = parseSdJwt(passport.credentials[key]!);
    passport.credentials[key] = fixture === "unreadable credential" ? "not a credential" : serializeSdJwt({
      issuerJwt: parsed.issuerJwt,
      disclosures: fixture === "missing disclosure" ? parsed.disclosures.slice(1) : ["bm90LWEtZGlzY2xvc3VyZQ"],
    });
    const result = verifyPassportChain([passport]);
    assert.equal(result.valid, false);
    assert.equal(result.root, null);
    assert.match(result.problems.join("; "), /version 0.*C2_technical_qualifications/);
  });
}

test("a recovery key appended after issuance breaks the chain", async () => {
  const identity = generateAgentIdentity();
  const first = await firstVersion(identity);
  const later = new Date(NOW.getTime() + HOUR);
  // The C1 the renewal carries, with a recovery key added that the first version never declared.
  // Only the subject signs C1, so nothing in one passport refuses this; the history does.
  const withRecovery = sampleC1(identity, SAMPLE_SCRIBE, later);
  const second = await renewPassport({
    previous: first,
    c1: {
      ...withRecovery,
      cryptographic_keys: {
        ...withRecovery.cryptographic_keys,
        recovery_key: { type: "Ed25519VerificationKey2020", public_key_multibase: identity.keys.verification.publicKeyMultibase },
      },
    },
    identity,
    now: later,
  });

  const verdict = verifyPassportChain([first, second]);
  assert.equal(verdict.valid, false);
  assert.match(verdict.problems.join(" "), /declared at issuance, never added to a live DID/);

  // The same two versions without the added key form a chain, so the refusal is the key and not the
  // renewal.
  const clean = await renewPassport({
    previous: first,
    c1: sampleC1(identity, SAMPLE_SCRIBE, later),
    identity,
    now: later,
  });
  assert.equal(verifyPassportChain([first, clean]).valid, true);
});
