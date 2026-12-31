// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `seshat present` from the terminal: make one, then check it as the verifier it was made for.
 */

import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  keyFileFromIdentity,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
// A presentation of a bound passport carries the binding, so the command that checks it is given the key - which is
// what a verifier that trusts one registry holds. (SECURITY: F1, F5)
const REGISTRY = await registryBindingFixture(NOW);
const CLI = join(process.cwd(), "dist", "src", "cli.js");

function run(args: string[]): { status: number; out: string; err: string } {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  return { status: result.status ?? -1, out: result.stdout, err: result.stderr };
}

async function writeFixtures(dir: string): Promise<{ passport: PassportEnvelope; keysPath: string }> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingForKey(identity.did, identity.keys.verification.publicKeyMultibase),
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
        selective: ["declared_capabilities", "base_model_disclosure"],
        required: ["declared_capabilities"],
      },
    ],
  });
  const keysPath = join(dir, "keys.json");
  writeFileSync(keysPath, JSON.stringify(keyFileFromIdentity(identity), null, 2));
  writeFileSync(join(dir, "passport.json"), JSON.stringify(passport, null, 2));
  return { passport, keysPath };
}

test("present from the terminal, then check it as the verifier it was made for", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-present-"));
  try {
    const { keysPath } = await writeFixtures(dir);
    const made = run([
      "present",
      "--keys", keysPath,
      "--passport", join(dir, "passport.json"),
      "--aud", "did:seshat:verifier", "--nonce", "test-challenge",
      "--disclose", "C1_core_identity:;C2_technical_qualifications:declared_capabilities",
      "--out", join(dir, "presentation.json"),
    ]);
    assert.equal(made.status, 0, made.err);
    assert.match(made.out, /presentation\s+/);

    const document = JSON.parse(readFileSync(join(dir, "presentation.json"), "utf8")) as { layers: Record<string, string> };
    assert.ok(document.layers.C2_technical_qualifications?.includes("~"), "the presented layer is an SD-JWT");

    const keyPath = join(dir, "registry-key.json");
    writeFileSync(keyPath, JSON.stringify(REGISTRY.assertionJwk));
    const checked = run(["present", "--presentation", join(dir, "presentation.json"), "--aud", "did:seshat:verifier", "--nonce", "test-challenge", "--registry-key", `${REGISTRY.registryDid}=${keyPath}`, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(checked.status, 0, `${checked.out}\n${checked.err}`);
    assert.match(checked.out, /PRESENTATION {2}valid/);

    const wrongAudience = run(["present", "--presentation", join(dir, "presentation.json"), "--aud", "did:seshat:someone-else", "--nonce", "test-challenge", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(wrongAudience.status, 1, "a presentation checked by a verifier it was not made for is refused");
    assert.match(wrongAudience.out, /rather than this verifier/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("present refuses to make a binding that names nobody", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-present-"));
  try {
    const { keysPath } = await writeFixtures(dir);
    const run1 = run([
      "present",
      "--keys", keysPath,
      "--passport", join(dir, "passport.json"),
      "--disclose", "C2_technical_qualifications:declared_capabilities",
    ]);
    assert.equal(run1.status, 1);
    assert.match(run1.err, /needs --aud/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
