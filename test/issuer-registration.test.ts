// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * An issuer can register as an issuer (R-005, R-023).
 *
 * The possession proof is signed while the DID document is built, and it states what the registration is for. The
 * CLI built that document without the kind, so `registry register --kind issuer --role guild` always carried a
 * proof for an agent registration and the registry refused it by name - which meant the party the protocol calls a
 * third party (a guild, a guard, a registry) could not register at all. Found by walking the outsider path.
 */

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
} from "../src/index.js";
import { CLI, workspace } from "./fixtures/cli.js";
import { spawnForTest, startRegistryForTest, waitForChildForTest } from "./fixtures/io.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

type Piped = {
  stdout: { on: (event: string, listener: (chunk: Buffer) => void) => void } | null;
  stderr: { on: (event: string, listener: (chunk: Buffer) => void) => void } | null;
};

async function run(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  // The registry this test talks to is the fixture one, whose verifier accepts the stand-in proof: the CLI has to
  // be told to make one, or it would prove for real and the fixture would refuse a proof it cannot check.
  const child = spawnForTest(process.execPath, [CLI, ...args], {
    env: { ...process.env, SESHAT_TEST_PUP: "1", SESHAT_TEST_PUP_ACKNOWLEDGED: "yes", NODE_ENV: "test" },
  }) as unknown as Piped;
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
  child.stderr?.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
  const status = await waitForChildForTest(child as never);
  return { status, stdout, stderr };
}

test("a guild registers as an issuer through the CLI", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-issuer-"));
  // The wall clock, not the frozen one: this test drives the CLI, whose process cannot be told a test's instant,
  // and a reservation is signed at the moment it is made.
  const registry = await startRegistryForTest({ dir, port: 0 });
  const work = workspace();
  try {
    const keys = join(work, "guild");
    mkdirSync(keys, { recursive: true });
    const keyed = await run(["keygen", "--out", keys]);
    assert.equal(keyed.status, 0, keyed.stdout + keyed.stderr);
    const identity = JSON.parse(readFileSync(join(keys, "agent.keys.json"), "utf8")) as { did: string };
    const status = await run(["registry", "status-entry", "--keys", join(keys, "agent.keys.json"), "--out", join(work, "status.json"), "--url", registry.url]);
    assert.equal(status.status, 0, status.stdout + status.stderr);
    const draft = join(process.cwd(), "quickstart", "passport.draft.json");
    const issued = await run(["issue", "--keys", join(keys, "agent.keys.json"), "--draft", draft, "--status", join(work, "status.json"), "--out", join(work, "passport.json")]);
    assert.equal(issued.status, 0, issued.stdout + issued.stderr);
    const registered = await run([
      "registry", "register", "--url", registry.url,
      "--passport", join(work, "passport.json"), "--keys", join(keys, "agent.keys.json"),
      "--kind", "issuer", "--role", "guild",
    ]);
    assert.equal(registered.status, 0, registered.stdout + registered.stderr);
    assert.match(registered.stdout, /"registered": true/);
    assert.match(registered.stdout, /"kind": "issuer"/);
    assert.ok(identity.did.startsWith("did:seshat:"));
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(work, { recursive: true, force: true });
  }
});

test("a possession proof signed for an agent registration does not authorise an issuer one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-issuer-negative-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => NOW });
  try {
    const client = new RegistryClient(registry.url);
    const guild = generateAgentIdentity();
    const reserved = await client.reserve(guild.did, { identity: guild, now: NOW });
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: guild.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(guild, SAMPLE_SCRIBE, NOW),
          issuerDid: guild.did,
          issuerRole: "agent",
          issuerKey: guild.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    // The document's possession proof is signed for an agent registration; asking the registry to take it as an
    // issuer registration is the mismatch, and the refusal names both sides.
    const document = await didDocumentForRegistration(passport, guild, NOW);
    const refused = await client.register({ passport, didDocument: document, identity: guild, kind: "issuer", issuerRole: "guild" });
    assert.notEqual(refused.status, 201, JSON.stringify(refused.body));
    assert.match(JSON.stringify(refused.body), /authorises a agent registration, not a issuer one/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
