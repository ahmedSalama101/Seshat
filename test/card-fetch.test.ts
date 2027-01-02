// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A third party fetches an issuer's card from the registry that holds it.
 *
 * A verifier holding only a passport cannot check a layer whose issuer it holds no card for, and the card is the
 * issuer's own C1 which its registry serves at `/card/<did>`. This is the command that turns "no issuer card" into
 * a file `--trusted-cards` reads, with no hand-written HTTP in between. Found by walking the outsider path.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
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
  verifyRegistryCard,
} from "../src/index.js";
import { CLI, workspace } from "./fixtures/cli.js";
import { spawnForTest, waitForChildForTest } from "./fixtures/io.js";
import { startRegistryForTest } from "./fixtures/io.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function registeredAgent(registry: Awaited<ReturnType<typeof startRegistryForTest>>) {
  const client = new RegistryClient(registry.url);
  const agent = generateAgentIdentity();
  const reserved = await client.reserve(agent.did, { identity: agent, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(agent, SAMPLE_SCRIBE, NOW),
        issuerDid: agent.did,
        issuerRole: "agent",
        issuerKey: agent.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, agent, NOW);
  const registered = await client.register({ passport, didDocument: document, identity: agent });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return agent;
}

test("the card a registry serves for a DID it holds is that DID's own, and it verifies", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-card-fetch-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => NOW });
  try {
    const agent = await registeredAgent(registry);
    const client = new RegistryClient(registry.url);
    const card = await client.card(agent.did);
    assert.equal(card.did, agent.did);
    const verified = await verifyRegistryCard(card.c1_credential, agent.did);
    assert.equal(verified.valid, true, `the served card did not verify: ${verified.errors.join("; ")}`);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a registry that does not hold the DID refuses, and says so", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-card-fetch-miss-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => NOW });
  try {
    const stranger = generateAgentIdentity();
    const client = new RegistryClient(registry.url);
    await assert.rejects(() => client.card(stranger.did), /does not serve a card for did:seshat:/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("seshat card fetch writes the file --trusted-cards reads, and refuses a DID the registry does not hold", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-card-cli-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => NOW });
  const work = workspace();
  try {
    const agent = await registeredAgent(registry);
    const out = join(work, "guild.card.json");
    // Asynchronously: the registry this test talks to lives in this process, and a synchronous spawn would block
    // the event loop it answers on.
    type Piped = { stdout: { on: (event: string, listener: (chunk: Buffer) => void) => void } | null; stderr: { on: (event: string, listener: (chunk: Buffer) => void) => void } | null };
    const run = (args: string[]): Piped => spawnForTest(process.execPath, [CLI, ...args]) as unknown as Piped;
    const child = run(["card", "fetch", "--registry", registry.url, "--did", agent.did, "--out", out]);
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
    child.stderr?.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    const status = await waitForChildForTest(child as never);
    assert.equal(status, 0, stdout + stderr);
    const written = JSON.parse(readFileSync(out, "utf8")) as { did: string; c1_credential: string };
    assert.equal(written.did, agent.did);
    assert.equal((await verifyRegistryCard(written.c1_credential, agent.did)).valid, true);

    const stranger = generateAgentIdentity();
    const refusedChild = run(["card", "fetch", "--registry", registry.url, "--did", stranger.did, "--out", join(work, "none.json")]);
    let refusedErr = "";
    refusedChild.stderr?.on("data", (chunk: Buffer) => { refusedErr += chunk.toString(); });
    const refusedStatus = await waitForChildForTest(refusedChild as never);
    assert.notEqual(refusedStatus, 0, "fetching a DID the registry does not hold must fail");
    assert.match(refusedErr, /does not serve a card/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(work, { recursive: true, force: true });
  }
});
