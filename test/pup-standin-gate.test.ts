// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The stand-in prover and verifier, and the two switches that reach them (R-063, aggressive review: N6).
 *
 * The suite registers agents in hundreds of places and a real proof costs seconds, so a test process runs with a
 * stand-in that returns a proof-shaped string and accepts exactly that string. The danger is the environment: a
 * single `SESHAT_TEST_PUP=1` that leaked into a deployed process would be a registry admitting agents on a proof
 * nothing checked. These tests hold the two things that stop it: a second explicit acknowledgement, without which
 * the stand-in is not installed at all, and a warning on every start that uses it.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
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
  type AgentIdentity,
} from "../src/index.js";
import { testStandInProver } from "../src/registry.js";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";

const NOW = new Date("2026-12-26T06:00:00.000Z");

/** Collect what a block of work writes to stderr, and put the stream back afterwards. */
async function captureStderr<T>(body: (lines: string[]) => Promise<T>): Promise<{ result: T; lines: string[] }> {
  const lines: string[] = [];
  const original = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    return { result: await body(lines), lines };
  } finally {
    process.stderr.write = original;
  }
}

async function withSwitches<T>(
  switches: { test: string | undefined; acknowledged: string | undefined; nodeEnv: string | undefined },
  body: () => Promise<T>,
): Promise<T> {
  const saved = {
    test: process.env.SESHAT_TEST_PUP,
    acknowledged: process.env.SESHAT_TEST_PUP_ACKNOWLEDGED,
    nodeEnv: process.env.NODE_ENV,
  };
  const set = (key: string, value: string | undefined) => {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  };
  set("SESHAT_TEST_PUP", switches.test);
  set("SESHAT_TEST_PUP_ACKNOWLEDGED", switches.acknowledged);
  set("NODE_ENV", switches.nodeEnv);
  try {
    return await body();
  } finally {
    set("SESHAT_TEST_PUP", saved.test);
    set("SESHAT_TEST_PUP_ACKNOWLEDGED", saved.acknowledged);
    set("NODE_ENV", saved.nodeEnv);
  }
}

/** A registry with no verifier of its own, so the only way one can appear is the environment. */
async function withBareRegistry<T>(
  body: (registry: { url: string; listId: string }, warnings: string[]) => Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-standin-"));
  const captured: { result: T; lines: string[] } = await captureStderr<T>(async (lines) => {
    // The fixture installs its own verifier by default; `undefined` here is what leaves the choice to the switches.
    const registry = await startRegistryServer({
      dir,
      port: 0,
      now: () => NOW,
      pupProofVerifier: undefined,
      allowFixturePupVerifier: false,
    });
    try {
      return await body(registry, lines);
    } finally {
      await registry.close();
    }
  });
  rmSync(dir, { recursive: true, force: true });
  return captured.result;
}

async function registrationFor(registry: { url: string; listId: string }, identity: AgentIdentity) {
  const client = new RegistryClient(registry.url, { pupProver: testStandInProver });
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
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
        credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  return { client, passport, document };
}

test("SESHAT_TEST_PUP=1 on its own installs nothing: the registry still refuses to admit anyone", async () => {
  await withSwitches({ test: "1", acknowledged: undefined, nodeEnv: "test" }, async () =>
    withBareRegistry(async (registry, warnings) => {
      const identity = generateAgentIdentity();
      const { client, passport, document } = await registrationFor(registry, identity);
      const answer = await client.register({ passport, didDocument: document, identity, now: NOW });
      assert.equal(answer.status, 503, JSON.stringify(answer.body));
      assert.match(String((answer.body as { error?: string }).error), /no verifier for a proof of unique possession/);
      assert.deepEqual(
        warnings.filter((line) => line.includes("pup-stand-in-in-use")),
        [],
        "a switch that installs nothing must not claim the stand-in is in use",
      );
    }),
  );
});

test("the second switch installs the stand-in, and the start says so on stderr", async () => {
  await withSwitches({ test: "1", acknowledged: "yes", nodeEnv: "test" }, async () =>
    withBareRegistry(async (registry, warnings) => {
      const identity = generateAgentIdentity();
      const { client, passport, document } = await registrationFor(registry, identity);
      const answer = await client.register({ passport, didDocument: document, identity, now: NOW });
      assert.equal(answer.status, 201, JSON.stringify(answer.body));
      const said = warnings.filter((line) => line.includes("pup-stand-in-in-use"));
      assert.equal(said.length, 1, `one warning per start, not one per request: ${JSON.stringify(warnings)}`);
      const parsed = JSON.parse(said[0]!.trim()) as { level: string; detail: string };
      assert.equal(parsed.level, "warn");
      assert.match(parsed.detail, /a proof it accepts is not a proof/);
    }),
  );
});

test("both switches in production still install nothing", async () => {
  await withSwitches({ test: "1", acknowledged: "yes", nodeEnv: "production" }, async () =>
    withBareRegistry(async (registry, warnings) => {
      const identity = generateAgentIdentity();
      const { client, passport, document } = await registrationFor(registry, identity);
      const answer = await client.register({ passport, didDocument: document, identity, now: NOW });
      assert.equal(answer.status, 503, JSON.stringify(answer.body));
      assert.deepEqual(warnings.filter((line) => line.includes("pup-stand-in-in-use")), []);
    }),
  );
});
