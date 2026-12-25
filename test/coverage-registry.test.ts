// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Coverage over the population a registry holds (R-096).
 *
 * R-096 asks what fraction of the network holds a full passport, and the honest answer needs a
 * population. The registry has one - the DIDs it registered - and it records what each passport carried
 * at registration. These tests hold the three things that make the number worth printing: a C1-only
 * agent counts as a gap, a record written before the list was kept counts as a gap rather than as a full
 * passport, and Gate 3 is reported as unmeasured rather than failed.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  registryCoverage,
  sampleC1,
  SAMPLE_SCRIBE,
  statusEntry,
  type LayerKey,
} from "../src/index.js";
import { startRegistryForTest } from "./fixtures/io.js";
import { RegistryStore } from "../src/registry.js";

const NOW = new Date("2026-12-23T06:00:00.000Z");

const FULL: LayerKey[] = [
  "C1_core_identity",
  "C2_technical_qualifications",
  "C3_security_record",
  "C4_economic_reputation",
  "C5_affiliations",
  "C6_scientific_record",
  "C7_live_operational",
];

test("a C1-only agent is a gap, and the report names it", () => {
  const report = registryCoverage(
    [
      { did: "did:seshat:full", layers: FULL },
      { did: "did:seshat:partial", layers: ["C1_core_identity"] },
    ],
    { population: "the DIDs registered here" },
  );
  assert.equal(report.total, 2);
  assert.equal(report.full, 1);
  assert.equal(report.coverage, 0.5);
  assert.equal(report.meets_threshold, false, "50% is not R-096's 95%");
  assert.deepEqual(report.gaps, ["did:seshat:partial"]);
  assert.match(report.population, /the DIDs registered here/);
});

test("a record with no layer list is a gap, not an assumed full passport", () => {
  const report = registryCoverage([{ did: "did:seshat:old" }, { did: "did:seshat:full", layers: FULL }], {
    population: "the DIDs registered here",
  });
  assert.equal(report.full, 1);
  assert.deepEqual(report.gaps, ["did:seshat:old"], "a record written before the list was kept cannot be counted as full");
});

test("Gate 3 is reported as not measured, because a registry does not know which agents are core", () => {
  const report = registryCoverage([{ did: "did:seshat:full", layers: FULL }], { population: "the DIDs registered here" });
  assert.equal(report.coverage, 1);
  assert.equal(report.meets_threshold, true);
  assert.equal(report.gate3_met, false);
  assert.ok(report.not_measured.some((entry) => /Gate 3 is not measured here rather than failed/.test(entry)));
});

test("the registry records the layers a passport carried, and the report reads them back", () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-coverage-"));
  try {
    const store = new RegistryStore({ dir });
    const register = (did: string, layers?: LayerKey[]) =>
      store.register({
        did,
        kind: "agent",
        passportHash: "0".repeat(64),
        credentialsHash: "1".repeat(64),
        c1Credential: "header.payload.signature",
        didDocument: { id: did, verificationMethod: [] } as unknown as Parameters<typeof store.register>[0]["didDocument"],
        ...(layers !== undefined ? { layers } : {}),
        now: NOW,
      });
    register("did:seshat:full", FULL);
    register("did:seshat:partial", ["C1_core_identity"]);
    register("did:seshat:silent");

    const report = registryCoverage(store.all(), { population: "the DIDs registered here" });
    assert.equal(report.total, 3);
    assert.equal(report.full, 1);
    assert.deepEqual(report.gaps.sort(), ["did:seshat:partial", "did:seshat:silent"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the registry answers /coverage over the DIDs it registered", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-coverage-route-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => NOW });
  try {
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

    const response = await fetch(`${registry.url}/coverage`);
    assert.equal(response.status, 200);
    const report = (await response.json()) as { total: number; full: number; gaps: string[]; coverage: number | null };
    assert.equal(report.total, 1);
    assert.equal(report.full, 0, "a C1-only passport is not a full one");
    assert.deepEqual(report.gaps, [agent.did]);
    assert.equal(report.coverage, 0);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
