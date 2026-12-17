// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What bounds a reservation.
 *
 * A reservation is a write that spends a bit of a bounded list, and it used to be open. The right fix
 * is a signed reservation, and that is available (`requireSignedReservations`); these tests hold both
 * the signature path and the bound that applies when it is off: the reservation cap and the per-client
 * rate limit, neither of which a caller can talk its way past.
 */

import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { reservationCardLabelProblem } from "../src/registry-auth.js";
import { generateAgentIdentity, RegistryClient } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

test("by default the registry refuses an unsigned reservation and accepts a signed one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-reserve-signed-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const unsigned = await client.reserve(identity.did);
    assert.equal(unsigned.status, 401, "a reservation with nothing to bind it is refused");
    assert.match(JSON.stringify(unsigned.body), /signed by the key its C1 names/);

    const signed = await client.reserve(identity.did, { identity, now: NOW });
    assert.equal(signed.status, 200, JSON.stringify(signed.body));
    assert.equal(typeof signed.body.status_list_index, "number");
    const { AUTHORITY } = await import("../src/registry-auth.js");
    assert.match(AUTHORITY["POST /status/reserve"]?.description ?? "", /signed by default/i);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reservation card labels must match both the request DID and the verified key fragment", () => {
  const did = generateAgentIdentity().did;
  const differentDID = generateAgentIdentity().did;
  const fragment = "verification-1";
  const layer = { did, cryptographic_keys: { verification_key: { key_id: fragment } } };
  assert.equal(reservationCardLabelProblem(layer, did, fragment), null);
  assert.match(reservationCardLabelProblem({ ...layer, did: differentDID }, did, fragment) ?? "", /C1 layer DID/);
  assert.match(reservationCardLabelProblem(layer, did, "verification-2") ?? "", /verification key ID/);
  assert.match(reservationCardLabelProblem({ did }, did, fragment) ?? "", /verification key ID/);
});

test("an unsigned burst is bounded by the reservation cap, not by politeness", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-reserve-cap-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    maxRegistrations: 3,
    rateLimit: false,
    // The fallback path is what this test is about: with the signed default on, an unsigned
    // reservation is refused before the cap is ever reached.
    requireSignedReservations: false,
  });
  try {
    const client = new RegistryClient(registry.url);
    const statuses: number[] = [];
    for (let index = 0; index < 5; index += 1) {
      statuses.push((await client.reserve(generateAgentIdentity().did)).status);
    }
    assert.equal(statuses.filter((status) => status === 200).length, 3, `only the cap is handed out: ${statuses.join(",")}`);
    assert.ok(
      statuses.slice(3).every((status) => status === 507),
      `past the cap every reservation is refused with 507: ${statuses.join(",")}`,
    );
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the per-client rate limit refuses a burst before the cap is reached", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-reserve-rate-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    maxRegistrations: 1000,
    rateLimit: { max: 3, windowMs: 60_000 },
    requireSignedReservations: false,
  });
  try {
    const client = new RegistryClient(registry.url);
    const statuses: number[] = [];
    for (let index = 0; index < 6; index += 1) {
      statuses.push((await client.reserve(generateAgentIdentity().did)).status);
    }
    assert.ok(statuses.includes(429), `a burst is rate-limited: ${statuses.join(",")}`);
    assert.ok(
      statuses.filter((status) => status === 200).length <= 3,
      `no more than the window allows gets through: ${statuses.join(",")}`,
    );
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
