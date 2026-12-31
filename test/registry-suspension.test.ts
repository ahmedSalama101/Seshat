// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A suspension the registry imposes, and the lift it records (SPEC §12.58, R-099).
 *
 * The registry had two states and both were one-way: revoked and deactivated. R-099 asks a passport's
 * transparency surface to suspend an agent that stops disclosing, and a suspension that cannot be lifted is
 * a revocation wearing another name - so this holds the third state, the record of who lifted it, and the
 * MTP sweep that imposes and lifts it.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  decodeLayerCredential,
  publicJwkFromMultibase,
  didDocumentForRegistration,
  HttpStatusListFetcher,
  issueDelegationGrant,
  verifyDelegationGrant,
  verifyPassport,
  generateAgentIdentity,
  previousQuarter,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  type DidDocument,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-suspension-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

interface Registered {
  did: string;
  passport: PassportEnvelope;
  document: DidDocument;
  identity: ReturnType<typeof generateAgentIdentity>;
}

/** The registry's assertion key, as a verifier that pinned it would hold it. */
function bindingKeysFrom(c1Credential: string): Record<string, Record<string, unknown>> {
  const layer = decodeLayerCredential(c1Credential).layer as {
    did: string;
    cryptographic_keys: { assertion_key: { public_key_multibase: string } };
  };
  return {
    [layer.did]: publicJwkFromMultibase(layer.cryptographic_keys.assertion_key.public_key_multibase) as unknown as Record<string, unknown>,
  };
}

/** The binding as a relying party reads it: the registry publishes it at `/did/seshat/<id>/binding`. */
function bindingFetcherFor(registry: RunningRegistry) {
  return async (input: { did: string; homeRegistry: string }): Promise<string | null> => {
    if (input.homeRegistry !== registry.registryDid) return null;
    const response = await fetch(`${registry.url}/did/seshat/${input.did.slice("did:seshat:".length)}/binding`);
    if (!response.ok) return null;
    return ((await response.json()) as { binding?: string }).binding ?? null;
  };
}

async function registered(registry: RunningRegistry): Promise<Registered> {
  const identity = generateAgentIdentity();
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const response = await new RegistryClient(registry.url).register({ passport, didDocument: document, identity });
  assert.equal(response.status, 201, JSON.stringify(response.body));
  return { did: identity.did, passport, document, identity };
}

async function adminToken(dir: string): Promise<string> {
  return readFileSync(join(dir, "admin.token"), "utf8").trim();
}

/** The register's payload, read without checking its signature: these tests are about what it says. */
async function registerOf(url: string): Promise<{ iss: string; suspensions: { did: string; reason: string | null }[] }> {
  const response = await fetch(`${url}/suspensions`);
  assert.equal(response.status, 200);
  const jwt = await response.text();
  assert.equal(jwt.split(".").length, 3, "the register is a signed JWT, not a JSON body");
  return JSON.parse(Buffer.from(jwt.split(".")[1] as string, "base64url").toString("utf8")) as {
    iss: string;
    suspensions: { did: string; reason: string | null }[];
  };
}

function post(url: string, path: string, body: unknown, token?: string): Promise<Response> {
  return fetch(`${url}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token === undefined ? {} : { authorization: `Bearer ${token}` }) },
    body: JSON.stringify(body),
  });
}

test("a suspension is imposed, shows in the register, and is distinguishable from a revocation", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);

    const refused = await post(registry.url, "/suspend", { did: entry.did, reason: "no filing" });
    assert.equal(refused.status, 401, "a suspension needs the operator or an authority");

    const suspended = await post(registry.url, "/suspend", { did: entry.did, reason: "no filing" }, token);
    assert.equal(suspended.status, 200, JSON.stringify(await suspended.clone().json()));
    const body = (await suspended.json()) as { sanction: { suspended: boolean; since: string; reason: string; authority: string } };
    assert.equal(body.sanction.suspended, true);
    assert.equal(body.sanction.since, NOW.toISOString());
    assert.equal(body.sanction.reason, "no filing");

    const register = await registerOf(registry.url);
    assert.equal(register.iss, registry.registryDid, "the registry signs its own register");
    assert.equal(register.suspensions.length, 1);
    assert.equal(register.suspensions[0].did, entry.did);

    // The record is suspended, not revoked and not deactivated: three states, and a reader can tell them apart.
    const listed = ((await (await fetch(`${registry.url}/registry`)).json()) as { did: string; revoked: boolean; deactivated: boolean; sanction?: { suspended: boolean } }[]).find(
      (row) => row.did === entry.did,
    );
    assert.ok(listed !== undefined);
    assert.equal(listed.revoked, false);
    assert.equal(listed.deactivated, false);
    assert.equal(listed.sanction?.suspended, true);
  });
});

test("the lift is recorded - who, when and on what basis - and the record comes back", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);
    await post(registry.url, "/suspend", { did: entry.did, reason: "no filing" }, token);

    const lift = await post(registry.url, "/suspend/lift", { did: entry.did, basis: "filing" }, token);
    assert.equal(lift.status, 200, JSON.stringify(await lift.clone().json()));
    const body = (await lift.json()) as { sanction: { suspended: boolean; lifted_at: string; lifted_by: string; lifted_on: string } };
    assert.equal(body.sanction.suspended, false);
    assert.equal(body.sanction.lifted_at, NOW.toISOString());
    assert.equal(body.sanction.lifted_on, "filing");
    assert.equal(typeof body.sanction.lifted_by, "string");
    assert.ok(body.sanction.lifted_by.length > 0);

    // A second lift is refused: there is nothing to lift.
    const again = await post(registry.url, "/suspend/lift", { did: entry.did, basis: "filing" }, token);
    assert.equal(again.status, 409);
  });
});

test("a suspension cannot be imposed on a revoked or deactivated record, and one record cannot be suspended twice", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);
    assert.equal((await post(registry.url, "/suspend", { did: entry.did, reason: "first" }, token)).status, 200);
    const twice = await post(registry.url, "/suspend", { did: entry.did, reason: "second" }, token);
    assert.equal(twice.status, 409);
    assert.match(((await twice.json()) as { error: string }).error, /has not been lifted/);

    await new RegistryClient(registry.url).deactivate(entry.did, token, "gone");
    const onDeactivated = await post(registry.url, "/suspend", { did: entry.did, reason: "late" }, token);
    assert.equal(onDeactivated.status, 409);
  });
});

test("the MTP sweep suspends an agent that stopped filing, and a filing lifts it", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);
    const due = previousQuarter(NOW);

    const sweep = await post(registry.url, "/mtp/sweep", {}, token);
    assert.equal(sweep.status, 200, JSON.stringify(await sweep.clone().json()));
    const first = (await sweep.json()) as { suspended: string[]; lifted: string[] };
    assert.deepEqual(first.suspended, [entry.did], "an agent that never filed is suspended by the sweep");

    // Filing the quarter that is due lifts it, with the filing recorded as the basis.
    const filed = await post(registry.url, "/mtp", { did: entry.did, period: due }, token);
    assert.equal(filed.status, 200, JSON.stringify(await filed.clone().json()));
    const second = await (await post(registry.url, "/mtp/sweep", {}, token)).json() as { suspended: string[]; lifted: string[] };
    assert.deepEqual(second.lifted, [entry.did]);

    const register = await registerOf(registry.url);
    assert.equal(register.suspensions.length, 0);
  });
});

test("the sweep lifts only the sanction it imposed, not one an authority imposed for another reason", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);
    await post(registry.url, "/suspend", { did: entry.did, reason: "guard investigation" }, token);
    const due = previousQuarter(NOW);
    await post(registry.url, "/mtp", { did: entry.did, period: due }, token);

    const sweep = await (await post(registry.url, "/mtp/sweep", {}, token)).json() as { lifted: string[] };
    assert.deepEqual(sweep.lifted, [], "a form arriving does not clear somebody else's sanction");
    const register = await registerOf(registry.url);
    assert.equal(register.suspensions.length, 1);
  });
});

test("a suspension stops what the agent may do now, and touches nothing it did", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = await adminToken(dir);
    const card = (await (await fetch(`${registry.url}/card`)).json()) as { did: string; c1_credential: string };
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.c1_credential } };
    // The registry's own card is the key a binding is checked against, and the passport is homed here: pinning it is
    // what a relying party that trusts this registry does, and it keeps this test about the sanction. (F1, F5)
    const online = () =>
      verifyPassport(withCard, {
        statusLists: new HttpStatusListFetcher(),
        registryBindingKeys: bindingKeysFrom(card.c1_credential),
        registryBindingFetcher: bindingFetcherFor(registry),
        now: NOW,
      });

    // What the agent did before the sanction: a grant signed with its own key, naming a delegate and a scope.
    const delegate = generateAgentIdentity();
    const grant = await issueDelegationGrant({
      delegate: delegate.did,
      layer: "L2",
      scope: [{ resource: "ledger", action: "read" }],
      signer: {
        did: entry.did,
        keyId: `${entry.did}#${entry.identity.keys.verification.keyId}`,
        privateKeyJwk: entry.identity.keys.verification.privateKeyJwk as Record<string, unknown>,
      },
      now: NOW,
      expiresAt: new Date(NOW.getTime() + 30 * 86_400_000),
    });

    const before = await online();
    assert.equal(before.valid, true, before.errors.join("\n"));

    const suspended = await post(registry.url, "/suspend", { did: entry.did, reason: "no filing" }, token);
    assert.equal(suspended.status, 200, JSON.stringify(await suspended.clone().json()));

    // What it did still holds: the grant is checked against the principal's key and nothing else, so a sanction
    // imposed afterwards does not reach back and unwrite it.
    const grantVerdict = await verifyDelegationGrant(grant, {
      principalKeyJwk: entry.identity.keys.verification.publicKeyJwk as Record<string, unknown>,
      now: NOW,
    });
    assert.equal(grantVerdict.valid, true, grantVerdict.checks.map((check) => `${check.id}: ${check.detail}`).join("; "));

    // What it may do now does not: the passport's own status bit is set while the sanction holds, so a verifier
    // that consults the list treats the agent as not valid - which is what stops it acting.
    const during = await online();
    assert.equal(during.valid, false, "a suspended agent's passport still verified against the published list");
    assert.match(during.errors.join("; "), /status-list|revoked/i);

    // And the lift puts it back, which is the whole difference between a sanction and a revocation.
    const lifted = await post(registry.url, "/suspend/lift", { did: entry.did, basis: "filing" }, token);
    assert.equal(lifted.status, 200, JSON.stringify(await lifted.clone().json()));
    const after = await online();
    assert.equal(after.valid, true, after.errors.join("\n"));
  });
});
