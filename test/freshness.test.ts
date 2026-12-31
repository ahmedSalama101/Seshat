// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Revocation freshness: the verifier's own policy, not the issuer's expiry.
 *
 * A status list carries its own `exp`, and until now that was the only limit on how old a
 * list a verifier would accept. That is the issuer deciding how stale an answer the relying
 * party must live with, which is backwards: the party taking the risk is the one that gets to
 * say "no older than ten minutes". These tests prove the rule exists, that it refuses a list
 * that is inside its own validity window but too old for the policy, and that it does not
 * refuse a list that is fresh.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  issueRegistryBinding,
  publicJwkFromMultibase,
  cardsFromPassports,
  generateAgentIdentity,
  issueStatusListCredential,
  MemoryStatusListFetcher,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyPassport,
  verifyStatusListCredential,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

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
    // A caller that bound its key to another registry keeps its own binding: overriding it would sign nothing that
    // matches the home it named, and the refusal would read as a bad signature rather than a mismatched registry.
    ...(options.registryBinding !== undefined || registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: { ...BINDING_KEYS, ...(options.registryBindingKeys ?? {}) } });
}
const TWO_HOURS_AGO = new Date(NOW.getTime() - 2 * 60 * 60 * 1000);

interface Fixture {
  issuer: AgentIdentity;
  listId: string;
  credential: string;
  cards: Record<string, string>;
  /** The issuer's assertion key, which is what a binding it signed is checked against. */
  bindingKeys: Record<string, Record<string, unknown>>;
}

/**
 * A list published two hours ago that is still inside its own 24-hour validity window: the
 * exact case a freshness policy exists for.
 */
async function staleButValidList(): Promise<Fixture> {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({
      serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    revoked: [],
    now: TWO_HOURS_AGO,
    validForSeconds: 24 * 60 * 60,
  });
  const issuerPassport = await assemble({
    subjectDid: issuer.did,
    now: TWO_HOURS_AGO,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, TWO_HOURS_AGO),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  return {
    issuer,
    listId,
    credential,
    cards: cardsFromPassports(issuerPassport),
    bindingKeys: { [issuer.did]: publicJwkFromMultibase(issuer.keys.assertion.publicKeyMultibase) as unknown as Record<string, unknown> },
  };
}

async function passportAgainst(fixture: Fixture): Promise<PassportEnvelope> {
  const subject = generateAgentIdentity();
  return await assemble({
    subjectDid: subject.did,
    // The list's issuer is the home registry, so the binding has to be that issuer's - `assemble` binds with the
    // fixture registry instead, and a binding from another registry is a refusal by name.
    homeRegistry: fixture.issuer.did,
    registryBinding: (
      await issueRegistryBinding({
        registryDid: fixture.issuer.did,
        registryKey: fixture.issuer.keys.assertion,
        did: subject.did,
        verificationKeyMultibase: subject.keys.verification.publicKeyMultibase,
        verificationKeyId: `${subject.did}#${subject.keys.verification.publicKeyMultibase}`,
        statusIndex: 0,
        statusList: fixture.listId,
        now: NOW,
        expiresAt: new Date(NOW.getTime() + 90 * 86400 * 1000),
      })
    ).compact,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
        credentialStatus: statusEntry(fixture.listId, 0),
      },
    ],
  });
}

test("a list that is inside its own validity window is refused when the verifier's policy says it is too old", async () => {
  const fixture = await staleButValidList();

  // No policy: the list's own exp is the only limit, so a two-hour-old list is accepted.
  const noPolicy = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
  });
  assert.equal(noPolicy.valid, true, noPolicy.errors.join("\n"));
  assert.equal(noPolicy.list?.ageSeconds, 2 * 60 * 60, "the list's age is reported, not just its expiry");

  // A ten-minute policy: the same list is stale, and the reason names the numbers.
  const strict = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
    maxAgeSeconds: 10 * 60,
  });
  assert.equal(strict.valid, false);
  assert.equal(strict.list, null, "a list that fails its freshness check is not used at all");
  const reason = strict.errors.join("\n");
  assert.match(reason, /stale/);
  assert.match(reason, /7200s old/);
  assert.match(reason, /no older than 600s/);

  // A three-hour policy: the same list passes, so the rule is the number, not the list.
  const relaxed = await verifyStatusListCredential({
    credential: fixture.credential,
    ctx: { cards: fixture.cards },
    now: NOW,
    maxAgeSeconds: 3 * 60 * 60,
  });
  assert.equal(relaxed.valid, true, relaxed.errors.join("\n"));
});

test("a passport is invalid when its status list is stale by the verifier's policy", async () => {
  const fixture = await staleButValidList();
  const passport = await passportAgainst(fixture);
  const fetcher = new MemoryStatusListFetcher({ [fixture.listId]: fixture.credential });
  const withCards: PassportEnvelope = { ...passport, issuers: fixture.cards };

  const withoutPolicy = await verifyBound(withCards, {
    statusLists: fetcher,
    now: NOW,
    registryBindingKeys: fixture.bindingKeys,
  });
  assert.equal(withoutPolicy.valid, true, withoutPolicy.errors.join("\n"));

  const withPolicy = await verifyBound(withCards, {
    statusLists: fetcher,
    now: NOW,
    registryBindingKeys: fixture.bindingKeys,
    maxStatusListAgeSeconds: 10 * 60,
  });
  assert.equal(withPolicy.valid, false);
  const layerErrors = withPolicy.layers.flatMap((layer) => layer.errors);
  assert.ok(
    layerErrors.some((error) => /status-list: status list .* is stale/.test(error)),
    layerErrors.join("\n"),
  );
  assert.ok(
    withPolicy.checks.some((check) => check.id === "status-lists" && check.status === "fail"),
    "the passport-level reading fails too, not only the layer",
  );
});

test("a fresh list passes a strict policy, so the rule does not simply refuse everything", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: new Date(NOW.getTime() - 30 * 1000),
    validForSeconds: 24 * 60 * 60,
  });
  const issuerPassport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  const verdict = await verifyStatusListCredential({
    credential,
    ctx: { cards: cardsFromPassports(issuerPassport) },
    now: NOW,
    maxAgeSeconds: 10 * 60,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.list?.ageSeconds, 30);
});

test("a policy that is not a positive number of seconds is a configuration error, not a pass", async () => {
  const fixture = await staleButValidList();
  for (const broken of [0, -60, Number.NaN]) {
    const verdict = await verifyStatusListCredential({
      credential: fixture.credential,
      ctx: { cards: fixture.cards },
      now: NOW,
      maxAgeSeconds: broken,
    });
    assert.equal(verdict.valid, false, `maxAgeSeconds=${String(broken)} must not pass`);
    assert.match(verdict.errors.join("\n"), /freshness policy is not a positive number of seconds/);
  }
});

test("a list that is not valid yet is refused", async () => {
  const fixture = await staleButValidList();
  const future = await issueStatusListCredential({ serial: 1,
    issuerDid: fixture.issuer.did,
    issuerKey: fixture.issuer.keys.verification,
    id: fixture.listId,
    size: 64,
    now: new Date(NOW.getTime() + 60 * 60 * 1000),
    validForSeconds: 24 * 60 * 60,
  });
  const verdict = await verifyStatusListCredential({
    credential: future,
    ctx: { cards: fixture.cards },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("\n"), /not valid until/);
});
