// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Delegation: attribution, scope creep, revocation, sub-delegation, and a local hash-chained log
 * (SPEC §12.42, R-088).
 *
 * The property under test is that a party holding a grant and an action can say who acted, under what
 * authority, and whether the action was inside it - without asking the principal.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  assertSubDelegation,
  generateAgentIdentity,
  sha3_256Hex,
  issueDelegatedAction,
  issueDelegationGrant,
  LocalActionLog,
  readDelegationGrant,
  verifyDelegatedAction,
  verifyDelegationGrant,
  type Permission,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const EXPIRY = new Date("2026-12-21T09:00:00.000Z");
const SCOPE: Permission[] = [
  { resource: "treasury", action: "read" },
  { resource: "contracts", action: "commit" },
];

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

async function setup(overrides: { scope?: Permission[]; layer?: "L1" | "L2" | "L3" | "L4" } = {}) {
  const principal = party();
  const delegate = party();
  const grant = await issueDelegationGrant({
    delegate: delegate.did,
    layer: overrides.layer ?? "L3",
    scope: overrides.scope ?? SCOPE,
    signer: { did: principal.did, keyId: principal.keyId, privateKeyJwk: principal.privateKeyJwk },
    now: NOW,
    expiresAt: EXPIRY,
  });
  return { principal, delegate, grant };
}

test("an action inside the granted scope is attributable to the delegate and the grant", async () => {
  const { principal, delegate, grant } = await setup();
  const action = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "read" },
    signer: delegate,
    now: new Date("2026-12-15T09:00:00.000Z"),
  });
  const verdict = await verifyDelegatedAction({
    action,
    grant,
    principalKeyJwk: publicOf(principal.privateKeyJwk),
    delegateKeyJwk: publicOf(delegate.privateKeyJwk),
    now: new Date("2026-12-15T10:00:00.000Z"),
  });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.suspension_signal, false);
  assert.equal(verdict.claims?.iss, delegate.did);
  assert.equal(verdict.claims?.sub, principal.did);
  assert.ok(verdict.checks.every((check) => check.status === "pass"));
});

test("an action outside the scope is refused, and the refusal carries the suspension signal", async () => {
  const { principal, delegate, grant } = await setup();
  const action = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "withdraw" },
    signer: delegate,
    now: new Date("2026-12-15T09:00:00.000Z"),
  });
  const verdict = await verifyDelegatedAction({
    action,
    grant,
    principalKeyJwk: publicOf(principal.privateKeyJwk),
    delegateKeyJwk: publicOf(delegate.privateKeyJwk),
    now: new Date("2026-12-15T10:00:00.000Z"),
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.suspension_signal, true);
  const scope = verdict.checks.find((check) => check.id === "scope");
  assert.equal(scope?.status, "fail");
  assert.match(scope?.detail ?? "", /scope creep/);
});

test("an action cannot borrow a different grant's authority", async () => {
  const first = await setup();
  const second = await setup({ scope: [{ resource: "treasury", action: "read" }] });
  // Signed by first's delegate, but presented with second's grant: the binding is what catches it.
  const action = await issueDelegatedAction({
    grant: first.grant,
    action: { resource: "treasury", action: "read" },
    signer: first.delegate,
    now: new Date("2026-12-15T09:00:00.000Z"),
  });
  const verdict = await verifyDelegatedAction({
    action,
    grant: second.grant,
    principalKeyJwk: publicOf(second.principal.privateKeyJwk),
    delegateKeyJwk: publicOf(first.delegate.privateKeyJwk),
    now: new Date("2026-12-15T10:00:00.000Z"),
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks.find((check) => check.id === "binding")?.status, "fail");
});

test("an action signed by anyone but the delegate is refused", async () => {
  const { principal, delegate, grant } = await setup();
  const stranger = party();
  await assert.rejects(
    () =>
      issueDelegatedAction({
        grant,
        action: { resource: "treasury", action: "read" },
        signer: stranger,
        now: new Date("2026-12-15T09:00:00.000Z"),
      }),
    /the grant delegates to .* and this action is signed by/,
  );
  // And when the stranger signs the claims itself, verification refuses it.
  const action = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "read" },
    signer: delegate,
    now: new Date("2026-12-15T09:00:00.000Z"),
  });
  const verdict = await verifyDelegatedAction({
    action,
    grant,
    principalKeyJwk: publicOf(principal.privateKeyJwk),
    delegateKeyJwk: publicOf(stranger.privateKeyJwk),
    now: new Date("2026-12-15T10:00:00.000Z"),
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks[0]?.id, "signature");
});

test("an action dated after the grant expired is refused, however late it is checked", async () => {
  const { principal, delegate, grant } = await setup();
  const action = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "read" },
    signer: delegate,
    now: new Date("2026-12-22T09:00:00.000Z"),
  });
  const verdict = await verifyDelegatedAction({
    action,
    grant,
    principalKeyJwk: publicOf(principal.privateKeyJwk),
    delegateKeyJwk: publicOf(delegate.privateKeyJwk),
    now: new Date("2026-12-23T09:00:00.000Z"),
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks.find((check) => check.id === "window")?.status, "fail");
});

test("a revoked grant stops later actions and leaves earlier ones attributable", async () => {
  const { principal, delegate, grant } = await setup();
  const grantHash = sha3_256Hex(grant);
  const before = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "read" },
    signer: delegate,
    now: new Date("2026-12-15T09:00:00.000Z"),
  });
  const after = await issueDelegatedAction({
    grant,
    action: { resource: "treasury", action: "read" },
    signer: delegate,
    now: new Date("2026-12-17T09:00:00.000Z"),
  });
  const revocations = [{ grant_hash: grantHash, revoked_at: "2026-12-16T00:00:00.000Z" }];
  const keys = { principalKeyJwk: publicOf(principal.privateKeyJwk), delegateKeyJwk: publicOf(delegate.privateKeyJwk) };

  const earlier = await verifyDelegatedAction({ action: before, grant, now: new Date("2026-12-17T10:00:00.000Z"), revocations, ...keys });
  assert.equal(earlier.valid, true, JSON.stringify(earlier.checks));
  assert.equal(earlier.checks.find((check) => check.id === "revocation")?.status, "pass");

  const later = await verifyDelegatedAction({ action: after, grant, now: new Date("2026-12-17T10:00:00.000Z"), revocations, ...keys });
  assert.equal(later.valid, false);
  assert.equal(later.checks.find((check) => check.id === "revocation")?.status, "fail");
});

test("sub-delegation narrows and never widens, and L1 cannot be handed on at all", async () => {
  const { grant } = await setup({ layer: "L2" });
  const parent = readDelegationGrant(grant);

  // Narrowing is allowed: an L1 sub-grant from an L2 parent, or the same layer with a smaller scope.
  assert.doesNotThrow(() => assertSubDelegation(parent, { layer: "L1", scope: [{ resource: "treasury", action: "read" }] }));
  assert.doesNotThrow(() => assertSubDelegation(parent, { layer: "L2", scope: [{ resource: "treasury", action: "read" }] }));
  assert.throws(
    () => assertSubDelegation(parent, { layer: "L1", scope: [{ resource: "treasury", action: "withdraw" }] }),
    /reaches beyond the parent's scope/,
  );
  assert.throws(
    () => assertSubDelegation(parent, { layer: "L4", scope: [{ resource: "treasury", action: "read" }] }),
    /more permissive than the L2 grant/,
  );

  const l1 = readDelegationGrant((await setup({ layer: "L1" })).grant);
  assert.throws(() => assertSubDelegation(l1, { layer: "L2", scope: [{ resource: "treasury", action: "read" }] }), /L1 scope is immutable/);
});

test("the local log chains its entries and names the index of a tampered one", async () => {
  const { delegate, grant } = await setup();
  const grantHash = sha3_256Hex(grant);
  const log = new LocalActionLog();
  log.append({ action: { resource: "treasury", action: "read" }, actor: delegate.did, grant_hash: grantHash, at: "2026-12-15T09:00:00.000Z" });
  log.append({ action: { resource: "contracts", action: "commit" }, actor: delegate.did, grant_hash: grantHash, at: "2026-12-15T10:00:00.000Z" });
  log.append({ action: { resource: "treasury", action: "read" }, actor: delegate.did, grant_hash: grantHash, at: "2026-12-15T11:00:00.000Z" });

  const clean = log.verify();
  assert.equal(clean.valid, true, clean.detail);
  assert.equal(clean.broken_at, null);
  assert.equal(log.head(), log.all()[2]?.hash);

  // Rewrite the middle entry's action and recompute its own hash: a chain check that only hashed each
  // entry over itself would accept this.
  const entries = log.all();
  const tampered = entries.map((entry) => ({ ...entry }));
  const middle = tampered[1]!;
  middle.action = { resource: "treasury", action: "withdraw" };
  const forged = new LocalActionLog();
  for (const entry of tampered) {
    (forged as unknown as { entries: unknown[] }).entries.push(entry);
  }
  const verdict = forged.verify();
  assert.equal(verdict.valid, false);
  assert.equal(verdict.broken_at, 1);
  assert.match(verdict.detail, /hashes to/);
});
