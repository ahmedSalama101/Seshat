// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The card rail, kept apart from the x402 one.
 *
 * Two things are being checked here. That an authorization is for the order it is presented for - the
 * same binding a consent has to a request - and that the two rails stay two rails: an object of one
 * kind is refused for the other, and no card number can enter this protocol at all.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  CARD_AUTHORIZATION_TYP,
  cardAuthorizationHash,
  isCardRail,
  isX402Rail,
  issueCardAuthorization,
  looksLikeCardNumber,
  requireRailKind,
  verifyCardAuthorization,
  type CardOrder,
} from "../src/payment-card.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const payer: AgentIdentity = generateAgentIdentity();
const other: AgentIdentity = generateAgentIdentity();

const key = { keyId: payer.keys.verification.keyId, privateKeyJwk: payer.keys.verification.privateKeyJwk as unknown as Record<string, unknown> };
const resolveKey = (kid: string): Record<string, unknown> | null =>
  kid === `${payer.did}#${payer.keys.verification.keyId}` ? (payer.keys.verification.publicKeyJwk as unknown as Record<string, unknown>) : null;

const order: CardOrder = { merchant: "shop.example", order_id: "order-77", amount: { minor_units: 1299, currency: "USD" } };

function authorization(overrides: { order?: CardOrder; rail?: string; instrument?: string; expiresAt?: Date } = {}): string {
  return issueCardAuthorization({
    payerDid: payer.did,
    order: overrides.order ?? order,
    instrument: overrides.instrument ?? "vault:card-1",
    rail: overrides.rail ?? "card:acquirer-example",
    acquirerRef: "acq-9f2",
    key,
    now: NOW,
    expiresAt: overrides.expiresAt ?? new Date(NOW.getTime() + 300_000),
  });
}

test("an authorization verifies for the order it was made for", () => {
  const verdict = verifyCardAuthorization(authorization(), { resolveKey, order, now: NOW, expectedRail: "card:acquirer-example" });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.iss, payer.did);
  assert.equal(verdict.claims?.instrument, "vault:card-1");
  assert.equal(verdict.claims?.amount.minor_units, 1299);
});

test("the same valid authorization does not pay a different amount, merchant or order", () => {
  const signed = authorization();
  for (const changed of [
    { ...order, amount: { minor_units: 129900, currency: "USD" } },
    { ...order, merchant: "evil.example" },
    { ...order, order_id: "order-78" },
    { ...order, amount: { minor_units: 1299, currency: "EUR" } },
  ]) {
    const verdict = verifyCardAuthorization(signed, { resolveKey, order: changed, now: NOW });
    assert.equal(verdict.valid, false, JSON.stringify(changed));
  }
});

test("an expired authorization is refused", () => {
  const verdict = verifyCardAuthorization(authorization(), { resolveKey, order, now: new Date(NOW.getTime() + 300_001) });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("expired")), verdict.errors.join("; "));
});

test("a card number never enters the protocol: it is refused at signing and at checking", () => {
  // A Luhn-valid test number, and the same one as people write it.
  assert.equal(looksLikeCardNumber("4242 4242 4242 4242"), true);
  assert.equal(looksLikeCardNumber("4242-4242-4242-4242"), true);
  assert.equal(looksLikeCardNumber("4242424242424241"), false, "one digit off is not a card number");
  assert.equal(looksLikeCardNumber("vault:card-1"), false);

  assert.throws(() => authorization({ instrument: "4242 4242 4242 4242" }), /references, never numbers/);
  assert.throws(() => authorization({ instrument: "" }), /names the instrument/);

  // And one smuggled in past signing is refused at verification.
  const [header, , signature] = authorization().split(".");
  const claims = JSON.parse(Buffer.from(authorization().split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const smuggled = `${header}.${Buffer.from(JSON.stringify({ ...claims, instrument: "4242424242424242" })).toString("base64url")}.${signature}`;
  const verdict = verifyCardAuthorization(smuggled, { resolveKey, order, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("card number")), verdict.errors.join("; "));
});

test("the two rails stay two rails", () => {
  assert.equal(isCardRail("card:acquirer-example"), true);
  assert.equal(isCardRail("x402:eip155:8453:usdc"), false);
  assert.equal(isX402Rail("x402:eip155:8453:usdc"), true);
  assert.equal(isX402Rail("card:acquirer-example"), false);
  assert.throws(() => requireRailKind("x402:eip155:8453:usdc", "card"), /not a card rail/);
  assert.throws(() => requireRailKind("card:acquirer-example", "x402"), /not a x402 rail/);
  assert.throws(() => authorization({ rail: "x402:eip155:8453:usdc" }), /not a card rail/, "an authorization cannot be signed on the other rail");
});

test("an authorization carrying the x402 rail is refused at verification, even if it verifies", () => {
  const [header, , signature] = authorization().split(".");
  const claims = JSON.parse(Buffer.from(authorization().split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const mixed = `${header}.${Buffer.from(JSON.stringify({ ...claims, rail: "x402:eip155:8453:usdc" })).toString("base64url")}.${signature}`;
  const verdict = verifyCardAuthorization(mixed, { resolveKey, order, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("the other path")), verdict.errors.join("; "));
});

test("an authorization signed by another key, or naming another kind of object, is refused", () => {
  const forged = issueCardAuthorization({
    payerDid: payer.did,
    order,
    instrument: "vault:card-1",
    rail: "card:acquirer-example",
    key: { keyId: key.keyId, privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
    expiresAt: new Date(NOW.getTime() + 300_000),
  });
  const forgedVerdict = verifyCardAuthorization(forged, { resolveKey, order, now: NOW });
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.includes("the authorization's signature does not verify"), forgedVerdict.errors.join("; "));

  const [header, payload, signature] = authorization().split(".");
  const retyped = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "seshat-payment-receipt+jwt" })).toString("base64url");
  const verdict = verifyCardAuthorization(`${retyped}.${payload}.${signature}`, { resolveKey, order, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes(CARD_AUTHORIZATION_TYP)), verdict.errors.join("; "));
});

test("an amount is a whole number of the currency's smallest unit, and a currency is a code", () => {
  assert.throws(() => authorization({ order: { ...order, amount: { minor_units: 12.99, currency: "USD" } } }), /whole number/);
  assert.throws(() => authorization({ order: { ...order, amount: { minor_units: 0, currency: "USD" } } }), /positive/);
  assert.throws(() => authorization({ order: { ...order, amount: { minor_units: 1299, currency: "usd" } } }), /three-letter code/);
  assert.throws(() => authorization({ order: { ...order, merchant: " " } }), /names the merchant/);
});

test("a verifier that knows the rail refuses an authorization on another one, and the hash is stable", () => {
  const signed = authorization();
  const wrongRail = verifyCardAuthorization(signed, { resolveKey, order, now: NOW, expectedRail: "card:other-acquirer" });
  assert.equal(wrongRail.valid, false);
  assert.ok(wrongRail.errors.some((problem) => problem.includes("this verifier accepts")), wrongRail.errors.join("; "));
  assert.equal(cardAuthorizationHash(signed), cardAuthorizationHash(signed));
  assert.notEqual(cardAuthorizationHash(signed), cardAuthorizationHash(authorization()));
});
