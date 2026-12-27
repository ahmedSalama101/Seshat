// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Card payments, as a rail beside x402 rather than a variant of it.
 *
 * The protocol's receipts carry a rail token, and the one it has is `x402:eip155:<chain>:<token>`:
 * a settlement on a chain, checked against the chain. A card payment settles somewhere else, through
 * an acquirer, and the fact a verifier can check is different: an authorization from the acquirer for
 * a named merchant, a named amount, and a named order.
 *
 * So this is a second rail with its own object, not a field on the first one. Two rules make that
 * real rather than stylistic:
 *
 * - a rail token says which kind it is, and an object of one kind is refused for the other, so a card
 *   authorization cannot be presented where an x402 settlement is expected or the reverse;
 * - the object carries an instrument *reference* and never a card number. A number in this protocol
 *   would be a number in a log, a backup and a support ticket, so a value that looks like a primary
 *   account number is refused at signing, by the Luhn check every real one passes.
 *
 * The authorization is bound to the order the way a consent is bound to a request: merchant, order id,
 * amount and currency are in the signed claims, so an authorization for one order cannot be presented
 * for another, and a changed amount is a different object rather than a bigger one.
 */

import { createHash, createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { issuerBinding } from "./signer-binding.js";

export const CARD_AUTHORIZATION_TYP = "seshat-card-authorization+jwt";

/** A rail token names its kind first, so the two rails cannot be confused. */
const CARD_RAIL = /^card:[a-z0-9][a-z0-9._-]{0,31}$/;
const X402_RAIL = /^x402:[a-z0-9][a-z0-9._:-]{0,63}$/;

export function isCardRail(rail: unknown): boolean {
  return typeof rail === "string" && CARD_RAIL.test(rail);
}

export function isX402Rail(rail: unknown): boolean {
  return typeof rail === "string" && X402_RAIL.test(rail);
}

/**
 * Refuse an object built for one rail being presented for the other.
 *
 * The error names both rails, because the caller's next question is which one it actually has.
 */
export function requireRailKind(rail: unknown, expected: "card" | "x402"): void {
  const matches = expected === "card" ? isCardRail(rail) : isX402Rail(rail);
  if (!matches) {
    throw new Error(`${JSON.stringify(rail)} is not a ${expected} rail: a ${expected} object is not a ${expected === "card" ? "x402" : "card"} one`);
  }
}

/**
 * Whether a value looks like a primary account number: 13 to 19 digits, with the separators people
 * write them with, that pass the Luhn check. Nothing here needs to know what a card is beyond this.
 */
export function looksLikeCardNumber(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const digits = value.replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

export interface CardAmount {
  /** The smallest unit of the currency: cents for USD, piastres for EGP. Integer, never a float. */
  minor_units: number;
  currency: string;
}

export interface CardOrder {
  merchant: string;
  order_id: string;
  amount: CardAmount;
}

export interface CardAuthorizationClaims extends CardOrder {
  /** The DID paying. */
  iss: string;
  /** A reference to the instrument held by the acquirer: a vault item id or an acquirer token. */
  instrument: string;
  /** The acquirer's reference for this authorization, when it has one. */
  acquirer_ref?: string;
  rail: string;
  iat: string;
  exp: string;
  jti: string;
}

export interface IssueCardAuthorizationOptions {
  payerDid: string;
  order: CardOrder;
  /** A reference, not a number. A number is refused. */
  instrument: string;
  /** The card rail, as `card:<acquirer-or-network>`. */
  rail: string;
  acquirerRef?: string;
  key: { keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  expiresAt: Date;
}

/** Sign a card authorization for one order. */
export function issueCardAuthorization(options: IssueCardAuthorizationOptions): string {
  requireRailKind(options.rail, "card");
  if (looksLikeCardNumber(options.instrument)) {
    throw new Error("the instrument is a card number, and this protocol carries references, never numbers");
  }
  if (typeof options.instrument !== "string" || options.instrument.trim() === "") {
    throw new Error("a card authorization names the instrument it was made with, by reference");
  }
  if (!Number.isInteger(options.order.amount.minor_units) || options.order.amount.minor_units <= 0) {
    throw new Error("an amount is a positive whole number of the currency's smallest unit");
  }
  if (!/^[A-Z]{3}$/.test(options.order.amount.currency)) throw new Error("a currency is a three-letter code");
  if (typeof options.order.merchant !== "string" || options.order.merchant.trim() === "") throw new Error("an authorization names the merchant");
  if (typeof options.order.order_id !== "string" || options.order.order_id.trim() === "") throw new Error("an authorization names the order");
  if (options.expiresAt.getTime() <= options.now.getTime()) throw new Error("an authorization cannot expire before or when it is signed");

  const claims: CardAuthorizationClaims = {
    iss: options.payerDid,
    merchant: options.order.merchant,
    order_id: options.order.order_id,
    amount: options.order.amount,
    instrument: options.instrument,
    ...(options.acquirerRef !== undefined ? { acquirer_ref: options.acquirerRef } : {}),
    rail: options.rail,
    iat: options.now.toISOString(),
    exp: options.expiresAt.toISOString(),
    jti: randomUUID(),
  };
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: CARD_AUTHORIZATION_TYP, kid: `${options.payerDid}#${options.key.keyId}` })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: options.key.privateKeyJwk as never, format: "jwk" }));
  return `${header}.${payload}.${signature.toString("base64url")}`;
}

export interface VerifyCardAuthorizationOptions {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  /** The order being paid. The authorization has to be for this one. */
  order: CardOrder;
  now: Date;
  /** The rail the verifier expects, when it knows it. */
  expectedRail?: string;
}

export interface CardAuthorizationVerdict {
  valid: boolean;
  claims: CardAuthorizationClaims | null;
  errors: string[];
}

/** Check a card authorization against the order it is presented for. */
export function verifyCardAuthorization(compact: string, options: VerifyCardAuthorizationOptions): CardAuthorizationVerdict {
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["a card authorization is a compact JWS with three parts"] };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: CardAuthorizationClaims;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as CardAuthorizationClaims;
  } catch {
    return { valid: false, claims: null, errors: ["a card authorization's header or payload is not JSON"] };
  }
  if (header.typ !== CARD_AUTHORIZATION_TYP) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${CARD_AUTHORIZATION_TYP}`);
  if (header.alg !== "EdDSA") errors.push(`the authorization is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? options.resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(parts[2] as string, "base64url"));
    } catch (error) {
      errors.push(`the authorization could not be checked: ${(error as Error).message}`);
    }
    if (!verified) errors.push("the authorization's signature does not verify");
  }

  // The binding: same merchant, same order, same amount in the same currency.
  if (claims.merchant !== options.order.merchant) errors.push(`the authorization is for ${claims.merchant}, not ${options.order.merchant}`);
  if (claims.order_id !== options.order.order_id) errors.push(`the authorization is for order ${claims.order_id}, not ${options.order.order_id}`);
  if (claims.amount?.minor_units !== options.order.amount.minor_units || claims.amount?.currency !== options.order.amount.currency) {
    errors.push(
      `the authorization is for ${String(claims.amount?.minor_units)} ${String(claims.amount?.currency)} and this order is ${options.order.amount.minor_units} ${options.order.amount.currency}`,
    );
  }

  if (isX402Rail(claims.rail)) {
    errors.push("the object carries an x402 rail, which is the other path and not this one");
  } else if (!isCardRail(claims.rail)) {
    errors.push(`${JSON.stringify(claims.rail)} is not a card rail`);
  }
  if (options.expectedRail !== undefined && claims.rail !== options.expectedRail) {
    errors.push(`the authorization is on ${claims.rail} and this verifier accepts ${options.expectedRail}`);
  }

  const expiresAt = Date.parse(claims.exp);
  if (Number.isNaN(expiresAt) || expiresAt <= options.now.getTime()) errors.push(`the authorization expired at ${String(claims.exp)}`);
  if (looksLikeCardNumber(claims.instrument)) errors.push("the authorization carries what looks like a card number");

  return { valid: errors.length === 0, claims, errors };
}

/** The hash a card authorization is filed under, for a receipt or a dispute to point at. */
export function cardAuthorizationHash(compact: string): string {
  return createHash("sha256").update(compact).digest("hex");
}
