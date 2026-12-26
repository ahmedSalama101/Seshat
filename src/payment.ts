// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The payment receipt (work 0.2, SPEC §12.6).
 *
 * The agreement says what the work costs and both parties sign it. Nothing in the work loop said
 * that money moved, how much, on which rail, or whether it came back. This is the smallest object
 * that records a payment without pretending to be a payment system: the parties, or the rail,
 * sign a statement about a transfer that happened elsewhere.
 *
 * What a receipt is worth is the question this module answers plainly rather than flattering:
 *
 *   - signed by one party, it is that party's word: the payer saying it paid, or the payee saying
 *     it was paid. That is `peer-attested` and nothing more.
 *   - signed by both, the two parties agree it happened. Still `peer-attested`: agreement between
 *     two parties is not evidence that a transfer occurred.
 *   - signed by a rail whose card the verifier holds from its own configuration, it is
 *     `role-attested`: the party this verifier accepts as the rail says the transfer exists. That is
 *     the strongest claim the protocol can make, and it is still not proof that funds settled.
 *   - `external_ref` is never checked here. It is the identifier a verifier can take to the rail
 *     itself, out of band; this protocol has no way to look it up.
 *   - a receipt proves a payment was recorded. It does not prove the payment stands: only a
 *     reversal that is presented can be read, and one nobody signed is invisible.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, duplicateMemberName, hashOf } from "./canonical.js";
import { CURRENCY_RULE, isCurrency } from "./currency.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { signingKey } from "./keys.js";
import { decodeCredentialHeader, PassportError } from "./issue.js";
import { findKey } from "./identity.js";
import type { RailTransfer } from "./rail.js";
import type { CheckResult } from "./verify.js";
import type { AgentKeyPair, C1CoreIdentity, IsoDateTime, Sha3Hash, TrustLevel } from "./types.js";
import {
  centsToMoney,
  moneyToCents,
  priceBreakdown,
  requireKeyCurrentAt,
  verifiedCardFor,
  verifyWorkAgreement,
  WORK_VERSIONS_READ,
  type PriceBreakdown,
  type WorkAgreement,
  type WorkKeyContext,
} from "./work.js";

export const PAYMENT_RECEIPT_TYPE = "SeshatPaymentReceipt";
export const RECEIPT_ID_PREFIX = "urn:seshat:receipt:";

/** The version that introduced receipts. A receipt cannot claim an earlier one. */
const PAYMENT_MIN_WORK_VERSION = "0.2";

/** `paid`: the transfer this receipt records. `reversed`: the transfer was given back. */
export type PaymentReceiptState = "paid" | "reversed";

/**
 * The statement every signer signs, byte for byte.
 *
 * It is a separate member from the receipt so that both parties sign the same bytes and so that
 * `receipt_id` derives from what was paid rather than from who signed it: two parties co-signing a
 * payment must arrive at one id, and an id that changed with each signature could not be cited.
 */
export interface PaymentStatement {
  agreement_id: string;
  agreement_hash: Sha3Hash;
  /** A decimal string, exactly like the price: money never becomes a float. */
  amount: string;
  currency: string;
  /** The rail as a token: `card`, `sepa-credit-transfer`, `usdc-base`. A label, not an authority. */
  rail: string;
  /** The rail's own identifier for the transfer: a transaction hash or a payment id. A claim. */
  external_ref: string;
  paid_at: IsoDateTime;
  state: PaymentReceiptState;
  /** Present exactly when `state` is `reversed`: the id of the receipt being reversed. */
  reversal_of?: string;
}

/**
 * Order a receipt's signatures: client, then worker, then any rail, each group by DID.
 *
 * A total order, so the same set of signatures always serialises the same way. The comparator this
 * replaced named only the client and returned 0 for everything else, which left the rest in
 * whatever order they arrived in - two receipts with the same signers were not the same bytes.
 */
export function orderPaymentSignatures<T extends { did: string }>(signatures: readonly T[], clientDid: string, workerDid: string): T[] {
  const rank = (did: string): number => did === clientDid ? 0 : did === workerDid ? 1 : 2;
  return [...signatures].sort((a, b) =>
    rank(a.did) - rank(b.did) || (a.did < b.did ? -1 : a.did > b.did ? 1 : 0));
}

/** One signer's signature over the canonical statement. */
export interface PaymentSignature {
  did: string;
  /** `<did>#assertion-1` for a party; any key in the archive for a rail. */
  kid: string;
  jws: string;
}

export interface PaymentReceipt {
  seshat_work_version: string;
  type: typeof PAYMENT_RECEIPT_TYPE;
  /** `urn:seshat:receipt:` + SHA3-256 of the canonical statement. Derived, never assigned. */
  receipt_id: string;
  statement: PaymentStatement;
  /** A reversal carries the receipt it reverses, so the whole chain checks with no extra file. */
  reverses?: PaymentReceipt;
  /** The signed agreement, as the completion attestation carries it: one file verifies the chain. */
  agreement: WorkAgreement;
  signatures: PaymentSignature[];
}

const DECIMAL = /^\d+(?:\.\d{1,6})?$/;
const RAIL = /^[a-z][a-z0-9._:-]{0,63}$/;
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const RECEIPT_STATES: readonly string[] = ["paid", "reversed"];

/** The receipt id a statement derives: derived from what was paid, never assigned. */
export function receiptIdFor(statement: PaymentStatement): string {
  return `${RECEIPT_ID_PREFIX}${hashOf(statement)}`;
}

/** Structural problems with a statement. Empty array means it is well formed. */
export function validatePaymentStatement(statement: unknown): string[] {
  const issues: string[] = [];
  if (statement === null || typeof statement !== "object" || Array.isArray(statement)) {
    return ["statement must be an object"];
  }
  const s = statement as Record<string, unknown>;
  if (typeof s.agreement_id !== "string" || !s.agreement_id.startsWith("urn:seshat:agreement:")) {
    issues.push("agreement_id must be the urn:seshat:agreement: id the terms derive");
  }
  if (typeof s.agreement_hash !== "string" || !/^[0-9a-f]{64}$/.test(s.agreement_hash)) {
    issues.push("agreement_hash must be a SHA3-256 hex digest");
  }
  if (typeof s.amount !== "string" || !DECIMAL.test(s.amount)) {
    issues.push('amount must be a decimal string such as "1200.00"');
  }
  if (!isCurrency(s.currency)) {
    issues.push(`currency must be ${CURRENCY_RULE}`);
  }
  if (typeof s.rail !== "string" || !RAIL.test(s.rail)) {
    issues.push('rail must be a lowercase token such as "card" or "sepa-credit-transfer"');
  }
  if (typeof s.external_ref !== "string" || s.external_ref.trim().length === 0 || s.external_ref.length > 512) {
    issues.push("external_ref must be a non-empty string of at most 512 characters");
  }
  if (typeof s.paid_at !== "string" || !ISO_DATETIME.test(s.paid_at)) {
    issues.push("paid_at must be an RFC 3339 timestamp with an offset");
  }
  if (typeof s.state !== "string" || !RECEIPT_STATES.includes(s.state)) {
    issues.push('state must be "paid" or "reversed"');
  }
  if (s.state === "reversed") {
    if (typeof s.reversal_of !== "string" || !s.reversal_of.startsWith(RECEIPT_ID_PREFIX)) {
      issues.push("a reversed receipt must name the receipt it reverses in reversal_of");
    }
  } else if (s.reversal_of !== undefined) {
    issues.push("reversal_of belongs to a reversal; a paid receipt does not carry it");
  }
  const allowed = new Set([
    "agreement_id",
    "agreement_hash",
    "amount",
    "currency",
    "rail",
    "external_ref",
    "paid_at",
    "state",
    "reversal_of",
  ]);
  for (const key of Object.keys(s)) {
    if (!allowed.has(key)) issues.push(`statement.${key} is not a member of the payment statement`);
  }
  return issues;
}

function assertStatement(statement: PaymentStatement): void {
  const issues = validatePaymentStatement(statement);
  if (issues.length > 0) throw new PassportError("the payment statement is malformed", issues);
}

function isParty(agreement: WorkAgreement, did: string): boolean {
  return did === agreement.terms.client_did || did === agreement.terms.worker_did;
}

async function signStatement(statement: PaymentStatement, did: string, key: AgentKeyPair): Promise<PaymentSignature> {
  const signing = await signingKey(key);
  const jws = await new CompactSign(new TextEncoder().encode(canonicalize(statement)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-payment-receipt+jws", kid: keyIdFor(did, key.keyId) })
    .sign(signing);
  return { did, kid: keyIdFor(did, key.keyId), jws };
}

export interface IssuePaymentReceiptOptions {
  agreement: WorkAgreement;
  /** The party signing: the client (payer) or the worker (payee). */
  did: string;
  /** The party's assertion key: a payment statement is a commitment, not a credential claim. */
  key: AgentKeyPair;
  rail: string;
  externalRef: string;
  /** What actually moved. Defaults to the agreement's price. */
  amount?: string;
  paidAt?: Date;
  state?: PaymentReceiptState;
  /** Required when `state` is `reversed`: the receipt this one reverses. */
  reverses?: PaymentReceipt;
  /**
   * The signing party's own C1, when it has one to hand: with it, the assertion key has to have been current at
   * `paid_at`, and a key that was not is refused here rather than by whoever reads the receipt.
   */
  card?: C1CoreIdentity;
}

/**
 * Issue a payment receipt, signed by one party.
 *
 * The amount may be less than the price: partial payments are a fact of the world, and the receipt
 * records what moved rather than what was owed. Whether it covers the price is a reading the
 * verifier reports (`coversPrice`), not something issuance decides.
 */
export async function issuePaymentReceipt(options: IssuePaymentReceiptOptions): Promise<PaymentReceipt> {
  const { agreement } = options;
  if (options.key.role !== "assertion") {
    throw new PassportError(
      `a payment receipt must be signed with an assertion key, got a ${options.key.role} key`,
    );
  }
  if (!isParty(agreement, options.did)) {
    throw new PassportError(
      `${options.did} cannot sign a receipt for this agreement: the parties are ${agreement.terms.client_did} and ${agreement.terms.worker_did}`,
    );
  }
  if (!agreement.signatures.some((entry) => entry?.did === agreement.terms.client_did)) {
    throw new PassportError("the client has not signed this agreement, so there is no bargain to pay against");
  }
  if (!agreement.signatures.some((entry) => entry?.did === agreement.terms.worker_did)) {
    throw new PassportError("the worker has not signed this agreement, so there is no bargain to pay against");
  }
  const recomputed = hashOf(agreement.terms);
  if (recomputed !== agreement.terms_hash || agreement.agreement_id !== `urn:seshat:agreement:${recomputed}`) {
    throw new PassportError("the agreement's terms do not match its hash: they were modified after signing");
  }

  const state = options.state ?? "paid";
  const amount = options.amount ?? agreement.terms.price.amount;
  const paidAt = options.paidAt ?? new Date();
  // The receipt's own instant: `paid_at` is what a verifier judges the signature at, so the key has to have been
  // current then, and the signer refuses here rather than leaving it to the reader.
  if (options.card !== undefined) {
    requireKeyCurrentAt({
      card: options.card,
      key: options.key,
      did: options.did,
      at: paidAt,
      when: state === "reversed" ? "the instant this receipt records" : "the instant this receipt says the payment was made",
    });
  }
  const statement: PaymentStatement = {
    agreement_id: agreement.agreement_id,
    agreement_hash: agreement.terms_hash,
    amount,
    currency: agreement.terms.price.currency,
    rail: options.rail,
    external_ref: options.externalRef,
    paid_at: paidAt.toISOString(),
    state,
    ...(state === "reversed" ? { reversal_of: "" } : {}),
  };
  if (state === "reversed") {
    const original = options.reverses;
    if (!original) throw new PassportError("a reversal must carry the receipt it reverses");
    if (original.statement?.state !== "paid") {
      throw new PassportError("a reversal reverses a paid receipt, not another reversal");
    }
    if (original.statement.agreement_id !== agreement.agreement_id) {
      throw new PassportError("the receipt being reversed is about a different agreement");
    }
    statement.reversal_of = original.receipt_id;
  }
  assertStatement(statement);

  const receipt: PaymentReceipt = {
    seshat_work_version: agreement.seshat_work_version,
    type: PAYMENT_RECEIPT_TYPE,
    receipt_id: receiptIdFor(statement),
    statement,
    ...(state === "reversed" ? { reverses: options.reverses as PaymentReceipt } : {}),
    agreement,
    signatures: [],
  };
  return await signPaymentReceipt({ receipt, did: options.did, key: options.key });
}

export interface SignPaymentReceiptOptions {
  receipt: PaymentReceipt;
  did: string;
  key: AgentKeyPair;
}

/**
 * Add a signature to a receipt.
 *
 * Both parties sign the same canonical statement, so co-signing never changes the id: what a
 * signature adds is agreement, not content. A DID that has already signed is refused rather than
 * silently overwriting its earlier signature.
 */
export async function signPaymentReceipt(options: SignPaymentReceiptOptions): Promise<PaymentReceipt> {
  const { receipt } = options;
  if (options.key.role !== "assertion") {
    throw new PassportError(
      `a payment receipt must be signed with an assertion key, got a ${options.key.role} key`,
    );
  }
  if (!isParty(receipt.agreement, options.did)) {
    throw new PassportError(
      `${options.did} cannot sign this receipt: the parties are ${receipt.agreement.terms.client_did} and ${receipt.agreement.terms.worker_did}`,
    );
  }
  if (receiptIdFor(receipt.statement) !== receipt.receipt_id) {
    throw new PassportError("the receipt id does not derive from its statement: it was modified after signing");
  }
  if (receipt.signatures.some((entry) => entry?.did === options.did)) {
    throw new PassportError(`${options.did} has already signed this receipt`);
  }
  const signature = await signStatement(receipt.statement, options.did, options.key);
  const signatures = orderPaymentSignatures(
    [...receipt.signatures, signature],
    receipt.agreement.terms.client_did,
    receipt.agreement.terms.worker_did,
  );
  return { ...receipt, signatures };
}

/** Read a receipt from a compact form without verifying anything. */
export function decodePaymentReceipt(text: string): PaymentReceipt {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new PassportError("the payment receipt is not valid JSON");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError("the payment receipt is not a JSON object");
  }
  if (duplicateMemberName(text) !== null) {
    throw new PassportError("the payment receipt repeats a member name: RFC 8785 forbids it");
  }
  return value as PaymentReceipt;
}

/** The effective state of the payment after any reversal that was presented. */
export type PaymentState = "paid" | "partially-reversed" | "reversed";

export interface PaymentVerdict {
  receiptId: string | null;
  agreementId: string | null;
  amount: string | null;
  currency: string | null;
  rail: string | null;
  externalRef: string | null;
  paidAt: string | null;
  /** What the receipt itself says: `paid`, or `reversed` for a reversal. */
  receiptState: PaymentReceiptState | null;
  /** The payment's state once a presented reversal is applied. Null when the receipt is invalid. */
  state: PaymentState | null;
  reversalOf: string | null;
  /** What the receipt being reversed was for, so a record handed only the reversal can count it. */
  reversesAmount: string | null;
  /** Who signed: `client` (the payer), `worker` (the payee), `rail`. Only verified signers appear. */
  attestedBy: string[];
  /**
   * Whether this receipt's own state is a shared fact rather than one side's claim.
   *
   * A signature can honestly carry what its signer did. It cannot carry that the other party agreed,
   * so a receipt signed by one party says what that party says. Two parties signing, or a rail this
   * verifier was configured with, is what makes the state something the record may assert.
   */
  settled: boolean;
  /** What made it shared: `both-parties`, `rail`, or null when only one side has signed. */
  settledBy: "both-parties" | "rail" | null;
  /**
   * `peer-attested` when only the parties signed, `role-attested` when a rail this verifier
   * accepts signed it. Never higher: a rail is not the registry, and money moving is not C4.
   */
  trust: TrustLevel | null;
  /**
   * Whether the amount matches or exceeds the price's **total** - the net plus the tax where the
   * price is exclusive - in the agreement's currency. The record reads the same number, so the two
   * cannot disagree about what was owed.
   */
  coversPrice: boolean | null;
  /** The agreement's price read out as net, tax and total (work 0.2). */
  price: PriceBreakdown | null;
  valid: boolean;
  checks: CheckResult[];
  errors: string[];
  /**
   * What the chain said, when the verifier configured the rail and read it (SPEC §12.7). Null when
   * the rail was not configured, or was configured and nothing was matched.
   */
  railTransfer?: RailTransfer | null;
}

export interface VerifyPaymentOptions {
  receipt: PaymentReceipt;
  /** C1 credentials for the agreement's parties, as the work loop already resolves keys. */
  ctx: WorkKeyContext;
  /**
   * Cards for the rails this verifier accepts, independently obtained. A rail's signature is
   * `role-attested` only when its card comes from here: the same rule the passport applies to an
   * issuer's card (§7.1). A rail the caller did not configure is not a rail, whatever it signs.
   */
  railCards?: Record<string, string>;
  now?: Date;
}

/**
 * Verify one payment receipt end to end, offline: the statement, the id, the agreement behind it,
 * every signature, and any reversal it carries.
 */
export async function verifyPaymentReceipt(options: VerifyPaymentOptions): Promise<PaymentVerdict> {
  const now = options.now ?? new Date();
  const verdict: PaymentVerdict = {
    receiptId: null,
    agreementId: null,
    amount: null,
    currency: null,
    rail: null,
    externalRef: null,
    paidAt: null,
    receiptState: null,
    state: null,
    reversalOf: null,
    reversesAmount: null,
    attestedBy: [],
    settled: false,
    settledBy: null,
    trust: null,
    coversPrice: null,
    price: null,
    valid: false,
    checks: [],
    errors: [],
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };
  const skip = (id: string, detail: string) => verdict.checks.push({ id, status: "skipped", detail });

  const receipt = options.receipt;
  if (receipt === null || typeof receipt !== "object" || receipt.type !== PAYMENT_RECEIPT_TYPE) {
    fail("format", `receipt must be an object of type ${PAYMENT_RECEIPT_TYPE}`);
    return verdict;
  }
  const version = typeof receipt.seshat_work_version === "string" ? receipt.seshat_work_version : null;
  if (version === null || !(WORK_VERSIONS_READ as readonly string[]).includes(version)) {
    fail("work-version", `seshat_work_version ${JSON.stringify(version)} is not one this build reads`);
  } else if (Number(version) < Number(PAYMENT_MIN_WORK_VERSION)) {
    fail("work-version", `payment receipts begin at work ${PAYMENT_MIN_WORK_VERSION}; this one claims ${version}`);
  } else {
    pass("work-version", `work ${version}`);
  }

  const statementIssues = validatePaymentStatement(receipt.statement);
  if (statementIssues.length > 0) {
    fail("statement", `the statement is malformed:\n${statementIssues.join("\n")}`);
    return verdict;
  }
  const statement = receipt.statement;
  verdict.agreementId = statement.agreement_id;
  verdict.amount = statement.amount;
  verdict.currency = statement.currency;
  verdict.rail = statement.rail;
  verdict.externalRef = statement.external_ref;
  verdict.paidAt = statement.paid_at;
  verdict.receiptState = statement.state;
  verdict.reversalOf = statement.reversal_of ?? null;
  pass("statement", `${statement.amount} ${statement.currency} on ${statement.rail} at ${statement.paid_at}`);

  const derived = receiptIdFor(statement);
  verdict.receiptId = derived;
  if (receipt.receipt_id !== derived) {
    fail("receipt-id", `receipt_id ${String(receipt.receipt_id)} is not derived from the statement (${derived})`);
  } else {
    pass("receipt-id", derived);
  }

  // The agreement is the evidence the statement rests on, so it is checked, not read.
  const agreement = receipt.agreement;
  if (agreement === null || typeof agreement !== "object") {
    fail("agreement", "the receipt carries no agreement");
    return verdict;
  }
  const agreementVerdict = await verifyWorkAgreement(agreement, options.ctx);
  if (!agreementVerdict.valid) {
    fail("agreement", `the embedded agreement does not verify:\n${agreementVerdict.errors.join("\n")}`);
  } else {
    pass("agreement", `agreement ${agreementVerdict.agreementId} between ${agreementVerdict.client} and ${agreementVerdict.worker}`);
  }
  if (agreement.agreement_id !== statement.agreement_id) {
    fail("agreement-link", `the statement cites ${statement.agreement_id}, the agreement is ${agreement.agreement_id}`);
  } else if (agreement.terms_hash !== statement.agreement_hash) {
    fail("agreement-link", `the statement cites terms ${statement.agreement_hash}, the agreement has ${agreement.terms_hash}`);
  } else {
    pass("agreement-link", "the statement cites this agreement and these terms");
  }
  if (statement.currency !== agreement.terms?.price?.currency) {
    fail(
      "currency",
      `the receipt pays in ${statement.currency}, the agreement is priced in ${String(agreement.terms?.price?.currency)}: an amount in another currency is not a payment of this price`,
    );
  } else {
    pass("currency", statement.currency);
  }
  try {
    verdict.price = priceBreakdown(agreement.terms.price);
  } catch {
    verdict.price = null;
  }
  // The price is compared as one number in both readings: the total, which is the net plus the tax
  // where the price is exclusive. Comparing this against `price.amount` here and against `price.total`
  // in the record made a receipt short by exactly the tax pass the check and read `partial` in the
  // record, which is two answers to one question.
  if (verdict.price === null) {
    verdict.coversPrice = null;
    skip("covers-price", "the agreement's price could not be read as net, tax and total, so there is nothing to compare the receipt to");
  } else {
    try {
      verdict.coversPrice = moneyToCents(statement.amount) >= moneyToCents(verdict.price.total);
    } catch {
      verdict.coversPrice = null;
    }
    if (verdict.coversPrice === false) {
      skip(
        "covers-price",
        `the receipt records ${statement.amount}, less than the agreed ${verdict.price.total} (${verdict.price.net} net${verdict.price.tax === "0.00" ? "" : ` plus ${verdict.price.tax} tax`}): a partial payment is a payment, not the whole price`,
      );
    } else if (verdict.coversPrice === true) {
      pass("covers-price", `covers the agreed ${verdict.price.total} ${statement.currency}`);
    }
  }

  // A reversal is only readable when the receipt it reverses comes with it.
  let reversalAmount: bigint | null = null;
  if (statement.state === "reversed") {
    const original = receipt.reverses;
    if (!original || typeof original !== "object") {
      fail("reversal", "the reversal does not carry the receipt it reverses, so there is nothing to check it against");
    } else {
      const originalVerdict = await verifyPaymentReceipt({ receipt: original, ctx: options.ctx, ...(options.railCards ? { railCards: options.railCards } : {}), now });
      if (!originalVerdict.valid) {
        fail("reversal", `the receipt being reversed does not verify:\n${originalVerdict.errors.join("\n")}`);
      } else if (originalVerdict.receiptState !== "paid") {
        fail("reversal", "the receipt being reversed is not a payment: a reversal reverses a paid receipt");
      } else if (original.receipt_id !== statement.reversal_of) {
        fail("reversal", `reversal_of names ${String(statement.reversal_of)}, the carried receipt is ${original.receipt_id}`);
      } else if (original.statement.agreement_id !== statement.agreement_id) {
        fail("reversal", "the reversal and the receipt it reverses are about different agreements");
      } else {
        const paidCents = moneyToCents(original.statement.amount);
        reversalAmount = moneyToCents(statement.amount);
        verdict.reversesAmount = original.statement.amount;
        // A reversal gives back money that was paid: one that gives back more is not a reversal of
        // this payment, whatever it says. The bound is checked before any state is read from it.
        if (reversalAmount > paidCents) {
          fail(
            "reversal-amount",
            `the reversal records ${statement.amount}, more than the ${original.statement.amount} it says was paid: a reversal cannot exceed the payment it reverses`,
          );
        } else {
          pass("reversal", `reverses ${original.receipt_id} (${statement.amount} of ${original.statement.amount})`);
        }
      }
    }
  } else if (receipt.reverses !== undefined) {
    fail("reversal", "a paid receipt cannot carry the receipt it reverses");
  } else {
    skip("reversal", "no reversal presented: nothing here says the payment was not reversed later");
  }

  // --- signatures ----------------------------------------------------------
  if (!Array.isArray(receipt.signatures) || receipt.signatures.length === 0) {
    fail("signatures", "a receipt with no signature is a claim by nobody");
  } else {
    const rails = options.railCards ?? {};
    const client = agreement.terms?.client_did;
    const worker = agreement.terms?.worker_did;
    const attested = new Set<string>();
    const canonicalStatement = canonicalize(statement);
    for (const signature of receipt.signatures) {
      const did = typeof signature?.did === "string" ? signature.did : "";
      const label = did === client ? "client" : did === worker ? "worker" : did in rails ? "rail" : null;
      if (!isDidSeshat(did) || label === null) {
        fail(
          `signature:${did || "?"}`,
          `${did || "an unnamed DID"} is neither a party to this agreement nor a rail this verifier accepts`,
        );
        continue;
      }
      if (typeof signature.jws !== "string" || signature.jws.split(".").length !== 3) {
        fail(`signature:${label}`, "the signature is not a compact JWS");
        continue;
      }
      let fragment: string;
      try {
        const header = decodeCredentialHeader(signature.jws);
        if (header.alg !== "EdDSA") {
          fail(`signature:${label}`, `the signature uses ${JSON.stringify(header.alg)}, not EdDSA`);
          continue;
        }
        const parsed = parseKeyId(typeof header.kid === "string" ? header.kid : "");
        if (parsed.did !== did) {
          fail(`signature:${label}`, `the signature names a key of another DID`);
          continue;
        }
        fragment = parsed.fragment;
      } catch (error) {
        fail(`signature:${label}`, `the signature header is unreadable: ${error instanceof Error ? error.message : "?"}`);
        continue;
      }
      const signedPayload = signature.jws.split(".")[1] as string;
      if (Buffer.from(signedPayload, "base64url").toString("utf8") !== canonicalStatement) {
        fail(`signature:${label}`, "the signature covers different bytes than this statement");
        continue;
      }
      const card = label === "rail" ? await verifiedCardFor({ cards: rails }, did) : await verifiedCardFor(options.ctx, did);
      if (!card) {
        fail(`signature:${label}`, `no C1 credential for ${did}, so its signing key cannot be resolved offline`);
        continue;
      }
      // `instantOf` reads seconds and multiplies by 1000; `Date.parse` already answered milliseconds, so the receipt
      // was judged some 57,000 years from now and every signature on it was checked against a key long since retired
      // (work review, MEDIUM).
      const record = findKey(card, fragment, { at: new Date(Date.parse(statement.paid_at)) });
      if (!record) {
        fail(`signature:${label}`, `${fragment} is not a key ${did} held at ${statement.paid_at}`);
        continue;
      }
      // A party commits with its assertion key, as it does for the agreement. A rail is not an
      // agent of this protocol and its card's key roles are not interpreted: any key it holds and
      // lists is its signature.
      if (label !== "rail" && record.role !== "assertion") {
        fail(`signature:${label}`, `${fragment} is a ${record.role} key, and a party signs a payment statement with its assertion key`);
        continue;
      }
      try {
        await compactVerify(signature.jws, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
      } catch {
        fail(`signature:${label}`, `the signature does not verify against ${fragment}`);
        continue;
      }
      attested.add(label);
      pass(`signature:${label}`, `${label} ${did} signed with ${fragment}`);
    }
    verdict.attestedBy = [...attested];
    if (attested.has("rail")) {
      verdict.trust = "role-attested";
      verdict.settled = true;
      verdict.settledBy = "rail";
    } else if (attested.has("client") && attested.has("worker")) {
      verdict.trust = "peer-attested";
      verdict.settled = true;
      verdict.settledBy = "both-parties";
    } else if (attested.has("client") || attested.has("worker")) {
      verdict.trust = "peer-attested";
    }
    if (attested.size === 0) {
      fail("signatures", "no signature on this receipt verified");
    } else if (!attested.has("rail") && !attested.has("client") && !attested.has("worker")) {
      fail("signatures", "nobody who could know about this payment signed it");
    }
  }

  // --- the state, as far as it can be known --------------------------------
  if (statement.state === "reversed") {
    if (reversalAmount === null) {
      verdict.state = null;
    } else {
      const paidCents = moneyToCents(receipt.reverses?.statement?.amount ?? "0");
      verdict.state = reversalAmount >= paidCents ? "reversed" : "partially-reversed";
    }
  } else {
    verdict.state = "paid";
  }

  verdict.valid = verdict.checks.every((check) => check.status !== "fail");
  if (!verdict.valid) {
    verdict.state = null;
    verdict.trust = null;
    verdict.settled = false;
    verdict.settledBy = null;
  }
  return verdict;
}

/** What a receipt's trust level lets a verifier say, in words, without overstating it. */
export function describePaymentTrust(
  level: TrustLevel | null,
  options: {
    /** Who signed, from the verdict: the line says which parties spoke rather than assuming one. */
    attestedBy?: readonly string[];
  } = {},
): string {
  const bothParties = (options.attestedBy ?? []).includes("client") && (options.attestedBy ?? []).includes("worker");
  switch (level) {
    case "role-attested":
      return "the rail this verifier accepts says the transfer exists; it is not proof that funds settled";
    case "peer-attested":
      // Both parties signing is agreement, not evidence: saying "the other party has not confirmed
      // it" when both have is wrong in the one place a reader is deciding whether to trust the file.
      return bothParties
        ? "both parties to the agreement say so; two parties agreeing is not evidence that the transfer happened, and no rail has spoken"
        : "a party to the agreement says so; the other party has not confirmed it and no rail has";
    case "self-asserted":
      return "signed by the payer about itself: nothing here is confirmed by anyone else";
    default:
      return "no signature that could establish anything";
  }
}

export interface AgreementPayment {
  agreementId: string;
  currency: string | null;
  /** The agreed price, and what it covers after tax. */
  price: string | null;
  breakdown: PriceBreakdown | null;
  /** Sum of the paid receipts whose state is a shared fact: both parties, or a configured rail. */
  paid: string;
  /** Sum of the reversals whose state is a shared fact. */
  reversed: string;
  /** paid minus reversed, never below zero: a reversal cannot give back more than was paid. */
  net: string;
  /**
   * The record's state, and only ever a shared fact.
   *
   * `claimed` is not a state of the payment: it says that the arithmetic below is one party's claim
   * and that the record will not assert it. Nothing in this record says paid or reversed on one
   * signature - a signature can honestly carry what its signer did, not that the other side agreed.
   */
  state: "unpaid" | "partial" | "paid" | "overpaid" | "reversed" | "claimed";
  /**
   * The arithmetic as the side that signed it claims it, when no shared fact exists. Named `claim`
   * so a reader cannot mistake it for the record's state.
   */
  claim: {
    by: string[];
    paid: string;
    reversed: string;
    net: string;
    state: "partial" | "paid" | "overpaid" | "reversed";
  } | null;
  /** What made this a shared fact, or null when it is still a claim. */
  settledBy: "both-parties" | "rail" | null;
  /** A reversal larger than the payment it reverses, when one was presented. */
  overReversal: string | null;
  receipts: string[];
}

export interface PaymentRecordVerdict {
  receipts: PaymentVerdict[];
  agreements: AgreementPayment[];
  valid: number;
  explanation: string[];
}

/**
 * Read a set of receipts as one payment record, per agreement.
 *
 * Only valid receipts count, and a reversal subtracts. Nothing here is signed: it is a reading of
 * evidence, and a missing receipt is not a missing payment (it may simply not have been presented).
 */
export function summarizePayments(verdicts: PaymentVerdict[]): PaymentRecordVerdict {
  const verified = verdicts.filter((verdict) => verdict.valid);
  // One receipt is one payment, however many times it is presented. Counting the same receipt twice
  // read a paid invoice as overpaid and listed it twice, which is arithmetic on a duplicate rather
  // than on money.
  const seen = new Set<string>();
  const valid = verified.filter((verdict) => {
    const id = verdict.receiptId;
    if (id === null) return true;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
  const duplicates = verified.length - valid.length;
  const failed = verdicts.length - verified.length;

  interface Running {
    entry: AgreementPayment;
    settledPaid: bigint;
    settledReversed: bigint;
    claimPaid: bigint;
    claimReversed: bigint;
    claimants: Set<string>;
    settled: Set<"both-parties" | "rail">;
  }
  const byAgreement = new Map<string, Running>();
  const running = (verdict: PaymentVerdict): Running => {
    const id = verdict.agreementId as string;
    let state = byAgreement.get(id);
    if (!state) {
      state = {
        entry: {
          agreementId: id,
          currency: verdict.currency,
          price: null,
          breakdown: verdict.price,
          paid: "0.00",
          reversed: "0.00",
          net: "0.00",
          state: "unpaid",
          claim: null,
          settledBy: null,
          overReversal: null,
          receipts: [],
        },
        settledPaid: 0n,
        settledReversed: 0n,
        claimPaid: 0n,
        claimReversed: 0n,
        claimants: new Set<string>(),
        settled: new Set<"both-parties" | "rail">(),
      };
      byAgreement.set(id, state);
    }
    state.entry.price = verdict.price?.total ?? state.entry.price;
    state.entry.breakdown = state.entry.breakdown ?? verdict.price;
    state.entry.receipts.push(verdict.receiptId ?? "?");
    return state;
  };

  // What was handed to this record, so the payment a reversal carries is not counted twice when the
  // payment itself was presented too.
  const presented = new Set(valid.map((verdict) => verdict.receiptId).filter((id): id is string => id !== null));
  for (const verdict of valid) {
    const state = running(verdict);
    // A reversal carries the payment it reverses, so a record handed only the reversal can still
    // count what was paid. Without this the same payment presented as its reversal alone read
    // "unpaid" with a negative net, which is the arithmetic of a payment that never happened.
    const carried = verdict.reversalOf !== null && presented.has(verdict.reversalOf) ? 0n : moneyToCents(verdict.reversesAmount ?? "0");
    const paidAmount = verdict.receiptState === "reversed"
      ? carried
      : verdict.receiptState === "paid" ? moneyToCents(verdict.amount ?? "0") : 0n;
    const reversedAmount = verdict.receiptState === "reversed" && verdict.state !== null
      ? moneyToCents(verdict.amount ?? "0")
      : 0n;
    if (verdict.receiptState === "reversed" && verdict.reversesAmount !== null && verdict.amount !== null &&
        moneyToCents(verdict.amount) > moneyToCents(verdict.reversesAmount)) {
      state.entry.overReversal = verdict.amount;
    }
    if (verdict.settled) {
      state.settledPaid += paidAmount;
      state.settledReversed += reversedAmount;
      if (verdict.settledBy !== null) state.settled.add(verdict.settledBy);
    } else {
      state.claimPaid += paidAmount;
      state.claimReversed += reversedAmount;
      for (const who of verdict.attestedBy) state.claimants.add(who);
    }
  }

  const readState = (paid: bigint, reversed: bigint, price: bigint | null): "unpaid" | "partial" | "paid" | "overpaid" | "reversed" => {
    const net = paid - reversed > 0n ? paid - reversed : 0n;
    if (paid === 0n) return "unpaid";
    if (net === 0n) return "reversed";
    if (price === null) return "partial";
    if (net >= price) return net > price ? "overpaid" : "paid";
    return "partial";
  };

  const explanation: string[] = [];
  for (const { entry, settledPaid, settledReversed, claimPaid, claimReversed, claimants, settled } of byAgreement.values()) {
    const price = entry.price === null ? null : moneyToCents(entry.price);
    const net = settledPaid - settledReversed;
    entry.paid = centsToMoney(settledPaid);
    entry.reversed = centsToMoney(settledReversed);
    entry.net = centsToMoney(net > 0n ? net : 0n);
    if (settled.size > 0) {
      entry.settledBy = settled.has("rail") ? "rail" : "both-parties";
      entry.state = readState(settledPaid, settledReversed, price);
      entry.claim = null;
    } else if (claimPaid > 0n || claimReversed > 0n) {
      const claimNet = claimPaid - claimReversed;
      entry.state = "claimed";
      entry.claim = {
        by: [...claimants].sort(),
        paid: centsToMoney(claimPaid),
        reversed: centsToMoney(claimReversed),
        net: centsToMoney(claimNet > 0n ? claimNet : 0n),
        state: readState(claimPaid, claimReversed, price) as "partial" | "paid" | "overpaid" | "reversed",
      };
    }
  }

  if (verdicts.length === 0) {
    explanation.push("no payment receipts on record");
  } else if (valid.length === 0) {
    explanation.push(`${verdicts.length} payment receipt(s) present, none verified`);
  } else {
    explanation.push(`${valid.length} verified payment receipt(s) over ${byAgreement.size} agreement(s)`);
    for (const entry of [...byAgreement.values()].map((state) => state.entry)) {
      if (entry.state === "claimed" && entry.claim !== null) {
        explanation.push(
          `${entry.agreementId}: claimed ${entry.claim.state} by ${entry.claim.by.join(", ")} (${entry.claim.net} of ${entry.price ?? "?"} ${entry.currency ?? "?"}), not settled: one side signed it`,
        );
      } else {
        explanation.push(
          `${entry.agreementId}: ${entry.state} (${entry.net} of ${entry.price ?? "?"} ${entry.currency ?? "?"}${entry.settledBy === null ? "" : `, settled by the ${entry.settledBy === "rail" ? "rail" : "two parties"}`})`,
        );
      }
      if (entry.overReversal !== null) {
        explanation.push(`${entry.agreementId}: a reversal of ${entry.overReversal} exceeds the payment it reverses and is not counted as a reversal`);
      }
    }
    if (failed > 0) {
      explanation.push(`${failed} receipt(s) did not verify and are not counted`);
    }
    if (duplicates > 0) {
      explanation.push(`${duplicates} receipt(s) were presented more than once and counted once`);
    }
  }
  return {
    receipts: verdicts,
    agreements: [...byAgreement.values()].map((state) => state.entry),
    valid: valid.length,
    explanation,
  };
}
