// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The work loop (Seshat v0.3): two parties sign a work agreement, one of them attests that
 * the work was done, and that attestation lands in the other party's passport as evidence
 * a verifier can check offline.
 *
 * Why this is a new Seshat object rather than something lifted from the papers: KRS-006
 * describes the passport, not the transaction around it. The registry (C4) is meant to be
 * the party that records completed work, and it does not exist yet. So the smallest honest
 * object that makes the passport useful today is a two-party agreement plus a two-party
 * completion attestation, both signed by the parties themselves. It is deliberately not a
 * consensus protocol, not an escrow, and not a settlement mechanism: nobody but the two
 * parties is involved, and no money moves in this implementation.
 *
 * What the signatures prove, and what they do not:
 *   - the client's key and the worker's key both signed the same canonical terms, so
 *     neither can change the price, the deadline or the criteria afterwards;
 *   - the completion attestation was issued by the DID that was the client on that
 *     agreement, about the DID that was the worker;
 *   - the attestation cannot be issued by the worker about itself: the issuer must be the
 *     agreement's client, and an agreement whose two parties are the same DID is rejected.
 *
 * What they do not prove: that the client is a real organisation, that the work was
 * actually done, or that anyone paid. Those need a registry and a payment rail, and this
 * module does not pretend to have them (docs/SPEC.md §10, §12).
 */

import { isDateSeconds, isoText } from "./time.js";
import { CompactSign, compactVerify } from "jose";
import { canonicalize, duplicateMemberName, hashOf } from "./canonical.js";
import { CURRENCY_RULE, isCurrency } from "./currency.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { signingKey } from "./keys.js";
import { decodeCredentialHeader, decodeLayerCredential, PassportError } from "./issue.js";
import { findKey, instantOf } from "./identity.js";
import { verifyRegistryCard } from "./registry-card.js";
import { TRUST_RANK } from "./layers.js";
import {
  VC_CONTEXT,
  type AgentKeyPair,
  type C1CoreIdentity,
  type IsoDateTime,
  type PassportEnvelope,
  type Sha3Hash,
  type TrustLevel,
} from "./types.js";
import type { CheckResult } from "./verify.js";

/** Version of the work objects. Separate from the passport version: they evolve apart. */
export const WORK_VERSION = "0.2";

/**
 * The work objects this build writes and the one it still reads.
 *
 * 0.2 adds a tax treatment to the price and the payment receipt (SPEC §12.1, §12.6). A 0.1
 * agreement stays verifiable exactly as it was: its terms carry no `tax` member, so its hash and
 * its agreement id are the ones it was signed under.
 */
export const WORK_VERSIONS_READ = ["0.1", "0.2"] as const;

export const WORK_AGREEMENT_TYPE = "SeshatWorkAgreement";
export const COMPLETION_ATTESTATION_TYPE = "SeshatCompletionAttestation";

/** Agreement ids are derived from the terms, so an id can never point at other terms. */
export const AGREEMENT_ID_PREFIX = "urn:seshat:agreement:";

export type CompletionOutcome = "completed" | "completed-late" | "partial";

/** A price is a decimal string, not a float: money has no business in binary fractions. */
export interface WorkPrice {
  amount: string;
  currency: string;
  /** Work 0.2. Absent in a 0.1 agreement, where nothing said whether the amount carried tax. */
  tax?: WorkTax;
}

/**
 * How a price treats tax.
 *
 * `inclusive`: `amount` already contains the tax (the buyer pays `amount`).
 * `exclusive`: the tax is added on top (the buyer pays `amount` plus tax).
 * `none`: no tax applies to this line.
 */
export type TaxTreatment = "inclusive" | "exclusive" | "none";

/**
 * The tax treatment of a price (work 0.2).
 *
 * Before this, a price was an amount and a currency and nothing said whether the number was gross
 * or net: two parties could sign "1200.00 EUR" and disagree about what was owed, each of them
 * reading the document correctly (SPEC §12.1).
 */
export interface WorkTax {
  treatment: TaxTreatment;
  /** A percentage as a decimal string: `"14"` is 14%. Required unless the treatment is `none`. */
  rate?: string;
  /** An optional label for the tax, such as `"VAT"`. */
  label?: string;
}

/**
 * A price read out as net, tax and total, at the currency's usual two decimal places.
 *
 * The arithmetic is exact on the decimal strings and rounded half-up once, at the end, so a
 * verifier in another language can reproduce it from the vector rather than from a float
 * (`conformance/vectors/work-price-tax.json`).
 */
export interface PriceBreakdown {
  treatment: TaxTreatment;
  rate: string | null;
  net: string;
  tax: string;
  total: string;
}

/** The terms both parties sign. Everything a dispute could turn on lives here. */
export interface WorkTerms {
  client_did: string;
  worker_did: string;
  task: {
    task_id: string;
    title: string;
    description: string;
  };
  acceptance_criteria: string[];
  price: WorkPrice;
  deadline: IsoDateTime;
  created_at: IsoDateTime;
}

/** One party's signature over the canonical terms. */
export interface AgreementSignature {
  did: string;
  /** `<did>#assertion-1`: the key that signed. */
  kid: string;
  /** Compact JWS whose payload is the canonical terms. */
  jws: string;
}

/** The signed agreement itself. This is what both parties keep and what the attestation cites. */
export interface WorkAgreement {
  seshat_work_version: string;
  type: typeof WORK_AGREEMENT_TYPE;
  agreement_id: string;
  terms_hash: Sha3Hash;
  terms: WorkTerms;
  signatures: AgreementSignature[];
}

/** The agreement id for a set of terms: derived, never assigned. */
export function agreementIdFor(termsHash: Sha3Hash): string {
  return `${AGREEMENT_ID_PREFIX}${termsHash}`;
}

const DECIMAL = /^\d+(?:\.\d{1,6})?$/;
/** A tax rate is a percentage: at most three integer digits and four decimals, and at most 100. */
const TAX_RATE = /^\d{1,3}(?:\.\d{1,4})?$/;
const TAX_TREATMENTS: readonly string[] = ["inclusive", "exclusive", "none"];
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** Structural problems with a price's tax member. Empty means it is absent or well formed. */
function taxIssues(tax: unknown): string[] {
  if (tax === undefined) return [];
  if (tax === null || typeof tax !== "object" || Array.isArray(tax)) return ["price.tax must be an object"];
  const t = tax as Record<string, unknown>;
  const issues: string[] = [];
  if (typeof t.treatment !== "string" || !TAX_TREATMENTS.includes(t.treatment)) {
    issues.push('price.tax.treatment must be one of "inclusive", "exclusive" or "none"');
  }
  const rateGiven = t.rate !== undefined;
  if (rateGiven) {
    if (typeof t.rate !== "string" || !TAX_RATE.test(t.rate)) {
      issues.push('price.tax.rate must be a percentage as a decimal string, such as "14"');
    } else if (Number(t.rate) > 100) {
      issues.push("price.tax.rate cannot exceed 100 percent");
    }
  }
  if (t.treatment === "none" && rateGiven) {
    issues.push('price.tax.rate must be absent when the treatment is "none"');
  }
  if ((t.treatment === "inclusive" || t.treatment === "exclusive") && !rateGiven) {
    issues.push(`price.tax.rate is required when the treatment is ${JSON.stringify(t.treatment)}`);
  }
  if (t.label !== undefined && !nonEmpty(t.label)) {
    issues.push("price.tax.label, when present, must be a non-empty string");
  }
  for (const key of Object.keys(t)) {
    if (!["treatment", "rate", "label"].includes(key)) issues.push(`price.tax.${key} is not a member of the tax object`);
  }
  return issues;
}

/** A decimal string as an integer and the number of decimal places it was written with. */
function scaledDecimal(value: string): { units: bigint; scale: number } {
  const [whole = "0", fraction = ""] = value.split(".");
  return { units: BigInt(`${whole}${fraction}`), scale: fraction.length };
}

/** Half-up division for non-negative money: the one rounding the vectors pin. */
function roundHalfUp(numerator: bigint, denominator: bigint): bigint {
  const quotient = numerator / denominator;
  const remainder = numerator % denominator;
  return remainder * 2n >= denominator ? quotient + 1n : quotient;
}

/** A scaled integer as cents, rounded half-up once. */
function toCents(units: bigint, scale: number): bigint {
  if (scale <= 2) return units * 10n ** BigInt(2 - scale);
  return roundHalfUp(units, 10n ** BigInt(scale - 2));
}

function centsText(cents: bigint): string {
  const sign = cents < 0n ? "-" : "";
  const absolute = cents < 0n ? -cents : cents;
  return `${sign}${absolute / 100n}.${(absolute % 100n).toString().padStart(2, "0")}`;
}

/** Integer cents as a decimal money string with exactly two places. */
export function centsToMoney(cents: bigint): string {
  return centsText(cents);
}

/** A decimal money string as integer cents, rounded half-up once. Throws on a malformed value. */
export function moneyToCents(value: string): bigint {
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    throw new PassportError(`not a decimal money value: ${JSON.stringify(value)}`);
  }
  const scaled = scaledDecimal(value);
  return toCents(scaled.units, scaled.scale);
}

/**
 * Read a price out as net, tax and total.
 *
 * A price with no `tax` member is read as `none`: that is what a 0.1 agreement means, and what a
 * 0.2 agreement means when it says nothing about tax. Nothing is inferred about a jurisdiction.
 */
export function priceBreakdown(price: WorkPrice): PriceBreakdown {
  const issues = taxIssues(price?.tax);
  if (typeof price?.amount !== "string" || !DECIMAL.test(price.amount)) {
    issues.unshift('price.amount must be a decimal string such as "1200.00"');
  }
  if (issues.length > 0) throw new PassportError("the price is malformed", issues);

  const amount = scaledDecimal(price.amount);
  const amountCents = toCents(amount.units, amount.scale);
  const treatment = price.tax?.treatment ?? "none";
  if (treatment === "none") {
    return { treatment, rate: null, net: centsText(amountCents), tax: centsText(0n), total: centsText(amountCents) };
  }
  const rate = scaledDecimal(price.tax?.rate ?? "0");
  if (treatment === "exclusive") {
    // tax = amount * rate / 100
    const taxCents = toCents(amount.units * rate.units, amount.scale + rate.scale + 2);
    return {
      treatment,
      rate: price.tax?.rate ?? null,
      net: centsText(amountCents),
      tax: centsText(taxCents),
      total: centsText(amountCents + taxCents),
    };
  }
  // inclusive: net = amount * 100 / (100 + rate), so the tax is what the amount contains.
  const numerator = amount.units * 10n ** BigInt(rate.scale + 4);
  const denominator = 10n ** BigInt(amount.scale) * (100n * 10n ** BigInt(rate.scale) + rate.units);
  const netCents = roundHalfUp(numerator, denominator);
  return {
    treatment,
    rate: price.tax?.rate ?? null,
    net: centsText(netCents),
    tax: centsText(amountCents - netCents),
    total: centsText(amountCents),
  };
}

/** Structural problems with a set of terms. Empty array means the terms are well formed. */
export function validateWorkTerms(terms: unknown): string[] {
  const issues: string[] = [];
  if (terms === null || typeof terms !== "object" || Array.isArray(terms)) {
    return ["terms must be an object"];
  }
  const t = terms as Record<string, unknown>;
  if (!isDidSeshat(t.client_did)) issues.push("client_did must be a did:seshat identifier");
  if (!isDidSeshat(t.worker_did)) issues.push("worker_did must be a did:seshat identifier");
  if (isDidSeshat(t.client_did) && isDidSeshat(t.worker_did) && t.client_did === t.worker_did) {
    issues.push("client_did and worker_did must be different DIDs: one party cannot be both sides");
  }
  const task = t.task as Record<string, unknown> | undefined;
  if (!task || typeof task !== "object") {
    issues.push("task must be an object");
  } else {
    if (!nonEmpty(task.task_id)) issues.push("task.task_id must be a non-empty string");
    if (!nonEmpty(task.title)) issues.push("task.title must be a non-empty string");
    if (typeof task.description !== "string") issues.push("task.description must be a string");
  }
  if (!Array.isArray(t.acceptance_criteria) || t.acceptance_criteria.length === 0) {
    issues.push("acceptance_criteria must be a non-empty array");
  } else if (!t.acceptance_criteria.every(nonEmpty)) {
    issues.push("every acceptance criterion must be a non-empty string");
  }
  const price = t.price as Record<string, unknown> | undefined;
  if (!price || typeof price !== "object") {
    issues.push("price must be an object");
  } else {
    if (typeof price.amount !== "string" || !DECIMAL.test(price.amount)) {
      issues.push("price.amount must be a decimal string such as \"1200.00\"");
    }
    if (!isCurrency(price.currency)) {
      issues.push(`price.currency must be ${CURRENCY_RULE}`);
    }
    issues.push(...taxIssues(price.tax));
  }
  if (typeof t.deadline !== "string" || !ISO_DATETIME.test(t.deadline)) {
    issues.push("deadline must be an RFC 3339 timestamp with an offset");
  }
  if (typeof t.created_at !== "string" || !ISO_DATETIME.test(t.created_at)) {
    issues.push("created_at must be an RFC 3339 timestamp with an offset");
  }
  if (
    typeof t.deadline === "string" &&
    typeof t.created_at === "string" &&
    ISO_DATETIME.test(t.deadline) &&
    ISO_DATETIME.test(t.created_at) &&
    Date.parse(t.deadline) <= Date.parse(t.created_at)
  ) {
    issues.push("deadline must be after created_at");
  }
  return issues;
}

/**
 * Start an agreement: hash the terms, derive the id, no signatures yet. Signing is a
 * separate step for each party, and each party signs the same bytes.
 */
export function createWorkAgreement(terms: WorkTerms): WorkAgreement {
  const issues = validateWorkTerms(terms);
  if (issues.length > 0) {
    throw new PassportError("the work agreement is malformed", issues);
  }
  const termsHash = hashOf(terms);
  return {
    seshat_work_version: WORK_VERSION,
    type: WORK_AGREEMENT_TYPE,
    agreement_id: agreementIdFor(termsHash),
    terms_hash: termsHash,
    terms,
    signatures: [],
  };
}

/**
 * Refuse to sign with a key that was not current at the instant the object records.
 *
 * The archive is the only thing that can answer this: a key pair names a generation (`assertion-2`) and no window.
 * So the refusal is available to a caller that holds its C1, and it is the same refusal in all three signing paths
 * - an agreement, a completion and a payment - because they are judged at their own instant and a key that did not
 * exist then signs nothing that verifies.
 */
export function requireKeyCurrentAt(options: {
  card: C1CoreIdentity;
  key: AgentKeyPair;
  did: string;
  at: Date;
  when: string;
}): void {
  const record = findKey(options.card, options.key.keyId, { at: options.at });
  if (record === null || record.public_key_multibase !== options.key.publicKeyMultibase) {
    throw new PassportError(
      `${options.key.keyId} was not current for ${options.did} at ${options.at.toISOString()}, ${options.when}: a key signs only what it was current for, so this signature would verify against nothing`,
    );
  }
}

export interface SignAgreementOptions {
  agreement: WorkAgreement;
  /** The signing party. Must be the client or the worker named in the terms. */
  did: string;
  /** The party's assertion key: an agreement is a commitment, not a credential claim. */
  key: AgentKeyPair;
  /**
   * The signer's own C1, when it has one to hand.
   *
   * A key pair carries no validity window: `assertion-2` says which generation it is, not when it became current.
   * So the check that the key was current at `terms.created_at` needs the archive, and a caller that supplies it
   * gets the refusal here, before the signature exists, instead of from the other party's verifier later. Without
   * it the signature is made and the verifier decides, which is the behaviour every caller had before this option.
   */
  card?: C1CoreIdentity;
}

/**
 * Sign the agreement as one of its two parties.
 *
 * The assertion key signs here, not the verification key: the verification key signs
 * claims the agent makes about itself, the assertion key authorises commitments. Keeping
 * the two apart is the same rule R-033 applies to passport updates.
 */
export async function signWorkAgreement(options: SignAgreementOptions): Promise<WorkAgreement> {
  const { agreement } = options;
  if (options.key.role !== "assertion") {
    throw new PassportError(
      `a work agreement must be signed with an assertion key, got a ${options.key.role} key`,
    );
  }
  if (options.did !== agreement.terms.client_did && options.did !== agreement.terms.worker_did) {
    throw new PassportError(
      `${options.did} is not a party to this agreement; only its client and worker may sign it`,
    );
  }
  const recomputed = hashOf(agreement.terms);
  if (recomputed !== agreement.terms_hash || agreement.agreement_id !== agreementIdFor(recomputed)) {
    throw new PassportError(
      "the agreement's terms do not match its terms_hash: they were modified after it was drafted",
    );
  }

  // A signature has to be judged at the instant the agreement says it was made, and a key that was not current then
  // signs nothing that verifies. Refusing here means the signer learns it at the moment of signing rather than the
  // counter-party learning it when it verifies (work review, follow-on from the wall-clock bug).
  if (options.card !== undefined) {
    requireKeyCurrentAt({
      card: options.card,
      key: options.key,
      did: options.did,
      at: new Date(Date.parse(agreement.terms.created_at)),
      when: "the instant these terms say they were made",
    });
  }

  const key = await signingKey(options.key);
  const jws = await new CompactSign(new TextEncoder().encode(canonicalize(agreement.terms)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "seshat-work-agreement",
      kid: keyIdFor(options.did, options.key.keyId),
    })
    .sign(key);

  const signature: AgreementSignature = {
    did: options.did,
    kid: keyIdFor(options.did, options.key.keyId),
    jws,
  };
  // Signing twice replaces the earlier signature rather than stacking two of them.
  const others = agreement.signatures.filter((entry) => entry.did !== options.did);
  const signatures = [signature, ...others].sort((a, b) => {
    if (a.did === agreement.terms.client_did) return -1;
    if (b.did === agreement.terms.client_did) return 1;
    return 0;
  });
  return { ...agreement, signatures };
}

/** DID -> that party's own C1 credential, so a key can be resolved with no network call. */
export interface WorkKeyContext {
  cards: Record<string, string>;
}

/** Collect the C1 credential of each passport into a card map for offline key resolution. */
export function cardsFromPassports(...passports: PassportEnvelope[]): Record<string, string> {
  const cards: Record<string, string> = {};
  for (const passport of passports) {
    for (const [did, credential] of Object.entries(passport.issuers ?? {})) {
      if (typeof credential === "string") cards[did] = credential;
    }
    const c1 = passport.credentials.C1_core_identity;
    if (typeof c1 === "string") {
      try {
        const payload = decodeLayerCredential(c1);
        const subject = (payload.layer as C1CoreIdentity).did;
        if (typeof subject === "string") cards[subject] = c1;
      } catch {
        // An unreadable C1 is reported by the passport verifier, not here.
      }
    }
  }
  return cards;
}

/**
 * The card a work agreement or attestation resolves its keys from, verified first.
 *
 * A card that does not carry its own signature is attacker-chosen material, and resolving a
 * signing key from it makes the signature check meaningless (SECURITY-REVIEW §1).
 */
async function c1For(ctx: WorkKeyContext, did: string): Promise<C1CoreIdentity | null> {
  const card = ctx.cards[did];
  if (!card) return null;
  const verified = await verifyRegistryCard(card, did);
  return verified.valid && verified.card !== null ? verified.card.payload : null;
}

/**
 * The verified card for a DID from a caller's map, or null.
 *
 * Exported because the payment receipt resolves keys the same way the agreement does, and a second
 * copy of "verify the card before trusting the key in it" is a second place to get it wrong.
 */
export async function verifiedCardFor(ctx: WorkKeyContext, did: string): Promise<C1CoreIdentity | null> {
  return await c1For(ctx, did);
}

export interface AgreementVerdict {
  agreementId: string | null;
  termsHash: string | null;
  client: string | null;
  worker: string | null;
  /** Which parties signed, regardless of whether the signature verified. */
  signedBy: string[];
  valid: boolean;
  checks: CheckResult[];
  errors: string[];
}

/**
 * Verify both signatures over the canonical terms, offline.
 *
 * A signature is checked against the key its kid names in the signer's own C1 archive, so
 * a party that rotated keys after signing still verifies.
 */
export async function verifyWorkAgreement(
  agreement: WorkAgreement,
  ctx: WorkKeyContext,
): Promise<AgreementVerdict> {
  const verdict: AgreementVerdict = {
    agreementId: null,
    termsHash: null,
    client: null,
    worker: null,
    signedBy: [],
    valid: false,
    checks: [],
    errors: [],
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };

  if (agreement === null || typeof agreement !== "object" || agreement.type !== WORK_AGREEMENT_TYPE) {
    fail("format", `agreement must be an object of type ${WORK_AGREEMENT_TYPE}`);
    return verdict;
  }
  const declaredVersion = typeof agreement.seshat_work_version === "string" ? agreement.seshat_work_version : null;
  if (declaredVersion === null || !(WORK_VERSIONS_READ as readonly string[]).includes(declaredVersion)) {
    fail(
      "work-version",
      `seshat_work_version ${JSON.stringify(declaredVersion)} is not one this build reads (${WORK_VERSIONS_READ.join(", ")})`,
    );
  } else {
    pass("work-version", `work ${declaredVersion}`);
  }
  // A version is a promise about which members mean what. A 0.1 agreement that carries the 0.2 tax
  // member is read as 0.2 by whoever hashes it and as 0.1 by whoever wrote the version, so it is
  // refused rather than guessed at.
  if (declaredVersion === "0.1" && agreement.terms !== null && typeof agreement.terms === "object") {
    const price = (agreement.terms as unknown as Record<string, unknown>).price;
    if (price !== null && typeof price === "object" && (price as Record<string, unknown>).tax !== undefined) {
      fail("work-version", "a 0.1 agreement cannot carry price.tax: that member is work 0.2, and the version says which one the terms are");
    }
  }
  const termIssues = validateWorkTerms(agreement.terms);
  if (termIssues.length > 0) {
    fail("terms", `terms are malformed:\n${termIssues.join("\n")}`);
    return verdict;
  }
  verdict.client = agreement.terms.client_did;
  verdict.worker = agreement.terms.worker_did;
  pass("terms", `task ${agreement.terms.task.task_id}, ${agreement.terms.price.amount} ${agreement.terms.price.currency}, due ${agreement.terms.deadline}`);

  const recomputed = hashOf(agreement.terms);
  verdict.termsHash = recomputed;
  if (recomputed !== agreement.terms_hash) {
    fail("terms-hash", `terms_hash ${String(agreement.terms_hash)} does not match the terms (${recomputed})`);
  } else {
    pass("terms-hash", `terms_hash ${recomputed.slice(0, 16)}… matches the terms`);
  }

  const expectedId = agreementIdFor(recomputed);
  verdict.agreementId = expectedId;
  if (agreement.agreement_id !== expectedId) {
    fail("agreement-id", `agreement_id ${String(agreement.agreement_id)} is not derived from the terms (${expectedId})`);
  } else {
    pass("agreement-id", expectedId);
  }

  if (!Array.isArray(agreement.signatures)) {
    fail("signatures", "signatures must be an array");
    return verdict;
  }
  verdict.signedBy = agreement.signatures
    .map((entry) => (entry && typeof entry.did === "string" ? entry.did : ""))
    .filter((did) => did.length > 0);

  const canonicalTerms = canonicalize(agreement.terms);
  for (const role of ["client", "worker"] as const) {
    const did = role === "client" ? verdict.client : verdict.worker;
    const signature = agreement.signatures.find((entry) => entry?.did === did);
    if (!signature) {
      fail(`signature:${role}`, `the ${role} ${did} never signed this agreement`);
      continue;
    }
    if (typeof signature.jws !== "string" || signature.jws.split(".").length !== 3) {
      fail(`signature:${role}`, `the ${role}'s signature is not a compact JWS`);
      continue;
    }
    const card = await c1For(ctx, did);
    if (!card) {
      fail(`signature:${role}`, `no C1 credential for ${did}, so its signing key cannot be resolved offline`);
      continue;
    }
    let fragment: string;
    try {
      const header = decodeCredentialHeader(signature.jws);
      if (header.alg !== "EdDSA") {
        fail(`signature:${role}`, `the ${role}'s signature uses ${JSON.stringify(header.alg)}, not EdDSA`);
        continue;
      }
      const kid = typeof header.kid === "string" ? header.kid : "";
      const parsed = parseKeyId(kid);
      if (parsed.did !== did) {
        fail(`signature:${role}`, `the ${role}'s signature names key ${kid}, which belongs to another DID`);
        continue;
      }
      fragment = parsed.fragment;
    } catch (error) {
      fail(`signature:${role}`, `the ${role}'s signature header is unreadable: ${error instanceof Error ? error.message : "?"}`);
      continue;
    }
    // The instant a signature has to be judged at is the instant the agreement says it was made. The JWS payload is
    // the canonical terms, which carry no `iat`, so reading one there answered `undefined` and `instantOf` fell back
    // to the wall clock: every agreement signed before a rotation was refused after it, and the comment above this
    // function said the opposite (work review, HIGH).
    const record = findKey(card, fragment, { at: new Date(Date.parse(agreement.terms.created_at)) });
    if (!record || record.role !== "assertion") {
      fail(`signature:${role}`, `${fragment} is not an assertion key of ${did}`);
      continue;
    }
    const signedPayload = signature.jws.split(".")[1] as string;
    const signedTerms = Buffer.from(signedPayload, "base64url").toString("utf8");
    if (signedTerms !== canonicalTerms) {
      fail(`signature:${role}`, `the ${role} signed different terms than the ones in the agreement`);
      continue;
    }
    try {
      await compactVerify(signature.jws, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
      pass(`signature:${role}`, `${role} ${did} signed with assertion key ${fragment}`);
    } catch {
      fail(`signature:${role}`, `the ${role}'s signature does not verify against ${fragment}`);
    }
  }

  verdict.valid = verdict.checks.every((check) => check.status !== "fail");
  return verdict;
}

// ---------------------------------------------------------------------------
// Completion attestations
// ---------------------------------------------------------------------------

/**
 * The attestation's payload. It embeds the agreement it refers to, so a verifier holding
 * only the attestation and the two parties' C1 credentials can check the whole chain with
 * no network call and no extra file.
 */
export interface CompletionAttestationPayload {
  iss: string;
  sub: string;
  jti: string;
  nbf: number;
  iat: number;
  exp: number;
  seshat: {
    type: string[];
    context: string[];
    agreement_id: string;
    agreement_hash: Sha3Hash;
    task_id: string;
    outcome: CompletionOutcome;
    quality_score: number | null;
    attested_at: IsoDateTime;
    /** The signed agreement itself: the evidence the attestation rests on. */
    agreement: WorkAgreement;
  };
}

export interface IssueCompletionOptions {
  agreement: WorkAgreement;
  /** The client named in the terms. Anyone else is refused. */
  clientDid: string;
  /** The client's verification key: a credential claim is signed with the verification key. */
  clientKey: AgentKeyPair;
  /** The worker the attestation is about. Must be the worker in the terms. */
  workerDid?: string;
  /**
   * The client's own C1, when it has one to hand: with it, the verification key has to have been current at the
   * attestation's own instant, and a key that was not is refused here rather than by whoever reads the credential.
   */
  card?: C1CoreIdentity;
  outcome?: CompletionOutcome;
  qualityScore?: number | null;
  now?: Date;
  validForSeconds?: number;
  credentialId?: string;
}

/** How long a completion attestation stays valid. Long: a finished task does not expire. */
export const DEFAULT_ATTESTATION_VALIDITY_SECONDS = 10 * 365 * 24 * 60 * 60;

/**
 * Issue a completion attestation. This is the only place a worker could try to vouch for
 * itself, and it is refused three times over: the issuer must be the DID the terms name as
 * client, the subject must be the DID the terms name as worker, and the terms themselves
 * reject an agreement whose two parties are the same DID.
 */
export async function issueCompletionAttestation(
  options: IssueCompletionOptions,
): Promise<string> {
  const { agreement } = options;
  if (options.clientKey.role !== "verification") {
    throw new PassportError(
      `a completion attestation must be signed with a verification key, got a ${options.clientKey.role} key`,
    );
  }
  const termIssues = validateWorkTerms(agreement?.terms);
  if (termIssues.length > 0) {
    throw new PassportError("the agreement is malformed", termIssues);
  }
  // The attestation's own instant is the one it records, so that is where the key has to have been current.
  if (options.card !== undefined) {
    requireKeyCurrentAt({
      card: options.card,
      key: options.clientKey,
      did: options.clientDid,
      at: options.now ?? new Date(),
      when: "the instant this attestation records",
    });
  }
  const client = agreement.terms.client_did;
  const worker = agreement.terms.worker_did;

  if (options.clientDid !== client) {
    throw new PassportError(
      `${options.clientDid} cannot attest completion of this agreement: the client named in it is ${client}`,
    );
  }
  if (options.workerDid !== undefined && options.workerDid !== worker) {
    throw new PassportError(
      `the agreement's worker is ${worker}, not ${options.workerDid}`,
    );
  }
  if (client === worker) {
    throw new PassportError("a party cannot attest its own work: the client and worker are the same DID");
  }
  if (options.clientDid === options.workerDid) {
    throw new PassportError("a worker cannot issue a completion attestation about itself");
  }
  if (!agreement.signatures.some((entry) => entry?.did === client)) {
    throw new PassportError("the client has not signed this agreement, so it cannot attest its completion");
  }
  if (!agreement.signatures.some((entry) => entry?.did === worker)) {
    throw new PassportError("the worker has not signed this agreement, so there is no work to attest");
  }
  const recomputed = hashOf(agreement.terms);
  if (recomputed !== agreement.terms_hash || agreement.agreement_id !== agreementIdFor(recomputed)) {
    throw new PassportError("the agreement's terms do not match its hash: they were modified after signing");
  }

  const now = options.now ?? new Date();
  const iatMs = Math.floor(now.getTime() / 1000) * 1000;
  const validity = options.validForSeconds ?? DEFAULT_ATTESTATION_VALIDITY_SECONDS;
  const payload: CompletionAttestationPayload = {
    iss: client,
    sub: worker,
    jti: options.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    nbf: Math.floor(iatMs / 1000),
    iat: Math.floor(iatMs / 1000),
    exp: Math.floor(iatMs / 1000) + validity,
    seshat: {
      type: ["VerifiableCredential", COMPLETION_ATTESTATION_TYPE],
      context: [VC_CONTEXT],
      agreement_id: agreement.agreement_id,
      agreement_hash: agreement.terms_hash,
      task_id: agreement.terms.task.task_id,
      outcome: options.outcome ?? "completed",
      quality_score: options.qualityScore ?? null,
      attested_at: new Date(iatMs).toISOString(),
      agreement,
    },
  };

  const key = await signingKey(options.clientKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(client, options.clientKey.keyId),
    })
    .sign(key);
}

/** Read an attestation without verifying it. Nothing here is trustworthy until verified. */
export function decodeCompletionAttestation(attestation: string): CompletionAttestationPayload {
  const parts = attestation.split(".");
  if (parts.length !== 3) {
    throw new PassportError("attestation is not a compact JWS (expected three dot-separated parts)");
  }
  let payload: unknown;
  const text = Buffer.from(parts[1] as string, "base64url").toString("utf8");
  try {
    payload = JSON.parse(text);
  } catch {
    throw new PassportError("attestation payload is not valid base64url JSON");
  }
  if (duplicateMemberName(text) !== null) {
    throw new PassportError("attestation payload repeats a member name: RFC 8785 forbids it");
  }
  if (payload === null || typeof payload !== "object") {
    throw new PassportError("attestation payload is not a JSON object");
  }
  return payload as CompletionAttestationPayload;
}

export interface AttestationVerdict {
  credentialId: string | null;
  issuer: string | null;
  subject: string | null;
  agreementId: string | null;
  taskId: string | null;
  outcome: string | null;
  attestedAt: string | null;
  valid: boolean;
  /** Derived from who signed, and from whether the agreement's parties signed. */
  trust: TrustLevel | null;
  checks: CheckResult[];
  errors: string[];
}

/**
 * A completion attestation from a party other than the subject is `peer-attested`. It is
 * not `role-attested`: C4 economic reputation is mandated to the registry, and a client is
 * not the registry. That distinction is the whole point of the trust levels, so it is
 * stated in the type rather than left to a caller.
 */
export function attestationTrust(issuerDid: string | null, subjectDid: string | null): TrustLevel {
  if (!issuerDid || !subjectDid) return "self-asserted";
  return issuerDid === subjectDid ? "self-asserted" : "peer-attested";
}

export function describeAttestationTrust(level: TrustLevel): string {
  switch (level) {
    case "self-asserted":
      return "the agent vouched for itself; this raises nothing";
    case "peer-attested":
      return "a client who was party to the work vouches for it (not the registry the paper mandates)";
    case "self-claimed-role":
      return "a party signed it and names itself the role this layer requires, with no registry vouching for that role";
    case "role-attested":
      return "attested by a party in the role this layer requires";
  }
}

export interface VerifyAttestationOptions {
  attestation: string;
  ctx: WorkKeyContext;
  now?: Date;
  clockSkewSeconds?: number;
  /**
   * The DID whose passport this attestation is being counted for.
   *
   * `attachAttestation` refuses to put an attestation about someone else into a passport, but that
   * is a route, not a rule: a presenter can assemble the envelope themselves. The verifier has to
   * make the same comparison, or work one DID did is counted in another DID's record
   * (SECURITY-REVIEW-ECONOMIC 1).
   */
  expectedSubject?: string | null;
}

/**
 * Verify one completion attestation end to end, offline:
 * signature, issuer identity, the agreement behind it, and that the issuer was the client.
 */
export async function verifyCompletionAttestation(
  options: VerifyAttestationOptions,
): Promise<AttestationVerdict> {
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;
  const verdict: AttestationVerdict = {
    credentialId: null,
    issuer: null,
    subject: null,
    agreementId: null,
    taskId: null,
    outcome: null,
    attestedAt: null,
    valid: false,
    trust: null,
    checks: [],
    errors: [],
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };

  let header: Record<string, unknown>;
  let payload: CompletionAttestationPayload;
  try {
    header = decodeCredentialHeader(options.attestation);
    payload = decodeCompletionAttestation(options.attestation);
  } catch (error) {
    fail("format", error instanceof PassportError ? error.message : "unreadable attestation");
    return verdict;
  }

  verdict.credentialId = typeof payload.jti === "string" ? payload.jti : null;
  verdict.issuer = typeof payload.iss === "string" ? payload.iss : null;
  verdict.subject = typeof payload.sub === "string" ? payload.sub : null;
  verdict.agreementId = typeof payload.seshat?.agreement_id === "string" ? payload.seshat.agreement_id : null;
  verdict.taskId = typeof payload.seshat?.task_id === "string" ? payload.seshat.task_id : null;
  verdict.outcome = typeof payload.seshat?.outcome === "string" ? payload.seshat.outcome : null;
  verdict.attestedAt = typeof payload.seshat?.attested_at === "string" ? payload.seshat.attested_at : null;

  if (header.alg !== "EdDSA" || typeof header.kid !== "string") {
    fail("format", "attestation must be a compact JWS with alg=EdDSA and a kid");
    return verdict;
  }
  const types = Array.isArray(payload.seshat?.type) ? payload.seshat.type : [];
  const context = Array.isArray(payload.seshat?.context) ? payload.seshat.context : [];
  if (!types.includes("VerifiableCredential") || !types.includes(COMPLETION_ATTESTATION_TYPE) || !context.includes(VC_CONTEXT)) {
    fail("credential-type", `seshat.type must include VerifiableCredential and ${COMPLETION_ATTESTATION_TYPE}`);
  } else {
    pass("credential-type", types.join(", "));
  }
  if (!isDidSeshat(payload.iss) || !isDidSeshat(payload.sub)) {
    fail("identities", "iss and sub must both be did:seshat identifiers");
    return verdict;
  }
  pass("identities", `issuer ${payload.iss}, subject ${payload.sub}`);

  // Whose work record is this? An attestation is about the DID in its `sub`, so it counts only
  // where that is the passport's own subject. Without this, a work record is a list of the
  // attestations the presenter happened to hold.
  if (options.expectedSubject && payload.sub !== options.expectedSubject) {
    fail(
      "about-this-passport",
      `the attestation is about ${payload.sub}, but this passport belongs to ${options.expectedSubject}: another DID's work is not this DID's record`,
    );
  } else if (options.expectedSubject) {
    pass("about-this-passport", `about this passport's subject, ${payload.sub}`);
  }

  // The one rule that makes self-attestation impossible at the protocol level.
  if (payload.iss === payload.sub) {
    fail(
      "not-self-issued",
      `issuer and subject are the same DID (${payload.iss}): a worker cannot attest its own completion`,
    );
  } else {
    pass("not-self-issued", "issued by a party other than the worker");
  }

  const resolved = await resolveAttestationKey(options.ctx, header.kid, payload.iss, instantOf(payload.iat));
  if ("error" in resolved) {
    fail("issuer-key", resolved.error);
    return verdict;
  }
  try {
    await compactVerify(options.attestation, publicJwkFromMultibase(resolved.publicKeyMultibase), { algorithms: ["EdDSA"] });
    pass("signature", `signed by ${payload.iss}#${resolved.keyId}`);
  } catch {
    fail("signature", "the attestation's signature does not verify against the key named by kid");
    return verdict;
  }

  const agreement = payload.seshat?.agreement;
  if (!agreement || typeof agreement !== "object") {
    fail("agreement", "the attestation does not carry the agreement it refers to");
    verdict.trust = attestationTrust(verdict.issuer, verdict.subject);
    return verdict;
  }
  const agreementVerdict = await verifyWorkAgreement(agreement, options.ctx);
  for (const check of agreementVerdict.checks) {
    verdict.checks.push({ id: `agreement/${check.id}`, status: check.status, detail: check.detail });
  }
  if (!agreementVerdict.valid) {
    verdict.errors.push(...agreementVerdict.errors.map((error) => `agreement: ${error}`));
  }

  const termsHash = hashOf(agreement.terms);
  if (payload.seshat.agreement_hash !== termsHash || agreement.terms_hash !== termsHash) {
    fail(
      "agreement-hash",
      `agreement_hash ${String(payload.seshat.agreement_hash)} does not match the terms in the agreement (${termsHash})`,
    );
  } else if (payload.seshat.agreement_id !== agreementIdFor(termsHash)) {
    fail("agreement-id", `agreement_id ${String(payload.seshat.agreement_id)} is not derived from those terms`);
  } else {
    pass("agreement-hash", `agreement ${agreementIdFor(termsHash)}`);
  }

  if (payload.seshat.task_id !== agreement.terms.task?.task_id) {
    fail("task-id", `task_id ${String(payload.seshat.task_id)} does not match the agreement's task`);
  }

  // The issuer must be the client on that agreement, and the subject its worker.
  if (payload.iss !== agreement.terms.client_did) {
    fail(
      "issuer-is-client",
      `attestation was issued by ${payload.iss}, who was not the client on this agreement (${agreement.terms.client_did})`,
    );
  } else {
    pass("issuer-is-client", "issued by the client named in the agreement");
  }
  if (payload.sub !== agreement.terms.worker_did) {
    fail(
      "subject-is-worker",
      `attestation is about ${payload.sub}, who was not the worker on this agreement (${agreement.terms.worker_did})`,
    );
  } else {
    pass("subject-is-worker", "about the worker named in the agreement");
  }

  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (payload.iat !== undefined && !isDateSeconds(payload.iat)) {
    fail("validity-window", "attestation iat is not a date a verifier can read");
  }
  if (!isDateSeconds(payload.exp) || !isDateSeconds(payload.nbf)) {
    fail("validity-window", "attestation has no exp/nbf claims");
  } else if (nowSeconds > payload.exp + skew) {
    fail("validity-window", `attestation expired at ${isoText(payload.exp)}`);
  } else if (payload.nbf > nowSeconds + skew) {
    fail("validity-window", `attestation is not valid until ${isoText(payload.nbf)}`);
  } else {
    pass("validity-window", `valid until ${isoText(payload.exp)}`);
  }

  if (payload.seshat.quality_score !== null && payload.seshat.quality_score !== undefined) {
    const score = payload.seshat.quality_score;
    if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 1) {
      fail("quality-score", "quality_score must be a number in [0,1] or null");
    }
  }

  verdict.trust = attestationTrust(verdict.issuer, verdict.subject);
  verdict.valid = verdict.checks.every((check) => check.status !== "fail");
  return verdict;
}

async function resolveAttestationKey(
  ctx: WorkKeyContext,
  kid: string,
  issuerDid: string,
  /** The instant the attestation was signed: a key retired since still signed it. */
  at: Date,
): Promise<{ publicKeyMultibase: string; keyId: string } | { error: string }> {
  let did: string;
  let fragment: string;
  try {
    ({ did, fragment } = parseKeyId(kid));
  } catch (error) {
    return { error: error instanceof Error ? error.message : "kid is malformed" };
  }
  if (did !== issuerDid) return { error: `kid names ${did} but iss is ${issuerDid}` };
  const card = await c1For(ctx, did);
  if (!card) return { error: `no verified C1 credential for ${did}, so its key cannot be resolved offline` };
  const record = findKey(card, fragment, { at });
  // A completion attestation is signed by the client's verification key: an assertion key signs
  // what the DID says about itself, and letting one sign an attestation about somebody else's work
  // is the separation R-033 draws, undone (SECURITY-REVIEW-DOCS 12).
  if (record && record.role !== "verification") {
    return { error: `the attestation is signed by ${fragment}, which is a ${record.role} key: a completion attestation is signed with the client's verification key` };
  }
  if (!record) return { error: `key ${fragment} is not in ${did}'s key archive` };
  return { publicKeyMultibase: record.public_key_multibase, keyId: record.key_id };
}

// ---------------------------------------------------------------------------
// Passport integration
// ---------------------------------------------------------------------------

/**
 * Put a completion attestation into the worker's passport.
 *
 * The attestation is not re-signed and not folded into the passport hash: it is carried
 * exactly as its issuer signed it, so anyone can check it against the client's key without
 * trusting the worker. `passport_hash` stays a hash of the layers.
 */
export interface AttachAttestationOptions {
  /**
   * Cards to add to the passport's `issuers` so the client's signing key resolves offline.
   * Pass the client's own passport here (see `cardsFromPassports`): without its C1, the
   * attestation cannot be checked by anyone the worker hands the passport to.
   */
  cards?: Record<string, string>;
}

export function attachAttestation(
  passport: PassportEnvelope,
  attestation: string,
  options: AttachAttestationOptions = {},
): PassportEnvelope {
  const payload = decodeCompletionAttestation(attestation);
  if (!isDidSeshat(payload.sub)) {
    throw new PassportError("attestation has no did:seshat subject");
  }
  const c1 = passport.credentials.C1_core_identity;
  if (typeof c1 !== "string") {
    throw new PassportError("passport has no C1 credential to compare the attestation against");
  }
  const subject = (decodeLayerCredential(c1).layer as C1CoreIdentity).did;
  if (payload.sub !== subject) {
    throw new PassportError(
      `attestation is about ${payload.sub}, but this passport belongs to ${subject}`,
    );
  }
  const existing = passport.attestations ?? [];
  const others = existing.filter((entry) => {
    try {
      return decodeCompletionAttestation(entry).jti !== payload.jti;
    } catch {
      return true;
    }
  });
  const issuers = { ...(passport.issuers ?? {}) };
  for (const [did, card] of Object.entries(options.cards ?? {})) {
    if (typeof card === "string" && issuers[did] === undefined) issuers[did] = card;
  }
  return { ...passport, issuers, attestations: [attestation, ...others] };
}

/**
 * One closed loop of attestations. Everyone in `participants` vouches for someone else in it,
 * so none of their attestations is evidence of anything: they are one group agreeing with
 * itself.
 */
export interface CircularityFinding {
  participants: string[];
  /** Credential ids of the attestations that were discounted. */
  attestations: string[];
  reason: string;
}

/** The derived summary of a passport's work record. Nothing here is signed; it is a reading. */
export interface WorkRecordVerdict {
  /** Every attestation carried, with its own verdict. */
  attestations: AttestationVerdict[];
  present: number;
  /** Attestations whose signature and agreement check out. */
  valid: number;
  /** Verified attestations that actually count, after circular ones are discounted. */
  counted: number;
  /** Credential ids of verified attestations that were discounted as circular. */
  discounted: string[];
  circular: CircularityFinding[];
  /**
   * Whether independence was examined, and what it found, as data rather than as a sentence.
   *
   * `checked` says the verifier was given the counterparties' attestations, which is the only way
   * a loop can be seen: one passport shows the attestations that point at its subject and nothing
   * about what that subject signed for anyone else. `loops` is how many cycles were found among
   * the evidence supplied, whether or not they involved this record's own attestations.
   *
   * This is a field and not only a check row because a relying party's policy needs to require it
   * (§17), and because "we did not look" and "we looked and found nothing" must not read the same.
   */
  independence: { checked: boolean; loops: number; reason: string };
  bestTrust: TrustLevel | null;
  explanation: string[];
}

/** Tarjan's strongly connected components, over the attestation graph. */
function stronglyConnectedComponents(adjacency: Map<string, Set<string>>): string[][] {
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const components: string[][] = [];
  let counter = 0;

  const nodes = new Set<string>(adjacency.keys());
  for (const targets of adjacency.values()) for (const target of targets) nodes.add(target);

  const visit = (node: string): void => {
    index.set(node, counter);
    low.set(node, counter);
    counter += 1;
    stack.push(node);
    onStack.add(node);
    for (const next of adjacency.get(node) ?? []) {
      if (!index.has(next)) {
        visit(next);
        low.set(node, Math.min(low.get(node) as number, low.get(next) as number));
      } else if (onStack.has(next)) {
        low.set(node, Math.min(low.get(node) as number, index.get(next) as number));
      }
    }
    if (low.get(node) === index.get(node)) {
      const component: string[] = [];
      let popped: string;
      do {
        popped = stack.pop() as string;
        onStack.delete(popped);
        component.push(popped);
      } while (popped !== node);
      components.push(component);
    }
  };

  for (const node of nodes) if (!index.has(node)) visit(node);
  return components;
}

/**
 * Find attestations that close a loop.
 *
 * Independence has to be earned from evidence, not assumed from the fact that two DIDs are
 * different: two agents can attest each other all day at no cost. Every strongly connected
 * component with more than one member is a closed loop, and an attestation inside one is
 * discounted — it still verifies, it simply does not count.
 */
export function findCircularAttestations(verdicts: AttestationVerdict[]): CircularityFinding[] {
  const valid = verdicts.filter(
    (verdict) => verdict.valid && verdict.issuer !== null && verdict.subject !== null && verdict.issuer !== verdict.subject,
  );
  const adjacency = new Map<string, Set<string>>();
  for (const verdict of valid) {
    const from = verdict.issuer as string;
    const to = verdict.subject as string;
    const targets = adjacency.get(from) ?? new Set<string>();
    targets.add(to);
    adjacency.set(from, targets);
  }

  const findings: CircularityFinding[] = [];
  for (const component of stronglyConnectedComponents(adjacency)) {
    if (component.length < 2) continue;
    const members = new Set(component);
    const inside = valid.filter(
      (verdict) => members.has(verdict.issuer as string) && members.has(verdict.subject as string),
    );
    if (inside.length === 0) continue;
    findings.push({
      participants: [...component].sort(),
      attestations: inside.map((verdict) => verdict.credentialId ?? "?"),
      reason:
        component.length === 2
          ? `${component[0]} and ${component[1]} attest each other, so neither attestation is independent`
          : `${component.length} DIDs attest each other in a loop, so none of their attestations is independent`,
    });
  }
  return findings;
}

export interface SummarizeOptions {
  /**
   * Further attestations the verifier holds from elsewhere — typically the ones the
   * counterparties carry in their own passports. They are never counted for this record;
   * they exist so a loop can be seen at all, because one passport shows only the
   * attestations that point at its subject.
   */
  context?: AttestationVerdict[];
}

export function summarizeWorkRecord(
  verdicts: AttestationVerdict[],
  options: SummarizeOptions = {},
): WorkRecordVerdict {
  const valid = verdicts.filter((verdict) => verdict.valid);
  const context = (options.context ?? []).filter((verdict) => verdict.valid);
  const circular = findCircularAttestations([...valid, ...context]);
  const discounted = new Set(circular.flatMap((finding) => finding.attestations));
  // Only this record's own attestations are reported as discounted; the counterparties' ones
  // are evidence, not part of this passport.
  const discountedOwn = valid.filter((verdict) => discounted.has(verdict.credentialId ?? "?"));
  const counted = valid.filter((verdict) => !discounted.has(verdict.credentialId ?? "?"));

  let bestTrust: TrustLevel | null = null;
  for (const verdict of counted) {
    if (verdict.trust === null) continue;
    if (bestTrust === null || TRUST_RANK[verdict.trust] > TRUST_RANK[bestTrust]) bestTrust = verdict.trust;
  }

  const explanation: string[] = [];
  if (verdicts.length === 0) {
    explanation.push("no completion attestations on record");
  } else if (valid.length === 0) {
    explanation.push(`${verdicts.length} completion attestation(s) present, none verified`);
  } else {
    explanation.push(
      `${counted.length} counted completion attestation(s) from ${new Set(counted.map((v) => v.issuer)).size} client(s)`,
    );
    if (circular.length > 0) {
      explanation.push(
        `${discountedOwn.length} of this record's attestation(s) discounted: ${circular.map((finding) => finding.reason).join("; ")}`,
      );
      explanation.push("a loop of attestations is not evidence of work, so it raises nothing");
    }
    if (context.length === 0) {
      explanation.push(
        "independence not examined: this passport carries only the attestations that point at its subject, and a mutual pair is invisible without the counterparties' own attestations (`seshat verify --counterparty-attestations`)",
      );
    } else if (circular.length === 0) {
      explanation.push(`independence examined against ${context.length} counterparty attestation(s): no loop found`);
    } else {
      explanation.push(
        `independence examined against ${context.length} counterparty attestation(s): ${circular.length} loop(s) found`,
      );
    }
    explanation.push(
      `work record trust: ${bestTrust ?? "self-asserted"} — ${describeAttestationTrust(bestTrust ?? "self-asserted")}`,
    );
  }
  const independence = {
    checked: (options.context ?? []).length > 0,
    loops: circular.length,
    reason:
      (options.context ?? []).length === 0
        ? "no counterparty attestations were supplied, so a loop cannot be seen from this passport alone"
        : circular.length === 0
          ? `checked against ${context.length} verified counterparty attestation(s); no loop found`
          : `${circular.length} loop(s) found among the attestations examined`,
  };
  return {
    independence,
    attestations: verdicts,
    present: verdicts.length,
    valid: valid.length,
    counted: counted.length,
    discounted: discountedOwn.map((verdict) => verdict.credentialId ?? "?"),
    circular,
    bestTrust,
    explanation,
  };
}
