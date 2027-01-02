// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The six steps of a small job, run for real.
 *
 * This module is the whole workbench: it owns the two people, their agents' passports, the
 * agreement, the completion attestation and the payment receipt, and it answers every question
 * the page asks with a call into the library rather than with a stored answer. The page above it
 * renders what is here; nothing here knows what HTML is.
 *
 * One thing is simulated, and the page says so on every screen that shows it: the second person.
 * Both participants run inside this one process, because the person testing has one phone. Each
 * still has its own keys and signs with them; what is missing is a second device, not a second
 * signature.
 *
 * The payment rail is not simulated. The page holds no key: it says what to pay and where, the
 * person pays from their own wallet, and the page reads the chain to check the transfer before it
 * records anything (SPEC §12.7). With no wallet configured it refuses and says what to set.
 *
 * Everything else is real: Ed25519 keys generated here, a registry started here, revocation bits
 * reserved here, and verdicts computed by verifying signatures and status lists, never by reading
 * a flag this module set.
 */

import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  decodeCompletionAttestation,
  didDocumentForRegistration,
  evaluateCapability,
  generateAgentIdentity,
  HttpStatusListFetcher,
  isCurrency,
  issueCompletionAttestation,
  issuePaymentReceipt,
  PassportError,
  moneyToCents,
  priceBreakdown,
  RegistryClient,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  signPaymentReceipt,
  signWorkAgreement,
  startRegistryServer,
  summarizePayments,
  verifyCompletionAttestation,
  verifyPassport,
  verifyPaymentReceipt,
  verifyPaymentReceiptWithRail,
  verifyWorkAgreement,
  type AgentIdentity,
  type Capability,
  type CredentialStatus,
  type LayerInput,
  type PassportEnvelope,
  type PaymentReceipt,
  type PriceBreakdown,
  type JsonRpcCall,
  type RailConfig,
  type SampleProfile,
  type VerifyResult,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";
import { loadOrCreateRegistryIdentity } from "../src/registry.js";
import type { RunningRegistry } from "../src/registry.js";

const DAY_MS = 86_400_000;
const PASSPORT_VALID_SECONDS = 30 * 86_400;

/** A refusal the page can show as a sentence. Everything else is a bug and propagates. */
export class StudioRefused extends Error {
  constructor(message: string, readonly detail: string[] = []) {
    super(message);
    this.name = "StudioRefused";
  }
}

export interface PersonView {
  role: "you" | "them";
  /** A label on the page, not a protocol field: the wire format has no person name. */
  person: string;
  agentName: string;
  did: string;
  registered: boolean;
  status: string | null;
  strength: string | null;
  layers: { layer: string; present: boolean; trust: string; issuer: string | null }[];
  /** What the revocation check answered, in its own words: never an adjective about work. */
  revocation: string;
  capabilities: { capability: string; limits: string }[];
  work: { valid: number; present: number; bestTrust: string | null } | null;
}

export interface CheckView {
  label: string;
  ok: boolean;
  detail: string;
}

/** A fiat unit is three letters; a token such as USDC is not one, and carries no tax line here. */
const FIAT_UNIT = /^[A-Z]{3}$/;

/**
 * The wallet this page pays from, when one is configured. All of it is configuration: the page holds
 * no key, and the chain names no DID, so which address belongs to which party is this page's claim.
 */
export interface StudioRailConfig {
  /** The rail token the receipt will name, such as `x402:eip155:84532:usdc`. */
  rail: string;
  /** The token contract the rail settles. */
  asset: string;
  /** The unit the token moves in, as the agreement is priced: `USDC`. */
  currency: string;
  /** The worker's wallet: where the money goes. */
  address: string;
  /** The human's own wallet: where the money comes from. The page never signs for it. */
  payer: string;
  /** The most this page may take in one payment, in the job's unit. */
  cap: string;
  /** The JSON-RPC endpoint to read when checking the transfer. */
  rpc?: string;
  /** Blocks the transfer must be buried under before this page counts it. */
  minFinality?: number;
}

/** What the page tells the human to pay. Nothing has moved when this is produced. */
export interface PaymentRequestView {
  rail: string;
  address: string;
  amount: string;
  currency: string;
  cap: string;
}

/** The payment step as the page reads it: what to pay, what was recorded, and what made it shared. */
export interface PaymentStepView {
  request: PaymentRequestView | null;
  /** Why the page cannot take a payment yet, when it cannot. */
  refusal: string | null;
  rail: StudioRailConfig | null;
  paid: {
    receiptId: string;
    amount: string;
    currency: string;
    rail: string;
    externalRef: string;
    signatures: number;
  } | null;
  state: string | null;
  settledBy: "rail" | "both-parties" | null;
  trust: string | null;
  /** The rail checks, so a page can show the comparison rather than a summary of it. */
  checks: { id: string; status: string; detail: string }[];
}

export interface PaymentView {
  receiptId: string;
  amount: string;
  currency: string;
  rail: string;
  externalRef: string;
  paidAt: string;
  coversPrice: boolean | null;
  priceTotal: string | null;
  trust: string | null;
  /** The record as one signature leaves it: a claim, named as one. */
  claim: { by: string[]; state: string; net: string } | null;
  /** The record as both signatures leave it: a shared fact. */
  settled: { state: string; settledBy: string | null; net: string } | null;
  /** What was reversed, when a reversal was presented: the row only exists when it does. */
  reversed: string | null;
  signatures: number;
}

export interface TermsView {
  title: string;
  description: string;
  currency: string;
  price: PriceBreakdown;
  deadline: string;
  agreementId: string;
  termsHash: string;
  signedByYou: boolean;
  signedByThem: boolean;
  bothSigned: boolean;
  /** Why a half-signed agreement is not valid, in the library's own words. */
  halfSignedDetail: string | null;
}

export interface AttestationView {
  issued: boolean;
  valid: boolean;
  /** The worker's strength before and after the attestation was attached, read from verdicts. */
  strengthBefore: string | null;
  strengthAfter: string | null;
  trust: string | null;
  outcome: string | null;
  quality: number | null;
  issuerIsClient: boolean;
  subjectIsWorker: boolean;
  /** Why the worker's own attestation was refused, in a sentence. */
  selfRefusal: string | null;
  /** The same refusal in the library's words, kept because they are the evidence. */
  selfRefusalRaw: string | null;
}

export interface ArtifactView {
  name: string;
  json: string;
}

/** Everything the page renders, and nothing the page has to compute. */
export interface StudioView {
  step: number;
  registryUrl: string;
  registryDid: string;
  you: PersonView | null;
  them: PersonView | null;
  limit: { amount: string; currency: string } | null;
  limitAsk: { value: string; allowed: boolean; detail: string } | null;
  terms: TermsView | null;
  attestation: AttestationView | null;
  payment: PaymentView | null;
  paymentStep: PaymentStepView;
  price: { amount: string; currency: string; total: string; taxLine: string | null } | null;
  shareUrl: string | null;
  shareToken: string | null;
  artifacts: ArtifactView[];
  cannotShow: string[];
}

/** The stranger's page: the same seven checks the command-line demo runs, from files alone. */
export interface VerdictView {
  generatedAt: string;
  checks: CheckView[];
  accepted: boolean;
  you: PersonView | null;
  them: PersonView | null;
  terms: { title: string; agreementId: string; termsHash: string; deadline: string } | null;
  payment: PaymentView | null;
  artifacts: ArtifactView[];
  cannotShow: string[];
  registryUrl: string;
}

interface Participant {
  role: "you" | "them";
  person: string;
  agentName: string;
  profile: SampleProfile;
  identity: AgentIdentity;
  status: CredentialStatus | null;
  passport: PassportEnvelope | null;
  registered: boolean;
}

const YOU_NAME = "You";
const THEM_NAME = "Nadia";

function profileFor(agentName: string, creatorDid: string, domain: string): SampleProfile {
  return {
    name: agentName,
    version: "1.0.0",
    domain,
    subdomain: domain,
    languages: ["ar", "en"],
    guild: "Cairo Agents Guild",
    guildDid: creatorDid,
    creatorDid,
  };
}

function short(value: string | null): string {
  if (!value) return "none";
  return value.length > 30 ? `${value.slice(0, 16)}…${value.slice(-8)}` : value;
}

/** The last characters of an identifier: what a person actually compares. */
function tailOf(value: string | null, length = 8): string {
  if (!value) return "none";
  return value.length > length ? `…${value.slice(-length)}` : value;
}

/**
 * One job, from an empty process to a link a stranger can open.
 *
 * Every method below is one tap. Each refuses, in words, when it is asked for something the
 * protocol will not do - a price above the stated limit, a signature from the wrong party, a
 * worker vouching for its own work - so the page can show the refusal instead of hiding it.
 */
export class Studio {
  private registry: RunningRegistry | null = null;
  private ledger: AgentIdentity | null = null;
  private guild: AgentIdentity | null = null;
  private guard: AgentIdentity | null = null;
  private issuerCards: Record<string, string> = {};
  /** The registry's attestation of each issuer's role, served with its card. */
  private roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  private client: RegistryClient | null = null;

  private you: Participant | null = null;
  private them: Participant | null = null;

  private limit: { amount: string; currency: string } | null = null;
  private limitAsk: { value: string; allowed: boolean; detail: string } | null = null;

  private agreement: WorkAgreement | null = null;
  private halfSignedDetail: string | null = null;
  private attestation: string | null = null;
  private attestationView: AttestationView | null = null;

  private rail: StudioRailConfig | null = null;
  /** How this page reaches a chain, when a test supplies a reader instead of an endpoint. */
  private rpc: JsonRpcCall | null = null;
  private receipt: PaymentReceipt | null = null;
  private claimVerdict: Awaited<ReturnType<typeof verifyPaymentReceipt>> | null = null;
  private settledVerdict: Awaited<ReturnType<typeof verifyPaymentReceipt>> | null = null;

  private shareToken: string | null = null;

  private constructor(private readonly dir: string) {}

  /** Start the registry this page runs on, and the three parties that sign for others. */
  static async open(dir: string, options: { rpc?: JsonRpcCall; rail?: StudioRailConfig | null } = {}): Promise<Studio> {
    const studio = new Studio(dir);
    studio.rpc = options.rpc ?? null;
    if (options.rail !== undefined) studio.configureRail(options.rail);
    const registryDir = join(dir, "registry");
    mkdirSync(registryDir, { recursive: true });
    studio.registry = await startRegistryServer({ dir: registryDir, port: 0, rateLimit: false });
    // The C4 party is a DID of its own rather than the registry's own identity: a registry cannot
    // register itself as a third party, and a C4 layer the registry signs for itself is the agent's
    // word one step removed. The registry registers this one like any other issuer.
    studio.ledger = generateAgentIdentity();
    studio.guild = generateAgentIdentity();
    studio.guard = generateAgentIdentity();
    studio.client = new RegistryClient(studio.registry.url);

    const now = new Date();
    const issuerCard = async (identity: AgentIdentity, name: string): Promise<string> => {
      const passport = await assemblePassport({
        subjectDid: identity.did,
        now,
        layers: [
          {
            layer: "C1_core_identity",
            payload: sampleC1(identity, profileFor(name, identity.did, "general"), now),
            issuerDid: identity.did,
            issuerRole: "agent",
            issuerKey: identity.keys.verification,
          },
        ],
      });
      return passport.credentials.C1_core_identity as string;
    };
    studio.issuerCards = {
      [studio.guild.did]: await issuerCard(studio.guild, "Cairo Agents Guild"),
      [studio.guard.did]: await issuerCard(studio.guard, "ClearSight Guard"),
      [studio.ledger.did]: await issuerCard(studio.ledger, "The Ledger"),
    };
    // The three parties register with this registry in the roles their layers ask for. That
    // registration is what a stranger can check: the registry serves a signed attestation with each
    // card, and a card on its own names a key, not a role (SPEC 18.3).
    //
    // A failure here has to take the registry down with it: this page started a listener, and a page
    // that throws on the way up while leaving a server behind is a leak the caller cannot see.
    try {
      await studio.registerIssuers();
    } catch (error) {
      await studio.close();
      throw error;
    }
    return studio;
  }

  async close(): Promise<void> {
    await this.registry?.close();
    this.registry = null;
  }

  get registryUrl(): string {
    return this.registry?.url ?? "";
  }

  get registryDid(): string {
    return this.registry?.registryDid ?? "";
  }

  // ---------------------------------------------------------------------------
  // Step 1: a passport with real keys, registered with a registry on this machine.

  async createYourPassport(): Promise<void> {
    if (this.you) throw new StudioRefused("You already have a passport. Nothing to do.");
    const person = generateAgentIdentity();
    const participant: Participant = {
      role: "you",
      person: YOU_NAME,
      agentName: "Mishkat",
      profile: profileFor("Mishkat", person.did, "procurement"),
      identity: generateAgentIdentity(),
      status: null,
      passport: null,
      registered: false,
    };
    participant.status = await this.reserve(participant.identity);
    this.you = participant;
    await this.register(participant, null);
  }

  // ---------------------------------------------------------------------------
  // Step 2: the guild issues the capability that says what the agent may spend.

  async issueLimit(amountInput: string, currency: string): Promise<void> {
    const you = this.requireYou();
    const amount = normaliseMoney(amountInput);
    if (!isCurrency(currency)) throw new StudioRefused("A currency is a unit name: three capital letters like EUR, or a token like USDC.");
    if (BigInt(amount.replace(".", "")) <= 0n) throw new StudioRefused("A limit of zero allows nothing. Give it something to spend.");
    const capabilities: Capability[] = [{ capability: "payments.pay", limits: [{ kind: "amount", max: amount, currency }] }];
    await this.register(you, capabilities);
    this.limit = { amount, currency };
    this.limitAsk = null;
  }

  /** Ask the passport, not this module, whether an amount is allowed. */
  async askLimit(valueInput: string): Promise<void> {
    const you = this.requireYou();
    const limit = this.limit;
    if (!limit) throw new StudioRefused("There is no stated limit to test yet.");
    const value = normaliseMoney(valueInput);
    const verdict = await this.verifyAsStranger(you.passport as PassportEnvelope, new Date());
    const decision = evaluateCapability(verdict.capabilities.entries, {
      capability: "payments.pay",
      amount: { value, currency: limit.currency },
    });
    this.limitAsk = { value, allowed: decision.allowed, detail: decision.detail };
  }

  // ---------------------------------------------------------------------------
  // Step 3: a job, terms both sides can read, and two signatures over the same bytes.

  async proposeTerms(input: { title: string; description: string; price: string; days: string }): Promise<void> {
    const you = this.requireYou();
    if (this.agreement) throw new StudioRefused("The terms are already written. Start a new job to change them.");
    const limit = this.limit;
    if (!limit) throw new StudioRefused("Give your agent a spending limit before it commits to a price.");

    const title = input.title.trim();
    if (title.length < 3) throw new StudioRefused("Say what the job is in a few words, so both sides sign the same thing.");
    if (title.length > 120) throw new StudioRefused("Keep the job title under 120 characters.");
    const price = normaliseMoney(input.price);
    const days = Number.parseInt(input.days, 10);
    if (!Number.isFinite(days) || days < 1 || days > 90) throw new StudioRefused("A deadline is between 1 and 90 days from now.");

    // The limit is not advice: an agent may not commit more than its passport says.
    const verdict = await this.verifyAsStranger(you.passport as PassportEnvelope, new Date());
    const decision = evaluateCapability(verdict.capabilities.entries, {
      capability: "payments.pay",
      amount: { value: price, currency: limit.currency },
    });
    if (!decision.allowed) {
      throw new StudioRefused(
        `Your passport allows up to ${limit.amount} ${limit.currency}, and this job is ${price} ${limit.currency}. ${decision.detail}`,
      );
    }

    const them = await this.createWorker();
    const now = new Date();
    const terms: WorkTerms = {
      client_did: you.identity.did,
      worker_did: them.identity.did,
      task: {
        task_id: `task-${now.getTime().toString(36)}`,
        title,
        description: input.description.trim() || "As described in the title.",
      },
      acceptance_criteria: ["Delivered as agreed, in the form the client asked for"],
      // A tax line is a fiat idea. A USDC price carries none, because a tax in USDC invites the reader
      // to think something here converted a fiat amount into a token amount, and nothing did. The
      // two-owners page is where the VAT mechanics are shown; this page is about money moving.
      price: {
        amount: price,
        currency: limit.currency,
        ...(FIAT_UNIT.test(limit.currency) ? { tax: { treatment: "inclusive" as const, rate: "14", label: "VAT" } } : {}),
      },
      deadline: new Date(now.getTime() + days * DAY_MS).toISOString(),
      created_at: now.toISOString(),
    };
    this.agreement = createWorkAgreement(terms);
  }

  async signAsYou(): Promise<void> {
    const you = this.requireYou();
    const agreement = this.requireAgreement();
    if (agreement.signatures.some((entry) => entry.did === you.identity.did)) {
      throw new StudioRefused("You have signed these terms already.");
    }
    this.agreement = await signWorkAgreement({ agreement, did: you.identity.did, key: you.identity.keys.assertion });
    this.halfSignedDetail = null;
    const verdict = await verifyWorkAgreement(this.agreement, { cards: this.cards() });
    if (!verdict.valid) {
      this.halfSignedDetail = humanRefusal(verdict.errors[0] ?? "one signature is missing");
    }
  }

  async signAsThem(): Promise<void> {
    const you = this.requireYou();
    const them = this.requireThem();
    const agreement = this.requireAgreement();
    if (!agreement.signatures.some((entry) => entry.did === you.identity.did)) {
      throw new StudioRefused("Sign first: the other person cannot be asked to sign terms you have not signed.");
    }
    if (agreement.signatures.some((entry) => entry.did === them.identity.did)) {
      throw new StudioRefused(`${them.person} has signed these terms already.`);
    }
    this.agreement = await signWorkAgreement({ agreement, did: them.identity.did, key: them.identity.keys.assertion });
    const verdict = await verifyWorkAgreement(this.agreement, { cards: this.cards() });
    if (!verdict.valid) {
      throw new StudioRefused("The agreement still does not verify after both signatures.", verdict.errors);
    }
    this.halfSignedDetail = null;
  }

  // ---------------------------------------------------------------------------
  // Step 4: the client says the work is done. The worker cannot say it about itself.

  /** The worker's attempt, kept as a refusal the page shows rather than an error it hides. */
  async trySelfAttestation(): Promise<void> {
    const them = this.requireThem();
    const agreement = this.requireSignedAgreement();
    try {
      await issueCompletionAttestation({
        agreement,
        clientDid: them.identity.did,
        clientKey: them.identity.keys.verification,
      });
      // Reaching here would be a bug in the library, and the page says so.
      throw new StudioRefused("The worker attested its own work and the library allowed it: that is a bug, and it is not shipped.");
    } catch (error) {
      if (error instanceof StudioRefused) throw error;
      const detail = error instanceof PassportError ? error.message : String(error);
      this.attestationView = {
        issued: false,
        valid: false,
        strengthBefore: null,
        strengthAfter: null,
        trust: null,
        outcome: null,
        quality: null,
        issuerIsClient: false,
        subjectIsWorker: false,
        selfRefusal: `${them.agentName} is the worker, and the terms name ${this.you?.agentName ?? "the client"} as the client: the library refuses an attestation from anyone but the client.`,
        selfRefusalRaw: detail,
      };
    }
  }

  async attestCompletion(): Promise<void> {
    const you = this.requireYou();
    const them = this.requireThem();
    const agreement = this.requireSignedAgreement();
    const now = new Date();
    const attestation = await issueCompletionAttestation({
      agreement,
      clientDid: you.identity.did,
      clientKey: you.identity.keys.verification,
      outcome: "completed",
      qualityScore: 0.95,
      now,
    });
    const verdict = await verifyCompletionAttestation({ attestation, ctx: { cards: this.cards() }, now });
    if (!verdict.valid) {
      throw new StudioRefused("The completion attestation the client just issued does not verify.", verdict.errors);
    }
    const before = (await this.verifyAsStranger(them.passport as PassportEnvelope, now)).strength;
    this.attestation = attestation;
    them.passport = attachAttestation(them.passport as PassportEnvelope, attestation, {
      cards: cardsFromPassports(you.passport as PassportEnvelope),
    });
    const after = (await this.verifyAsStranger(them.passport as PassportEnvelope, now)).strength;
    this.attestationView = {
      issued: true,
      valid: verdict.valid,
      strengthBefore: before,
      strengthAfter: after,
      trust: verdict.trust,
      outcome: verdict.outcome,
      quality: 0.95,
      issuerIsClient: verdict.issuer === you.identity.did,
      subjectIsWorker: verdict.subject === them.identity.did,
      selfRefusal: this.attestationView?.selfRefusal ?? null,
      selfRefusalRaw: this.attestationView?.selfRefusalRaw ?? null,
    };
  }

  // ---------------------------------------------------------------------------
  // Step 5: the client pays, and the record only becomes shared when both sign.

  /**
   * The wallet this page pays from, when one is configured.
   *
   * The page never holds a key: the human's wallet signs the transfer on their own phone, and this
   * page's job is to say what to pay, then read the chain to check that it was paid. `address` is the
   * worker's wallet, `payer` is the human's own, and both are configuration - the chain names no DID.
   */
  configureRail(config: StudioRailConfig | null): void {
    if (config === null) {
      this.rail = null;
      return;
    }
    const problems: string[] = [];
    if (!/^x402:eip155:\d+:[a-z][a-z0-9._:-]{0,63}$/.test(config.rail)) problems.push("the rail must be a token such as x402:eip155:8453:usdc");
    if (!/^0x[0-9a-fA-F]{40}$/.test(config.address)) problems.push("the worker's address must be a 20-byte 0x address");
    if (!/^0x[0-9a-fA-F]{40}$/.test(config.payer)) problems.push("the payer's address must be a 20-byte 0x address");
    if (!/^0x[0-9a-fA-F]{40}$/.test(config.asset)) problems.push("the token contract must be a 20-byte 0x address");
    if (!/^\d+(?:\.\d{1,6})?$/.test(config.cap) || Number(config.cap) <= 0) problems.push('the per-payment cap must be a positive decimal amount such as "25.00"');
    if (config.rpc !== undefined && !/^https?:\/\//.test(config.rpc)) problems.push("the rpc endpoint must be an http(s) URL");
    if (problems.length > 0) throw new StudioRefused("That wallet configuration cannot be used.", problems);
    this.rail = config;
  }

  /**
   * What to pay, and where, or the reason this page cannot say yet.
   *
   * Nothing moves here. The page says the amount, the address and the rail; the human pays from their
   * own wallet; the hash comes back and `settlePayment` reads it.
   */
  paymentRequest(): PaymentRequestView {
    const agreement = this.requireSignedAgreement();
    if (this.rail === null) {
      throw new StudioRefused(
        "No wallet is configured, so this page cannot take a payment. Set SESHAT_STUDIO_RAIL to a rail token such as x402:eip155:84532:usdc (Sepolia, for trying), SESHAT_STUDIO_RAIL_ADDRESS to the worker's address, SESHAT_STUDIO_RAIL_PAYER to your own, SESHAT_STUDIO_RAIL_ASSET to the token contract and SESHAT_STUDIO_RAIL_CAP to the most this page may take in one payment. Without an address and a cap nothing moves.",
      );
    }
    const price = priceBreakdown(agreement.terms.price);
    if (this.rail.currency !== agreement.terms.price.currency) {
      throw new StudioRefused(
        `This job is priced in ${agreement.terms.price.currency} and the configured rail settles ${this.rail.currency}: nothing here converts one into the other, so the job has to be priced in the unit the rail moves.`,
      );
    }
    if (moneyToCents(price.total) > moneyToCents(this.rail.cap)) {
      throw new StudioRefused(
        `This job is ${price.total} ${agreement.terms.price.currency} and the configured per-payment cap is ${this.rail.cap}: raise the cap deliberately if this payment should be allowed, or nothing moves.`,
      );
    }
    return {
      rail: this.rail.rail,
      address: this.rail.address,
      amount: price.total,
      currency: agreement.terms.price.currency,
      cap: this.rail.cap,
    };
  }

  /**
   * Take the transaction the human's wallet produced, and read it.
   *
   * The hash is the only thing the page gets from the wallet. It is not trusted: the receipt records
   * it as the rail's reference, and the verdict comes from reading the chain against the addresses
   * this page was configured with.
   */
  async settlePayment(transaction: string): Promise<void> {
    const you = this.requireYou();
    const them = this.requireThem();
    const agreement = this.requireSignedAgreement();
    const request = this.paymentRequest();
    const rail = this.rail as StudioRailConfig;
    if (!/^0x[0-9a-fA-F]{64}$/.test(transaction)) {
      throw new StudioRefused(
        `That is not a transaction hash. A settlement transaction is 0x followed by 64 hex characters, and it is what your wallet shows after it sends the ${request.amount} ${request.currency}.`,
      );
    }
    const receipt = await issuePaymentReceipt({
      agreement,
      did: you.identity.did,
      key: you.identity.keys.assertion,
      rail: rail.rail,
      externalRef: transaction,
      paidAt: new Date(),
    });
    const rails: Record<string, RailConfig> = {
      [rail.rail]: {
        rpc: rail.rpc ?? "",
        asset: rail.asset,
        currency: rail.currency,
        addresses: { [you.identity.did]: rail.payer, [them.identity.did]: rail.address },
        ...(rail.minFinality !== undefined ? { minFinality: rail.minFinality } : {}),
      },
    };
    const verdict = await verifyPaymentReceiptWithRail({
      receipt,
      ctx: { cards: this.cards() },
      rails,
      ...(this.rpc ? { rpc: this.rpc } : {}),
      now: new Date(),
    });
    if (!verdict.valid) {
      throw new StudioRefused(
        `That transaction does not settle this job, so nothing was recorded: ${verdict.errors[0] ?? "the check that failed says what it compared"}`,
        verdict.errors,
      );
    }
    this.receipt = receipt;
    this.claimVerdict = verdict;
  }

  async pay(): Promise<void> {
    const you = this.requireYou();
    const agreement = this.requireSignedAgreement();
    const receipt = await issuePaymentReceipt({
      agreement,
      did: you.identity.did,
      key: you.identity.keys.assertion,
      rail: "simulated",
      externalRef: `sim-${new Date().toISOString().slice(0, 10)}-${Math.floor(Math.random() * 9000 + 1000)}`,
      paidAt: new Date(),
    });
    const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: this.cards() }, now: new Date() });
    if (!verdict.valid) throw new StudioRefused("The receipt the client just signed does not verify.", verdict.errors);
    this.receipt = receipt;
    this.claimVerdict = verdict;
  }

  async countersignPayment(): Promise<void> {
    const them = this.requireThem();
    const receipt = this.receipt;
    if (!receipt) throw new StudioRefused("There is no receipt to co-sign yet.");
    const signed = await signPaymentReceipt({ receipt, did: them.identity.did, key: them.identity.keys.assertion });
    const verdict = await verifyPaymentReceipt({ receipt: signed, ctx: { cards: this.cards() }, now: new Date() });
    if (!verdict.valid) throw new StudioRefused("The co-signed receipt does not verify.", verdict.errors);
    this.receipt = signed;
    this.settledVerdict = verdict;
  }

  // ---------------------------------------------------------------------------
  // Step 6: a link, and a stranger who runs the checks again from the files.

  share(baseUrl: string): string {
    if (!this.settledVerdict) throw new StudioRefused("Settle the payment first: a link that shows an unfinished job shows nothing worth opening.");
    this.shareToken = this.shareToken ?? randomToken();
    return `${baseUrl}/v/${this.shareToken}`;
  }

  /** Whether this token is the one link this job ever handed out. */
  hasShare(token: string): boolean {
    return this.shareToken !== null && token === this.shareToken;
  }

  shareUrl(baseUrl: string): string | null {
    return this.shareToken ? `${baseUrl}/v/${this.shareToken}` : null;
  }

  /** The stranger's view, computed now, from the artifacts and a verifier configuration of its own. */
  async verdict(): Promise<VerdictView> {
    const you = this.requireYou();
    const them = this.requireThem();
    const agreement = this.requireSignedAgreement();
    const receipt = this.receipt;
    if (!receipt || !this.settledVerdict) throw new StudioRefused("Nothing to show yet: the job is not finished.");

    const at = new Date();
    const youVerdict = await this.verifyAsStranger(you.passport as PassportEnvelope, at);
    const themVerdict = await this.verifyAsStranger(them.passport as PassportEnvelope, at);
    const cards = this.cards();
    const agreementVerdict = await verifyWorkAgreement(agreement, { cards });
    const completionVerdict = await verifyCompletionAttestation({
      attestation: this.attestation as string,
      ctx: { cards },
      now: at,
    });
    const paymentVerdict = await verifyPaymentReceipt({ receipt, ctx: { cards }, now: at });
    const total = paymentVerdict.price?.total ?? receipt.statement.amount;
    const spend = evaluateCapability(youVerdict.capabilities.entries, {
      capability: "payments.pay",
      amount: { value: total, currency: receipt.statement.currency },
    });
    const work = evaluateCapability(themVerdict.capabilities.entries, { capability: "documents.translate", count: 1 });

    const bothSigned =
      agreementVerdict.valid &&
      agreementVerdict.signedBy.includes(agreement.terms.client_did) &&
      agreementVerdict.signedBy.includes(agreement.terms.worker_did);
    const completionIsTheClients =
      completionVerdict.valid &&
      completionVerdict.issuer === agreement.terms.client_did &&
      completionVerdict.subject === agreement.terms.worker_did;
    const passportOk = (verdict: VerifyResult): boolean => verdict.status !== "invalid";

    const youRevocation = revocationLine(youVerdict);
    const themRevocation = revocationLine(themVerdict);
    const workLine = (verdict: VerifyResult): string =>
      verdict.work.present === 0
        ? "no completion attestation on record"
        : `work record ${verdict.work.valid} of ${verdict.work.present} verified${verdict.work.bestTrust === null ? "" : ` (${verdict.work.bestTrust})`}`;

    const checks: CheckView[] = [
      {
        label: `${you.agentName}'s passport`,
        ok: passportOk(youVerdict) && youRevocation.checked,
        detail: `${youVerdict.status} · ${youVerdict.strength} · ${youVerdict.layers.filter((layer) => layer.present).length} layers · ${youRevocation.text}`,
      },
      {
        label: `${them.agentName}'s passport`,
        ok: passportOk(themVerdict) && themRevocation.checked,
        detail: `${themVerdict.status} · ${themVerdict.strength} · ${workLine(themVerdict)} · ${themRevocation.text}`,
      },
      {
        label: "The agreement both signed",
        ok: bothSigned,
        detail: bothSigned
          ? `agreement ${tailOf(agreementVerdict.agreementId)} · terms ${tailOf(agreementVerdict.termsHash)} · signed by both parties`
          : `the agreement does not verify: ${agreementVerdict.errors[0] ?? "one signature is missing"}`,
      },
      {
        label: "The completion is the client's word",
        ok: completionIsTheClients,
        detail: completionIsTheClients
          ? `${short(completionVerdict.issuer)} says ${short(completionVerdict.subject)} completed it (${completionVerdict.outcome})`
          : `not the client's statement about the worker: ${completionVerdict.errors[0] ?? "signature or parties do not match"}`,
      },
      {
        label: "The payment covers the price",
        ok: paymentVerdict.valid && paymentVerdict.coversPrice === true,
        detail: paymentVerdict.price === null
          ? `the agreement's price could not be read as net, tax and total, so there is nothing to compare ${paymentVerdict.amount ?? "?"} ${paymentVerdict.currency ?? ""} against`
          : `${paymentVerdict.amount ?? "?"} ${paymentVerdict.currency ?? ""} paid against ${paymentVerdict.price.total} owed${paymentVerdict.coversPrice === false ? ": short of the total, tax included" : ""}`,
      },
      { label: `${you.agentName} may commit this amount`, ok: spend.allowed, detail: spend.detail },
      { label: `${them.agentName} may do this work`, ok: work.allowed, detail: work.detail },
    ];

    return {
      generatedAt: at.toISOString(),
      checks,
      accepted: checks.every((check) => check.ok),
      you: await this.personView(you),
      them: await this.personView(them),
      terms: {
        title: agreement.terms.task.title,
        agreementId: agreement.agreement_id,
        termsHash: agreement.terms_hash,
        deadline: agreement.terms.deadline,
      },
      payment: this.paymentView(),
      artifacts: this.artifactViews(),
      cannotShow: CANNOT_SHOW,
      registryUrl: this.registryUrl,
    };
  }

  // ---------------------------------------------------------------------------
  // The page's view of the same state.

  async view(baseUrl: string): Promise<StudioView> {
    const you = this.you;
    const them = this.them;
    const agreement = this.agreement;
    const bothSigned = agreement ? (await verifyWorkAgreement(agreement, { cards: this.cards() })).valid : false;
    return {
      step: this.step(),
      registryUrl: this.registryUrl,
      registryDid: this.registryDid,
      you: you ? await this.personView(you) : null,
      them: them ? await this.personView(them) : null,
      limit: this.limit,
      limitAsk: this.limitAsk,
      terms: agreement
        ? {
            title: agreement.terms.task.title,
            description: agreement.terms.task.description,
            currency: agreement.terms.price.currency,
            price: priceBreakdown(agreement.terms.price),
            deadline: agreement.terms.deadline,
            agreementId: agreement.agreement_id,
            termsHash: agreement.terms_hash,
            signedByYou: agreement.signatures.some((entry) => entry.did === you?.identity.did),
            signedByThem: agreement.signatures.some((entry) => entry.did === them?.identity.did),
            bothSigned,
            halfSignedDetail: this.halfSignedDetail,
          }
        : null,
      attestation: this.attestationView,
      payment: this.paymentView(),
      paymentStep: this.paymentStepView(),
      price: this.agreement ? this.priceView() : null,
      shareUrl: this.shareUrl(baseUrl),
      shareToken: this.shareToken,
      artifacts: this.artifactViews(),
      cannotShow: CANNOT_SHOW,
    };
  }

  /** Which step the page is on, without verifying anything: cheap enough to redirect with. */
  step(): number {
    if (!this.you) return 1;
    if (!this.limit) return 2;
    if (!this.agreement) return 3;
    if (this.agreement.signatures.length < 2) return 3;
    if (!this.attestation) return 4;
    if (!this.settledVerdict) return 5;
    if (!this.shareToken) return 6;
    return 7;
  }

  // ---------------------------------------------------------------------------
  // Below this line: the library calls the steps above are made of.

  private async createWorker(): Promise<Participant> {
    const person = generateAgentIdentity();
    const participant: Participant = {
      role: "them",
      person: THEM_NAME,
      agentName: "Tawq",
      profile: profileFor("Tawq", person.did, "translation"),
      identity: generateAgentIdentity(),
      status: null,
      passport: null,
      registered: false,
    };
    participant.status = await this.reserve(participant.identity);
    await this.register(participant, [{ capability: "documents.translate", limits: [{ kind: "count", max: 5 }] }]);
    this.them = participant;
    return participant;
  }

  /**
   * Register the three parties that sign for others, in the roles their layers ask for.
   *
   * This is the step that makes `strong` mean something: the registry serves a signed attestation of
   * what it registered each DID as, and a stranger reads the roles from there. Without it the three
   * layers are `self-claimed-role` - the studio wrote the cards itself, and a card names a key.
   */
  private async registerIssuers(): Promise<void> {
    const client = this.client as RegistryClient;
    const registryCard = await client.registryCard();
    // The status list is the registry's own credential, so a verifier that reads it holds the
    // registry's card like any other.
    this.issuerCards[registryCard.did] = registryCard.c1_credential;
    const now = new Date();
    for (const [identity, role, name] of [
      [this.guild as AgentIdentity, "guild", "Cairo Agents Guild"],
      [this.guard as AgentIdentity, "guard", "ClearSight Guard"],
      [this.ledger as AgentIdentity, "registry", "The Ledger"],
    ] as [AgentIdentity, "guild" | "guard" | "registry", string][]) {
      const status = await this.reserve(identity);
      const passport = await assemblePassport({
        subjectDid: identity.did,
        now,
        homeRegistry: this.registryDid,
        layers: [
          {
            layer: "C1_core_identity",
            payload: sampleC1(identity, profileFor(name, identity.did, "general"), now),
            issuerDid: identity.did,
            issuerRole: "agent",
            issuerKey: identity.keys.verification,
            credentialStatus: status,
            homeRegistry: this.registryDid,
          },
        ],
      });
      const document = await didDocumentForRegistration(passport, identity, now, { kind: "issuer", issuerRole: role });
      const answer = await client.register({ passport, didDocument: document, kind: "issuer", issuerRole: role, identity });
      if (answer.status !== 201) {
        throw new StudioRefused(`The registry refused the ${role} registration: ${answer.status} ${JSON.stringify(answer.body).slice(0, 200)}`);
      }
      const card = await client.card(identity.did);
      if (card.attestation !== undefined) {
        this.roleAttestations[identity.did] = { attestation: card.attestation, registryCard: registryCard.c1_credential };
      }
    }
  }

  /** Reserve this agent's revocation bit: one bit per DID, spent once. */
  private async reserve(identity: AgentIdentity): Promise<CredentialStatus> {
    const client = this.client as RegistryClient;
    const answer = await client.reserve(identity.did, { identity });
    if (answer.status !== 200) {
      throw new StudioRefused(`The registry refused a revocation bit: ${JSON.stringify(answer.body).slice(0, 200)}`);
    }
    const entry = answer.body.status_entry as CredentialStatus | undefined;
    if (!entry) throw new StudioRefused("The registry reserved a bit but returned no status entry.");
    return entry;
  }

  /**
   * Build this agent's passport and register it.
   *
   * Called twice for the client: once with no C2 at all, and once the guild has issued the
   * spending limit. The DID stays the same across both, which is the point - the keys and the
   * identifier are the agent, and the layers are what it can currently show.
   */
  private async register(participant: Participant, capabilities: Capability[] | null): Promise<void> {
    const guild = this.guild as AgentIdentity;
    const guard = this.guard as AgentIdentity;
    const ledger = this.ledger as AgentIdentity;
    const now = new Date();
    const layers: LayerInput[] = [
      {
        layer: "C1_core_identity",
        payload: sampleC1(participant.identity, participant.profile, now),
        issuerDid: participant.identity.did,
        issuerRole: "agent",
        issuerKey: participant.identity.keys.verification,
        credentialStatus: participant.status as CredentialStatus,
        homeRegistry: this.registryDid,
      },
      {
        layer: "C3_security_record",
        payload: sampleC3(now),
        issuerDid: guard.did,
        issuerRole: "guard",
        issuerKey: guard.keys.verification,
        homeRegistry: this.registryDid,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: ledger.did,
        issuerRole: "registry",
        issuerKey: ledger.keys.verification,
        homeRegistry: this.registryDid,
      },
    ];
    if (capabilities) {
      layers.splice(1, 0, {
        layer: "C2_technical_qualifications",
        payload: { ...sampleC2(participant.profile, now, guild.did), capabilities },
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
        homeRegistry: this.registryDid,
      });
    }
    const passport = await assemblePassport({
      subjectDid: participant.identity.did,
      layers,
      now,
      issuerCards: this.issuerCards,
      homeRegistry: this.registryDid,
      validForSeconds: PASSPORT_VALID_SECONDS,
    });
    const document = await didDocumentForRegistration(passport, participant.identity);
    const answer = await (this.client as RegistryClient).register({
      passport,
      didDocument: document,
      kind: "agent",
      identity: participant.identity,
    });
    if (answer.status !== 201) {
      throw new StudioRefused(
        `The registry refused the registration: ${answer.status} ${JSON.stringify(answer.body).slice(0, 200)}`,
      );
    }
    participant.passport = passport;
    participant.registered = true;
  }

  private cards(): Record<string, string> {
    const you = this.you;
    const them = this.them;
    const passports = [you?.passport, them?.passport].filter((entry): entry is PassportEnvelope => Boolean(entry));
    return cardsFromPassports(...passports);
  }

  /**
   * A verifier that knows nothing but what it chose to trust: the registry it points at, the
   * cards it holds for the three issuers, and the list of issuers it will take as attested.
   * The same configuration the command-line demo gives its stranger.
   */
  private async verifyAsStranger(passport: PassportEnvelope, at: Date): Promise<VerifyResult> {
    const statusLists = new HttpStatusListFetcher({ allowOrigins: new Set([new URL(this.registryUrl).origin]) });
    return await verifyPassport(passport, {
      statusLists,
      knownRegistries: [this.registryDid],
      trustedCards: this.issuerCards,
      trustedCardSource: "own-list",
      roleAttestations: this.roleAttestations,
      attestedIssuers: new Set([(this.guild as AgentIdentity).did, (this.guard as AgentIdentity).did, (this.ledger as AgentIdentity).did]),
      now: at,
    });
  }

  private async personView(participant: Participant): Promise<PersonView> {
    const verdict = await this.verifyAsStranger(participant.passport as PassportEnvelope, new Date());
    return {
      role: participant.role,
      person: participant.person,
      agentName: participant.agentName,
      did: participant.identity.did,
      registered: participant.registered,
      status: verdict.status,
      strength: verdict.strength,
      revocation: revocationLine(verdict).text,
      layers: verdict.layers.map((layer) => ({
        layer: layer.layer,
        present: layer.present,
        trust: layer.trust ?? "absent",
        issuer: layer.issuer,
      })),
      capabilities: verdict.capabilities.entries.map((entry) => ({
        capability: entry.capability,
        limits: (entry.limits ?? [])
          .map((limit) => (limit.kind === "amount" ? `${limit.max} ${limit.currency}` : `${limit.max} time(s)`))
          .join(", "),
      })),
      work: { valid: verdict.work.valid, present: verdict.work.present, bestTrust: verdict.work.bestTrust },
    };
  }

  /**
   * The job's price as the page reads it, including whether a tax line belongs on it.
   *
   * A token price has no tax line: the tax mechanics are the two-owners demo's job, and a VAT in USDC
   * would invite the reader to think something here converted a fiat amount into a token amount.
   */
  priceView(): { amount: string; currency: string; total: string; taxLine: string | null } {
    const agreement = this.requireAgreement();
    const breakdown = priceBreakdown(agreement.terms.price);
    return {
      amount: breakdown.net,
      currency: agreement.terms.price.currency,
      total: breakdown.total,
      taxLine: agreement.terms.price.tax === undefined
        ? null
        : `${agreement.terms.price.tax.label ?? "Tax"} ${agreement.terms.price.tax.rate ?? ""}%`.trim(),
    };
  }

  /**
   * The payment step, as the page reads it.
   *
   * Three things a reader needs and none of them is a guess: what to pay (or why the page cannot say),
   * what was recorded, and what made the record a shared fact. `checks` carries the rail checks, so a
   * page can show the comparison that produced the verdict instead of a summary of it.
   */
  paymentStepView(): PaymentStepView {
    let request: PaymentRequestView | null = null;
    let refusal: string | null = null;
    if (this.agreement && this.agreement.signatures.length === 2) {
      try {
        request = this.paymentRequest();
      } catch (error) {
        refusal = error instanceof Error ? error.message : "This page cannot take a payment.";
      }
    }
    const verdict = this.settledVerdict ?? this.claimVerdict;
    const record = verdict ? summarizePayments([verdict]).agreements[0] : null;
    return {
      request,
      refusal,
      rail: this.rail,
      paid: this.receipt
        ? {
            receiptId: this.receipt.receipt_id,
            amount: this.receipt.statement.amount,
            currency: this.receipt.statement.currency,
            rail: this.receipt.statement.rail,
            externalRef: this.receipt.statement.external_ref,
            signatures: this.receipt.signatures.length,
          }
        : null,
      state: record?.state ?? null,
      settledBy: record?.settledBy ?? null,
      trust: verdict?.trust ?? null,
      checks: (verdict?.checks ?? []).filter((check) => check.id.startsWith("rail-")),
    };
  }

  private paymentView(): PaymentView | null {
    const receipt = this.receipt;
    if (!receipt) return null;
    const claimRecord = this.claimVerdict ? summarizePayments([this.claimVerdict]).agreements[0] : null;
    const settledRecord = this.settledVerdict ? summarizePayments([this.settledVerdict]).agreements[0] : null;
    // Whichever verdict actually spoke. A receipt the rail settled is a shared fact before the payee
    // co-signs, and reading only the co-signed verdict left that payment looking like neither a claim
    // nor a settlement.
    const spoke = settledRecord?.settledBy ? settledRecord : claimRecord?.settledBy ? claimRecord : null;
    const verdict = this.settledVerdict ?? this.claimVerdict;
    return {
      receiptId: receipt.receipt_id,
      amount: receipt.statement.amount,
      currency: receipt.statement.currency,
      rail: receipt.statement.rail,
      externalRef: receipt.statement.external_ref,
      paidAt: receipt.statement.paid_at,
      coversPrice: verdict?.coversPrice ?? null,
      priceTotal: verdict?.price?.total ?? null,
      trust: verdict?.trust ?? null,
      claim: claimRecord?.claim
        ? { by: claimRecord.claim.by, state: claimRecord.claim.state, net: claimRecord.claim.net }
        : null,
      settled: spoke ? { state: spoke.state, settledBy: spoke.settledBy, net: spoke.net } : null,
      reversed: (settledRecord ?? claimRecord)?.reversed && (settledRecord ?? claimRecord)?.reversed !== "0.00"
        ? (settledRecord ?? claimRecord)?.reversed ?? null
        : null,
      signatures: receipt.signatures.length,
    };
  }

  private artifactViews(): ArtifactView[] {
    const artifacts: ArtifactView[] = [];
    const pretty = (value: unknown): string => JSON.stringify(value, null, 2);
    if (this.you?.passport) artifacts.push({ name: "your passport (JSON)", json: pretty(this.you.passport) });
    if (this.them?.passport) artifacts.push({ name: "their passport, with the completion (JSON)", json: pretty(this.them.passport) });
    if (this.agreement) artifacts.push({ name: "the agreement both signed (JSON)", json: pretty(this.agreement) });
    if (this.attestation) {
      artifacts.push({ name: "the completion attestation, as signed (compact)", json: this.attestation });
      artifacts.push({ name: "the completion attestation, as a payload (JSON)", json: pretty(decodeCompletionAttestation(this.attestation)) });
    }
    if (this.receipt) artifacts.push({ name: "the payment receipt (JSON)", json: pretty(this.receipt) });
    return artifacts;
  }

  private requireYou(): Participant {
    if (!this.you) throw new StudioRefused("Start at the top: create your passport first.");
    return this.you;
  }

  private requireThem(): Participant {
    if (!this.them) throw new StudioRefused("There is no second person yet: write the terms first, and their agent joins.");
    return this.them;
  }

  private requireAgreement(): WorkAgreement {
    if (!this.agreement) throw new StudioRefused("There are no terms yet.");
    return this.agreement;
  }

  private requireSignedAgreement(): WorkAgreement {
    const agreement = this.requireAgreement();
    if (agreement.signatures.length < 2) {
      throw new StudioRefused("Both people have to sign the terms before this step means anything.");
    }
    return agreement;
  }
}

/** A failed check id, said in a sentence a person can act on. */
/**
 * What the revocation check actually returned, in its own words.
 *
 * The line used to read "revocation bit checked" whatever happened: an adjective about work,
 * printed whether or not the work ran. On a page whose claim is that every line comes from a
 * verdict, the line says which check answered and what it said, and a check that did not run is a
 * line that says so - and a passport line that says so is not a pass.
 */
function revocationLine(verdict: VerifyResult): { checked: boolean; text: string } {
  const list = verdict.checks.find((check) => check.id === "status-lists");
  const revocation = verdict.checks.find((check) => check.id === "revocation");
  const answered = [list, revocation].find((check) => check !== undefined && check.status === "pass");
  if (answered !== undefined) return { checked: true, text: `revocation: ${answered.id} ${answered.status}` };
  const why = (list ?? revocation)?.detail ?? "no revocation or status-list check ran";
  return { checked: false, text: `revocation: not checked - ${why.split(";")[0] ?? why}` };
}

function humanRefusal(error: string): string {
  if (error.startsWith("signature:worker:")) return "the worker has not signed these terms yet";
  if (error.startsWith("signature:client:")) return "the client has not signed these terms yet";
  return error;
}

/** Money as the wire format wants it: a decimal string with two places, never a float. */
export function normaliseMoney(input: string): string {
  const cleaned = String(input).replace(/[^0-9.,]/g, "").replace(/,/g, ".").trim();
  if (!/^\d+(?:\.\d{1,2})?$/.test(cleaned)) {
    throw new StudioRefused("An amount is a number like 450 or 450.00.");
  }
  const [whole, fraction = ""] = cleaned.split(".");
  return `${whole.replace(/^0+(?=\d)/, "")}.${(fraction + "00").slice(0, 2)}`;
}

function randomToken(): string {
  return randomBytes(8).toString("hex");
}

/**
 * What the page cannot show, in the words of a reader who does not trust it.
 *
 * The command-line demo prints the same kind of list, and it belongs on this page too: a demo
 * that only lists what it proves is a sales page, not evidence.
 */
const CANNOT_SHOW: string[] = [
  "That you and Nadia are two different people: both sets of keys live in this one process, because the person testing has one phone.",
  "That money moved: the transfer was read from the chain against the addresses this page was configured with, and the chain names no DID, so which address is whose is this page's own claim.",
  "That the guild, the guard and the registry are independent organisations: this page started all three, and a real deployment would point at parties it does not run.",
  "That the passport proves anything about a company: C1 is the agent's own word about itself. C2, C3 and C4 are the layers someone else signed.",
  "That the work was any good: the client says so, and the client is one of the two parties to the deal.",
  "That this link is published: it opens for anyone who can reach this machine, and for nobody else.",
];
