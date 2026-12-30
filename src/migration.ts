// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Moving an agent between platforms, in the four phases R-059 names (SPEC §12.28).
 *
 * The requirement is a sequence, not an idea: a registry-signed Export VC, a migration intent recorded
 * on L3, an oracle-signed Calibration VC, and registration of the new passport in the destination
 * platform. Each phase produces a signed object, and each object is checkable by the party that
 * receives it without asking the party that sent it. That is the only way the sequence means anything:
 * four steps that end in "trust us" would be one step with extra paperwork.
 *
 * What this module can and cannot do is worth stating before the code, because the difference is the
 * whole point of a reference implementation:
 *
 *   - **Phase 1, the export** is code: the source registry signs what it holds - the passport it
 *     registered, the log head and length behind it, and the reputation snapshot its score came from.
 *   - **Phase 2, the intent on L3** is code up to the ledger. The intent is the agent's signature; the
 *     record that it was written is the ledger's. This repository runs a registry, and a registry's log
 *     is the L3 a deployment has, so the ledger here is a file-backed hash chain with the same shape:
 *     an append-only sequence, a head, and a signed receipt. Pointing it at a real L3 is a deployment.
 *   - **Phase 3, the calibration** is code: the oracle reads the agent's score in the source snapshot,
 *     ports it with §12.18's formula against the two published distributions, and signs the result.
 *   - **Phase 4, the registration** is the destination's act, and the code here is the gate it runs:
 *     `admitMigration` refuses a package with any phase missing or wrong, checks R-061 (a valid
 *     passport) itself, and returns the record the destination writes. Two real platforms are what
 *     make the four phases a migration rather than a rehearsal, and that is stated in the spec rather than
 *     simulated here.
 *
 * R-062's three preservations are handled where the code can reach them: the historical record is
 * imported only after its chain verifies, the score is calibrated, and MIZAN's beliefs have no store
 * in this repository - so the third is reported as `skipped` with the reason, which is the honest
 * answer rather than a field filled with nothing.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { CompactSign, compactVerify } from "jose";
import { convertBeliefs, type BeliefBundle } from "./beliefs.js";
import { canonicalize, hashOf } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import { verifyActionLog, type ActionEntry } from "./action-log.js";
import { PORTING_FORMULA, PORTING_GAMMAS, decodeNetworkParameters, portScore, type NetworkParametersClaim } from "./porting.js";
import { verifyPassport, type VerifyOptions } from "./verify.js";
import type { C1CoreIdentity, PassportEnvelope } from "./types.js";
import type { SnapshotClaims } from "./oracle.js";
import { parametersDigest } from "./oracle.js";

/** The four objects a migration is made of, each with its own `typ`. */
export const EXPORT_CREDENTIAL_TYP = "seshat-export-credential+jws";
export const MIGRATION_INTENT_TYP = "seshat-migration-intent+jws";
export const MIGRATION_RECORD_TYP = "seshat-migration-record+jws";
export const CALIBRATION_CREDENTIAL_TYP = "seshat-calibration-credential+jws";
export const MIGRATION_ADMISSION_TYP = "seshat-migration-admission+jws";

const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

/** A signer, as every issuing function in this repository takes one. */
export interface Signer {
  did: string;
  keyId: string;
  privateKeyJwk: Record<string, unknown>;
}

/** The C1 payload inside a card. */
function cardPayload(card: string): C1CoreIdentity | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as { layer?: unknown };
    return (body.layer ?? null) as C1CoreIdentity | null;
  } catch {
    return null;
  }
}

/** The payload of a compact JWS, unverified. */
function payloadOf(jws: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
}

/** The kid of a compact JWS, unverified. */
function keyIdIn(jws: string): string | null {
  try {
    const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as { kid?: unknown };
    return typeof header.kid === "string" ? header.kid : null;
  } catch {
    return null;
  }
}

/**
 * The DIDs whose cards an imported history needs: the witnesses named by its entries' signatures.
 *
 * A destination that takes this list from the caller is taking the caller's word for who witnessed the record,
 * so the list is derived from the entries themselves and the cards are fetched for exactly these DIDs.
 */
export function witnessDidsOf(entries: readonly ActionEntry[]): string[] {
  const dids = new Set<string>();
  for (const entry of entries) {
    const kid = keyIdIn(entry.witness_sig);
    if (kid === null) continue;
    const hash = kid.indexOf("#");
    if (hash > 0) dids.add(kid.slice(0, hash));
  }
  return [...dids].sort();
}

/**
 * Check one compact JWS against one card: the signature, and that the signer is who the object says.
 *
 * Returns the payload when it holds. Every phase of the migration is checked with this, so a bug here
 * would be a bug in all four.
 */
async function checkSigned(jws: string, card: string, expectedDid: string, at: string, typ: string): Promise<{ ok: boolean; reason: string }> {
  const payload = cardPayload(card);
  if (payload === null || payload.did !== expectedDid) {
    return { ok: false, reason: `the card in hand is for ${JSON.stringify(payload?.did ?? null)}, and the object is signed by ${expectedDid}` };
  }
  const kid = keyIdIn(jws);
  if (kid === null) return { ok: false, reason: "the object is signed with no kid, so nobody can tell whose key signed it" };
  let parsed: { did: string; fragment: string };
  try {
    parsed = parseKeyId(kid);
  } catch {
    return { ok: false, reason: "the kid is unreadable" };
  }
  if (parsed.did !== expectedDid) return { ok: false, reason: `a key of ${parsed.did} signed it, and ${expectedDid} is named` };
  const key = findKey(payload, parsed.fragment, { at: new Date(at) });
  if (!key) return { ok: false, reason: `${parsed.fragment} is not a key ${expectedDid} held at ${at}` };
  try {
    await compactVerify(jws, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch {
    return { ok: false, reason: "the signature does not verify against the signer's key" };
  }
  const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  if (header.typ !== typ) return { ok: false, reason: `this is a ${String(header.typ)}, not a ${typ}` };
  return { ok: true, reason: "" };
}

// ---------------------------------------------------------------------------------------------
// Phase 1: the export, signed by the source registry
// ---------------------------------------------------------------------------------------------

export interface ExportCredentialClaims {
  iss: string;
  sub: string;
  iat: string;
  source_network: { did: string; name: string };
  /** The passport the source registry holds, by the hash a verifier can recompute. */
  passport: { hash: string; version: string };
  /** The record behind the agent's score: the log's head and length, so the destination can import it. */
  history: { head: string; length: number };
  /** The reputation snapshot the score came from, or null when the platform has published none. */
  reputation: { snapshot: string; as_of: string } | null;
}

export interface IssueExportOptions {
  registry: Signer;
  subject: string;
  sourceNetwork: { did: string; name: string };
  passport: { hash: string; version: string };
  history: { head: string; length: number };
  reputation?: { snapshot: string; as_of: string } | null;
  now: Date;
}

/** Sign the export: what the source platform holds about an agent, in one object the destination can check. */
export async function issueExportCredential(options: IssueExportOptions): Promise<string> {
  if (!isDidSeshat(options.subject)) throw new PassportError("the export cannot be issued", ["sub must be the agent's did:seshat identifier"]);
  const claims: ExportCredentialClaims = {
    iss: options.registry.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    source_network: options.sourceNetwork,
    passport: options.passport,
    history: options.history,
    reputation: options.reputation ?? null,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: EXPORT_CREDENTIAL_TYP, kid: options.registry.keyId })
    .sign(options.registry.privateKeyJwk);
}

export interface VerifyExportOptions {
  credential: string;
  registryCard: string;
  subject: string;
  /** The passport the destination was handed, so the export is checked against the object it names. */
  passportHash?: string;
}

export async function verifyExportCredential(options: VerifyExportOptions): Promise<{ valid: boolean; claim: ExportCredentialClaims | null; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict = { valid: false, claim: null as ExportCredentialClaims | null, checks, errors };
  let claim: ExportCredentialClaims;
  try {
    claim = payloadOf(options.credential) as unknown as ExportCredentialClaims;
  } catch {
    errors.push("export: the credential is not a compact JWS");
    checks.push({ id: "export", status: "fail", detail: errors[0] as string });
    return verdict;
  }
  verdict.claim = claim;
  if (!isDidSeshat(claim.iss) || !isDidSeshat(claim.sub) || claim.sub !== options.subject) {
    checks.push({ id: "export", status: "fail", detail: `the export is for ${JSON.stringify(claim.sub)}, and the migrating agent is ${options.subject}` });
    errors.push("export: subject");
    return verdict;
  }
  const signature = await checkSigned(options.credential, options.registryCard, claim.iss, claim.iat, EXPORT_CREDENTIAL_TYP);
  if (!signature.ok) {
    checks.push({ id: "export", status: "fail", detail: `the source registry's signature does not hold: ${signature.reason}` });
    errors.push("export: signature");
    return verdict;
  }
  if (options.passportHash !== undefined && claim.passport.hash !== options.passportHash) {
    checks.push({
      id: "export",
      status: "fail",
      detail: `the export names passport ${claim.passport.hash}, and the passport in hand hashes to ${options.passportHash}`,
    });
    errors.push("export: passport");
    return verdict;
  }
  checks.push({
    id: "export",
    status: "pass",
    detail: `${claim.iss} exports ${claim.sub}: passport ${claim.passport.hash} at version ${claim.passport.version}, log head ${claim.history.head} over ${claim.history.length} entries`,
  });
  verdict.valid = true;
  return verdict;
}

// ---------------------------------------------------------------------------------------------
// Phase 2: the intent, signed by the agent and recorded on the ledger
// ---------------------------------------------------------------------------------------------

export interface MigrationIntentClaims {
  iss: string;
  sub: string;
  iat: string;
  from: { did: string; name: string };
  to: { did: string; name: string };
  /** The export this intent is about, by the hash of its bytes: an intent for another export is another intent. */
  export_hash: string;
  /** A value the agent chooses, so two intents with the same content are still two objects. */
  nonce: string;
}

/** The claims an intent carries, without checking anything: reading is not verifying. */
export function readIntent(intent: string): MigrationIntentClaims {
  return payloadOf(intent) as unknown as MigrationIntentClaims;
}

export interface IssueIntentOptions {
  agent: Signer;
  from: { did: string; name: string };
  to: { did: string; name: string };
  exportCredential: string;
  nonce: string;
  now: Date;
}

export async function issueMigrationIntent(options: IssueIntentOptions): Promise<string> {
  if (options.from.did === options.to.did) {
    throw new PassportError("the intent cannot be signed", ["an agent cannot migrate to the network it is already on"]);
  }
  if (typeof options.nonce !== "string" || options.nonce.length < 8) {
    throw new PassportError("the intent cannot be signed", ["nonce must be at least 8 characters: it is what makes two intents two objects"]);
  }
  const claims: MigrationIntentClaims = {
    iss: options.agent.did,
    sub: options.agent.did,
    iat: options.now.toISOString(),
    from: options.from,
    to: options.to,
    export_hash: hashOf(options.exportCredential),
    nonce: options.nonce,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: MIGRATION_INTENT_TYP, kid: options.agent.keyId })
    .sign(options.agent.privateKeyJwk);
}

/** The typ of the agent's own approval of an admission: the destination's act, agreed by the party it moves. */
export const MIGRATION_APPROVAL_TYP = "seshat-migration-approval+jws";

export interface MigrationApprovalClaims {
  iss: string;
  sub: string;
  iat: string;
  /** The destination the agent agrees to be admitted by. */
  to: string;
  /** The export this approval is about, by the hash of its bytes. */
  export_hash: string;
  /** The intent it accompanies, by the hash of its bytes: an approval for another intent approves nothing here. */
  intent_hash: string;
}

export interface IssueApprovalOptions {
  agent: Signer;
  subject: string;
  destination: string;
  exportCredential: string;
  intent: string;
  now: Date;
}

/**
 * The agent's own approval of its admission at the destination (R-063, aggressive review of `cfe9e7a`).
 *
 * The intent is signed by the agent at the source and recorded there, which is what makes it the agent's. This is
 * the second half: the destination's admission is the destination's act, and an operator that assembled a package
 * from another agent's export and its own say-so would be admitting a record nobody agreed to. The approval names
 * the destination, the export and the intent, so it cannot be moved to another one of any of them.
 */
export async function issueMigrationApproval(options: IssueApprovalOptions): Promise<string> {
  const claims: MigrationApprovalClaims = {
    iss: options.agent.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    to: options.destination,
    export_hash: hashOf(options.exportCredential),
    intent_hash: hashOf(options.intent),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: MIGRATION_APPROVAL_TYP, kid: options.agent.keyId })
    .sign(options.agent.privateKeyJwk);
}

/** Check that approval: the agent's signature, and that it is about this subject, this destination and this package. */
export async function verifyMigrationApproval(options: {
  approval: string;
  subject: string;
  destination: string;
  exportCredential: string;
  intent: string;
  agentCard: string;
}): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  let claims: MigrationApprovalClaims;
  try {
    claims = payloadOf(options.approval) as unknown as MigrationApprovalClaims;
  } catch {
    return { valid: false, errors: ["the approval is not a readable JWS"] };
  }
  const signature = await checkSigned(options.approval, options.agentCard, claims.iss, claims.iat, MIGRATION_APPROVAL_TYP);
  if (!signature.ok) errors.push(signature.reason);
  if (claims.iss !== options.subject || claims.sub !== options.subject) {
    errors.push(`the approval is signed by ${claims.iss} for ${claims.sub}, and this admission is for ${options.subject}`);
  }
  if (claims.to !== options.destination) {
    errors.push(`the approval names ${claims.to} as the destination, and this registry is ${options.destination}`);
  }
  if (claims.export_hash !== hashOf(options.exportCredential)) {
    errors.push("the approval is about another export");
  }
  if (claims.intent_hash !== hashOf(options.intent)) {
    errors.push("the approval is about another intent");
  }
  return { valid: errors.length === 0, errors };
}

export interface VerifyIntentOptions {
  intent: string;
  agentCard: string;
  exportCredential: string;
  from: { did: string };
  to: { did: string };
}

export async function verifyMigrationIntent(options: VerifyIntentOptions): Promise<{ valid: boolean; claim: MigrationIntentClaims | null; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict = { valid: false, claim: null as MigrationIntentClaims | null, checks, errors };
  let claim: MigrationIntentClaims;
  try {
    claim = payloadOf(options.intent) as unknown as MigrationIntentClaims;
  } catch {
    checks.push({ id: "intent", status: "fail", detail: "the intent is not a compact JWS" });
    errors.push("intent: shape");
    return verdict;
  }
  verdict.claim = claim;
  if (claim.iss !== claim.sub) {
    checks.push({ id: "intent", status: "fail", detail: "an intent must be signed by the agent that is moving" });
    errors.push("intent: issuer");
    return verdict;
  }
  const signature = await checkSigned(options.intent, options.agentCard, claim.iss, claim.iat, MIGRATION_INTENT_TYP);
  if (!signature.ok) {
    checks.push({ id: "intent", status: "fail", detail: `the agent's signature does not hold: ${signature.reason}` });
    errors.push("intent: signature");
    return verdict;
  }
  if (claim.from.did !== options.from.did || claim.to.did !== options.to.did) {
    checks.push({
      id: "intent",
      status: "fail",
      detail: `the intent says ${claim.from.did} to ${claim.to.did}, and the package is ${options.from.did} to ${options.to.did}`,
    });
    errors.push("intent: networks");
    return verdict;
  }
  if (claim.export_hash !== hashOf(options.exportCredential)) {
    checks.push({ id: "intent", status: "fail", detail: "the intent names another export than the one in this package" });
    errors.push("intent: export");
    return verdict;
  }
  checks.push({ id: "intent", status: "pass", detail: `${claim.iss} intends to move from ${claim.from.name} to ${claim.to.name}` });
  verdict.valid = true;
  return verdict;
}

/** The claims a receipt carries, without checking anything: reading is not verifying. */
export function readReceipt(record: string): MigrationRecordClaims {
  return payloadOf(record) as unknown as MigrationRecordClaims;
}

export interface MigrationRecordClaims {
  iss: string;
  sub: string;
  iat: string;
  intent_hash: string;
  /** The position of the intent in the ledger's chain, and the head it produced. */
  seq: number;
  head: string;
  at: string;
}

/**
 * A ledger that records an intent and answers with a signed receipt.
 *
 * L3 is an append-only log in the papers; the shape the protocol needs is exactly this - append, get a
 * sequence number and a head, and a signature that says the append happened. A deployment points this
 * at its registry's log; the reference implementation ships a file-backed chain with the same
 * properties so the phase can be run and checked.
 */
export interface MigrationLedger {
  readonly did: string;
  /** The ledger's own card, so a reader can check its receipts. */
  card(): string;
  recordIntent(intent: string): Promise<string>;
}

interface LedgerEntry {
  seq: number;
  at: string;
  subject: string;
  intent_hash: string;
  prev: string | null;
  hash: string;
}

/**
 * A file-backed L3: one JSON file, an append-only array, and a hash chain over it.
 *
 * Not a database and not a chain: the properties a migration needs are that an entry cannot be
 * removed without breaking the next one's `prev`, and that the receipt a destination holds names the
 * entry's position and the head it produced.
 */
export class FileMigrationLedger implements MigrationLedger {
  constructor(
    readonly dir: string,
    private readonly identity: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> },
    private readonly cardCredential: string,
  ) {}

  /** Open a ledger from a directory holding its key file and card. */
  static open(dir: string, identity: Signer, card: string): FileMigrationLedger {
    return new FileMigrationLedger(dir, identity, card);
  }

  get did(): string {
    return this.identity.did;
  }

  card(): string {
    return this.cardCredential;
  }

  entries(): LedgerEntry[] {
    const path = `${this.dir}/ledger.json`;
    try {
      return JSON.parse(readFileSync(path, "utf8")) as LedgerEntry[];
    } catch {
      return [];
    }
  }

  /** Sign a receipt with the ledger's own key. */
  private async signReceipt(claims: MigrationRecordClaims): Promise<string> {
    return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
      .setProtectedHeader({ alg: "EdDSA", typ: MIGRATION_RECORD_TYP, kid: this.identity.keyId })
      .sign(this.identity.privateKeyJwk);
  }

  /**
   * The receipt for an intent this ledger already holds, or null.
   *
   * A destination that asks the source for the receipt gets the same object the source signed when it
   * recorded the intent: the claims are read back from the entry, and the signature over them is
   * deterministic, so a re-signed receipt is the receipt rather than a second one.
   */
  async receipt(intentHash: string): Promise<string | null> {
    const entry = this.entries().find((candidate) => candidate.intent_hash === intentHash);
    if (entry === undefined) return null;
    return await this.signReceipt({
      iss: this.identity.did,
      sub: entry.subject,
      iat: entry.at,
      intent_hash: entry.intent_hash,
      seq: entry.seq,
      head: entry.hash,
      at: entry.at,
    });
  }

  async recordIntent(intent: string): Promise<string> {
    const entries = this.entries();
    const previous = entries[entries.length - 1] ?? null;
    // One instant for the receipt's `iat` and for the entry's `at`: two reads of the clock in one
    // append would let the receipt date itself after the thing it records.
    const at = new Date().toISOString();
    const claims: MigrationRecordClaims = {
      iss: this.identity.did,
      sub: payloadOf(intent).iss as string,
      iat: at,
      intent_hash: hashOf(intent),
      seq: previous === null ? 0 : previous.seq + 1,
      head: "",
      at,
    };
    const body = { ...claims, prev: previous?.hash ?? null };
    const head = hashOf(body);
    const entry: LedgerEntry = {
      seq: claims.seq,
      at: claims.at,
      subject: claims.sub,
      intent_hash: claims.intent_hash,
      prev: previous?.hash ?? null,
      hash: head,
    };
    mkdirSync(this.dir, { recursive: true });
    writeFileSync(`${this.dir}/ledger.json`, `${JSON.stringify([...entries, entry], null, 2)}\n`, { mode: 0o644 });
    const receipt: MigrationRecordClaims = { ...claims, head };
    return await this.signReceipt(receipt);
  }
}

export async function verifyMigrationRecord(options: {
  record: string;
  ledgerCard: string;
  intent: string;
}): Promise<{ valid: boolean; claim: MigrationRecordClaims | null; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict = { valid: false, claim: null as MigrationRecordClaims | null, checks, errors };
  let claim: MigrationRecordClaims;
  try {
    claim = payloadOf(options.record) as unknown as MigrationRecordClaims;
  } catch {
    checks.push({ id: "l3-record", status: "fail", detail: "the record is not a compact JWS" });
    errors.push("l3-record: shape");
    return verdict;
  }
  verdict.claim = claim;
  const signature = await checkSigned(options.record, options.ledgerCard, claim.iss, claim.iat, MIGRATION_RECORD_TYP);
  if (!signature.ok) {
    checks.push({ id: "l3-record", status: "fail", detail: `the ledger's receipt does not hold: ${signature.reason}` });
    errors.push("l3-record: signature");
    return verdict;
  }
  if (claim.intent_hash !== hashOf(options.intent)) {
    checks.push({ id: "l3-record", status: "fail", detail: "the ledger recorded another intent than the one in this package" });
    errors.push("l3-record: intent");
    return verdict;
  }
  checks.push({ id: "l3-record", status: "pass", detail: `recorded at sequence ${claim.seq}, head ${claim.head}` });
  verdict.valid = true;
  return verdict;
}

// ---------------------------------------------------------------------------------------------
// Phase 3: the calibration, signed by the oracle
// ---------------------------------------------------------------------------------------------

export interface CalibrationClaims {
  iss: string;
  sub: string;
  iat: string;
  from: { network: { did: string; name: string }; parameters: string; score: string; rank: string; snapshot: string };
  to: { network: { did: string; name: string }; parameters: string };
  gamma: string;
  ported: { formula: string; score: string };
}

export interface IssueCalibrationOptions {
  oracle: Signer;
  subject: string;
  /** The source network's snapshot: the score being ported is read from it, not from the caller. */
  snapshot: SnapshotClaims;
  sourceParameters: NetworkParametersClaim;
  destinationParameters: NetworkParametersClaim;
  /** The paper's condition factor: 1.00, 0.85 or 0.70. */
  gamma: string;
  now: Date;
}

/**
 * Issue the calibration credential: the ported score, and the evidence it was computed from.
 *
 * The score is read from the source snapshot's population rather than taken from the caller, because
 * a ported score computed from a score somebody stated is a number with two unverified steps instead
 * of one. An agent the source snapshot does not contain cannot be calibrated: there is no rank to
 * carry.
 */
export async function issueCalibrationCredential(options: IssueCalibrationOptions): Promise<string> {
  if (!(PORTING_GAMMAS as readonly string[]).includes(options.gamma)) {
    throw new PassportError("the calibration cannot be issued", [`gamma must be one of ${PORTING_GAMMAS.join(", ")}`]);
  }
  if (options.snapshot.network.did !== options.sourceParameters.iss) {
    throw new PassportError("the calibration cannot be issued", [
      `the snapshot is about ${options.snapshot.network.did}, and the source parameters are published by ${options.sourceParameters.iss}`,
    ]);
  }
  if (options.destinationParameters.iss === options.sourceParameters.iss) {
    throw new PassportError("the calibration cannot be issued", ["source and destination parameters are from the same network: that is not a migration"]);
  }
  const subject = options.snapshot.population.subjects.find((entry) => entry.did === options.subject);
  if (subject === undefined) {
    throw new PassportError("the calibration cannot be issued", [
      `${options.subject} is not in the population of snapshot ${options.snapshot.id}: there is no score to carry`,
    ]);
  }
  const ported = portScore({
    score: Number(subject.score),
    from: options.sourceParameters,
    to: options.destinationParameters,
    gamma: options.gamma,
  });
  const claims: CalibrationClaims = {
    iss: options.oracle.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    from: {
      network: { did: options.snapshot.network.did, name: options.snapshot.network.name },
      parameters: parametersDigest(options.sourceParameters),
      score: subject.score,
      rank: ported.rank_in_source,
      snapshot: options.snapshot.id,
    },
    to: {
      network: { did: options.destinationParameters.iss, name: options.destinationParameters.network },
      parameters: parametersDigest(options.destinationParameters),
    },
    gamma: options.gamma,
    ported: { formula: PORTING_FORMULA, score: ported.score },
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: CALIBRATION_CREDENTIAL_TYP, kid: options.oracle.keyId })
    .sign(options.oracle.privateKeyJwk);
}

export interface VerifyCalibrationOptions {
  credential: string;
  oracleCard: string;
  sourceParameters: NetworkParametersClaim;
  destinationParameters: NetworkParametersClaim;
  /** The source snapshot, when the verifier holds it: the score and the rank are then recomputed too. */
  snapshot?: SnapshotClaims | null;
}

export async function verifyCalibrationCredential(
  options: VerifyCalibrationOptions,
): Promise<{ valid: boolean; claim: CalibrationClaims | null; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict = { valid: false, claim: null as CalibrationClaims | null, checks, errors };
  let claim: CalibrationClaims;
  try {
    claim = payloadOf(options.credential) as unknown as CalibrationClaims;
  } catch {
    checks.push({ id: "calibration", status: "fail", detail: "the calibration credential is not a compact JWS" });
    errors.push("calibration: shape");
    return verdict;
  }
  verdict.claim = claim;
  const signature = await checkSigned(options.credential, options.oracleCard, claim.iss, claim.iat, CALIBRATION_CREDENTIAL_TYP);
  if (!signature.ok) {
    checks.push({ id: "calibration", status: "fail", detail: `the oracle's signature does not hold: ${signature.reason}` });
    errors.push("calibration: signature");
    return verdict;
  }
  if (claim.from.parameters !== parametersDigest(options.sourceParameters)) {
    checks.push({ id: "calibration", status: "fail", detail: "the calibration names source parameters this verifier does not hold" });
    errors.push("calibration: source parameters");
    return verdict;
  }
  if (claim.to.parameters !== parametersDigest(options.destinationParameters)) {
    checks.push({ id: "calibration", status: "fail", detail: "the calibration names destination parameters this verifier does not hold" });
    errors.push("calibration: destination parameters");
    return verdict;
  }
  if (options.snapshot !== undefined && options.snapshot !== null) {
    if (options.snapshot.id !== claim.from.snapshot) {
      checks.push({ id: "calibration", status: "fail", detail: "the calibration names another snapshot than the one in hand" });
      errors.push("calibration: snapshot");
      return verdict;
    }
    const subject = options.snapshot.population.subjects.find((entry) => entry.did === claim.sub);
    if (subject === undefined || subject.score !== claim.from.score) {
      checks.push({
        id: "calibration",
        status: "fail",
        detail: `the snapshot gives ${claim.sub} a score of ${subject?.score ?? "(no entry)"}, and the calibration carries ${claim.from.score}`,
      });
      errors.push("calibration: score");
      return verdict;
    }
  }
  let recomputed: ReturnType<typeof portScore>;
  try {
    recomputed = portScore({
      score: Number(claim.from.score),
      from: options.sourceParameters,
      to: options.destinationParameters,
      gamma: claim.gamma,
    });
  } catch (error) {
    checks.push({ id: "calibration", status: "fail", detail: error instanceof Error ? error.message : "the score could not be ported" });
    errors.push("calibration: porting");
    return verdict;
  }
  if (recomputed.score !== claim.ported.score) {
    checks.push({
      id: "calibration",
      status: "fail",
      detail: `the credential states ${claim.ported.score}, and the two distributions give ${recomputed.score}`,
    });
    errors.push("calibration: score");
    return verdict;
  }
  if (recomputed.rank_in_source !== claim.from.rank) {
    checks.push({
      id: "calibration",
      status: "fail",
      detail: `the credential states rank ${claim.from.rank}, and ${claim.from.score} sits at rank ${recomputed.rank_in_source}`,
    });
    errors.push("calibration: rank");
    return verdict;
  }
  checks.push({
    id: "calibration",
    status: "pass",
    detail: `${claim.from.score} in ${claim.from.network.name} is rank ${recomputed.rank_in_source}, carried at gamma ${claim.gamma} into ${claim.to.network.name} as ${recomputed.score}`,
  });
  verdict.valid = true;
  return verdict;
}

// ---------------------------------------------------------------------------------------------
// R-062: the historical record, imported only after it verifies
// ---------------------------------------------------------------------------------------------

export interface ImportedHistory {
  subject: string;
  head: string;
  length: number;
  /** The witnesses whose cards the importing platform checked the chain against. */
  witnesses: string[];
  imported_at: string;
}

export interface ImportHistoryOptions {
  entries: readonly ActionEntry[];
  subject: string;
  witnessCards: Record<string, string>;
  now: Date;
}

/**
 * Import an agent's action log from the platform it is leaving.
 *
 * The chain is verified against the witnesses' cards before anything is kept: R-062 says the record
 * is imported after verification, and a record imported before it is checked is a record the
 * destination now vouches for without having read it. The import is a statement about the chain's
 * head and length and who witnessed it - the entries travel as they are, because re-signing another
 * platform's history would make it this platform's history.
 */
export async function importHistory(options: ImportHistoryOptions): Promise<{ imported: ImportedHistory | null; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict = await verifyActionLog({ entries: options.entries, witnessCards: options.witnessCards, subject: options.subject, now: options.now });
  if (!verdict.valid || verdict.head === null) {
    checks.push({ id: "history", status: "fail", detail: `the imported record does not verify: ${verdict.errors.slice(0, 3).join("; ")}` });
    errors.push("history: chain");
    return { imported: null, checks, errors };
  }
  const witnesses = [...new Set(options.entries.map((entry) => keyIdIn(entry.witness_sig)).filter((kid): kid is string => kid !== null).map((kid) => {
    try {
      return parseKeyId(kid).did;
    } catch {
      return "unreadable";
    }
  }))].sort();
  checks.push({
    id: "history",
    status: "pass",
    detail: `${verdict.length} entries imported, head ${verdict.head}, witnessed by ${witnesses.join(", ")}`,
  });
  return {
    imported: { subject: options.subject, head: verdict.head, length: verdict.length, witnesses, imported_at: options.now.toISOString() },
    checks,
    errors,
  };
}

// ---------------------------------------------------------------------------------------------
// Phase 4: the destination's gate, which is where R-061 is enforced
// ---------------------------------------------------------------------------------------------

export interface MigrationPackage {
  subject: string;
  passport: PassportEnvelope | string;
  exportCredential: string;
  registryCard: string;
  intent: string;
  agentCard: string;
  record: string;
  ledgerCard: string;
  calibration: string;
  oracleCard: string;
  sourceParameters: NetworkParametersClaim;
  destinationParameters: NetworkParametersClaim;
  sourceSnapshot?: SnapshotClaims | null;
  /** The agent's action log from the source platform, for R-062's first preservation. */
  history?: { entries: readonly ActionEntry[] } | null;
  /**
   * The source network's beliefs about the agent network, for R-062's second preservation. Verify the
   * bundle with `verifyBeliefBundle` before handing it over; the gate converts what it can place and names
   * what it cannot.
   */
  beliefs?: BeliefBundle | null;
  /** Cards the destination holds, for the passport check and the history's witnesses. */
  cards: Record<string, string>;
}

export interface MigrationPhase {
  phase: 1 | 2 | 3 | 4;
  name: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface MigrationVerdict {
  admitted: boolean;
  phases: MigrationPhase[];
  checks: CheckResult[];
  errors: string[];
  /** What the destination keeps, when it admits the agent. */
  record: {
    subject: string;
    from: { did: string; name: string };
    to: { did: string; name: string };
    export_hash: string;
    intent_hash: string;
    calibration: CalibrationClaims | null;
    history: ImportedHistory | null;
    beliefs: {
      /** True when at least one belief could be placed. A conversion of nothing is not a conversion. */
      converted: boolean;
      count: number;
      subjects: string[];
      dropped: { observer: string; subject: string; reason: string }[];
      reason: string;
    };
    admitted_at: string;
  } | null;
}

export interface AdmitMigrationOptions extends MigrationPackage {
  /** The destination registry's signer: it signs the admission, because the admission is its act. */
  destination: Signer;
  destinationNetwork: { did: string; name: string };
  now: Date;
  /** Extra options for the passport check, such as a status list fetcher the destination runs. */
  passportOptions?: VerifyOptions;
}

/**
 * The destination's gate: run the four phases in order, refuse the first that does not hold, and
 * sign an admission only when all of them do.
 *
 * R-061 lives here and it is checked, not assumed: the passport is verified with the cards this
 * destination holds, and a passport that does not verify stops the migration at the door. R-062's
 * first preservation is the history import, which is refused when the chain does not verify; the
 * second has no store in this repository and is reported as skipped; the third is the calibration.
 */
export async function admitMigration(options: AdmitMigrationOptions): Promise<{ admitted: boolean; admission: string | null; verdict: MigrationVerdict }> {
  const phases: MigrationPhase[] = [];
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict: MigrationVerdict = { admitted: false, phases, checks, errors, record: null };

  const exported = await verifyExportCredential({
    credential: options.exportCredential,
    registryCard: options.registryCard,
    subject: options.subject,
  });
  checks.push(...exported.checks);
  phases.push({
    phase: 1,
    name: "export",
    status: exported.valid ? "pass" : "fail",
    detail: exported.valid ? (exported.checks.at(-1)?.detail ?? "") : (exported.errors.join("; ") || "the export did not verify"),
  });
  if (!exported.valid || exported.claim === null) {
    errors.push(...exported.errors.map((error) => `phase 1 ${error}`));
    return { admitted: false, admission: null, verdict };
  }
  if (exported.claim.source_network.did !== options.sourceParameters.iss) {
    phases.push({
      phase: 1,
      name: "export",
      status: "fail",
      detail: `the export comes from ${exported.claim.source_network.did}, and the source parameters are published by ${options.sourceParameters.iss}`,
    });
    errors.push("phase 1: the export and the source parameters name different networks");
    return { admitted: false, admission: null, verdict };
  }

  const intent = await verifyMigrationIntent({
    intent: options.intent,
    agentCard: options.agentCard,
    exportCredential: options.exportCredential,
    from: { did: exported.claim.source_network.did },
    to: { did: options.destinationNetwork.did },
  });
  const record = await verifyMigrationRecord({ record: options.record, ledgerCard: options.ledgerCard, intent: options.intent });
  checks.push(...intent.checks, ...record.checks);
  const intentHolds = intent.valid && record.valid;
  phases.push({
    phase: 2,
    name: "intent",
    status: intentHolds ? "pass" : "fail",
    detail: intentHolds
      ? (record.checks.at(-1)?.detail ?? "")
      : [...intent.errors, ...record.errors].join("; ") || "the intent did not verify",
  });
  if (!intentHolds) {
    errors.push("phase 2: the intent or its L3 record does not hold");
    return { admitted: false, admission: null, verdict };
  }

  const calibration = await verifyCalibrationCredential({
    credential: options.calibration,
    oracleCard: options.oracleCard,
    sourceParameters: options.sourceParameters,
    destinationParameters: options.destinationParameters,
    snapshot: options.sourceSnapshot ?? null,
  });
  checks.push(...calibration.checks);
  const calibrationMatches =
    calibration.valid &&
    calibration.claim !== null &&
    calibration.claim.to.network.did === options.destinationNetwork.did &&
    calibration.claim.sub === options.subject;
  phases.push({
    phase: 3,
    name: "calibration",
    status: calibrationMatches ? "pass" : "fail",
    detail: calibrationMatches
      ? (calibration.checks.at(-1)?.detail ?? "")
      : calibration.valid
        ? `the calibration is for ${calibration.claim?.sub} into ${calibration.claim?.to.network.did}, and this migration is ${options.subject} into ${options.destinationNetwork.did}`
        : calibration.errors.join("; ") || "the calibration did not verify",
  });
  if (!calibrationMatches) {
    errors.push("phase 3: the calibration does not hold for this migration");
    return { admitted: false, admission: null, verdict };
  }

  // R-061, before anything is admitted: the destination holds a passport it can verify.
  const passportCheck = await verifyPassport(options.passport, {
    trustedCards: options.cards,
    trustedCardSource: "own-list",
    allowUncheckedRevocation: true,
    // An admission is a registration at the destination, and the destination issues the binding for a DID it holds.
    // The passport arriving here cannot carry one from the destination yet - the DID is not in its register - so
    // requiring one would refuse every honest migration. This is the same closed loop as the registration route, and
    // the same exception: a reader of a passport still expects a binding. (SECURITY: F1, F5)
    expectRegistryBinding: false,
    ...options.passportOptions,
  });
  const passportValid = passportCheck.valid;
  checks.push({
    id: "passport",
    status: passportValid ? "pass" : "fail",
    detail: passportValid
      ? `the passport verifies (${passportCheck.status}), which R-061 makes the condition of migrating`
      : `the passport does not verify: ${(passportCheck.errors ?? []).slice(0, 3).join("; ")}`,
  });
  if (!passportValid) {
    errors.push("phase 4: R-061, the destination was not handed a passport it can verify");
    phases.push({ phase: 4, name: "registration", status: "fail", detail: "R-061: no valid passport, no migration" });
    return { admitted: false, admission: null, verdict };
  }
  const envelope = (typeof options.passport === "string" ? JSON.parse(options.passport) : options.passport) as PassportEnvelope;
  // The passport's identity in this protocol is `passport_meta.passport_hash`, the fingerprint over the
  // layer hashes that `verifyPassport` has just re-derived - not a hash of the file, which would move
  // with every signature and mean a different thing to every reader.
  const passportHash = envelope.passport_meta.passport_hash;
  if (exported.claim.passport.hash !== passportHash) {
    phases.push({
      phase: 4,
      name: "registration",
      status: "fail",
      detail: `the export names passport ${exported.claim.passport.hash}, and the passport in hand hashes to ${passportHash}`,
    });
    errors.push("phase 4: the passport is not the one the source platform exported");
    return { admitted: false, admission: null, verdict };
  }

  // R-062's first preservation: the record is imported only after its chain verifies.
  let history: ImportedHistory | null = null;
  if (options.history !== undefined && options.history !== null) {
    const imported = await importHistory({
      entries: options.history.entries,
      subject: options.subject,
      witnessCards: options.cards,
      now: options.now,
    });
    checks.push(...imported.checks);
    if (imported.imported === null) {
      phases.push({ phase: 4, name: "registration", status: "fail", detail: "R-062: the historical record did not verify, so it was not imported" });
      errors.push("phase 4: the imported history does not verify");
      return { admitted: false, admission: null, verdict };
    }
    if (imported.imported.head !== exported.claim.history.head || imported.imported.length !== exported.claim.history.length) {
      phases.push({
        phase: 4,
        name: "registration",
        status: "fail",
        detail: `the export names log head ${exported.claim.history.head} over ${exported.claim.history.length} entries, and the imported chain is ${imported.imported.head} over ${imported.imported.length}`,
      });
      errors.push("phase 4: the imported history is not the one the source exported");
      return { admitted: false, admission: null, verdict };
    }
    history = imported.imported;
  } else {
    checks.push({
      id: "history",
      status: "skipped",
      detail: "no action log was handed over: R-062's first preservation is unmet, not checked",
    });
  }

  // R-062's second preservation: the source network's beliefs, converted, counted, and what was dropped.
  // The observers a destination can name: itself, the source network whose export it just verified, and any
  // agent whose card it holds. A belief held by anybody else is a belief nobody here can act on.
  const observers = [options.destinationNetwork.did, exported.claim.source_network.did, ...Object.keys(options.cards)];
  const subjects = [...new Set([options.subject, ...Object.keys(options.cards)])];
  let beliefs: MigrationVerdict["record"] extends null ? never : NonNullable<MigrationVerdict["record"]>["beliefs"];
  if (options.beliefs !== undefined && options.beliefs !== null) {
    const conversion = convertBeliefs(options.beliefs, { observers, subjects });
    checks.push({
      id: "beliefs",
      status: conversion.converted.length > 0 ? "pass" : "fail",
      detail: conversion.converted.length > 0
        ? `${conversion.converted.length} beliefs about ${conversion.subjects.length} subjects converted${conversion.dropped.length === 0 ? "" : `, ${conversion.dropped.length} dropped`}`
        : `no belief in the bundle could be placed at this destination: ${conversion.dropped.length} dropped`,
    });
    beliefs = {
      converted: conversion.converted.length > 0,
      count: conversion.converted.length,
      subjects: conversion.subjects,
      dropped: conversion.dropped,
      reason: conversion.converted.length > 0
        ? `${conversion.converted.length} of ${options.beliefs.beliefs.length} beliefs from ${options.beliefs.network} placed`
        : `nothing converted: ${conversion.dropped.length} beliefs dropped, each with its reason`,
    };
  } else {
    checks.push({
      id: "beliefs",
      status: "skipped",
      detail: "no belief bundle was handed over: R-062's second preservation is unmet, not checked",
    });
    beliefs = {
      converted: false,
      count: 0,
      subjects: [],
      dropped: [],
      reason: "no belief bundle was handed over, so there is nothing to convert and nothing to claim",
    };
  }

  phases.push({
    phase: 4,
    name: "registration",
    status: "pass",
    detail: `${options.destinationNetwork.name} registers ${options.subject}: passport verified (R-061), history ${history === null ? "not imported" : `imported at ${history.head}`}, beliefs ${beliefs.converted ? `${beliefs.count} converted` : "not converted"}, score calibrated to ${calibration.claim?.ported.score}`,
  });

  const admission = await new CompactSign(
    new TextEncoder().encode(
      canonicalize({
        iss: options.destination.did,
        sub: options.subject,
        iat: options.now.toISOString(),
        from: exported.claim.source_network,
        to: options.destinationNetwork,
        export_hash: hashOf(options.exportCredential),
        intent_hash: hashOf(options.intent),
        calibration: hashOf(options.calibration),
        passport_hash: passportHash,
        history: history === null ? null : { head: history.head, length: history.length, witnesses: history.witnesses },
      }),
    ),
  )
    .setProtectedHeader({ alg: "EdDSA", typ: MIGRATION_ADMISSION_TYP, kid: options.destination.keyId })
    .sign(options.destination.privateKeyJwk);

  verdict.admitted = true;
  verdict.record = {
    subject: options.subject,
    from: exported.claim.source_network,
    to: options.destinationNetwork,
    export_hash: hashOf(options.exportCredential),
    intent_hash: hashOf(options.intent),
    calibration: calibration.claim,
    history,
    beliefs,
    admitted_at: options.now.toISOString(),
  };
  return { admitted: true, admission, verdict };
}

/** Check an admission the destination signed: the last object of the four phases, read by a third party. */
export async function verifyAdmission(options: {
  admission: string;
  destinationCard: string;
}): Promise<{ valid: boolean; checks: CheckResult[]; errors: string[] }> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  let claim: Record<string, unknown>;
  try {
    claim = payloadOf(options.admission);
  } catch {
    checks.push({ id: "admission", status: "fail", detail: "the admission is not a compact JWS" });
    errors.push("admission: shape");
    return { valid: false, checks, errors };
  }
  const signature = await checkSigned(options.admission, options.destinationCard, String(claim.iss), String(claim.iat), MIGRATION_ADMISSION_TYP);
  if (!signature.ok) {
    checks.push({ id: "admission", status: "fail", detail: `the destination's signature does not hold: ${signature.reason}` });
    errors.push("admission: signature");
    return { valid: false, checks, errors };
  }
  checks.push({ id: "admission", status: "pass", detail: `${claim.iss} admitted ${claim.sub} at ${claim.iat}` });
  return { valid: true, checks, errors };
}

/** Decode a parameters object a migration package carries, with its shape checked. */
export function readParameters(jws: string): NetworkParametersClaim {
  return decodeNetworkParameters(jws).claim;
}
