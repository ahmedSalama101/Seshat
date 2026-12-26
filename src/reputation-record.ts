// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reputation record: one signed object that states what an agent is worth, and enough evidence to
 * check the statement without trusting whoever handed it over (SPEC §12.12).
 *
 * By this point the protocol can say four separate things about an agent: a verified human owns it
 * (§12.10), parties attest its work (§12.9), it has a tamper-evident record of what it did (§12.11),
 * and it holds capabilities (§8). Asking a relying party to fetch and check four objects before it
 * will talk to an agent is asking it not to bother. So the record gathers them into one signed
 * statement - and, because a statement is worth nothing if it cannot be checked, it names the exact
 * evidence behind every number: the log head and length, the reputation formula, the action formula.
 *
 * The rule that makes the record safe is the same one §12.9 applies to a MIZAN score: **a verifier
 * that cannot recompute a number does not accept it.** `verifyReputationRecord` takes the log and the
 * reputation inputs the verifier already has, recomputes both scores, and fails the record when the
 * stated number differs from the recomputed one. It also fails when the log's head or length differs,
 * because a record that names one chain and arrives with another is a record about a different agent.
 *
 * A record that overstates is worse than no record: a relying party that cannot check it either
 * believes it or ignores it, and both are bad. So the record never carries a number it does not also
 * carry the means to recompute.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import { ACTION_SCORE_FORMULA, actionScore, verifyActionLog, type ActionEntry } from "./action-log.js";
import { REPUTATION_FORMULA, reputationScore, type ReputationInput } from "./reputation.js";
import type { C1CoreIdentity } from "./types.js";

/** The record's `typ`, so a JWS for something else cannot be passed off as a reputation record. */
export const REPUTATION_RECORD_TYP = "seshat-reputation-record+jws";

/**
 * What a record states.
 *
 * Every number here is recomputable from evidence the record names: the log by its head and length,
 * the reputation by the formula and the inputs a verifier already holds. Nothing here is a claim a
 * verifier has to take on faith, which is the whole point of writing it down.
 */
export interface ReputationRecordClaims {
  /** The party that signed the record: the agent itself, or a witness acting for it. */
  iss: string;
  /** The agent the record is about. */
  sub: string;
  /** When the record was made, RFC 3339 with an offset. */
  iat: string;
  /** The chain the numbers were computed from, named by its head and length. */
  action_log: { head: string; length: number };
  /** The two scores, as decimal strings. `reputation` is null when the agent has no attestations yet. */
  scores: { reputation: string | null; actions: string };
  /** What the log counted, so a reader sees the shape of the work behind the number. */
  work: { agreements: number; completed: number; payments: number };
  /** The owner link, as §12.10 reads it. */
  identity: { owner_did: string | null; verified: boolean; assurance: string | null };
  /** The formulas the numbers came from. A record computed under another formula is another record. */
  formulas: { reputation: string; actions: string };
}

/** The kid of a compact JWS, without verifying it. */
function keyIdIn(jws: string): string | null {
  try {
    const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as { kid?: unknown };
    return typeof header.kid === "string" ? header.kid : null;
  } catch {
    return null;
  }
}

export interface IssueReputationRecordOptions {
  /** The agent the record is about. */
  subject: string;
  /** The action log, already verified by the caller: a record built on an unverified chain is a guess. */
  log: readonly ActionEntry[];
  /** The reputation inputs the issuer holds, for the reputation score. */
  reputationInputs?: readonly ReputationInput[];
  /** The owner link, as the issuer read it (§12.10). */
  identity?: { owner_did: string | null; verified: boolean; assurance: string | null };
  /** The signer: the agent's own key, or a witness's. */
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Build and sign a record over a log and the reputation inputs behind it. */
export async function issueReputationRecord(options: IssueReputationRecordOptions): Promise<string> {
  const action = actionScore(options.log, options.now);
  const reputation =
    options.reputationInputs === undefined
      ? null
      : reputationScore(options.reputationInputs, { subject: options.subject, now: options.now }).score;
  const count = (kind: string) => options.log.filter((entry) => entry.kind === kind).length;
  const head = options.log.at(-1)?.hash;
  if (head === undefined) {
    throw new PassportError("a reputation record needs a log", ["the log is empty, so there is nothing to state"]);
  }
  const claims: ReputationRecordClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    action_log: { head, length: options.log.length },
    scores: { reputation, actions: action.score },
    work: {
      agreements: count("work.agreement@1"),
      completed: count("work.completed@1"),
      payments: count("payment.settled@1"),
    },
    identity: options.identity ?? { owner_did: null, verified: false, assurance: null },
    formulas: { reputation: REPUTATION_FORMULA, actions: ACTION_SCORE_FORMULA },
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: REPUTATION_RECORD_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface ReputationRecordVerdict {
  valid: boolean;
  /** The claims as they were read, when the record could be read at all. */
  claims: ReputationRecordClaims | null;
  /** The recomputed scores, which is what a relying party should use. */
  recomputed: { reputation: string | null; actions: string | null };
  checks: CheckResult[];
  errors: string[];
}

export interface VerifyReputationRecordOptions {
  record: string;
  /** The chain the verifier holds, and the cards for the witnesses that signed it. */
  log: readonly ActionEntry[];
  /** Cards for the log's witnesses. Defaults to `signerCards`, which is the usual case: an agent signs its own log. */
  witnessCards?: Record<string, string>;
  /** The reputation inputs the verifier holds. Without them the reputation score cannot be checked. */
  reputationInputs?: readonly ReputationInput[];
  /** Cards for the record's signer, by DID. */
  signerCards?: Record<string, string>;
  now: Date;
}

/**
 * Verify a record by recomputing it.
 *
 * The signature is checked first, then the log the record names is checked against the log the
 * verifier holds, then both scores are recomputed and compared. A number the verifier cannot
 * reproduce fails the record - it is not annotated and it is not passed through - because a score
 * nobody can recompute is a number that can say anything.
 */
export async function verifyReputationRecord(options: VerifyReputationRecordOptions): Promise<ReputationRecordVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const skip = (id: string, detail: string) => checks.push({ id, status: "skipped", detail });
  const verdict: ReputationRecordVerdict = { valid: false, claims: null, recomputed: { reputation: null, actions: null }, checks, errors };

  const kid = keyIdIn(options.record);
  let claims: ReputationRecordClaims;
  try {
    const body = JSON.parse(Buffer.from(options.record.split(".")[1] as string, "base64url").toString("utf8")) as ReputationRecordClaims;
    claims = body;
  } catch {
    fail("record-format", "the record's body is not JSON");
    return verdict;
  }
  verdict.claims = claims;
  if (kid === null) {
    fail("record-signature", "the record is signed with no kid, so nobody can tell whose key signed it");
    return verdict;
  }
  let parsed: { did: string; fragment: string };
  try {
    parsed = parseKeyId(kid);
  } catch (error) {
    fail("record-signature", error instanceof Error ? error.message : "the kid is unreadable");
    return verdict;
  }
  const card = (options.signerCards ?? {})[parsed.did];
  if (card === undefined) {
    fail("record-signature", `${parsed.did} signed this record, and this verifier holds no card for it`);
    return verdict;
  }
  const payload = cardPayload(card);
  const key = payload === null ? null : findKey(payload, parsed.fragment, { at: new Date(claims.iat) });
  if (!key) {
    fail("record-signature", `${parsed.fragment} is not a key ${parsed.did} held at ${claims.iat}`);
    return verdict;
  }
  try {
    await compactVerify(options.record, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    pass("record-signature", `signed by ${parsed.did}, and it has not been edited since`);
  } catch {
    fail("record-signature", "the record does not verify against the key its kid names");
    return verdict;
  }

  // The formulas first: a record computed under another formula is another record, and comparing its
  // numbers to these ones would be comparing two different questions.
  if (claims.formulas?.actions !== ACTION_SCORE_FORMULA) {
    fail("record-formula", `the record's action score is ${JSON.stringify(claims.formulas?.actions)}, and this verifier computes ${ACTION_SCORE_FORMULA}`);
  }
  if (claims.formulas?.reputation !== REPUTATION_FORMULA) {
    fail("record-formula", `the record's reputation score is ${JSON.stringify(claims.formulas?.reputation)}, and this verifier computes ${REPUTATION_FORMULA}`);
  }

  // The chain the record names, against the chain the verifier holds.
  const chain = await verifyActionLog({
    entries: options.log,
    witnessCards: options.witnessCards ?? options.signerCards ?? {},
    subject: claims.sub,
    now: options.now,
  });
  if (!chain.valid) {
    fail("record-log", `the log the record names does not verify: ${chain.errors.slice(0, 2).join("; ")}`);
  } else if (chain.head !== claims.action_log.head || chain.length !== claims.action_log.length) {
    fail(
      "record-log",
      `the record names a log of ${claims.action_log.length} entries ending ${claims.action_log.head}, and this verifier holds ${chain.length} ending ${chain.head}`,
    );
  } else {
    pass("record-log", `the log the record names is the log this verifier holds: ${chain.length} entries ending ${chain.head}`);
  }

  const action = actionScore(options.log, options.now);
  verdict.recomputed.actions = action.score;
  if (action.score !== claims.scores.actions) {
    fail("record-action-score", `the record states ${claims.scores.actions}, and the log gives ${action.score}`);
  } else {
    pass("record-action-score", `${action.score}, recomputed from the log`);
  }

  if (options.reputationInputs === undefined) {
    skip("record-reputation-score", "no reputation inputs were supplied, so the reputation number cannot be checked here");
  } else {
    const reputation = reputationScore(options.reputationInputs, { subject: claims.sub, now: options.now });
    verdict.recomputed.reputation = reputation.score;
    if (claims.scores.reputation !== reputation.score) {
      fail("record-reputation-score", `the record states ${JSON.stringify(claims.scores.reputation)}, and the inputs give ${reputation.score}`);
    } else {
      pass("record-reputation-score", `${reputation.score}, recomputed from ${reputation.counted} counted input(s)`);
    }
  }

  verdict.valid = errors.length === 0;
  return verdict;
}

/** The C1 payload inside a card, which is the card's own credential body. */
function cardPayload(card: string): C1CoreIdentity | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as { layer?: unknown };
    return (body.layer ?? null) as C1CoreIdentity | null;
  } catch {
    return null;
  }
}
