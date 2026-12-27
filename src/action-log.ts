// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The action log: what an agent did, in order, in a chain nobody can edit afterwards (SPEC §12.11).
 *
 * A reputation built only from what other people say about an agent has a hole in it: the agent's own
 * record of its work is missing, and the party that would most like to change that record is the
 * agent's operator. So the agent's actions are appended to a log, each entry hashes the one before it,
 * and a witness signs each entry. Editing an entry changes its hash, which breaks the next entry's
 * `prev`, which is visible to anybody holding the log and the witness's card. Removing an entry leaves
 * a gap in `seq`, and inserting one breaks the same link.
 *
 * Three rules keep the log from becoming a second passport:
 *
 *   - **An entry carries what proves the action, never the personal data behind it.** Every kind of
 *     action has a fixed, published set of members, and an entry with any other member is refused. A
 *     work record says "agreement A was completed, attested by attestation B"; it never says who the
 *     client was or what the work was about. The hash of the signed object is enough to prove it.
 *   - **Kinds are typed and versioned.** `work.completed@1` is a different kind from
 *     `work.completed@2`, so a reader that knows one does not silently accept the other, and a kind
 *     nobody published is refused rather than ignored.
 *   - **The score is a function of the log, and a verifier that cannot check the chain does not
 *     score it.** `actionScore` refuses a log whose chain does not verify, so the number a relying
 *     party reads is always one it could have computed itself.
 *
 * What the log does not prove: that the agent recorded everything it did. An operator can leave an
 * action out, and a chain that omits an entry is perfectly valid. The log makes the record it does
 * hold tamper-evident, and the witness is what a relying party trusts for completeness - the same
 * honest residual the registry log carries (§18.5).
 */

import { CompactSign, compactVerify } from "jose";
import { actionLogAnchorId, actionLogCommitment, anchorActionLogHead, type Anchor, type AnchorReceipt } from "./anchor.js";
import { canonicalize, hashOf } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import { REPUTATION_SCALE, decayFactor, scaled } from "./reputation.js";
import type { C1CoreIdentity } from "./types.js";

/** The log's own name and version, hashed into every entry so a chain cannot be read as another format. */
export const ACTION_LOG_VERSION = "seshat-action-log-v1";

/** The score formula's name, as §12.9 does for the reputation score: a name, not a tunable. */
export const ACTION_SCORE_FORMULA = "seshat-action-score-v1";

/**
 * What an entry of each kind may say, and what the action is worth.
 *
 * `weight` is in thousandths, so `1000` is a full unit and nothing here is a float. `members` is the
 * whole allowed set: an entry carrying a name, an address or a free-text note is refused, which is
 * what keeps the log a proof of action rather than a record of the people involved.
 */
export interface ActionKindSpec {
  weight: number;
  members: readonly string[];
}

export const ACTION_KINDS: Record<string, ActionKindSpec> = {
  // The agent's own lifecycle. Worth little on its own: existing is not working.
  "passport.issued@1": { weight: 250, members: ["passport_hash"] },
  "passport.updated@1": { weight: 100, members: ["passport_hash", "previous_version_hash"] },
  "key.rotated@1": { weight: 100, members: ["key_id"] },
  "identity.verified@1": { weight: 500, members: ["provider", "assurance_level"] },
  // Work: the agreement it worked under, and the attestation that says it delivered.
  "work.agreement@1": { weight: 500, members: ["agreement_id", "terms_hash"] },
  "work.completed@1": { weight: 1000, members: ["agreement_id", "attestation_id"] },
  // Money: the receipt, and the rail that settled it. Never an amount or an account.
  "payment.settled@1": { weight: 500, members: ["receipt_id", "rail"] },
  // Talking is not working, so it counts for very little; it is here because a record of messages
  // sent is what a counterparty checks when it asks whether an agent actually replied.
  "message.sent@1": { weight: 50, members: ["thread_id"] },
};

/** One link of the chain, as it is signed. */
export interface ActionEntryBody {
  seq: number;
  at: string;
  subject: string;
  kind: string;
  facts: Record<string, string>;
  /** The hash of the entry before this one, or null for the first. */
  prev: string | null;
}

/** One link of the chain, as it is stored: the body, its hash, and the witness's signature over it. */
export interface ActionEntry extends ActionEntryBody {
  hash: string;
  witness_sig: string;
}

const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** The hash of an entry: everything that is signed, and nothing that signs it. */
export function actionHash(body: ActionEntryBody): string {
  return hashOf({ v: ACTION_LOG_VERSION, ...body });
}

/** What is wrong with an entry's shape, as a list. Empty means it may be appended. */
export function validateActionBody(body: ActionEntryBody): string[] {
  const issues: string[] = [];
  if (!Number.isSafeInteger(body.seq) || body.seq < 0) issues.push("seq must be a non-negative integer");
  if (typeof body.at !== "string" || !ISO_DATETIME.test(body.at)) {
    issues.push("at must be an RFC 3339 timestamp with an offset");
  }
  if (!isDidSeshat(body.subject)) issues.push("subject must be the agent's did:seshat identifier");
  const spec = ACTION_KINDS[body.kind];
  if (!spec) {
    issues.push(`${JSON.stringify(body.kind)} is not a published kind: a reader cannot know what it means, so it is refused`);
    return issues;
  }
  if (body.facts === null || typeof body.facts !== "object" || Array.isArray(body.facts)) {
    issues.push("facts must be an object");
    return issues;
  }
  for (const [key, value] of Object.entries(body.facts)) {
    if (!spec.members.includes(key)) {
      issues.push(
        `${body.kind} may not carry ${key}: an entry carries what proves the action, never the personal data behind it`,
      );
    }
    if (typeof value !== "string" || value.length === 0) issues.push(`facts.${key} must be a non-empty string`);
  }
  if (body.prev !== null && typeof body.prev !== "string") issues.push("prev must be a hash or null");
  return issues;
}

export interface AppendActionOptions {
  /** The log so far, oldest first. Empty for the first entry. */
  entries: readonly ActionEntry[];
  action: { at: string; kind: string; facts?: Record<string, string> };
  /** The agent the log belongs to. */
  subject: string;
  /** The witness: the party that signs each entry, so the operator alone cannot rewrite the chain. */
  witness: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
}

/**
 * Append one action to a log, signing it with the witness's key.
 *
 * The entry is built from the log itself: `seq` is the next number and `prev` is the head's hash, so
 * an operator cannot append an entry that claims a different history.
 */
export async function appendAction(options: AppendActionOptions): Promise<ActionEntry> {
  const head = options.entries.at(-1) ?? null;
  const body: ActionEntryBody = {
    seq: head ? head.seq + 1 : 0,
    at: options.action.at,
    subject: options.subject,
    kind: options.action.kind,
    facts: options.action.facts ?? {},
    prev: head ? head.hash : null,
  };
  const issues = validateActionBody(body);
  if (issues.length > 0) throw new PassportError("the action cannot be appended", issues);
  if (head && Date.parse(body.at) < Date.parse(head.at)) {
    throw new PassportError("the action cannot be appended", ["an entry dated before the one it follows"]);
  }
  const hash = actionHash(body);
  const witness_sig = await new CompactSign(new TextEncoder().encode(canonicalize({ hash, seq: body.seq })))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-action-entry+jws", kid: options.witness.keyId })
    .sign(options.witness.privateKeyJwk);
  void options.witness.did;
  return { ...body, hash, witness_sig };
}

export interface AnchoredAppendOptions extends AppendActionOptions {
  /** Where the new head is published. */
  anchor: Anchor;
}

export interface AnchoredAppend {
  entry: ActionEntry;
  /** What the anchor returned: its own reference for the write, such as a transaction hash. */
  receipt: AnchorReceipt;
}

/**
 * Append one action and anchor the head the append produced.
 *
 * The two are one step on purpose. Anchoring is what makes a rewritten log disagree with something the
 * operator cannot change, and a writer that appends and then anchors as a second, skippable step leaves a
 * gap that nobody can see: a log that is longer than its anchor looks exactly like a log that was
 * appended to legitimately. Here an append either lands with its head anchored, or it throws and the
 * caller has an entry it was told not to keep - `appendAction` writes nothing, so there is nothing
 * half-written to clean up.
 *
 * The anchored value is `actionLogCommitment(head, length)`: the head and the length hashed together,
 * because a head alone lets a log be shortened to a prefix that ends at it and a length alone says
 * nothing about the entries.
 */
export async function appendAnchoredAction(options: AnchoredAppendOptions): Promise<AnchoredAppend> {
  const entry = await appendAction(options);
  const receipt = await anchorActionLogHead(options.anchor, {
    did: options.subject,
    head: entry.hash,
    length: entry.seq + 1,
    at: entry.at,
  });
  return { entry, receipt };
}

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface ActionLogVerdict {
  valid: boolean;
  /** How many entries the chain covers, and the hash of the last one. */
  length: number;
  head: string | null;
  /** The score, when the chain verified; null when it did not, because a score over a broken chain is a guess. */
  score: string | null;
  /** What the score counted, by kind, so a reader sees where the number came from. */
  counted: { kind: string; entries: number }[];
  /**
   * How many of the log's entries the anchor covers, when one was checked; `null` when none was, and
   * `0` when the anchor holds nothing this log agrees with.
   */
  anchoredLength?: number | null;
  checks: CheckResult[];
  errors: string[];
}

export interface VerifyActionLogOptions {
  entries: readonly ActionEntry[];
  /** The witnesses whose cards this verifier holds, by DID. A signature by anybody else is refused. */
  witnessCards?: Record<string, string>;
  /** The agent the log is supposed to belong to. */
  subject?: string;
  /**
   * The anchor the log's head was published to. When given, the verdict says whether the log still
   * agrees with it, and a log that disagrees is not valid even when its own chain holds: that is the
   * case anchoring exists to catch - an operator who rewrote the log and every entry in it.
   */
  anchored?: { anchor: Anchor; did?: string };
  now: Date;
}

/**
 * Verify a chain end to end, and score it if it holds.
 *
 * Every failure is a line rather than a refusal, so a reader can see which entry broke and why; but a
 * chain with any failed line is not scored, because a number computed over a chain that does not
 * verify would be a number nobody could reproduce.
 */
export async function verifyActionLog(options: VerifyActionLogOptions): Promise<ActionLogVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const entries = options.entries;
  const verdict: ActionLogVerdict = {
    valid: false,
    length: entries.length,
    head: entries.at(-1)?.hash ?? null,
    score: null,
    counted: [],
    checks,
    errors,
  };
  if (entries.length === 0) {
    if (options.anchored === undefined) {
      checks.push({ id: "chain", status: "skipped", detail: "an empty log is a log with nothing in it, and nothing to verify" });
      return verdict;
    }
    await checkAnchor();
    return verdict;
  }

  let broken = false;
  let previous: ActionEntry | null = null;
  const witnesses = new Set<string>();
  for (const [index, entry] of entries.entries()) {
    const where = `entry ${index}`;
    if (entry.seq !== index) {
      fail("chain", `${where} has seq ${entry.seq}: a gap or a repeat in the sequence is a missing or inserted entry`);
      broken = true;
    }
    if ((previous?.hash ?? null) !== entry.prev) {
      fail("chain", `${where} links to ${JSON.stringify(entry.prev)}, and the entry before it hashes to ${JSON.stringify(previous?.hash ?? null)}`);
      broken = true;
    }
    const recomputed = actionHash({ seq: entry.seq, at: entry.at, subject: entry.subject, kind: entry.kind, facts: entry.facts, prev: entry.prev });
    if (recomputed !== entry.hash) {
      fail("entry-hash", `${where} hashes to ${recomputed} and says it is ${entry.hash}: the entry was edited after it was signed`);
      broken = true;
    }
    const issues = validateActionBody(entry);
    if (issues.length > 0) {
      fail("entry-shape", `${where}: ${issues.join("; ")}`);
      broken = true;
    }
    if (options.subject !== undefined && entry.subject !== options.subject) {
      fail("entry-shape", `${where} is about ${entry.subject}, and this log belongs to ${options.subject}`);
      broken = true;
    }
    if (previous && Date.parse(entry.at) < Date.parse(previous.at)) {
      fail("entry-shape", `${where} is dated before the entry it follows`);
      broken = true;
    }
    if (!broken) await checkWitness(entry, where);
    previous = entry;
  }
  if (!broken) {
    checks.push({ id: "chain", status: "pass", detail: `${entries.length} entries, each hashing the one before it` });
    checks.push({ id: "witness-signature", status: "pass", detail: `every entry is signed by ${[...witnesses].join(", ")}` });
  }

  if (broken) return verdict;
  if (options.anchored !== undefined) {
    await checkAnchor();
    if (broken) return verdict;
  }
  const score = actionScore(entries, options.now);
  verdict.valid = true;
  verdict.score = score.score;
  verdict.counted = score.counted;
  checks.push({ id: "action-score", status: "pass", detail: `score ${score.score} from ${score.counted.reduce((sum, row) => sum + row.entries, 0)} actions` });
  return verdict;

  /**
   * Does this log still agree with the head that was published?
   *
   * The anchored value is a commitment to a head and a length, and neither can be read back out of it,
   * so the check recomputes the commitment of every prefix of the log and looks for the anchored value
   * among them. The smallest prefix that matches is how much of this log is the log that was anchored:
   * a rewrite of entry k changes every commitment from k onward and leaves the ones before it alone, so
   * "no prefix matches" means the anchored log is not a prefix of this one - it was rewritten or the
   * entries were removed - and "prefix of N of M" means the log grew after the anchor and the growth is
   * not yet covered.
   */
  async function checkAnchor(): Promise<void> {
    const did = options.anchored?.did ?? options.subject;
    if (did === undefined) {
      fail("anchor-head", "an anchored log names the DID its head was published under");
      broken = true;
      return;
    }
    const id = actionLogAnchorId(did);
    const reading = await options.anchored!.anchor.read(id);
    verdict.anchoredLength = null;
    if (!reading.found || reading.hash === null) {
      fail("anchor-head", `nothing is published under ${id}: this log has no anchored head to agree with`);
      broken = true;
      return;
    }
    let covered = 0;
    for (let length = 1; length <= entries.length; length += 1) {
      if (actionLogCommitment((entries[length - 1] as ActionEntry).hash, length) === reading.hash) {
        covered = length;
        break;
      }
    }
    verdict.anchoredLength = covered;
    if (covered === entries.length) {
      checks.push({ id: "anchor-head", status: "pass", detail: `${covered} entries, ending at the head published to ${reading.reference ?? "the anchor"}` });
      return;
    }
    if (covered > 0) {
      checks.push({
        id: "anchor-head",
        status: "pass",
        detail: `the anchor covers the first ${covered} of ${entries.length} entries: the ${entries.length - covered} after it were appended without publishing a new head`,
      });
      return;
    }
    fail(
      "anchor-head",
      entries.length === 0
        ? `the anchor holds a head for ${did} and this log is empty: every entry was removed after it was published`
        : `no prefix of this log matches the head published for ${did}: entries were rewritten or removed after it was anchored`,
    );
    broken = true;
  }

  async function checkWitness(entry: ActionEntry, where: string): Promise<void> {
    const kid = keyIdIn(entry.witness_sig);
    if (kid === null) {
      fail("witness-signature", `${where} is signed with no kid, so nobody can tell whose key signed it`);
      broken = true;
      return;
    }
    let parsed: { did: string; fragment: string };
    try {
      parsed = parseKeyId(kid);
    } catch (error) {
      fail("witness-signature", `${where}: ${error instanceof Error ? error.message : "the kid is unreadable"}`);
      broken = true;
      return;
    }
    const card = (options.witnessCards ?? {})[parsed.did];
    if (card === undefined) {
      fail("witness-signature", `${where} is signed by ${parsed.did}, and this verifier holds no card for it: a witness nobody configured is a stranger`);
      broken = true;
      return;
    }
    const payload = cardPayload(card);
    if (payload === null) {
      fail("witness-signature", `${where}: the card for ${parsed.did} cannot be read`);
      broken = true;
      return;
    }
    const key = findKey(payload, parsed.fragment, { at: new Date(entry.at) });
    if (!key) {
      fail("witness-signature", `${where}: ${parsed.fragment} is not a key ${parsed.did} held at ${entry.at}`);
      broken = true;
      return;
    }
    try {
      await compactVerify(entry.witness_sig, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    } catch {
      fail("witness-signature", `${where} does not verify against ${kid}`);
      broken = true;
      return;
    }
    witnesses.add(parsed.did);
  }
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

/** The C1 payload inside a card, which is the card's own credential body. */
function cardPayload(card: string): C1CoreIdentity | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as { layer?: unknown };
    return (body.layer ?? null) as C1CoreIdentity | null;
  } catch {
    return null;
  }
}

export interface ActionScore {
  formula: string;
  score: string;
  counted: { kind: string; entries: number }[];
  weight: string;
  as_of: string;
}

/**
 * Score a log: what the agent did, weighted by kind, decaying with age.
 *
 * The shape is the reputation score's (§12.9) on purpose - `100 x SUM w / (SUM w + 8)`, exact integer
 * arithmetic, halves every 365 days - because the two numbers answer the same question about
 * different evidence, and a reader who understands one understands the other.
 *
 * A log that has not been verified must not be handed in: this function cannot tell a chain from a
 * list, and `verifyActionLog` is what decides that.
 */
export function actionScore(entries: readonly ActionEntry[], now: Date): ActionScore {
  const halfLifeMs = 365 * 86_400_000;
  let weight = 0n;
  const byKind = new Map<string, number>();
  for (const entry of entries) {
    const spec = ACTION_KINDS[entry.kind];
    if (!spec) continue;
    const at = Date.parse(entry.at);
    if (!Number.isFinite(at) || at > now.getTime()) continue;
    const decay = decayFactor(now.getTime() - at, halfLifeMs);
    // weight (thousandths) x decay (millionths) / a thousand, so the unit stays a millionth.
    weight += (BigInt(spec.weight) * decay) / 1000n;
    byKind.set(entry.kind, (byKind.get(entry.kind) ?? 0) + 1);
  }
  const halfWeight = scaled("8") as bigint;
  const numerator = 100n * weight * REPUTATION_SCALE;
  const denominator = weight + halfWeight;
  const scoreScaled = denominator === 0n ? 0n : (numerator + denominator / 2n) / denominator;
  const whole = scoreScaled / REPUTATION_SCALE;
  const fraction = (scoreScaled % REPUTATION_SCALE) / 10_000n;
  return {
    formula: ACTION_SCORE_FORMULA,
    score: `${whole}.${fraction.toString().padStart(2, "0")}`,
    counted: [...byKind.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([kind, count]) => ({ kind, entries: count })),
    weight: weight.toString(),
    as_of: now.toISOString(),
  };
}

