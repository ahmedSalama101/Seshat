// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Witnesses talking to each other, so a disagreement is evidence rather than suspicion (R-088).
 *
 * A witness that cosigns a head and tells nobody is a witness a log can show one head and hide another
 * from. Gossip is the other half: each witness says, in its own signed words, which head it cosigned and
 * what it saw before that head. A verifier that collects those statements from several witnesses can then
 * compare them, and a log that showed one witness a tree and another witness a different one is caught by
 * the witnesses' own signatures rather than by anybody's hunch.
 *
 * **The message is signed, and the signature is the whole point.** A cosignature proves a witness signed a
 * head; it does not prove the witness said "this is the head I stand behind, and here is how it grew". So a
 * gossip message is a JWS by the speaking witness over its own statement, and a message whose signature
 * does not verify is not evidence about anybody - it is dropped, and the count of dropped ones is reported.
 *
 * **A conflict is a record, not a warning.** When two witnesses' signed statements disagree, the output is
 * a `WitnessConflict` carrying both statements whole, including their signatures, and the reason. That
 * object is what gets published: `publishConflict` signs it, and `verifyConflictNotice` checks the notice
 * without trusting whoever handed it over. A verdict that said "something looks wrong" would be worth
 * nothing; two signatures that cannot both be true are worth everything.
 *
 * **No network here.** The transport is an interface a caller passes in (`GossipTransport`), because this
 * package has no business opening sockets: what it owns is the message, the signature, the comparison and
 * the evidence.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";
import type { TreeHeadPayload } from "./log.js";
import { verifyConsistency } from "./transparency-log.js";

/** The gossip message's `typ`, so a JWS for something else cannot be passed off as a witness statement. */
export const WITNESS_GOSSIP_TYP = "seshat-witness-gossip+jws";

/** The conflict notice's `typ`. */
export const WITNESS_CONFLICT_TYP = "seshat-witness-equivocation+jws";

/** What a witness says: the head it cosigned, and how that head relates to the one before it. */
export interface WitnessGossipBody {
  /** The witness speaking. */
  witness: string;
  /** The operator the witness belongs to, so the log's own operator can be told apart from its peers. */
  operator: string;
  head: TreeHeadPayload;
  /** When the witness says this, RFC 3339. */
  at: string;
  /** The head this witness saw before this one, when it saw one. */
  previous?: TreeHeadPayload;
  /** The consistency proof from `previous` to `head`, when the witness has one. */
  proof?: string[];
}

/** A gossip message: the statement and the witness's signature over it. */
export interface WitnessGossip extends WitnessGossipBody {
  signature: string;
}

/** What a message signs: the statement, member by member, without the signature. */
function bodyOf(message: WitnessGossipBody): string {
  return canonicalize({
    witness: message.witness,
    operator: message.operator,
    head: { iss: message.head.iss, typ: message.head.typ, tree_size: message.head.tree_size, root: message.head.root, iat: message.head.iat },
    at: message.at,
    ...(message.previous === undefined
      ? {}
      : { previous: { iss: message.previous.iss, typ: message.previous.typ, tree_size: message.previous.tree_size, root: message.previous.root, iat: message.previous.iat } }),
    ...(message.proof === undefined ? {} : { proof: message.proof }),
  });
}

/** Sign a witness statement, so nobody can put words in this witness's mouth. */
export async function publishWitnessGossip(
  body: WitnessGossipBody,
  signer: { keyId: string; privateKeyJwk: Record<string, unknown> },
): Promise<WitnessGossip> {
  if (typeof body.witness !== "string" || body.witness.length === 0) throw new PassportError("a gossip message says which witness is speaking");
  if (typeof body.operator !== "string" || body.operator.length === 0) throw new PassportError("a gossip message says which operator the witness belongs to");
  if (body.proof !== undefined && body.previous === undefined) {
    throw new PassportError("a consistency proof is a proof from one head to another, and this message names only one");
  }
  const signature = await new CompactSign(new TextEncoder().encode(bodyOf(body)))
    .setProtectedHeader({ alg: "EdDSA", typ: WITNESS_GOSSIP_TYP, kid: signer.keyId })
    .sign(signer.privateKeyJwk);
  return { ...body, signature };
}

/** Check a witness statement's signature and return the statement it carries. */
export async function verifyWitnessGossip(message: WitnessGossip, key: Record<string, unknown>): Promise<WitnessGossipBody> {
  const parts = message.signature.split(".");
  if (parts.length !== 3) throw new PassportError("a gossip message's signature is not a compact JWS");
  let header: { typ?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown };
  } catch {
    throw new PassportError("the gossip message's header is not JSON");
  }
  if (header.typ !== WITNESS_GOSSIP_TYP) {
    throw new PassportError(`the header says ${JSON.stringify(header.typ)}, not ${WITNESS_GOSSIP_TYP}`);
  }
  try {
    await compactVerify(message.signature, key as never, { algorithms: ["EdDSA"] });
  } catch {
    throw new PassportError("the gossip message does not verify against the witness's key");
  }
  const payload = Buffer.from(parts[1] as string, "base64url").toString("utf8");
  const { signature: _signature, ...body } = message;
  if (payload !== bodyOf(body)) {
    throw new PassportError("the signature is over a different statement than the one presented");
  }
  return body;
}

/** The ways two witness statements can fail to agree. */
export type ConflictKind = "fork-at-one-size" | "fork-without-proof" | "fork-with-a-failing-proof" | "log-mismatch";

/** One side of a conflict: the statement, whole, with the signature that makes it evidence. */
export interface ConflictSide {
  witness: string;
  operator: string;
  head: TreeHeadPayload;
  at: string;
  signature: string;
}

/** Two statements that cannot both be true, and why. */
export interface WitnessConflict {
  log: string;
  kind: ConflictKind;
  first: ConflictSide;
  second: ConflictSide;
  reason: string;
}

function sideOf(message: WitnessGossip): ConflictSide {
  return { witness: message.witness, operator: message.operator, head: { ...message.head }, at: message.at, signature: message.signature };
}

/** What a verifier concludes from a set of witness statements. */
export interface GossipVerdict {
  consistent: boolean;
  /** Every head that was compared, one per statement, with the instant each witness claimed for it. */
  heads: { witness: string; operator: string; head: TreeHeadPayload; at: string }[];
  witnesses: string[];
  /** Every pair that disagreed, with both statements whole. Empty when the verdict is consistent. */
  conflicts: WitnessConflict[];
  reason: string;
}

/**
 * Compare what several witnesses say, and produce the evidence when they disagree.
 *
 * Each witness counts once: the newest statement it signed. Two statements about the same log agree when
 * they name the same head, or when the longer one comes with a consistency proof from the shorter one.
 * Everything else is a conflict, and the four kinds are named so a reader knows which happened rather than
 * that something did.
 */
export function compareWitnessGossip(messages: readonly WitnessGossip[]): GossipVerdict {
  // Every statement is compared, not one per witness. Keeping only the newest per witness - by an `at`
  // the witness writes itself - threw away exactly the evidence a fork produces: one witness reporting
  // two different heads. A witness's own two statements are compared like anybody else's.
  const seen = new Set<string>();
  const current: WitnessGossip[] = [];
  for (const message of messages) {
    const key = `${message.witness}\u0000${message.signature}`;
    if (seen.has(key)) continue;
    seen.add(key);
    current.push(message);
  }
  const heads = current.map((message) => ({ witness: message.witness, operator: message.operator, head: { ...message.head }, at: message.at }));
  const conflicts: WitnessConflict[] = [];
  for (let i = 0; i < current.length; i += 1) {
    for (let j = i + 1; j < current.length; j += 1) {
      const first = current[i] as WitnessGossip;
      const second = current[j] as WitnessGossip;
      if (first.head.iss !== second.head.iss) {
        conflicts.push({
          log: first.head.iss,
          kind: "log-mismatch",
          first: sideOf(first),
          second: sideOf(second),
          reason: `one statement is about ${first.head.iss} and the other about ${second.head.iss}`,
        });
        continue;
      }
      const sameWitness = first.witness === second.witness ? " by the same witness" : "";
      if (first.head.tree_size === second.head.tree_size) {
        if (first.head.root === second.head.root) continue;
        conflicts.push({
          log: first.head.iss,
          kind: "fork-at-one-size",
          first: sideOf(first),
          second: sideOf(second),
          reason: `two different roots at ${first.head.tree_size} entries${sameWitness}`,
        });
        continue;
      }
      const shorter = first.head.tree_size < second.head.tree_size ? first : second;
      const longer = shorter === first ? second : first;
      const linked = longer.previous !== undefined
        && longer.previous.tree_size === shorter.head.tree_size
        && longer.previous.root === shorter.head.root
        && longer.proof !== undefined;
      if (!linked) {
        conflicts.push({
          log: first.head.iss,
          kind: "fork-without-proof",
          first: sideOf(longer),
          second: sideOf(shorter),
          reason: `the head at ${longer.head.tree_size} entries does not carry a proof from the one at ${shorter.head.tree_size}${sameWitness}`,
        });
        continue;
      }
      if (!verifyConsistency({ size: shorter.head.tree_size, root: shorter.head.root }, { size: longer.head.tree_size, root: longer.head.root }, longer.proof as string[])) {
        conflicts.push({
          log: first.head.iss,
          kind: "fork-with-a-failing-proof",
          first: sideOf(longer),
          second: sideOf(shorter),
          reason: `the proof from ${shorter.head.tree_size} to ${longer.head.tree_size} entries does not show the longer tree extends the shorter one${sameWitness}`,
        });
      }
    }
  }
  const witnesses = [...new Set(heads.map((entry) => entry.witness))].sort();
  return {
    consistent: conflicts.length === 0,
    heads,
    witnesses,
    conflicts,
    reason: conflicts.length === 0
      ? `${witnesses.length} witness statement(s) agree on one tree`
      : `${conflicts.length} conflict(s) between witness statements: ${[...new Set(conflicts.map((conflict) => conflict.kind))].join(", ")}`,
  };
}

/** Where gossip comes from. A caller supplies it, because this package opens no sockets. */
export interface GossipTransport {
  /** The statements one witness will stand behind. */
  request(witness: string): Promise<readonly WitnessGossip[]>;
}

/** What a verifier concludes after asking several witnesses. */
export interface CollectedGossipVerdict extends GossipVerdict {
  /** The witnesses that answered with at least one statement this verifier could verify. */
  answered: string[];
  /** The witnesses that answered with nothing usable, by DID. */
  ignored: string[];
  /** Statements refused because they belong to the log's own operator, by DID. */
  refused: string[];
}

/**
 * Ask several witnesses, verify what they say, and compare it.
 *
 * A statement is counted only when its signature verifies against a key this verifier configured and the
 * witness belongs to an operator other than the log's own. What is left over is compared by
 * `compareWitnessGossip`, so a disagreement arrives as evidence rather than as doubt.
 */
export async function collectWitnessGossip(
  transport: GossipTransport,
  witnesses: readonly string[],
  keys: Record<string, Record<string, unknown>>,
  options: { operator: string },
): Promise<CollectedGossipVerdict> {
  const usable: WitnessGossip[] = [];
  const answered = new Set<string>();
  const ignored = new Set<string>();
  const refused = new Set<string>();
  for (const witness of witnesses) {
    let messages: readonly WitnessGossip[];
    try {
      messages = await transport.request(witness);
    } catch {
      ignored.add(witness);
      continue;
    }
    for (const message of messages) {
      if (message.operator === options.operator) {
        refused.add(message.witness);
        continue;
      }
      const key = keys[message.witness];
      if (key === undefined) {
        ignored.add(message.witness);
        continue;
      }
      try {
        await verifyWitnessGossip(message, key);
      } catch {
        ignored.add(message.witness);
        continue;
      }
      usable.push(message);
      answered.add(message.witness);
    }
  }
  const verdict = compareWitnessGossip(usable);
  return { ...verdict, answered: [...answered].sort(), ignored: [...ignored].sort(), refused: [...refused].sort() };
}

/** Sign a conflict so it can be handed on as evidence rather than as a claim about evidence. */
export async function publishConflict(
  conflict: WitnessConflict,
  signer: { keyId: string; privateKeyJwk: Record<string, unknown> },
): Promise<string> {
  return await new CompactSign(new TextEncoder().encode(canonicalize(conflict)))
    .setProtectedHeader({ alg: "EdDSA", typ: WITNESS_CONFLICT_TYP, kid: signer.keyId })
    .sign(signer.privateKeyJwk);
}

/**
 * Check a conflict notice and return the conflict it carries.
 *
 * What this proves is that the party that signed the notice is repeating these two statements; whether the
 * two statements themselves are evidence is `compareWitnessGossip`'s answer, which is why the notice
 * carries them whole rather than a summary of them.
 */
export async function verifyConflictNotice(notice: string, key: Record<string, unknown>): Promise<WitnessConflict> {
  const parts = notice.split(".");
  if (parts.length !== 3) throw new PassportError("a conflict notice is not a compact JWS");
  let header: { typ?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { typ?: unknown };
  } catch {
    throw new PassportError("the conflict notice's header is not JSON");
  }
  if (header.typ !== WITNESS_CONFLICT_TYP) {
    throw new PassportError(`the header says ${JSON.stringify(header.typ)}, not ${WITNESS_CONFLICT_TYP}`);
  }
  try {
    await compactVerify(notice, key as never, { algorithms: ["EdDSA"] });
  } catch {
    throw new PassportError("the conflict notice does not verify against the key it was checked with");
  }
  const payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as WitnessConflict;
  if (canonicalize(payload) !== Buffer.from(parts[1] as string, "base64url").toString("utf8")) {
    throw new PassportError("the notice's payload is not canonical, so two readers could read two different conflicts");
  }
  return payload;
}
