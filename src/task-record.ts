// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A verified task, as a record both parties signed (R-064).
 *
 * The paper bounds an agent's reputation by the number of tasks it has verifiably completed, and that bound is only
 * worth something if a third party can recompute it. A count in a credential cannot be recomputed: it is the
 * issuer's word, and a number nobody can check is the thing a reputation system is supposed to replace.
 *
 * So a task is a record: the agent, the counterparty, the instant it completed, what was delivered, and the
 * counterparty's own signature over those bytes. A reputation is then `verifiedTaskCount(records)` - the number of
 * records whose signature verifies against the counterparty's key and whose instant is unique - and a duplicate, an
 * unsigned record, or two records claiming the same instant for the same pair contributes nothing.
 *
 * What this does not do: it does not prove the work was good, and it does not stop two colluding parties from
 * inventing tasks. It makes each claimed task cost a signature by a named counterparty and a distinct instant,
 * which is what makes a duplicated or fabricated network visible in the evidence rather than in a total.
 */

import { CompactSign, compactVerify, importJWK, type JWK } from "jose";
import { canonicalize } from "./canonical.js";
import { keyIdFor } from "./didseshat.js";
import { signingKey } from "./keys.js";
import { PassportError } from "./issue.js";
import type { AgentKeyPair } from "./types.js";

/** One task, as both parties describe it. */
export interface TaskRecordBody {
  /** Stable identifier for the task; two records with the same id are the same task. */
  task_id: string;
  /** The agent whose reputation the task counts towards. */
  agent_did: string;
  /** The party on the other side. */
  counterparty_did: string;
  /** When the task completed, ISO 8601. Two tasks between the same pair cannot share one. */
  completed_at: string;
  /** What was delivered, in the counterparty's words. */
  outcome: string;
}

/** A record with the counterparty's signature over its body. */
export interface SignedTaskRecord {
  body: TaskRecordBody;
  /** Compact JWS over the canonical body, signed with the counterparty's assertion key. */
  counterparty_signature: string;
}

/** A counterparty's public key, as it appears in a DID document. */
export interface CounterpartyKey {
  did: string;
  /** The assertion key's public JWK. */
  public_jwk: JWK;
  key_id?: string;
}

function assertBody(body: TaskRecordBody): void {
  for (const field of ["task_id", "agent_did", "counterparty_did", "completed_at", "outcome"] as const) {
    if (typeof body[field] !== "string" || body[field].trim() === "") {
      throw new PassportError(`a task record needs a non-empty ${field}, got ${JSON.stringify(body[field])}`);
    }
  }
  if (Number.isNaN(Date.parse(body.completed_at))) {
    throw new PassportError(`a task record's completed_at is a date, got ${JSON.stringify(body.completed_at)}`);
  }
  if (body.agent_did === body.counterparty_did) {
    throw new PassportError("a task record needs two parties: the agent cannot be its own counterparty");
  }
}

/** The bytes both parties sign: the canonical body, so neither can move a field afterwards. */
export function taskRecordPayload(body: TaskRecordBody): Uint8Array {
  assertBody(body);
  return new TextEncoder().encode(canonicalize(body as unknown as Record<string, unknown>));
}

/** Sign a record as the counterparty. Only the counterparty's assertion key can do this. */
export async function signTaskRecord(options: {
  body: TaskRecordBody;
  counterpartyDid: string;
  assertionKey: AgentKeyPair;
}): Promise<SignedTaskRecord> {
  if (options.assertionKey.role !== "assertion") {
    throw new PassportError(`a task record must be signed with an assertion key, got a ${options.assertionKey.role} key`);
  }
  if (options.body.counterparty_did !== options.counterpartyDid) {
    throw new PassportError(
      `this record names ${options.body.counterparty_did} as the counterparty, and the key belongs to ${options.counterpartyDid}`,
    );
  }
  const key = await signingKey(options.assertionKey);
  const signature = await new CompactSign(taskRecordPayload(options.body))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(options.counterpartyDid, options.assertionKey.keyId) })
    .sign(key);
  return { body: options.body, counterparty_signature: signature };
}

/** Whether one record's signature verifies against the counterparty's published key. */
export async function verifyTaskRecord(record: SignedTaskRecord, key: CounterpartyKey): Promise<boolean> {
  if (record.body.counterparty_did !== key.did) return false;
  let payload: Uint8Array;
  try {
    payload = taskRecordPayload(record.body);
  } catch {
    return false;
  }
  try {
    const publicKey = await importJWK(key.public_jwk, "EdDSA");
    const { payload: signed } = await compactVerify(record.counterparty_signature, publicKey, { algorithms: ["EdDSA"] });
    return Buffer.from(signed).equals(Buffer.from(payload));
  } catch {
    return false;
  }
}

/**
 * The tasks behind a reputation, as the evidence supports it.
 *
 * A record counts when its signature verifies, its instant is not shared with another record between the same two
 * parties, and its id has not been counted already. Everything else is reported rather than dropped, because "twelve
 * of these fifteen did not verify" is the sentence an operator needs.
 */
export async function verifiedTaskCount(
  records: readonly SignedTaskRecord[],
  keys: readonly CounterpartyKey[],
): Promise<{ count: number; counted: string[]; rejected: { task_id: string; reason: string }[] }> {
  const byDid = new Map(keys.map((key) => [key.did, key]));
  const counted: string[] = [];
  const rejected: { task_id: string; reason: string }[] = [];
  const seenIds = new Set<string>();
  const seenInstants = new Set<string>();
  for (const record of records) {
    const id = record.body?.task_id ?? "(no id)";
    const key = byDid.get(record.body?.counterparty_did);
    if (key === undefined) {
      rejected.push({ task_id: id, reason: `no key for ${record.body?.counterparty_did}` });
      continue;
    }
    if (seenIds.has(id)) {
      rejected.push({ task_id: id, reason: "the same task counted twice" });
      continue;
    }
    const instant = `${record.body.agent_did}|${record.body.counterparty_did}|${record.body.completed_at}`;
    if (seenInstants.has(instant)) {
      rejected.push({ task_id: id, reason: "two tasks between the same parties share one instant" });
      continue;
    }
    if (!(await verifyTaskRecord(record, key))) {
      rejected.push({ task_id: id, reason: "the counterparty's signature does not verify" });
      continue;
    }
    seenIds.add(id);
    seenInstants.add(instant);
    counted.push(id);
  }
  return { count: counted.length, counted, rejected };
}
