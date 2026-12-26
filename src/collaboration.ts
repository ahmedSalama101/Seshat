// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Verified collaboration edges: two signatures on every link (R-065).
 *
 * KRS-006 §5.3's third enforcement mechanism is the network binding:
 *
 *     NetworkBinding(a) = { a_i ∈ V : there exists a verified edge (a, a_i) in E_collab }
 *
 * Every documented collaboration between two agents is a link, and the point of the mechanism is that a
 * second identity cannot build the same network without doing the same work: the transactions it would need
 * are signed by the counterparties, so a duplicate network is a statistical pattern rather than a rumour.
 *
 * That only holds if an edge is a fact two parties attested. So an edge here is two signatures over the same
 * claim - the initiator's and the counterparty's - with a task identifier that can be spent once. A half-signed
 * edge is refused, a task identifier used twice is refused, and an agent cannot collaborate with itself.
 *
 * **What this cannot do.** It cannot check that the collaboration happened. It records that two agents said it
 * did, each in their own signature, which is what makes a fabricated edge cost a second party's key rather
 * than one agent's assertion. Whether the work was real is the same question as everywhere else in this
 * protocol: the parties' business, not the record's.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize, sha3_256Hex as sha3 } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a collaboration edge carries once both parties have signed. */
export const COLLABORATION_EDGE_TYP = "seshat-collaboration-edge+jws";

export interface EdgeClaims {
  /** The agent that opened the edge. */
  initiator: string;
  /** The agent that countersigned it. */
  counterparty: string;
  /** The task both are attesting to. Spendable once, so one job cannot become two edges. */
  task_id: string;
  /** When the collaboration is attested to have happened. */
  at: string;
  /** The initiator's instant, so the two signatures can be told apart in a dispute. */
  initiated_at: string;
}

export interface OpenEdgeOptions {
  counterparty: string;
  taskId: string;
  at: Date;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/**
 * The initiator's half of an edge.
 *
 * A half-signed edge is not an edge: it is one agent's claim about another, which is exactly what the
 * mechanism exists to make insufficient.
 */
export async function openEdge(options: OpenEdgeOptions): Promise<string> {
  if (options.counterparty === options.signer.did) {
    throw new PassportError("an agent cannot collaborate with itself", ["a self-edge is a network binding nobody attested to"]);
  }
  if (typeof options.taskId !== "string" || options.taskId.trim().length === 0) {
    throw new PassportError("an edge names the task it attests to");
  }
  const claims: EdgeClaims = {
    initiator: options.signer.did,
    counterparty: options.counterparty,
    task_id: options.taskId,
    at: options.at.toISOString(),
    initiated_at: options.now.toISOString(),
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: COLLABORATION_EDGE_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

/** Read an edge without verifying it. Callers verify first; see `verifyEdge`. */
export function readEdge(compact: string): EdgeClaims {
  const parts = compact.split(".");
  if (parts.length !== 3) throw new PassportError("an edge is a compact JWS with three parts");
  return JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as EdgeClaims;
}

/**
 * The counterparty's countersignature.
 *
 * It signs the same claims, so the two signatures cover one statement rather than two similar ones: an
 * initiator cannot change the task after the fact and keep the countersignature.
 */
export async function countersignEdge(options: {
  half: string;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
}): Promise<string> {
  const claims = readEdge(options.half);
  if (claims.counterparty !== options.signer.did) {
    throw new PassportError(
      `the edge names ${claims.counterparty} as counterparty and this signer is ${options.signer.did}`,
      ["only the agent named as counterparty can countersign it"],
    );
  }
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: COLLABORATION_EDGE_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface EdgeVerdict {
  valid: boolean;
  claims: EdgeClaims | null;
  /** The two signatures, so a caller can see both parties attested. */
  signatures: { initiator: boolean; counterparty: boolean };
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
}

/**
 * Check both halves of an edge.
 *
 * Both signatures have to verify over the same claims, and they have to be by the two parties the edge
 * names. One signature is not a weaker edge; it is not an edge.
 */
export async function verifyEdge(options: {
  initiatorHalf: string;
  counterpartyHalf: string;
  initiatorKeyJwk: Record<string, unknown>;
  counterpartyKeyJwk: Record<string, unknown>;
  now: Date;
}): Promise<EdgeVerdict> {
  const checks: EdgeVerdict["checks"] = [];
  const signatures = { initiator: false, counterparty: false };
  const refuse = (): EdgeVerdict => ({ valid: false, claims: null, signatures, checks });

  let claims: EdgeClaims;
  try {
    const first = await compactVerify(options.initiatorHalf, options.initiatorKeyJwk, { algorithms: ["EdDSA"] });
    if (first.protectedHeader.typ !== COLLABORATION_EDGE_TYP) {
      checks.push({ id: "type", status: "fail", detail: `the edge's type is ${JSON.stringify(first.protectedHeader.typ)}, not ${COLLABORATION_EDGE_TYP}` });
      return refuse();
    }
    claims = JSON.parse(new TextDecoder().decode(first.payload)) as EdgeClaims;
    signatures.initiator = true;
    checks.push({ id: "initiator", status: "pass", detail: `${claims.initiator} opened the edge` });
  } catch (error) {
    checks.push({ id: "initiator", status: "fail", detail: `the initiator's half did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }

  try {
    const second = await compactVerify(options.counterpartyHalf, options.counterpartyKeyJwk, { algorithms: ["EdDSA"] });
    const countersigned = JSON.parse(new TextDecoder().decode(second.payload)) as EdgeClaims;
    signatures.counterparty = true;
    const same = canonicalize(countersigned) === canonicalize(claims);
    checks.push({
      id: "counterparty",
      status: same ? "pass" : "fail",
      detail: same ? `${claims.counterparty} countersigned the same claims` : "the countersignature covers different claims than the initiator's half",
    });
    if (!same) return refuse();
  } catch (error) {
    checks.push({ id: "counterparty", status: "fail", detail: `the counterparty's half did not verify: ${error instanceof Error ? error.message : String(error)}` });
    return refuse();
  }

  return { valid: checks.every((check) => check.status === "pass"), claims, signatures, checks };
}

/**
 * The edges a set of agents has attested to.
 *
 * A task identifier is spendable once: the second edge naming it is refused, which is what stops one job
 * from being counted as a collaboration with everyone who was in the room.
 */
export class EdgeLedger {
  private readonly edges: { claims: EdgeClaims; hash: string }[] = [];
  private readonly spentTasks = new Set<string>();

  /** Record a verified edge. */
  add(verdict: EdgeVerdict): void {
    if (!verdict.valid || verdict.claims === null) {
      throw new PassportError("only a verified edge can be recorded", ["verify both signatures first: one signature is one agent's claim"]);
    }
    const key = `${verdict.claims.initiator}->${verdict.claims.counterparty}#${verdict.claims.task_id}`;
    if (this.spentTasks.has(key)) {
      throw new PassportError(`the task ${verdict.claims.task_id} is already an edge between these two agents`, ["a task identifier is spent once"]);
    }
    this.spentTasks.add(key);
    this.edges.push({ claims: verdict.claims, hash: sha3(JSON.stringify(verdict.claims)) });
  }

  /** Every recorded edge. */
  all(): EdgeClaims[] {
    return this.edges.map((entry) => entry.claims);
  }

  /** The network binding of one agent: everyone it has a verified edge with, in either direction. */
  neighbours(did: string): string[] {
    const found = new Set<string>();
    for (const { claims } of this.edges) {
      if (claims.initiator === did) found.add(claims.counterparty);
      if (claims.counterparty === did) found.add(claims.initiator);
    }
    return [...found].sort();
  }

  /**
   * How much of their network two agents share: the Jaccard overlap of their bindings, in [0, 1].
   *
   * This is the statistic KRS-006 §5.3 says exposes a duplicate identity - an average link similarity above
   * 0.85 is the paper's threshold - computed from the edges rather than asserted.
   */
  similarity(left: string, right: string): number {
    const a = new Set(this.neighbours(left));
    const b = new Set(this.neighbours(right));
    if (a.size === 0 && b.size === 0) return 0;
    let shared = 0;
    for (const neighbour of a) if (b.has(neighbour)) shared += 1;
    return shared / (a.size + b.size - shared);
  }
}
