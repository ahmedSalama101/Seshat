// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A threshold quorum: FROST over Ed25519 (RFC 9591), the group speaking as one.
 *
 * The counted path in `threshold.ts` proves *who* signed: k named shares, k verifications, and a
 * verdict that lists them. That is the right shape when attribution is the point, which in this
 * protocol it usually is: a layer's value comes from who issued it, and a verdict that names its
 * vouchers is the product.
 *
 * This module exists for the other case, where the group speaks as one and the names are not the
 * point: one 64-byte Ed25519 signature that any RFC 8032 verifier already checks, and no shares on
 * the wire. It costs the names, and it costs more than that:
 *
 *   - **The threshold is not in the signature.** The same group public key can be dealt at 3-of-5
 *     and at 2-of-3, and a signature aggregated from two shares verifies under the 3-of-5 key.
 *     Nothing in the bytes says how many shares stood behind them. A verifier can honestly say "the
 *     group key signed"; it cannot say "k of n did". The policy is a claim about the ceremony, and
 *     the ceremony is out of band (a trusted dealer, or a DKG whose transcript nobody here sees).
 *   - **No attribution, and no per-share refusal.** A wrong statement or a duplicate participant is
 *     refused while the signature is being assembled, by the parties assembling it. A verifier
 *     holding the finished signature has nothing left to refuse but the signature itself.
 *
 * So a FROST envelope is a compact, single-signature claim by a group key, and the counted path
 * stays the way to say who. `quorumScheme` on the verdict says which one a reader is holding, so
 * the difference cannot be mistaken for a difference in strength.
 *
 * The cryptography is `@noble/curves`, which implements RFC 9591 and was audited at 2.3.0 by Trail
 * of Bits (scope: everything, FROST included). Nothing here reimplements group arithmetic: this
 * module owns the statement binding, the participant bookkeeping and the refusals that belong to
 * this protocol rather than to FROST.
 */

import { ed25519_FROST as FROST } from "@noble/curves/ed25519.js";
import type { FrostPublic, FrostSecret, Identifier, NonceCommitments } from "@noble/curves/abstract/frost.js";
import { canonicalize } from "./canonical.js";
import type { PassportEnvelope } from "./types.js";

/** The scheme name that travels on a v2 quorum envelope. */
export const QUORUM_SCHEME_FROST = "frost-ed25519-rfc9591";

/** Which path produced a quorum verdict. Printed, never inferred by a reader. */
export type QuorumScheme = "counted" | "frost";

/** One participant's round-one commitments, as they travel to the coordinator. */
export interface QuorumCommitment {
  participant: string;
  hiding: string;
  binding: string;
}

/** A participant's private round-one state. Never leaves the participant except as a commitment. */
export interface QuorumNonces {
  participant: string;
  hiding: string;
  binding: string;
}

/** A dealt group: the public package, and one secret share per participant. */
export interface QuorumGroup {
  /** The group public key, 32 bytes. This is what a verifier holds and what C1 declares. */
  groupPublicKey: Uint8Array<ArrayBuffer>;
  k: number;
  n: number;
  /** The roster, in the order the dealer dealt it. Identifiers are FROST identifiers. */
  participants: string[];
  /** Per-participant secret shares. A dealer or a DKG hands these out and keeps none. */
  shares: Map<string, Uint8Array<ArrayBuffer>>;
  /** The shared public package the protocol needs. */
  public: FrostPublic;
}

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

/** Decode to a plain ArrayBuffer-backed array: the library's types do not accept a SharedArrayBuffer view. */
function unb64u(text: string): Uint8Array<ArrayBuffer> {
  const decoded = Buffer.from(text, "base64url");
  const bytes = new Uint8Array(new ArrayBuffer(decoded.length));
  bytes.set(decoded);
  return bytes;
}

/**
 * The bytes a quorum signs: the same statement the counted path signs, so the two are comparable
 * and a passport cannot be attested under one path with the other path's bytes.
 */
export function quorumStatement(passport: PassportEnvelope): string {
  const meta = passport.passport_meta;
  return Buffer.from(
    canonicalize({
      seshat_version: meta.seshat_version,
      passport_hash: meta.passport_hash,
      valid_until: meta.valid_until,
    }),
    "utf8",
  ).toString("base64url");
}

function checkPolicy(k: number, n: number, participants: string[]): void {
  if (!Number.isInteger(k) || !Number.isInteger(n)) throw new Error(`a quorum is k-of-n with whole numbers, got ${JSON.stringify({ k, n })}`);
  if (k < 2) throw new Error(`a threshold of ${k} is not a threshold: one share would be the whole group`);
  if (n < k) throw new Error(`a quorum cannot be ${k}-of-${n}: k must not exceed n`);
  if (participants.length !== n) throw new Error(`the policy says ${n} participants but ${participants.length} were named`);
  if (new Set(participants).size !== participants.length) throw new Error("the roster names the same participant twice");
  if (participants.some((p) => typeof p !== "string" || p.length === 0)) throw new Error("a participant identifier must be a non-empty string");
}

/**
 * Deal a group with a trusted dealer (RFC 9591 Appendix C).
 *
 * This is for tests, demos and a deployment that genuinely has one trusted machine at setup. A real
 * federation wants a DKG, which the same library provides; what this repository can show is the
 * signature side, and pretending a dealer is a federation would be the kind of claim this codebase
 * does not make.
 */
export function dealQuorumGroup(options: {
  k: number;
  n: number;
  participants: string[];
  /** A fixed group secret, for reproducing a key in a vector or a test. Omit to generate one. */
  secret?: Uint8Array;
}): QuorumGroup {
  checkPolicy(options.k, options.n, options.participants);
  const identifiers = options.participants.map((p) => FROST.Identifier.derive(p));
  const dealt = FROST.trustedDealer({ min: options.k, max: options.n }, identifiers, options.secret);
  const shares = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const participant of options.participants) {
    const secret = dealt.secretShares[FROST.Identifier.derive(participant)];
    if (secret === undefined) throw new Error(`${participant}: the dealer produced no share`);
    FROST.validateSecret(secret, dealt.public);
    shares.set(participant, secret.signingShare);
  }
  return {
    groupPublicKey: dealt.public.commitments[0],
    k: options.k,
    n: options.n,
    participants: options.participants,
    shares,
    public: dealt.public,
  };
}

/** A participant's round-one commitments. The nonces must never be used twice. */
export function commitQuorumShare(group: QuorumGroup, participant: string): { nonces: QuorumNonces; commitment: QuorumCommitment } {
  const secret = secretFor(group, participant);
  const session = FROST.commit(secret);
  return {
    nonces: {
      participant,
      hiding: b64u(session.nonces.hiding),
      binding: b64u(session.nonces.binding),
    },
    commitment: {
      participant,
      hiding: b64u(session.commitments.hiding),
      binding: b64u(session.commitments.binding),
    },
  };
}

function secretFor(group: QuorumGroup, participant: string): FrostSecret {
  const share = group.shares.get(participant);
  if (share === undefined) throw new Error(`${participant}: not a participant in this group`);
  return { identifier: FROST.Identifier.derive(participant), signingShare: share };
}

function commitmentsFor(list: QuorumCommitment[]): NonceCommitments[] {
  return list.map((c) => ({
    identifier: FROST.Identifier.derive(c.participant) as Identifier,
    hiding: unb64u(c.hiding),
    binding: unb64u(c.binding),
  }));
}

/** One participant's signature share over a statement, given everyone's round-one commitments. */
/**
 * The nonce pairs this process has already signed with.
 *
 * A FROST signature is safe only while each nonce pair signs once. Sign the same pair over two
 * different statements and the two shares together give away the signing share - the arithmetic is
 * elementary and the attacker needs nothing but the two signatures. Verification cannot see it:
 * each signature is valid on its own, and the damage is to the signer, not to the reader. So the
 * refusal has to be where the nonces are used, which is here.
 *
 * Keyed by the nonce object itself, because that is what identifies the pair: two sessions that
 * happen to draw the same bytes are two objects, and two uses of one object are the reuse. This is
 * a guard inside one process, and the protocol does not pretend otherwise: a signer that keeps its
 * nonces across restarts has to keep its own record, and SPEC 20.5 says so.
 */
const spentNonces = new WeakSet<QuorumNonces>();

export function signQuorumShare(options: {
  group: QuorumGroup;
  participant: string;
  nonces: QuorumNonces;
  commitments: QuorumCommitment[];
  statement: string;
}): string {
  if (spentNonces.has(options.nonces)) {
    throw new Error(
      `${options.participant}: these nonces have already signed once; a nonce pair that signs twice leaks the signing share, so a second signature from it is refused`,
    );
  }
  const secret = secretFor(options.group, options.participant);
  const share = FROST.signShare(
    secret,
    options.group.public,
    { hiding: unb64u(options.nonces.hiding), binding: unb64u(options.nonces.binding) },
    commitmentsFor(options.commitments),
    statementBytes(options.statement),
  );
  spentNonces.add(options.nonces);
  return b64u(share);
}

/**
 * Aggregate the shares into one Ed25519 signature.
 *
 * The library refuses a duplicate participant, a roster below k, and any share that does not verify
 * against the public package, so the refusals this protocol needs at assembly time are the library's
 * own rather than a wrapper's re-check.
 */
export function aggregateQuorumSignature(options: {
  group: QuorumGroup;
  commitments: QuorumCommitment[];
  shares: Record<string, string>;
  statement: string;
}): string {
  const shares: Record<string, Uint8Array> = {};
  for (const [participant, share] of Object.entries(options.shares)) {
    shares[FROST.Identifier.derive(participant)] = unb64u(share);
  }
  const signature = FROST.aggregate(
    options.group.public,
    commitmentsFor(options.commitments),
    statementBytes(options.statement),
    shares,
  );
  return b64u(signature);
}

/**
 * Verify a finished signature. This is the whole of what a verifier of a FROST envelope can do, and
 * it is deliberately the same call any Ed25519 verifier makes.
 */
export function verifyQuorumSignature(options: {
  statement: string;
  signature: string;
  groupPublicKey: Uint8Array<ArrayBufferLike>;
}): boolean {
  if (options.groupPublicKey.length !== 32) return false;
  const publicKey = new Uint8Array(new ArrayBuffer(options.groupPublicKey.length));
  publicKey.set(options.groupPublicKey);
  try {
    return FROST.verify(unb64u(options.signature), statementBytes(options.statement), publicKey);
  } catch {
    return false;
  }
}

/** The bytes of the statement string, which is what the counted path signs too. */
function statementBytes(statement: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(statement);
}
