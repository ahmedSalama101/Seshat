// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A chain of passport versions, and the Merkle root over it (KRS-006 R-035).
 *
 * A passport that supersedes another carries `previous_version_hash`, and the update proof that
 * authorises the supersession is checked by `seshat verify` for that one passport (SPEC §8, check 9).
 * What nothing checked is the history: that a set of versions is one DID's, in order, with no gap
 * and nothing re-signed behind it.
 *
 * This does that, and answers with the one value a party can commit to or publish: the Merkle root
 * over the ordered passport hashes. Any single version can then be proved to be in that history by
 * the audit path for its leaf, without handing over the rest.
 *
 * What it deliberately does not do is re-check the signatures on each version. That is the job of
 * `verifyPassport` for each one, and doing it twice would mean a chain verdict that can disagree
 * with the passport verdicts it is built from. A chain verdict says: these files are an ordered,
 * gap-free history of one subject, and this is the root over them.
 */

import { hashOf } from "./canonical.js";
import { credentialsHash, decodeLayerCredential } from "./issue.js";
import { isDidSeshat } from "./didseshat.js";
import { passportHashFrom } from "./issue.js";
import { validateEnvelopeShell } from "./schema.js";
import { materializeSdLayer } from "./sdjwt-layer.js";
import { isDateSeconds } from "./time.js";
import { transitionProblems } from "./lifecycle.js";
import type { LayerKey, PassportEnvelope } from "./types.js";

export interface ChainVersion {
  /** The hash this verifier computed from the version's own credentials. */
  passportHash: string;
  /** What the version's metadata claims, for comparison. */
  declaredHash: string | null;
  previousHash: string | null;
  subject: string | null;
  issuedAt: string | null;
  /** SHA3-256 over the credential JWTs as supplied; changes when the envelope or status entry does. */
  credentialsHash: string;
  /**
   * The recovery key's multibase in this version's C1, or null when it declares none.
   *
   * A recovery key is declared at issuance, because only the subject can add one and a subject that
   * could add one to a live DID could hand itself a second route back after losing its assertion
   * key. The chain is where that is checkable: a version that has one and a version before it that
   * does not is a recovery key appended after issuance.
   */
  recoveryKey: string | null;
}

export interface ChainVerdict {
  valid: boolean;
  /** The versions in chain order, root first. */
  versions: ChainVersion[];
  subject: string | null;
  /** The Merkle root over the ordered passport hashes, or null when there is no chain to root. */
  root: string | null;
  /**
   * Hashes that more than one supplied file produced, each listed once.
   *
   * Two files with the same `passport_hash` are the same version: a renewal that rotates no key and
   * changes no layer payload is the version before it as far as the passport is concerned. The chain
   * collapses them and says so, rather than inventing a way to tell two identical versions apart.
   */
  duplicates: string[];
  /**
   * Hashes whose supplied files shared a `passport_hash` but not a `credentials_hash`, each listed
   * once: the same claims reissued under a new credential set, which is a revision rather than a
   * duplicate file. Reported separately because collapsing a revision into "counted once" would
   * hide the one thing that changed.
   */
  revisions: string[];
  problems: string[];
}

/** SHA3-256 over the concatenation of two 32-byte hashes, as hex. */
function hashPair(left: string, right: string): string {
  return hashOf({ left, right, domain: "seshat:version-chain:v1" });
}

/**
 * The Merkle root over an ordered list of hex hashes.
 *
 * A lone leaf is promoted unchanged at each level, which is the usual rule and keeps a chain of one
 * version honest: its root is its own hash rather than a hash of itself.
 */
/**
 * The root a version's registration produces, as the paper writes it (R-035, SPEC §18.1).
 *
 * KRS-006 §8.2: `NewRoot = H(OldRoot ‖ H(I_new) ‖ t_update ‖ Nonce)`. This is that, with a domain tag so the
 * value cannot be confused with another hash of the same bytes: the old root (empty for the first version), the
 * hash of the new passport information, the update instant and a nonce the caller supplies and records.
 *
 * The paper's construction is a running chain, so each version's root is a function of the one before it and a
 * rewritten middle version changes every root after it. `chainMerkleRoot` and `chainAuditPath` are the inclusion
 * half: the root over the ordered hashes and the path that proves one version sits in it.
 */
export function versionRoot(options: { previousRoot: string | null; versionHash: string; at: string; nonce: string }): string {
  if (!/^[0-9a-f]{64}$/.test(options.versionHash)) {
    throw new Error(`a version hash is 32 bytes in hex, got ${JSON.stringify(options.versionHash)}`);
  }
  if (options.previousRoot !== null && !/^[0-9a-f]{64}$/.test(options.previousRoot)) {
    throw new Error(`a previous root is 32 bytes in hex or null, got ${JSON.stringify(options.previousRoot)}`);
  }
  if (typeof options.nonce !== "string" || options.nonce.length < 16) {
    throw new Error("a nonce is at least 16 characters: a short one is guessable, and this one is the only thing that stops two identical updates sharing a root");
  }
  const at = Date.parse(options.at);
  if (Number.isNaN(at)) throw new Error(`the update instant ${JSON.stringify(options.at)} is not a date`);
  return hashOf({ domain: "seshat:version-root:v1", old: options.previousRoot ?? "", new: options.versionHash, t: at, nonce: options.nonce });
}

/** One version's place in the running root: what went in and what came out. */
export interface VersionRootStep {
  versionHash: string;
  at: string;
  nonce: string;
  previousRoot: string | null;
  root: string;
}

/** The root after every version, and the steps that produced it. The genesis root is the chain's starting value. */
export function buildVersionRoots(
  versions: { hash: string; at: string; nonce: string }[],
  genesis: string | null = null,
): { root: string | null; steps: VersionRootStep[] } {
  const steps: VersionRootStep[] = [];
  let previous: string | null = genesis;
  for (const version of versions) {
    const root = versionRoot({ previousRoot: previous, versionHash: version.hash, at: version.at, nonce: version.nonce });
    steps.push({ versionHash: version.hash, at: version.at, nonce: version.nonce, previousRoot: previous, root });
    previous = root;
  }
  return { root: previous, steps };
}

/**
 * Check a set of steps: each root recomputed from the step before it, starting at the genesis the verifier names.
 *
 * A rewritten version changes its own root and every root after it, so the first step that disagrees is the
 * version that was rewritten - and the verdict says which index rather than that the chain is broken somewhere.
 */
export function verifyVersionRoots(steps: VersionRootStep[], genesis: string | null = null): { valid: boolean; broken_at: number | null; detail: string } {
  let previous: string | null = genesis;
  for (let index = 0; index < steps.length; index += 1) {
    const step = steps[index] as VersionRootStep;
    if (step.previousRoot !== previous) {
      return {
        valid: false,
        broken_at: index,
        detail: `version ${index} starts from ${JSON.stringify(step.previousRoot)}, and the version before it ended at ${JSON.stringify(previous)}`,
      };
    }
    const expected = versionRoot({ previousRoot: step.previousRoot, versionHash: step.versionHash, at: step.at, nonce: step.nonce });
    if (expected !== step.root) {
      return {
        valid: false,
        broken_at: index,
        detail: `version ${index} carries root ${step.root}, and its own inputs produce ${expected}: the version was rewritten`,
      };
    }
    previous = step.root;
  }
  return { valid: true, broken_at: null, detail: `${steps.length} version(s) chain from ${JSON.stringify(genesis)}` };
}

export function chainMerkleRoot(hashes: string[]): string | null {
  if (hashes.length === 0) return null;
  let level = [...hashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index] as string;
      const right = level[index + 1];
      next.push(right === undefined ? left : hashPair(left, right));
    }
    level = next;
  }
  return level[0] as string;
}

/** The hash a version's own bytes produce, independent of what its metadata claims. */
export function versionHash(passport: PassportEnvelope): { hash: string; subject: string | null; issuedAt: string | null } {
  const shape = validateEnvelopeShell(passport);
  if (!shape.ok) throw new Error(shape.issues.map((issue) => `${issue.path}: ${issue.message}`).join("; "));
  const hashes: Partial<Record<LayerKey, string>> = {};
  let subject: string | null = null;
  let issuedAt: string | null = null;
  for (const [key, credential] of Object.entries(passport.credentials)) {
    try {
      const layer = materializeSdLayer(credential);
      if (layer.problems.length > 0) throw new Error(layer.problems.join("; "));
      if (layer.hidden.length > 0 || (!layer.selective && layer.payload.seshat?.sd_version !== undefined)) {
        throw new Error("the version does not carry all selective disclosures");
      }
      if (layer.payload.seshat?.layer !== key || layer.payload.layer === null || typeof layer.payload.layer !== "object" ||
          Array.isArray(layer.payload.layer)) throw new Error("the credential does not contain this layer's claims");
      const computed = hashOf(layer.payload.layer);
      if (computed !== layer.payload.seshat.layer_hash) throw new Error("the layer hash does not match the materialized claims");
      hashes[key as LayerKey] = computed;
      if (key === "C1_core_identity") {
        if (!isDidSeshat(layer.payload.sub) || !isDateSeconds(layer.payload.iat)) {
          throw new Error("C1 does not name a subject and valid issuance time");
        }
        subject = layer.payload.sub;
        issuedAt = new Date(layer.payload.iat * 1000).toISOString();
      }
    } catch (error) {
      throw new Error(`${key}: ${error instanceof Error ? error.message : "cannot read layer"}`);
    }
  }
  const hash = passportHashFrom(hashes);
  return { hash, subject, issuedAt };
}

/**
 * Order a set of versions into one history, and root it.
 *
 * The order is read from the versions themselves: the root is the one that supersedes nothing, and
 * each next version is the one whose `previous_version_hash` is the hash just placed. A set that
 * does not form a single walk from one root is refused with the reason, rather than being sorted
 * into a plausible-looking order.
 */
export function verifyPassportChain(passports: PassportEnvelope[]): ChainVerdict {
  const problems: string[] = [];
  if (passports.length === 0) {
    return { valid: false, versions: [], subject: null, root: null, duplicates: [], revisions: [], problems: ["no passport versions were supplied"] };
  }

  const versions: ChainVersion[] = passports.flatMap((passport, index) => {
    let computed: { hash: string; subject: string | null; issuedAt: string | null };
    try {
      computed = versionHash(passport);
    } catch (error) {
      problems.push(`version ${index} cannot be read: ${error instanceof Error ? error.message : "?"}`);
      return [];
    }
    const declared = passport.passport_meta?.passport_hash;
    const declaredHash = typeof declared === "string" ? declared : null;
    if (declaredHash !== null && declaredHash !== computed.hash) {
      problems.push(
        `version ${index} claims passport_hash ${declaredHash.slice(0, 16)}… and its credentials produce ${computed.hash.slice(0, 16)}…`,
      );
    }
    const previous = passport.passport_meta?.previous_version_hash;
    return {
      passportHash: computed.hash,
      recoveryKey: recoveryKeyOf(passport),
      credentialsHash: credentialsHash(passport),
      declaredHash,
      previousHash: typeof previous === "string" ? previous : null,
      subject: computed.subject,
      issuedAt: computed.issuedAt,
    };
  });

  if (versions.length !== passports.length) {
    return { valid: false, versions: [], subject: null, root: null, duplicates: [], revisions: [], problems };
  }

  // Two files that hash the same are one version, so the walk below runs over the distinct ones and
  // the verdict says how many files it collapsed.
  const distinct: ChainVersion[] = [];
  const duplicates: string[] = [];
  const revisions: string[] = [];
  const seenHashes = new Map<string, string>();
  for (const version of versions) {
    const heldCredentials = seenHashes.get(version.passportHash);
    if (heldCredentials !== undefined) {
      if (!duplicates.includes(version.passportHash)) duplicates.push(version.passportHash);
      // One payload hash, two credential sets: the claims are the same version and the bytes are
      // not. That is a revision, and saying only "counted once" would hide it.
      if (heldCredentials !== version.credentialsHash && !revisions.includes(version.passportHash)) {
        revisions.push(version.passportHash);
      }
      continue;
    }
    seenHashes.set(version.passportHash, version.credentialsHash);
    distinct.push(version);
  }

  const roots = distinct.filter((version) => version.previousHash === null);
  if (roots.length === 0) {
    problems.push("no version in the set supersedes nothing, so there is no start of a chain");
  } else if (roots.length > 1) {
    problems.push(`${roots.length} versions each supersede nothing: a chain has one start`);
  }

  const ordered: ChainVersion[] = [];
  if (roots.length === 1) {
    let current: ChainVersion | undefined = roots[0];
    const seen = new Set<string>();
    while (current !== undefined) {
      if (seen.has(current.passportHash)) {
        problems.push("the chain loops back on itself");
        break;
      }
      seen.add(current.passportHash);
      ordered.push(current);
      const next: ChainVersion | undefined = distinct.find((version) => version.previousHash === current?.passportHash);
      current = next;
    }
    if (ordered.length !== distinct.length) {
      const orphans = distinct.filter((version) => !seen.has(version.passportHash));
      problems.push(
        `${orphans.length} version(s) do not link into this chain: ${orphans
          .map((version) => version.passportHash.slice(0, 16) + "…")
          .join(", ")}`,
      );
    }
  }

  // Every step in the history is a move in the lifecycle, so a chain that contains a move the machine
  // does not define is not this DID's history however well the hashes link (R-028). The write path asks
  // the same question before it makes a renewal (`issue.ts`); this is the verifier asking it about a
  // history it was handed, which is the half that was missing: a passport can be written by something
  // other than this build, and a verifier that only reads the state cannot refuse a move.
  const byHash = new Map<string, PassportEnvelope>();
  for (const passport of passports) {
    try {
      byHash.set(versionHash(passport).hash, passport);
    } catch {
      // A version that cannot be read is already a problem above; it cannot be asked about here.
    }
  }
  for (let index = 1; index < ordered.length; index += 1) {
    const before = byHash.get((ordered[index - 1] as ChainVersion).passportHash);
    const after = byHash.get((ordered[index] as ChainVersion).passportHash);
    if (!before || !after) continue;
    for (const problem of transitionProblems(before, after)) {
      problems.push(`version ${index + 1} is not a move the lifecycle defines: ${problem}`);
    }
  }

  // A recovery key that appears in a later version was not declared at issuance.
  for (let index = 1; index < ordered.length; index += 1) {
    const before = ordered[index - 1] as ChainVersion;
    const after = ordered[index] as ChainVersion;
    if (after.recoveryKey !== null && before.recoveryKey === null) {
      problems.push(
        `version ${index + 1} declares a recovery key (${after.recoveryKey}) and the version before it declares none: a recovery key is declared at issuance, never added to a live DID`,
      );
    }
  }

  const subjects = new Set(distinct.map((version) => version.subject).filter((subject): subject is string => subject !== null));
  if (subjects.size > 1) {
    problems.push(`the versions name ${subjects.size} different subjects, and a chain is one DID's history`);
  }
  const subject = subjects.size === 1 ? [...subjects][0] as string : null;

  const root = ordered.length > 0 ? chainMerkleRoot(ordered.map((version) => version.passportHash)) : null;
  return { valid: problems.length === 0, versions: ordered, subject, root, duplicates, revisions, problems };
}

/** One step of an audit path: the sibling to fold in, and the side it sits on. */
export interface ChainStep {
  hash: string;
  /** Where the sibling sits relative to the node being proved: "left" means it is folded in first. */
  side: "left" | "right";
}

/**
 * The audit path for one version's leaf, so a holder of the root can be shown that this version is
 * in the history without being handed the rest of it.
 *
 * Each step carries its side explicitly rather than being read off the leaf's index: a level with an
 * odd number of nodes promotes its last node unchanged, which leaves the index parity out of step
 * with the tree's shape, and a path that trusted the parity would fold a sibling in on the wrong side
 * and recompute a root that never existed.
 */
export function chainAuditPath(verdict: ChainVerdict, passportHash: string): ChainStep[] | null {
  let index = verdict.versions.findIndex((version) => version.passportHash === passportHash);
  if (index < 0) return null;
  const path: ChainStep[] = [];
  let level = verdict.versions.map((version) => version.passportHash);
  while (level.length > 1) {
    const sibling = index % 2 === 0 ? index + 1 : index - 1;
    if (sibling < level.length) {
      path.push({ hash: level[sibling] as string, side: index % 2 === 0 ? "right" : "left" });
    }
    const next: string[] = [];
    for (let cursor = 0; cursor < level.length; cursor += 2) {
      const left = level[cursor] as string;
      const right = level[cursor + 1];
      next.push(right === undefined ? left : hashPair(left, right));
    }
    level = next;
    index = Math.floor(index / 2);
  }
  return path;
}

/** Recompute a root from one leaf and its path, which is what a holder of the root does. */
export function rootFromAuditPath(passportHash: string, path: ChainStep[]): string {
  let current = passportHash;
  for (const step of path) {
    current = step.side === "left" ? hashPair(step.hash, current) : hashPair(current, step.hash);
  }
  return current;
}

/**
 * The recovery key a version's C1 declares, or null.
 *
 * An unreadable C1 is null here rather than a problem: the version hash above already refuses it,
 * and a chain verdict must not report the same defect twice with different words.
 */
function recoveryKeyOf(passport: PassportEnvelope): string | null {
  try {
    const credential = passport.credentials?.C1_core_identity;
    if (typeof credential !== "string") return null;
    const c1 = decodeLayerCredential(credential).layer as { cryptographic_keys?: { recovery_key?: { public_key_multibase?: unknown } } };
    const key = c1?.cryptographic_keys?.recovery_key?.public_key_multibase;
    return typeof key === "string" ? key : null;
  } catch {
    return null;
  }
}
