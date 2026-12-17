// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { duplicateMemberName } from "./canonical.js";
import { isDidPangea } from "./didpangea.js";
import { PassportError } from "./issue.js";
import { withRegistryDirectoryLock } from "./registry-lock.js";

export interface TrustListObservation {
  serial: number;
  /** SHA3-256 of canonical signed payload. Null means a legacy file remembered only the serial. */
  digest: string | null;
}

export function trustListObservationProblem(candidate: TrustListObservation, held?: TrustListObservation): string | null {
  if (!held) return null;
  if (candidate.serial < held.serial) return `trust list serial ${candidate.serial} is older than held serial ${held.serial}`;
  if (candidate.serial === held.serial && candidate.digest !== null && held.digest !== null && candidate.digest !== held.digest) {
    return `trust lists at the same serial ${candidate.serial} have different signed content`;
  }
  return null;
}

const legacyDigests = new WeakMap<Map<string, number>, Map<string, TrustListObservation>>();

/** Keep the numeric API working without discarding digest memory for users sharing that map. */
export function observationsForLegacySerials(serials: Map<string, number>): Map<string, TrustListObservation> {
  let observations = legacyDigests.get(serials);
  if (!observations) {
    observations = new Map();
    legacyDigests.set(serials, observations);
  }
  return observations;
}

export function readTrustListMemory(path: string): Map<string, TrustListObservation> {
  let text: string;
  try { text = readFileSync(path, "utf8"); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return new Map();
    throw error;
  }
  const raw: unknown = JSON.parse(text);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw) || duplicateMemberName(text) !== null) {
    throw new PassportError("trust list memory is not an unambiguous JSON object");
  }
  const seen = new Map<string, TrustListObservation>();
  for (const [did, value] of Object.entries(raw as Record<string, unknown>)) {
    const data = typeof value === "number" ? { serial: value, digest: null } : value as Partial<TrustListObservation> | null;
    if (!isDidPangea(did) || !data || typeof data.serial !== "number" || !Number.isSafeInteger(data.serial) || data.serial < 1 ||
      (data.digest !== null && (typeof data.digest !== "string" || !/^[0-9a-f]{64}$/.test(data.digest)))) {
      throw new PassportError("trust list memory contains an unreadable observation");
    }
    seen.set(did, { serial: data.serial, digest: data.digest });
  }
  return seen;
}

/** Compare with the latest disk state before publishing, including across local CLI processes. */
export function saveTrustListMemory(path: string, checked: Map<string, TrustListObservation>, initial: Map<string, TrustListObservation>): void {
  const file = resolve(path);
  const dir = dirname(file);
  mkdirSync(dir, { recursive: true });
  withRegistryDirectoryLock(dir, () => {
    const current = readTrustListMemory(file);
    for (const [did, next] of checked) {
      if (initial.get(did) === next) continue;
      const previous = current.get(did);
      const problem = trustListObservationProblem(next, previous);
      if (problem !== null) throw new PassportError(`${did}: ${problem}`);
      if (!previous || next.serial > previous.serial || previous.digest === null) current.set(did, next);
    }
    const temp = `${file}.${randomUUID()}.tmp`;
    try {
      writeFileSync(temp, `${JSON.stringify(Object.fromEntries([...current.entries()].sort()), null, 2)}\n`, { mode: 0o600, flag: "wx" });
      renameSync(temp, file);
    } finally {
      rmSync(temp, { force: true });
    }
  });
}
