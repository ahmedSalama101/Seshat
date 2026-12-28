// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string, vendored and pinned.
 *
 * A prover needs 4,194,304 bytes of BN254 G1 points; a verifier needs none of it, because the
 * verification key in `artifacts/` already carries the points it checks against. That asymmetry is the
 * whole reason this module is imported by the prover and by nothing on the verify path.
 *
 * The bytes are in `crs/`, committed to the repository, with their SHA-256 in `crs/SHA256SUMS`. Nothing
 * here fetches anything: a prover either finds the pinned bytes and proves, or refuses and says which
 * file is missing or which hash did not match. Aztec's two hosts appear only in `scripts/fetch-crs.mjs`,
 * which a maintainer runs to refresh the vendored copy.
 */

import { createHash } from "node:crypto";
import { accessSync, constants, copyFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The number of points both sides ask the library for.
 *
 * The library defaults to 2^19 points, which is 16 MB of compressed BN254 G1 plus 4 MB of Grumpkin, and
 * would be a second download on a runtime without its native binary - bytes this package does not fetch.
 * What holds that is the pin, not a check of where the bytes came from: `checkCrs` hashes the three files in
 * the directory it is given against the `SHA256SUMS` in that same directory. It catches a file that is
 * missing, truncated or edited; it does not catch a directory whose bytes and pins were replaced together,
 * because the pin travels with the bytes. The copy committed here is the anchor a reader can diff.
 *
 * 2^17 is the size of the vendored string, and it is enough for every circuit here. The two log claims
 * quoted in `zk/README.md` are 5,241 and 5,535 gates, which is the easy half of that; the largest circuit
 * in the package is the uniqueness proof, and the evidence that it fits is not arithmetic but a proof:
 * `zk/test/pup-registration.test.ts` proves and verifies it at this size against the pinned bytes.
 *
 * The cost of the choice is stated where it bites: a circuit that outgrows 2^17 constraints cannot be
 * proved without fetching a larger string, so it fails at proving time rather than silently.
 */
export const SRS_SIZE = 131072;

/** The files both sides need, and the only three this package reads. */
export const CRS_FILES = ["bn254_g1_compressed.dat", "bn254_g2.dat", "grumpkin_g1_v2.flat.dat"] as const;

/** The directory holding the vendored reference string, relative to the built package. */
export function defaultCrsDir(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "..", "..", "crs");
}

/** The pinned hashes, read from `crs/SHA256SUMS`. */
export function pinnedHashes(crsDir: string = defaultCrsDir()): Record<string, string> {
  const path = join(crsDir, "SHA256SUMS");
  if (!existsSync(path)) {
    throw new Error(`no SHA256SUMS in ${crsDir}: a reference string without a pinned hash is not one this package will prove with`);
  }
  const pinned: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const match = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
    if (match) pinned[match[2]] = match[1];
  }
  return pinned;
}

/** What a prover checks before it proves: both files present, both hashes matching the pin. */
export interface CrsCheck {
  ok: boolean;
  dir: string;
  bytes: number;
  problems: string[];
}

export function checkCrs(crsDir: string = defaultCrsDir()): CrsCheck {
  const problems: string[] = [];
  let bytes = 0;
  let pinned: Record<string, string> = {};
  try {
    pinned = pinnedHashes(crsDir);
  } catch (error) {
    return { ok: false, dir: crsDir, bytes: 0, problems: [(error as Error).message] };
  }
  for (const name of CRS_FILES) {
    const path = join(crsDir, name);
    if (!existsSync(path)) {
      problems.push(`${name} is missing from ${crsDir}`);
      continue;
    }
    const data = readFileSync(path);
    bytes += data.byteLength;
    const digest = createHash("sha256").update(data).digest("hex");
    const expected = pinned[name];
    if (!expected) problems.push(`${name} has no pinned hash in SHA256SUMS`);
    else if (digest !== expected) problems.push(`${name} hashes to ${digest}, not the pinned ${expected}`);
  }
  return { ok: problems.length === 0, dir: crsDir, bytes, problems };
}


/**
 * A writable copy of the vendored bytes, seeded from `crs/` and checked against the pins.
 *
 * bb.js decompresses the compressed G1 points once and caches the result beside them, so the directory
 * it reads has to be writable. A package installed read-only (a global install, a container image)
 * therefore cannot hand its own `crs/` straight to the library: this copies the pinned bytes into a
 * cache directory first, and the copy is checked again on the way in.
 *
 * Nothing here fetches anything. `SESHAT_ZK_CRS` names the cache directory; the default is
 * `~/.cache/seshat-zk/crs`.
 */
export function ensureCrsDir(cacheDir?: string): string {
  const vendored = defaultCrsDir();
  const source = checkCrs(vendored);
  if (!source.ok) throw new Error(`the vendored reference string is not usable: ${source.problems.join("; ")}`);
  const target = cacheDir ?? process.env.SESHAT_ZK_CRS ?? join(homedir(), ".cache", "seshat-zk", "crs");
  mkdirSync(target, { recursive: true });
  const pins = pinnedHashes(vendored);
  for (const name of CRS_FILES) {
    const destination = join(target, name);
    if (existsSync(destination)) {
      const digest = createHash("sha256").update(readFileSync(destination)).digest("hex");
      if (digest === pins[name]) continue;
    }
    copyFileSync(join(vendored, name), destination);
  }
  copyFileSync(join(vendored, "SHA256SUMS"), join(target, "SHA256SUMS"));
  try {
    accessSync(target, constants.W_OK);
  } catch {
    throw new Error(`${target} is not writable: the library caches the decompressed points beside the compressed ones`);
  }
  const check = checkCrs(target);
  if (!check.ok) throw new Error(`the reference string cache is not usable: ${check.problems.join("; ")}`);
  return target;
}

/**
 * `SHA256SUMS` with the named files' pins set, and every other line left alone.
 *
 * A maintainer's refresh tool rewrites this file, and a rewrite that emits only the files it fetched drops the
 * pins it did not touch: the grumpkin pin went missing exactly that way. The pins a refresh does not fetch are
 * still pins, so the file is merged rather than replaced - the existing lines keep their order, the named files
 * are replaced in place, and one that was not there is appended.
 */
export function mergePins(existing: string, pins: Record<string, string>, names: readonly string[]): string {
  const lines: string[] = [];
  const written = new Set<string>();
  for (const line of existing.split("\n")) {
    const match = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
    if (match === null) continue;
    const name = match[2] as string;
    if (pins[name] === undefined) {
      lines.push(`${match[1]}  ${name}`);
      continue;
    }
    lines.push(`${pins[name]}  ${name}`);
    written.add(name);
  }
  for (const name of names) {
    if (written.has(name) || pins[name] === undefined) continue;
    lines.push(`${pins[name]}  ${name}`);
  }
  return lines.join("\n") + "\n";
}
