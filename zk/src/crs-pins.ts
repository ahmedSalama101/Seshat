// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string's size and the digests this package will prove with, and nothing else.
 *
 * These live here rather than in `crs.ts` because `crs.ts` reads the filesystem: a browser cannot import it, and
 * the one thing a browser loader needs from it is exactly this - which files, how many points, and which digests
 * they must hash to. A pin a loader cannot import is a pin the loader would restate, and two statements of a pin
 * are two pins.
 */

export const SRS_SIZE = 131072;

/** The files both sides need, and the only three this package reads. */
export const CRS_FILES = ["bn254_g1_compressed.dat", "bn254_g2.dat", "grumpkin_g1_v2.flat.dat"] as const;

/**
 * The digests of the three vendored files, in code.
 *
 * A pin that lives in a file next to the bytes it pins is not a pin: a directory that replaced both is
 * consistent with itself, and `checkCrs` could say nothing about it. These three are constants, so changing
 * what this package will prove with takes a commit to this file; `crs/SHA256SUMS` is the copy a maintainer's
 * refresh tool rewrites, and `checkCrs` refuses a directory whose `SHA256SUMS` disagrees with these.
 */
export const PINNED_CRS_SHA256: Record<(typeof CRS_FILES)[number], string> = {
  "bn254_g1_compressed.dat": "fad8203ae1fd103658d4bb33b2b4cf126a28352b5de4684737cff23cc15fb94b",
  "bn254_g2.dat": "01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f",
  "grumpkin_g1_v2.flat.dat": "64236c9455e75aeea77a94587ea607eed2e978d2609a421d66bf10bb9698b8fd",
};

