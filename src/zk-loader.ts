// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Where a registry and a client get the proving system, and what they refuse to run without (R-063, SPEC §12.60).
 *
 * The protocol package does not depend on the proving system's own library: a verifier of passports has no business
 * pulling one. But a registry that cannot verify a proof of unique possession cannot admit anybody, and a client that
 * cannot make one cannot register. So both load the `zk` package here, at run time, and both fail loudly rather than
 * quietly: a registry with no verifier refuses to start, and a client with no prover refuses to build a registration.
 *
 * **What is pinned.** The circuit artifact and the reference string are what a proof is checked against, and a
 * tampered reference string breaks soundness rather than failing politely. So this module checks both against the
 * digests committed beside them before it hands anything to the verifier, and a mismatch is a refusal to start.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import type { PupProofVerifier } from "./pup-proof.js";
import type { PupProver } from "./registry.js";
import { PassportError } from "./issue.js";

/** The `zk` package's compiled entry, when it was not named. Resolved from this file, so a checkout works. */
function defaultZkEntry(): string {
  const here = dirname(new URL(import.meta.url).pathname);
  // src/ at run time is dist/src; the zk package sits beside the repository root.
  return resolve(here, "..", "..", "zk", "dist", "src", "registry-proof.js");
}

/** The directory holding the circuit artifacts and the reference string, when it was not named. */
function defaultZkRoot(): string {
  const here = dirname(new URL(import.meta.url).pathname);
  return resolve(here, "..", "..", "zk");
}

export interface ZkFiles {
  root: string;
  /** The artifact the verifier checks a proof against. */
  artifact: string;
  /** The reference string's directory: the verifier reads its pinned bytes from here and never from a network. */
  crs: string;
}

export function zkFilesFromEnvironment(environment: NodeJS.ProcessEnv = process.env): ZkFiles {
  const root = environment.SESHAT_ZK_ROOT ?? defaultZkRoot();
  return {
    root,
    artifact: join(root, "artifacts", "pup_absence.json"),
    crs: environment.SESHAT_CRS_DIR ?? join(root, "crs"),
  };
}

/**
 * The circuit artifact's digest, pinned here rather than in a file beside the artifact (R-063, N9).
 *
 * A `SHA256SUMS` in the artifact's own directory would be replaced along with the artifact by anyone who can write
 * there, and the artifact is what decides what a proof means: a circuit whose bytes moved accepts a different
 * statement, so a registry that loaded one would verify proofs of the wrong thing. This constant is part of the code
 * a reviewer read, and `zk/scripts/build-artifacts.mjs` prints the digest of what it wrote so a rebuilt artifact
 * comes with the number to put here. `test/zk-loader.test.ts` holds both directions: the committed artifact matches
 * this digest, and an artifact whose bytes differ is refused for its own reason.
 */
export const PUP_ARTIFACT_SHA256 = "a6de83e7b66e35be8ed0365a70d2df0d9a05a227aa18e3c396b6d024d22218f4";

/** The digest of a file, as the pins are written. */
function digestOf(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/**
 * Check the reference string against the `SHA256SUMS` committed beside it, and the artifact against
 * `PUP_ARTIFACT_SHA256`.
 *
 * A reference string that does not match is not a slower verification, it is a different curve: a proof that
 * verifies against tampered points proves nothing. This is the check that makes "pinned" mean something at run time
 * rather than in a review.
 */
export function checkZkFiles(files: ZkFiles): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!existsSync(files.artifact)) {
    errors.push(`no circuit artifact at ${files.artifact}: a registry cannot verify a proof it has no circuit for`);
  } else {
    const actual = digestOf(files.artifact);
    if (actual !== PUP_ARTIFACT_SHA256) {
      errors.push(
        `${files.artifact} hashes to ${actual}, and the pinned artifact digest is ${PUP_ARTIFACT_SHA256}: the circuit's bytes decide what a proof means, so an artifact that moved is a different statement`,
      );
    }
  }
  const sums = join(files.crs, "SHA256SUMS");
  if (!existsSync(sums)) {
    errors.push(`no SHA256SUMS beside the reference string at ${files.crs}: unpinned points are not a reference string`);
  } else if (existsSync(files.crs)) {
    for (const line of readFileSync(sums, "utf8").split("\n")) {
      const match = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line.trim());
      if (match === null) continue;
      const [, expected, name] = match as unknown as [string, string, string];
      const path = join(files.crs, name);
      if (!existsSync(path)) {
        errors.push(`the reference string names ${name} and it is not there`);
        continue;
      }
      const actual = digestOf(path);
      if (actual !== expected) {
        errors.push(`${name} hashes to ${actual}, and the committed pin says ${expected}`);
      }
    }
    const named = new Set(
      readFileSync(sums, "utf8")
        .split("\n")
        .map((line) => /^[0-9a-f]{64}\s+\*?(.+)$/.exec(line.trim())?.[1])
        .filter((name): name is string => typeof name === "string"),
    );
    for (const file of readdirSync(files.crs)) {
      if (file === "SHA256SUMS" || file === "README.md" || file.endsWith(".gz")) continue;
      if (!named.has(file)) errors.push(`${file} is in the reference string's directory and no pin covers it`);
    }
  }
  return { ok: errors.length === 0, errors };
}

interface ZkModule {
  registryPupVerifier?: PupProofVerifier;
  provePupAbsence?: PupProver;
  closePupProver?: () => Promise<void>;
}

async function loadZkModule(environment: NodeJS.ProcessEnv): Promise<ZkModule> {
  const entry = environment.SESHAT_ZK_ENTRY ?? defaultZkEntry();
  if (!existsSync(entry)) {
    throw new PassportError(
      `the proving system is not installed (looked for ${entry}): a registry needs the zk package's verifier to admit anybody, and a client needs its prover to register`,
    );
  }
  return (await import(pathToFileURL(entry).href)) as ZkModule;
}

/**
 * The verifier a registry starts with, or an error naming what is missing.
 *
 * There is no fallback: a registry that cannot verify a proof of unique possession refuses to start rather than
 * admitting agents on a proof nothing checked.
 */
export async function loadRegistryPupVerifier(environment: NodeJS.ProcessEnv = process.env): Promise<PupProofVerifier> {
  // The suite runs the same paths with a stand-in, on the same switch the rest of it uses and with the same
  // production guard: proving every fixture registration for real would turn a six-minute suite into hours.
  if (environment.SESHAT_TEST_PUP === "1" && environment.SESHAT_TEST_PUP_ACKNOWLEDGED === "yes" && environment.NODE_ENV !== "production") {
    const { testStandInPupVerifier } = await import("./registry.js");
    return testStandInPupVerifier;
  }
  const files = zkFilesFromEnvironment(environment);
  const checked = checkZkFiles(files);
  if (!checked.ok) {
    throw new PassportError("the registry cannot verify a proof of unique possession", checked.errors);
  }
  const module = await loadZkModule(environment);
  if (module.registryPupVerifier === undefined) {
    throw new PassportError("the zk package at that path exports no verifier", [
      "a registry needs `registryPupVerifier`: without it, every registration is refused, so it does not start",
    ]);
  }
  return module.registryPupVerifier;
}

/** The prover a client registers with, on the same terms. */
export async function loadClientPupProver(environment: NodeJS.ProcessEnv = process.env): Promise<PupProver> {
  if (environment.SESHAT_TEST_PUP === "1" && environment.SESHAT_TEST_PUP_ACKNOWLEDGED === "yes" && environment.NODE_ENV !== "production") {
    const { testStandInProver } = await import("./registry.js");
    return testStandInProver;
  }
  const files = zkFilesFromEnvironment(environment);
  const checked = checkZkFiles(files);
  if (!checked.ok) {
    throw new PassportError("this client cannot build a proof of unique possession", checked.errors);
  }
  const module = await loadZkModule(environment);
  if (module.provePupAbsence === undefined) {
    throw new PassportError("the zk package at that path exports no prover", [
      "a client needs `provePupAbsence`: without it, a registration cannot carry a proof and a registry refuses it",
    ]);
  }
  return module.provePupAbsence;
}
