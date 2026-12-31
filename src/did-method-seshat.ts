// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `did:seshat` as a method under test, ready to hand to the conformance suite (R-067).
 *
 * R-067's last half is registration, and a method name belongs to a standards body: this repository cannot grant
 * one. What it can do is have the submission ready, and a submission is the suite's report. An adapter that lives
 * only in a test is not one an operator can run against their own deployment, so the adapter is here and the test
 * uses it.
 *
 * What it is: the method's name, a DID the deployment holds, one it does not, one string that is not a DID, the
 * resolve function, and - when the deployment can - a deactivation. What it is not: a resolver. The caller passes
 * its own, because a submission that resolves through a source only the test has is a submission about the test.
 */

import type { DidMethodUnderTest, DidResolution } from "./did-method-conformance.js";

export interface SeshatDidMethodOptions {
  /** A DID this deployment holds and can resolve. */
  known: string;
  /** How this deployment resolves a DID. */
  resolve: (did: string) => Promise<DidResolution>;
  /** Deactivate the known DID, when this deployment can. Omitted, the check is skipped rather than passed. */
  deactivate?: (did: string) => Promise<void>;
  /** A DID in this method's syntax that the deployment does not hold. Defaults to the all-zero identifier. */
  unknown?: string;
  /** A string that is not a DID at all. Defaults to a method-specific id that is not hex. */
  malformed?: string;
}

/** The all-zero identifier: this method's syntax, and one no deployment issues. */
export const SESHAT_UNKNOWN_DID = `did:seshat:${"0".repeat(64)}`;

/** A method-specific id this method's syntax refuses, for the "not a DID" check. */
export const SESHAT_MALFORMED_DID = "did:seshat:NOT-HEX";

export function seshatMethodUnderTest(options: SeshatDidMethodOptions): DidMethodUnderTest {
  if (typeof options.known !== "string" || !options.known.startsWith("did:seshat:")) {
    throw new Error(`the known DID must be a did:seshat identifier, got ${JSON.stringify(options.known)}`);
  }
  const unknown = options.unknown ?? SESHAT_UNKNOWN_DID;
  if (unknown === options.known) {
    throw new Error("the unknown DID is the known one: the suite's 'a DID this method does not hold' check would resolve it and report a pass that means nothing");
  }
  return {
    methodName: "seshat",
    known: () => options.known,
    unknown: () => unknown,
    malformed: () => options.malformed ?? SESHAT_MALFORMED_DID,
    resolve: options.resolve,
    ...(options.deactivate === undefined ? {} : { deactivate: options.deactivate }),
  };
}
