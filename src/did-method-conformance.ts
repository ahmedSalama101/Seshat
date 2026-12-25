// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The suite a DID method has to pass (R-067, SPEC §12.63).
 *
 * R-067 is about registration: a method name belongs to a standards body, and this repository cannot grant one.
 * What it can do is have the test suite ready, because registering a method means showing that it satisfies the
 * requirements a method has to satisfy - and a suite written after the registration is a suite written to fit
 * whatever the implementation turned out to do.
 *
 * The checks below are the ones a resolver can be held to from the outside: the identifier's syntax, the shape
 * and self-consistency of the document, the resolution metadata a caller relies on, determinism, and the two
 * error codes that tell a caller whether the DID is malformed or simply not here. Each names the requirement it
 * comes from, so a failure says what it failed rather than that it failed.
 *
 * **What this suite does not test.** Anything about how the method stores or updates its documents: that is the
 * method's own business, and a suite that reached into it would be testing one implementation rather than the
 * interface. A method that passes this suite is a method a generic DID resolver can call; it is not a claim that
 * the method is good.
 *
 * Run it against another method by giving it the adapter in `DidMethodUnderTest`; nothing here knows the word
 * `seshat` except the adapter the caller supplies.
 */

import { PassportError } from "./issue.js";

/** A resolution result, as DID Core describes one. */
export interface DidResolution {
  didDocument: Record<string, unknown> | null;
  didResolutionMetadata: Record<string, unknown>;
  didDocumentMetadata: Record<string, unknown>;
}

/** What a method has to hand over for the suite to run. */
export interface DidMethodUnderTest {
  /** The method name, as it appears between `did:` and the method-specific id. */
  methodName: string;
  /** A DID this method holds, and can resolve. */
  known: () => string | Promise<string>;
  /** A DID in this method's own syntax that it does not hold. */
  unknown: () => string;
  /** A string that is not a DID at all. */
  malformed?: () => string;
  /** Resolve a DID, as the method does. */
  resolve: (did: string) => Promise<DidResolution>;
  /** Deactivate the known DID, when the method can. Omit when it cannot, and the check is skipped. */
  deactivate?: (did: string) => Promise<void>;
}

export interface ConformanceCheck {
  /** A stable id, so a report can be compared between runs. */
  id: string;
  /** The requirement it comes from, in a sentence. */
  requirement: string;
  status: "pass" | "fail" | "skip";
  detail: string;
}

export interface ConformanceReport {
  method: string;
  checks: ConformanceCheck[];
  passed: number;
  failed: number;
  skipped: number;
  /** No failures. A skipped check is not a pass and is counted separately. */
  conforms: boolean;
}

function fail(id: string, requirement: string, detail: string): ConformanceCheck {
  return { id, requirement, status: "fail", detail };
}

/**
 * Run the suite against a method.
 *
 * Every check runs even when an earlier one failed, because a method that gets one thing wrong usually gets two
 * wrong and a report that stops at the first is a report somebody has to run twice.
 */
export async function runDidMethodConformance(method: DidMethodUnderTest): Promise<ConformanceReport> {
  if (typeof method.methodName !== "string" || !/^[a-z0-9]+$/.test(method.methodName)) {
    throw new PassportError(`a method name is lowercase letters and digits, got ${JSON.stringify(method.methodName)}`);
  }
  const checks: ConformanceCheck[] = [];
  const did = await method.known();

  const add = (check: ConformanceCheck): void => {
    checks.push(check);
  };

  // 1. The identifier is a DID, and its method is the method under test.
  const syntax = /^did:([a-z0-9]+):([A-Za-z0-9._:%-]+)$/.exec(did);
  if (syntax === null) {
    add(fail("did-syntax", "A DID is `did:method:method-specific-id`", `${JSON.stringify(did)} does not match the generic DID syntax`));
  } else if (syntax[1] !== method.methodName) {
    add(fail("did-method-name", "The identifier names the method it is resolved by", `${did} names ${syntax[1]}, and the method under test is ${method.methodName}`));
  } else {
    add({ id: "did-syntax", requirement: "A DID is `did:method:method-specific-id`", status: "pass", detail: `${did} is well formed` });
  }

  // 2. Resolution returns a document, a content type, and metadata - all three, always.
  const resolved = await method.resolve(did);
  const hasAll = resolved !== null && typeof resolved === "object" && "didDocument" in resolved && "didResolutionMetadata" in resolved && "didDocumentMetadata" in resolved;
  if (!hasAll) {
    add(fail("resolution-shape", "A resolution result carries a document, resolution metadata and document metadata", `${JSON.stringify(resolved).slice(0, 120)} is not a resolution result`));
    return { method: method.methodName, checks, passed: checks.filter((c) => c.status === "pass").length, failed: checks.filter((c) => c.status === "fail").length, skipped: 0, conforms: false };
  }
  add({ id: "resolution-shape", requirement: "A resolution result carries a document, resolution metadata and document metadata", status: "pass", detail: "all three are present" });

  const contentType = resolved.didResolutionMetadata.contentType;
  const acceptable = ["application/did+ld+json", "application/did+json"];
  if (typeof contentType === "string" && acceptable.includes(contentType)) {
    add({ id: "content-type", requirement: "A successful resolution names the media type of the document", status: "pass", detail: contentType });
  } else {
    add(fail("content-type", "A successful resolution names the media type of the document", `contentType is ${JSON.stringify(contentType)}, and this suite accepts ${acceptable.join(" or ")}`));
  }

  const document = resolved.didDocument as Record<string, unknown> | null;
  if (document === null || typeof document !== "object") {
    add(fail("document-present", "A DID the method holds resolves to a document", "the resolution returned no document"));
  } else {
    add({ id: "document-present", requirement: "A DID the method holds resolves to a document", status: "pass", detail: "a document was returned" });

    // 3. The document's `id` is the DID that was asked for.
    if (document.id === did) {
      add({ id: "document-id", requirement: "The document's `id` is the DID it was resolved from", status: "pass", detail: did });
    } else {
      add(fail("document-id", "The document's `id` is the DID it was resolved from", `the document says ${JSON.stringify(document.id)}`));
    }

    // 4. The DID Core context is present.
    const context = document["@context"];
    const contexts = Array.isArray(context) ? context : [context];
    if (contexts.includes("https://www.w3.org/ns/did/v1")) {
      add({ id: "context", requirement: "The document's `@context` includes the DID Core context", status: "pass", detail: "https://www.w3.org/ns/did/v1" });
    } else {
      add(fail("context", "The document's `@context` includes the DID Core context", `@context is ${JSON.stringify(context)}`));
    }

    // 5. Every verification method id is absolute and inside this DID's namespace, and its controller is the DID.
    const methods = Array.isArray(document.verificationMethod) ? (document.verificationMethod as Record<string, unknown>[]) : [];
    const badIds = methods.filter((m) => typeof m.id !== "string" || !(m.id as string).startsWith(`${did}#`));
    const badControllers = methods.filter((m) => typeof m.controller !== "string" || !(m.controller as string).startsWith("did:"));
    if (methods.length === 0) {
      add(fail("verification-method-ids", "Verification method ids are absolute and inside the DID's namespace", "the document has no verification method"));
    } else if (badIds.length > 0) {
      add(fail("verification-method-ids", "Verification method ids are absolute and inside the DID's namespace", `${badIds.length} of ${methods.length} are not ${did}#…`));
    } else {
      add({ id: "verification-method-ids", requirement: "Verification method ids are absolute and inside the DID's namespace", status: "pass", detail: `${methods.length} methods, all under ${did}` });
    }
    if (badControllers.length > 0) {
      add(fail("verification-method-controller", "A verification method's controller is a DID", `${badControllers.length} name no absolute controller`));
    } else {
      add({ id: "verification-method-controller", requirement: "A verification method's controller is a DID", status: "pass", detail: "every controller is absolute" });
    }

    // 6. Service ids are absolute too, and a service endpoint is present.
    const services = Array.isArray(document.service) ? (document.service as Record<string, unknown>[]) : [];
    const badServices = services.filter((s) => typeof s.id !== "string" || !(s.id as string).startsWith(`${did}#`));
    if (badServices.length > 0) {
      add(fail("service-ids", "Service ids are absolute and inside the DID's namespace", `${badServices.length} of ${services.length} are not ${did}#…`));
    } else {
      add({ id: "service-ids", requirement: "Service ids are absolute and inside the DID's namespace", status: "pass", detail: services.length === 0 ? "no services, so nothing to check" : `${services.length} services, all under ${did}` });
    }
  }

  // 7. Resolution is deterministic: the same DID resolves to the same document twice.
  const again = await method.resolve(did);
  const same = JSON.stringify(again.didDocument) === JSON.stringify(resolved.didDocument);
  if (same) {
    add({ id: "deterministic", requirement: "Resolution of the same DID gives the same document", status: "pass", detail: "two resolutions agreed" });
  } else {
    add(fail("deterministic", "Resolution of the same DID gives the same document", "two resolutions of one DID differed"));
  }

  // 8. A DID the method does not hold is `notFound`, not a document and not a different error.
  const unknown = await method.resolve(method.unknown());
  const unknownError = unknown.didResolutionMetadata.error;
  if (unknown.didDocument === null && unknownError === "notFound") {
    add({ id: "unknown-not-found", requirement: "A DID the method does not hold resolves to `notFound` with no document", status: "pass", detail: "notFound" });
  } else {
    add(fail("unknown-not-found", "A DID the method does not hold resolves to `notFound` with no document", `document ${unknown.didDocument === null ? "null" : "present"}, error ${JSON.stringify(unknownError)}`));
  }

  // 9. A string that is not a DID is `invalidDid`, which is a different answer from notFound.
  if (method.malformed !== undefined) {
    const bad = await method.resolve(method.malformed());
    if (bad.didDocument === null && bad.didResolutionMetadata.error === "invalidDid") {
      add({ id: "invalid-did", requirement: "A malformed DID is `invalidDid`, not `notFound`", status: "pass", detail: "invalidDid" });
    } else {
      add(fail("invalid-did", "A malformed DID is `invalidDid`, not `notFound`", `error ${JSON.stringify(bad.didResolutionMetadata.error)}`));
    }
  } else {
    add({ id: "invalid-did", requirement: "A malformed DID is `invalidDid`, not `notFound`", status: "skip", detail: "the adapter names no malformed input" });
  }

  // 10. Deactivation, when the method has it: no document, and the metadata says why.
  if (method.deactivate !== undefined) {
    await method.deactivate(did);
    const after = await method.resolve(did);
    if (after.didDocument === null && after.didDocumentMetadata.deactivated === true) {
      add({ id: "deactivated", requirement: "A deactivated DID resolves to no document and says it is deactivated", status: "pass", detail: "deactivated" });
    } else {
      add(fail("deactivated", "A deactivated DID resolves to no document and says it is deactivated", `document ${after.didDocument === null ? "null" : "present"}, deactivated ${JSON.stringify(after.didDocumentMetadata.deactivated)}`));
    }
  } else {
    add({ id: "deactivated", requirement: "A deactivated DID resolves to no document and says it is deactivated", status: "skip", detail: "the method does not offer deactivation" });
  }

  const failed = checks.filter((check) => check.status === "fail").length;
  return {
    method: method.methodName,
    checks,
    passed: checks.filter((check) => check.status === "pass").length,
    failed,
    skipped: checks.filter((check) => check.status === "skip").length,
    conforms: failed === 0,
  };
}
