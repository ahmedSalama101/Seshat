// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Specialisation declared, not inferred (R-078).
 *
 * The requirement says C2 must declare the agent's specialisation explicitly and its current lifecycle
 * phase, and that silent automatic specialisation is not acceptable. KRS-006's C2 carries no such
 * field: what the paper has is `routing_hints.current_specializations` inside C7, which a router reads
 * off behaviour. That cannot satisfy the requirement, because a routing hint has no way to refuse
 * anything - and refusal is the whole point of the sentence. This module is the protocol's addition,
 * and SPEC §12.33 records the disagreement rather than smoothing it over.
 *
 * A declaration names, for each domain, the C2 credential that backs it. Three things can make a
 * declaration false, and all three are refusals rather than downgrades:
 *
 * - the credential it names is not in the C2 at all;
 * - the credential has expired by the time the claim is checked;
 * - the credential has been revoked, when the caller knows which credentials were.
 *
 * A declaration that stops being true does not fall back to "declared": it fails, the same rule as
 * everywhere else here, that a claim stops being true when its evidence does.
 */

import { PassportError } from "./issue.js";
import type { C2TechnicalQualifications, DeclaredDomain, DeclaredSpecialisation } from "./types.js";

/** What a caller knows about revocation, which the C2 payload itself cannot carry. */
export interface SpecialisationCheckOptions {
  /** The moment the declaration is judged at. */
  now: Date;
  /** Credential ids the caller knows were revoked. A layer credential carries no revocation of its own. */
  revokedCredentialIds?: Iterable<string>;
}

export interface UnsupportedDomain {
  domain: string;
  /** Why the declaration does not stand, in words a reader can act on. */
  reason: string;
}

export interface SpecialisationVerdict {
  /** Whether the C2 declares a specialisation at all. */
  declared: boolean;
  /** The domains whose backing credential is present, unexpired and unrevoked. */
  supported: DeclaredDomain[];
  /** The domains whose backing credential is missing, expired or revoked. */
  unsupported: UnsupportedDomain[];
  /** The lifecycle phase the C2 declares, or null. */
  lifecyclePhase: string | null;
  /** True only when every declared domain stands. An empty declaration is not a passing one. */
  holds: boolean;
}

function credentialById(c2: C2TechnicalQualifications, vcId: string) {
  return c2.credentials.find((credential) => credential.vc_id === vcId);
}

/**
 * Set the declaration on a C2, refusing one that names a credential the C2 does not carry or a domain
 * the credential was not issued for. Returns a new object; the input is not changed.
 */
export function declareSpecialisation(
  c2: C2TechnicalQualifications,
  declaration: DeclaredSpecialisation,
): C2TechnicalQualifications {
  if (typeof declaration.lifecycle_phase !== "string" || declaration.lifecycle_phase.trim().length === 0) {
    throw new PassportError("a declared specialisation names the lifecycle phase it is declared in, and this one names none");
  }
  if (!Array.isArray(declaration.domains) || declaration.domains.length === 0) {
    throw new PassportError(
      "a declared specialisation names at least one domain: an empty declaration is not a declaration of anything",
    );
  }
  for (const entry of declaration.domains) {
    if (typeof entry.domain !== "string" || entry.domain.trim().length === 0) {
      throw new PassportError("every declared domain has to be named");
    }
    if (typeof entry.credential_vc_id !== "string" || entry.credential_vc_id.length === 0) {
      throw new PassportError(
        `the declared domain ${JSON.stringify(entry.domain)} names no credential: a domain with nothing behind it is the silent specialisation the requirement refuses`,
      );
    }
    const credential = credentialById(c2, entry.credential_vc_id);
    if (credential === undefined) {
      throw new PassportError(
        `the declared domain ${JSON.stringify(entry.domain)} names credential ${JSON.stringify(entry.credential_vc_id)}, which is not in this C2`,
      );
    }
    if (credential.domain !== entry.domain) {
      throw new PassportError(
        `the declared domain ${JSON.stringify(entry.domain)} is backed by a credential issued for ${JSON.stringify(credential.domain)}: a credential for another domain does not support this one`,
      );
    }
  }
  return { ...c2, declared_specialisation: { domains: declaration.domains.map((entry) => ({ ...entry })), lifecycle_phase: declaration.lifecycle_phase } };
}

/**
 * Judge a declaration against the credentials behind it.
 *
 * `declared` false means the C2 says nothing about its specialisation, which is a different answer
 * from a declaration that does not hold - and `holds` is false in both cases, because silence is not
 * evidence either.
 */
export function checkSpecialisation(
  c2: C2TechnicalQualifications,
  options: SpecialisationCheckOptions,
): SpecialisationVerdict {
  const declaration = c2.declared_specialisation;
  if (declaration === undefined) {
    return { declared: false, supported: [], unsupported: [], lifecyclePhase: null, holds: false };
  }
  const revoked = new Set(options.revokedCredentialIds ?? []);
  const now = options.now.getTime();
  const supported: DeclaredDomain[] = [];
  const unsupported: UnsupportedDomain[] = [];

  for (const entry of declaration.domains) {
    const credential = credentialById(c2, entry.credential_vc_id);
    if (credential === undefined) {
      unsupported.push({ domain: entry.domain, reason: `credential ${entry.credential_vc_id} is not in this C2` });
      continue;
    }
    if (credential.domain !== entry.domain) {
      unsupported.push({
        domain: entry.domain,
        reason: `credential ${entry.credential_vc_id} was issued for ${credential.domain}, not ${entry.domain}`,
      });
      continue;
    }
    if (revoked.has(credential.vc_id)) {
      unsupported.push({ domain: entry.domain, reason: `credential ${credential.vc_id} was revoked` });
      continue;
    }
    if (credential.expiry !== null && credential.expiry !== undefined) {
      const expiry = Date.parse(credential.expiry);
      if (Number.isNaN(expiry)) {
        unsupported.push({ domain: entry.domain, reason: `credential ${credential.vc_id} has an expiry that cannot be read` });
        continue;
      }
      if (expiry <= now) {
        unsupported.push({
          domain: entry.domain,
          reason: `credential ${credential.vc_id} expired at ${credential.expiry}`,
        });
        continue;
      }
    }
    supported.push(entry);
  }

  return {
    declared: true,
    supported,
    unsupported,
    lifecyclePhase: declaration.lifecycle_phase,
    holds: unsupported.length === 0 && supported.length > 0,
  };
}
