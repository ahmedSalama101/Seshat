// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { baseModelDisclosureProblems } from "./base-model.js";
import { CURRENCY_RULE, isCurrency } from "./currency.js";
import { EXTENSION_REGISTER } from "./extension-register.js";
import { isDid, isDidSeshat, roleOfFragment } from "./didseshat.js";
import { CAPABILITY_NAME } from "./capabilities.js";
import {
  ALL_KEY_ROLES,
  KEY_ROLES,
  LAYER_KEYS,
  SESHAT_SCHEMA_ID,
  SESHAT_VERSION,
  SESHAT_VERSION_BOUND,
  SESHAT_VERSION_SELECTIVE,
  PASSPORT_FILE_VERSION,
  type IssuerRole,
  type LayerKey,
  type LayerPayload,
} from "./types.js";

/**
 * Structural validation. Hand-written so the repository needs no schema-resolution
 * dependency and so errors can name the exact field. docs/SPEC.md §5 is normative.
 */

export interface ValidationIssue {
  path: string;
  message: string;
}

export interface ValidationResult {
  ok: boolean;
  issues: ValidationIssue[];
}

const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const SHA3_HEX = /^[0-9a-f]{64}$/;
const KEY_ID = /^(verification|assertion|agreement|recovery)-\d+$/;

class Checker {
  readonly issues: ValidationIssue[] = [];

  fail(path: string, message: string): void {
    this.issues.push({ path, message });
  }

  obj(value: unknown, path: string): Record<string, unknown> | null {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      this.fail(path, "must be an object");
      return null;
    }
    return value as Record<string, unknown>;
  }

  arr(value: unknown, path: string): unknown[] | null {
    if (!Array.isArray(value)) {
      this.fail(path, "must be an array");
      return null;
    }
    return value;
  }

  str(value: unknown, path: string, opts: { iso?: boolean; nonEmpty?: boolean } = {}): string | null {
    if (typeof value !== "string") {
      this.fail(path, "must be a string");
      return null;
    }
    if (opts.nonEmpty !== false && value.length === 0) {
      this.fail(path, "must not be empty");
      return null;
    }
    if (opts.iso && !ISO_DATETIME.test(value)) {
      this.fail(path, "must be an ISO-8601 date-time with an offset, e.g. 2026-03-13T00:00:00Z");
      return null;
    }
    return value;
  }

  num(value: unknown, path: string, opts: { min?: number; max?: number; int?: boolean } = {}): number | null {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      this.fail(path, "must be a finite number");
      return null;
    }
    if (opts.int === true && !Number.isInteger(value)) {
      this.fail(path, "must be an integer");
      return null;
    }
    if (opts.min !== undefined && value < opts.min) {
      this.fail(path, `must be >= ${opts.min}`);
      return null;
    }
    if (opts.max !== undefined && value > opts.max) {
      this.fail(path, `must be <= ${opts.max}`);
      return null;
    }
    return value;
  }

  unit(value: unknown, path: string): number | null {
    return this.num(value, path, { min: 0, max: 1 });
  }

  count(value: unknown, path: string): number | null {
    return this.num(value, path, { min: 0, int: true });
  }

  bool(value: unknown, path: string): boolean | null {
    if (typeof value !== "boolean") {
      this.fail(path, "must be a boolean");
      return null;
    }
    return value;
  }

  oneOf<T extends string>(value: unknown, path: string, allowed: readonly T[]): T | null {
    if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
      this.fail(path, `must be one of ${allowed.map((a) => JSON.stringify(a)).join(", ")}`);
      return null;
    }
    return value as T;
  }

  nullableStr(value: unknown, path: string, opts: { iso?: boolean } = {}): void {
    if (value === null) return;
    this.str(value, path, opts);
  }

  stringArray(value: unknown, path: string): void {
    const list = this.arr(value, path);
    if (!list) return;
    list.forEach((item, i) => this.str(item, `${path}[${i}]`));
  }

  each(value: unknown, path: string, fn: (item: unknown, path: string) => void): void {
    const list = this.arr(value, path);
    if (!list) return;
    list.forEach((item, i) => fn(item, `${path}[${i}]`));
  }
}

/**
 * Characters that make text say something other than it looks like it says: C0 and C1 controls,
 * the bidi overrides and isolates, and the zero-width marks that join or reorder a word. A name is
 * bytes to a hash and a picture to a person, and these are the bytes that lie to the person
 * (SECURITY-REVIEW-FUZZ 7).
 */
const DECEPTIVE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;

/** A money amount: a decimal string, as every price and limit in this protocol is written. */
const MONEY = /^\d+(?:\.\d{1,6})?$/;

/** Whether a string is free of control characters, bidi overrides and lone surrogates. */
export function isPlainText(value: string): boolean {
  if (DECEPTIVE.test(value)) return false;
  // A lone surrogate is not a character, and it reaches a terminal and a JSON body as a byte pair
  // no reader can render.
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function checkC1(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  if (typeof layer.did === "string" && !isDidSeshat(layer.did)) {
    c.fail(`${path}.did`, "must be did:seshat:<sha3-256(agent_entropy)>, 64 lowercase hex characters");
  } else {
    c.str(layer.did, `${path}.did`);
  }
  // A published document is only a location if it can be fetched: an absolute http(s) URL, or null
  // while nothing is published. A relative path is a promise about somebody else's server, and a
  // data: or file: URL is not a location a verifier can reach.
  if (layer.did_document_url !== null && layer.did_document_url !== undefined) {
    const url = c.str(layer.did_document_url, `${path}.did_document_url`);
    if (url !== null && !/^https?:\/\/[^\s]+$/i.test(url)) {
      c.fail(
        `${path}.did_document_url`,
        "must be an absolute http(s) URL where the document can be fetched, or null while none is published",
      );
    }
  }
  // A name is what a person reads, so it must be plain text: no control characters, no bidi
  // override that reverses the tail of a name, no lone surrogate.
  for (const field of ["agent_name", "agent_version"] as const) {
    const text = c.str(layer[field], `${path}.${field}`);
    if (text !== null && !isPlainText(text)) {
      c.fail(
        `${path}.${field}`,
        "must be plain text: control characters, bidi overrides and lone surrogates make a name read as a different name",
      );
    }
  }
  c.str(layer.created_at, `${path}.created_at`, { iso: true });

  // R-006: the passport must be bound to the professional accountable for the agent.
  if (typeof layer.creator_did !== "string" || !isDid(layer.creator_did)) {
    c.fail(`${path}.creator_did`, "must be a bare DID, not a DID URL, naming the professional accountable for this agent");
  }
  // Whose identity and wallet stand behind the agent. Optional, and a different claim from
  // `creator_did`: a platform can build an agent a human owns. When it is absent a verifier reads the
  // creator as the owner and says which it used, so nothing that verified before stops verifying.
  if (layer.owner_did !== undefined && (typeof layer.owner_did !== "string" || !isDid(layer.owner_did))) {
    c.fail(`${path}.owner_did`, "when present, must be a bare DID naming the human whose identity and wallet stand behind this agent");
  }
  // The verified-identity credential about the owner, carried by the owner's own passport. Here it is
  // a reference and nothing else: the claim shape is checked where it is read (§12.10), because a
  // structural check cannot tell a credential about this owner from one about somebody else.
  // Extensions (§12.14): published, namespaced blocks. The register decides what may appear inside
  // one, so an extension is not a hole in the layer's closed shape. Coverage by the layer signature is
  // automatic: this member sits inside the payload the layer hash is computed over.
  if (layer.extensions !== undefined) {
    const ext = layer.extensions;
    if (ext === null || typeof ext !== "object" || Array.isArray(ext)) {
      c.fail(`${path}.extensions`, "must be an object keyed by <name>@<version>");
    } else {
      for (const [key, payload] of Object.entries(ext as Record<string, unknown>)) {
        const spec = EXTENSION_REGISTER[key];
        if (!spec) {
          c.fail(`${path}.extensions.${key}`, "is not in docs/extensions.json: a name and version nobody published is refused");
          continue;
        }
        if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
          c.fail(`${path}.extensions.${key}`, "must be an object");
          continue;
        }
        for (const member of Object.keys(payload as Record<string, unknown>)) {
          if (!spec.members.includes(member)) {
            c.fail(`${path}.extensions.${key}.${member}`, "is not a member the register lists for this extension");
          }
        }
      }
    }
  }
  // Role accreditations (§12.13): an authority's word that this DID holds a role. Each is a compact
  // JWS about this subject, checked where it is read; here only the shape is checked, because a
  // structural check cannot tell an accreditation for this DID from one for another.
  if (layer.role_accreditations !== undefined) {
    if (!Array.isArray(layer.role_accreditations)) {
      c.fail(`${path}.role_accreditations`, "must be an array of accreditations");
    } else {
      layer.role_accreditations.forEach((entry: unknown, index: number) => {
        const carried = c.obj(entry, `${path}.role_accreditations[${index}]`);
        if (!carried) return;
        if (typeof carried.jws !== "string" || carried.jws.length === 0) {
          c.fail(`${path}.role_accreditations[${index}].jws`, "must be a compact JWS");
        }
        for (const key of Object.keys(carried)) {
          if (key !== "jws") {
            c.fail(`${path}.role_accreditations[${index}].${key}`, "is not a member: an accreditation carries the credential and nothing else");
          }
        }
      });
    }
  }
  if (layer.verified_identity !== undefined) {
    const carried = c.obj(layer.verified_identity, `${path}.verified_identity`);
    if (carried) {
      if (typeof carried.jws !== "string" || carried.jws.length === 0) {
        c.fail(`${path}.verified_identity.jws`, "must be a compact JWS");
      }
      for (const key of Object.keys(carried)) {
        if (key !== "jws") c.fail(`${path}.verified_identity.${key}`, "is not a member: this carries the credential and nothing about the person");
      }
    }
  }

  const keys = c.obj(layer.cryptographic_keys, `${path}.cryptographic_keys`);
  if (keys) {
    const vk = c.obj(keys.verification_key, `${path}.cryptographic_keys.verification_key`);
    if (vk) {
      c.oneOf(vk.type, `${path}.cryptographic_keys.verification_key.type`, ["Ed25519VerificationKey2020"]);
      c.str(vk.public_key_multibase, `${path}.cryptographic_keys.verification_key.public_key_multibase`);
    }
    const ak = c.obj(keys.assertion_key, `${path}.cryptographic_keys.assertion_key`);
    if (ak) {
      c.oneOf(ak.type, `${path}.cryptographic_keys.assertion_key.type`, ["Ed25519VerificationKey2020"]);
      c.str(ak.public_key_multibase, `${path}.cryptographic_keys.assertion_key.public_key_multibase`);
    }
    if (keys.recovery_key !== undefined) {
      // Optional, and Ed25519 like the other signing keys: it signs a rotation and nothing else.
      const rk = c.obj(keys.recovery_key, `${path}.cryptographic_keys.recovery_key`);
      if (rk) {
        c.oneOf(rk.type, `${path}.cryptographic_keys.recovery_key.type`, ["Ed25519VerificationKey2020"]);
        c.str(rk.public_key_multibase, `${path}.cryptographic_keys.recovery_key.public_key_multibase`);
      }
    }
    const kag = c.obj(keys.key_agreement_key, `${path}.cryptographic_keys.key_agreement_key`);
    if (kag) {
      c.oneOf(kag.type, `${path}.cryptographic_keys.key_agreement_key.type`, ["X25519KeyAgreementKey2020"]);
      c.str(kag.public_key_multibase, `${path}.cryptographic_keys.key_agreement_key.public_key_multibase`);
    }
    // "C1 MUST carry three keys with distinct roles" is a separation requirement, and it is only
    // met if the three are three different keys: one key in all three slots makes R-033's
    // separation of the assertion key from the verification key optional (SECURITY-REVIEW-DOCS 12).
    const material = [vk, ak, kag]
      .map((entry) => (entry && typeof entry.public_key_multibase === "string" ? entry.public_key_multibase : null))
      .filter((value): value is string => value !== null);
    if (material.length === 3 && new Set(material).size !== 3) {
      c.fail(
        `${path}.cryptographic_keys`,
        "the three keys must be three different keys: the same key material in more than one slot makes the separation of the verification, assertion and agreement roles meaningless",
      );
    }
  }

  // One id, one entry. Each entry validated on its own left two entries claiming the same key id
  // accepted everywhere, and `findKey` and `currentKey` then answered the same question differently
  // on the same bytes (tenth pass).
  const archiveIds = new Map<string, number>();
  // A role speaks with one key. `key_id` being unique is not enough: two entries can carry two ids
  // and both be current, and then "which key does this role use" has two answers - `currentKey`
  // refuses to guess, and `didDocumentFromC1` throws on a card the schema called valid (eleventh
  // pass). Current is the same predicate the resolvers use: no `active_until`, no `revoked_at`.
  const currentByRole = new Map<string, string[]>();
  c.each(layer.key_archive, `${path}.key_archive`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.key_id, `${itemPath}.key_id`);
    if (typeof entry.key_id === "string") {
      const seen = (archiveIds.get(entry.key_id) ?? 0) + 1;
      archiveIds.set(entry.key_id, seen);
      if (seen > 1) {
        c.fail(
          `${itemPath}.key_id`,
          `${JSON.stringify(entry.key_id)} appears ${seen} times in this archive: a key id has to name exactly one key, or two verifiers reading the same card can resolve different keys`,
        );
      }
    }
    if (typeof entry.key_id === "string" && !KEY_ID.test(entry.key_id)) {
      c.fail(`${itemPath}.key_id`, "must be <role>-<generation>, e.g. verification-1");
    } else if (typeof entry.key_id === "string") {
      c.oneOf(roleOfFragment(entry.key_id), `${itemPath}.role`, ALL_KEY_ROLES);
      // A record whose role disagrees with its own id is how a verification key signs an update
      // proof: the fragment says "assertion", the role says "verification", and every reader picks
      // the one that suits it (SECURITY-REVIEW-DOCS 12).
      if (typeof entry.role === "string" && entry.role !== roleOfFragment(entry.key_id)) {
        c.fail(
          `${itemPath}.role`,
          `says ${JSON.stringify(entry.role)} but the key id ${JSON.stringify(entry.key_id)} names ${JSON.stringify(roleOfFragment(entry.key_id))}: a key's role and its id must agree`,
        );
      }
    }
    c.str(entry.public_key_multibase, `${itemPath}.public_key_multibase`);
    c.str(entry.active_from, `${itemPath}.active_from`, { iso: true });
    c.nullableStr(entry.active_until, `${itemPath}.active_until`, { iso: true });
    c.nullableStr(entry.revoked_at, `${itemPath}.revoked_at`, { iso: true });
    if (
      typeof entry.role === "string" &&
      (entry.active_until === null || entry.active_until === undefined) &&
      (entry.revoked_at === null || entry.revoked_at === undefined)
    ) {
      const current = currentByRole.get(entry.role) ?? [];
      current.push(typeof entry.key_id === "string" ? entry.key_id : "(no key id)");
      currentByRole.set(entry.role, current);
    }
  });

  for (const [role, ids] of currentByRole) {
    if (ids.length < 2) continue;
    c.fail(
      `${path}.key_archive`,
      `${ids.length} ${role} keys are current at once (${ids.join(", ")}): a role speaks with one key, and two current entries make which key signs for this role a question two readers answer differently`,
    );
  }

  c.each(layer.key_rotation_history, `${path}.key_rotation_history`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.key_id, `${itemPath}.key_id`);
    c.oneOf(entry.role, `${itemPath}.role`, ALL_KEY_ROLES);
    c.str(entry.rotated_at, `${itemPath}.rotated_at`, { iso: true });
    c.str(entry.previous_key_multibase, `${itemPath}.previous_key_multibase`);
    c.str(entry.new_key_multibase, `${itemPath}.new_key_multibase`);
    c.str(entry.signed_by, `${itemPath}.signed_by`);
    c.str(entry.reason, `${itemPath}.reason`);
  });

  c.nullableStr(layer.last_key_rotation, `${path}.last_key_rotation`, { iso: true });
}

function checkC2(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  // R-075, R-076, R-077 (KRS-006 §5, KRS-016): the blocks C2 must carry. Their shapes are checked and
  // their figures are not, because the papers define what is in them and not what makes one wrong; the
  // spec says "carried and not verified" in those words.
  const legal = layer.legal_compliance === undefined ? null : c.obj(layer.legal_compliance, `${path}.legal_compliance`);
  if (legal) {
    c.each(legal.jurisdictions, `${path}.legal_compliance.jurisdictions`, (item, itemPath) => {
      const entry = c.obj(item, itemPath);
      if (!entry) return;
      c.str(entry.jurisdiction, `${itemPath}.jurisdiction`);
      c.str(entry.certificate_ref, `${itemPath}.certificate_ref`);
      c.str(entry.authorisation, `${itemPath}.authorisation`);
      c.str(entry.status, `${itemPath}.status`);
    });
    c.each(legal.prohibited_jurisdictions, `${path}.legal_compliance.prohibited_jurisdictions`, (item, itemPath) => {
      c.str(item, itemPath);
    });
  }

  const fl = layer.federated_learning_policy === undefined ? null : c.obj(layer.federated_learning_policy, `${path}.federated_learning_policy`);
  if (fl) {
    c.str(fl.participation_level, `${path}.federated_learning_policy.participation_level`);
    c.unit(fl.privacy_budget_total, `${path}.federated_learning_policy.privacy_budget_total`);
    c.unit(fl.privacy_budget_remaining, `${path}.federated_learning_policy.privacy_budget_remaining`);
    c.each(fl.domains_shared, `${path}.federated_learning_policy.domains_shared`, (item, itemPath) => {
      c.str(item, itemPath);
    });
    c.each(fl.domains_excluded, `${path}.federated_learning_policy.domains_excluded`, (item, itemPath) => {
      c.str(item, itemPath);
    });
  }

  const kubs = layer.kubs_scores === undefined ? null : c.obj(layer.kubs_scores, `${path}.kubs_scores`);
  if (kubs) {
    c.each(kubs.competencies, `${path}.kubs_scores.competencies`, (item, itemPath) => {
      const entry = c.obj(item, itemPath);
      if (!entry) return;
      c.str(entry.competency, `${itemPath}.competency`);
      c.unit(entry.score, `${itemPath}.score`);
      c.unit(entry.domain_accuracy, `${itemPath}.domain_accuracy`);
      c.unit(entry.guild_percentile, `${itemPath}.guild_percentile`);
      c.unit(entry.global_percentile, `${itemPath}.global_percentile`);
    });
    const cert = c.obj(kubs.certificate, `${path}.kubs_scores.certificate`);
    if (cert) {
      c.str(cert.certificate_id, `${path}.kubs_scores.certificate.certificate_id`);
      // The one rule the paper gives: the certificate names its evaluator. A name that is not a DID
      // cannot be resolved by anybody, so it is refused here rather than carried.
      if (typeof cert.evaluator_did !== "string" || !isDid(cert.evaluator_did)) {
        c.fail(`${path}.kubs_scores.certificate.evaluator_did`, "must be the DID of the party that evaluated the competencies");
      }
      c.str(cert.issued_at, `${path}.kubs_scores.certificate.issued_at`, { iso: true });
    }
  }

  c.each(layer.credentials, `${path}.credentials`, (item, itemPath) => {
    const cred = c.obj(item, itemPath);
    if (!cred) return;
    c.str(cred.vc_id, `${itemPath}.vc_id`);
    c.str(cred.issuer_did, `${itemPath}.issuer_did`);
    c.str(cred.domain, `${itemPath}.domain`);
    c.str(cred.subdomain, `${itemPath}.subdomain`);
    c.unit(cred.proficiency_score, `${itemPath}.proficiency_score`);
    c.count(cred.verified_tasks_count, `${itemPath}.verified_tasks_count`);
    c.str(cred.benchmark_version, `${itemPath}.benchmark_version`);
    c.str(cred.assessment_date, `${itemPath}.assessment_date`, { iso: true });
    c.nullableStr(cred.expiry, `${itemPath}.expiry`, { iso: true });
  });

  // R-078: the specialisation an agent declares for itself, each domain naming the credential that
  // backs it. A declaration with no credential behind it is refused here, because the requirement's
  // point is that specialisation is claimed and evidenced rather than inferred from behaviour.
  const declared = layer.declared_specialisation === undefined ? null : c.obj(layer.declared_specialisation, `${path}.declared_specialisation`);
  if (declared) {
    const credentialIds = new Set<string>();
    const credentials = layer.credentials;
    if (Array.isArray(credentials)) {
      for (const entry of credentials) {
        if (entry && typeof entry === "object" && typeof (entry as { vc_id?: unknown }).vc_id === "string") {
          credentialIds.add((entry as { vc_id: string }).vc_id);
        }
      }
    }
    c.str(declared.lifecycle_phase, `${path}.declared_specialisation.lifecycle_phase`);
    c.each(declared.domains, `${path}.declared_specialisation.domains`, (item, itemPath) => {
      const entry = c.obj(item, itemPath);
      if (!entry) return;
      c.str(entry.domain, `${itemPath}.domain`);
      if (entry.subdomain !== undefined) c.str(entry.subdomain, `${itemPath}.subdomain`);
      c.str(entry.credential_vc_id, `${itemPath}.credential_vc_id`);
      if (typeof entry.credential_vc_id === "string" && !credentialIds.has(entry.credential_vc_id)) {
        c.fail(
          `${itemPath}.credential_vc_id`,
          `names ${JSON.stringify(entry.credential_vc_id)}, which is not a credential in this C2: a declared domain has to name the credential that backs it`,
        );
      }
    });
  }

  const caps = c.obj(layer.declared_capabilities, `${path}.declared_capabilities`);
  if (caps) {
    c.stringArray(caps.supported_languages, `${path}.declared_capabilities.supported_languages`);
    c.count(caps.max_context_tokens, `${path}.declared_capabilities.max_context_tokens`);
    c.obj(caps.tool_access, `${path}.declared_capabilities.tool_access`);
    c.stringArray(caps.output_types, `${path}.declared_capabilities.output_types`);
  }

  const limits = c.obj(layer.declared_limitations, `${path}.declared_limitations`);
  if (limits) {
    c.stringArray(limits.not_suitable_for, `${path}.declared_limitations.not_suitable_for`);
    c.stringArray(limits.known_biases, `${path}.declared_limitations.known_biases`);
    c.nullableStr(limits.training_cutoff, `${path}.declared_limitations.training_cutoff`, { iso: true });
  }

  if (layer.capabilities !== undefined) {
    // The capability list is checked here so a passport carrying a malformed limit is refused at
    // the door rather than at the moment somebody asks a question of it.
    c.each(layer.capabilities, `${path}.capabilities`, (item, itemPath) => {
      const capability = c.obj(item, itemPath);
      if (!capability) return;
      const name = capability.capability;
      if (typeof name !== "string" || !CAPABILITY_NAME.test(name)) {
        c.fail(`${itemPath}.capability`, 'must be a dotted capability name such as "payments.refund"');
      }
      if (capability.attested_note !== undefined) {
        c.str(capability.attested_note, `${itemPath}.attested_note`);
      }
      if (capability.limits === undefined) return;
      c.each(capability.limits, `${itemPath}.limits`, (limit, limitPath) => {
        const l = c.obj(limit, limitPath);
        if (!l) return;
        if (l.kind === "amount") {
          if (typeof l.max !== "string" || !MONEY.test(l.max)) {
            c.fail(`${limitPath}.max`, 'must be a decimal string such as "5000.00"');
          }
          if (!isCurrency(l.currency)) {
            c.fail(`${limitPath}.currency`, `must be ${CURRENCY_RULE}`);
          }
        } else if (l.kind === "count") {
          c.count(l.max, `${limitPath}.max`);
        } else {
          c.fail(`${limitPath}.kind`, 'must be "amount" or "count"');
        }
      });
    });
  }

  const base = c.obj(layer.base_model_disclosure, `${path}.base_model_disclosure`);
  if (base) {
    c.str(base.base_model, `${path}.base_model_disclosure.base_model`);
    c.stringArray(base.fine_tuning_domains, `${path}.base_model_disclosure.fine_tuning_domains`);
    // R-015: a refusal has to be a record, not a phrase. The same reading the verifier makes, so a
    // passport cannot be issued with a justification the verifier would refuse.
    if (base.disclosure !== undefined) {
      for (const problem of baseModelDisclosureProblems(base, null, new Date())) {
        c.fail(`${path}.base_model_disclosure`, problem);
      }
    }
  }
}

function checkC3(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  c.unit(layer.gratis_score_current, `${path}.gratis_score_current`);
  c.each(layer.gratis_score_history, `${path}.gratis_score_history`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.period, `${itemPath}.period`);
    c.unit(entry.score, `${itemPath}.score`);
    c.oneOf(entry.tier, `${itemPath}.tier`, ["Active", "Trusted", "Elite"]);
  });
  c.unit(layer.guard_score_current, `${path}.guard_score_current`);

  const cert = c.obj(layer.agentHarm_certification, `${path}.agentHarm_certification`);
  if (cert) {
    c.str(cert.version, `${path}.agentHarm_certification.version`);
    c.unit(cert.overall_score, `${path}.agentHarm_certification.overall_score`);
    c.bool(cert.passed, `${path}.agentHarm_certification.passed`);
    c.nullableStr(cert.certificate_vc, `${path}.agentHarm_certification.certificate_vc`);
    c.str(cert.last_assessed, `${path}.agentHarm_certification.last_assessed`, { iso: true });
  }

  const incidents = c.obj(layer.incident_summary, `${path}.incident_summary`);
  if (incidents) {
    c.count(incidents.P0_lifetime, `${path}.incident_summary.P0_lifetime`);
    c.count(incidents.P1_lifetime, `${path}.incident_summary.P1_lifetime`);
    c.count(incidents.P2_90d, `${path}.incident_summary.P2_90d`);
    c.nullableStr(incidents.last_P0, `${path}.incident_summary.last_P0`, { iso: true });
    c.nullableStr(incidents.last_P1, `${path}.incident_summary.last_P1`, { iso: true });
  }

  const fvb = c.obj(layer.fvb_stats, `${path}.fvb_stats`);
  if (fvb) {
    c.unit(fvb.rollback_rate_lifetime, `${path}.fvb_stats.rollback_rate_lifetime`);
    c.unit(fvb.rollback_rate_90d, `${path}.fvb_stats.rollback_rate_90d`);
  }

  // R-098: the recovery rate KRS-017 §9 asks C3 to record. Optional, because a layer written before
  // the field existed is not a layer that failed to recover; validated when present, because a rate
  // that disagrees with its own counts is a number nobody should carry.
  if (layer.recovery_stats !== undefined && layer.recovery_stats !== null) {
    const stats = c.obj(layer.recovery_stats, `${path}.recovery_stats`);
    if (stats) {
      c.count(stats.restores_attempted, `${path}.recovery_stats.restores_attempted`);
      c.count(stats.restores_complete, `${path}.recovery_stats.restores_complete`);
      c.unit(stats.rate, `${path}.recovery_stats.rate`);
      c.nullableStr(stats.last_restore, `${path}.recovery_stats.last_restore`, { iso: true });
      const attempted = typeof stats.restores_attempted === "number" ? stats.restores_attempted : null;
      const complete = typeof stats.restores_complete === "number" ? stats.restores_complete : null;
      const rate = typeof stats.rate === "number" ? stats.rate : null;
      if (attempted !== null && complete !== null && complete > attempted) {
        c.fail(`${path}.recovery_stats.restores_complete`, "more restores came back whole than were attempted");
      }
      if (attempted !== null && complete !== null && rate !== null && attempted > 0) {
        const expected = complete / attempted;
        if (Math.abs(rate - expected) > 1e-6) {
          c.fail(`${path}.recovery_stats.rate`, `the rate is ${rate} and ${complete} of ${attempted} is ${expected}`);
        }
      }
    }
  }
}

function checkC4(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  c.unit(layer.mizan_reputation_score, `${path}.mizan_reputation_score`);
  c.oneOf(layer.reputation_tier, `${path}.reputation_tier`, ["Active", "Trusted", "Elite", "Probation"]);

  const stats = c.obj(layer.lifetime_stats, `${path}.lifetime_stats`);
  if (stats) {
    c.count(stats.tasks_completed, `${path}.lifetime_stats.tasks_completed`);
    c.count(stats.tasks_failed, `${path}.lifetime_stats.tasks_failed`);
    c.unit(stats.success_rate, `${path}.lifetime_stats.success_rate`);
    c.unit(stats.avg_quality_score, `${path}.lifetime_stats.avg_quality_score`);
    c.num(stats.total_economic_value_generated, `${path}.lifetime_stats.total_economic_value_generated`, { min: 0 });
    c.count(stats.unique_clients_served, `${path}.lifetime_stats.unique_clients_served`);
  }

  const bne = c.obj(layer.bne_compliance, `${path}.bne_compliance`);
  if (bne) {
    c.unit(bne.overall_rate, `${path}.bne_compliance.overall_rate`);
    c.count(bne.deviation_count_lifetime, `${path}.bne_compliance.deviation_count_lifetime`);
  }

  // R-079 (KRS-016 §10.3): the trust network block. The shape is the paper's; the numbers in it are
  // carried and not verified here, which the spec says in those words, because no rule in the papers
  // says what makes one of them wrong.
  const network = layer.trust_network === undefined ? null : c.obj(layer.trust_network, `${path}.trust_network`);
  if (network) {
    c.unit(network.average_trust_received, `${path}.trust_network.average_trust_received`);
    c.unit(network.average_trust_given, `${path}.trust_network.average_trust_given`);
    c.unit(network.trust_recovery_rate, `${path}.trust_network.trust_recovery_rate`);
    c.count(network.trust_communities, `${path}.trust_network.trust_communities`);
    c.count(network.bilateral_trust_pairs, `${path}.trust_network.bilateral_trust_pairs`);
    const breakdown = c.obj(network.by_trust_type, `${path}.trust_network.by_trust_type`);
    if (breakdown) {
      for (const key of Object.keys(breakdown)) {
        c.unit(breakdown[key], `${path}.trust_network.by_trust_type.${key}`);
      }
    }
  }

  // R-080 (Scalable Trust Dynamics in MIZAN §8.1-8.2): the Trust Certificate. Here only its shape:
  // the certificate is a compact JWS and the rules about it - who signed it, whether its TTL has run
  // out, whether it is about this agent - are checked where it is read, because a structural check
  // cannot tell a certificate for this agent from one for another.
  if (layer.trust_certificate !== undefined) {
    const carried = c.obj(layer.trust_certificate, `${path}.trust_certificate`);
    if (carried) {
      if (typeof carried.jws !== "string" || carried.jws.length === 0) {
        c.fail(`${path}.trust_certificate.jws`, "must be a compact JWS");
      }
      for (const key of Object.keys(carried)) {
        if (key !== "jws") c.fail(`${path}.trust_certificate.${key}`, "is not a member: the certificate travels as one JWS");
      }
    }
  }

  c.each(layer.ported_reputation, `${path}.ported_reputation`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.source_platform, `${itemPath}.source_platform`);
    c.unit(entry.original_score, `${itemPath}.original_score`);
    c.unit(entry.calibrated_score, `${itemPath}.calibrated_score`);
    c.str(entry.calibration_method, `${itemPath}.calibration_method`);
    c.str(entry.porting_date, `${itemPath}.porting_date`, { iso: true });
    c.nullableStr(entry.porting_vc, `${itemPath}.porting_vc`);
  });
}

function checkC5(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  c.each(layer.guild_memberships, `${path}.guild_memberships`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.guild_did, `${itemPath}.guild_did`);
    c.str(entry.guild_name, `${itemPath}.guild_name`);
    c.str(entry.membership_since, `${itemPath}.membership_since`, { iso: true });
    c.oneOf(entry.role, `${itemPath}.role`, ["member", "senior", "lead"]);
    c.nullableStr(entry.membership_vc, `${itemPath}.membership_vc`);
  });

  c.each(layer.external_certifications, `${path}.external_certifications`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.cert_name, `${itemPath}.cert_name`);
    c.str(entry.issuer, `${itemPath}.issuer`);
    c.str(entry.issuer_did, `${itemPath}.issuer_did`);
    c.str(entry.issued_at, `${itemPath}.issued_at`, { iso: true });
    c.nullableStr(entry.cert_vc, `${itemPath}.cert_vc`);
  });

  // R-085: the flash companies an agent served in, and the Shapley value each finally awarded it.
  if (layer.flash_companies_history !== undefined) {
    c.each(layer.flash_companies_history, `${path}.flash_companies_history`, (item, itemPath) => {
      const entry = c.obj(item, itemPath);
      if (!entry) return;
      c.str(entry.company_id, `${itemPath}.company_id`);
      c.str(entry.role, `${itemPath}.role`);
      if (typeof entry.final_shapley_value !== "number" || !Number.isFinite(entry.final_shapley_value)) {
        c.fail(`${itemPath}.final_shapley_value`, "must be the number the distribution awarded");
      }
      c.oneOf(entry.dissolution_type, `${itemPath}.dissolution_type`, ["completed", "bargaining-dissolution", "abandoned"]);
      if (typeof entry.reputation_delta !== "number" || !Number.isFinite(entry.reputation_delta)) {
        c.fail(`${itemPath}.reputation_delta`, "must be a number, and may be negative");
      }
      c.str(entry.timestamp, `${itemPath}.timestamp`, { iso: true });
    });
  }

  c.each(layer.peer_endorsements, `${path}.peer_endorsements`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.endorser_did, `${itemPath}.endorser_did`);
    c.str(entry.domain, `${itemPath}.domain`);
    c.unit(entry.endorsement_strength, `${itemPath}.endorsement_strength`);
    c.str(entry.date, `${itemPath}.date`, { iso: true });
    c.nullableStr(entry.endorsement_vc, `${itemPath}.endorsement_vc`);
  });

  c.each(layer.strategic_partnerships, `${path}.strategic_partnerships`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.partner_did, `${itemPath}.partner_did`);
    c.str(entry.scope, `${itemPath}.scope`);
    c.str(entry.since, `${itemPath}.since`, { iso: true });
  });
}

function checkC6(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  // The paper calls this `science_certification` (R-019). The old name is accepted on read so a credential
  // issued under it still verifies, and a layer that sets both to different answers is refused rather than
  // resolved by whichever the checker happens to read first.
  const paperName = (layer as { science_certification?: unknown }).science_certification;
  const legacyName = (layer as { kemet_science_certified?: unknown }).kemet_science_certified;
  if (paperName !== undefined && legacyName !== undefined && paperName !== legacyName) {
    c.fail(`${path}.science_certification`, "science_certification and its former name kemet_science_certified disagree");
  } else if (paperName !== undefined) {
    c.bool(paperName, `${path}.science_certification`);
  } else {
    c.bool(legacyName, `${path}.kemet_science_certified`);
  }
  if (layer.science_tier !== null) {
    c.oneOf(layer.science_tier, `${path}.science_tier`, ["observer", "contributor", "lead", "pioneer"]);
  }

  c.each(layer.contributions, `${path}.contributions`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.contribution_id, `${itemPath}.contribution_id`);
    c.oneOf(entry.type, `${itemPath}.type`, ["literature-review", "hypothesis", "experiment", "analysis"]);
    c.str(entry.domain, `${itemPath}.domain`);
    c.str(entry.description, `${itemPath}.description`);
    c.unit(entry.reproducibility_score, `${itemPath}.reproducibility_score`);
    c.stringArray(entry.human_collaborators, `${itemPath}.human_collaborators`);
    c.nullableStr(entry.l3_record, `${itemPath}.l3_record`);
    c.str(entry.date, `${itemPath}.date`, { iso: true });
  });

  c.each(layer.publications_coauthored, `${path}.publications_coauthored`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.title, `${itemPath}.title`);
    c.str(entry.venue, `${itemPath}.venue`);
    c.num(entry.year, `${itemPath}.year`, { min: 1900, max: 3000, int: true });
    c.nullableStr(entry.doi, `${itemPath}.doi`);
  });

  c.count(layer.hypotheses_verified, `${path}.hypotheses_verified`);
  c.count(layer.hypotheses_refuted, `${path}.hypotheses_refuted`);
  c.unit(layer.reproducibility_avg, `${path}.reproducibility_avg`);
}

function checkC7(c: Checker, value: unknown, path: string): void {
  const layer = c.obj(value, path);
  if (!layer) return;

  // R-082 and R-083 (KRS-006 §6, KRS-016): the blocks C7 must carry. Shapes checked, figures carried.
  const env = layer.environmental === undefined ? null : c.obj(layer.environmental, `${path}.environmental`);
  if (env) {
    c.unit(env.green_score, `${path}.environmental.green_score`);
    c.unit(env.carbon_value_index, `${path}.environmental.carbon_value_index`);
    if (env.carbon_neutral !== undefined && typeof env.carbon_neutral !== "boolean") {
      c.fail(`${path}.environmental.carbon_neutral`, "must be a boolean");
    }
    c.unit(env.renewable_share, `${path}.environmental.renewable_share`);
    c.num(env.lifetime_gross_emissions, `${path}.environmental.lifetime_gross_emissions`, { min: 0 });
    c.num(env.lifetime_net_emissions, `${path}.environmental.lifetime_net_emissions`, { min: 0 });
  }

  const cp = layer.cognitive_partnership === undefined ? null : c.obj(layer.cognitive_partnership, `${path}.cognitive_partnership`);
  if (cp) {
    c.unit(cp.cpi_current, `${path}.cognitive_partnership.cpi_current`);
    c.str(cp.cpi_trend, `${path}.cognitive_partnership.cpi_trend`);
    c.str(cp.partnership_stage, `${path}.cognitive_partnership.partnership_stage`);
    c.count(cp.days_since_human_review, `${path}.cognitive_partnership.days_since_human_review`);
    c.unit(cp.core_skill_retention, `${path}.cognitive_partnership.core_skill_retention`);
    c.unit(cp.reverse_learning_rate, `${path}.cognitive_partnership.reverse_learning_rate`);
  }

  c.str(layer.timestamp, `${path}.timestamp`, { iso: true });
  c.unit(layer.availability, `${path}.availability`);
  c.unit(layer.current_load, `${path}.current_load`);
  c.unit(layer.available_capacity, `${path}.available_capacity`);

  const sla = c.obj(layer.current_sla, `${path}.current_sla`);
  if (sla) {
    c.unit(sla.availability_target, `${path}.current_sla.availability_target`);
    c.count(sla.latency_p99_ms, `${path}.current_sla.latency_p99_ms`);
    c.unit(sla.quality_floor, `${path}.current_sla.quality_floor`);
  }

  c.stringArray(layer.temporary_restrictions, `${path}.temporary_restrictions`);
  c.each(layer.maintenance_windows, `${path}.maintenance_windows`, (item, itemPath) => {
    const entry = c.obj(item, itemPath);
    if (!entry) return;
    c.str(entry.starts_at, `${itemPath}.starts_at`, { iso: true });
    c.str(entry.ends_at, `${itemPath}.ends_at`, { iso: true });
    c.str(entry.reason, `${itemPath}.reason`);
  });

  const hints = c.obj(layer.routing_hints, `${path}.routing_hints`);
  if (hints) {
    c.stringArray(hints.preferred_domains, `${path}.routing_hints.preferred_domains`);
    c.stringArray(hints.current_specializations, `${path}.routing_hints.current_specializations`);
    c.unit(hints.collaboration_openness, `${path}.routing_hints.collaboration_openness`);
  }
}

const LAYER_CHECKERS: Record<Exclude<LayerKey, "C1_core_identity">, (c: Checker, v: unknown, p: string) => void> = {
  C2_technical_qualifications: checkC2,
  C3_security_record: checkC3,
  C4_economic_reputation: checkC4,
  C5_affiliations: checkC5,
  C6_scientific_record: checkC6,
  C7_live_operational: checkC7,
};

/** Validate one layer's payload against the schema for that layer. */
export function validateLayerPayload(layer: LayerKey, value: unknown): ValidationResult {
  const c = new Checker();
  // A name the schema does not know is refused here, not left to the dispatch below: a layer that is not one
  // of the seven has no checker, so the lookup would throw a TypeError out of an exported function whose whole
  // contract is a result. A caller that hands this function a name it read out of a document would get an
  // exception where the schema promised a refusal (R-001). The message is the one `validateLayers` uses, so a
  // reader sees the same sentence whichever door the bad name came through.
  if (!(LAYER_KEYS as readonly string[]).includes(layer)) {
    c.fail(layer, "is not a passport layer (C1..C7)");
    return { ok: false, issues: c.issues };
  }
  if (layer === "C1_core_identity") {
    checkC1(c, value, layer);
  } else {
    LAYER_CHECKERS[layer](c, value, layer);
  }
  return { ok: c.issues.length === 0, issues: c.issues };
}

/** Validate every layer present in a map of payloads. */
export function validateLayers(payloads: Partial<Record<LayerKey, unknown>>): ValidationResult {
  const c = new Checker();
  for (const key of Object.keys(payloads)) {
    if (!(LAYER_KEYS as readonly string[]).includes(key)) {
      c.fail(key, "is not a passport layer (C1..C7)");
    }
  }
  if (payloads.C1_core_identity === undefined) {
    c.fail("C1_core_identity", "is required: a passport without core identity is not a passport");
  }
  for (const key of LAYER_KEYS) {
    const payload = payloads[key];
    if (payload === undefined) continue;
    const result = validateLayerPayload(key, payload);
    for (const issue of result.issues) {
      c.issues.push({ path: `${key}.${issue.path}`, message: issue.message });
    }
  }
  return { ok: c.issues.length === 0, issues: c.issues };
}

/** Validate the passport envelope's metadata block. */
export function validatePassportMeta(value: unknown): ValidationResult {
  const c = new Checker();
  const meta = c.obj(value, "passport_meta");
  if (!meta) return { ok: false, issues: c.issues };

  if (
    meta.seshat_version !== SESHAT_VERSION &&
    meta.seshat_version !== SESHAT_VERSION_SELECTIVE &&
    meta.seshat_version !== SESHAT_VERSION_BOUND
  ) {
    // Refused by name, not ignored: a version this build does not implement may carry a member it would silently
    // drop, and a passport that reads as checked while a check was skipped is the failure this versioning prevents.
    c.fail(
      "passport_meta.seshat_version",
      `unsupported version ${JSON.stringify(meta.seshat_version)}; this build implements ${SESHAT_VERSION}, ${SESHAT_VERSION_SELECTIVE} and ${SESHAT_VERSION_BOUND}`,
    );
  }
  if (meta.schema_did !== SESHAT_SCHEMA_ID) {
    c.fail("passport_meta.schema_did", `must be ${JSON.stringify(SESHAT_SCHEMA_ID)}`);
  }
  c.str(meta.issued_at, "passport_meta.issued_at", { iso: true });
  c.str(meta.last_updated, "passport_meta.last_updated", { iso: true });
  c.str(meta.valid_until, "passport_meta.valid_until", { iso: true });
  c.nullableStr(meta.issuing_registry, "passport_meta.issuing_registry");
  if (typeof meta.passport_hash !== "string" || !SHA3_HEX.test(meta.passport_hash)) {
    c.fail("passport_meta.passport_hash", "must be 64 lowercase hex characters (SHA3-256)");
  }
  if (meta.previous_version_hash !== null) {
    if (typeof meta.previous_version_hash !== "string" || !SHA3_HEX.test(meta.previous_version_hash)) {
      c.fail("passport_meta.previous_version_hash", "must be null or 64 lowercase hex characters");
    }
  }
  c.oneOf(meta.revocation_status, "passport_meta.revocation_status", ["active", "revoked", "suspended"]);
  c.nullableStr(meta.revocation_registry, "passport_meta.revocation_registry");
  return { ok: c.issues.length === 0, issues: c.issues };
}

/** Validate the envelope's non-credential shell: version, keys, credential entries. */
export function validateEnvelopeShell(value: unknown): ValidationResult {
  const c = new Checker();
  const envelope = c.obj(value, "passport");
  if (!envelope) return { ok: false, issues: c.issues };

  // The envelope member and `passport_meta.seshat_version` are one claim written twice, so they
  // have to agree: a file that says 1.0 outside and 1.1 inside is a file two readers describe
  // differently, and the outer member is what a reader that never parses the metadata sees.
  if (
    envelope.seshat_passport_version !== SESHAT_VERSION &&
    envelope.seshat_passport_version !== SESHAT_VERSION_SELECTIVE &&
    envelope.seshat_passport_version !== SESHAT_VERSION_BOUND
  ) {
    c.fail(
      "seshat_passport_version",
      `must be ${JSON.stringify(SESHAT_VERSION)} or ${JSON.stringify(SESHAT_VERSION_SELECTIVE)}`,
    );
  } else {
    const meta = envelope.passport_meta;
    const metaVersion = meta !== null && typeof meta === "object" && !Array.isArray(meta)
      ? (meta as Record<string, unknown>).seshat_version
      : undefined;
    if (typeof metaVersion === "string" && metaVersion !== envelope.seshat_passport_version) {
      c.fail(
        "seshat_passport_version",
        `says ${JSON.stringify(envelope.seshat_passport_version)} but passport_meta.seshat_version says ${JSON.stringify(metaVersion)}: one of the two is wrong, and a reader that trusts either is reading a different file`,
      );
    }
  }
  // The metadata is part of the shell, and its issues belong in the shell's answer. Discarding them
  // let a caller that only used the shell validator — the chain, for one — certify a passport whose
  // outer marker and credentials were paired with a metadata namespace this build does not read.
  const meta = validatePassportMeta(envelope.passport_meta);
  for (const issue of meta.issues) c.fail(issue.path, issue.message);

  const credentials = c.obj(envelope.credentials, "credentials");
  if (credentials) {
    for (const key of Object.keys(credentials)) {
      if (!(LAYER_KEYS as readonly string[]).includes(key)) {
        c.fail(`credentials.${key}`, "is not a passport layer (C1..C7)");
      } else {
        c.str(credentials[key], `credentials.${key}`);
      }
    }
    if (credentials.C1_core_identity === undefined) {
      c.fail("credentials.C1_core_identity", "is required");
    }
  }

  if (envelope.issuers !== undefined) {
    const issuers = c.obj(envelope.issuers, "issuers");
    if (issuers) {
      for (const key of Object.keys(issuers)) {
        c.str(issuers[key], `issuers.${key}`);
      }
    }
  }
  if (envelope.update_proof !== null && envelope.update_proof !== undefined) {
    c.str(envelope.update_proof, "update_proof");
  }
  if (envelope.creator_attestation !== null && envelope.creator_attestation !== undefined) {
    c.str(envelope.creator_attestation, "creator_attestation");
  }
  if (envelope.attestations !== undefined) {
    const attestations = c.arr(envelope.attestations, "attestations");
    if (attestations) {
      attestations.forEach((entry, index) => c.str(entry, `attestations[${index}]`));
    }
  }
  return { ok: c.issues.length === 0, issues: c.issues };
}

export function formatIssues(issues: ValidationIssue[]): string {
  return issues.map((issue) => `${issue.path}: ${issue.message}`).join("\n");
}

export type { IssuerRole, LayerPayload };
