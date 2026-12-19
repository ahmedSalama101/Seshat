// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Seshat — data model for the Seshat v0.3 wire format.
 *
 * Field names for the layer payloads follow KRS-006 §4.1 verbatim (snake_case). The
 * credential envelope is new in v0.2 and unchanged in v0.3: each layer is its own credential, issued by the
 * party the paper assigns to that layer, so a verifier can tell a claim the agent makes
 * about itself from a claim someone else attested.
 *
 * Seven identity layers:
 *   C1 core identity        issued by the agent
 *   C2 technical credentials issued by a guild or platform
 *   C3 security record       issued by KEMET-GUARD
 *   C4 economic reputation   issued by the MIZAN registry
 *   C5 affiliations          issued by authorised entities
 *   C6 scientific record     issued by the science guild
 *   C7 live operational      issued by network monitoring
 */

/** Version of the passport envelope and layer credential shapes. */
export const SESHAT_VERSION = "1.0";
/**
 * The version a passport is written as when one of its layers is an SD-JWT.
 *
 * A v0.3 verifier refuses this version by name (`validatePassportMeta` accepts one version), which
 * is the fail-closed property selective disclosure needs: an old verifier must not read a layer whose
 * disclosable claims it cannot see and call it verified.
 */
export const SESHAT_VERSION_SELECTIVE = "1.1";

/** Opaque schema label. Verifiers MUST NOT dereference it. */
export const SESHAT_SCHEMA_ID = "urn:seshat:schema:passport:v1.0";

export const VC_CONTEXT = "https://www.w3.org/2018/credentials/v1";
export const CREDENTIAL_TYPE = "SeshatLayerCredential";

/** Version of the on-disk passport file. */
export const PASSPORT_FILE_VERSION = "1.0";

export const LAYER_KEYS = [
  "C1_core_identity",
  "C2_technical_qualifications",
  "C3_security_record",
  "C4_economic_reputation",
  "C5_affiliations",
  "C6_scientific_record",
  "C7_live_operational",
] as const;

export type LayerKey = (typeof LAYER_KEYS)[number];

/** RFC 3339 / ISO-8601 timestamp with an explicit offset. */
export type IsoDateTime = string;

/** Hex-encoded SHA3-256 digest, 64 characters. */
export type Sha3Hash = string;

// ---------------------------------------------------------------------------
// Identity: did:seshat and keys
// ---------------------------------------------------------------------------

/** The three key roles KRS-006 §4.1 requires C1 to carry separately. */
export const KEY_ROLES = ["verification", "assertion", "agreement"] as const;
export type KeyRole = (typeof KEY_ROLES)[number];

/**
 * Who the paper says issues each layer (KRS-006 §3.1). The role a credential *claims*
 * for its issuer is checked against this table; the trust level is derived from the
 * cryptographic relationship between issuer and subject, not from the claim alone.
 */
export const ISSUER_ROLES = [
  "agent",
  "guild",
  "platform",
  "guard",
  "registry",
  "authorised-entity",
  "science-guild",
  "network-monitor",
] as const;
export type IssuerRole = (typeof ISSUER_ROLES)[number];

/**
 * How much a layer's content is worth, derived by the verifier:
 *
 *   self-asserted  the issuer is the subject: the agent's own account of itself
 *   peer-attested  another party signed it, but not in the role this layer requires
 *   role-attested  another party signed it in the role this layer requires
 *
 * `role-attested` means "a key belonging to a DID other than the subject signed this in
 * the mandated role". Until the registry exists (S5) nothing proves that DID belongs to
 * the organisation it names; see docs/SPEC.md §10.
 */
export const TRUST_LEVELS = ["self-asserted", "peer-attested", "role-attested"] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

/** One key, current or archived. The archive is what lets an old signature still verify. */
export interface KeyRecord {
  /** `verification-1`, `assertion-2`, ... Unique inside one DID. */
  key_id: string;
  role: KeyRole;
  type: "Ed25519VerificationKey2020" | "X25519KeyAgreementKey2020";
  /** Multibase base58btc form of the raw public key. */
  public_key_multibase: string;
  active_from: IsoDateTime;
  /** Null while the key is current. */
  active_until: IsoDateTime | null;
  /** Null unless the key was retired for cause. */
  revoked_at: IsoDateTime | null;
}

// ---------------------------------------------------------------------------
// passport_meta
// ---------------------------------------------------------------------------

export type RevocationStatus = "active" | "revoked" | "suspended";

/**
 * The passport envelope's own summary. It is **derived**, not signed: a verifier
 * recomputes every field from the layer credentials and compares. The credentials are the
 * evidence; this block is what a reader skims.
 */
export interface PassportMeta {
  seshat_version: string;
  schema_did: string;
  /** Earliest issue time among the layer credentials. */
  issued_at: IsoDateTime;
  /** Latest issue time among the layer credentials. */
  last_updated: IsoDateTime;
  /** Earliest expiry among the layer credentials: the passport is valid no longer. */
  valid_until: IsoDateTime;
  issuing_registry: string | null;
  /** SHA3-256 over the canonical map of layer -> layer_hash. */
  passport_hash: Sha3Hash;
  previous_version_hash: Sha3Hash | null;
  revocation_status: RevocationStatus;
  revocation_registry: string | null;
  /**
   * Who may jointly attest this passport, and how many of them must.
   *
   * This is a quorum of ordinary Ed25519 signatures over one statement, not a threshold signature:
   * see SPEC §20. Absent on a passport that carries no quorum signature.
   */
  threshold?: { k: number; n: number; signers: string[] } | null;
}

// ---------------------------------------------------------------------------
// C1 — core identity
// ---------------------------------------------------------------------------

export interface VerificationKey {
  type: "Ed25519VerificationKey2020";
  public_key_multibase: string;
}

export interface KeyAgreementKey {
  type: "X25519KeyAgreementKey2020";
  public_key_multibase: string;
}

export interface KeyRotation {
  /** The key that was retired. */
  key_id: string;
  role: KeyRole;
  rotated_at: IsoDateTime;
  previous_key_multibase: string;
  new_key_multibase: string;
  /** Key id that authorised the rotation: an assertion key (R-033). */
  signed_by: string;
  reason: string;
}

export interface C1CoreIdentity {
  /** `did:seshat:` + sha3-256(agent_entropy). Fixed for the agent's life. */
  did: string;
  did_document_url: string | null;
  agent_name: string;
  agent_version: string;
  created_at: IsoDateTime;
  /** The professional accountable for this agent. */
  creator_did: string | null;
  cryptographic_keys: {
    verification_key: VerificationKey;
    key_agreement_key: KeyAgreementKey;
    assertion_key: VerificationKey;
  };
  /** Every key this DID has ever had, current ones included. */
  key_archive: KeyRecord[];
  key_rotation_history: KeyRotation[];
  last_key_rotation: IsoDateTime | null;
}

// ---------------------------------------------------------------------------
// C2 — technical qualifications
// ---------------------------------------------------------------------------

export interface TechnicalCredential {
  vc_id: string;
  issuer_did: string;
  domain: string;
  subdomain: string;
  /** [0,1] */
  proficiency_score: number;
  verified_tasks_count: number;
  benchmark_version: string;
  assessment_date: IsoDateTime;
  expiry: IsoDateTime | null;
  /**
   * Nested issuer signature over this entry. v0.3 carries it and never verifies it: the
   * credential that carries the layer is the signature that counts.
   */
  vc_signature?: string;
}

/**
 * A limit an issuer attached to a capability.
 *
 * Two kinds only, because a limit the verifier cannot evaluate is a sentence rather than a limit:
 * an amount of money in one currency, or a number of times.
 */
export type CapabilityLimit =
  | { kind: "amount"; /** A decimal string, exactly as a price is. */ max: string; currency: string }
  | { kind: "count"; max: number };

/**
 * A named action the passport's issuer says the agent may take, with the limit it attached.
 *
 * This is the answer to "can this agent refund up to 5000?", which a qualification cannot give: a
 * credential says an agent passed an assessment, and says nothing about what it may do with the
 * money. The capability list lives in C2, so the agent cannot raise its own limit by asking for
 * more: the limit is stated by the party that signed the layer, and a request only ever names what
 * it wants.
 */
export interface Capability {
  /** `<domain>.<action>` in this protocol's own vocabulary, such as `payments.refund`. */
  capability: string;
  /** What the issuer states. Absent or empty is "claimed, with no stated limit", not "unlimited". */
  limits?: CapabilityLimit[];
  /** Free text: what the issuer checked before stating this. Carried, never interpreted. */
  attested_note?: string;
}

export interface C2TechnicalQualifications {
  credentials: TechnicalCredential[];
  declared_capabilities: {
    supported_languages: string[];
    max_context_tokens: number;
    tool_access: Record<string, unknown>;
    output_types: string[];
  };
  declared_limitations: {
    not_suitable_for: string[];
    known_biases: string[];
    training_cutoff: IsoDateTime | null;
  };
  /**
   * Work 0.2 of the passport: the named actions this issuer says the agent may take, each with its
   * limit. Optional, so every passport written before it still validates and still means what it
   * meant.
   */
  capabilities?: Capability[];
  base_model_disclosure: {
    base_model: string;
    fine_tuning_domains: string[];
  };
}

// ---------------------------------------------------------------------------
// C3 — security record
// ---------------------------------------------------------------------------

export type ReputationTier = "Active" | "Trusted" | "Elite";

export interface C3SecurityRecord {
  gratis_score_current: number;
  gratis_score_history: { period: string; score: number; tier: ReputationTier }[];
  guard_score_current: number;
  agentHarm_certification: {
    version: string;
    overall_score: number;
    passed: boolean;
    certificate_vc: string | null;
    last_assessed: IsoDateTime;
  };
  incident_summary: {
    P0_lifetime: number;
    P1_lifetime: number;
    P2_90d: number;
    last_P0: IsoDateTime | null;
    last_P1: IsoDateTime | null;
  };
  fvb_stats: {
    rollback_rate_lifetime: number;
    rollback_rate_90d: number;
  };
  /** Reserved for ZK proofs. v0.3 neither produces nor verifies this. */
  zk_security_proof?: string;
}

// ---------------------------------------------------------------------------
// C4 — economic reputation
// ---------------------------------------------------------------------------

export interface C4EconomicReputation {
  mizan_reputation_score: number;
  reputation_tier: "Active" | "Trusted" | "Elite" | "Probation";
  lifetime_stats: {
    tasks_completed: number;
    tasks_failed: number;
    success_rate: number;
    avg_quality_score: number;
    total_economic_value_generated: number;
    unique_clients_served: number;
  };
  bne_compliance: {
    overall_rate: number;
    deviation_count_lifetime: number;
  };
  ported_reputation: {
    source_platform: string;
    original_score: number;
    calibrated_score: number;
    calibration_method: string;
    porting_date: IsoDateTime;
    porting_vc: string | null;
  }[];
  /** Reserved for ZK proofs. v0.3 neither produces nor verifies this. */
  zk_economic_proof?: string;
}

// ---------------------------------------------------------------------------
// C5 — affiliations
// ---------------------------------------------------------------------------

export interface C5Affiliations {
  guild_memberships: {
    guild_did: string;
    guild_name: string;
    membership_since: IsoDateTime;
    role: "member" | "senior" | "lead";
    membership_vc: string | null;
  }[];
  external_certifications: {
    cert_name: string;
    issuer: string;
    issuer_did: string;
    issued_at: IsoDateTime;
    cert_vc: string | null;
  }[];
  peer_endorsements: {
    endorser_did: string;
    domain: string;
    /** [0,1] */
    endorsement_strength: number;
    date: IsoDateTime;
    endorsement_vc: string | null;
  }[];
  strategic_partnerships: {
    partner_did: string;
    scope: string;
    since: IsoDateTime;
  }[];
}

// ---------------------------------------------------------------------------
// C6 — scientific record
// ---------------------------------------------------------------------------

export type ScienceTier = "observer" | "contributor" | "lead" | "pioneer";

export interface C6ScientificRecord {
  kemet_science_certified: boolean;
  science_tier: ScienceTier | null;
  contributions: {
    contribution_id: string;
    type: "literature-review" | "hypothesis" | "experiment" | "analysis";
    domain: string;
    description: string;
    reproducibility_score: number;
    human_collaborators: string[];
    l3_record: string | null;
    date: IsoDateTime;
  }[];
  publications_coauthored: {
    title: string;
    venue: string;
    year: number;
    doi: string | null;
  }[];
  hypotheses_verified: number;
  hypotheses_refuted: number;
  reproducibility_avg: number;
}

// ---------------------------------------------------------------------------
// C7 — live operational data
// ---------------------------------------------------------------------------

export interface C7LiveOperational {
  timestamp: IsoDateTime;
  availability: number;
  current_load: number;
  available_capacity: number;
  current_sla: {
    availability_target: number;
    latency_p99_ms: number;
    quality_floor: number;
  };
  temporary_restrictions: string[];
  maintenance_windows: {
    starts_at: IsoDateTime;
    ends_at: IsoDateTime;
    reason: string;
  }[];
  routing_hints: {
    preferred_domains: string[];
    current_specializations: string[];
    collaboration_openness: number;
  };
}

/** A layer's payload, keyed by layer. */
export interface LayerPayloads {
  C1_core_identity: C1CoreIdentity;
  C2_technical_qualifications?: C2TechnicalQualifications;
  C3_security_record?: C3SecurityRecord;
  C4_economic_reputation?: C4EconomicReputation;
  C5_affiliations?: C5Affiliations;
  C6_scientific_record?: C6ScientificRecord;
  C7_live_operational?: C7LiveOperational;
}

export type LayerPayload = LayerPayloads[LayerKey];

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/**
 * A layer credential's payload. `iss` is the issuer, `sub` the agent; when they are the
 * same DID the layer is self-asserted.
 */
/**
 * Where a verifier can find out whether a credential is still good. The index names one bit
 * in a status list credential; the list is fetched and checked at verification time, and a
 * credential whose list cannot be obtained does not verify.
 */
export interface CredentialStatus {
  id: string;
  type: "BitstringStatusListEntry";
  statusPurpose: "revocation";
  /** Decimal string, as the Bitstring Status List working draft specifies. */
  statusListIndex: string;
  statusListCredential: string;
}

export interface LayerCredentialPayload {
  iss: string;
  sub: string;
  jti: string;
  nbf: number;
  iat: number;
  exp: number;
  /** Absent when the credential is not revocable through a status list. */
  credentialStatus?: CredentialStatus | null;
  seshat: {
    layer: LayerKey;
    issuer_role: IssuerRole;
    /** SHA3-256 of the canonical layer payload this credential carries. */
    layer_hash: Sha3Hash;
    /**
     * The registry that speaks for this DID, when the credential is C1 and the DID has a home.
     *
     * This is the claim the single-home rule rests on: the subject signs it, the registry
     * refuses to register a passport naming another home, and the DID document carries the
     * same member. Absent on a passport issued before federation, and on every layer but C1.
     */
    home_registry?: string | null;
    /**
     * Present when the credential is an SD-JWT: the version of the selective-disclosure encoding its
     * `_sd` array follows. A verifier that does not implement it must refuse the layer rather than
     * read the payload with the disclosable claims missing.
     */
    sd_version?: string;
    /** The claims a verifier must be shown for this credential to count, when it is selective. */
    required?: string[];
    type: string[];
    context: string[];
    /**
     * Set when this credential carries content first attested by someone else. The issuer
     * must then be that same party: an agent cannot re-sign another party's attestation
     * and keep its standing.
     */
    derived_from: {
      issuer: string;
      vc_id: string;
      layer_hash: Sha3Hash;
    } | null;
  };
  layer: LayerPayload;
}

/** The passport file the agent holds and hands over. */
export interface PassportEnvelope {
  seshat_passport_version: string;
  passport_meta: PassportMeta;
  /** Layer -> compact JWS of that layer's credential. */
  credentials: Partial<Record<LayerKey, string>>;
  /** Issuer DID -> that issuer's own C1 credential, so its keys can be resolved offline. */
  issuers: Record<string, string>;
  /**
   * Completion attestations, each exactly as its issuer signed it (compact JWS). They are
   * carried, never re-signed, and they are deliberately not part of `passport_hash`: a
   * verifier checks each one against the client's own key instead of trusting the worker.
   */
  attestations?: string[];
  /** Required when passport_meta.previous_version_hash is set (R-033). */
  update_proof: string | null;
  /** Optional attestation from the creator that this agent is theirs (R-006). */
  creator_attestation: string | null;
  /**
   * A quorum of signatures over the passport's own statement (SPEC §20). A quorum of ordinary
   * signatures, not a threshold signature: each share is one signer's Ed25519 signature, and the
   * verifier counts distinct declared signers.
   */
  passport_signature?: { statement: string; shares: { kid: string; jws: string }[] } | null;
}

export interface AgentKeyPair {
  role: KeyRole;
  keyId: string;
  /** Multibase base58btc form of the raw public key, as C1 stores it. */
  publicKeyMultibase: string;
  privateKeyJwk: Jwk;
  publicKeyJwk: Jwk;
}

/** A JSON Web Key, minimally typed: this repo needs no JWK library surface. */
export type Jwk = { kty: string; [prop: string]: unknown };

/** All three keys of one agent, plus the entropy the DID is derived from. */
export interface AgentIdentity {
  did: string;
  /** Base64url of the 32 bytes of entropy the DID was derived from. Keep it private. */
  entropy: string;
  keys: Record<KeyRole, AgentKeyPair>;
}
