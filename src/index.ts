// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Open Agent Passport — reference implementation (v0.3).
 *
 * A passport is a set of layer credentials: each of the seven identity layers is signed
 * by the party KRS-006 assigns to it, so a verifier can tell a claim the agent makes about
 * itself from a claim someone else attested. The subject is a `did:pangea` identifier
 * derived from entropy, which stays fixed while its three keys rotate.
 *
 *   import { generateAgentIdentity, assemblePassport, verifyPassport } from "open-agent-passport";
 */

export * from "./types.js";
export { canonicalize, hashOf, sha256Hex, sha3_256Hex } from "./canonical.js";
export {
  base58btcDecode,
  base58btcEncode,
  didFromEntropy,
  isDid,
  isDidPangea,
  keyFragment,
  keyIdFor,
  keyTypeFor,
  multibaseToPublicKey,
  parseKeyId,
  publicJwkFromMultibase,
  publicKeyToMultibase,
  roleOfFragment,
} from "./didpangea.js";
export {
  generateAgentIdentity,
  identityFromFile,
  keyFileFromIdentity,
  KEY_FILE_VERSION,
  newKeyPair,
  type AgentKeyFile,
} from "./keys.js";
export {
  DID_CONTEXTS,
  DID_METHOD,
  didDocumentFromC1,
  didDocumentSigningInput,
  didDocumentUrl,
  FileDidSource,
  findVerificationMethod,
  HttpDidSource,
  MemoryDidSource,
  methodSpecificId,
  METHOD_SPECIFIC_ID,
  PangeaResolver,
  verifyDidDocument,
  type BuildDidDocumentOptions,
  type DidDocument,
  type DidDocumentMetadata,
  type DidDocumentProof,
  type DidDocumentVerdict,
  type DidResolutionError,
  type DidResolutionMetadata,
  type DidResolutionResult,
  type DidService,
  type DidSource,
  type DidVerificationMethod,
  type HttpDidSourceOptions,
  type ResolverOptions,
} from "./didresolver.js";
export {
  describeTrust,
  MANDATED_ROLES,
  STRONG_LAYERS,
  TRUST_RANK,
  trustLevelFor,
  trustOutranks,
} from "./layers.js";
export { currentKey, findKey, roleForKeyId, rotateKey, type RotateOptions, type RotationResult } from "./identity.js";
export {
  assemblePassport,
  decodeCredentialHeader,
  decodeLayerCredential,
  DEFAULT_VALIDITY_SECONDS,
  issueLayerCredential,
  PassportError,
  passportHashFrom,
  renewPassport,
  signCreatorAttestation,
  signUpdateProof,
  type AssembleOptions,
  type IssueLayerOptions,
  type LayerInput,
  type RenewOptions,
} from "./issue.js";
export {
  formatIssues,
  validateEnvelopeShell,
  validateLayerPayload,
  validateLayers,
  validatePassportMeta,
  type ValidationIssue,
  type ValidationResult,
} from "./schema.js";
export {
  addRevocation,
  checkRevocation,
  emptyRevocationList,
  parseRevocationList,
  REVOCATION_LIST_TYPE,
  RevocationListError,
  type RevocationEntry,
  type RevocationList,
  type RevocationVerdict,
} from "./revocation.js";
export {
  LIVE_FRESHNESS_SECONDS,
  verifyPassport,
  type CheckResult,
  type CheckStatus,
  type LayerVerdict,
  type Strength,
  type VerifyOptions,
  type VerifyResult,
  type VerifyStatus,
} from "./verify.js";
export {
  agreementIdFor,
  AGREEMENT_ID_PREFIX,
  attachAttestation,
  attestationTrust,
  cardsFromPassports,
  COMPLETION_ATTESTATION_TYPE,
  createWorkAgreement,
  decodeCompletionAttestation,
  DEFAULT_ATTESTATION_VALIDITY_SECONDS,
  describeAttestationTrust,
  issueCompletionAttestation,
  signWorkAgreement,
  summarizeWorkRecord,
  validateWorkTerms,
  verifyCompletionAttestation,
  verifyWorkAgreement,
  WORK_AGREEMENT_TYPE,
  WORK_VERSION,
  type AgreementSignature,
  type AttachAttestationOptions,
  type AgreementVerdict,
  type AttestationVerdict,
  type CompletionAttestationPayload,
  type CompletionOutcome,
  type IssueCompletionOptions,
  type SignAgreementOptions,
  type VerifyAttestationOptions,
  type WorkAgreement,
  type WorkKeyContext,
  type WorkPrice,
  type WorkRecordVerdict,
  type WorkTerms,
} from "./work.js";
export { formatVerifyReport, summarize, trustTable } from "./report.js";
export {
  bitAt,
  ChainStatusListFetcher,
  checkStatusEntry,
  DEFAULT_STATUS_LIST_SIZE,
  DEFAULT_STATUS_LIST_VALIDITY_SECONDS,
  decodeBitstring,
  decodeStatusListCredential,
  encodeBitstring,
  FileStatusListFetcher,
  HttpStatusListFetcher,
  issueStatusListCredential,
  MemoryStatusListFetcher,
  revokedIndexes,
  revokeInList,
  setBit,
  statusEntry,
  statusListFileName,
  STATUS_ENTRY_TYPE,
  STATUS_LIST_TYPE,
  STATUS_PURPOSE,
  verifyStatusListCredential,
  type BitstringStatusListCredentialPayload,
  type CheckStatusOptions,
  type DecodedStatusList,
  type IssueStatusListOptions,
  type StatusCheckResult,
  type StatusListEntry,
  type StatusListFetcher,
  type StatusListKeyContext,
  type StatusListVerdict,
  type StatusState,
} from "./statuslist.js";
export {
  SAMPLE_CARTOGRAPHER,
  SAMPLE_COURIER,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  sampleC5,
  sampleC6,
  sampleC7,
  type SampleProfile,
} from "./sample.js";
