// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Seshat — reference implementation of the Seshat v0.3 wire format.
 *
 * A passport is a set of layer credentials: each of the seven identity layers is signed
 * by the party KRS-006 assigns to it, so a verifier can tell a claim the agent makes about
 * itself from a claim someone else attested. The subject is a `did:seshat` identifier
 * derived from entropy, which stays fixed while its three keys rotate.
 *
 *   import { generateAgentIdentity, assemblePassport, verifyPassport } from "seshat";
 */

export * from "./types.js";
export {
  assertSubDelegation,
  DELEGATED_ACTION_TYP,
  DELEGATION_GRANT_TYP,
  DELEGATION_LAYERS,
  issueDelegatedAction,
  issueDelegationGrant,
  LocalActionLog,
  readDelegationGrant,
  verifyDelegatedAction,
  verifyDelegationGrant,
} from "./delegation.js";
export type {
  ActionLogEntry,
  DelegatedActionClaims,
  DelegatedActionVerdict,
  DelegationGrantClaims,
  DelegationLayer,
  DelegationRevocation,
  GrantVerdict,
  Permission,
} from "./delegation.js";
export {
  expertiseAt,
  issueTedAttestation,
  TED_ATTESTATION_TYP,
  TED_SCHEME_V1,
  verifyTedAttestation,
} from "./ted.js";
export type { ExpertiseInputs, TedAttestationClaims, TedScheme, TedVerdict } from "./ted.js";
export { dynamicShapley, flashCompanyEntry, MAX_EXACT_MEMBERS, shapleyDistribution } from "./flash-company.js";
export type { CharacteristicFunction, CompanyInterval, DissolutionOptions, FlashCompanyRecord, ShapleyOptions } from "./flash-company.js";
export { COVERAGE_THRESHOLD, measureCoverage } from "./coverage.js";
export type { CoverageReport, CoveredAgent } from "./coverage.js";
export { checkLaunch, PRICE_DEPTH_LADDER, requiredDepth, VERIFICATION_DEPTHS } from "./launch-gate.js";
export type { CreatorVerification, Endorsement, LaunchPlan, LaunchVerdict, VerificationDepth } from "./launch-gate.js";
export { degradationPlan, P0_OFFLINE_GUARANTEES, P0_SERVICE_DEPENDENT } from "./degraded.js";
export type { DegradationInput, DegradationPlan, VerificationMode } from "./degraded.js";
export { checkSuccession, SUCCESSION_MEMORY_LAYERS, SUCCESSION_OBJECTION_SECONDS } from "./succession.js";
export type { ProfessionalConsent, SuccessionMemoryLayer, SuccessionPlan, SuccessionVerdict } from "./succession.js";
export {
  checkMtpReport,
  MTP_BLOCKS,
  MTP_REQUIRED_LEAVES,
  previousQuarter,
  quarterOf,
  transparencyObligation,
} from "./transparency.js";
export type { MtpBlock, TransparencyCheck, TransparencyObligation } from "./transparency.js";
export {
  propagationTiming,
  REVOCATION_PROPAGATION_SECONDS,
  RevocationFeed,
} from "./revocation-feed.js";
export type { FeedEntry, FeedHead, PropagationTiming } from "./revocation-feed.js";
export { checkSpecialisation, declareSpecialisation } from "./specialisation.js";
export type {
  SpecialisationCheckOptions,
  SpecialisationVerdict,
  UnsupportedDomain,
} from "./specialisation.js";
export { charter, referenceGuild } from "./guild.js";
export type {
  C2Declarations,
  Charter,
  CharterRequest,
  GuildAssessment,
  GuildPolicy,
  ReferenceGuild,
} from "./guild.js";
export {
  canIssueIndependentClaims,
  checkInteroperability,
  equivalenceCoefficient,
  federationTier,
  initialReputation,
  MAX_DP_EPSILON,
  MAX_ONTOLOGY_GAP,
  ontologyGap,
  tierCarries,
  W3C_CREDENTIAL_FORMATS,
} from "./interoperability.js";
export type {
  ConditionRead,
  InteroperabilityVerdict,
  NetworkStanding,
  PlatformDeclaration,
  PlatformIdentity,
} from "./interoperability.js";
export {
  PARTNERS,
  readAccord,
  readGratis,
  readMizan,
  readPartnerRecord,
} from "./partner-readers.js";
export type { Partner, PartnerView } from "./partner-readers.js";
export {
  answerDeviceChallenge,
  DEVICE_ASSERTION_TYP,
  DEVICE_BINDING_TYP,
  DEVICE_KEY_TAG,
  DEVICE_KEY_TAG_FIELD,
  deviceKeyHash,
  issueDeviceBinding,
  verifyDeviceAssertion,
  verifyDeviceBinding,
} from "./device-binding.js";
export type {
  AuthenticatorCredential,
  DeviceAssertionClaims,
  DeviceBindingClaims,
  DeviceBindingVerdict,
  IssueDeviceBindingOptions,
  VerifyDeviceAssertionOptions,
  VerifyDeviceBindingOptions,
} from "./device-binding.js";
export {
  claimsInSet,
  DISCLOSURE_SETS,
  disclosureSetFor,
  PRIVATE_CLAIMS,
  PUBLIC_CLAIMS,
  refusePrivateDisclosure,
  refusePrivateDisclosures,
  whyPrivate,
} from "./disclosure-policy.js";
export type { DisclosureSet } from "./disclosure-policy.js";
export {
  ASSET_VALUE_TIER_MULTIPLIERS,
  computeAssetValue,
  issueOwnershipTransfer,
  ownerAt,
  OWNERSHIP_TRANSFER_TYP,
  transferRecordHash,
  verifyOwnershipTransfer,
} from "./ownership.js";
export type {
  AssetValue,
  AssetValueInputs,
  IssueOwnershipTransferOptions,
  OwnershipRecord,
  OwnershipTransfer,
  OwnershipTransferClaims,
  OwnershipTransferVerdict,
  TransferPrice,
  VerifyOwnershipTransferOptions,
} from "./ownership.js";
export {
  authorizeRequest,
  canonicalRequest,
  reservationBindingC1,
  signRequest,
  signRfc9421Request,
  signedRequestFrom,
  verifyRequestSignature,
  AUTHORITY,
  REQUEST_MAX_AGE_SECONDS,
  REQUEST_SIGNATURE_SCHEME,
  type AuthorizeOptions,
  type RequestSignatureVerdict,
  type RouteRule,
  type SignedRequestFields,
} from "./registry-auth.js";
export {
  PAPER_THRESHOLD,
  paperThresholdProblem,
  signThresholdShare,
  thresholdStatement,
  verifyThresholdQuorum,
  type QuorumGroupKey,
  type ThresholdPolicy,
  type ThresholdShare,
  type ThresholdVerdict,
} from "./threshold.js";
export {
  aggregateQuorumSignature,
  commitQuorumShare,
  dealQuorumGroup,
  QUORUM_SCHEME_FROST,
  quorumStatement,
  signQuorumShare,
  verifyQuorumSignature,
  type QuorumCommitment,
  type QuorumGroup,
  type QuorumNonces,
  type QuorumScheme,
} from "./frost.js";
export {
  presentPassport,
  verifyPresentation,
  inspectPresentation,
  PRESENTATION_VERSION,
  REQUIRED_CLAIMS,
  type PresentationDocument,
  type PresentationResult,
  type PresentationInspectionResult,
  type PresentOptions,
} from "./presentation.js";
export { layerPayloadForHash, materializeSdLayer, type MaterializedLayer } from "./sdjwt-layer.js";
export {
  disclosureDigest,
  makeDisclosure,
  makeKeyBindingJwt,
  parseDisclosure,
  parseSdJwt,
  randomSalt,
  resolveDisclosures,
  sdHash,
  serializeSdJwt,
  verifyKeyBindingJwt,
  SD_ALG,
  type KeyBindingVerdict,
  type ParsedSdJwt,
  type ResolvedDisclosures,
  type SdAlg,
  type SdDisclosure,
} from "./sdjwt.js";
export { crossLayerProblems } from "./crosslayer.js";
export {
  chainAuditPath,
  buildVersionRoots,
  chainMerkleRoot,
  rootFromAuditPath,
  verifyPassportChain,
  verifyVersionRoots,
  versionHash,
  versionRoot,
  type ChainVerdict,
  type ChainStep,
  type ChainVersion,
} from "./chain.js";
export {
  evaluateAcceptancePolicy,
  formatPolicyDecision,
  parseAcceptancePolicy,
  type AcceptancePolicy,
  type CapabilityRequirement,
  type LayerRequirement,
  type PolicyDecision,
  type PolicyViolation,
} from "./policy.js";
export {
  backupRegistryDirectory,
  restoreRegistryBackup,
  clearRegistryDirectory,
  BACKUP_FORMAT,
  type RegistryBackup,
  type RestoreResult,
} from "./backup.js";

export { canonicalize, hashOf, sha256Hex, sha3_256Hex } from "./canonical.js";
export { defaultTimeoutMs, httpJson, httpRequest, HttpError, type HttpRequestOptions, type HttpResponse, type HttpTransport } from "./http.js";
export {
  base58btcDecode,
  base58btcEncode,
  didFromEntropy,
  isDid,
  isDidSeshat,
  keyFragment,
  keyIdFor,
  keyTypeFor,
  multibaseToPublicKey,
  parseKeyId,
  publicJwkFromMultibase,
  publicKeyToMultibase,
  roleOfFragment,
} from "./didseshat.js";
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
  SeshatResolver,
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
  validateServices,
  type DidSource,
  type DidVerificationMethod,
  type HttpDidSourceOptions,
  type ResolverOptions,
} from "./didresolver.js";
export type { TrustListObservation } from "./trust-list-memory.js";
export { discoverDid, DEFAULT_DISCOVERY_BUDGET, type DiscoverDidOptions, type DiscoveryBudget,
  type DiscoveryOutcome, type DiscoveryResult } from "./discover.js";
export {
  describeTrust,
  MANDATED_ROLES,
  STRONG_LAYERS,
  TRUST_RANK,
  trustLevelFor,
  trustOutranks,
} from "./layers.js";
export {
  currentKey,
  findKey,
  roleForKeyId,
  rotateKey,
  revokeKey,
  type RevokeKeyOptions,
  type RevokeKeyResult,
  type RotateOptions,
  type RotationResult,
} from "./identity.js";
export {
  assemblePassport,
  credentialsHash,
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
  assertVerdictUsable,
  DEFAULT_VERDICT_CLOCK_SKEW_SECONDS,
  DEFAULT_VERDICT_MAX_AGE_SECONDS,
  LIVE_FRESHNESS_SECONDS,
  verdictUsable,
  verdictWindowProblem,
  verifyPassport,
  type CheckResult,
  type CheckStatus,
  type LayerVerdict,
  type Strength,
  type VerifyOptions,
  type VerifyResult,
  type VerifyStatus,
  type VerdictWindow,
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
  findCircularAttestations,
  issueCompletionAttestation,
  signWorkAgreement,
  summarizeWorkRecord,
  validateWorkTerms,
  verifyCompletionAttestation,
  verifyWorkAgreement,
  WORK_AGREEMENT_TYPE,
  WORK_VERSION,
  WORK_VERSIONS_READ,
  centsToMoney,
  moneyToCents,
  priceBreakdown,
  verifiedCardFor,
  type AgreementSignature,
  type AttachAttestationOptions,
  type AgreementVerdict,
  type AttestationVerdict,
  type CircularityFinding,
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
  type WorkTax,
  type PriceBreakdown,
  type TaxTreatment,
} from "./work.js";
export {
  fromBaseUnits,
  httpJsonRpc,
  parseRailConfigs,
  PAYMENT_SERVICE_TYPE,
  publishedPaymentAddress,
  toBaseUnits,
  verifyPaymentReceiptWithRail,
  verifyRailTransfer,
  type JsonRpcCall,
  type RailConfig,
  type RailTransfer,
  type RailVerdict,
  type VerifyRailOptions,
} from "./rail.js";
export {
  accountBindings,
  assertAccount,
  receivingAddressFor,
  spendingAddressFor,
  spendingCapFor,
  validateAccount,
  type AccountRecord,
  type SubWallet,
} from "./account.js";
export {
  REPUTATION_FORMULA,
  reputationScore,
  type ReputationInput,
  type ReputationInputKind,
  type ReputationOptions,
  type ReputationScore,
} from "./reputation.js";
export {
  ASSURANCE_LEVELS,
  VERIFIED_IDENTITY_TYP,
  decodeVerifiedIdentity,
  ownerOf,
  validateVerifiedIdentityClaim,
  verifyOwnerLink,
} from "./verified-identity.js";
export type { AssuranceLevel, OwnerSource, OwnerVerdict, VerifiedIdentityClaim, VerifyOwnerOptions } from "./verified-identity.js";
export {
  ACTION_KINDS,
  ACTION_LOG_VERSION,
  ACTION_SCORE_FORMULA,
  actionHash,
  actionScore,
  appendAction,
  appendAnchoredAction,
  validateActionBody,
  verifyActionLog,
} from "./action-log.js";
export { DEFAULT_ANCHOR_INTERVAL_MS, ScheduledAnchoring } from "./anchoring-schedule.js";
export type { AnchorTarget, AnchoredHead, ScheduledAnchoringOptions } from "./anchoring-schedule.js";
export { DEFAULT_REFRESH_TICK_MS, readRefreshState, readTargets, REFRESH_WINDOW_SECONDS, RefreshDaemon, writeRefreshState } from "./refresh-daemon.js";
export type { RefreshDaemonOptions, RefreshPass, RefreshState, RefreshTarget } from "./refresh-daemon.js";
export { anchorCalldata, sendAnchor } from "./anchor-send.js";
export type { AnchorSendConfig, AnchorSendResult } from "./anchor-send.js";
export type { ActionEntry, ActionEntryBody, ActionKindSpec, ActionLogVerdict, ActionScore, AnchoredAppend, AnchoredAppendOptions, AppendActionOptions, VerifyActionLogOptions } from "./action-log.js";
export { REPUTATION_RECORD_TYP, issueReputationRecord, verifyReputationRecord } from "./reputation-record.js";
export {
  REVOCATION_RECORD_TYP,
  REVOCATION_AUTHORITIES,
  REVOCATION_REASONS,
  APPEAL_TYP,
  DEFAULT_APPEAL_WINDOW_SECONDS,
  describeDecision,
  issueAppeal,
  issueRevocationRecord,
  revocationRecordHash,
  verifyAppeal,
  verifyRevocationRecord,
  type RevocationAuthority,
  type RevocationReason,
  type RevocationRecordClaims,
  type RevocationRecordVerdict,
  type VerifyRevocationRecordOptions,
} from "./revocation-record.js";
export { EXTENSION_REGISTER, EXTENSION_REGISTER_VERSION } from "./extension-register.js";
export {
  TRUST_CERTIFICATE_TYP,
  decodeTrustCertificate,
  issueTrustCertificate,
  validateTrustCertificateClaim,
  verifyTrustCertificate,
} from "./trust.js";
export type {
  IssueTrustCertificateOptions,
  TrustCertificateClaims,
  TrustCertificateReading,
  VerifyTrustCertificateOptions,
} from "./trust.js";
export { verifyExtensions } from "./extensions.js";
export {
  LIFECYCLE_STAGES,
  LIFECYCLE_STATES,
  LIFECYCLE_TRANSITIONS,
  checkTransition,
  readLifecycle,
  stageOf,
  transitionProblems,
} from "./lifecycle.js";
export { DID_WEB, DidWebSource, didWebToUrl, documentForDid, isDidWeb } from "./didweb.js";
export { verifySeries, versionAt } from "./history.js";
export { distinct, identityBasis } from "./identity-basis.js";
export {
  VERIFICATION_LOG_VERSION,
  VERIFICATION_OUTCOMES,
  recordVerification,
  summariseVerifications,
  validateVerificationEntry,
  verificationHash,
  verifyVerificationLog,
} from "./verification-log.js";
export type {
  RecordVerificationOptions,
  VerificationEntry,
  VerificationEntryBody,
  VerificationLogVerdict,
  VerificationOutcome,
} from "./verification-log.js";
export type { BasisReading, IdentityBasis } from "./identity-basis.js";
export type { SeriesVerdict, VersionAtReading, VersionWindow } from "./history.js";
export type { DidWebSourceOptions } from "./didweb.js";
export type { LifecycleReading, LifecycleState, TransitionReading } from "./lifecycle.js";
export { AGENT_CARD_FIELDS, REQUIRED_CARD_FIELDS, buildAgentCard, verifyAgentCard } from "./agent-card.js";
export type { AgentCard, AgentCardField, AgentCardVerdict, BuildAgentCardOptions, BuiltAgentCard, VerifyAgentCardOptions } from "./agent-card.js";
export {
  CLAIM_TYPES,
  CLAIM_TYP,
  GRATIS_TIERS,
  answerClaim,
  decodeClaim,
  formatClaimRequest,
  issueClaim,
  parseClaimRequest,
  validateClaim,
} from "./claims.js";
export type { ClaimAnswer, ClaimAssertion, ClaimRequest, ClaimType, IssueClaimOptions } from "./claims.js";
export {
  NETWORK_PARAMETERS_TYP,
  PORTING_FORMULA,
  PORTING_FAMILIES,
  PORTING_GAMMAS,
  QUANTILE_POINTS,
  decodeNetworkParameters,
  issueNetworkParameters,
  portScore,
  rankIn,
  scoreAtRank,
  validateNetworkParameters,
  verifyPorting,
} from "./porting.js";
export {
  DAILY_PERIOD_SECONDS,
  ORACLE_SNAPSHOT_TYP,
  PLATFORM_DISTRIBUTION_FORMULA,
  SNAPSHOT_CADENCES,
  buildSnapshot,
  dailyBoundary,
  decodeSnapshot,
  describeDistribution,
  dueSnapshot,
  inputsDigest,
  isQuarterBoundary,
  issueParametersFromSnapshot,
  issueSnapshot,
  logsDigest,
  nextQuarterStart,
  parametersDigest,
  platformDistribution,
  quarterStart,
  snapshotId,
  validateDistribution,
  validateSnapshotClaims,
  verifyParametersAgainstSnapshot,
  verifySnapshot,
} from "./oracle.js";
export type {
  BuildSnapshotOptions,
  DueSnapshot,
  IssueParametersFromSnapshotOptions,
  IssueSnapshotOptions,
  OracleRecords,
  PlatformDistribution,
  SnapshotCadence,
  SnapshotClaims,
  SnapshotSubject,
  SnapshotVerdict,
  VerifiedLog,
  VerifyParametersOptions,
  VerifySnapshotOptions,
} from "./oracle.js";
export {
  concatKdf,
  createMessage,
  newMessageId,
  openAuthcrypt,
  packAuthcrypt,
  DIDCOMM_AUTHCRYPT_ALG,
  packAnoncrypt,
  packPlaintext,
  packSignedAnoncrypt,
  unpack,
  unpackPlaintext,
  validateMessage,
  DIDCOMM_ENCRYPTED_TYPE,
  DIDCOMM_PLAINTEXT_TYPE,
  DIDCOMM_SIGNED_TYPE,
} from "./didcomm.js";
export type { AuthcryptSenderKey, DidcommMessage, RecipientKey, SenderKey, UnpackedMessage } from "./didcomm.js";
export { DID_ION, DidIonSource, didIonToUrl, ionResolutionFor, isDidIon } from "./didion.js";
export type { DidIonSourceOptions } from "./didion.js";
export { registryCoverage } from "./coverage.js";
export type { RegistryCoverage } from "./coverage.js";
export { LiveRefreshScheduler, startLiveRefresh } from "./live-scheduler.js";
export type { LiveRefreshSchedulerOptions, LiveRefreshTarget, TickReport } from "./live-scheduler.js";
export {
  anchorCredential,
  latestSnapshot,
  snapshotRefusal,
  storedSnapshot,
  verifyAnchor,
  verifyStorableSnapshot,
} from "./l3.js";
export type { AnchorVerdict, StorableSnapshotVerdict, StoredSnapshot, VcAnchor } from "./l3.js";
export { OracleStore, canonicalSnapshot, startOracleServer } from "./oracle-store.js";
export type {
  CycleResult,
  IngestInput,
  IngestReport,
  NetworkConfig,
  OracleServerOptions,
  RunningOracle,
  SnapshotIndexEntry,
} from "./oracle-store.js";
export {
  CALIBRATION_CREDENTIAL_TYP,
  EXPORT_CREDENTIAL_TYP,
  FileMigrationLedger,
  MIGRATION_ADMISSION_TYP,
  MIGRATION_INTENT_TYP,
  MIGRATION_RECORD_TYP,
  admitMigration,
  importHistory,
  issueCalibrationCredential,
  issueExportCredential,
  issueMigrationApproval,
  verifyMigrationApproval,
  issueMigrationIntent,
  readParameters,
  verifyAdmission,
  verifyCalibrationCredential,
  verifyExportCredential,
  verifyMigrationIntent,
  verifyMigrationRecord,
} from "./migration.js";
export type {
  AdmitMigrationOptions,
  CalibrationClaims,
  ExportCredentialClaims,
  ImportedHistory,
  IssueCalibrationOptions,
  IssueExportOptions,
  IssueIntentOptions,
  MigrationIntentClaims,
  MigrationLedger,
  MigrationPackage,
  MigrationPhase,
  MigrationRecordClaims,
  MigrationVerdict,
  Signer,
  VerifyCalibrationOptions,
  VerifyExportOptions,
  VerifyIntentOptions,
} from "./migration.js";
export type {
  IssueNetworkParametersOptions,
  NetworkParametersClaim,
  PortedScore,
  PortingFamily,
  PortingVerdict,
  VerifyPortingOptions,
} from "./porting.js";
export {
  PRESENTATION_EXCHANGE_VERSION,
  SD_JWT_VC_FORMAT,
  buildPresentationDefinition,
  buildPresentationSubmission,
  evaluatePresentation,
  isSdJwt,
} from "./openid4vc.js";
export type {
  EvaluatePresentationOptions,
  InputDescriptor,
  OpenId4VcVerdict,
  PresentationDefinition,
  PresentationSubmission,
  VpToken,
} from "./openid4vc.js";
export type { ExtensionHandler, ExtensionReading, ExtensionSpec, ExtensionsVerdict, VerifyExtensionsOptions } from "./extensions.js";
export {
  ACCREDITABLE_ROLES,
  ROLE_ATTESTATION_TYP,
  decodeRoleAttestation,
  issueRoleAttestation,
  validateRoleAttestationClaim,
  verifyRoleAccreditation,
} from "./role.js";
export type {
  AccreditableRole,
  IssueRoleAttestationOptions,
  RoleAccreditationReading,
  RoleAttestationClaim,
  VerifyRoleAccreditationOptions,
} from "./role.js";
export type {
  IssueReputationRecordOptions,
  ReputationRecordClaims,
  ReputationRecordVerdict,
  VerifyReputationRecordOptions,
} from "./reputation-record.js";
export { CURRENCY, CURRENCY_RULE, isCurrency } from "./currency.js";
export {
  decodePaymentReceipt,
  describePaymentTrust,
  issuePaymentReceipt,
  PAYMENT_RECEIPT_TYPE,
  receiptIdFor,
  RECEIPT_ID_PREFIX,
  signPaymentReceipt,
  summarizePayments,
  orderPaymentSignatures,
  validatePaymentStatement,
  verifyPaymentReceipt,
  type AgreementPayment,
  type IssuePaymentReceiptOptions,
  type PaymentReceipt,
  type PaymentReceiptState,
  type PaymentRecordVerdict,
  type PaymentSignature,
  type PaymentState,
  type PaymentStatement,
  type PaymentVerdict,
  type SignPaymentReceiptOptions,
  type VerifyPaymentOptions,
} from "./payment.js";
export {
  CAPABILITY_NAME,
  evaluateCapability,
  NO_CAPABILITIES,
  validateCapabilities,
  type CapabilityDecision,
  type CapabilityReading,
  type CapabilityReason,
  type CapabilityRequest,
} from "./capabilities.js";
export { recoveryUse, type RecoveryUse } from "./recovery.js";
export { formatPolicy, formatVerifyReport, summarize, trustTable } from "./report.js";
export {
  didDocumentForRegistration,
  tokenMatches,
  REGISTRY_ADMIN_FILE,
  REGISTRY_FILE,
  REGISTRY_KEYS_FILE,
  RegistryClient,
  RegistryStore,
  STALE_LOCK_MS,
  shortHash,
  startRegistryServer,
  verifyOnline,
  DEFAULT_RATE_LIMIT,
  assertTrustedProxyList,
  type OnlineFederationOptions,
  type RateLimitOptions,
  type OnlineVerdict,
  type RegistryBackend,
  type RegistryKind,
  type RegistryRecord,
  type RegistryServerOptions,
  type RegistryState,
  type RunningRegistry,
} from "./registry.js";
export { consumePersistedNonce } from "./registry-auth.js";
export { SqliteRegistryStore } from "./registry-db.js";
export { credentialTransportAllowed } from "./registry.js";
export { signTaskRecord, verifyTaskRecord, verifiedTaskCount, taskRecordPayload } from "./task-record.js";
export type { TaskRecordBody, SignedTaskRecord, CounterpartyKey } from "./task-record.js";
export { normaliseRating, calibrateRatings } from "./normalise.js";
export type { RawRating, NormalisedRating } from "./normalise.js";
export { reputationByDomain, compositeReputation } from "./domain-reputation.js";
export type { DomainReputation, DomainEvidence } from "./domain-reputation.js";
export { issueJointPassport, revokeJointPassport, verifyJointPassport } from "./joint-passport.js";
export type { JointPassportClaims, JointRevocationClaims, JointScope } from "./joint-passport.js";
export { issueTemporaryPassport, verifyTemporaryPassport } from "./temporary-passport.js";
export { issueRegistryBinding, verifyRegistryBinding } from "./registry-binding.js";
export type { RegistryBindingClaims } from "./registry-binding.js";
export type { TemporaryPassportClaims } from "./temporary-passport.js";
export {
  CHECKPOINT_TYPE,
  CHECKPOINT_FILE,
  ReplicaStore,
  bumpReplicationRevision,
  compareCheckpoints,
  createRegistryCheckpoint,
  fetchCheckpoint,
  installCheckpoint,
  loadInstalledCheckpoint,
  promoteReplicaDirectory,
  readReplicationCounters,
  verifyRegistryCheckpoint,
  type CheckpointPayload,
  type CheckpointVerdict,
  type ReplicationState,
  type VerifiedCheckpoint,
} from "./replication.js";
export { verifyRegistryCard, type RegistryCard } from "./registry-card.js";
export {
  issueRegistryAttestation,
  verifyRegistryAttestation,
  REGISTRY_ATTESTATION_TYPE,
  type RegistryAttestationPayload,
  type RegistryAttestationVerdict,
} from "./registry-attestation.js";
export {
  registrationPossession,
  verifyRegistrationPossession,
  didDocumentHash,
  POSSESSION_WINDOW_SECONDS,
  POSSESSION_CLOCK_SKEW_SECONDS,
  REGISTRATION_POSSESSION_TYPE,
  type PossessionStatement,
  type PossessionVerdict,
} from "./registration.js";
export {
  auditPath,
  checkEquivocationEvidence,
  EQUIVOCATION_PROOF_TYPE,
  leafHash,
  merkleRoot,
  monitorRegistries,
  signTreeHead,
  TREE_HEAD_TYPE,
  verifyEquivocationProof,
  verifyInclusion,
  verifyTreeHead,
  type EquivocationProof,
  type EquivocationVerdict,
  type LogClaim,
  type LogEntry,
  type LogEntryType,
  type LogRegistry,
  type MonitoredRegistry,
  type MonitorOptions,
  type MonitorObservation,
  type MonitorResult,
  type TreeHeadPayload,
  type TreeHeadVerdict,
} from "./log.js";
export {
  declaredStatusEntry,
  DEFAULT_MAX_CHAIN_DEPTH,
  DEFAULT_TRUST_LIST_VALIDITY_SECONDS,
  decodeTrustListCredential,
  issueTrustListCredential,
  parseRegistryEndpoint,
  parseRegistryEndpoints,
  setAllowLocalRegistries,
  allowLocalRegistries,
  pathLengthAllowance,
  RegistryDirectory,
  registryEndpoint,
  signedHomeRegistry,
  TRUST_LIST_SUBJECT_TYPE,
  TRUST_LIST_TYPE,
  verifyFederatedPassport,
  verifyTrustListCredential,
  type FederatedVerifyOptions,
  type FederatedVerifyResult,
  type FederationFetchOptions,
  type IssueTrustListOptions,
  type LocatedRegistry,
  type RegistryEndpoint,
  type RegistryHealth,
  type TrustListPayload,
  type TrustListVerdict,
} from "./federation.js";
export {
  clientCommitment,
  decodeTierCredential,
  DEFAULT_TIER_VALIDITY_SECONDS,
  describeTierVerdict,
  issueTierCredential,
  newCommitmentNonce,
  TIER_CREDENTIAL_TYPE,
  TIER_LEVELS,
  tierCredentialLeaksClient,
  tierRank,
  verifyCommitment,
  TIER_COMMITMENT_VERSION,
  tierCommitment,
  verifyTierCommitment,
  attestationCommitment,
  isStrongNonce,
  verifyTierCredential,
  type IssueTierCredentialOptions,
  type IssuedTierCredential,
  type Tier,
  type TierCredentialPayload,
  type TierVerdict,
  type VerifyTierCredentialOptions,
} from "./disclosure.js";
export {
  bitAt,
  ChainStatusListFetcher,
  checkStatusEntry,
  DEFAULT_STATUS_LIST_SIZE,
  DEFAULT_STATUS_LIST_VALIDITY_SECONDS,
  decodeBitstring,
  MAX_STATUS_LIST_BYTES,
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
export {
  ISSUER_VOUCH_TYPE,
  issueIssuerVouch,
  vouchCardHash,
  levelOf,
  verifyIssuerVouch,
  vouchBook,
  type IssuerLevel,
  type VouchRecord,
  type VouchVerdict,
} from "./vouch.js";

export {
  GOSSIP_EQUIVOCATION_REPORT_TYPE,
  GOSSIP_HEAD_REPORT_TYPE,
  signGossipEquivocationReport,
  signGossipHeadReport,
  verifyGossipEquivocationReport,
  verifyGossipHeadReport,
  type GossipEquivocationReport,
  type GossipEquivocationVerdict,
  type GossipHeadReport,
  type GossipHeadVerdict,
  type GossipPeerKey,
} from "./gossip.js";
export {
  GossipStore,
  MAX_FEED_BYTES,
  MAX_FEED_PROOF_BYTES,
  MIN_FEED_BYTES,
  PULLER_PAGE_MAX_BYTES,
  type GossipHeadPage,
  type GossipIngest,
  type GossipSplitView,
} from "./gossip-store.js";
export { startGossipMonitor, publishGossipConflict, publishGossipProof, GOSSIP_HEADS_PATH, type GossipEndpoint, type GossipWatch, type GossipMonitorOptions } from "./gossip-monitor.js";
export {
  applyExclusion,
  EXCLUSION_DRIFT_THRESHOLD,
  EXCLUSION_EVENT_TYP,
  REPETITION_RULES,
  SUSPENSION_DRIFT_FLOOR,
  isExclusion,
  issueExclusionEvent,
  issueRehabilitation,
  REHABILITATION_TYP,
  reissueAllowed,
  verifyExclusionEvent,
  VIOLATION_TYPES,
} from "./exclusion.js";
export {
  issueSuspension,
  SUSPENSION_TYP,
  suspensionHash,
  verifySuspension,
} from "./suspension.js";
export type { IssueSuspensionOptions, SuspensionClaims, SuspensionVerdict } from "./suspension.js";
export {
  deviceNullifier,
  entropyCommitment,
  entropyCommitmentV2,
  entropyNullifier,
  legacySha3Commitment,
  PUP_COMMITMENT_TAG,
  PUP_COMMITMENT_TAG_FIELD,
  PUP_DEVICE_NULLIFIER_TAG,
  PUP_DEVICE_NULLIFIER_TAG_FIELD,
  PUP_LEAF_VERSION,
  PUP_MAX_COMMITMENTS,
  PUP_NULLIFIER_TAG,
  PUP_NULLIFIER_TAG_FIELD,
  PUP_EMPTY_ROOT,
  PUP_TREE_DEPTH,
  PupRegister,
  verifyAbsence,
  verifyPupStatement,
} from "./pup.js";
export type { AbsenceNeighbour, AbsenceProof, PupStatement } from "./pup.js";
export { FIELD_MODULUS, fieldOfBytes, fieldToHex, hexToField, poseidon2 } from "./poseidon2.js";
export {
  ACTION_LOG_ANCHOR_TYP,
  anchorCommitment,
  issueActionLogAnchor,
  verifyActionLogAnchor,
} from "./onchain-anchor.js";
export type { ActionLogAnchorClaims, ActionLogAnchorVerdict } from "./onchain-anchor.js";
export {
  attestSchemaChange,
  countAttestations,
  issueSchemaChange,
  SCHEMA_ATTESTATION_TYP,
  SCHEMA_CHANGE_TYP,
  schemaChangeHash,
  SUPERMAJORITY,
  verifySchemaChange,
} from "./governance.js";
export type { CountVerdict, Population, SchemaAttestationClaims, SchemaChange } from "./governance.js";
export { didHalves, pupPublicInputs, readPupProof, PUP_PROOF_PUBLIC_INPUTS } from "./pup-proof.js";
export type { PupProof, PupProofStatement, PupProofVerifier } from "./pup-proof.js";
export { setPupProver, REGISTRATION_TIMEOUT_MS } from "./registry.js";
export type { PupProver, PupProverInput } from "./registry.js";
export { baselineDrift, baselineFor, atomicWrite, changeRecordVerdicts, changeRecords, writeBaseline, SCHEMA_RULE_EFFECTIVE_AT, publishSchemaDocument, schemaDocuments, verifySchemaTree, SCHEMA_BASELINE_FILE, SCHEMA_CHANGES_DIR } from "./schema-publish.js";
export type { BaselineDrift, BaselineEntry, RecordVerdict, PublishOptions, PublishRefusal, PublishSuccess, SchemaChangeRecord, TreeVerdict } from "./schema-publish.js";
export { runDidMethodConformance } from "./did-method-conformance.js";

// HTTP message signatures, RFC 9421: the standard a peer can verify without this protocol's code.
export {
  contentDigest,
  signHttpRequest,
  signatureBase,
  signatureParameters,
  verifyHttpRequest,
  type HttpMessage,
  type HttpSignatureParams,
  type SignOptions,
  type HttpVerifyOptions,
  type HttpVerifyResult,
} from "./http-signature.js";
export type { ConformanceCheck, ConformanceReport, DidMethodUnderTest, DidResolution } from "./did-method-conformance.js";
export { runPupAdversary } from "./sybil-pup.js";
export type { PupAdversaryOptions, PupAdversaryReport } from "./sybil-pup.js";
export {
  issueSuspensionRegister,
  suspensionOf,
  SUSPENSION_REGISTER_TYP,
  verifySuspensionRegister,
} from "./suspension-register.js";
export type { SuspensionRegisterClaims, SuspensionRegisterEntry, SuspensionRegisterVerdict } from "./suspension-register.js";
export { MonitorService, startMonitor } from "./monitor.js";
export { SANCTION_LIFT_BASES } from "./registry.js";
export type { SanctionLiftBasis, SanctionState } from "./registry.js";
export type { MonitorServiceOptions, MonitorStatus, MonitorTarget, RunningMonitor } from "./monitor.js";
export {
  baseModelDisclosureProblems,
  inspectBaseModelDisclosure,
  MIN_JUSTIFICATION_LENGTH,
  MODEL_WITHHOLDING_BASES,
  REFUSAL_KEYWORDS,
} from "./base-model.js";
export type { BaseModelDisclosure, BaseModelReading, ModelWithholdingBasis, ModelWithholdingJustification } from "./base-model.js";
export {
  BELIEF_BUNDLE_TYP,
  BeliefStore,
  CONTRADICTION_SIGMAS,
  convertBeliefs,
  decayBelief,
  DOMAIN_DECAY,
  exportBeliefs,
  innovationSigmas,
  priorFrom,
  signBeliefBundle,
  TYPE_DIMENSIONS,
  updateBelief,
  verifyBeliefBundle,
} from "./beliefs.js";
export type {
  Belief,
  BeliefBundle,
  BeliefBundleVerdict,
  BeliefConversion,
  BeliefDomain,
  BeliefLookup,
  BeliefObservation,
} from "./beliefs.js";
export {
  adjudicate,
  CIRCUIT_THRESHOLD,
  circuitOpen,
  driftIndex,
  emitExclusion,
  EXCLUSION_OBLIGATIONS,
  LADDER_BOUNDARIES,
  SANCTION_TIERS,
  sanctionTierFor,
} from "./ial.js";
export type {
  Adjudication,
  AdjudicationInput,
  DriftReading,
  EmitExclusionOptions,
  ExclusionEmission,
  OperatorObligation,
  SanctionEntry,
  SanctionTier,
} from "./ial.js";
export type {
  ExclusionBasis,
  ExclusionEventClaims,
  ExclusionRecord,
  RepetitionRule,
  ExclusionVerdict,
  ReissueVerdict,
  RehabilitationClaims,
  Violation,
  ViolationType,
} from "./exclusion.js";
export {
  aggregate,
  CONTRIBUTION_OUTCOMES,
  CONTRIBUTION_TYPES,
  DEFAULT_NOVELTY_THRESHOLD,
  issueScienceRecord,
  NOVELTY_THRESHOLD_SOURCE,
  SCIENCE_RECORD_TYP,
  SCIENCE_TIERS,
  verifyScienceRecord,
} from "./science.js";
export type {
  Contribution,
  ContributionOutcome,
  ContributionType,
  NoveltyInput,
  NoveltyProvenance,
  ScienceAggregates,
  ScienceRecordClaims,
  ScienceRecordVerdict,
  ScienceTier,
} from "./science.js";
export {
  assertInstitutional,
  COMPANY_TYPES,
  INSTITUTIONAL_PASSPORT_TYP,
  issueInstitutionalPassport,
  UBC_STANDINGS,
  verifyInstitutionalPassport,
} from "./institutional.js";
export type {
  ChsHistory,
  CompanyType,
  CrystalCount,
  GreenStatus,
  InstitutionalPassportClaims,
  InstitutionalVerdict,
  Metamorphosis,
  UbcStanding,
} from "./institutional.js";
export {
  ageSeconds,
  assertServeable,
  C7_REFRESH_SECONDS,
  isRefreshDue,
  refreshed,
  refreshDueAt,
} from "./live-refresh.js";
export type { C7Update } from "./live-refresh.js";
export { observeLiveFeed } from "./live-feed.js";
export { fetchPinnedBackup, pinBackup } from "./ipfs.js";
export type { FetchPinnedOptions, FetchPinnedResult, IpfsClientOptions, IpfsRequest, IpfsResponse, IpfsTransport, PinResult, PinnedFile } from "./ipfs.js";
export type { LiveFeedObservation, LiveFeedSource, ObserveLiveFeedOptions } from "./live-feed.js";
export {
  chooseSourceState,
  SOURCE_STATES,
  SOURCE_STATUS_TYP,
  verifySourceStatus,
} from "./source-status.js";
export type { SourceState, SourceStatusClaims, SourceStatusVerdict } from "./source-status.js";
export { bayesianUpdate, convergence } from "./score-convergence.js";
export type { ConvergenceOptions, ConvergenceResult } from "./score-convergence.js";
export {
  COLLABORATION_EDGE_TYP,
  countersignEdge,
  EdgeLedger,
  openEdge,
  readEdge,
  verifyEdge,
} from "./collaboration.js";
export type { EdgeClaims, EdgeVerdict, OpenEdgeOptions } from "./collaboration.js";
export {
  issueRetirementIntent,
  issueSuccessionCredential,
  openPeerWindow,
  PEER_REVIEWER_COUNT,
  PEER_WINDOW_SECONDS,
  readRetirementIntent,
  RETIREMENT_INTENT_TYP,
  RETIREMENT_TRIGGER,
  SUCCESSION_CREDENTIAL_TYP,
  verifyRetirementIntent,
  verifySuccessionCredential,
} from "./retirement.js";
export type {
  PeerWindow,
  RetirementIntentClaims,
  RetirementVerdict,
  SuccessionCredentialClaims,
  SuccessionCredentialVerdict,
} from "./retirement.js";
export {
  detectionProbability,
  DETECTION_MECHANISMS,
  DETECTION_PARAMETERS,
  DETECTION_TARGET,
  runAdversary,
} from "./sybil.js";
export type { AdversaryOptions, AdversaryReport, DetectionResult } from "./sybil.js";

export { readFeedForVerification, type FeedConsultation, type FeedReading } from "./revocation-feed.js";

export { PARTNER_PATHS } from "./partner-readers.js";

export { createMcpServer, MCP_PROTOCOL_VERSION } from "./mcp.js";

export { AGENT_CARD_PATH, a2aCardPayload, signA2aCard, verifyA2aCard } from "./a2a-card.js";
export type { A2aAgentCard, A2aCardSignature, A2aInterface, A2aSkill, A2aCapabilities } from "./a2a-card.js";

export { createA2aServer } from "./a2a-server.js";
export type { A2aMessage, A2aPart, A2aRole, A2aTask, A2aTaskState, A2aSendResult } from "./a2a-server.js";

export {
  AAUTH_AGENT_DWK,
  AAUTH_AGENT_METADATA_PATH,
  AAUTH_AGENT_TOKEN_TYP,
  AAUTH_REQUIREMENT_AGENT_TOKEN,
  aauthRequirementHeader,
  agentIdentifierFor,
  agentProviderMetadata,
  agentTokenChallenge,
  isAgentIdentifier,
  isServerIdentifier,
  issueAgentToken,
  parseAAuthRequirement,
  parseSignatureKey,
  signatureKeyHeader,
  verifyAgentToken,
} from "./aauth.js";
export type { AgentProviderMetadata, AgentTokenClaims, AgentTokenVerdict, AAuthRequirement } from "./aauth.js";

export { decideExecution, decisionHash } from "./execution-decision.js";
export type { DecisionRecord, DecisionCheck, DecisionRequest, ExecutionDecision, StatusReading, CirculationState } from "./execution-decision.js";

export { CONSENT_DEFAULT_SECONDS, CONSENT_TYP, issueConsent, requestHash, verifyConsent } from "./consent.js";
export type { ConsentClaims, ConsentShown, ConsentAction, ConsentVerdict } from "./consent.js";

export { DISPUTE_GROUNDS, DISPUTE_OUTCOMES, DISPUTE_RESOLUTION_TYP, DISPUTE_TYP, actionBindingHash, disputeStatus, objectHash, openDispute, resolveDispute, verifyDispute, verifyResolution } from "./dispute.js";
export type { DisputeClaims, DisputeGround, DisputeOutcome, EvidenceReference, ResolutionClaims } from "./dispute.js";

export { CARD_AUTHORIZATION_TYP, cardAuthorizationHash, isCardRail, isX402Rail, issueCardAuthorization, looksLikeCardNumber, requireRailKind, verifyCardAuthorization } from "./payment-card.js";
export type { CardAmount, CardAuthorizationClaims, CardAuthorizationVerdict, CardOrder } from "./payment-card.js";

export { SCORE_STATEMENT_TYP, compareNetworks, comparisonHash, issueScoreStatement, requireSameNetwork, verifyScoreStatement } from "./reputation-network.js";
export type { NetworkComparison, ScoreStatementClaims, ScoreVerdict } from "./reputation-network.js";

export { REVOCATION_DIRECTORY_PATH, REVOCATION_DIRECTORY_TYP, buildRevocationDirectory, findList, verifyRevocationDirectory } from "./revocation-directory.js";
export type { RevocationDirectoryClaims, RevocationDirectoryVerdict, RevocationListEntry } from "./revocation-directory.js";

export { discoverByCapability } from "./capability-discovery.js";
export type { CapabilityDiscoveryResult, CapabilityMatch, CapabilityQuery, DiscoveryCandidate } from "./capability-discovery.js";

export { C7_OBSERVATION_TYP, observeC7, readC7 } from "./c7-monitor.js";
export type { C7ObservationClaims, C7Reading, ObserveC7Options, ReadC7Options } from "./c7-monitor.js";

export { RENEWAL_INTERVAL_SECONDS, RENEWAL_MARGIN_SECONDS, materialChanges, renewalDecision, renewalReading, renewalRequiredBy } from "./renewal.js";
export type { MaterialChange, RenewalReading } from "./renewal.js";

export { emptyC3SecurityRecord, emptyC4EconomicReputation, onboardingLayerProblems } from "./onboarding.js";

export {
  MerkleTransparencyLog,
  TREE_HEAD_COSIGNATURE_TYP,
  TransparencyLogAnchor,
  anchorLeaf,
  checkTreeHead,
  checkpointDue,
  checkpointId,
  checkpointRecord,
  checkpointTreeHead,
  consistencyPath,
  cosignLogHead,
  cosignaturePayload,
  headDigest,
  headOf,
  verifyCheckpoint,
  verifyCheckpointCovers,
  verifyConsistency,
  verifyLogInclusion,
  verifyWitnesses,
} from "./transparency-log.js";
export type {
  CheckpointOptions,
  CheckpointPolicy,
  CoverageVerdict,
  LogInclusion,
  TreeHeadCheck,
  TreeHeadSeen,
  WitnessCosignature,
  WitnessVerdict,
} from "./transparency-log.js";
export type { AnchorAttestation } from "./anchor.js";
export { issuerBinding, signerDidOf } from "./signer-binding.js";
export {
  WITNESS_CONFLICT_TYP,
  WITNESS_GOSSIP_TYP,
  collectWitnessGossip,
  compareWitnessGossip,
  publishConflict,
  publishWitnessGossip,
  verifyConflictNotice,
  verifyWitnessGossip,
} from "./witness-gossip.js";
export type {
  CollectedGossipVerdict,
  ConflictKind,
  ConflictSide,
  GossipTransport,
  GossipVerdict,
  WitnessConflict,
  WitnessGossip,
  WitnessGossipBody,
} from "./witness-gossip.js";
export { JsonRpcAnchor, LocalAnchor, actionLogAnchorId, actionLogCommitment, anchorActionLogHead, anchorDidRegistration, attestedByOf, decodeAnchorData, didRegistrationId, encodeAnchorData, rpcFor, verifyActionLogHead, verifyDidRegistration } from "./anchor.js";
export type { Anchor, AnchorCheck, AnchorReading, AnchorReceipt, AnchorRecord, JsonRpcAnchorOptions } from "./anchor.js";

export { NETWORK_PROFILES, addressOf, anchorTransactionPlan, rlpEncode, signTransaction, unsignedPayload } from "./anchor-tx.js";
export type { NetworkProfile, TransactionPlan } from "./anchor-tx.js";

export { RelyingParty } from "./relying-party.js";
export type { RelyingPartyDecision, RelyingPartyOptions } from "./relying-party.js";

export { RevocationCouncil } from "./council.js";
export type { CouncilDecision, CouncilPublication, RevocationCouncilOptions } from "./council.js";
export { seshatMethodUnderTest, SESHAT_MALFORMED_DID, SESHAT_UNKNOWN_DID } from "./did-method-seshat.js";
export type { SeshatDidMethodOptions } from "./did-method-seshat.js";
