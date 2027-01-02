#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * seshat — command line for Seshat.
 *
 *   seshat keygen  --out <dir>                     create an agent: did:seshat plus three keys
 *   seshat issue   --keys <f> --draft <f> --out <f> issue a passport from a draft
 *   seshat renew   --keys <f> --passport <f>       re-issue C1, optionally rotating a key
 *   seshat verify  <passport> [--revocations <f>]  verify offline, with a trust verdict
 *   seshat inspect <passport>                      print what it claims, unverified
 *   seshat revoke  --list <f> --id|--did <v>       add a static revocation entry
 *   seshat demo                                    run the two-agent demo
 *   seshat work agree|attest|attach|verify|demo     the two-party work loop
 *   seshat did document|resolve                     did:seshat DID documents
 *   seshat statuslist create|revoke|show            revocation status lists
 *   seshat tier issue|verify                        selective disclosure of a client tier
 *   seshat registry serve|register|revoke|verify    the running registry
  seshat schema publish --dir <tree> --path <file> --document <file> --change <jws> --population <json> [--keys <json>]
                                                   publish a schema document, if its change carries the share
 *   seshat oracle init|ingest|cycle|serve|show     the reference reputation oracle (SPEC 12.27)
  seshat registry backup --dir <dir> --out <f>     back up a registry directory (keys, records, log)
  seshat registry restore --from <f> --dir <dir> [--force]
 */

import { backupRegistryDirectory, restoreRegistryBackup, type RegistryBackup } from "./backup.js";
import { DEFAULT_DISCOVERY_BUDGET, discoverDidFrom, expiredDiscoveryResult, type DiscoveryResult } from "./discover.js";
import { checkDiscoveryDeadline, DiscoveryDeadlineExceeded } from "./discovery-deadline.js";
import { readTrustListMemory, saveTrustListMemory } from "./trust-list-memory.js";
import { parseDiscoveryCommand } from "./discovery-command.js";
import { isoText } from "./time.js";
import { publishGossipConflict, publishGossipProof, startGossipMonitor, type GossipEndpoint, type GossipWatch } from "./gossip-monitor.js";
import { GossipStore } from "./gossip-store.js";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  setAllowLocalRegistries,
  addRevocation,
  assemblePassport,
  monitorRegistries,
  parseRegistryEndpoints,
  registryEndpoint,
  verifyFederatedPassport,
  verifyPassportChain,
  verifyRegistryCard,
  verifyTrustListCredential,
  didDocumentForRegistration,
  RegistryClient,
  SqliteRegistryStore,
  startRegistryServer,
  promoteReplicaDirectory,
  assertTrustedProxyList,
  decodeTierCredential,
  describeTierVerdict,
  issueTierCredential,
  verifyTierCredential,
  type Tier,
  type AcceptancePolicy,
  type PolicyDecision,
  parseAcceptancePolicy,
  decodeStatusListCredential,
  decodeBitstring,
  didDocumentFromC1,
  FileDidSource,
  FileStatusListFetcher,
  HttpStatusListFetcher,
  issueStatusListCredential,
  SeshatResolver,
  revokedIndexes,
  revokeInList,
  verifyStatusListCredential,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  evaluateCapability,
  decodePaymentReceipt,
  describePaymentTrust,
  issueCompletionAttestation,
  issuePaymentReceipt,
  parseRailConfigs,
  signWorkAgreement,
  verifyPaymentReceipt,
  verifyPaymentReceiptWithRail,
  verifyCompletionAttestation,
  decodeLayerCredential,
  emptyRevocationList,
  evaluateAcceptancePolicy,
  formatIssues,
  fromBaseUnits,
  formatPolicy,
  formatPolicyDecision,
  formatVerifyReport,
  generateAgentIdentity,
  httpRequest,
  identityFromFile,
  issueLayerCredential,
  keyFileFromIdentity,
  LAYER_KEYS,
  MANDATED_ROLES,
  parseRevocationList,
  PassportError,
  presentPassport,
  renewPassport,
  rotateKey,
  revokeKey,
  sampleC1,
  statusEntry,
  validateLayers,
  verifyPresentation,
  verifyPassport,
  type AgentIdentity,
  type AgentKeyFile,
  type C1CoreIdentity,
  type CredentialStatus,
  type IssuerRole,
  type LayerInput,
  type LayerKey,
  type LayerPayload,
  type PassportEnvelope,
  type PresentationDocument,
  type CompletionOutcome,
  type EquivocationProof,
  type FederatedVerifyResult,
  type RegistryEndpoint,
  type IssuerRole as IssuerRoleType,
  type RevocationList,
  type SampleProfile,
  type WorkAgreement,
  type PaymentReceipt,
  type WorkTerms,
  type ActionEntry,
  OracleStore,
  describeDistribution,
  startOracleServer,
} from "./index.js";
import { hashOf } from "./canonical.js";
import { publicJwkFromMultibase } from "./didseshat.js";
import { loadClientPupProver, loadRegistryPupVerifier } from "./zk-loader.js";
import { publishSchemaDocument } from "./schema-publish.js";
import type { Population } from "./governance.js";

/**
 * The version the command line reports, read from package.json so it cannot drift from the release
 * the way a hand-written string does (SECURITY-REVIEW-DOCS 14).
 */
const CLI_VERSION = (() => {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const pkg = JSON.parse(readFileSync(join(here, "..", "..", "package.json"), "utf8")) as { version?: unknown };
    return typeof pkg.version === "string" ? pkg.version : "unknown";
  } catch {
    return "unknown";
  }
})();

const USAGE = `seshat — Seshat ${CLI_VERSION}

  seshat keygen  --out <dir> [--recovery]             create an agent: did:seshat + three keys
                                                   (--recovery adds the optional recovery key)
  seshat issue   --keys <identity> --draft <draft>    issue a passport
              --status <entry | <list-id>#<index>>  where this DID's status lives (required)
              [--home-registry <did>]              the registry that speaks for this DID;
                                                   read from the --status file when it is there
              [--no-status]                        declare no status entry at all: the passport
                                                   cannot be revoked, and no registry will take it
              --out <passport.json> [--days N]
  seshat renew   --keys <identity> --passport <p>     re-issue C1 (keeps other layers as signed)
              --out <p2> [--rotate verification|assertion|agreement|recovery] [--out-keys <f>]
              [--authorised-by assertion|recovery]  who signs the rotation; recovery is the
                                                   lost-assertion-key path and rotates nothing else
              [--revoke recovery]                  take the recovery key out of service
              [--status <entry.json | <list-id>#<index>>]  where this DID's status lives
              [--home-registry <did>]              keeps the one the previous C1 named unless
                                                   given
  seshat verify  <passport> [--revocations <file>]    verify with no network call
              [--status-lists <dir> | --status-list-url <registry-url>]
              [--max-status-list-age <dur>]
              [--policy <file>]                    the relying party's own requirements, as
                                                   JSON; a policy that refuses a passport the
                                                   verifier accepted exits 3
              [--trusted-cards <file|dir>]         the issuer cards this verifier holds itself,
                                                   so an offline run can reach role-attested
              [--counterparty-attestations <f|dir>] the other side's completion attestations, so
                                                   a loop of attestations can be seen at all
              [--quorum-group <key>=<k>-of-<n>]     a FROST group key this verifier accepts, and
                                                   the threshold it was dealt; repeat or comma-separate
              [--registry <did@url>[,<did@url>...]] [--max-chain-depth <n>]
              [--seen-serials <file>]              verify against the DID's home registry,
                                                   reached through the registries you trust
              [--equivocation-proof <file>]        refuse if a monitor proved this DID has
                                                   two homes
              [--ca <pem>]                         trust this certificate authority for the
                                                   registries' TLS
              [--require-revocation-checked]       refuse a passport whose revocation was not
                                                   checked, instead of reporting valid-unchecked
              [--allow-stale-live] [--verbose] [--json]
              [--allow-self-issued <layer>[,<layer>]]
                                                   accept a layer's credential from the agent
                                                   itself, naming it: the papers give C2 to a guild,
                                                   C3 to a guard, C4 to a registry and so on, and a
                                                   credential the agent signs for one of those is its
                                                   own account of itself, refused by default (R-034)
  seshat inspect <passport>                           print the claims, unverified
  seshat capability --passport <p> --capability <name> [--amount <a> --currency <C>]
                  [--count <n>] [--allow-self-issued <layer>[,<layer>]]
                  [--json]                         may this passport do this, within its own limits
      The answer is read from the C2 the passport carries, and it is only an answer when the passport verifies:
      a capability list in a passport that did not verify is a claim by nobody, and the exit code says so.
      --allow-self-issued names a layer the agent signed for itself, which a verifier refuses by default (R-034).
  seshat revoke  --list <file> (--id <vc-id> | --did <did>) [--reason <text>]
  seshat demo                                         run the two-agent demo
  seshat work agree  --terms <f> --keys <id> --passport <p> --out <agreement.json>
                                                   sign the work agreement as one party; the signing key is checked
                                                   against the party's own archive at the instant the terms say
                                                   they were made, and refused if it was not current then
  seshat work attest --agreement <f> --keys <client> --passport <p> [--outcome completed|partial]
                  [--quality 0.9] --out <attestation.jws>
                                                   the client attests the work was done; the verification key is
                                                   checked against the client's own archive at the instant the
                                                   attestation records, and refused if it was not current then
  seshat work attach --passport <p> --attestation <f> [--client <client passport>]
                  --out <p2>                       put the attestation into the passport
  seshat work verify --attestation <f> [--worker <p>] [--client <p>]
                                                   verify one attestation, offline
  seshat work pay    --agreement <f> --keys <party> --passport <p> --rail <token> --external-ref <ref>
                  [--amount <a>] [--paid-at <t>] --out <receipt.json>
                                                   record a payment as one party (work 0.2); the assertion key is
                                                   checked against the party's own archive at paid_at
  seshat work reverse --receipt <f> --keys <party> --passport <p> --external-ref <ref>
                  [--amount <a>] [--paid-at <t>] --out <reversal.json>
                                                   record a reversal of a payment; the assertion key is checked
                                                   against the party's own archive at the reversal's instant
  seshat work payment --receipt <f> [--worker <p>] [--client <p>] [--rail <p>]
                  [--rails <config.json>] [--json]
                                                   verify a payment receipt, offline; with --rails, read the chain
  seshat work demo                                    the whole loop, two identities
  seshat did document --passport <p> --keys <id> --out <doc.json>
                                                   build and sign the DID document
  seshat did resolve <did> [--source <dir>] [--json]  resolve a DID to its document
  seshat did discover <did> --registry <did@url>[,...] [--json]
                   [--max-chain-depth <n>] [--ca <pem>] [--allow-local <origin>[,...]]
                   [--accept-voucher <voucherDid>=<registryDid>@<url>[,...]]
                                                   accept a voucher's card from its own registry
                                                   look for a home within a configured trust scope
  seshat statuslist create --keys <issuer> --out <f> [--size N] [--revoke 1,2]
                                                   publish a revocation status list
  seshat statuslist revoke --list <f> --index N --keys <issuer> --out <f>
                                                   revoke one index and re-sign the list
  seshat statuslist show --list <f>                   read a list without trusting it
  seshat present --keys <identity> --passport <p> --aud <did> [--disclose C2:claim,claim] (--nonce n | --allow-no-challenge)
                                                   make a presentation: the layers you choose, with
                                                   the claims you choose opened (SD-JWT+KB)
  seshat present --presentation <file> --aud <did> (--nonce n | --allow-no-challenge)
                 [--allow-self-issued <layer>[,<layer>]] [--registry-key <did>=<file>]
  seshat chain verify <file...|dir> [--json]          a history of passport versions: ordered,
                                                   gap-free, one DID, with its Merkle root
  seshat statuslist watch --url <registry> [--since <serial>] [--wait <s>] [--once] [--json]
                                                   wait for the registry to sign a newer list,
                                                   and print what changed; the notify path a
                                                   verifier uses instead of polling
  seshat card fetch --registry <url> --did <did> --out <file>
                                                   fetch that DID's card from the registry that holds it, in the
                                                   shape --trusted-cards reads: a verifier that holds no card for
                                                   an issuer cannot check the layer it signed
  seshat credential issue --keys <issuer> --subject <did> --layer C2_technical_qualifications
              --payload <file> --out <credential.jws> [--role <role>] [--days N]
                                                   sign one layer credential for a subject, on the issuer's
                                                   own machine; the subject places it with a draft layer of
                                                   {"credential": "<this file>"}, and the issuer's key never
                                                   leaves its machine (issuer_keys in a draft is the older
                                                   path, and it does hand the key over)
  seshat tier issue --keys <authority> --worker <did> --client <did> --tier gold
                 --out <credential> [--attestation <id>] [--nonce-out <f>]
                 [--status-list <list-id> --status-index <n>]
                                                   vouch for a client's tier without naming it;
                                                   with a status entry, the authority can revoke it
  seshat tier verify --credential <f> --authority <passport> [--worker <passport>]
                 [--trusted-authority <passport>] [--tier <tier>]
                 [--attestation <f>] [--nonce <nonce>]
                 [--status-lists <dir> | --status-list-url <url>]
                 [--max-status-list-age <dur>] [--allow-unchecked-revocation]
      Without --trusted-authority the authority's card came with the credential, so the verifier
      can say the key is the authority's and not who the authority is: the authority is reported
      peer-attested and a required tier fails. --tier also requires the completion behind it:
      --attestation names it, and --nonce is the client's, which is what says which completion the
      credential commits to. A credential that declares a status list is checked against it when
      --status-lists or --status-list-url says how to reach it, and fails when neither does:
      --allow-unchecked-revocation is the explicit way to accept one that was not checked.
                 [--tier gold]                     check a tier credential, offline
  seshat registry serve --dir <dir> [--port 8080] [--host <addr>] [--public-url <url>]
                     [--admin-port <port>]  put admin routes on a separate loopback listener
                     [--replication-token <token>]  serve signed checkpoints at
                                                   /replication/checkpoint to a replica holding
                                                   this token; unset means the route does not exist
                     [--replica-of <url> --replica-did <did> --replica-key <multibase>
                      --replica-token <token>]  serve as a read-only replica of that primary:
                                                   reads come from the last checkpoint it
                                                   verified, writes are refused
                     [--db sqlite] [--tls-cert <pem> --tls-key <pem>]
                     [--max-registrations <n>] [--status-list-capacity <bits>]
                     [--log-json] [--require-https] [--allow-unsigned-reservations]
                     [--drain-delay <s>] [--drain-timeout <s>]
              [--rate-limit <requests-per-minute> | --no-rate-limit]
              [--trusted-proxy <ip[,ip|range]>]    whose X-Forwarded-For is believed; empty
                                                   means the header is ignored
              [--ca <pem>]                         trust this CA for the other registries' TLS
              [--require-https]                    refuse a plain-http registry endpoint
              [--trust <did@url>[,<did@url>...]]   the registries this one accepts, published
                                                   as its signed trust list at /trustlist
              [--max-trust-chain-depth <n>]        how far it follows trust lists when it
                                                   verifies a passport homed elsewhere
              [--drain-timeout <seconds>]          how long a stop waits for in-flight requests
                                                   (default 10); a second signal does not wait
              [--drain-delay <seconds>]            keep answering, and answer /ready with 503,
                                                   for this long before the port closes, so a
                                                   load balancer can see the stop coming
                                                   run the registry, with the browser surface
                                                   at /ui
  seshat gossip serve --dir <dir> --keys <key-file> --gossip-config <file>
                   [--host <loopback>] [--port 8082] [--tls-cert <pem> --tls-key <pem>] [--ca <pem>]
  seshat gossip status --dir <dir> --keys <key-file> --gossip-config <file> [--json]
  seshat gossip publish --dir <dir> --keys <key-file> --gossip-config <file> [--ca <pem>]
                     --publish-conflict --peer <did> --registry <did> --tree-size <n>
                     --publish-proof --peer <did> --proof <proofs.json>
                                                   send one held conflict, or one equivocation proof
  seshat monitor --registry <did@url>[,<did@url>]    compare the registries' signed logs and
              [--out <proofs.json>] [--state <f>]  output proofs only with independent subject cards
              [--trusted-cards <path>] [--ca <pem>] [--json]
  seshat registry trustlist --url <u> [--ca <pem>] [--json]
                                                   print a registry's trust list, verified
                                                   against the registry's own card
  (every seshat registry command and seshat verify accept --ca <pem> for a private TLS authority)
  (a registry endpoint at loopback, link-local, a private range or 0.0.0.0 is refused unless --allow-local-registries
   is given, and that flag is refused when NODE_ENV is production: a trust list must not point a verifier at this
   machine or at a cloud metadata service)
  seshat registry status-entry --url <u> (--did <did> | --keys <key file>) [--out <f>]
                                                   reserve this DID's bit, and print the status
                                                   entry a passport must declare
  seshat registry register --url <u> --passport <p> --keys <id> [--kind issuer] [--role guild]
              [--status-entry-out <f>] [--out <new passport>]
                                                   register an agent or an issuer; with --out, write
                                                   the new version that names the document the
                                                   registry published (R-005)
  seshat registry revoke --url <u> --dir <dir> --did <did> [--reason <text>]
                                                   revoke a registered DID (admin token)
  seshat registry deactivate --url <u> --dir <dir> --did <did> [--reason <text>]
                                                   take a DID out of circulation, for good
  seshat registry verify --url <u> --passport <p>     verify a passport against the registry
  seshat registry backup --dir <dir> --out <f>     back up a registry directory: its keys, its records and its log
  seshat registry restore --from <f> --dir <dir> [--force]
                                                   restore a backup into a directory, refusing to overwrite one
                                                   that already holds a registry unless --force
  seshat registry promote --dir <dir>             make a replica directory a writable primary, in a new
                                                   epoch; the old primary must be fenced or shut down first
  seshat schema publish --dir <tree> --path <file> --document <file> --change <jws> --population <json>
                                                   publish a schema document into a tree, if its change carries
                                                   the share the tree's baseline requires (R-073)
  seshat oracle init --dir <dir> --network-name <name>  create an oracle and the network it speaks for
              [--role-attested <did,did>]          issuers whose word it weighs as role-attested
  seshat oracle ingest --dir <dir> --records <file>    verify signed attestations, vouches and logs,
                                                   and keep the facts they prove
  seshat oracle cycle --dir <dir> [--now <iso>]        publish the snapshot the boundary calls for,
                                                   and the parameters when it closes a quarter
  seshat oracle show --dir <dir>                       print the latest snapshot and parameters
  seshat oracle verify --dir <dir> --snapshot <id>     re-check a snapshot from its records
  seshat oracle serve --dir <dir> --port <n> [--host <addr>]
                                                   serve /parameters, /snapshots and /distribution

Draft format:
  { "agent_name": "Scribe", "agent_version": "1.2.0", "creator_did": "did:seshat:...",
    "layers": {
      "C2_technical_qualifications": {
        "issuer_role": "guild",              // must be the role the paper mandates
        "issuer_keys": "guild.keys.json",    // omit to have the agent sign it itself
        "issuer_name": "Guild of Legal Agents",
        "payload": { ...the layer... }
      }
    } }

Exit codes for verify: 0 valid, 2 valid but revocation not checked, 1 invalid or error.
`;

/**
 * Every flag the command line reads. A flag that is not here is a typo, and a typo used to run
 * unguarded with no diagnostic: `--require-htps` started a registry that served plain HTTP and said
 * nothing (SECURITY-REVIEW-OPS 3). A test reads the source and fails if a flag is used and not
 * listed, so this table cannot drift.
 */
export const KNOWN_FLAGS: readonly string[] = [
  // `seshat schema publish`: the tree, the document's path inside it, the document, the signed change that carries
  // its approvals, the population the verifier names, and the keys that resolve an approver's kid.
  "path",
  "document",
  "change",
  "population",
  "records",
  "cards",
  "snapshot",
  "now",
  "network-name",
  "role-attested",
  "allow-self-issued",
  "allow-unchecked-revocation",
  "authorised-by",
  "accept-voucher",
  "allow-local",
  "allow-local-registries",
  "allow-stale-live",
  "allow-no-challenge",
  "admin-port",
  "amount",
  "attestation",
  "ca",
  "capability",
  "client",
  "count",
  "currency",
  "days",
  "db",
  "did",
  "drain-delay",
  "drain-timeout",
  "equivocation-proof",
  "external-ref",
  "force",
  "home-registry",
  "host",
  "id",
  "json",
  "keys",
  "kind",
  "known-registry",
  "log-json",
  "max-chain-depth",
  "rails",
  "max-status-list-age",
  "max-registrations",
  "status-list-capacity",
  "max-trust-chain-depth",
  "no-rate-limit",
  "no-status",
  "nonce",
  "nonce-out",
  "out",
  "out-keys",
  "outcome",
  "rail",
  "receipt",
  "recovery",
  "policy",
  "paid-at",
  "proof",
  "publish-proof",
  "port",
  "allow-unsigned-reservations",
  "counterparty-attestations",
  "disclose",
  "aud",
  "passport",
  "presentation",
  "require-revocation-checked",
  "once",
  "wait",
  "trusted-cards",
  "quorum-group",
  "public-url",
  "quality",
  "rate-limit",
  "reason",
  "registry",
  "document-url",
  "require-fresh-live",
  "replica-ca",
  "replica-did",
  "replica-key",
  "replica-max-lag",
  "replica-max-stale",
  "replica-of",
  "replica-poll",
  "replica-token",
  "replication-token",
  "require-https",
  "revocations",
  "revoke",
  "role",
  "rotate",
  "seen-serials",
  "since",
  "size",
  "source",
  "state",
  "status",
  "registry-key",
  "status-entry-out",
  "status-index",
  "subject",
  "layer",
  "payload",
  "status-list",
  "status-list-url",
  "status-lists",
  "terms",
  "tier",
  "tls-cert",
  "tls-key",
  "trust",
  "trust-file",
  "trust-list-validity",
  "trusted-authority",
  "trusted-proxy",
  "verbose",
  "worker",
  "agreement",
  "authority",
  "credential",
  "dir",
  "draft",
  "from",
  "gossip-config",
  "peer",
  "publish-conflict",
  "tree-size",
  "index",
  "list",
  "passport",
  "url",
];

/** Flags every command accepts. */
const GLOBAL_FLAGS = new Set(["help", "json", "verbose"]);

interface Args {
  positional: string[];
  flags: Map<string, string | true>;
}

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i] as string;
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq !== -1) {
        flags.set(token.slice(2, eq), token.slice(eq + 1));
        continue;
      }
      const name = token.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags.set(name, next);
        i += 1;
      } else {
        flags.set(name, true);
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

const flagString = (a: Args, n: string): string | null => {
  const v = a.flags.get(n);
  return typeof v === "string" ? v : null;
};
const flagBool = (a: Args, n: string): boolean => a.flags.get(n) === true || a.flags.get(n) === "true";
/**
 * `--allow-self-issued C2_technical_qualifications,C3_security_record` (R-034).
 *
 * A layer name the flag cannot read is refused rather than ignored: a typo would otherwise read as an
 * escape that was granted, or as nothing having been asked for.
 */
const selfIssuedLayers = (a: Args): LayerKey[] => {
  const layers = (flagString(a, "allow-self-issued") ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  for (const layer of layers) {
    if (!(LAYER_KEYS as readonly string[]).includes(layer)) {
      throw new Error(`--allow-self-issued names ${layer}, which is not a layer; the layers are ${LAYER_KEYS.join(", ")}`);
    }
  }
  return layers as LayerKey[];
};
/**
 * Refuse a flag this command does not read.
 *
 * `main` refuses a flag no command knows, and that is not enough here: `--passport` is known because other commands
 * read it, so `work pay --passport x` passed the global check, was never read by the command, and issued a receipt
 * with no key check and exit 0. A caller cannot tell that from the check having run, so on the work commands that
 * sign an unread flag is an error, whether or not some other command reads it. \`issue\` and \`renew\` sign too and are
 * not behind this guard; they are named here so the narrower scope is a decision a reader can see.
 */
function refuseUnknownFlags(a: Args, command: string, allowed: readonly string[]): void {
  const unknown = [...a.flags.keys()].filter((name) => !allowed.includes(name));
  if (unknown.length > 0) {
    throw new Error(
      `${command} does not take ${unknown.map((name) => `--${name}`).join(", ")}: it reads ${allowed.map((name) => `--${name}`).join(", ")}`,
    );
  }
}

const requireFlag = (a: Args, n: string): string => {
  const v = flagString(a, n);
  if (v === null) throw new Error(`missing required flag --${n}`);
  return v;
};

/** `600`, `30s`, `10m`, `2h`, `1d` — a duration a person can type. */
function parseSeconds(value: string, flag: string): number {
  const match = /^(\d+)\s*(s|m|h|d)?$/i.exec(value.trim());
  if (!match) {
    throw new Error(`--${flag} must be a number of seconds or a duration such as 30m or 2h, got ${value}`);
  }
  const amount = Number(match[1]);
  if (amount <= 0) throw new Error(`--${flag} must be greater than zero`);
  const unit = (match[2] ?? "s").toLowerCase();
  return amount * (unit === "m" ? 60 : unit === "h" ? 3600 : unit === "d" ? 86400 : 1);
}

/**
 * A status entry, from the file `seshat registry status-entry --out` wrote, from the whole
 * registration response, or inline as `<list-id>#<index>` — plus the registry that issued it,
 * when the file carries one.
 *
 * `seshat registry status-entry --out` writes `{ registry_did, status_entry }`, so a passport
 * issued from that file names its home without the operator copying a DID by hand. A plain
 * entry file, or `<list-id>#<index>`, still works: a passport with no home is a
 * single-registry passport.
 */
function parseStatusFile(value: string): { entry: CredentialStatus; homeRegistry: string | null } {
  if (existsSync(value)) {
    const raw = readJson(value) as unknown;
    const wrapper = raw !== null && typeof raw === "object" ? (raw as Record<string, unknown>) : null;
    const candidate = wrapper && "status_entry" in wrapper ? wrapper.status_entry : raw;
    const home =
      wrapper && typeof wrapper.registry_did === "string"
        ? wrapper.registry_did
        : wrapper && typeof wrapper.home_registry === "string"
          ? wrapper.home_registry
          : null;
    if (typeof candidate === "string") {
      const parsed = parseStatusFile(candidate);
      return { entry: parsed.entry, homeRegistry: home ?? parsed.homeRegistry };
    }
    if (candidate !== null && typeof candidate === "object") {
      return { entry: candidate as CredentialStatus, homeRegistry: home };
    }
    throw new Error(`${value} does not contain a status entry`);
  }
  const hash = value.lastIndexOf("#");
  if (hash > 0) {
    const index = Number(value.slice(hash + 1));
    if (!Number.isInteger(index) || index < 0) {
      throw new Error(`--status index must be a non-negative integer, got ${value.slice(hash + 1)}`);
    }
    return { entry: statusEntry(value.slice(0, hash), index), homeRegistry: null };
  }
  throw new Error(`--status must be a status entry file or <list-id>#<index>, got ${value}`);
}

function readJson(path: string): unknown {
  const text = readFileSync(path, "utf8");
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`${path} is not valid JSON: ${error instanceof Error ? error.message : "?"}`);
  }
}

function readPassport(path: string): PassportEnvelope {
  const value = readJson(path);
  if (value === null || typeof value !== "object") throw new Error(`${path} is not a passport object`);
  return value as PassportEnvelope;
}

/**
 * Cards the verifier got from a source it chose, read from disk.
 *
 * `--trusted-cards` takes a file or a directory. Two shapes are read: a registry card file
 * (`{ did, c1_credential }`, what `GET /card/<did>` returns) and a passport, from which only the
 * subject's own C1 is taken.
 *
 * The second half is the rule, not a convenience. A passport also carries an `issuers` map, and
 * those are the presenter's copies of other parties' cards: taking them from a file the verifier
 * was pointed at would launder exactly the cards this flag exists to replace. So pointing this flag
 * at the passport being verified adds one card, for that passport's own subject, and nothing else.
 */
function loadTrustedCards(path: string): {
  cards: Record<string, string>;
  files: number;
  roleAttestations: Record<string, { attestation: string; registryCard: string }>;
} {
  const target = resolve(path);
  if (!existsSync(target)) throw new Error(`--trusted-cards ${path}: no such file or directory`);
  const files: string[] = [];
  if (statSync(target).isDirectory()) {
    for (const entry of readdirSync(target).sort()) {
      if (entry.endsWith(".json")) files.push(join(target, entry));
    }
  } else {
    files.push(target);
  }
  const cards: Record<string, string> = {};
  const roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  for (const file of files) {
    const raw = readJson(file);
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) continue;
    const record = raw as Record<string, unknown>;
    if (typeof record.did === "string" && typeof record.c1_credential === "string") {
      cards[record.did] = record.c1_credential;
      // The registry's attestation of what this DID is, when the file carries one. Without it the DID's
      // role stays self-claimed: a card names a key, and only the registry says what role the key holds.
      const registryCard = record.registry_card as { did?: unknown; c1_credential?: unknown } | undefined;
      if (
        typeof record.attestation === "string" &&
        registryCard !== undefined &&
        typeof registryCard === "object" &&
        registryCard !== null &&
        typeof registryCard.c1_credential === "string"
      ) {
        roleAttestations[record.did] = {
          attestation: record.attestation,
          registryCard: registryCard.c1_credential,
        };
      }
      continue;
    }
    const c1 = (record.credentials as Record<string, unknown> | undefined)?.C1_core_identity;
    if (typeof c1 !== "string") continue;
    try {
      const payload = decodeLayerCredential(c1);
      const did = (payload.layer as { did?: unknown }).did;
      if (typeof did === "string") cards[did] = c1;
    } catch {
      // An unreadable card is refused by the verifier when it is used, not here.
    }
  }
  if (Object.keys(cards).length === 0) {
    throw new Error(
      `--trusted-cards ${path}: no card found. A card file is { "did": ..., "c1_credential": ... }; a passport contributes only its own subject's C1`,
    );
  }
  return { cards, files: files.length, roleAttestations };
}

/**
 * The counterparties' completion attestations, read from disk.
 *
 * A loop is invisible from one passport: it carries the attestations that point at its subject and
 * nothing about what that subject signed for anyone else. These files are the other side, and each
 * one is a JWS: raw, JSON-quoted, or an array of them.
 */
function loadCounterpartyAttestations(path: string): { attestations: string[]; cards: Record<string, string> } {
  const target = resolve(path);
  if (!existsSync(target)) throw new Error(`--counterparty-attestations ${path}: no such file or directory`);
  const files = statSync(target).isDirectory()
    ? readdirSync(target)
        .filter((entry) => entry.endsWith(".jws") || entry.endsWith(".json"))
        .sort()
        .map((entry) => join(target, entry))
    : [target];
  const found: string[] = [];
  const cards: Record<string, string> = {};
  for (const file of files) {
    const text = readFileSync(file, "utf8").trim();
    if (text === "") continue;
    if (text.startsWith("{")) {
      // The other side's own record: its attestations, and the card that lets their signatures be
      // checked. A verifier that holds only the attestations cannot verify them, so the loop stays
      // invisible; a passport carries both.
      const raw = JSON.parse(text) as { attestations?: unknown; credentials?: Record<string, unknown> };
      if (Array.isArray(raw.attestations)) {
        found.push(...(raw.attestations as unknown[]).filter((entry): entry is string => typeof entry === "string"));
      }
      const c1 = raw.credentials?.C1_core_identity;
      if (typeof c1 === "string") {
        try {
          const did = (decodeLayerCredential(c1).layer as { did?: unknown }).did;
          if (typeof did === "string") cards[did] = c1;
        } catch {
          // An unreadable card is refused where it is used.
        }
      }
      continue;
    }
    if (text.startsWith("[")) {
      const parsed = JSON.parse(text) as unknown;
      if (!Array.isArray(parsed) || parsed.some((entry) => typeof entry !== "string")) {
        throw new Error(`${file}: an attestation array must hold JWS strings`);
      }
      found.push(...(parsed as string[]));
      continue;
    }
    if (text.startsWith('"')) {
      const parsed = JSON.parse(text) as unknown;
      if (typeof parsed !== "string") throw new Error(`${file}: expected a JWS string`);
      found.push(parsed);
      continue;
    }
    if (text.split(".").length !== 3) {
      throw new Error(`${file} is not a completion attestation: expected a compact JWS, a JSON string, or an array of them`);
    }
    found.push(text);
  }
  if (found.length === 0) throw new Error(`--counterparty-attestations ${path}: no attestation found`);
  return { attestations: found, cards };
}

function writeOut(path: string, content: string): void {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, content.endsWith("\n") ? content : `${content}\n`, "utf8");
}

function loadIdentity(path: string): AgentIdentity {
  return identityFromFile(readJson(path) as AgentKeyFile);
}

interface DraftLayer {
  payload?: unknown;
  /**
   * A credential the issuer signed on its own machine, used as-is.
   *
   * This is the path that does not move an issuer's private key: the guild (or guard, or registry) runs
   * `seshat credential issue` and sends the credential, and the subject's `issue` places it. `issuer_keys` is the
   * legacy path that hands the issuer's key file to the subject's process; it still works, and it is what this
   * replaces.
   */
  credential?: string;
  issuer_role?: IssuerRole;
  issuer_keys?: string;
  issuer_name?: string;
}

interface Draft {
  agent_name: string;
  agent_version: string;
  creator_did: string;
  layers: Partial<Record<LayerKey, DraftLayer>>;
}

async function cmdKeygen(args: Args): Promise<number> {
  const outDir = flagString(args, "out") ?? ".";
  // A recovery key is declared at issuance or never: adding one later is a change to C1 that only
  // the assertion key could sign, which is the key it exists to replace (SPEC §3.2).
  const identity = generateAgentIdentity({ recovery: flagBool(args, "recovery") });
  const path = join(outDir, "agent.keys.json");
  writeOut(path, JSON.stringify(keyFileFromIdentity(identity), null, 2));
  chmodSync(path, 0o600);
  process.stdout.write(`wrote ${path} (mode 0600, keep it private)\n`);
  process.stdout.write(`did            ${identity.did}\n`);
  for (const role of ["verification", "assertion", "agreement"] as const) {
    process.stdout.write(`key ${role.padEnd(12)} ${identity.did}#${identity.keys[role].keyId}\n`);
  }
  if (identity.keys.recovery) {
    process.stdout.write(`key recovery     ${identity.did}#${identity.keys.recovery.keyId} (signs a rotation and nothing else)\n`);
  }
  return 0;
}

/** A C2 credential has to name the party that signs C2 (R-023, §18.2). */
function refuseC2ThatNamesSomebodyElse(layer: LayerKey, payload: unknown, signerDid: string): void {
  if (layer !== "C2_technical_qualifications") return;
  const credentials = (payload as { credentials?: unknown } | null)?.credentials;
  if (!Array.isArray(credentials)) return;
  credentials.forEach((entry, index) => {
    const named = (entry as { issuer_did?: unknown } | null)?.issuer_did;
    if (typeof named !== "string" || named === signerDid) return;
    throw new Error(
      `C2.credentials[${index}].issuer_did names ${named}, but this draft leaves C2 to be signed by ${signerDid}: a C2 credential has to name the party that signs C2 (R-023). Give the layer issuer_role and issuer_keys so a guild signs it, or name ${signerDid} in the payload`,
    );
  });
}

async function cmdIssue(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const draftPath = requireFlag(args, "draft");
  const outPath = requireFlag(args, "out");
  const days = flagString(args, "days");

  const identity = loadIdentity(keysPath);
  const statusValue = flagString(args, "status");
  const noStatus = flagBool(args, "no-status");
  if (statusValue === null && !noStatus) {
    throw new Error(
      "issue needs --status <entry file | <list-id>#<index>>, which is where a verifier finds out this DID was revoked, or --no-status for a passport that cannot be revoked at all",
    );
  }
  const parsed = statusValue !== null ? parseStatusFile(statusValue) : { entry: null, homeRegistry: null };
  const credentialStatus = parsed.entry;
  const homeFromStatus = parsed.homeRegistry;
  const homeRegistry = flagString(args, "home-registry") ?? homeFromStatus;
  if (homeRegistry !== null && !/^did:seshat:[0-9a-f]{64}$/.test(homeRegistry)) {
    throw new Error(`--home-registry must be a did:seshat identifier, got ${homeRegistry}`);
  }
  const draft = readJson(draftPath) as Draft;
  if (typeof draft.agent_name !== "string" || typeof draft.creator_did !== "string") {
    throw new Error("draft needs agent_name and creator_did");
  }

  const profile: SampleProfile = {
    name: draft.agent_name,
    version: draft.agent_version ?? "0.0.0",
    domain: "general",
    subdomain: "general",
    languages: [],
    guild: "",
    guildDid: "",
    creatorDid: draft.creator_did,
  };

  const c1 = sampleC1(identity, profile);
  const payloads: Partial<Record<LayerKey, unknown>> = { C1_core_identity: c1 };
  for (const [key, value] of Object.entries(draft.layers ?? {})) {
    payloads[key as LayerKey] = (value as DraftLayer).payload;
  }
  const validation = validateLayers(payloads);
  if (!validation.ok) {
    process.stderr.write(`draft is invalid:\n${formatIssues(validation.issues)}\n`);
    return 1;
  }

  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: c1,
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
      ...(credentialStatus ? { credentialStatus } : {}),
    },
  ];
  const issuerCards: Record<string, string> = {};

  for (const [key, value] of Object.entries(draft.layers ?? {})) {
    const layer = key as LayerKey;
    const spec = value as DraftLayer;
    if (spec.credential !== undefined) {
      if (spec.payload !== undefined || spec.issuer_keys !== undefined) {
        throw new Error(
          `${layer}: a draft layer carries either credential or payload and issuer_keys, not both; the credential is already signed`,
        );
      }
      const decoded = decodeLayerCredential(spec.credential);
      if (decoded.seshat.layer !== layer) {
        throw new Error(`${layer}: the credential supplied here is a ${decoded.seshat.layer} credential`);
      }
      if (decoded.sub !== identity.did) {
        throw new Error(`${layer}: the credential is about ${decoded.sub}, and this passport is about ${identity.did}`);
      }
      layers.push({ layer, credential: spec.credential });
      continue;
    }
    const role = spec.issuer_role ?? MANDATED_ROLES[layer][0];
    if (!MANDATED_ROLES[layer].includes(role)) {
      process.stderr.write(
        `warning: ${layer} is mandated to ${MANDATED_ROLES[layer].join(" or ")}, but the draft names ${role}; it will grade as peer-attested\n`,
      );
    }


    if (spec.issuer_keys) {
      const issuer = loadIdentity(spec.issuer_keys);
      if (issuer.did === identity.did) {
        throw new Error(`${layer}: issuer_keys is the subject's own key file; omit issuer_keys for a self-issued layer`);
      }
      if (!issuerCards[issuer.did]) {
        issuerCards[issuer.did] = await issueLayerCredential({
          layer: "C1_core_identity",
          payload: sampleC1(issuer, {
            ...profile,
            name: spec.issuer_name ?? `${role} for ${draft.agent_name}`,
            creatorDid: issuer.did,
          }),
          subjectDid: issuer.did,
          issuerDid: issuer.did,
          issuerRole: "agent",
          issuerKey: issuer.keys.verification,
        });
      }
      refuseC2ThatNamesSomebodyElse(layer, spec.payload, issuer.did);
      layers.push({
        layer,
        payload: spec.payload as LayerPayload,
        issuerDid: issuer.did,
        issuerRole: role,
        issuerKey: issuer.keys.verification,
      });
    } else {
      refuseC2ThatNamesSomebodyElse(layer, spec.payload, identity.did);
      layers.push({
        layer,
        payload: spec.payload as LayerPayload,
        issuerDid: identity.did,
        issuerRole: role,
        issuerKey: identity.keys.verification,
      });
    }
  }

  const passport = await assemblePassport({
    subjectDid: identity.did,
    layers,
    issuerCards,
    ...(homeRegistry ? { homeRegistry } : {}),
    ...(days ? { validForSeconds: Math.round(Number(days) * 86400) } : {}),
  });

  writeOut(outPath, JSON.stringify(passport, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`subject  ${identity.did}\n`);
  process.stdout.write(`layers   ${Object.keys(passport.credentials).length} credential(s)\n`);
  process.stdout.write(`hash     ${passport.passport_meta.passport_hash}\n`);
  process.stdout.write(
    credentialStatus
      ? `status   ${credentialStatus.statusListCredential}#${credentialStatus.statusListIndex}\n`
      : "status   none: this passport declares no status entry, so nobody can revoke it, and a registry will refuse to register it\n",
  );
  process.stdout.write(
    homeRegistry
      ? `home     ${homeRegistry} (the registry that speaks for this DID)\n`
      : "home     none: this passport is verifiable offline only, and federated verification will refuse it\n",
  );
  return 0;
}

async function cmdRenew(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const passportPath = requireFlag(args, "passport");
  const outPath = requireFlag(args, "out");
  const rotateRole = flagString(args, "rotate");

  let identity = loadIdentity(keysPath);
  const previous = readPassport(passportPath);
  const previousC1 = decodeLayerCredential(previous.credentials.C1_core_identity as string).layer as C1CoreIdentity;

  let c1 = previousC1;

  // Taking a key out of service (SPEC §3). The recovery key is what this is for: it is the one key
  // that cannot be rotated away by an assertion key the agent no longer holds, so a leaked one has
  // to be retired on its own without disturbing the others.
  const revokeRole = flagString(args, "revoke");
  if (revokeRole !== undefined && revokeRole !== null) {
    if (revokeRole !== "recovery") throw new Error(`--revoke must be recovery, got ${revokeRole}`);
    const target = c1.key_archive.find((entry) => entry.role === "recovery" && entry.revoked_at === null);
    if (!target) throw new Error("this DID has no live recovery key to revoke");
    const revoked = revokeKey({ c1, keyId: target.key_id });
    c1 = revoked.c1;
    const { recovery: _retired, ...remainingKeys } = identity.keys;
    identity = { ...identity, keys: remainingKeys as typeof identity.keys };
    const keysOut = flagString(args, "out-keys") ?? keysPath;
    writeOut(keysOut, JSON.stringify(keyFileFromIdentity(identity), null, 2));
    chmodSync(keysOut, 0o600);
    process.stdout.write(`revoked  ${identity.did}#${target.key_id} at ${new Date().toISOString()}\n`);
    process.stdout.write(`wrote ${keysOut}\n`);
  }

  if (rotateRole) {
    if (rotateRole !== "verification" && rotateRole !== "assertion" && rotateRole !== "agreement" && rotateRole !== "recovery") {
      throw new Error(`--rotate must be verification, assertion, agreement or recovery, got ${rotateRole}`);
    }
    // Who authorises this rotation. The recovery key exists for the case where the assertion key is
    // gone, and it authorises an assertion rotation and nothing else (SPEC §3).
    const authorisedBy = flagString(args, "authorised-by") ?? "assertion";
    if (authorisedBy !== "assertion" && authorisedBy !== "recovery") {
      throw new Error(`--authorised-by must be assertion or recovery, got ${authorisedBy}`);
    }
    const authorisingKey = authorisedBy === "recovery" ? identity.keys.recovery : identity.keys.assertion;
    if (!authorisingKey) throw new Error(`this identity has no ${authorisedBy} key to authorise the rotation with`);
    if (authorisedBy === "recovery" && rotateRole !== "assertion") {
      throw new Error("a recovery key rotates the assertion key and nothing else");
    }
    const result = rotateKey({
      c1,
      role: rotateRole,
      assertionKey: authorisingKey,
      reason: flagString(args, "reason") ?? (authorisedBy === "recovery" ? "recovery" : "scheduled rotation"),
    });
    c1 = result.c1;
    identity = { ...identity, keys: { ...identity.keys, [rotateRole]: result.newKey } };
    const keysOut = flagString(args, "out-keys") ?? keysPath;
    writeOut(keysOut, JSON.stringify(keyFileFromIdentity(identity), null, 2));
    chmodSync(keysOut, 0o600);
    process.stdout.write(`rotated ${rotateRole} key -> ${identity.did}#${result.newKey.keyId}\n`);
    process.stdout.write(`wrote ${keysOut}\n`);
  }

  // The location the registry publishes for this DID (R-005). It is set at registration, not at
  // issue, because the document a verifier fetches has to be the one the registry vouches for: at
  // issue there is no registry yet, and a URL guessed then is a promise about a server nobody asked.
  const documentUrl = flagString(args, "document-url");
  if (documentUrl !== null) {
    if (!/^https?:\/\/[^\s]+$/i.test(documentUrl)) {
      throw new Error(`--document-url must be an absolute http(s) URL, got ${JSON.stringify(documentUrl)}`);
    }
    c1 = { ...c1, did_document_url: documentUrl };
  }

  const statusValue = flagString(args, "status");
  const parsedStatus = statusValue ? parseStatusFile(statusValue) : null;
  const credentialStatus = parsedStatus ? parsedStatus.entry : null;
  const homeRegistry = flagString(args, "home-registry") ?? parsedStatus?.homeRegistry ?? undefined;
  const renewed = await renewPassport({
    previous,
    c1,
    identity,
    ...(credentialStatus ? { credentialStatus } : {}),
    ...(homeRegistry !== undefined ? { homeRegistry } : {}),
  });
  writeOut(outPath, JSON.stringify(renewed, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`did      ${identity.did} (unchanged)\n`);
  process.stdout.write(`hash     ${renewed.passport_meta.passport_hash}\n`);
  process.stdout.write(`previous ${renewed.passport_meta.previous_version_hash}\n`);
  if (credentialStatus) {
    process.stdout.write(
      `status   ${credentialStatus.statusListCredential}#${credentialStatus.statusListIndex} (a verifier can now find out this DID was revoked or deactivated)\n`,
    );
  }
  return 0;
}

/** The relying party's policy, when `--policy` named one. Read and validated before any work. */
function loadAcceptancePolicy(args: Args): AcceptancePolicy | null {
  const path = flagString(args, "policy");
  if (path === null) return null;
  return parseAcceptancePolicy(readJson(path));
}

/**
 * The exit code a decision earns when the passport itself verified.
 *
 * `3` is a new code and it is deliberate: `1` means the passport is invalid and `2` means valid but
 * unchecked, and a passport that verifies and is then refused by the relying party's own policy is
 * neither. A script that checks for zero still gets zero only on acceptance.
 */
function decisionExitCode(decision: PolicyDecision): number {
  return decision.decision === "accept" ? 0 : 3;
}

/**
 * `--quorum-group <group-key>=<k>-of-<n>[@<retired-at>]`, repeatable.
 *
 * The group key is configuration, never something a passport supplies, so a CLI that cannot be told
 * one can never accept a FROST envelope: the library verifies what the command line could not name.
 * A retired key is listed with its date, so the answer can say the key was retired rather than that
 * it is unknown.
 */
function loadQuorumGroups(value: string | null): Record<string, { k: number; n: number; retired_at?: string | null }> | null {
  if (value === null) return null;
  const groups: Record<string, { k: number; n: number; retired_at?: string | null }> = {};
  for (const entry of value.split(",").map((item) => item.trim()).filter((item) => item.length > 0)) {
    const [key, rest] = entry.split("=");
    const [spec, retired] = (rest ?? "").split("@");
    const match = /^(\d+)-of-(\d+)$/.exec((spec ?? "").trim());
    if (key === undefined || key.length === 0 || match === null) {
      throw new Error(`--quorum-group ${entry}: expected <group-key>=<k>-of-<n>[@<retired-at>]`);
    }
    const k = Number(match[1]);
    const n = Number(match[2]);
    if (!Number.isInteger(k) || !Number.isInteger(n) || k < 1 || n < k) {
      throw new Error(`--quorum-group ${entry}: ${k}-of-${n} is not a threshold: k must be at least 1 and at most n`);
    }
    if (groups[key] !== undefined) throw new Error(`--quorum-group ${entry}: ${key} is listed twice`);
    if (retired !== undefined && !Number.isFinite(Date.parse(retired))) {
      throw new Error(`--quorum-group ${entry}: ${retired} is not a date`);
    }
    groups[key] = { k, n, ...(retired !== undefined ? { retired_at: new Date(retired).toISOString() } : {}) };
  }
  if (Object.keys(groups).length === 0) throw new Error("--quorum-group needs at least one group");
  return groups;
}

/**
 * The voucher sources an operator named: `voucherDid=registryDid@url`, comma separated.
 *
 * Parsed before anything is read, so a mistyped source is refused rather than ignored: an operator who
 * meant to accept a voucher and typed the wrong thing must not be told the vouch was simply not
 * counted. Empty when the flag is absent, which is the case where nothing about a vouch changes.
 */
function readVoucherSources(args: Args): Record<string, { registry: string; url: string }> {
  const sources: Record<string, { registry: string; url: string }> = {};
  const value = flagString(args, "accept-voucher");
  if (value === null) return sources;
  for (const entry of value.split(",").map((item) => item.trim()).filter((item) => item.length > 0)) {
    const eq = entry.indexOf("=");
    const at = entry.indexOf("@", eq + 1);
    if (eq <= 0 || at <= eq + 1 || at === entry.length - 1) {
      throw new Error(`--accept-voucher takes <voucherDid>=<registryDid>@<url>, got ${JSON.stringify(entry)}`);
    }
    sources[entry.slice(0, eq)] = { registry: entry.slice(eq + 1, at), url: entry.slice(at + 1) };
  }
  return sources;
}

async function cmdVerify(args: Args): Promise<number> {
  const path = args.positional[0];
  if (!path) throw new Error("verify needs a passport file");
  const revocationsPath = flagString(args, "revocations");
  const statusDir = flagString(args, "status-lists");
  const statusUrl = flagString(args, "status-list-url");
  const maxAgeFlag = flagString(args, "max-status-list-age");
  const passport = readPassport(path);
  // Read before the path is chosen: a malformed source is an error whether or not a registry is named.
  readVoucherSources(args);
  const registryFlag = flagString(args, "registry");
  if (!registryFlag && flagString(args, "equivocation-proof")) {
    throw new Error(
      "--equivocation-proof needs --registry: a proof is checked against the registries' own cards, which means reaching them",
    );
  }
  if (registryFlag) {
    if (flagString(args, "trusted-cards") !== null) {
      throw new Error(
        "--trusted-cards is for offline verification: with --registry the cards come from the registries the walk reached, and a file would be a second, unstated source",
      );
    }
    return await verifyFederated(args, passport, registryFlag, maxAgeFlag);
  }
  // The registry's key, when the person verifying pins one: `--registry-key <did>=<file>` holds a JWK. A pinned key
  // is the strong form - it needs no network and no certificate - and when it is given it is the only anchor, so a
  // card fetched from the registry is never consulted beside it. (SECURITY: F1, F5)
  const pinnedRegistryKeys = readPinnedRegistryKeys(args);
  let originCard: { did: string; c1_credential: string } | null = null;
  if (statusUrl) {
    // A list is signed by whoever maintains it, so a verifier that fetches one over HTTP
    // also needs that issuer's card to check the signature. The registry publishes its own
    // at /card; without it the check would fail closed, which is correct but useless here.
    const base = statusUrl.replace(/\/+$/, "");
    // Through the same request helper as every other call, so --ca reaches this one too: a list
    // served over TLS by a private authority is the case --ca exists for, and a bare fetch here
    // failed with "fetch failed" while the list fetch beside it was given the CA.
    // No redirects: this card is the key the binding is checked against, and "the origin the user named" has to mean
    // that origin. A redirect to another host would hand the pinning decision to whoever answers first. (F1, F5)
    const response = await httpRequest(`${base}/card`, { accept: "application/json", maxRedirects: 0, ...caFromFlags(args) });
    if (response.status !== 200) {
      throw new Error(`${base}/card returned ${response.status}: the registry's card is needed to check its status list`);
    }
    const card = JSON.parse(response.body) as { did?: string; c1_credential?: string };
    if (!card.did || !card.c1_credential) throw new Error(`${base}/card did not return a DID and a C1 credential`);
    passport.issuers = { ...(passport.issuers ?? {}), [card.did]: card.c1_credential };
    // Kept apart from the passport's own issuers: this card came from the origin the person named, over TLS, and
    // that is a different claim from one the presenter shipped.
    originCard = { did: card.did, c1_credential: card.c1_credential };
  }
  // The registries this verifier knows: a passport that declares no home registry is checkable
  // only against one of these, because otherwise the presenter chose who may revoke it.
  const knownRegistry = flagString(args, "known-registry");
  const knownRegistries = knownRegistry ? [knownRegistry] : [];
  // R-034: the layers this verifier will accept a credential for from the agent itself.
  const allowSelfIssuedLayers = selfIssuedLayers(args);
  // The policy is read before the verification so that its freshness requirement is enforced where
  // it belongs, by the verifier, rather than noticed afterwards in a decision. A policy that asks
  // for a list no older than an hour should fail the check that reads the list.
  const policy = loadAcceptancePolicy(args);
  const trustedCardsFlag = flagString(args, "trusted-cards");
  const trusted = trustedCardsFlag === null ? null : loadTrustedCards(trustedCardsFlag);
  const quorumGroups = loadQuorumGroups(flagString(args, "quorum-group"));
  const counterpartFlag = flagString(args, "counterparty-attestations");
  const counterpart = counterpartFlag === null ? null : loadCounterpartyAttestations(counterpartFlag);
  const at = new Date();
  const policyMaxAge = policy?.maxStatusListAgeSeconds;
  const maxAgeSeconds = maxAgeFlag ? parseSeconds(maxAgeFlag, "max-status-list-age") : policyMaxAge;
  const result = await verifyPassport(passport, {
    now: at,
    revocations: revocationsPath ? loadRevocationList(revocationsPath) : null,
    // Cards the verifier chose, from --trusted-cards and from the counterparties' own records: both
    // are files this verifier was pointed at, which is what `own-list` names.
    ...(trusted !== null || (counterpart !== null && Object.keys(counterpart.cards).length > 0)
      ? {
          trustedCards: { ...(trusted?.cards ?? {}), ...(counterpart?.cards ?? {}) },
          trustedCardSource: "own-list" as const,
        }
      : {}),
    ...(trusted !== null && Object.keys(trusted.roleAttestations).length > 0
      ? { roleAttestations: trusted.roleAttestations }
      : {}),
    ...(counterpart !== null ? { counterpartAttestations: counterpart.attestations } : {}),
    ...(knownRegistries.length > 0 ? { knownRegistries } : {}),
    ...(quorumGroups !== null ? { quorumGroups } : {}),
    ...(Object.keys(pinnedRegistryKeys).length > 0 ? { registryBindingKeys: pinnedRegistryKeys } : {}),
    ...(originCard !== null ? { registryCards: { [originCard.did]: originCard.c1_credential } } : {}),
    ...(originCard !== null && Object.keys(pinnedRegistryKeys).length === 0 ? { registryBindingKeysFromCard: true } : {}),
    ...(statusUrl
      ? {
          // The binding is asked of the registry the person pointed at. With a pinned key it is checked against that
          // key; without one, against the card from the same origin, and the verdict records which.
          registryBindingFetcher: async (input: { did: string; homeRegistry: string }) => {
            const base = statusUrl.replace(/\/+$/, "");
            const response = await httpRequest(`${base}/did/seshat/${input.did.slice("did:seshat:".length)}/binding`, {
              accept: "application/json",
              // The statement and the key both come from the one origin the person named, with no hop in between.
              maxRedirects: 0,
              ...caFromFlags(args),
            });
            if (response.status === 404) return null;
            if (response.status !== 200) {
              throw new Error(`${base}/did/seshat/${input.did.slice("did:seshat:".length)}/binding returned ${response.status}`);
            }
            const body = JSON.parse(response.body) as { binding?: unknown };
            return typeof body.binding === "string" ? body.binding : null;
          },
        }
      : {}),
    ...(statusUrl
      // The CA reaches the status-list fetch too: a list the passport names over https, behind a
      // private authority, is the normal case for a verifier that was given one.
      ? {
          statusLists: new HttpStatusListFetcher({
            ...caFromFlags(args),
            // The only origin this run may read a list from is the one the person named on the command line. A list
            // URL arrives inside the passport, so without this the passport chooses what the verifier fetches (G2).
            allowOrigins: new Set([new URL(statusUrl).origin]),
          }),
        }
      : statusDir
        ? { statusLists: new FileStatusListFetcher(statusDir) }
        : {}),
    ...(maxAgeSeconds !== undefined ? { maxStatusListAgeSeconds: maxAgeSeconds } : {}),
    ...(flagBool(args, "allow-unchecked-revocation") ? { allowUncheckedRevocation: true } : {}),
    ...(allowSelfIssuedLayers.length > 0 ? { allowSelfIssuedLayers: allowSelfIssuedLayers as LayerKey[] } : {}),
    ...(flagBool(args, "require-fresh-live") ? { requireFreshLive: true } : {}),
    ...(flagBool(args, "allow-stale-live") ? { requireFreshLive: false } : {}),
    ...(flagBool(args, "require-revocation-checked") ? { requireRevocationChecked: true } : {}),
  });
  const decision = policy === null ? null : evaluateAcceptancePolicy(result, policy, { now: at });

  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(decision === null ? result : { ...result, decision }, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatVerifyReport(result, { verbose: flagBool(args, "verbose") })}\n`);
    if (decision !== null) {
      process.stdout.write("\n");
      for (const line of formatPolicyDecision(decision)) process.stdout.write(`${line}\n`);
    }
  }
  if (result.status === "invalid") return 1;
  // With a policy, the exit code answers the policy's question: 0 accepted, 3 refused. The
  // valid-unchecked distinction is the verdict's and stays in the report and in --json, because a
  // caller that cares about it can ask for it as a rule (requireRevocationChecked).
  if (decision !== null) return decisionExitCode(decision);
  if (result.status === "valid-unchecked") return 2;
  return 0;
}

/**
 * Verify a passport against the registry that speaks for it, reached through the registries
 * the caller trusts.
 *
 * The trust anchors come from the command line and nowhere else: a passport cannot nominate
 * the registry that will judge it. `--seen-serials` remembers the trust-list serials this
 * verifier has already seen, so a registry that rolls its own trust list back is caught on the
 * next run.
 */
async function verifyFederated(
  args: Args,
  passport: PassportEnvelope,
  spec: string,
  maxAgeFlag: string | null,
): Promise<number> {
  const anchors = parseRegistryEndpoints([spec]);
  if (anchors.length === 0) throw new Error("--registry needs at least one <did>@<url>");
  const depthFlag = flagString(args, "max-chain-depth");
  if (depthFlag !== null && (!Number.isInteger(Number(depthFlag)) || Number(depthFlag) < 0)) {
    throw new Error(`--max-chain-depth must be a non-negative integer, got ${depthFlag}`);
  }
  const serialsPath = flagString(args, "seen-serials");
  const initialTrustLists = serialsPath ? readTrustListMemory(serialsPath) : new Map();
  const seenTrustLists = new Map(initialTrustLists);

  const proofPath = flagString(args, "equivocation-proof");
  const proofs: EquivocationProof[] = [];
  if (proofPath) {
    const raw = readJson(proofPath) as unknown;
    const list = Array.isArray(raw) ? raw : [raw];
    for (const item of list) proofs.push(item as EquivocationProof);
  }

  const acceptedVoucherSources = readVoucherSources(args);
  const policy = loadAcceptancePolicy(args);
  const at = new Date();
  const maxAgeSeconds = maxAgeFlag ? parseSeconds(maxAgeFlag, "max-status-list-age") : policy?.maxStatusListAgeSeconds;
  const result: FederatedVerifyResult = await verifyFederatedPassport(passport, {
    anchors,
    seenTrustLists,
    now: at,
    ...(proofs.length > 0 ? { equivocationProofs: proofs } : {}),
    ...caFromFlags(args),
    ...(depthFlag !== null ? { maxChainDepth: Number(depthFlag) } : {}),
    ...(maxAgeSeconds !== undefined ? { maxStatusListAgeSeconds: maxAgeSeconds } : {}),
    ...(Object.keys(acceptedVoucherSources).length > 0
      ? { acceptedVouchers: Object.keys(acceptedVoucherSources), acceptedVoucherSources }
      : {}),
  });
  // The layer rules read the offline verdict the federated run carries; the walk's own answer is
  // passed separately, so a refused walk is a refusal and not a footnote under a passing report.
  const decision =
    policy === null
      ? null
      : evaluateAcceptancePolicy(result.offline, policy, { now: at, federated: { valid: result.valid, errors: result.errors } });
  if (serialsPath) {
    saveTrustListMemory(serialsPath, seenTrustLists, initialTrustLists);
  }

  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(decision === null ? result : { ...result, decision }, null, 2)}\n`);
  } else {
    // The federation verdict comes first, because it is the answer this command was asked for. The
    // offline report used to be printed above it, so a refused run could open with
    // "VERDICT VALID — strong identity" and end with "FEDERATION refused" and exit 1, which reads as
    // a pass with a footnote (INTEROP review 3, F11).
    process.stdout.write(`FEDERATION  ${result.valid ? "accepted" : "refused"}\n`);
    process.stdout.write(`HOME        ${result.home_registry ?? "none named by this passport"}\n`);
    if (result.home_url) process.stdout.write(`AT          ${result.home_url}\n`);
    if (result.chain.length > 0) {
      process.stdout.write(`CHAIN       ${result.chain.map((did) => did.slice(0, 17) + "…").join(" → ")}\n`);
    }
    // Which registries were actually asked, because "every party was checked" is not what this
    // verifier did: it consults the registries the walk reached and no others (SPEC 16.5).
    if (result.registries_asked.length > 0) {
      process.stdout.write(`ASKED       ${result.registries_asked.map((did) => did.slice(0, 17) + "…").join(", ")}\n`);
    }
    // Where each card came from. The README tells a reader that the card's source is what makes a
    // layer role-attested, and this was the only evidence of it - in --json and nowhere a person
    // reading the report would see it (fifth pass, R2).
    for (const [did, source] of Object.entries(result.card_sources ?? {})) {
      process.stdout.write(`CARD        ${did.slice(0, 23)}…  from ${source}\n`);
    }
    // What the federated verification rested on, in the same shape the offline report uses: the
    // counts are the point, and they are printed whether or not they flatter the result.
    for (const line of formatPolicy(result.policy)) process.stdout.write(`${line}\n`);
    const width = Math.max(...result.checks.map((check) => check.id.length), 4);
    for (const check of result.checks) {
      const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
      process.stdout.write(`${mark}  ${check.id.padEnd(width)}  ${check.detail}\n`);
    }
    process.stdout.write("\n");
    // The offline verdict is what the federation result rests on, so it follows - and when the two
    // disagree, the line above says refused and this one says why.
    process.stdout.write(`${formatVerifyReport(result.offline, { verbose: flagBool(args, "verbose") })}\n`);
    if (decision !== null) {
      process.stdout.write("\n");
      for (const line of formatPolicyDecision(decision)) process.stdout.write(`${line}\n`);
    }
  }
  if (!result.valid) return 1;
  if (decision !== null && decision.decision === "reject") return decisionExitCode(decision);
  return 0;
}

/**
 * Compare the signed logs of several registries and write a proof for any DID more than one of
 * them claims.
 *
 * `--state` is what makes the run repeatable: pass back the state this wrote last time and the
 * monitor also checks that no registry has dropped or rewritten an entry it had already
 * published. Without it, a single run still catches two registries claiming one DID.
 */
async function cmdMonitor(args: Args): Promise<number> {
  const spec = requireFlag(args, "registry");
  const registries = parseRegistryEndpoints([spec]);
  if (registries.length < 2) {
    throw new Error("monitor needs at least two registries: one registry's log cannot disagree with itself");
  }
  const statePath = flagString(args, "state");
  let previous: Map<string, { treeSize: number; root: string; leafHashes: string[] }> | undefined;
  if (statePath && existsSync(statePath)) {
    const raw = readJson(statePath) as Record<string, { treeSize?: number; root?: string; leafHashes?: string[] }>;
    previous = new Map(
      Object.entries(raw).map(([did, value]) => [
        did,
        { treeSize: value.treeSize ?? 0, root: value.root ?? "", leafHashes: value.leafHashes ?? [] },
      ]),
    );
  }

  const trustedCardsPath = flagString(args, "trusted-cards");
  const result = await monitorRegistries({
    registries,
    ...(previous ? { previous } : {}),
    ...(trustedCardsPath ? { didCards: loadTrustedCards(trustedCardsPath).cards } : {}),
    ...caFromFlags(args),
  });
  const verified = result.findings;

  const out = flagString(args, "out");
  if (out) writeOut(out, JSON.stringify(verified, null, 2));
  if (statePath) {
    writeOut(
      statePath,
      JSON.stringify(Object.fromEntries([...result.state.entries()].sort()), null, 2),
    );
  }

  if (flagBool(args, "json")) {
    process.stdout.write(
      `${JSON.stringify({ checked: result.checked, findings: verified, observations: result.observations, errors: result.errors }, null, 2)}\n`,
    );
  } else {
    for (const registry of result.checked) {
      process.stdout.write(
        `LOG  ${registry.did}\n     ${registry.treeSize} entries, root ${registry.root.slice(0, 16)}…, head issued ${registry.issuedAt ?? "?"}\n`,
      );
    }
    for (const error of result.errors) process.stdout.write(`ERROR  ${error}\n`);
    for (const observation of result.observations) {
      process.stdout.write(`OBSERVATION  ${observation.did} appears in ${observation.registries.join(", ")}; ${observation.reason}\n`);
    }
    if (verified.length === 0) process.stdout.write("NO PROOFS: no pair of registrations was verified as authorized by its subject\n");
    for (const proof of verified) {
      process.stdout.write(
        `EQUIVOCATION  ${proof.did} is logged as homed at ${proof.claims[0].registry} and at ${proof.claims[1].registry}\n`,
      );
    }
    if (out) process.stdout.write(`wrote ${out} (${verified.length} proof(s))\n`);
  }
  return result.errors.length > 0 || verified.length > 0 ? 1 : 0;
}

async function cmdGossip(args: Args): Promise<number> {
  const action = args.positional[0];
  if (action !== "serve" && action !== "status" && action !== "publish") throw new Error("gossip expects serve, status or publish");
  const publishConflict = flagBool(args, "publish-conflict");
  const publishProof = flagBool(args, "publish-proof");
  if (action === "publish" && publishConflict === publishProof) {
    throw new Error("gossip publish requires exactly one of --publish-conflict or --publish-proof, naming what is being sent and to which peer");
  }
  const dir = requireFlag(args, "dir");
  const identity = loadIdentity(requireFlag(args, "keys"));
  const config = readJson(requireFlag(args, "gossip-config")) as {
    peers?: GossipEndpoint[];
    watch?: GossipWatch[];
    pollSeconds?: number;
    /** Serve held equivocation proofs to configured peers. On by default. */
    shareProofs?: boolean;
  };
  if (!Array.isArray(config?.peers) || !Array.isArray(config?.watch)) throw new Error("gossip config needs peers and watch arrays");
  if (action === "status") {
    const key = identity.keys.verification;
    const store = new GossipStore({ dir, observer: { did: identity.did, keyId: key.keyId, publicKeyMultibase: key.publicKeyMultibase },
      peers: new Map(config.peers.map((peer) => [peer.did, peer])),
      watch: new Map(config.watch.map((entry) => [entry.did, entry.registryCard ?? null])) });
    const conflicts = store.conflicts();
    const proofs = store.proofs();
    if (flagBool(args, "json")) process.stdout.write(`${JSON.stringify({ conflicts, proofs }, null, 2)}\n`);
    else {
      if (conflicts.length === 0) process.stdout.write("no split-view evidence held\n");
      else for (const conflict of conflicts) {
        process.stdout.write(`${conflict.registry} at tree size ${conflict.tree_size}: ${conflict.reports.length} distinct signed roots\n`);
      }
      if (proofs.length === 0) process.stdout.write("no equivocation proofs held\n");
      else for (const proof of proofs) {
        process.stdout.write(`proof about ${proof.subject}: observed by ${proof.observer} at ${proof.observed_at}, served ${store.sharingProofs() ? "to configured peers" : "to nobody (sharing is off)"}\n`);
      }
    }
    return 0;
  }
  if (action === "publish" && publishProof) {
    const proofPath = requireFlag(args, "proof");
    const peerDid = requireFlag(args, "peer");
    const raw = readJson(proofPath) as { proofs?: unknown } | { type?: unknown };
    // A monitor writes its proofs as a list or as one object; both are accepted, and anything else
    // is refused rather than guessed at.
    const candidate = Array.isArray((raw as { proofs?: unknown }).proofs)
      ? ((raw as { proofs: unknown[] }).proofs[0] as { type?: unknown })
      : raw;
    if (candidate === null || typeof candidate !== "object" || (candidate as { type?: unknown }).type !== "SeshatEquivocationProof") {
      throw new Error(`${proofPath} does not carry a SeshatEquivocationProof`);
    }
    await publishGossipProof({ dir, identity, peers: config.peers, watch: config.watch, ...caFromFlags(args),
      publishProof: true, peerDid, proof: candidate as EquivocationProof });
    process.stdout.write(`peer ${peerDid} acknowledged the proof\n`);
    return 0;
  }
  if (action === "publish") {
    const rawSize = requireFlag(args, "tree-size");
    if (!/^\d{1,16}$/.test(rawSize)) throw new Error("--tree-size must be a non-negative integer");
    const peerDid = requireFlag(args, "peer");
    const registry = requireFlag(args, "registry");
    await publishGossipConflict({ dir, identity, peers: config.peers, watch: config.watch,
      ...caFromFlags(args), publishConflict: true, peerDid, registry, treeSize: Number(rawSize) });
    process.stdout.write(`peer ${peerDid} acknowledged evidence for ${registry} at tree size ${rawSize}\n`);
    return 0;
  }
  const host = flagString(args, "host") ?? "127.0.0.1";
  const port = Number(flagString(args, "port") ?? "8082");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("--port must be an integer from 0 to 65535");
  const cert = flagString(args, "tls-cert");
  const key = flagString(args, "tls-key");
  if ((cert === null) !== (key === null)) throw new Error("--tls-cert and --tls-key go together");
  const monitor = await startGossipMonitor({ dir, identity, peers: config.peers, watch: config.watch,
    pollSeconds: config.pollSeconds, host, port, ...caFromFlags(args),
    ...(config.shareProofs !== undefined ? { shareProofs: config.shareProofs } : {}),
    ...(cert && key ? { tls: { cert: readFileSync(cert), key: readFileSync(key) } } : {}),
    onNotice: (notice) => process.stderr.write(`${notice.kind.toUpperCase()} ${notice.source}: ${notice.detail}\n`),
  });
  process.stdout.write(`gossip monitor ${identity.did} listening on ${monitor.url}\n`);
  await new Promise<void>((resolve) => {
    process.once("SIGINT", resolve);
    process.once("SIGTERM", resolve);
    void monitor.sync();
  });
  await monitor.close();
  return 0;
}

async function cmdInspect(args: Args): Promise<number> {
  const path = args.positional[0];
  if (!path) throw new Error("inspect needs a passport file");
  const passport = readPassport(path);
  const out: Record<string, unknown> = { passport_meta: passport.passport_meta };
  for (const layer of LAYER_KEYS) {
    const credential = passport.credentials[layer];
    if (typeof credential !== "string") continue;
    const payload = decodeLayerCredential(credential);
    out[layer] = { iss: payload.iss, sub: payload.sub, jti: payload.jti, seshat: payload.seshat, layer: payload.layer };
  }
  process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  process.stderr.write("\n(inspect does not verify anything: these are unverified claims)\n");
  return 0;
}

async function cmdRevoke(args: Args): Promise<number> {
  const listPath = requireFlag(args, "list");
  const id = flagString(args, "id") ?? "";
  const did = flagString(args, "did") ?? "";
  if (id === "" && did === "") throw new Error("revoke needs --id <credential-id> or --did <did>");
  const list = existsSync(listPath) ? loadRevocationList(listPath) : emptyRevocationList();
  const next = addRevocation(list, {
    id,
    did,
    reason: flagString(args, "reason") ?? "unspecified",
    revoked_at: new Date().toISOString(),
  });
  writeOut(listPath, JSON.stringify(next, null, 2));
  process.stdout.write(`revocation list now has ${next.entries.length} entr${next.entries.length === 1 ? "y" : "ies"}\n`);
  return 0;
}

function loadRevocationList(path: string): RevocationList {
  try {
    return parseRevocationList(readJson(path));
  } catch (error) {
    throw new Error(`revocation list ${path} is unusable: ${error instanceof Error ? error.message : "?"}`);
  }
}

/** `--ca <pem>`: the certificate authority to trust for a registry whose TLS is private. */
function caFromFlags(args: Args): { ca?: string } {
  const path = flagString(args, "ca");
  return path ? { ca: readFileSync(path, "utf8") } : {};
}

function readText(path: string): string {
  return readFileSync(path, "utf8").trim();
}

function readAgreement(path: string): WorkAgreement {
  const value = readJson(path);
  if (value === null || typeof value !== "object") throw new Error(`${path} is not a work agreement`);
  return value as WorkAgreement;
}

async function cmdWorkAgree(args: Args): Promise<number> {
  refuseUnknownFlags(args, "work agree", ["terms", "keys", "passport", "out"]);
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const termsPath = flagString(args, "terms");
  const identity = loadIdentity(keysPath);

  // An existing agreement is signed as it stands: both parties must sign the same bytes.
  const agreement = existsSync(outPath)
    ? readAgreement(outPath)
    : createWorkAgreement(readJson(termsPath ?? "") as WorkTerms);

  // The signer's own C1, so the key's validity window is checked here rather than left to the other party. A key
  // file carries no window of its own (`assertion-2` names a generation, not an instant), so without the passport
  // the check cannot run - and then the output says so instead of leaving a reader to assume it did.
  // Required, not optional: a key file carries no validity window, so without the archive the command cannot tell
  // whether this key was current when the terms say they were made - and a signing path that silently skips the one
  // check it exists to make is worse than one that refuses to run.
  const card = c1FromPassport(readPassport(requireFlag(args, "passport")));

  const signed = await signWorkAgreement({
    agreement,
    did: identity.did,
    key: identity.keys.assertion,
    card,
  });
  writeOut(outPath, JSON.stringify(signed, null, 2));
  process.stdout.write(`signed ${signed.agreement_id}\n`);
  process.stdout.write(`by      ${identity.did} (assertion key)\n`);
  process.stdout.write(`parties ${signed.signatures.length}/2 signed: ${signed.signatures.map((s) => s.did).join(", ")}\n`);
  process.stdout.write(`key window  ${identity.keys.assertion.keyId} was current at ${agreement.terms.created_at}\n`);
  return 0;
}

async function cmdWorkAttest(args: Args): Promise<number> {
  refuseUnknownFlags(args, "work attest", ["agreement", "keys", "passport", "out", "outcome", "quality", "worker"]);
  const agreementPath = requireFlag(args, "agreement");
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const agreement = readAgreement(agreementPath);
  const outcome = (flagString(args, "outcome") ?? "completed") as CompletionOutcome;
  const quality = flagString(args, "quality");

  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: identity.did,
    clientKey: identity.keys.verification,
    card: c1FromPassport(readPassport(requireFlag(args, "passport"))),
    ...(flagString(args, "worker") ? { workerDid: flagString(args, "worker") as string } : {}),
    outcome,
    ...(quality !== null ? { qualityScore: Number(quality) } : {}),
  });
  writeOut(outPath, attestation);
  process.stdout.write(`issued a completion attestation for ${agreement.terms.task.task_id}\n`);
  process.stdout.write(`issuer  ${agreement.terms.client_did} (the client)\n`);
  process.stdout.write(`subject ${agreement.terms.worker_did} (the worker)\n`);
  process.stdout.write(`wrote   ${outPath}\n`);
  return 0;
}

async function cmdWorkAttach(args: Args): Promise<number> {
  const passportPath = requireFlag(args, "passport");
  const attestationPath = requireFlag(args, "attestation");
  const outPath = requireFlag(args, "out");
  const clientPath = flagString(args, "client");
  const cards = clientPath ? cardsFromPassports(readPassport(clientPath)) : {};
  const next = attachAttestation(readPassport(passportPath), readText(attestationPath), { cards });
  writeOut(outPath, JSON.stringify(next, null, 2));
  process.stdout.write(`passport now carries ${next.attestations?.length ?? 0} completion attestation(s)\n`);
  if (!clientPath) {
    process.stderr.write(
      "warning: no --client passport supplied, so the client's key is not carried and the attestation cannot be checked offline\n",
    );
  }
  return 0;
}

async function cmdWorkVerify(args: Args): Promise<number> {
  const attestationPath = requireFlag(args, "attestation");
  const workerPath = flagString(args, "worker");
  const clientPath = flagString(args, "client");
  const passports = [workerPath, clientPath]
    .filter((path): path is string => typeof path === "string")
    .map((path) => readPassport(path));
  const verdict = await verifyCompletionAttestation({
    attestation: readText(attestationPath),
    ctx: { cards: cardsFromPassports(...passports) },
  });

  process.stdout.write(`VERDICT   ${verdict.valid ? "VALID completion attestation" : "INVALID"}\n`);
  process.stdout.write(`issuer    ${verdict.issuer ?? "?"}\n`);
  process.stdout.write(`subject   ${verdict.subject ?? "?"}\n`);
  process.stdout.write(`task      ${verdict.taskId ?? "?"} (${verdict.outcome ?? "?"})\n`);
  process.stdout.write(`agreement ${verdict.agreementId ?? "?"}\n`);
  process.stdout.write(`trust     ${verdict.trust ?? "?"} — ${verdict.valid ? "a client vouches for the work, not the registry" : "nothing"}\n`);
  process.stdout.write("\n");
  for (const check of verdict.checks) {
    const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
    process.stdout.write(`${mark}  ${check.id.padEnd(28)}${check.detail.split("\n")[0] ?? ""}\n`);
  }
  return verdict.valid ? 0 : 1;
}

function readReceipt(path: string): PaymentReceipt {
  return decodePaymentReceipt(readFileSync(path, "utf8"));
}

async function cmdWorkPay(args: Args): Promise<number> {
  refuseUnknownFlags(args, "work pay", ["agreement", "keys", "passport", "out", "rail", "external-ref", "amount", "paid-at"]);
  const agreementPath = requireFlag(args, "agreement");
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const agreement = readAgreement(agreementPath);
  const amount = flagString(args, "amount");
  const paidAt = flagString(args, "paid-at");
  const receipt = await issuePaymentReceipt({
    agreement,
    did: identity.did,
    key: identity.keys.assertion,
    card: c1FromPassport(readPassport(requireFlag(args, "passport"))),
    rail: requireFlag(args, "rail"),
    externalRef: requireFlag(args, "external-ref"),
    ...(amount !== null ? { amount } : {}),
    ...(paidAt !== null ? { paidAt: new Date(paidAt) } : {}),
  });
  writeOut(outPath, JSON.stringify(receipt, null, 2));
  process.stdout.write(`receipt ${receipt.receipt_id}\n`);
  process.stdout.write(`amount  ${receipt.statement.amount} ${receipt.statement.currency} on ${receipt.statement.rail}\n`);
  process.stdout.write(`signer  ${identity.did} (assertion key)\n`);
  process.stdout.write(`wrote   ${outPath}\n`);
  return 0;
}

async function cmdWorkReverse(args: Args): Promise<number> {
  refuseUnknownFlags(args, "work reverse", ["receipt", "keys", "passport", "out", "amount", "paid-at", "rail", "external-ref"]);
  const receiptPath = requireFlag(args, "receipt");
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const original = readReceipt(receiptPath);
  const amount = flagString(args, "amount");
  const paidAt = flagString(args, "paid-at");
  const reversal = await issuePaymentReceipt({
    agreement: original.agreement,
    did: identity.did,
    key: identity.keys.assertion,
    card: c1FromPassport(readPassport(requireFlag(args, "passport"))),
    rail: flagString(args, "rail") ?? original.statement.rail,
    externalRef: requireFlag(args, "external-ref"),
    ...(amount !== null ? { amount } : {}),
    ...(paidAt !== null ? { paidAt: new Date(paidAt) } : {}),
    state: "reversed",
    reverses: original,
  });
  writeOut(outPath, JSON.stringify(reversal, null, 2));
  process.stdout.write(`reversal ${reversal.receipt_id}\n`);
  process.stdout.write(`reverses ${original.receipt_id}\n`);
  process.stdout.write(`amount   ${reversal.statement.amount} of ${original.statement.amount} ${original.statement.currency}\n`);
  process.stdout.write(`wrote    ${outPath}\n`);
  return 0;
}

async function cmdWorkPayment(args: Args): Promise<number> {
  const receipt = readReceipt(requireFlag(args, "receipt"));
  const railPath = flagString(args, "rail");
  const railsPath = flagString(args, "rails");
  const passports = [flagString(args, "worker"), flagString(args, "client"), railPath]
    .filter((path): path is string => typeof path === "string")
    .map((path) => readPassport(path));
  const railCards = railPath ? cardsFromPassports(readPassport(railPath)) : {};
  // A rail configuration is the verifier's own, so a malformed one is an error rather than a skip:
  // silently reading no rails would report "not checked" about a rail this verifier meant to check.
  let rails: ReturnType<typeof parseRailConfigs> | null = null;
  if (railsPath !== null) {
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(railsPath, "utf8"));
    } catch (error) {
      process.stderr.write(`--rails ${railsPath} is not readable JSON: ${error instanceof Error ? error.message : "?"}\n`);
      return 1;
    }
    try {
      rails = parseRailConfigs(raw);
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "the rail configuration is malformed"}\n`);
      if (error instanceof PassportError) for (const issue of error.details) process.stderr.write(`  ${issue}\n`);
      return 1;
    }
  }
  const verdict = rails === null
    ? await verifyPaymentReceipt({
        receipt,
        ctx: { cards: cardsFromPassports(...passports) },
        ...(railPath ? { railCards } : {}),
      })
    : await verifyPaymentReceiptWithRail({
        receipt,
        ctx: { cards: cardsFromPassports(...passports) },
        ...(railPath ? { railCards } : {}),
        rails,
      });

  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
    return verdict.valid ? 0 : 1;
  }
  process.stdout.write(`VERDICT   ${verdict.valid ? "VALID payment receipt" : "INVALID"}\n`);
  process.stdout.write(`amount    ${verdict.amount ?? "?"} ${verdict.currency ?? "?"} on ${verdict.rail ?? "?"}\n`);
  process.stdout.write(`paid at   ${verdict.paidAt ?? "?"}\n`);
  process.stdout.write(
    verdict.railTransfer
      ? `reference ${verdict.externalRef ?? "?"} (read from the chain this verifier configured)\n`
      : `reference ${verdict.externalRef ?? "?"} (not checked: ${rails === null ? "no rail was configured" : "no transfer was matched"})\n`,
  );
  process.stdout.write(`state     ${verdict.state ?? "?"}${verdict.reversalOf ? ` (reverses ${verdict.reversalOf})` : ""}\n`);
  process.stdout.write(`covers    ${verdict.coversPrice === null ? "?" : verdict.coversPrice ? "the agreed price" : "less than the agreed price"}\n`);
  process.stdout.write(`signed by ${verdict.attestedBy.join(", ") || "nobody"}\n`);
  process.stdout.write(`trust     ${verdict.trust ?? "?"} — ${describePaymentTrust(verdict.trust, { attestedBy: verdict.attestedBy })}\n`);
  if (verdict.railTransfer) {
    const transfer = verdict.railTransfer;
    process.stdout.write(`rail      ${transfer.rail} tx ${transfer.transaction}\n`);
    process.stdout.write(`transfer  ${fromBaseUnits(BigInt(transfer.value), 6)} from ${transfer.from} to ${transfer.to}\n`);
    process.stdout.write(`finality  ${transfer.depth} block(s) deep in block ${transfer.block}, this verifier requires ${transfer.minFinality}\n`);
  }
  if (verdict.price && verdict.price.treatment !== "none") {
    process.stdout.write(`price     net ${verdict.price.net}, tax ${verdict.price.tax} (${verdict.price.rate}%), total ${verdict.price.total}\n`);
  }
  process.stdout.write("\n");
  for (const check of verdict.checks) {
    const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
    process.stdout.write(`${mark}  ${check.id.padEnd(24)}${check.detail.split("\n")[0] ?? ""}\n`);
  }
  return verdict.valid ? 0 : 1;
}

async function cmdCapability(args: Args): Promise<number> {
  const passport = readPassport(requireFlag(args, "passport"));
  const capability = requireFlag(args, "capability");
  const amount = flagString(args, "amount");
  const currency = flagString(args, "currency");
  const count = flagString(args, "count");
  if (amount !== null && currency === null) {
    process.stderr.write("--currency is required with --amount: an amount in no currency is not an amount\n");
    return 1;
  }
  // The same allowance `verify` takes, for the same reason: a passport whose C2 the agent signed for itself is
  // refused by default (R-034), and then the capability list belongs to a passport that did not verify, so the
  // answer is nobody's. A caller that means to read a self-issued list names it, and the report says what it is worth.
  const allowed = selfIssuedLayers(args);
  const verdict = await verifyPassport(passport, { ...(allowed.length > 0 ? { allowSelfIssuedLayers: allowed } : {}) });
  const decision = evaluateCapability(verdict.capabilities.entries, {
    capability,
    ...(amount !== null ? { amount: { value: amount, currency: currency as string } } : {}),
    ...(count !== null ? { count: Number(count) } : {}),
  });
  // The exit code follows the verdict, not only the answer. A capability list in a passport that did not verify is a
  // claim by nobody, and a caller that scripts `seshat capability` and reads the exit code was told "allowed" about
  // it. A verdict that is unchecked is a different thing: the list is the issuer's, and what was not established is
  // whose key the passport carries - which the line below prints, so the answer is given with its caveat beside it
  // rather than withheld. (SECURITY: F1, F5)
  const answered = verdict.status !== "invalid";
  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify({ passport: verdict.status, answered, layerTrust: verdict.capabilities.layerTrust, decision }, null, 2)}\n`);
    return answered && decision.allowed ? 0 : 1;
  }
  process.stdout.write(`CAPABILITY ${capability}\n`);
  process.stdout.write(`passport   ${verdict.status}, capability list ${verdict.capabilities.present ? "present" : "absent"} (${verdict.capabilities.layerTrust ?? "no trust level"})\n`);
  // The first line a reader takes is the answer, so it says "not answerable" when it is not one: a passport that
  // did not verify carries a list nobody stands behind, and printing "allowed" above the note that says so is how
  // a skimming reader ends up with a permission the passport never granted.
  process.stdout.write(
    `answer     ${answered ? `${decision.allowed ? "allowed" : "refused"} (${decision.reason})` : "not answerable"}\n`,
  );
  if (answered) {
    process.stdout.write(`reason     ${decision.detail}\n`);
  } else {
    process.stdout.write(
      `decision   ${decision.allowed ? "allowed" : "refused"} (${decision.reason}), and it is not an answer: the passport did not verify, so these limits are a claim by nobody\n`,
    );
    process.stdout.write(`reason     ${decision.detail}\n`);
  }
  return answered && decision.allowed ? 0 : 1;
}

function c1FromPassport(passport: PassportEnvelope): C1CoreIdentity {
  const credential = passport.credentials.C1_core_identity;
  if (typeof credential !== "string") throw new Error("passport has no C1_core_identity credential");
  return decodeLayerCredential(credential).layer as C1CoreIdentity;
}

async function cmdDidDocument(args: Args): Promise<number> {
  const passportPath = requireFlag(args, "passport");
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const passport = readPassport(passportPath);
  const c1 = c1FromPassport(passport);
  if (c1.did !== identity.did) {
    throw new Error(`the passport belongs to ${c1.did}, but the key file is for ${identity.did}`);
  }
  const home = passport.passport_meta.issuing_registry ?? null;
  const document = await didDocumentFromC1({
    c1,
    assertionKey: identity.keys.assertion,
    passportHash: passport.passport_meta.passport_hash,
    ...(home ? { homeRegistry: home } : {}),
  });
  writeOut(outPath, JSON.stringify(document, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`did            ${document.id}\n`);
  process.stdout.write(`keys           ${document.verificationMethod.length} published (retired ones included)\n`);
  process.stdout.write(`authentication ${document.authentication.join(", ")}\n`);
  process.stdout.write(`assertion      ${document.assertionMethod.join(", ")}\n`);
  return 0;
}

async function cmdDidResolve(args: Args): Promise<number> {
  const did = args.positional[0];
  if (!did) throw new Error("did resolve needs a did:seshat identifier");
  const dir = flagString(args, "source") ?? "did-documents";
  const resolver = new SeshatResolver({ sources: [new FileDidSource(dir)] });
  const result = await resolver.resolve(did);
  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (result.didDocument) {
    const document = result.didDocument;
    process.stdout.write(`RESOLVED  ${document.id}\n`);
    process.stdout.write(`created   ${result.didDocumentMetadata.created ?? "?"}\n`);
    if (result.didDocumentMetadata.deactivated) process.stdout.write("state     DEACTIVATED\n");
    process.stdout.write("\n");
    for (const method of document.verificationMethod) {
      const current = document.authentication.includes(method.id) || document.assertionMethod.includes(method.id) || document.keyAgreement.includes(method.id);
      process.stdout.write(`${current ? "current  " : "retired  "} ${method.id}\n`);
      process.stdout.write(`           ${method.type} ${method.publicKeyMultibase.slice(0, 24)}…\n`);
    }
  } else {
    process.stderr.write(`could not resolve ${did}: ${result.didResolutionMetadata.error ?? "?"} — ${result.didResolutionMetadata.errorMessage ?? ""}\n`);
  }
  return result.didDocument ? 0 : 1;
}

async function cmdRegistryServe(args: Args): Promise<number> {
  const dir = requireFlag(args, "dir");
  const portFlag = flagString(args, "port");
  const adminPortFlag = flagString(args, "admin-port");
  if (args.flags.has("admin-port") && (adminPortFlag === null || !/^\d+$/.test(adminPortFlag))) {
    throw new Error("--admin-port needs an integer between 0 and 65535");
  }
  // A container has to bind the interface it is published on; the library defaults to loopback,
  // which inside a container is unreachable from outside it. `--public-url` is what the status list
  // and trust list identifiers are built from, so a registry behind a proxy publishes the URL the
  // world uses rather than the address it happens to listen on.
  const hostFlag = flagString(args, "host");
  const publicUrlFlag = flagString(args, "public-url");
  if (publicUrlFlag !== null && !/^https?:\/\/[^\s]+$/.test(publicUrlFlag)) {
    throw new Error(`--public-url must be an http(s) URL, got ${JSON.stringify(publicUrlFlag)}`);
  }
  // A registry that requires TLS and publishes a cleartext URL is telling the world to reach it the
  // one way it refuses, and its status list and trust list identifiers inherit the scheme
  // (SECURITY-REVIEW-2 N4).
  if (flagBool(args, "require-https") && publicUrlFlag !== null && publicUrlFlag.startsWith("http://")) {
    throw new Error(
      `--public-url ${publicUrlFlag} is cleartext and --require-https refuses cleartext: the identifiers this registry publishes would point at a scheme it does not serve`,
    );
  }
  const useSqlite = flagString(args, "db") === "sqlite";
  const rateFlag = flagString(args, "rate-limit");
  const noRateLimit = flagBool(args, "no-rate-limit");
  // Only a proxy in this list has its X-Forwarded-For believed; without it the header is a
  // client's own claim and is ignored, so a client cannot dodge the limit by inventing one.
  const trustedProxyFlag = flagString(args, "trusted-proxy");
  const trustedProxies = trustedProxyFlag
    ? trustedProxyFlag
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "")
    : [];
  let rateLimit: { windowMs: number; max: number; trustedProxies?: string[] } | false | undefined;
  if (noRateLimit) {
    rateLimit = false;
  } else if (rateFlag || trustedProxies.length > 0) {
    const max = rateFlag ? Number(rateFlag) : 120;
    if (!Number.isInteger(max) || max <= 0) {
      throw new Error(`--rate-limit must be a positive number of requests per minute, got ${rateFlag}`);
    }
    rateLimit = { windowMs: 60_000, max, ...(trustedProxies.length > 0 ? { trustedProxies } : {}) };
  }
  const trustFlag = flagString(args, "trust");
  const trustFile = flagString(args, "trust-file");
  let trust: RegistryEndpoint[] = trustFlag ? parseRegistryEndpoints([trustFlag]) : [];
  if (trustFile) {
    const raw = readJson(trustFile);
    if (!Array.isArray(raw)) throw new Error(`${trustFile} must be a JSON array of {did, url} entries`);
    trust = raw.map((entry) => {
      const record = entry as { did?: unknown; url?: unknown; max_path_length?: unknown };
      return registryEndpoint(
        String(record.did ?? ""),
        String(record.url ?? ""),
        typeof record.max_path_length === "number" ? record.max_path_length : undefined,
      );
    });
  }
  const depthFlag = flagString(args, "max-trust-chain-depth");
  if (depthFlag !== null && (!Number.isInteger(Number(depthFlag)) || Number(depthFlag) < 0)) {
    throw new Error(`--max-trust-chain-depth must be a non-negative integer, got ${depthFlag}`);
  }
  const trustValidityFlag = flagString(args, "trust-list-validity");
  const maxRegistrationsFlag = flagString(args, "max-registrations");
  if (maxRegistrationsFlag !== null) {
    const size = Number(maxRegistrationsFlag);
    if (!Number.isInteger(size) || size < 1) {
      throw new Error(`--max-registrations must be a positive integer, got ${maxRegistrationsFlag}`);
    }
  }
  // How many bits one block of the status list holds. The list grows in whole blocks as indices are
  // handed out, so this is a size, not a ceiling on registrations: `--max-registrations` is that.
  const statusListCapacityFlag = flagString(args, "status-list-capacity");
  if (statusListCapacityFlag !== null) {
    const bits = Number(statusListCapacityFlag);
    if (!Number.isInteger(bits) || bits < 8 || bits % 8 !== 0) {
      throw new Error(
        `--status-list-capacity must be a positive multiple of 8, got ${statusListCapacityFlag}`,
      );
    }
  }
  // Startup validation: refuse a bad configuration now, with a message naming the flag, rather
  // than failing on the first request or, worse, serving with half a certificate.
  if (portFlag !== null) {
    const port = Number(portFlag);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`--port must be an integer from 0 to 65535, got ${portFlag}`);
    }
  }
  // A trusted proxy list that cannot be parsed is a rate limit that reads a header the client
  // writes, so it fails here instead of quietly doing nothing.
  assertTrustedProxyList(trustedProxies);
  try {
    mkdirSync(dir, { recursive: true });
    const probe = join(dir, ".write-probe");
    writeFileSync(probe, "ok");
    rmSync(probe, { force: true });
  } catch (error) {
    throw new Error(
      `--dir ${dir} is not writable, and a registry that cannot write its store must not start: ${error instanceof Error ? error.message : "?"}`,
    );
  }
  const tlsCert = flagString(args, "tls-cert");
  const tlsKey = flagString(args, "tls-key");
  if ((tlsCert === null) !== (tlsKey === null)) {
    throw new Error("--tls-cert and --tls-key go together: HTTPS needs both halves");
  }
  // Read the PEM files whole: `readText` trims, and a certificate is not a line of prose.
  const caFlag = flagString(args, "ca");
  const requireHttps = flagBool(args, "require-https");
  const tls =
    tlsCert && tlsKey
      ? { cert: readFileSync(tlsCert, "utf8"), key: readFileSync(tlsKey, "utf8") }
      : undefined;
  // Signals are handled from before the server starts, not after it is listening. Between the
  // listen and the handler being installed there was a window where a SIGTERM killed the process
  // outright: exit code null, no drain, no "closed" line. An operator or an init system signalling
  // a registry that is still starting gets the same clean drain as one that is already serving.
  let stopRequested: NodeJS.Signals | null = null;
  let releaseStop: (() => void) | null = null;
  let stopping = false;
  const onSignal = (signal: NodeJS.Signals): void => {
    if (stopping) {
      process.stderr.write(`${signal} again: leaving without waiting for in-flight requests\n`);
      process.exit(1);
    }
    stopping = true;
    process.stdout.write(`${signal}: draining (in-flight requests finish, /ready answers 503)\n`);
    stopRequested = signal;
    releaseStop?.();
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  // One JSON object per line, which is what a log pipeline can index without parsing prose. The
  // request id is the one the caller sent, or one this registry minted and returned.
  const logger = flagBool(args, "log-json")
    ? (record: Record<string, unknown>): void => {
        process.stdout.write(`${JSON.stringify(record)}\n`);
      }
    : undefined;
  // Replication: a primary issues checkpoints, a replica serves reads from one. The pin is not
  // optional on a replica - a checkpoint carries the registry's own self-signed card, so without a
  // key the operator names, a replica believes whatever key the checkpoint it fetched names.
  const replicationToken = flagString(args, "replication-token");
  const replicaOf = flagString(args, "replica-of");
  const replicaDid = flagString(args, "replica-did");
  const replicaKey = flagString(args, "replica-key");
  const replicaToken = flagString(args, "replica-token");
  if (replicaOf !== null) {
    for (const [flag, value] of [
      ["--replica-did", replicaDid],
      ["--replica-key", replicaKey],
      ["--replica-token", replicaToken],
    ] as const) {
      if (value === null) throw new Error(`${flag} is required with --replica-of: a replica needs the primary named and pinned`);
    }
    if (replicationToken !== null) throw new Error("--replication-token is for a primary; a replica does not serve checkpoints");
    if (useSqlite) throw new Error("--db sqlite is for a primary: a replica's state is the checkpoint it installed");
  }
  const replicaCa = flagString(args, "replica-ca");
  const replicaNumber = (flag: string): number | undefined => {
    const raw = flagString(args, flag);
    if (raw === null) return undefined;
    const value = Number(raw);
    if (!Number.isInteger(value) || value <= 0) throw new Error(`--${flag} must be a positive integer, got ${raw}`);
    return value;
  };
  const replication =
    replicaOf !== null
      ? {
          replica: {
            primaryUrl: replicaOf,
            primaryDid: replicaDid as string,
            primaryKey: replicaKey as string,
            token: replicaToken as string,
            ...(replicaCa !== null ? { ca: readFileSync(replicaCa, "utf8") } : {}),
            ...(replicaNumber("replica-poll") !== undefined ? { pollSeconds: replicaNumber("replica-poll") as number } : {}),
            ...(replicaNumber("replica-max-stale") !== undefined
              ? { maxStaleSeconds: replicaNumber("replica-max-stale") as number }
              : {}),
            ...(replicaNumber("replica-max-lag") !== undefined
              ? { maxLagSeconds: replicaNumber("replica-max-lag") as number }
              : {}),
          },
        }
      : replicationToken !== null
        ? { token: replicationToken }
        : undefined;

  // The registry verifies a proof of unique possession on every first registration (R-063), so it starts with the
  // zk package's verifier loaded and its artifact and reference string checked against their pins. A registry that
  // cannot load one refuses to start: an open registry that cannot verify a proof admits nobody, and one that
  // pretends to verify is worse.
  const pupProofVerifier = await loadRegistryPupVerifier();
  const registry = await startRegistryServer({
    dir,
    ...(pupProofVerifier === undefined ? {} : { pupProofVerifier }),
    ...(replication !== undefined ? { replication } : {}),
    ...(logger ? { logger } : {}),
    ...(useSqlite ? { store: new SqliteRegistryStore({ dir }) } : {}),
    ...(portFlag ? { port: Number(portFlag) } : {}),
    ...(adminPortFlag !== null ? { adminPort: Number(adminPortFlag) } : {}),
    ...(hostFlag !== null ? { host: hostFlag } : {}),
    ...(publicUrlFlag !== null ? { publicBaseUrl: publicUrlFlag.replace(/\/+$/, "") } : {}),
    ...(rateLimit !== undefined ? { rateLimit } : {}),
    // The same list the rate limiter uses, and it is passed even when the limiter is off: a credentialed request
    // behind a TLS-terminating proxy is believed on the proxy's word, and `--no-rate-limit` must not turn that off.
    ...(trustedProxies.length > 0 ? { trustedProxies } : {}),
    ...(flagBool(args, "allow-unsigned-reservations") ? { requireSignedReservations: false } : {}),
    ...(trust.length > 0 ? { trust } : {}),
    ...(depthFlag !== null ? { maxTrustChainDepth: Number(depthFlag) } : {}),
    ...(trustValidityFlag ? { trustListValiditySeconds: parseSeconds(trustValidityFlag, "trust-list-validity") } : {}),
    ...(tls ? { tls } : {}),
    ...(caFlag ? { ca: readFileSync(caFlag, "utf8") } : {}),
    ...(requireHttps ? { requireHttps: true } : {}),
    ...(maxRegistrationsFlag !== null ? { maxRegistrations: Number(maxRegistrationsFlag) } : {}),
    ...(statusListCapacityFlag !== null ? { statusListCapacity: Number(statusListCapacityFlag) } : {}),
  });
  // The bind address and the published URL are two different things: with --public-url the registry
  // serves one address and publishes another, and a banner that prints only the published URL reads
  // as the address it is listening on (SECURITY-REVIEW-2 N4).
  // The port and host the listener actually bound, not the flag that was asked for: with `--port 0`
  // the operating system chooses, and a banner that echoed the flag would print a port nothing is
  // listening on.
  const boundPort = registry.bound.port;
  const boundHost = registry.bound.host;
  process.stdout.write(`registry listening on ${tls ? "https" : "http"}://${boundHost}:${boundPort}${tls ? " (HTTPS)" : ""}\n`);
  if (registry.adminUrl) process.stdout.write(`admin loopback   ${registry.adminUrl}\n`);
  if (replicaOf !== null) {
    process.stdout.write(`replica of       ${replicaOf} (read-only; writes answer 403)\n`);
    process.stdout.write(`pinned key       ${replicaKey}\n`);
  }
  if (publicUrlFlag !== null) process.stdout.write(`public url       ${registry.url}\n`);
  process.stdout.write(`registry did     ${registry.registryDid}\n`);
  process.stdout.write(`status list      ${registry.listId}\n`);
  process.stdout.write(`store            ${dir} (${useSqlite ? "sqlite" : "json file"})\n`);
  process.stdout.write(
    `rate limit       ${rateLimit === false ? "off" : `${(rateLimit ?? { max: 120 }).max} requests/minute per client, sliding window`}\n`,
  );
  if (rateLimit !== false && trustedProxies.length > 0) {
    process.stdout.write(`trusted proxies  ${trustedProxies.join(", ")} (only these may set X-Forwarded-For)\n`);
  }
  process.stdout.write(`trust list       ${registry.trustListId} (${trust.length} registr${trust.length === 1 ? "y" : "ies"} accepted)\n`);
  for (const entry of trust) {
    process.stdout.write(
      `                 ${entry.did} at ${entry.url}${entry.max_path_length !== undefined ? `, may vouch for ${entry.max_path_length} more level(s)` : ""}\n`,
    );
  }
  // Every route the server answers, because an operator reading this is deciding what to expose
  // (INTEROP review 3, F10). The probes and the metrics are what a proxy or a monitor needs first.
  process.stdout.write(
    "routes: GET /health /ready /metrics /did/seshat/<id> /statuslist /trustlist /card /card/<did>\n",
  );
  process.stdout.write(
    "             /registry /registry/<did> /log /log/head /log/entry/<i> /vouches/<did> /ui /ui/agent/<did>\n",
  );
  process.stdout.write(
    replicationToken !== null
      ? "             /replication/checkpoint (replication token)\n"
      : "             /replication/checkpoint (off: set --replication-token to serve checkpoints)\n",
  );
  process.stdout.write("        POST /register /verify /status/reserve /vouch /revoke/self\n");
  process.stdout.write(registry.adminUrl
    ? "admin:  POST /revoke /deactivate /status/release /vouch/anchor (loopback only)\n"
    : "        POST /revoke /deactivate /status/release /vouch/anchor (admin token)\n");
  // Graceful shutdown: stop taking new work, finish what is in flight, then leave. A second
  // signal does not wait - an operator asking twice means it. If the signal already arrived while
  // the server was starting, this does not wait for another one.
  if (stopRequested === null) await new Promise<void>((resolve) => { releaseStop = resolve; });
  const drainTimeout = Number(flagString(args, "drain-timeout") ?? 10) * 1000;
  const drainDelay = Number(flagString(args, "drain-delay") ?? 0) * 1000;
  await registry.close({
    timeoutMs: Number.isFinite(drainTimeout) ? drainTimeout : 10_000,
    delayMs: Number.isFinite(drainDelay) && drainDelay > 0 ? drainDelay : 0,
  });
  process.stdout.write("closed\n");
  return 0;
}

/**
 * Back up a registry directory.
 *
 * The registry does not have to be stopped: the copy is taken under the directory's write lock, so
 * it is a snapshot of a quiescent directory. A writer that holds the lock for five seconds makes the
 * backup refuse and name the lock rather than copy a moment that never existed - for the SQLite
 * store that is the difference between a database and three files copied at three instants.
 */
async function cmdRegistryBackup(args: Args): Promise<number> {
  const dir = requireFlag(args, "dir");
  const out = requireFlag(args, "out");
  const backup = backupRegistryDirectory(dir);
  writeOut(out, JSON.stringify(backup, null, 2));
  chmodSync(out, 0o600);
  const bytes = backup.files.reduce((total, file) => total + file.bytes, 0);
  process.stdout.write(`wrote ${out}\n`);
  process.stdout.write(`registry ${backup.registry_did || "(no DID in the store)"}\n`);
  process.stdout.write(`files    ${backup.files.length}, ${bytes} bytes\n`);
  for (const file of backup.files) process.stdout.write(`         ${file.name} (${file.bytes} bytes)\n`);
  process.stdout.write("mode 0600: this holds the registry's keys and its admin token\n");
  return 0;
}

/** Restore a backup into a directory, verifying every digest before writing anything. */
async function cmdRegistryRestore(args: Args): Promise<number> {
  const from = requireFlag(args, "from");
  const dir = requireFlag(args, "dir");
  const backup = JSON.parse(readText(from)) as RegistryBackup;
  const result = await restoreRegistryBackup(backup, dir, { force: flagBool(args, "force") });
  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }
  process.stdout.write(`restored ${result.files} file(s), ${result.bytes} bytes, into ${dir}\n`);
  process.stdout.write(`registry ${result.registry_did || "(no DID in the backup)"}\n`);
  process.stdout.write("every file's bytes hash to the digest the backup recorded\n");
  // Whether the store's own DID could be compared with the keys. On Node 20 a SQLite store cannot be
  // read, and a line identical to a run where the comparison happened would be a false all-clear
  // (fourth pass, Q3).
  process.stdout.write(
    result.identity_checked_against_store
      ? "identity  the store's own DID was read and matches the keys\n"
      : "identity  NOT checked: this runtime cannot read the store's DID (node:sqlite is missing), so the keys were not compared with the store\n",
  );
  return 0;
}

/**
 * Promote a replica directory to a writable primary.
 *
 * It writes the replicated state into a store, advances the epoch and removes the checkpoint. It
 * does not fence the old primary: nothing this command can do reaches a node that cannot be reached,
 * and the epoch it writes is a label for the new generation, not a switch. The warning says so.
 */
async function cmdRegistryPromote(args: Args): Promise<number> {
  const dir = requireFlag(args, "dir");
  const promoted = await promoteReplicaDirectory({ dir });
  process.stdout.write(
    `promoted ${dir} to a writable primary for ${promoted.registryDid}\n` +
      `epoch            ${promoted.epoch} (a checkpoint from an older epoch is now stale)\n` +
      `records          ${promoted.records}\n` +
      `log entries      ${promoted.treeSize}\n` +
      "the old primary must be fenced or shut down before this one takes writes: an epoch in a\n" +
      "new checkpoint does not reach a primary that cannot be reached, and a write it acknowledged\n" +
      "before replication is lost with it.\n",
  );
  return 0;
}

async function cmdRegistryRegister(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const passportPath = requireFlag(args, "passport");
  const keysPath = requireFlag(args, "keys");
  const identity = loadIdentity(keysPath);
  const passport = readPassport(passportPath);
  const kind = flagString(args, "kind") === "issuer" ? "issuer" : "agent";
  const role = flagString(args, "role");
  // The possession proof is signed while the DID document is built, and it is the proof that says what this
  // registration is for: a proof signed for an agent registration cannot authorise an issuer one, and the registry
  // says so by name. Passing the kind here is what makes `--kind issuer --role guild` a registration the registry
  // can accept at all.
  const document = await didDocumentForRegistration(passport, identity, new Date(), {
    kind,
    ...(role ? { issuerRole: role } : {}),
  });
  // The registration carries a proof of unique possession, which this process proves itself: the proving system is
  // loaded from the zk package and its artifact and reference string are checked against their pins first. It costs
  // a few seconds per registration, which is why it happens once, at the moment an identity is created (R-063).
  const prover = await loadClientPupProver();
  const result = await new RegistryClient(url, { ...caFromFlags(args), pupProver: prover }).register({
    passport,
    didDocument: document,
    kind,
    identity,
    ...(role ? { issuerRole: role as IssuerRoleType } : {}),
  });
  const statusOut = flagString(args, "status-entry-out");
  if (statusOut && result.status === 201) {
    const entry = (result.body as { status_entry?: unknown }).status_entry;
    if (entry) writeOut(statusOut, JSON.stringify(entry, null, 2));
  }
  process.stdout.write(`${JSON.stringify(result.body, null, 2)}\n`);

  // The registry published a location for this DID's document. Carrying it costs a new version, and
  // that is the point: the location is the registry's claim, so it can only be written after the
  // registry has spoken, and a passport whose link is never filled is a field that exists to look
  // complete (R-005).
  const publishedUrl = (result.body as { document_url?: unknown }).document_url;
  const documentOut = flagString(args, "out");
  if (result.status === 201 && typeof publishedUrl === "string") {
    if (documentOut !== null) {
      const previousC1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as C1CoreIdentity;
      // The registry may have just assigned this DID its status entry; carrying it here is what keeps the version
      // this command writes registrable, because a passport that declares no status entry is one the registry
      // refuses and no verifier can check the status of.
      const assigned = (result.body as { status_entry?: CredentialStatus }).status_entry;
      const renewed = await renewPassport({
        previous: passport,
        c1: { ...previousC1, did_document_url: publishedUrl },
        identity,
        ...(assigned ? { credentialStatus: assigned } : {}),
      });
      writeOut(documentOut, JSON.stringify(renewed, null, 2));
      process.stdout.write(`wrote ${documentOut}: the passport now names the document the registry published\n`);
      process.stdout.write(`document ${publishedUrl}\n`);
      process.stdout.write(`hash     ${renewed.passport_meta.passport_hash}\n`);
      process.stdout.write(`previous ${renewed.passport_meta.previous_version_hash}\n`);
    } else {
      process.stdout.write(
        `document ${publishedUrl}\n  renew with --document-url ${publishedUrl} --out <passport.json> to carry it, or pass --out here\n`,
      );
    }
  }
  if (statusOut && result.status === 201) {
    process.stdout.write(`wrote ${statusOut}: renew with --status ${statusOut} so verifiers can check this DID's status\n`);
  }
  return result.status === 201 ? 0 : 1;
}

async function cmdRegistryStatusEntry(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const keysPath = flagString(args, "keys");
  const did = flagString(args, "did") ?? (keysPath ? loadIdentity(keysPath).did : null);
  if (!did) throw new Error("status-entry needs --did <did> or --keys <key file>");
  const reserveKeys = flagString(args, "keys");
  if (!reserveKeys) throw new Error("registry reserve needs --keys: the reservation is signed by the key its C1 names");
  const reserveIdentity = loadIdentity(reserveKeys);
  const result = await new RegistryClient(url, caFromFlags(args)).reserve(did, { identity: reserveIdentity });
  const body = result.body as {
    registry_did?: string;
    status_list_index?: number;
    status_entry?: unknown;
    status_list?: string;
    error?: string;
  };
  if (result.status !== 200 || !body.status_entry) {
    process.stderr.write(`${body.error ?? JSON.stringify(body)}\n`);
    return 1;
  }
  const out = flagString(args, "out");
  // The registry DID goes into the file with the entry, so `seshat issue --status <file>` names
  // the DID's home without the operator copying a DID by hand.
  if (out) {
    writeOut(
      out,
      JSON.stringify({ registry_did: body.registry_did ?? null, status_entry: body.status_entry }, null, 2),
    );
  }
  process.stdout.write(`did      ${did}\n`);
  process.stdout.write(`index    ${body.status_list_index}\n`);
  process.stdout.write(`list     ${body.status_list}\n`);
  process.stdout.write(`home     ${String(body.registry_did ?? "?")} (the registry that speaks for this DID)\n`);
  if (out) process.stdout.write(`wrote ${out}\n`);
  return 0;
}

async function cmdRegistryTrustlist(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const client = new RegistryClient(url, caFromFlags(args));
  const credential = await client.trustList();
  if (credential === null) {
    process.stderr.write(`${url}/trustlist holds no list\n`);
    return 1;
  }
  const cardResponse = await httpRequest(`${url.replace(/\/+$/, "")}/card`, {
    accept: "application/json",
    ...caFromFlags(args),
  });
  if (cardResponse.status !== 200) {
    process.stderr.write(`${url}/card returned ${cardResponse.status}: the registry's card is needed to check the list\n`);
    return 1;
  }
  const card = JSON.parse(cardResponse.body) as { did?: string; c1_credential?: string };
  if (typeof card.c1_credential !== "string") {
    process.stderr.write(`${url}/card did not return a C1 credential\n`);
    return 1;
  }
  const cardVerdict = await verifyRegistryCard(card.c1_credential, card.did);
  if (!cardVerdict.valid) {
    process.stderr.write(`the registry's own card does not verify: ${cardVerdict.errors.join("; ")}\n`);
    return 1;
  }
  const verdict = await verifyTrustListCredential({
    credential,
    issuerCard: card.c1_credential,
    ...(card.did ? { expectedIssuer: card.did } : {}),
  });
  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify({ ...verdict, credential }, null, 2)}\n`);
  } else {
    process.stdout.write(`TRUST LIST  ${verdict.valid ? "verified" : "NOT verified"}\n`);
    process.stdout.write(`issuer      ${verdict.issuer ?? "?"}\n`);
    process.stdout.write(`serial      ${verdict.serial ?? "?"}\n`);
    process.stdout.write(`issued      ${verdict.issuedAt ?? "?"} (expires ${verdict.expiresAt ?? "?"})\n`);
    for (const entry of verdict.entries) {
      process.stdout.write(
        `accepts     ${entry.did} at ${entry.url}${entry.max_path_length ? `, may vouch for ${entry.max_path_length} more level(s)` : ""}\n`,
      );
    }
    if (verdict.entries.length === 0 && verdict.valid) {
      process.stdout.write("accepts     nothing but its own registrations\n");
    }
    for (const error of verdict.errors) process.stdout.write(`error       ${error}\n`);
  }
  return verdict.valid ? 0 : 1;
}

async function cmdRegistryDeactivate(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const dir = requireFlag(args, "dir");
  const did = requireFlag(args, "did");
  const token = readText(join(dir, "admin.token"));
  const result = await new RegistryClient(url, caFromFlags(args)).deactivate(did, token, flagString(args, "reason") ?? undefined);
  process.stdout.write(`${JSON.stringify(result.body, null, 2)}\n`);
  return result.status === 200 ? 0 : 1;
}

async function cmdRegistryRevoke(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const dir = requireFlag(args, "dir");
  const did = requireFlag(args, "did");
  const token = readText(join(dir, "admin.token"));
  const result = await new RegistryClient(url, caFromFlags(args)).revoke(did, token, flagString(args, "reason") ?? undefined);
  process.stdout.write(`${JSON.stringify(result.body, null, 2)}\n`);
  return result.status === 200 ? 0 : 1;
}

async function cmdRegistryVerify(args: Args): Promise<number> {
  const url = requireFlag(args, "url");
  const passportPath = requireFlag(args, "passport");
  const body = (await new RegistryClient(url, caFromFlags(args)).verify(readPassport(passportPath))) as {
    valid: boolean;
    offline: { headline: string; status: string; errors: string[] };
    registry: {
      subject_registered: boolean;
      subject_revoked: boolean;
      subject_deactivated: boolean;
      subject_bound: boolean;
      credentials_match: boolean;
      home_registry?: string;
      unknown_issuers: string[];
      cards_added: string[];
      issuers: { did: string; registered: boolean; revoked: boolean; role: string | null }[];
    };
    federation?: {
      home_registry: string | null;
      home_url: string | null;
      chain: string[];
      checks: { id: string; status: string; detail: string }[];
      errors: string[];
    } | null;
  };
  if (body.offline === undefined) {
    // A registry that could not produce a verdict answers with an error body. Printing a stack trace here hides the
    // registry's own words, which is the only thing that says why (F1: a refused endpoint reaches this path).
    const reason = (body as unknown as { error?: unknown; reason?: unknown }).error;
    process.stderr.write(
      `error: the registry answered without a verdict: ${typeof reason === "string" ? reason : JSON.stringify(body)}\n`,
    );
    return 1;
  }
  process.stdout.write(`VERDICT   ${body.valid ? "VALID online" : "NOT VALID online"}\n`);
  process.stdout.write(`offline   ${body.offline.headline} (${body.offline.status})\n`);
  process.stdout.write(
    `subject   registered=${body.registry.subject_registered} revoked=${body.registry.subject_revoked} deactivated=${body.registry.subject_deactivated}\n`,
  );
  process.stdout.write(
    `binding   ${
      body.registry.credentials_match
        ? "the passport presented is the one registered"
        : body.registry.subject_bound
          ? "NOT the passport registered for this DID: register this one, or present the registered one"
          : "this record was registered before the registry bound passports: register again"
    }\n`,
  );
  for (const issuer of body.registry.issuers) {
    process.stdout.write(`issuer    ${issuer.did} registered=${issuer.registered} revoked=${issuer.revoked} role=${issuer.role ?? "-"}\n`);
  }
  if (body.registry.cards_added.length > 0) {
    process.stdout.write(`cards     ${body.registry.cards_added.length} issuer card(s) supplied by the registry\n`);
  }
  if (body.registry.unknown_issuers.length > 0) {
    process.stdout.write(`unknown   ${body.registry.unknown_issuers.join(", ")}\n`);
  }
  if (body.registry.home_registry) {
    process.stdout.write(`home      ${body.registry.home_registry}\n`);
  }
  if (body.federation) {
    process.stdout.write(
      `chain     ${body.federation.chain.length > 0 ? body.federation.chain.map((did) => did.slice(0, 17) + "…").join(" → ") : "none"}\n`,
    );
    for (const check of body.federation.checks) {
      process.stdout.write(
        `federated ${check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP"} ${check.id}: ${check.detail}\n`,
      );
    }
  }
  for (const error of body.offline.errors) process.stdout.write(`offline   ${error}\n`);
  return body.valid ? 0 : 1;
}

/**
 * `seshat schema publish` - the one way a schema document is published (R-073, SPEC §12.65).
 *
 * The gate is `publishSchemaDocument`, and this is the command that calls it: the document, the signed change that
 * carries its approvals, and the population the *verifier* names - never one read out of the change. A document that
 * was not approved by the share the charter asks for is refused with the count and the reasons, and nothing is
 * written.
 */
async function cmdSchema(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  if (sub !== "publish") {
    process.stderr.write(`unknown schema command ${JSON.stringify(sub ?? "")}\n\n  seshat schema publish --dir <tree> --path <file> --document <file> --change <jws> --population <json> [--keys <json>]\n`);
    return 1;
  }
  const dir = requireFlag(rest, "dir");
  const path = requireFlag(rest, "path");
  const documentPath = requireFlag(rest, "document");
  const changePath = requireFlag(rest, "change");
  const populationPath = requireFlag(rest, "population");
  const keysPath = flagString(rest, "keys");
  const document = readFileSync(resolve(documentPath), "utf8");
  const changeJws = readFileSync(resolve(changePath), "utf8").trim();
  const population = JSON.parse(readFileSync(resolve(populationPath), "utf8")) as Population;
  if (typeof population.did !== "string" || !Array.isArray(population.members)) {
    throw new Error("the population file names a population: { did, name, members: [did, ...] }");
  }
  const keys = keysPath === null ? new Map<string, Record<string, unknown>>() : keysByKid(resolve(keysPath));
  const resolveKey = (approver: string, keyId: string): Record<string, unknown> | null => keys.get(keyId) ?? null;
  const result = await publishSchemaDocument({
    root: resolve(dir),
    path,
    document,
    changeJws,
    population,
    resolveKey,
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return result.published ? 0 : 1;
}

/** `{ "<kid>": jwk }` or `[{ kid, jwk }]`, whichever the keys file holds. */
function keysByKid(path: string): Map<string, Record<string, unknown>> {
  const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
  const keys = new Map<string, Record<string, unknown>>();
  if (Array.isArray(parsed)) {
    for (const entry of parsed as { kid?: unknown; jwk?: unknown }[]) {
      if (typeof entry.kid === "string" && entry.jwk !== undefined) keys.set(entry.kid, entry.jwk as Record<string, unknown>);
    }
    return keys;
  }
  for (const [kid, jwk] of Object.entries(parsed as Record<string, unknown>)) keys.set(kid, jwk as Record<string, unknown>);
  return keys;
}

async function cmdRegistry(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "serve":
      return await cmdRegistryServe(rest);
    case "backup":
      return await cmdRegistryBackup(rest);
    case "restore":
      return await cmdRegistryRestore(rest);
    case "register":
      return await cmdRegistryRegister(rest);
    case "revoke":
      return await cmdRegistryRevoke(rest);
    case "deactivate":
      return await cmdRegistryDeactivate(rest);
    case "status-entry":
      return await cmdRegistryStatusEntry(rest);
    case "trustlist":
      return await cmdRegistryTrustlist(rest);
    case "promote":
      return await cmdRegistryPromote(rest);
    case "verify":
      return await cmdRegistryVerify(rest);
    default:
      process.stderr.write(`unknown registry command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

/**
 * Sign one layer credential for a subject, on the issuer's own machine.
 *
 * The party that issues C2..C7 is a third party - a guild, a guard, a registry - and until this command existed the
 * only way it could sign was to hand its private key file to whoever assembled the subject's passport. Here the
 * issuer signs and sends the credential; the subject places it with `issue`, and the key never leaves the issuer.
 */
async function cmdCredentialIssue(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const subjectDid = requireFlag(args, "subject");
  const layer = requireFlag(args, "layer") as LayerKey;
  if (!LAYER_KEYS.includes(layer)) {
    throw new Error(`--layer must be one of ${LAYER_KEYS.join(", ")}, got ${JSON.stringify(layer)}`);
  }
  if (layer === "C1_core_identity") {
    throw new Error(
      "C1 is the subject's own statement: it is signed by the DID's key and carries its status entry, so no issuer signs it for somebody else",
    );
  }
  const payloadPath = requireFlag(args, "payload");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const role = (flagString(args, "role") ?? MANDATED_ROLES[layer][0]) as IssuerRole;
  if (!MANDATED_ROLES[layer].includes(role)) {
    process.stderr.write(
      `warning: ${layer} is mandated to ${MANDATED_ROLES[layer].join(" or ")}, but this credential names ${role}; it will grade as peer-attested\n`,
    );
  }
  const payload = JSON.parse(readFileSync(payloadPath, "utf8")) as unknown;
  refuseC2ThatNamesSomebodyElse(layer, payload, identity.did);
  const days = flagString(args, "days");
  const credential = await issueLayerCredential({
    layer,
    payload: payload as LayerPayload,
    subjectDid,
    issuerDid: identity.did,
    issuerRole: role,
    issuerKey: identity.keys.verification,
    ...(days ? { validForSeconds: Math.round(Number(days) * 86400) } : {}),
  });
  writeOut(outPath, credential);
  const decoded = decodeLayerCredential(credential);
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`layer   ${layer}\n`);
  process.stdout.write(`issuer  ${decoded.iss} (${decoded.seshat.issuer_role})\n`);
  process.stdout.write(`subject ${decoded.sub}\n`);
  process.stdout.write(`hash    ${decoded.seshat.layer_hash}\n`);
  process.stdout.write(`give this file to the subject: issue --draft with {"${layer}": {"credential": "<this file>"}}\n`);
  return 0;
}

async function cmdTierIssue(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const workerDid = requireFlag(args, "worker");
  const clientDid = requireFlag(args, "client");
  const tier = requireFlag(args, "tier") as Tier;
  // The authority's own list and the index it reserved for this credential. Both are written into
  // the credential: a verifier reads the index from there and never infers one.
  const statusListFlag = flagString(args, "status-list");
  const statusIndexFlag = flagString(args, "status-index");
  if (statusListFlag !== null && statusIndexFlag === null) {
    throw new Error("--status-list needs --status-index: the entry is a list and the index this credential holds in it");
  }
  if (statusListFlag === null && statusIndexFlag !== null) {
    throw new Error("--status-index needs --status-list: an index means nothing without the list it indexes");
  }
  const statusIndex = statusIndexFlag === null ? 0 : Number(statusIndexFlag);
  if (statusIndexFlag !== null && !/^[0-9]+$/.test(statusIndexFlag)) {
    throw new Error(`--status-index must be a non-negative integer, got ${JSON.stringify(statusIndexFlag)}`);
  }
  const issued = await issueTierCredential({
    authorityDid: identity.did,
    authorityKey: identity.keys.verification,
    workerDid,
    clientDid,
    tier,
    ...(flagString(args, "attestation") ? { attestationId: flagString(args, "attestation") as string } : {}),
    ...(statusListFlag !== null ? { statusList: { listId: statusListFlag, index: statusIndex } } : {}),
  });
  writeOut(outPath, issued.credential);
  const noncePath = flagString(args, "nonce-out") ?? `${outPath}.nonce`;
  writeOut(noncePath, issued.nonce);
  chmodSync(noncePath, 0o600);
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`authority ${identity.did}\n`);
  process.stdout.write(`worker    ${workerDid}\n`);
  process.stdout.write(`tier      ${tier}\n`);
  process.stdout.write(`commitment ${issued.commitment}\n`);
  if (statusListFlag !== null) process.stdout.write(`status    ${statusListFlag}#${statusIndex} (the authority can revoke this credential)\n`);
  process.stdout.write(`the client is not named anywhere in this credential\n`);
  process.stdout.write(`nonce written to ${noncePath} (mode 0600): the client needs it to prove it was the client\n`);
  return 0;
}

async function cmdTierVerify(args: Args): Promise<number> {
  // A tier credential is not a passport: it carries no registry binding, so there is no key for `--registry-key` to be
  // about. Taking the flag and ignoring it was worse than not having it - a security flag that answers nothing reads
  // as a check that ran. It is refused by name instead. (SECURITY: F1)
  if (args.flags.has("registry-key")) {
    throw new Error(
      "--registry-key pins the key a passport's registry binding is checked against, and a tier credential carries no registry binding: use `seshat verify --registry-key` for a passport",
    );
  }
  const credentialPath = requireFlag(args, "credential");
  const authorityPath = requireFlag(args, "authority");
  const workerPath = flagString(args, "worker");
  // The authority's card comes from wherever the presenter put it. `--trusted-authority` is the
  // verifier's own copy, from a source it chose: only that makes the authority a party the
  // verifier can name, and only then does --tier mean anything (SPEC 13.3).
  const trustedPath = flagString(args, "trusted-authority");
  const passports = [authorityPath, ...(workerPath ? [workerPath] : []), ...(trustedPath ? [trustedPath] : [])].map((path) =>
    readPassport(path),
  );
  const requiredTier = flagString(args, "tier");
  const workerDid = workerPath ? (decodeLayerCredential(passports[1]?.credentials.C1_core_identity as string).layer as { did: string }).did : undefined;

  const trustedCards = trustedPath ? cardsFromPassports(passports[passports.length - 1] as PassportEnvelope) : undefined;
  // `--trust` names cards the operator chose, which is a source; the file it points at is the
  // operator's own list, not the passport's.
  const trustedCardSource = trustedCards ? ("own-list" as const) : undefined;
  // The client's nonce, when the verifier has it: a credential binds its completion by a salted
  // commitment, so this is what says which completion that is.
  const nonce = flagString(args, "nonce");
  const attestationPath = flagString(args, "attestation");
  // The same two ways the passport path reaches a list: a directory of lists this verifier keeps,
  // or the registry that publishes them. Without either, a credential that declares an entry fails
  // rather than passing a tier nobody checked.
  const statusDir = flagString(args, "status-lists");
  const statusUrl = flagString(args, "status-list-url");
  const maxAgeFlag = flagString(args, "max-status-list-age");
  // A list is signed by whoever maintains it, so a verifier that fetches one over HTTP also needs
  // that issuer's card to check the signature. The registry publishes its own at /card.
  const cards: Record<string, string> = cardsFromPassports(...passports);
  if (statusUrl !== null) {
    const base = statusUrl.replace(/\/+$/, "");
    const response = await fetch(`${base}/card`);
    if (!response.ok) {
      throw new Error(`${base}/card returned ${response.status}: the list's issuer card is needed to check its status list`);
    }
    const card = (await response.json()) as { did?: string; c1_credential?: string };
    if (!card.did || !card.c1_credential) throw new Error(`${base}/card did not return a DID and a C1 credential`);
    cards[card.did] = card.c1_credential;
  }
  const verdict = await verifyTierCredential({
    credential: readText(credentialPath),
    ctx: { cards },
    ...(trustedCards ? { trustedCards, trustedCardSource } : {}),
    ...(nonce ? { nonce } : {}),
    ...(attestationPath ? { attestation: readText(attestationPath) } : {}),
    ...(workerDid ? { expectedSubject: workerDid } : {}),
    ...(requiredTier ? { requiredTier: requiredTier as Tier } : {}),
    ...(statusUrl !== null
      ? { statusFetcher: new HttpStatusListFetcher() }
      : statusDir !== null
        ? { statusFetcher: new FileStatusListFetcher(statusDir) }
        : {}),
    ...(maxAgeFlag !== null ? { maxStatusListAgeSeconds: parseSeconds(maxAgeFlag, "max-status-list-age") } : {}),
    ...(flagBool(args, "allow-unchecked-revocation") ? { allowUncheckedRevocation: true } : {}),
  });

  process.stdout.write(`VERDICT   ${verdict.valid ? "VALID tier credential" : "INVALID"}\n`);
  process.stdout.write(`tier      ${verdict.tier ?? "?"}\n`);
  process.stdout.write(`worker    ${verdict.subject ?? "?"}\n`);
  process.stdout.write(`authority ${verdict.authority ?? "?"} (${verdict.authorityLevel})\n`);
  process.stdout.write(`client    not disclosed (commitment ${verdict.commitment?.slice(0, 16) ?? "?"}…)\n`);
  process.stdout.write(`summary   ${describeTierVerdict(verdict)}\n\n`);
  for (const check of verdict.checks) {
    const mark = check.status === "pass" ? "PASS" : check.status === "fail" ? "FAIL" : "SKIP";
    process.stdout.write(`${mark}  ${check.id.padEnd(22)}${check.detail}\n`);
  }
  return verdict.valid ? 0 : 1;
}

async function cmdCard(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "fetch":
      return await cmdCardFetch(rest);
    default:
      process.stderr.write(`unknown card command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

/**
 * Fetch one issuer's card from the registry that holds its DID, in the shape `--trusted-cards` reads.
 *
 * A third party verifying a passport with a layer signed by an issuer it holds no card for cannot check that layer:
 * the card is the issuer's own C1, and this is where it comes from. The registry has to be the one that holds the
 * DID - the card's own `home_registry` has to name it - because a registry answers for its own DIDs and for no
 * others, and a card from anywhere else would be a card the caller chose for itself.
 */
async function cmdCardFetch(args: Args): Promise<number> {
  const url = requireFlag(args, "registry");
  const did = requireFlag(args, "did");
  const outPath = requireFlag(args, "out");
  const client = new RegistryClient(url, caFromFlags(args));
  const card = await client.card(did);
  const decoded = decodeLayerCredential(card.c1_credential);
  const home = (decoded.seshat as { home_registry?: unknown }).home_registry;
  if (typeof home === "string" && home !== "") {
    const registryDid = await client.registryDid();
    if (home !== registryDid) {
      throw new Error(
        `${did} is homed at ${home}, and the registry at ${url} is ${registryDid}: a card comes from the registry that holds the DID, not from another one`,
      );
    }
  }
  // The registry's own card travels with the attestation: the attestation's signature is the
  // registry's, and the card is what names the key it is checked against.
  const registryCard = card.attestation === undefined ? null : await client.registryCard();
  const file = {
    ...card,
    ...(registryCard === null ? {} : { registry_card: registryCard }),
  };
  writeOut(outPath, JSON.stringify(file, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`did     ${card.did}\n`);
  process.stdout.write(`issuer  ${decoded.iss} (${decoded.seshat.issuer_role})\n`);
  process.stdout.write(
    card.attestation === undefined
      ? `role    this registry publishes no attestation for the DID, so its role is self-claimed\n`
      : `role    attested by ${registryCard === null ? "the registry" : registryCard.did}\n`,
  );
  process.stdout.write(`use it  verify <passport> --trusted-cards ${outPath}\n`);
  return 0;
}

async function cmdCredential(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "issue":
      return await cmdCredentialIssue(rest);
    default:
      process.stderr.write(`unknown credential command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

async function cmdTier(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "issue":
      return await cmdTierIssue(rest);
    case "verify":
      return await cmdTierVerify(rest);
    default:
      process.stderr.write(`unknown tier command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

async function cmdStatuslistCreate(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const outPath = requireFlag(args, "out");
  const identity = loadIdentity(keysPath);
  const sizeFlag = flagString(args, "size");
  const revokedFlag = flagString(args, "revoke");
  const credential = await issueStatusListCredential({
    issuerDid: identity.did,
    issuerKey: identity.keys.verification,
    ...(sizeFlag ? { size: Number(sizeFlag) } : {}),
    ...(flagString(args, "id") ? { id: flagString(args, "id") as string } : {}),
    ...(revokedFlag
      ? { revoked: revokedFlag.split(",").map((value) => Number(value.trim())) }
      : {}),
  });
  writeOut(outPath, credential);
  const payload = decodeStatusListCredential(credential);
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`list id   ${payload.jti}\n`);
  process.stdout.write(
    `serial    ${typeof payload.credentialSubject.serial === "number" ? payload.credentialSubject.serial : "none (a verifier cannot tell this list from an older one)"}\n`,
  );
  process.stdout.write(`issuer    ${payload.iss}\n`);
  process.stdout.write(`expires   ${isoText(payload.exp)}\n`);
  return 0;
}

async function cmdStatuslistRevoke(args: Args): Promise<number> {
  const listPath = requireFlag(args, "list");
  const index = Number(requireFlag(args, "index"));
  const keysPath = requireFlag(args, "keys");
  const outPath = flagString(args, "out") ?? listPath;
  const identity = loadIdentity(keysPath);
  const next = await revokeInList({
    credential: readText(listPath),
    index,
    issuerDid: identity.did,
    issuerKey: identity.keys.verification,
  });
  writeOut(outPath, next);
  process.stdout.write(`revoked index ${index} in ${outPath}\n`);
  return 0;
}

async function cmdStatuslistShow(args: Args): Promise<number> {
  const listPath = requireFlag(args, "list");
  const credential = readText(listPath);
  const payload = decodeStatusListCredential(credential);
  const verdict = await verifyStatusListCredential({
    credential,
    ctx: { cards: {} },
  });
  process.stdout.write(`list id   ${payload.jti}\n`);
  process.stdout.write(`issuer    ${payload.iss}\n`);
  process.stdout.write(`expires   ${isoText(payload.exp)}\n`);
  const ageSeconds = Math.floor(Date.now() / 1000) - payload.iat;
  process.stdout.write(`age       ${ageSeconds}s (a verifier with a freshness policy decides whether that is too old)\n`);
  process.stdout.write(`verified  ${verdict.valid ? "yes" : "no (no issuer card supplied; this is a decode, not a check)"}\n`);
  const bits = (await import("./statuslist.js")).decodeBitstring(payload.credentialSubject.encodedList);
  const revoked = revokedIndexes({
    id: payload.jti,
    issuer: payload.iss,
    purpose: payload.seshat.statusPurpose,
    serial: typeof payload.credentialSubject.serial === "number" ? payload.credentialSubject.serial : null,
    size: bits.length * 8,
    bits,
    issuedAt: isoText(payload.iat),
    expiresAt: isoText(payload.exp),
    ageSeconds,
  });
  process.stdout.write(`revoked   ${revoked.length === 0 ? "none" : revoked.join(", ")}\n`);
  return 0;
}

/**
 * Wait for a registry's status list to move, and print what moved.
 *
 * This is the verifier's side of the notify path: instead of polling on a timer and accepting
 * whatever latency the timer has, a caller holds one request open and the registry answers the
 * moment it signs a list newer than the serial the caller already holds (SPEC 9.1). `--once` makes
 * it usable from a script that wants the next change rather than a stream.
 */
async function cmdStatuslistWatch(args: Args): Promise<number> {
  const base = requireFlag(args, "url").replace(/\/+$/, "");
  const listUrl = base.endsWith("/statuslist") ? base : `${base}/statuslist`;
  const waitFlag = flagString(args, "wait");
  const wait = waitFlag === null ? 25 : parseSeconds(waitFlag, "wait");
  if (wait < 1 || wait > 30) {
    throw new Error("--wait must be between 1 and 30 seconds: a registry refuses to hold a request longer than that");
  }
  const fetcher = new HttpStatusListFetcher({ ...caFromFlags(args) });
  const sinceFlag = flagString(args, "since");
  let serial: number;
  if (sinceFlag !== null) {
    if (!/^[0-9]+$/.test(sinceFlag)) throw new Error(`--since must be a serial number, got ${JSON.stringify(sinceFlag)}`);
    serial = Number(sinceFlag);
  } else {
    const current = await fetcher.fetch(listUrl);
    if (current === null) throw new Error(`${listUrl} holds no list to start from`);
    const payload = decodeStatusListCredential(current);
    const found = payload.credentialSubject.serial;
    if (typeof found !== "number") throw new Error(`${listUrl} publishes no serial, so there is no way to tell a newer list from an older one`);
    serial = found;
  }

  const json = flagBool(args, "json");
  const once = flagBool(args, "once");
  if (!json) process.stdout.write(`watching ${listUrl} from serial ${serial}\n`);
  for (;;) {
    const update = await fetcher.fetchSince(listUrl, serial, wait);
    if (!update.changed) continue;
    const next = update.serial ?? serial + 1;
    // The bits, read without trusting the list: `watch` reports what moved, and a verifier that
    // needs the signature checked runs `seshat verify`, which checks it against the issuer's card.
    const bits = update.credential === null ? null : decodeBitstring(decodeStatusListCredential(update.credential).credentialSubject.encodedList);
    const revoked = bits === null ? [] : revokedIndexes({ size: bits.length * 8, bits });
    serial = next;
    if (json) {
      process.stdout.write(`${JSON.stringify({ serial, revoked, at: new Date().toISOString() })}\n`);
    } else {
      process.stdout.write(`serial ${serial}${revoked.length === 0 ? " (nothing revoked)" : ` (${revoked.length} revoked: ${revoked.join(", ")})`}\n`);
    }
    if (once) return 0;
  }
}

async function cmdStatuslist(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "create":
      return await cmdStatuslistCreate(rest);
    case "revoke":
      return await cmdStatuslistRevoke(rest);
    case "show":
      return await cmdStatuslistShow(rest);
    case "watch":
      return await cmdStatuslistWatch(rest);
    default:
      process.stderr.write(`unknown statuslist command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

/**
 * A history of passport versions, and the root over it (KRS-006 R-035).
 *
 * Each version's own `update_proof` is checked by `seshat verify` for that version; this answers the
 * question one version cannot: are these files one DID's history, in order, with no gap and nothing
 * re-signed behind them, and what is the single value a party can commit to?
 */
/**
 * `seshat present`: make a presentation, or check one.
 *
 * Making one needs the subject's key file, because the key bindings are signed with its verification
 * key. Checking one needs nothing but the file and the audience this verifier answers to.
 */
/**
 * The registry keys this operator pinned, from `--registry-key <did>=<file>`.
 *
 * Two shapes, both of them the operator's own file: a bare JWK, or the registry's card as `/card` serves it. A card
 * names the DID it belongs to, so a pin given as a card does not need the DID on the command line. Shared by every
 * command that reads a passport, because a key that is pinned in one place and not another is a check that runs only
 * where somebody remembered. (SECURITY: F1, F5)
 */
function readPinnedRegistryKeys(args: Args): Record<string, Record<string, unknown>> {
  const pinned: Record<string, Record<string, unknown>> = {};
  const registryKeyFlag = args.flags.get("registry-key");
  const registryKeyEntries = typeof registryKeyFlag === "string" ? [registryKeyFlag] : [];
  for (const entry of registryKeyEntries) {
    const [named, file] = entry.includes("=") ? entry.split("=", 2) : ["", entry];
    if (!file) throw new Error("--registry-key takes <did>=<file.json> or <file.json>, a registry DID and its key file");
    const saved = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown> & { did?: unknown; c1_credential?: unknown };
    const did = named.startsWith("did:") ? named : typeof saved.did === "string" ? saved.did : "";
    if (!did.startsWith("did:")) throw new Error(`${file} names no registry DID: pass <did>=${file}`);
    if (typeof saved.kty === "string") {
      pinned[did] = saved;
    } else if (typeof saved.c1_credential === "string") {
      const card = decodeLayerCredential(saved.c1_credential).layer as C1CoreIdentity;
      pinned[did] = publicJwkFromMultibase(card.cryptographic_keys.assertion_key.public_key_multibase) as unknown as Record<
        string,
        unknown
      >;
    } else {
      throw new Error(`${file} is neither a JWK nor a registry card: it has no "kty" and no "c1_credential"`);
    }
  }
  return pinned;
}

async function cmdPresent(args: Args): Promise<number> {
  const aud = flagString(args, "aud");
  const file = flagString(args, "presentation");
  const challengeOptions = {
    ...(flagString(args, "nonce") !== null ? { nonce: flagString(args, "nonce") as string } : {}),
    ...(flagBool(args, "allow-no-challenge") ? { allowNoChallenge: true } : {}),
  };
  if (file) {
    if (!aud) throw new Error("present --presentation needs --aud: a presentation is made for a verifier, and checking it means naming yourself");
    const document = JSON.parse(readFileSync(resolve(file), "utf8")) as PresentationDocument;
    const selfIssued = selfIssuedLayers(args);
    const pinned = readPinnedRegistryKeys(args);
    const result = await verifyPresentation(document, {
      aud,
      ...challengeOptions,
      // A presentation carries the passport's registry binding, and a verifier that trusts one registry holds its key:
      // without a way to say so here, every bound passport's presentation read INVALID from this command. (F1, F5)
      ...(Object.keys(pinned).length > 0 ? { registryBindingKeys: pinned } : {}),
      allowUncheckedStatusList: true,
      allowUncheckedRevocation: flagBool(args, "allow-unchecked-revocation"),
      ...(selfIssued.length > 0 ? { allowSelfIssuedLayers: selfIssued } : {}),
    });
    if (flagBool(args, "json")) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(`PRESENTATION  ${result.valid ? "valid" : "INVALID"}\n`);
      process.stdout.write(`SUBJECT       ${result.subject?.did ?? "?"}\n`);
      process.stdout.write(`LAYERS        ${result.layers.filter((layer) => layer.present).map((layer) => layer.layer).join(", ") || "none"}\n`);
      for (const check of result.presentationChecks) {
        process.stdout.write(`  ${check.status === "pass" ? "ok  " : check.status === "skipped" ? "SKIP" : "FAIL"}  ${check.id}: ${check.detail}\n`);
      }
      for (const error of result.errors) process.stdout.write(`ERROR   ${error}\n`);
    }
    return result.valid ? 0 : 1;
  }

  const passportPath = flagString(args, "passport");
  const keysPath = flagString(args, "keys");
  if (!passportPath || !keysPath) throw new Error("present needs --passport and --keys, or --presentation to check one");
  if (!aud) throw new Error("present needs --aud: a key binding that names nobody can be replayed to anybody");
  const identity = loadIdentity(keysPath);
  const passport = readPassport(resolve(passportPath));
  const disclose: Partial<Record<LayerKey, string[]>> = {};
  // One flag, several layers: `--disclose C2:a,b;C5:c`. The parser keeps one value per flag name, so
  // a repeated --disclose would silently keep only the last one.
  const specs = (flagString(args, "disclose") ?? "").split(";").map((spec) => spec.trim()).filter((spec) => spec.length > 0);
  for (const spec of specs) {
    const [layer, claims] = spec.split(":");
    if (!layer || !(LAYER_KEYS as readonly string[]).includes(layer)) {
      throw new Error(`--disclose names ${JSON.stringify(layer ?? "")}, which is not a layer`);
    }
    disclose[layer as LayerKey] = (claims ?? "").split(",").map((claim) => claim.trim()).filter((claim) => claim.length > 0);
  }
  if (Object.keys(disclose).length === 0) throw new Error("present needs at least one --disclose <layer>:<claim,...>");
  const document = await presentPassport({
    passport,
    disclose,
    holderKey: identity.keys.verification,
    aud,
    ...challengeOptions,
  });
  const out = flagString(args, "out");
  if (out) {
    writeFileSync(resolve(out), `${JSON.stringify(document, null, 2)}\n`);
    process.stdout.write(`presentation  ${out}\n`);
    process.stdout.write(`subject       ${document.subject}\n`);
    process.stdout.write(`layers        ${Object.keys(document.layers).join(", ")}\n`);
  } else {
    process.stdout.write(`${JSON.stringify(document, null, 2)}\n`);
  }
  return 0;
}

async function cmdChain(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  if (sub !== "verify") {
    process.stderr.write(`unknown chain command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
    return 1;
  }
  const inputs = rest.positional;
  if (inputs.length === 0) throw new Error("chain verify needs at least one passport file or a directory of them");
  const files: string[] = [];
  for (const input of inputs) {
    const target = resolve(input);
    if (!existsSync(target)) throw new Error(`${input}: no such file or directory`);
    if (statSync(target).isDirectory()) {
      for (const entry of readdirSync(target).sort()) {
        if (entry.endsWith(".json")) files.push(join(target, entry));
      }
    } else {
      files.push(target);
    }
  }
  if (files.length === 0) throw new Error("no passport files found");
  const verdict = verifyPassportChain(files.map((file) => readPassport(file)));

  if (flagBool(rest, "json")) {
    process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
  } else {
    process.stdout.write(`CHAIN     ${verdict.valid ? "ok" : "refused"}\n`);
    process.stdout.write(`SUBJECT   ${verdict.subject ?? "not one DID"}\n`);
    process.stdout.write(`VERSIONS  ${verdict.versions.length} of ${files.length} supplied\n`);
    process.stdout.write(`ROOT      ${verdict.root ?? "none"}\n`);
    if (verdict.duplicates.length > 0) {
      process.stdout.write(
        `SAME      ${verdict.duplicates.length} hash(es) supplied more than once, counted once: ${verdict.duplicates
          .map((hash) => hash.slice(0, 16) + "…")
          .join(", ")}\n`,
      );
    }
    if (verdict.revisions.length > 0) {
      process.stdout.write(
        `REVISED   ${verdict.revisions.length} hash(es) supplied with different credentials: ${verdict.revisions
          .map((hash) => hash.slice(0, 16) + "…")
          .join(", ")}: the claims are one version, the credential set is not, and a chain counts the version once\n`,
      );
    }
    verdict.versions.forEach((version, index) => {
      process.stdout.write(
        `  ${String(index).padStart(2)}  ${version.passportHash.slice(0, 16)}…  issued ${version.issuedAt ?? "?"}\n`,
      );
    });
    for (const problem of verdict.problems) process.stdout.write(`PROBLEM   ${problem}\n`);
  }
  return verdict.valid ? 0 : 1;
}

async function cmdDidDiscover(args: Args): Promise<number> {
  const startedAt = performance.now();
  const shouldStop = () => performance.now() - startedAt >= DEFAULT_DISCOVERY_BUDGET.timeoutMs;
  let result: DiscoveryResult;
  try {
    const parsed = parseDiscoveryCommand(args, shouldStop);
    let ca: string | undefined;
    if (parsed.caPath !== undefined) {
      const path = resolve(parsed.caPath);
      const stat = statSync(path);
      if (!stat.isFile() || stat.size > 1024 * 1024) throw new Error("discovery --ca must be a regular PEM file no larger than 1 MiB");
      checkDiscoveryDeadline(shouldStop);
      ca = readFileSync(path, "utf8");
    }
    result = await discoverDidFrom(startedAt, {
      did: parsed.did, anchors: parsed.anchors, localOrigins: parsed.localOrigins,
      ...(parsed.maxChainDepth === undefined ? {} : { maxChainDepth: parsed.maxChainDepth }),
      ...(ca === undefined ? {} : { ca }),
    });
  } catch (error) {
    if (!(error instanceof DiscoveryDeadlineExceeded)) throw error;
    result = expiredDiscoveryResult(args.positional[0] as string);
  }
  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const clean = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ");
    process.stdout.write(`DISCOVERY  ${result.outcome}\nSUBJECT    ${result.did}\n`);
    process.stdout.write(`CHECKED    ${result.registriesAttempted} registries attempted, ${result.requestsAttempted} HTTP attempts\n`);
    for (const candidate of result.candidates) {
      process.stdout.write(`CLAIM      ${candidate.registry}: ${candidate.reportedStatus}, ${candidate.verified ? "checked" : "unconfirmed"}\n`);
      process.stdout.write(`PATH       ${candidate.path.join(" -> ")}\n`);
    }
    for (const problem of result.problems) process.stdout.write(`UNCHECKED  ${clean(problem)}\n`);
    process.stdout.write("Scope only: a registry-backed claim does not prove an unknown key belongs to the DID independently of the registry.\n");
  }
  // Exit zero means the lookup found a home, not that the subject is active or can be trusted.
  return { foundWithinScope: 0, notFoundWithinScope: 1, incomplete: 2, ambiguous: 3 }[result.outcome];
}

async function cmdDid(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "document":
      return await cmdDidDocument(rest);
    case "resolve":
      return await cmdDidResolve(rest);
    case "discover":
      return await cmdDidDiscover(rest);
    default:
      process.stderr.write(`unknown did command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

async function cmdWorkDemo(): Promise<number> {
  try {
    const demo = (await import("../demo/work.js")) as { runWorkDemo: () => Promise<number> };
    return await demo.runWorkDemo();
  } catch (error) {
    if (error instanceof Error && error.message.includes("Cannot find module")) {
      process.stderr.write("the demo is not built; run `npm run build` first\n");
      return 1;
    }
    throw error;
  }
}

async function cmdWork(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  switch (sub) {
    case "agree":
      return await cmdWorkAgree(rest);
    case "attest":
      return await cmdWorkAttest(rest);
    case "attach":
      return await cmdWorkAttach(rest);
    case "verify":
      return await cmdWorkVerify(rest);
    case "pay":
      return await cmdWorkPay(rest);
    case "reverse":
      return await cmdWorkReverse(rest);
    case "payment":
      return await cmdWorkPayment(rest);
    case "demo":
      return await cmdWorkDemo();
    default:
      process.stderr.write(`unknown work command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}

async function cmdDemo(): Promise<number> {
  try {
    const demo = (await import("../demo/agents.js")) as { runDemo: () => Promise<number> };
    return await demo.runDemo();
  } catch (error) {
    if (error instanceof Error && error.message.includes("Cannot find module")) {
      process.stderr.write("the demo is not built; run `npm run build` first\n");
      return 1;
    }
    throw error;
  }
}

async function main(argv: string[]): Promise<number> {
  const command = argv[0];
  const args = parseArgs(argv.slice(1));
  // A local registry endpoint is refused by default, because a trust list is a credential and a credential that can
  // point this verifier at 127.0.0.1 or at a cloud metadata address turns it into a request forger. The flag is the
  // only way to accept one, and `setAllowLocalRegistries` refuses it outright when NODE_ENV is production.
  if (args.flags.has("allow-local-registries")) setAllowLocalRegistries(true);
  // `--help` answers before any command runs, at whatever depth it is written: `registry trustlist --help` used to
  // reach the command and be told it was missing `--url`, which is the opposite of what a reader asking for help
  // needs. It reads nothing and requires nothing, so it is checked before the flag checks below and before the
  // dispatch.
  if (args.flags.has("help") || args.positional.includes("--help") || args.positional.includes("-h")) {
    process.stdout.write(USAGE);
    return 0;
  }
  // An unknown flag is a typo, and a typo in a security flag is worse than a refusal: it used to
  // start the process with the flag ignored. Refuse instead, and name the flag.
  const known = new Set([...KNOWN_FLAGS, ...GLOBAL_FLAGS]);
  const unknown = [...args.flags.keys()].filter((flag) => !known.has(flag));
  if (unknown.length > 0) {
    process.stderr.write(
      `unknown flag ${unknown.map((flag) => `--${flag}`).join(", ")}: nothing reads it, so it would have had no effect. \`seshat help ${command}\` lists what this command takes\n`,
    );
    return 2;
  }
  switch (command) {
    case "keygen":
      return await cmdKeygen(args);
    case "issue":
      return await cmdIssue(args);
    case "renew":
      return await cmdRenew(args);
    case "verify":
      return await cmdVerify(args);
    case "capability":
      return await cmdCapability(args);
    case "inspect":
      return await cmdInspect(args);
    case "gossip":
      return await cmdGossip({ positional: args.positional.slice(1), flags: args.flags });
    case "monitor":
      return await cmdMonitor(args);
    case "revoke":
      return await cmdRevoke(args);
    case "demo":
      return await cmdDemo();
    case "work":
      return await cmdWork(args);
    case "did":
      return await cmdDid(args);
    case "statuslist":
      return await cmdStatuslist(args);
    case "chain":
      return await cmdChain(args);
    case "present":
      return await cmdPresent(args);
    case "card":
      return await cmdCard(args);
    case "credential":
      return await cmdCredential(args);
    case "tier":
      return await cmdTier(args);
    case "registry":
      return await cmdRegistry(args);
    case "schema":
      return await cmdSchema(args);
    case "oracle":
      return await cmdOracle(args);
    case "help":
    case "--help":
    case "-h":
    case undefined:
      process.stdout.write(USAGE);
      return command === undefined ? 1 : 0;
    default:
      process.stderr.write(`unknown command ${JSON.stringify(command)}\n\n${USAGE}`);
      return 1;
  }
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    if (error instanceof PassportError) {
      process.stderr.write(`error: ${error.message}\n`);
      for (const detail of error.details) process.stderr.write(`  ${detail}\n`);
    } else {
      process.stderr.write(`error: ${error instanceof Error ? error.message : String(error)}\n`);
    }
    process.exitCode = 1;
  });

/**
 * `seshat oracle` — the reference reputation oracle (SPEC §12.27).
 *
 * Five verbs, and none of them can publish a number the records do not give: `init` writes the two
 * identities, `ingest` verifies signed objects and keeps the facts they prove, `cycle` publishes the
 * snapshot the boundary calls for, `show` reads back what was published, `verify` re-checks a stored
 * snapshot the way a stranger would, and `serve` publishes the parameters object a porter reads.
 */
async function cmdOracle(args: Args): Promise<number> {
  const sub = args.positional[0];
  const rest: Args = { positional: args.positional.slice(1), flags: args.flags };
  const dir = flagString(rest, "dir") ?? ".seshat-oracle";
  const json = flagBool(rest, "json");

  switch (sub) {
    case "init": {
      const networkName = requireFlag(rest, "network-name");
      const roleAttested = (flagString(rest, "role-attested") ?? "")
        .split(",")
        .map((did) => did.trim())
        .filter((did) => did !== "");
      const store = await OracleStore.create(dir, { networkName, roleAttested });
      const config = store.networkConfig;
      if (json) {
        process.stdout.write(`${JSON.stringify({ dir, oracle: store.oracle.did, network: config }, null, 2)}\n`);
      } else {
        process.stdout.write(`STORE    ${dir}\n`);
        process.stdout.write(`ORACLE   ${store.oracle.did}\n`);
        process.stdout.write(`NETWORK  ${config.name} (${config.did})\n`);
      }
      return 0;
    }
    case "ingest": {
      const store = OracleStore.open(dir);
      const file = requireFlag(rest, "records");
      const batch = JSON.parse(readFileSync(resolve(file), "utf8")) as {
        cards?: string[];
        attestations?: string[];
        vouches?: string[];
        logs?: { subject: string; entries: ActionEntry[] }[];
      };
      for (const card of batch.cards ?? []) {
        const added = await store.addCard(card);
        if (!added.added && !json) process.stderr.write(`refused a card: ${added.errors.join("; ")}\n`);
      }
      const report = await store.ingest({ attestations: batch.attestations, vouches: batch.vouches, logs: batch.logs });
      if (json) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        process.stdout.write(`ACCEPTED ${report.accepted.attestations} attestations, ${report.accepted.vouches} vouches, ${report.accepted.logs} logs\n`);
        for (const refusal of report.refused) process.stdout.write(`REFUSED  ${refusal.kind} ${refusal.id}: ${refusal.reason}\n`);
      }
      return report.refused.length === 0 ? 0 : 1;
    }
    case "cycle": {
      const store = OracleStore.open(dir);
      const nowFlag = flagString(rest, "now");
      const now = nowFlag === null ? new Date() : new Date(nowFlag);
      if (Number.isNaN(now.getTime())) throw new Error("--now must be an ISO timestamp");
      const result = await store.cycle({ now });
      if (json) {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        process.stdout.write(`CYCLE    ${result.cadence} period ${result.period.from} to ${result.period.to}\n`);
        process.stdout.write(`PUBLISHED ${result.published ? "yes" : "no"}: ${result.reason}\n`);
        if (result.snapshot_id !== null) process.stdout.write(`SNAPSHOT ${result.snapshot_id}\n`);
        if (result.distribution !== null) process.stdout.write(`DIST     ${result.distribution}\n`);
        if (result.parameters_id !== null) process.stdout.write(`PARAMS   ${result.parameters_id}\n`);
      }
      return 0;
    }
    case "show": {
      const store = OracleStore.open(dir);
      const latest = store.latestSnapshot();
      if (latest === null) {
        process.stderr.write("this oracle has published no snapshot yet\n");
        return 1;
      }
      const parameters = store.latestParameters();
      if (json) {
        process.stdout.write(
          `${JSON.stringify({ snapshot: latest.claims, parameters: parameters === null ? null : { id: hashOf(parameters.claim), claim: parameters.claim } }, null, 2)}\n`,
        );
      } else {
        process.stdout.write(`SNAPSHOT ${latest.claims.id}\n`);
        process.stdout.write(`CADENCE  ${latest.claims.cadence}, ${latest.claims.period.from} to ${latest.claims.period.to}\n`);
        process.stdout.write(`NETWORK  ${latest.claims.network.name} (${latest.claims.network.did})\n`);
        process.stdout.write(`DIST     ${describeDistribution(latest.claims.distribution)}\n`);
        process.stdout.write(`POPULATION ${latest.claims.population.n} subjects, ${latest.claims.evidence.inputs_count} records, ${latest.claims.evidence.logs_count} logs\n`);
        process.stdout.write(`PARAMS   ${parameters === null ? "none published yet" : `${hashOf(parameters.claim)} published ${parameters.claim.published_at}`}\n`);
      }
      return 0;
    }
    case "verify": {
      const store = OracleStore.open(dir);
      const id = requireFlag(rest, "snapshot");
      const nowFlag = flagString(rest, "now");
      const verdict = await store.verifyStoredSnapshot(id, { now: nowFlag === null ? undefined : new Date(nowFlag) });
      if (json) {
        process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
      } else {
        process.stdout.write(`SNAPSHOT ${verdict.valid ? "ok" : "refused"}\n`);
        for (const check of verdict.checks) process.stdout.write(`${check.status.toUpperCase().padEnd(8)} ${check.id}: ${check.detail}\n`);
      }
      return verdict.valid ? 0 : 1;
    }
    case "serve": {
      const store = OracleStore.open(dir);
      const port = Number(requireFlag(rest, "port"));
      if (!Number.isInteger(port) || port < 0 || port > 65_535) throw new Error("--port must be an integer between 0 and 65535");
      const running = await startOracleServer({ store, port, host: flagString(rest, "host") ?? "127.0.0.1" });
      process.stdout.write(`oracle listening on ${running.url}\n`);
      await new Promise<void>((resolve) => {
        const stop = (): void => {
          void running.close().then(() => resolve());
        };
        process.once("SIGINT", stop);
        process.once("SIGTERM", stop);
      });
      return 0;
    }
    default:
      process.stderr.write(`unknown oracle command ${JSON.stringify(sub ?? "")}\n\n${USAGE}`);
      return 1;
  }
}
