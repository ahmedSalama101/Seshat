#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * oap — command line for Open Agent Passport v0.2.
 *
 *   oap keygen  --out <dir>                     create an agent: did:pangea plus three keys
 *   oap issue   --keys <f> --draft <f> --out <f> issue a passport from a draft
 *   oap renew   --keys <f> --passport <f>       re-issue C1, optionally rotating a key
 *   oap verify  <passport> [--revocations <f>]  verify offline, with a trust verdict
 *   oap inspect <passport>                      print what it claims, unverified
 *   oap revoke  --list <f> --id|--did <v>       add a static revocation entry
 *   oap demo                                    run the two-agent demo
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  addRevocation,
  assemblePassport,
  decodeLayerCredential,
  emptyRevocationList,
  formatIssues,
  formatVerifyReport,
  generateAgentIdentity,
  identityFromFile,
  issueLayerCredential,
  keyFileFromIdentity,
  LAYER_KEYS,
  MANDATED_ROLES,
  parseRevocationList,
  PassportError,
  renewPassport,
  rotateKey,
  sampleC1,
  validateLayers,
  verifyPassport,
  type AgentIdentity,
  type AgentKeyFile,
  type C1CoreIdentity,
  type IssuerRole,
  type LayerInput,
  type LayerKey,
  type LayerPayload,
  type PassportEnvelope,
  type RevocationList,
  type SampleProfile,
} from "./index.js";

const USAGE = `oap — Open Agent Passport v0.2

  oap keygen  --out <dir>                          create an agent: did:pangea + three keys
  oap issue   --keys <identity> --draft <draft>    issue a passport
              --out <passport.json> [--days N]
  oap renew   --keys <identity> --passport <p>     re-issue C1 (keeps other layers as signed)
              --out <p2> [--rotate verification|assertion|agreement] [--out-keys <f>]
  oap verify  <passport> [--revocations <file>]    verify with no network call
              [--require-fresh-live] [--verbose] [--json]
  oap inspect <passport>                           print the claims, unverified
  oap revoke  --list <file> (--id <vc-id> | --did <did>) [--reason <text>]
  oap demo                                         run the two-agent demo

Draft format:
  { "agent_name": "Scribe", "agent_version": "1.2.0", "creator_did": "did:pangea:...",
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
const requireFlag = (a: Args, n: string): string => {
  const v = flagString(a, n);
  if (v === null) throw new Error(`missing required flag --${n}`);
  return v;
};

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

function writeOut(path: string, content: string): void {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, content.endsWith("\n") ? content : `${content}\n`, "utf8");
}

function loadIdentity(path: string): AgentIdentity {
  return identityFromFile(readJson(path) as AgentKeyFile);
}

interface DraftLayer {
  payload: unknown;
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
  const identity = generateAgentIdentity();
  const path = join(outDir, "agent.keys.json");
  writeOut(path, JSON.stringify(keyFileFromIdentity(identity), null, 2));
  chmodSync(path, 0o600);
  process.stdout.write(`wrote ${path} (mode 0600, keep it private)\n`);
  process.stdout.write(`did            ${identity.did}\n`);
  for (const role of ["verification", "assertion", "agreement"] as const) {
    process.stdout.write(`key ${role.padEnd(12)} ${identity.did}#${identity.keys[role].keyId}\n`);
  }
  return 0;
}

async function cmdIssue(args: Args): Promise<number> {
  const keysPath = requireFlag(args, "keys");
  const draftPath = requireFlag(args, "draft");
  const outPath = requireFlag(args, "out");
  const days = flagString(args, "days");

  const identity = loadIdentity(keysPath);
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
    },
  ];
  const issuerCards: Record<string, string> = {};

  for (const [key, value] of Object.entries(draft.layers ?? {})) {
    const layer = key as LayerKey;
    const spec = value as DraftLayer;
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
      layers.push({
        layer,
        payload: spec.payload as LayerPayload,
        issuerDid: issuer.did,
        issuerRole: role,
        issuerKey: issuer.keys.verification,
      });
    } else {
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
    ...(days ? { validForSeconds: Math.round(Number(days) * 86400) } : {}),
  });

  writeOut(outPath, JSON.stringify(passport, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`subject  ${identity.did}\n`);
  process.stdout.write(`layers   ${Object.keys(passport.credentials).length} credential(s)\n`);
  process.stdout.write(`hash     ${passport.passport_meta.passport_hash}\n`);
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
  if (rotateRole) {
    if (rotateRole !== "verification" && rotateRole !== "assertion" && rotateRole !== "agreement") {
      throw new Error(`--rotate must be verification, assertion or agreement, got ${rotateRole}`);
    }
    const result = rotateKey({
      c1,
      role: rotateRole,
      assertionKey: identity.keys.assertion,
      reason: flagString(args, "reason") ?? "scheduled rotation",
    });
    c1 = result.c1;
    identity = { ...identity, keys: { ...identity.keys, [rotateRole]: result.newKey } };
    const keysOut = flagString(args, "out-keys") ?? keysPath;
    writeOut(keysOut, JSON.stringify(keyFileFromIdentity(identity), null, 2));
    chmodSync(keysOut, 0o600);
    process.stdout.write(`rotated ${rotateRole} key -> ${identity.did}#${result.newKey.keyId}\n`);
    process.stdout.write(`wrote ${keysOut}\n`);
  }

  const renewed = await renewPassport({ previous, c1, identity });
  writeOut(outPath, JSON.stringify(renewed, null, 2));
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`did      ${identity.did} (unchanged)\n`);
  process.stdout.write(`hash     ${renewed.passport_meta.passport_hash}\n`);
  process.stdout.write(`previous ${renewed.passport_meta.previous_version_hash}\n`);
  return 0;
}

async function cmdVerify(args: Args): Promise<number> {
  const path = args.positional[0];
  if (!path) throw new Error("verify needs a passport file");
  const revocationsPath = flagString(args, "revocations");
  const result = await verifyPassport(readPassport(path), {
    revocations: revocationsPath ? loadRevocationList(revocationsPath) : null,
    ...(flagBool(args, "require-fresh-live") ? { requireFreshLive: true } : {}),
  });

  if (flagBool(args, "json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatVerifyReport(result, { verbose: flagBool(args, "verbose") })}\n`);
  }
  if (result.status === "valid") return 0;
  if (result.status === "valid-unchecked") return 2;
  return 1;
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
    out[layer] = { iss: payload.iss, sub: payload.sub, jti: payload.jti, oap: payload.oap, layer: payload.layer };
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
  switch (command) {
    case "keygen":
      return await cmdKeygen(args);
    case "issue":
      return await cmdIssue(args);
    case "renew":
      return await cmdRenew(args);
    case "verify":
      return await cmdVerify(args);
    case "inspect":
      return await cmdInspect(args);
    case "revoke":
      return await cmdRevoke(args);
    case "demo":
      return await cmdDemo();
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
