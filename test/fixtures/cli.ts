// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What every CLI test needs: the built command, a way to run it, and a workspace with a passport in it.
 *
 * These lived at the top of one file until that file grew past the suite's 45 s per-test timeout under
 * load: node applies the runner's timeout to the file as a unit, so one slow file fails the whole run
 * even when every test in it passes. The tests are now four files by command group, and this is the
 * part they share rather than copy.
 */

import { spawnForTest as spawn, spawnSyncForTest as spawnSync, waitForChildForTest } from "./io.js";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assemblePassport,
  createWorkAgreement,
  decodeLayerCredential,
  issueLayerCredential,
  issueStatusListCredential,
  emptyRevocationList,
  generateAgentIdentity,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  statusListFileName,
  signWorkAgreement,
  type PassportEnvelope,
} from "../../src/index.js";

export const CLI = fileURLToPath(new URL("../../src/cli.js", import.meta.url));

export interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

export function seshat(args: string[], cwd?: string): Run {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...(cwd ? { cwd } : {}) });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/**
 * A status list published to disk, the way a registry publishes one, plus the issuer's card.
 * A passport must declare where its status lives, so every issued passport needs one.
 */

export async function publishedList(
  dir: string,
): Promise<{ entry: string; listDir: string; card: string; issuerDid: string }> {
  const issuer = generateAgentIdentity();
  const listId = "urn:seshat:test:statuslist";
  const credential = await issueStatusListCredential({
      serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
  });
  const listDir = join(dir, "statuslists");
  mkdirSync(listDir, { recursive: true });
  writeFileSync(join(listDir, statusListFileName(listId)), credential);
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(issuer, SAMPLE_SCRIBE),
    subjectDid: issuer.did,
    issuerDid: issuer.did,
    issuerRole: "agent",
    issuerKey: issuer.keys.verification,
  });
  return { entry: `${listId}#1`, listDir, card, issuerDid: issuer.did };
}

/** Put the list issuer's card into a passport, so its status list can be checked offline. */

export function attachCard(passportPath: string, issuerDid: string, card: string): void {
  const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
  passport.issuers = { ...(passport.issuers ?? {}), [issuerDid]: card };
  writeFileSync(passportPath, JSON.stringify(passport, null, 2));
}

export function workspace(): string {
  return mkdtempSync(join(tmpdir(), "seshat-cli-"));
}

export function writeDraft(dir: string, options: { withGuild?: boolean } = {}): { draft: string; guildKeys?: string } {
  const layers: Record<string, unknown> = {};
  if (options.withGuild) {
    const guild = generateAgentIdentity();
    const guildKeys = join(dir, "guild.keys.json");
    writeFileSync(guildKeys, JSON.stringify(keyFileFromIdentity(guild), null, 2));
    layers.C2_technical_qualifications = {
      issuer_role: "guild",
      issuer_keys: guildKeys,
      issuer_name: "Guild of Legal Agents",
      payload: sampleC2(SAMPLE_SCRIBE, undefined, guild.did),
    };
  } else {
    // A self-issued C2 is signed by the agent, so the credential inside it has to name the agent
    // (R-023). keygen has already written the key file by the time a draft is made.
    const agentDid = (JSON.parse(readFileSync(join(dir, "agent.keys.json"), "utf8")) as { did: string }).did;
    layers.C2_technical_qualifications = { payload: sampleC2(SAMPLE_SCRIBE, undefined, agentDid) };
  }
  const draft = join(dir, "passport.draft.json");
  writeFileSync(
    draft,
    JSON.stringify(
      {
        agent_name: SAMPLE_SCRIBE.name,
        agent_version: SAMPLE_SCRIBE.version,
        creator_did: SAMPLE_SCRIBE.creatorDid,
        layers,
      },
      null,
      2,
    ),
  );
  return { draft };
}

/** A port the OS just told us is free, so the registry child can bind it. */

export async function freePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const probe = createServer();
    probe.on("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      probe.close(() => resolve(port));
    });
  });
}
