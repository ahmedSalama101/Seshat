// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  decodeLayerCredential,
  emptyRevocationList,
  generateAgentIdentity,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC2,
  type PassportEnvelope,
} from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function oap(args: string[], cwd?: string): Run {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...(cwd ? { cwd } : {}) });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function workspace(): string {
  return mkdtempSync(join(tmpdir(), "oap-cli-"));
}

function writeDraft(dir: string, options: { withGuild?: boolean } = {}): { draft: string; guildKeys?: string } {
  const layers: Record<string, unknown> = {};
  if (options.withGuild) {
    const guild = generateAgentIdentity();
    const guildKeys = join(dir, "guild.keys.json");
    writeFileSync(guildKeys, JSON.stringify(keyFileFromIdentity(guild), null, 2));
    layers.C2_technical_qualifications = {
      issuer_role: "guild",
      issuer_keys: guildKeys,
      issuer_name: "Guild of Legal Agents",
      payload: sampleC2(SAMPLE_SCRIBE),
    };
  } else {
    layers.C2_technical_qualifications = { payload: sampleC2(SAMPLE_SCRIBE) };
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

test("keygen writes a private identity file and prints the DID with three keys", () => {
  const dir = workspace();
  try {
    const run = oap(["keygen", "--out", dir]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /did {12}did:pangea:[0-9a-f]{64}/);
    assert.match(run.stdout, /key verification did:pangea:[0-9a-f]{64}#verification-1/);
    assert.match(run.stdout, /key assertion {4}did:pangea:[0-9a-f]{64}#assertion-1/);
    assert.match(run.stdout, /key agreement {4}did:pangea:[0-9a-f]{64}#agreement-1/);

    const keyPath = join(dir, "agent.keys.json");
    assert.equal(statSync(keyPath).mode & 0o777, 0o600, "identity file must not be world-readable");
    const stored = JSON.parse(readFileSync(keyPath, "utf8")) as { did: string; entropy: string; keys: object };
    assert.match(stored.did, /^did:pangea:[0-9a-f]{64}$/);
    assert.equal(typeof stored.entropy, "string");
    assert.deepEqual(Object.keys(stored.keys).sort(), ["agreement", "assertion", "verification"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("issue then verify from the terminal, with all three exit codes", () => {
  const dir = workspace();
  try {
    assert.equal(oap(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir, { withGuild: true });
    const passportPath = join(dir, "passport.json");

    const issued = oap([
      "issue",
      "--keys",
      join(dir, "agent.keys.json"),
      "--draft",
      draft,
      "--out",
      passportPath,
    ]);
    assert.equal(issued.status, 0, issued.stderr);
    assert.match(issued.stdout, /layers {3}2 credential\(s\)/);

    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const c2 = decodeLayerCredential(passport.credentials.C2_technical_qualifications as string);
    const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string);
    assert.notEqual(c2.iss, c1.iss, "the guild, not the agent, signed C2");
    assert.equal(c2.sub, c1.sub);

    const listPath = join(dir, "revocations.json");
    writeFileSync(listPath, JSON.stringify(emptyRevocationList(), null, 2));

    const verified = oap(["verify", passportPath, "--revocations", listPath]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /VERDICT {2}VALID — weak identity/);
    assert.match(verified.stdout, /C2_technical_qualifications .*role-attested \(guild\)/);

    const unchecked = oap(["verify", passportPath]);
    assert.equal(unchecked.status, 2, "valid with no revocation list exits 2");

    // Tamper with a claim inside C2 and leave the signature alone.
    const [header, payload, signature] = (passport.credentials.C2_technical_qualifications as string).split(".");
    const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as {
      layer: { credentials: { proficiency_score: number }[] };
    };
    decoded.layer.credentials[0]!.proficiency_score = 0.99;
    const tamperedPath = join(dir, "tampered.json");
    writeFileSync(
      tamperedPath,
      JSON.stringify({
        ...passport,
        credentials: {
          ...passport.credentials,
          C2_technical_qualifications: `${header}.${Buffer.from(JSON.stringify(decoded), "utf8").toString("base64url")}.${signature}`,
        },
      }),
    );

    const rejected = oap(["verify", tamperedPath, "--revocations", listPath]);
    assert.equal(rejected.status, 1, "a tampered passport exits 1");
    assert.match(rejected.stdout, /VERDICT {2}INVALID/);
    assert.match(rejected.stdout, /LAYER FAILURES/);
    assert.match(rejected.stdout, /C2_technical_qualifications[\s\S]*signature: signature does not verify/);

    const json = oap(["verify", tamperedPath, "--revocations", listPath, "--json"]);
    assert.equal(json.status, 1);
    const parsed = JSON.parse(json.stdout) as { status: string; strength: string };
    assert.equal(parsed.status, "invalid");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("renew rotates a key and keeps the DID", () => {
  const dir = workspace();
  try {
    assert.equal(oap(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    assert.equal(oap(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--out", passportPath]).status, 0);

    const before = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const beforeC1 = decodeLayerCredential(before.credentials.C1_core_identity as string).layer as { did: string };

    const renewedPath = join(dir, "passport.renewed.json");
    const renewed = oap([
      "renew",
      "--keys",
      join(dir, "agent.keys.json"),
      "--passport",
      passportPath,
      "--out",
      renewedPath,
      "--rotate",
      "assertion",
    ]);
    assert.equal(renewed.status, 0, renewed.stderr);
    assert.match(renewed.stdout, /rotated assertion key -> .*#assertion-2/);
    assert.match(renewed.stdout, /did {6}did:pangea:[0-9a-f]{64} \(unchanged\)/);

    const after = JSON.parse(readFileSync(renewedPath, "utf8")) as PassportEnvelope;
    const afterC1 = decodeLayerCredential(after.credentials.C1_core_identity as string).layer as {
      did: string;
      key_archive: { key_id: string }[];
    };
    assert.equal(afterC1.did, beforeC1.did);
    assert.ok(afterC1.key_archive.some((k) => k.key_id === "assertion-2"));
    assert.equal(after.passport_meta.previous_version_hash, before.passport_meta.passport_hash);

    const listPath = join(dir, "revocations.json");
    writeFileSync(listPath, JSON.stringify(emptyRevocationList(), null, 2));
    const verified = oap(["verify", renewedPath, "--revocations", listPath]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    // The rotation retired assertion-1, so the update is authenticated by assertion-2.
    assert.match(verified.stdout, /PASS {2}update-proof .*assertion-2/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an invalid draft names the field and writes no passport", () => {
  const dir = workspace();
  try {
    assert.equal(oap(["keygen", "--out", dir]).status, 0);
    const bad = sampleC2(SAMPLE_SCRIBE);
    bad.credentials[0]!.proficiency_score = 4;
    const draftPath = join(dir, "draft.json");
    writeFileSync(
      draftPath,
      JSON.stringify({
        agent_name: "Scribe",
        agent_version: "1.0.0",
        creator_did: SAMPLE_SCRIBE.creatorDid,
        layers: { C2_technical_qualifications: { payload: bad } },
      }),
    );

    const out = join(dir, "passport.json");
    const run = oap(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draftPath, "--out", out]);
    assert.equal(run.status, 1);
    assert.match(run.stderr, /C2_technical_qualifications\.credentials\[0\]\.proficiency_score/);
    assert.throws(() => statSync(out));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
