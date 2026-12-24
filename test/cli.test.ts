// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { spawnForTest as spawn, spawnSyncForTest as spawnSync, waitForChildForTest } from "./fixtures/io.js";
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
} from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function seshat(args: string[], cwd?: string): Run {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...(cwd ? { cwd } : {}) });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/**
 * A status list published to disk, the way a registry publishes one, plus the issuer's card.
 * A passport must declare where its status lives, so every issued passport needs one.
 */
async function publishedList(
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
function attachCard(passportPath: string, issuerDid: string, card: string): void {
  const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
  passport.issuers = { ...(passport.issuers ?? {}), [issuerDid]: card };
  writeFileSync(passportPath, JSON.stringify(passport, null, 2));
}

function workspace(): string {
  return mkdtempSync(join(tmpdir(), "seshat-cli-"));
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

test("keygen writes a private identity file and prints the DID with three keys", () => {
  const dir = workspace();
  try {
    const run = seshat(["keygen", "--out", dir]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /did {12}did:seshat:[0-9a-f]{64}/);
    assert.match(run.stdout, /key verification did:seshat:[0-9a-f]{64}#verification-1/);
    assert.match(run.stdout, /key assertion {4}did:seshat:[0-9a-f]{64}#assertion-1/);
    assert.match(run.stdout, /key agreement {4}did:seshat:[0-9a-f]{64}#agreement-1/);

    const keyPath = join(dir, "agent.keys.json");
    assert.equal(statSync(keyPath).mode & 0o777, 0o600, "identity file must not be world-readable");
    const stored = JSON.parse(readFileSync(keyPath, "utf8")) as { did: string; entropy: string; keys: object };
    assert.match(stored.did, /^did:seshat:[0-9a-f]{64}$/);
    assert.equal(typeof stored.entropy, "string");
    assert.deepEqual(Object.keys(stored.keys).sort(), ["agreement", "assertion", "verification"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("issue then verify from the terminal, with all three exit codes", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir, { withGuild: true });
    const passportPath = join(dir, "passport.json");
    const list = await publishedList(dir);

    const issued = seshat([
      "issue",
      "--keys",
      join(dir, "agent.keys.json"),
      "--draft",
      draft,
      "--status",
      list.entry,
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
    attachCard(passportPath, list.issuerDid, list.card);

    // `--known-registry` is how a verifier says which registries it will read a status from: the
    // passport declares no home, so without it the presenter would be choosing who may revoke it.
    const verified = seshat([
      "verify",
      passportPath,
      "--revocations",
      listPath,
      "--status-lists",
      list.listDir,
      "--known-registry",
      list.issuerDid,
    ]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /VERDICT {2}VALID — weak identity/);
    // A card that travelled with the passport is the presenter's word: `did:seshat` commits to
    // entropy and not to a key, so the CLI cannot tie the guild's card to the guild's DID. The
    // layer is peer-attested offline; a caller passing `trustedCards` (or the registry path) is
    // what makes it role-attested. Spec 7 and 11 say why.
    assert.match(verified.stdout, /C2_technical_qualifications .*peer-attested \(guild\)/);
    assert.match(verified.stdout, /PASS  status-lists/);

    // A voucher's own registry is named by the operator, and a malformed one is refused rather than
    // ignored: an operator who mistyped the source must not be told the vouch was simply not counted.
    const badVoucher = seshat([
      "verify",
      passportPath,
      "--revocations",
      listPath,
      "--status-lists",
      list.listDir,
      "--known-registry",
      list.issuerDid,
      "--accept-voucher",
      "did:seshat:abc@not-a-url",
    ]);
    assert.equal(badVoucher.status, 1);
    assert.match(badVoucher.stderr, /--accept-voucher takes <voucherDid>=<registryDid>@<url>/);

    // The passport declares a list, and a verifier with no way to reach it must fail closed.
    const unreachable = seshat(["verify", passportPath]);
    assert.equal(unreachable.status, 1, "a declared list that cannot be reached is not a clean passport");
    assert.match(unreachable.stdout, /INVALID/);

    const unchecked = seshat(["verify", passportPath, "--allow-unchecked-revocation"]);
    assert.equal(unchecked.status, 2, "explicitly not checking exits 2");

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

    const rejected = seshat(["verify", tamperedPath, "--revocations", listPath]);
    assert.equal(rejected.status, 1, "a tampered passport exits 1");
    assert.match(rejected.stdout, /VERDICT {2}INVALID/);
    assert.match(rejected.stdout, /LAYER FAILURES/);
    assert.match(rejected.stdout, /C2_technical_qualifications[\s\S]*signature: signature does not verify/);

    const json = seshat(["verify", tamperedPath, "--revocations", listPath, "--json"]);
    assert.equal(json.status, 1);
    const parsed = JSON.parse(json.stdout) as { status: string; strength: string };
    assert.equal(parsed.status, "invalid");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the lost-assertion-key path: a recovery key rotates the assertion key, and can be revoked", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir, "--recovery"]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    const list = await publishedList(dir);
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", list.entry, "--out", passportPath]).status,
      0,
    );

    // The recovery path: the assertion key does not authorise this rotation, the recovery key does.
    const recoveredPath = join(dir, "passport.recovered.json");
    const recovered = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", passportPath,
      "--out", recoveredPath,
      "--rotate", "assertion",
      "--authorised-by", "recovery",
    ]);
    assert.equal(recovered.status, 0, recovered.stderr);
    const recoveredC1 = decodeLayerCredential(
      (JSON.parse(readFileSync(recoveredPath, "utf8")) as PassportEnvelope).credentials.C1_core_identity as string,
    ).layer as {
      did: string;
      key_archive: { key_id: string; revoked_at: string | null }[];
      cryptographic_keys: { recovery_key?: unknown };
      key_rotation_history: { signed_by: string; reason: string; proof?: { signature: string } }[];
    };
    const last = recoveredC1.key_rotation_history[recoveredC1.key_rotation_history.length - 1]!;
    assert.equal(last.signed_by, "recovery-1");
    assert.equal(last.reason, "recovery");
    assert.ok(last.proof?.signature, "the rotation carries a signature by the recovery key");

    // And the recovery key can be taken out of service on its own, without touching the others.
    const revokedPath = join(dir, "passport.retired.json");
    const revoked = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", recoveredPath,
      "--out", revokedPath,
      "--revoke", "recovery",
    ]);
    assert.equal(revoked.status, 0, revoked.stderr);
    assert.match(revoked.stdout, /revoked +did:seshat:[0-9a-f]{64}#recovery-1/);
    const retiredC1 = decodeLayerCredential(
      (JSON.parse(readFileSync(revokedPath, "utf8")) as PassportEnvelope).credentials.C1_core_identity as string,
    ).layer as {
      key_archive: { key_id: string; revoked_at: string | null }[];
      cryptographic_keys: { recovery_key?: unknown; assertion_key: unknown };
    };
    assert.equal(retiredC1.cryptographic_keys.recovery_key, undefined, "the published member goes with it");
    assert.ok(retiredC1.key_archive.find((row) => row.key_id === "recovery-1")?.revoked_at);
    assert.ok(retiredC1.cryptographic_keys.assertion_key, "the assertion key is untouched");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("capability does not answer allowed for a passport that did not verify", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    const list = await publishedList(dir);
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", list.entry, "--out", passportPath]).status,
      0,
    );

    // A capability list injected into C2 without re-signing it. The layer fails its signature, so the
    // passport does not verify - and the list is still readable, which is exactly why the exit code
    // has to follow the verdict rather than the answer.
    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const [header, payload, signature] = (passport.credentials.C2_technical_qualifications as string).split(".");
    const decoded = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as { layer: Record<string, unknown> };
    decoded.layer.capabilities = [{ capability: "payments.refund", limits: [{ kind: "amount", max: "5000.00", currency: "EUR" }] }];
    const tamperedPath = join(dir, "tampered-capability.json");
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

    const answer = seshat([
      "capability",
      "--passport", tamperedPath,
      "--capability", "payments.refund",
      "--amount", "10.00",
      "--currency", "EUR",
    ]);
    assert.equal(answer.status, 1, `a passport that did not verify must not exit 0: ${answer.stdout}`);
    assert.match(answer.stdout, /the passport did not verify, so these limits are a claim by nobody/);

    const json = seshat([
      "capability",
      "--passport", tamperedPath,
      "--capability", "payments.refund",
      "--amount", "10.00",
      "--currency", "EUR",
      "--json",
    ]);
    assert.equal(json.status, 1);
    assert.equal((JSON.parse(json.stdout) as { answered: boolean }).answered, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the command line can accept a FROST group key, and says so when it has none", async () => {
  const dir = workspace();
  try {
    // The wire vector is the honest input here: a real FROST envelope, its group key, and the
    // threshold that key was dealt. The library verifies it; the command line has to be able to
    // name the key, or the CLI can never accept what the library can.
    const vector = JSON.parse(readFileSync(join(process.cwd(), "conformance/vectors/quorum-frost.json"), "utf8")) as {
      passport: unknown;
      quorum_groups: Record<string, { k: number; n: number }>;
    };
    const passportPath = join(dir, "frost.json");
    writeFileSync(passportPath, JSON.stringify(vector.passport));
    const [key, threshold] = Object.entries(vector.quorum_groups)[0] as [string, { k: number; n: number }];

    const accepted = seshat(["verify", passportPath, "--quorum-group", `${key}=${threshold.k}-of-${threshold.n}`]);
    assert.match(accepted.stdout, /QUORUM\s+frost/, accepted.stdout);
    assert.match(accepted.stdout, /PASS\s+threshold-quorum/, accepted.stdout);

    const unconfigured = seshat(["verify", passportPath]);
    assert.match(unconfigured.stdout, /not a group key this verifier accepts/, unconfigured.stdout);

    // A malformed configuration is refused by name rather than silently ignored.
    const bad = seshat(["verify", passportPath, "--quorum-group", `${key}=3-of-2`]);
    assert.notEqual(bad.status, 0);
    assert.match(`${bad.stdout}${bad.stderr}`, /is not a threshold/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("renew rotates a key and keeps the DID", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    const list = await publishedList(dir);
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", list.entry, "--out", passportPath]).status,
      0,
    );

    const before = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const beforeC1 = decodeLayerCredential(before.credentials.C1_core_identity as string).layer as { did: string };

    const renewedPath = join(dir, "passport.renewed.json");
    const renewed = seshat([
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
    assert.match(renewed.stdout, /did {6}did:seshat:[0-9a-f]{64} \(unchanged\)/);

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
    const verified = seshat(["verify", renewedPath, "--revocations", listPath]);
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
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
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
    const run = seshat([
      "issue",
      "--keys", join(dir, "agent.keys.json"),
      "--draft", draftPath,
      "--status", "urn:seshat:test:statuslist#1",
      "--out", out,
    ]);
    assert.equal(run.status, 1);
    assert.match(run.stderr, /C2_technical_qualifications\.credentials\[0\]\.proficiency_score/);
    assert.throws(() => statSync(out));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the work loop runs through the CLI: agree, attest, attach, verify", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const now = new Date("2026-12-14T10:00:00.000Z");

  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(client)));
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));

  const passport = async (identity: typeof client): Promise<PassportEnvelope> =>
    await assemblePassport({
      subjectDid: identity.did,
      now,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, now),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
        },
        {
          layer: "C2_technical_qualifications",
          payload: sampleC2(SAMPLE_SCRIBE, now, identity.did),
          issuerDid: identity.did,
          issuerRole: "guild",
          issuerKey: identity.keys.verification,
        },
        {
          layer: "C4_economic_reputation",
          payload: sampleC4(),
          issuerDid: identity.did,
          issuerRole: "registry",
          issuerKey: identity.keys.verification,
        },
      ],
    });

  writeFileSync(join(dir, "worker.passport.json"), JSON.stringify(await passport(worker), null, 2));
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(await passport(client), null, 2));
  writeFileSync(
    join(dir, "terms.json"),
    JSON.stringify({
      client_did: client.did,
      worker_did: worker.did,
      task: { task_id: "task-cli-1", title: "Check a lease", description: "Find the liability clauses." },
      acceptance_criteria: ["Every clause is quoted"],
      price: { amount: "900.00", currency: "EUR" },
      deadline: new Date(now.getTime() + 7 * 86400 * 1000).toISOString(),
      created_at: now.toISOString(),
    }),
  );

  const agreement = join(dir, "agreement.json");
  const attestation = join(dir, "attestation.jws");
  const updated = join(dir, "worker.updated.json");

  const workerSigns = seshat(["work", "agree", "--terms", join(dir, "terms.json"), "--keys", join(dir, "worker.keys.json"), "--out", agreement], dir);
  assert.equal(workerSigns.status, 0, workerSigns.stderr);
  assert.match(workerSigns.stdout, /parties 1\/2 signed/);

  const clientSigns = seshat(["work", "agree", "--keys", join(dir, "client.keys.json"), "--out", agreement], dir);
  assert.equal(clientSigns.status, 0, clientSigns.stderr);
  assert.match(clientSigns.stdout, /parties 2\/2 signed/);

  const attest = seshat(
    ["work", "attest", "--agreement", agreement, "--keys", join(dir, "client.keys.json"), "--out", attestation],
    dir,
  );
  assert.equal(attest.status, 0, attest.stderr);
  assert.match(attest.stdout, /task-cli-1/);

  const attach = seshat(
    [
      "work", "attach",
      "--passport", join(dir, "worker.passport.json"),
      "--attestation", attestation,
      "--client", join(dir, "client.passport.json"),
      "--out", updated,
    ],
    dir,
  );
  assert.equal(attach.status, 0, attach.stderr);
  assert.match(attach.stdout, /1 completion attestation/);

  const verifyWork = seshat(
    ["work", "verify", "--attestation", attestation, "--worker", updated, "--client", join(dir, "client.passport.json")],
    dir,
  );
  assert.equal(verifyWork.status, 0, verifyWork.stderr);
  assert.match(verifyWork.stdout, /VALID completion attestation/);
  assert.match(verifyWork.stdout, /peer-attested/);

  const verifyPassport = seshat(["verify", updated], dir);
  assert.equal(verifyPassport.status, 2, verifyPassport.stdout);
  assert.match(verifyPassport.stdout, /WORK RECORD  1\/1/);
  assert.match(verifyPassport.stdout, /verified client completion/);

  // The worker's own key cannot produce a valid attestation, and the CLI says so.
  const selfAttest = seshat(
    ["work", "attest", "--agreement", agreement, "--keys", join(dir, "worker.keys.json"), "--out", join(dir, "bad.jws")],
    dir,
  );
  assert.equal(selfAttest.status, 1);
  assert.match(selfAttest.stderr, /cannot attest completion/);

  rmSync(dir, { recursive: true, force: true });
});

test("renew --status puts a status entry into C1, which is what makes a DID revocable", () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", "urn:seshat:first:list#1", "--out", passportPath]).status,
      0,
    );

    const renewed = seshat([
      "renew",
      "--keys", join(dir, "agent.keys.json"),
      "--passport", passportPath,
      "--status", "https://registry.example/statuslist#7",
      "--out", passportPath,
    ]);
    assert.equal(renewed.status, 0, renewed.stderr);
    assert.match(renewed.stdout, /status {3}https:\/\/registry\.example\/statuslist#7/);

    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string) as {
      credentialStatus?: { statusListCredential: string; statusListIndex: string; statusPurpose: string };
    };
    assert.equal(c1.credentialStatus?.statusListCredential, "https://registry.example/statuslist");
    assert.equal(c1.credentialStatus?.statusListIndex, "7");
    assert.equal(c1.credentialStatus?.statusPurpose, "revocation");

    // A passport that declares a list the verifier cannot reach is not a clean passport.
    const unreachable = seshat(["verify", passportPath]);
    assert.equal(unreachable.status, 1, "an unreachable declared list fails closed");
    assert.match(unreachable.stdout, /INVALID/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify --max-status-list-age refuses a value it cannot read, instead of ignoring it", () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");
    assert.equal(
      seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--status", "urn:seshat:test:list#1", "--out", passportPath]).status,
      0,
    );

    const bad = seshat(["verify", passportPath, "--max-status-list-age", "soon"]);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /must be a number of seconds or a duration such as 30m or 2h/);

    // A duration a person would actually type is accepted.
    const good = seshat(["verify", passportPath, "--max-status-list-age", "10m", "--allow-unchecked-revocation"]);
    assert.equal(good.status, 2, good.stdout + good.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("issue refuses a self-issued C2 whose payload names somebody else (R-023)", () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const parsed = JSON.parse(readFileSync(draft, "utf8")) as {
      layers: { C2_technical_qualifications: { payload: { credentials: { issuer_did: string }[] } } };
    };
    // The draft names a guild inside C2 and gives the layer no issuer keys, so the agent would sign
    // it: the credential would claim a party that did not sign anything.
    parsed.layers.C2_technical_qualifications.payload.credentials[0]!.issuer_did = SAMPLE_SCRIBE.guildDid;
    const wrong = join(dir, "wrong.draft.json");
    writeFileSync(wrong, JSON.stringify(parsed, null, 2));

    const refused = seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", wrong, "--out", join(dir, "p.json"), "--no-status"]);
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /C2\.credentials\[0\]\.issuer_did names/);
    assert.match(refused.stderr, /has to name the party that signs C2/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("issue refuses to guess about revocation, and --no-status says so out loud", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const passportPath = join(dir, "passport.json");

    // No --status and no --no-status: a passport with no status entry cannot be revoked, so
    // the tool will not produce one by accident.
    const missing = seshat(["issue", "--keys", join(dir, "agent.keys.json"), "--draft", draft, "--out", passportPath]);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /issue needs --status/);
    assert.match(missing.stderr, /--no-status/);

    // Asked for explicitly, it says what it produced.
    const explicit = seshat([
      "issue",
      "--keys",
      join(dir, "agent.keys.json"),
      "--draft",
      draft,
      "--out",
      passportPath,
      "--no-status",
    ]);
    assert.equal(explicit.status, 0, explicit.stderr);
    assert.match(explicit.stdout, /status {3}none: this passport declares no status entry/);
    assert.match(explicit.stdout, /home {5}none/);

    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    assert.equal(passport.passport_meta.issuing_registry, null);
    assert.equal(decodeLayerCredential(passport.credentials.C1_core_identity as string).credentialStatus, undefined);

    // Offline it is valid, and the exit code says revocation was not checked.
    const verified = seshat(["verify", passportPath]);
    assert.equal(verified.status, 2, verified.stdout);
    assert.match(verified.stdout, /status-lists\s+no layer credential declares a status list/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("issue names the home registry the status file came from", async () => {
  const dir = workspace();
  try {
    assert.equal(seshat(["keygen", "--out", dir]).status, 0);
    const { draft } = writeDraft(dir);
    const list = await publishedList(dir);
    // The shape `seshat registry status-entry --out` writes: the entry plus the registry DID.
    const home = generateAgentIdentity().did;
    const statusPath = join(dir, "status.json");
    writeFileSync(
      statusPath,
      JSON.stringify({ registry_did: home, status_entry: { statusListCredential: "urn:seshat:test:statuslist", statusListIndex: "1" } }, null, 2),
    );
    const passportPath = join(dir, "passport.json");
    const run = seshat([
      "issue",
      "--keys",
      join(dir, "agent.keys.json"),
      "--draft",
      draft,
      "--status",
      statusPath,
      "--out",
      passportPath,
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, new RegExp(`home {5}${home}`));

    const passport = JSON.parse(readFileSync(passportPath, "utf8")) as PassportEnvelope;
    assert.equal(passport.passport_meta.issuing_registry, home);
    assert.equal(decodeLayerCredential(passport.credentials.C1_core_identity as string).seshat.home_registry, home);
    assert.ok(list.card);

    // The claim is inside what C1 signs, so editing the metadata breaks verification.
    const tampered = { ...passport, passport_meta: { ...passport.passport_meta, issuing_registry: generateAgentIdentity().did } };
    writeFileSync(passportPath, JSON.stringify(tampered, null, 2));
    const verified = seshat(["verify", passportPath, "--status-lists", list.listDir]);
    assert.equal(verified.status, 1, verified.stdout);
    assert.match(verified.stdout, /registry-binding/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a thin verification prints what it rested on, in counts an operator can read", async () => {
  // Twelfth pass: the JSON having the truth is not enough if the person reading the report does not.
  // One self-issued layer, no anchors, no attesters, no freshness policy, revocation not checked:
  // every number the verdict rested on is printed, and none of them is dressed up as a judgement.
  const dir = workspace();
  try {
    const who = generateAgentIdentity();
    const passport = await assemblePassport({
      subjectDid: who.did,
      now: new Date(),
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(who, SAMPLE_SCRIBE, new Date()),
          issuerDid: who.did,
          issuerRole: "agent",
          issuerKey: who.keys.verification,
        },
      ],
    });
    const passportPath = join(dir, "thin.json");
    writeFileSync(passportPath, JSON.stringify(passport, null, 2));

    const run = seshat(["verify", passportPath, "--allow-unchecked-revocation"]);
    assert.equal(run.status, 2, run.stdout + run.stderr);
    assert.match(run.stdout, /VERDICT {2}VALID \(revocation unchecked\) — weak identity/);
    assert.match(run.stdout, /^ANCHOR {6}none$/m);
    assert.match(run.stdout, /^ATTESTERS {3}none \(source none\)$/m);
    assert.match(run.stdout, /^POLICY {6}chain depth none, freshness none, oldest list none, rollback memory none$/m);
    assert.match(run.stdout, /^STATUS {6}local revocation list no, status lists no, lists skipped yes$/m);
    // The card source is a claim, and says so.
    assert.match(run.stdout, /^CARDS {7}caller-asserted: none$/m);
    // And nothing in it reads as strong.
    assert.equal(/WHY STRONG|strong identity/.test(run.stdout), false, run.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});


/** A port the OS just told us is free, so the registry child can bind it. */
async function freePort(): Promise<number> {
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

test("registry status-entry reports success without a line that reads as a refusal", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-status-entry-"));
  // The registry runs as a child process, not in this one: `seshat` below is spawned synchronously,
  // which would block an in-process registry from ever answering it.
  const port = await freePort();
  const registry = spawn(process.execPath, [CLI, "registry", "serve", "--dir", join(dir, "registry"), "--port", String(port)], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let registryOut = "";
  registry.stdout?.setEncoding("utf8").on("data", (chunk: string) => (registryOut += chunk));
  try {
    const url = `http://127.0.0.1:${port}`;
    const deadline = Date.now() + 15_000;
    while (!/registry listening on /.test(registryOut)) {
      if (Date.now() > deadline) assert.fail(`the registry child did not start:\n${registryOut}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    assert.equal(seshat(["keygen", "--out", join(dir, "agent")]).status, 0);
    const out = join(dir, "status.json");
    const run = seshat(["registry", "status-entry", "--url", url, "--keys", join(dir, "agent", "agent.keys.json"), "--out", out]);
    assert.equal(run.status, 0, run.stdout + run.stderr);
    assert.match(run.stdout, /^wrote /m);
    // The command succeeded, so nothing it prints may read as a refusal, and it must not name the
    // file it just wrote as the problem. A reader piping this into a log has no other clue.
    assert.equal(/^issue with/m.test(run.stdout), false, run.stdout);
    assert.equal(/must declare where its status lives/.test(run.stdout + run.stderr), false, run.stdout + run.stderr);

    const written = JSON.parse(readFileSync(out, "utf8")) as { registry_did?: string | null; status_entry?: unknown };
    assert.ok(written.status_entry, "the entry is written");
    assert.match(String(written.registry_did), /^did:seshat:[0-9a-f]{64}$/);
  } finally {
    registry.kill("SIGTERM");
    await waitForChildForTest(registry, "close");
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify reaches a status list over TLS with the CA it was given", async () => {
  // A registry behind a private CA is the normal case between two parties that already know each
  // other. `--ca` reached the registry client but not the status-list fetcher, so a verification
  // against a list the passport named over https failed with "fetch failed" while every other call
  // to the same registry succeeded.
  const dir = mkdtempSync(join(tmpdir(), "seshat-verify-tls-"));
  const cert = join(process.cwd(), "test", "fixtures", "tls", "localhost-cert.pem");
  const key = join(process.cwd(), "test", "fixtures", "tls", "localhost-key.pem");
  const port = await freePort();
  const registry = spawn(
    process.execPath,
    [CLI, "registry", "serve", "--dir", join(dir, "registry"), "--port", String(port), "--tls-cert", cert, "--tls-key", key],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let registryOut = "";
  registry.stdout?.setEncoding("utf8").on("data", (chunk: string) => (registryOut += chunk));
  try {
    const deadline = Date.now() + 15_000;
    while (!/registry listening on /.test(registryOut)) {
      if (Date.now() > deadline) assert.fail(`the registry child did not start:\n${registryOut}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const url = `https://127.0.0.1:${port}`;
    assert.equal(seshat(["keygen", "--out", join(dir, "agent")]).status, 0);
    const statusPath = join(dir, "status.json");
    const reserved = seshat([
      "registry", "status-entry", "--url", url, "--ca", cert,
      "--keys", join(dir, "agent", "agent.keys.json"), "--out", statusPath,
    ]);
    assert.equal(reserved.status, 0, reserved.stdout + reserved.stderr);

    const passportPath = join(dir, "passport.json");
    const issued = seshat([
      "issue", "--keys", join(dir, "agent", "agent.keys.json"),
      "--draft", "quickstart/passport.draft.json",
      "--status", statusPath, "--out", passportPath,
    ]);
    assert.equal(issued.status, 0, issued.stdout + issued.stderr);

    const verified = seshat(["verify", passportPath, "--status-list-url", url, "--ca", cert]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /status-lists\s+1 credential\(s\) checked against 1 status list\(s\)/);
  } finally {
    registry.kill("SIGTERM");
    await waitForChildForTest(registry, "close");
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a payment is settled against an x402 rail the verifier was configured with", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const now = new Date("2026-12-23T09:00:00.000Z");
  const tx = `0x${"cd".repeat(32)}`;
  const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const payer = `0x${"11".repeat(20)}`;
  const payee = `0x${"22".repeat(20)}`;

  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(client)));
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));
  const passport = async (identity: typeof client): Promise<PassportEnvelope> =>
    await assemblePassport({
      subjectDid: identity.did,
      now,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, now),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
        },
      ],
    });
  writeFileSync(join(dir, "worker.passport.json"), JSON.stringify(await passport(worker), null, 2));
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(await passport(client), null, 2));

  let agreement = createWorkAgreement({
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-cli-rail", title: "Settle an invoice", description: "One page, paid in USDC." },
    acceptance_criteria: ["It is settled"],
    price: { amount: "12.50", currency: "USDC" },
    deadline: new Date(now.getTime() + 7 * 86400 * 1000).toISOString(),
    created_at: now.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  writeFileSync(join(dir, "agreement.json"), JSON.stringify(agreement, null, 2));

  const receipt = join(dir, "receipt.json");
  const pay = seshat(
    [
      "work", "pay",
      "--agreement", join(dir, "agreement.json"),
      "--keys", join(dir, "client.keys.json"),
      "--rail", "x402:eip155:8453:usdc",
      "--external-ref", tx,
      "--paid-at", now.toISOString(),
      "--out", receipt,
    ],
    dir,
  );
  assert.equal(pay.status, 0, pay.stderr);
  assert.match(pay.stdout, /12\.50 USDC on x402:eip155:8453:usdc/);

  // A JSON-RPC endpoint that reports one transaction, three blocks deep, moving 12.50 USDC from the
  // address the configuration binds to the client, to the one it binds to the worker.
  const topic = (address: string): string => `0x${address.slice(2).padStart(64, "0")}`;
  const chain = createHttpServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => { body += String(chunk); });
    request.on("end", () => {
      const call = JSON.parse(body) as { id: number; method: string };
      const result =
        call.method === "eth_chainId" ? "0x2105"
        : call.method === "eth_blockNumber" ? "0x3ea"
        : call.method === "eth_getTransactionReceipt" ? {
            blockNumber: "0x3e8",
            status: "0x1",
            logs: [{
              address: usdc,
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                topic(payer),
                topic(payee),
              ],
              data: `0x${(12_500_000n).toString(16).padStart(64, "0")}`,
            }],
          }
        : null;
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, result }));
    });
  });
  await new Promise<void>((resolve) => chain.listen(0, "127.0.0.1", resolve));
  const port = (chain.address() as { port: number }).port;

  // The CLI is a child process, and it has to be: a synchronous spawn would block this process's event
  // loop, and the endpoint above lives in it. The verifier would then time out against a chain that is
  // answering as fast as it can.
  const run = async (args: string[]): Promise<Run> => {
    const child = spawn(process.execPath, [CLI, ...args], { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk) => { stdout += String(chunk); });
    child.stderr?.on("data", (chunk) => { stderr += String(chunk); });
    const status = await waitForChildForTest(child, "close");
    return { status, stdout, stderr };
  };

  const rails = join(dir, "rails.json");
  writeFileSync(
    rails,
    JSON.stringify({
      "x402:eip155:8453:usdc": {
        rpc: `http://127.0.0.1:${port}/`,
        asset: usdc,
        currency: "USDC",
        addresses: { [client.did]: payer, [worker.did]: payee },
        minFinality: 3,
      },
    }),
  );

  try {
    const verify = await run(
      [
        "work", "payment",
        "--receipt", receipt,
        "--worker", join(dir, "worker.passport.json"),
        "--client", join(dir, "client.passport.json"),
        "--rails", rails,
      ],
    );
    assert.equal(verify.status, 0, verify.stdout + verify.stderr);
    assert.match(verify.stdout, /VALID payment receipt/);
    assert.match(verify.stdout, /read from the chain this verifier configured/);
    assert.match(verify.stdout, /12\.500000 from 0x1111/);
    assert.match(verify.stdout, /3 block\(s\) deep/);
    assert.match(verify.stdout, /PASS  rail-settlement/);
    assert.match(verify.stdout, /PASS  rail-finality/);
    assert.match(verify.stdout, /role-attested/);

    // Without the rail configuration nothing is read, and the line says so rather than implying a check.
    const offline = await run(
      [
        "work", "payment",
        "--receipt", receipt,
        "--worker", join(dir, "worker.passport.json"),
        "--client", join(dir, "client.passport.json"),
      ],
    );
    assert.equal(offline.status, 0, offline.stdout + offline.stderr);
    assert.match(offline.stdout, /no rail was configured/);
    assert.doesNotMatch(offline.stdout, /rail-settlement/);

    // A malformed configuration is an error, not a silent skip: a verifier that meant to check a rail
    // must not be told "not checked" because it misspelled a member.
    writeFileSync(join(dir, "bad-rails.json"), JSON.stringify({ "x402:eip155:8453:usdc": { rpc: "not a url", asset: usdc, currency: "USDC", addresses: {} } }));
    const broken = await run(
      [
        "work", "payment",
        "--receipt", receipt,
        "--worker", join(dir, "worker.passport.json"),
        "--client", join(dir, "client.passport.json"),
        "--rails", join(dir, "bad-rails.json"),
      ],
    );
    assert.equal(broken.status, 1);
    assert.match(broken.stderr, /rail configuration is malformed/);
    assert.match(broken.stderr, /rpc must be an http\(s\) JSON-RPC endpoint/);
  } finally {
    await new Promise<void>((resolve) => chain.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a payment is recorded and read back through the CLI", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const now = new Date("2026-12-19T10:00:00.000Z");

  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(client)));
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));

  const passport = async (identity: typeof client): Promise<PassportEnvelope> =>
    await assemblePassport({
      subjectDid: identity.did,
      now,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, now),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
        },
      ],
    });
  writeFileSync(join(dir, "worker.passport.json"), JSON.stringify(await passport(worker), null, 2));
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(await passport(client), null, 2));

  let agreement = createWorkAgreement({
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-cli-pay", title: "Check a lease", description: "Find the liability clauses." },
    acceptance_criteria: ["Every clause is quoted"],
    price: { amount: "900.00", currency: "EUR", tax: { treatment: "inclusive", rate: "14" } },
    deadline: new Date(now.getTime() + 7 * 86400 * 1000).toISOString(),
    created_at: now.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  writeFileSync(join(dir, "agreement.json"), JSON.stringify(agreement, null, 2));

  const receipt = join(dir, "receipt.json");
  const pay = seshat(
    [
      "work", "pay",
      "--agreement", join(dir, "agreement.json"),
      "--keys", join(dir, "client.keys.json"),
      "--rail", "card",
      "--external-ref", "pi_cli_1",
      "--paid-at", now.toISOString(),
      "--out", receipt,
    ],
    dir,
  );
  assert.equal(pay.status, 0, pay.stderr);
  assert.match(pay.stdout, /900\.00 EUR on card/);

  const verify = seshat(
    [
      "work", "payment",
      "--receipt", receipt,
      "--worker", join(dir, "worker.passport.json"),
      "--client", join(dir, "client.passport.json"),
    ],
    dir,
  );
  assert.equal(verify.status, 0, verify.stderr);
  assert.match(verify.stdout, /VALID payment receipt/);
  assert.match(verify.stdout, /peer-attested/);
  assert.match(verify.stdout, /net 789\.47, tax 110\.53/);

  const reverse = seshat(
    [
      "work", "reverse",
      "--receipt", receipt,
      "--keys", join(dir, "client.keys.json"),
      "--external-ref", "re_cli_1",
      "--out", join(dir, "reversal.json"),
    ],
    dir,
  );
  assert.equal(reverse.status, 0, reverse.stderr);

  const reversed = seshat(
    [
      "work", "payment",
      "--receipt", join(dir, "reversal.json"),
      "--worker", join(dir, "worker.passport.json"),
      "--client", join(dir, "client.passport.json"),
    ],
    dir,
  );
  assert.equal(reversed.status, 0, reversed.stderr);
  assert.match(reversed.stdout, /state     reversed/);

  rmSync(dir, { recursive: true, force: true });
});
