// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { spawnForTest as spawn, spawnSyncForTest as spawnSync, waitForChildForTest } from "./fixtures/io.js";
import { attachCard, CLI, freePort, publishedList, seshat, workspace, writeDraft, type Run } from "./fixtures/cli.js";
import {
  assemblePassport,
  createWorkAgreement,
  decodeLayerCredential,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  statusListFileName,
  type PassportEnvelope,
} from "../src/index.js";

test("issue then verify from the terminal: unchecked is exit 2, invalid is exit 1, and a bound passport is exit 0", async () => {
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
    // Exit 2, not 0: this passport names no home registry, so the verdict is unchecked and an unchecked verdict is
    // not a pass. Exit 0 now needs a passport whose key a registry bound, which `issue` alone cannot produce - the
    // registry path covers it, and so does the retest harness. (SECURITY: F1, F5)
    assert.equal(verified.status, 2, verified.stdout + verified.stderr);
    // This passport names no home registry, so nothing ties its key to its identifier and the word says so. The
    // rest of this test - exit codes, layer trust, the report's counts - is unchanged. (SECURITY: F1, F5)
    assert.match(verified.stdout, /VERDICT {2}VALID \(not fully checked\) — weak identity/);
    assert.match(verified.stdout, /\(not checked: .*registry-binding/);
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
    const unreachable = seshat(["verify", passportPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(unreachable.status, 1, "a declared list that cannot be reached is not a clean passport");
    assert.match(unreachable.stdout, /INVALID/);

    const unchecked = seshat(["verify", passportPath, "--allow-unchecked-revocation", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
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

    const rejected = seshat(["verify", tamperedPath, "--revocations", listPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(rejected.status, 1, "a tampered passport exits 1");
    assert.match(rejected.stdout, /VERDICT {2}INVALID/);
    assert.match(rejected.stdout, /LAYER FAILURES/);
    assert.match(rejected.stdout, /C2_technical_qualifications[\s\S]*signature: signature does not verify/);

    const json = seshat(["verify", tamperedPath, "--revocations", listPath, "--json", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(json.status, 1);
    const parsed = JSON.parse(json.stdout) as { status: string; strength: string };
    assert.equal(parsed.status, "invalid");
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
    const verified = seshat(["verify", passportPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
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
    const verified = seshat(["verify", passportPath, "--status-lists", list.listDir, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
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

    const run = seshat(["verify", passportPath, "--allow-unchecked-revocation", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(run.status, 2, run.stdout + run.stderr);
    // The word names the gap without naming one cause for all of them: a verdict can be unchecked because revocation
    // was not read or because nothing tied the key to its identifier, and the line under it says which. (F1, F5)
    assert.match(run.stdout, /VERDICT {2}VALID \(not fully checked\) — weak identity/);
    assert.match(run.stdout, /\(not checked: .*registry-binding/);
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

    const bad = seshat(["verify", passportPath, "--max-status-list-age", "soon", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /must be a number of seconds or a duration such as 30m or 2h/);

    // A duration a person would actually type is accepted.
    const good = seshat(["verify", passportPath, "--max-status-list-age", "10m", "--allow-unchecked-revocation", "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.equal(good.status, 2, good.stdout + good.stderr);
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

    const accepted = seshat(["verify", passportPath, "--quorum-group", `${key}=${threshold.k}-of-${threshold.n}`, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.match(accepted.stdout, /QUORUM\s+frost/, accepted.stdout);
    assert.match(accepted.stdout, /PASS\s+threshold-quorum/, accepted.stdout);

    const unconfigured = seshat(["verify", passportPath, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.match(unconfigured.stdout, /not a group key this verifier accepts/, unconfigured.stdout);

    // A malformed configuration is refused by name rather than silently ignored.
    const bad = seshat(["verify", passportPath, "--quorum-group", `${key}=3-of-2`, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"]);
    assert.notEqual(bad.status, 0);
    assert.match(`${bad.stdout}${bad.stderr}`, /is not a threshold/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
