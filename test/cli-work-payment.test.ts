// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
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
  issuePaymentReceipt,
  issueStatusListCredential,
  rotateKey,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  statusListFileName,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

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

  const workerSigns = seshat(
    ["work", "agree", "--terms", join(dir, "terms.json"), "--keys", join(dir, "worker.keys.json"), "--passport", join(dir, "worker.passport.json"), "--out", agreement],
    dir,
  );
  assert.equal(workerSigns.status, 0, workerSigns.stderr);
  assert.match(workerSigns.stdout, /parties 1\/2 signed/);

  const clientSigns = seshat(
    ["work", "agree", "--keys", join(dir, "client.keys.json"), "--passport", join(dir, "client.passport.json"), "--out", agreement],
    dir,
  );
  assert.equal(clientSigns.status, 0, clientSigns.stderr);
  assert.match(clientSigns.stdout, /parties 2\/2 signed/);

  const attest = seshat(
    ["work", "attest", "--agreement", agreement, "--keys", join(dir, "client.keys.json"), "--passport", join(dir, "client.passport.json"), "--out", attestation],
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

  const verifyPassport = seshat(["verify", updated, "--allow-self-issued", "C2_technical_qualifications,C3_security_record,C4_economic_reputation,C5_affiliations,C6_scientific_record,C7_live_operational"], dir);
  assert.equal(verifyPassport.status, 2, verifyPassport.stdout);
  assert.match(verifyPassport.stdout, /WORK RECORD  1\/1/);
  assert.match(verifyPassport.stdout, /verified client completion/);

  // The worker's own key cannot produce a valid attestation, and the CLI says so.
  const selfAttest = seshat(
    ["work", "attest", "--agreement", agreement, "--keys", join(dir, "worker.keys.json"), "--passport", join(dir, "worker.passport.json"), "--out", join(dir, "bad.jws")],
    dir,
  );
  assert.equal(selfAttest.status, 1);
  assert.match(selfAttest.stderr, /cannot attest completion/);

  rmSync(dir, { recursive: true, force: true });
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
      "--passport", join(dir, "client.passport.json"),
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
      "--passport", join(dir, "client.passport.json"),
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
      "--passport", join(dir, "client.passport.json"),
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

test("work agree refuses a key that was not current when the terms were made, and writes no file", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const createdAt = new Date("2026-12-14T10:00:00.000Z");
  const rotatedAt = new Date("2026-12-20T10:00:00.000Z");
  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(client)));
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));

  // The client rotated its assertion key after the terms were drafted, and the key file holds the new one: signing a
  // document dated before the rotation with a key that only became current at the rotation is what has to fail.
  const rotated = rotateKey({ c1: sampleC1(client, SAMPLE_SCRIBE, createdAt), role: "assertion", assertionKey: client.keys.assertion, now: rotatedAt });
  writeFileSync(
    join(dir, "client.keys.json"),
    JSON.stringify(keyFileFromIdentity({ ...client, keys: { ...client.keys, assertion: rotated.newKey } })),
  );
  const passport = await assemblePassport({
    subjectDid: client.did,
    now: rotatedAt,
    layers: [{ layer: "C1_core_identity", payload: rotated.c1, issuerDid: client.did, issuerRole: "agent", issuerKey: client.keys.verification }],
  });
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(passport, null, 2));
  writeFileSync(
    join(dir, "terms.json"),
    JSON.stringify({
      client_did: client.did,
      worker_did: worker.did,
      task: { task_id: "task-cli-2", title: "Check a lease", description: "Find the liability clauses." },
      acceptance_criteria: ["Every clause is quoted"],
      price: { amount: "900.00", currency: "EUR" },
      deadline: new Date(createdAt.getTime() + 7 * 86400 * 1000).toISOString(),
      created_at: createdAt.toISOString(),
    }),
  );

  const agreement = join(dir, "agreement.json");
  const refused = seshat(
    ["work", "agree", "--terms", join(dir, "terms.json"), "--keys", join(dir, "client.keys.json"), "--passport", join(dir, "client.passport.json"), "--out", agreement],
    dir,
  );
  assert.equal(refused.status, 1, refused.stdout);
  assert.match(refused.stderr, /assertion-2 was not current for .* at 2026-12-14T10:00:00\.000Z/);
  // Refused before the signature exists, so nothing is written: a file with half a bargain in it is worse than none.
  assert.equal(existsSync(agreement), false);

  // The archive is required, not optional: without it the command cannot make the check it exists to make.
  const noPassport = seshat(["work", "agree", "--terms", join(dir, "terms.json"), "--keys", join(dir, "client.keys.json"), "--out", agreement], dir);
  assert.equal(noPassport.status, 1);
  assert.match(noPassport.stderr, /missing required flag --passport/);
  assert.equal(existsSync(agreement), false);
});

test("work pay refuses a key that was not current at paid_at, and writes no receipt", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const createdAt = new Date("2026-12-14T10:00:00.000Z");
  const rotatedAt = new Date("2026-12-20T10:00:00.000Z");
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));

  const rotated = rotateKey({ c1: sampleC1(client, SAMPLE_SCRIBE, createdAt), role: "assertion", assertionKey: client.keys.assertion, now: rotatedAt });
  writeFileSync(
    join(dir, "client.keys.json"),
    JSON.stringify(keyFileFromIdentity({ ...client, keys: { ...client.keys, assertion: rotated.newKey } })),
  );
  const passport = await assemblePassport({
    subjectDid: client.did,
    now: rotatedAt,
    layers: [{ layer: "C1_core_identity", payload: rotated.c1, issuerDid: client.did, issuerRole: "agent", issuerKey: client.keys.verification }],
  });
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(passport, null, 2));

  let agreement = createWorkAgreement({
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-cli-3", title: "Check a lease", description: "Find the liability clauses." },
    acceptance_criteria: ["Every clause is quoted"],
    price: { amount: "900.00", currency: "EUR" },
    deadline: new Date(createdAt.getTime() + 7 * 86400 * 1000).toISOString(),
    created_at: createdAt.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  writeFileSync(join(dir, "agreement.json"), JSON.stringify(agreement, null, 2));

  const receipt = join(dir, "receipt.json");
  const refused = seshat(
    [
      "work", "pay",
      "--agreement", join(dir, "agreement.json"),
      "--keys", join(dir, "client.keys.json"),
      "--passport", join(dir, "client.passport.json"),
      "--rail", "card",
      "--external-ref", "pi_cli_refused",
      "--paid-at", createdAt.toISOString(),
      "--out", receipt,
    ],
    dir,
  );
  assert.equal(refused.status, 1, refused.stdout);
  assert.match(refused.stderr, /assertion-2 was not current for .* at 2026-12-14T10:00:00\.000Z/);
  assert.equal(existsSync(receipt), false);
});

test("a flag the command does not read is an error, not a no-op", () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(client)));

  // `--passport` was the case that started this: known to the CLI because other commands read it, accepted here and
  // never read, so the receipt came out with no key check and exit 0. `--client` is the same shape.
  const pay = seshat(
    ["work", "pay", "--agreement", join(dir, "a.json"), "--keys", join(dir, "client.keys.json"), "--client", join(dir, "c.json"), "--rail", "card", "--external-ref", "x", "--out", join(dir, "r.json")],
    dir,
  );
  assert.equal(pay.status, 1, pay.stderr);
  assert.match(pay.stderr, /work pay does not take --client/);
  assert.equal(existsSync(join(dir, "r.json")), false);

  const attest = seshat(
    ["work", "attest", "--agreement", join(dir, "a.json"), "--keys", join(dir, "client.keys.json"), "--amount", "1", "--out", join(dir, "att.jws")],
    dir,
  );
  assert.equal(attest.status, 1, attest.stderr);
  assert.match(attest.stderr, /work attest does not take --amount/);
  assert.equal(existsSync(join(dir, "att.jws")), false);

  // A flag no command reads is still refused by the global check, with its own exit code.
  const nonsense = seshat(["work", "pay", "--bogus-flag", "1"], dir);
  assert.equal(nonsense.status, 2);
  assert.match(nonsense.stderr, /unknown flag --bogus-flag/);
});

test("work reverse refuses a key that was not current at the reversal's instant, and writes no file", async () => {
  const dir = workspace();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const createdAt = new Date("2026-12-14T10:00:00.000Z");
  const rotatedAt = new Date("2026-12-20T10:00:00.000Z");
  writeFileSync(join(dir, "worker.keys.json"), JSON.stringify(keyFileFromIdentity(worker)));

  const rotated = rotateKey({ c1: sampleC1(client, SAMPLE_SCRIBE, createdAt), role: "assertion", assertionKey: client.keys.assertion, now: rotatedAt });
  const rotatedVerification = rotateKey({ c1: rotated.c1, role: "verification", assertionKey: client.keys.assertion, now: rotatedAt });
  const withNewKeys: AgentIdentity = { ...client, keys: { ...client.keys, assertion: rotated.newKey, verification: rotatedVerification.newKey } };
  writeFileSync(join(dir, "client.keys.json"), JSON.stringify(keyFileFromIdentity(withNewKeys)));
  const passport = await assemblePassport({
    subjectDid: client.did,
    now: rotatedAt,
    layers: [{ layer: "C1_core_identity", payload: rotatedVerification.c1, issuerDid: client.did, issuerRole: "agent", issuerKey: withNewKeys.keys.verification }],
  });
  writeFileSync(join(dir, "client.passport.json"), JSON.stringify(passport, null, 2));

  // A payment the client made with the key it held then, so there is a receipt to reverse.
  let agreement = createWorkAgreement({
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-cli-4", title: "Check a lease", description: "Find the liability clauses." },
    acceptance_criteria: ["Every clause is quoted"],
    price: { amount: "900.00", currency: "EUR" },
    deadline: new Date(createdAt.getTime() + 7 * 86400 * 1000).toISOString(),
    created_at: createdAt.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const receipt = await issuePaymentReceipt({
    agreement,
    did: client.did,
    key: client.keys.assertion,
    rail: "card",
    externalRef: "pi_cli_reversed",
    paidAt: createdAt,
  });
  writeFileSync(join(dir, "receipt.json"), JSON.stringify(receipt, null, 2));

  const reversal = join(dir, "reversal.json");
  const refused = seshat(
    [
      "work", "reverse",
      "--receipt", join(dir, "receipt.json"),
      "--keys", join(dir, "client.keys.json"),
      "--passport", join(dir, "client.passport.json"),
      "--external-ref", "re_cli_refused",
      "--paid-at", createdAt.toISOString(),
      "--out", reversal,
    ],
    dir,
  );
  assert.equal(refused.status, 1, refused.stdout);
  assert.match(refused.stderr, /assertion-2 was not current for .* at 2026-12-14T10:00:00\.000Z/);
  // A reversal's instant is when the money went back, not when the payment was made, and the message says which.
  assert.match(refused.stderr, /the instant this receipt records/);
  assert.equal(existsSync(reversal), false);
});
