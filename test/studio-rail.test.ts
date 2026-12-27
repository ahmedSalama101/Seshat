// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The studio's payment step on a real rail (SPEC §12.7).
 *
 * The page holds no key: the human's wallet sends the transfer, and the page's job is to say what to
 * pay and then read the chain to check it. These tests hold the two things that must never bend: the
 * page cannot take a payment it was not configured to take, and it cannot record one it could not
 * read. The chain is a function here, so nothing reaches a network.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Studio } from "../studio/state.js";
import type { JsonRpcCall } from "../src/index.js";

const RAIL = "x402:eip155:84532:usdc";
const ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const WORKER = `0x${"22".repeat(20)}`;
const PAYER = `0x${"11".repeat(20)}`;
const TX = `0x${"ab".repeat(32)}`;

/** An endpoint that reports one transfer of `value` base units from the payer to the worker. */
function chain(value: bigint, options: { to?: string; block?: number; latest?: number } = {}): JsonRpcCall {
  const topic = (address: string): string => `0x${address.slice(2).padStart(64, "0")}`;
  return async (method) => {
    if (method === "eth_chainId") return "0x14a34";
    if (method === "eth_blockNumber") return `0x${(options.latest ?? 500).toString(16)}`;
    if (method === "eth_getTransactionReceipt") {
      return {
        blockNumber: `0x${(options.block ?? 500).toString(16)}`,
        status: "0x1",
        logs: [{
          address: ASSET,
          topics: [
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            topic(PAYER),
            topic(options.to ?? WORKER),
          ],
          data: `0x${value.toString(16).padStart(64, "0")}`,
        }],
      };
    }
    throw new Error(`unexpected method ${method}`);
  };
}

/** A signed agreement for a job priced in `currency`, with the page's rail configured. */
async function job(options: {
  currency?: string;
  price?: string;
  cap?: string;
  rpc?: JsonRpcCall;
} = {}): Promise<{ studio: Studio; dir: string }> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-studio-rail-"));
  const studio = await Studio.open(dir, options.rpc ? { rpc: options.rpc } : {});
  // Everything after the open is in a try, because the studio holds a listening server: a step that
  // throws here used to leave it listening, the test's own `finally` never saw the object, and the file
  // then kept its event loop alive until the runner killed it at the per-test timeout - which reported
  // the file as timed out and threw away the failure that caused it.
  try {
    await studio.createYourPassport();
    await studio.issueLimit("500.00", options.currency ?? "USDC");
    await studio.proposeTerms({ title: "Translate a product sheet", description: "", price: options.price ?? "25.00", days: "3" });
    await studio.signAsYou();
    await studio.signAsThem();
    studio.configureRail({
      rail: RAIL,
      asset: ASSET,
      currency: options.currency ?? "USDC",
      address: WORKER,
      payer: PAYER,
      cap: options.cap ?? "40.00",
      rpc: "http://127.0.0.1:0/never-read",
    });
  } catch (error) {
    await studio.close();
    throw error;
  }
  return { studio, dir };
}

test("a USDC job carries no tax line, and a fiat job still does", async () => {
  const token = await job();
  try {
    // The receipt block reads Paid and Owed, and there is no VAT row on a token price: a tax in USDC
    // would invite the reader to think something here converted a fiat amount.
    const view = token.studio.paymentStepView();
    assert.equal(view.request?.currency, "USDC");
    assert.equal(token.studio.priceView().taxLine, null);
  } finally {
    await token.studio.close();
    rmSync(token.dir, { recursive: true, force: true });
  }
  const fiat = await job({ currency: "EUR", price: "450.00" });
  try {
    assert.equal(fiat.studio.priceView().taxLine, "VAT 14%");
  } finally {
    await fiat.studio.close();
    rmSync(fiat.dir, { recursive: true, force: true });
  }
});

test("no wallet configured: the page says what to set and pays nothing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-studio-nowallet-"));
  const studio = await Studio.open(dir);
  try {
    await studio.createYourPassport();
    await studio.issueLimit("500.00", "USDC");
    await studio.proposeTerms({ title: "Translate a product sheet", description: "", price: "25.00", days: "3" });
    await studio.signAsYou();
    await studio.signAsThem();
    assert.throws(() => studio.paymentRequest(), /No wallet is configured[\s\S]*SESHAT_STUDIO_RAIL_ADDRESS[\s\S]*SESHAT_STUDIO_RAIL_CAP/);
    await assert.rejects(async () => studio.settlePayment(TX), /No wallet is configured/);
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a job above the configured cap is refused before anything is signed", async () => {
  const { studio, dir } = await job({ price: "50.00", cap: "40.00" });
  try {
    assert.throws(() => studio.paymentRequest(), /50\.00 USDC and the configured per-payment cap is 40\.00/);
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a job priced in one unit cannot be settled by a rail that moves another", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-studio-unit-"));
  const studio = await Studio.open(dir);
  try {
    await studio.createYourPassport();
    await studio.issueLimit("500.00", "EUR");
    await studio.proposeTerms({ title: "Translate a product sheet", description: "", price: "25.00", days: "3" });
    await studio.signAsYou();
    await studio.signAsThem();
    studio.configureRail({ rail: RAIL, asset: ASSET, currency: "USDC", address: WORKER, payer: PAYER, cap: "40.00" });
    assert.throws(() => studio.paymentRequest(), /priced in EUR and the configured rail settles USDC[\s\S]*nothing here converts/);
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("something that is not a transaction hash is refused, with what one looks like", async () => {
  const { studio, dir } = await job();
  try {
    await assert.rejects(async () => studio.settlePayment("0x1234"), /not a transaction hash[\s\S]*64 hex characters/);
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a transfer the page can read settles the job, and the rail is what settles it", async () => {
  const { studio, dir } = await job({ rpc: chain(25_000_000n) });
  try {
    const request = studio.paymentRequest();
    assert.equal(request.amount, "25.00");
    assert.equal(request.currency, "USDC");
    assert.equal(request.address, WORKER);
    await studio.settlePayment(TX);
    const view = studio.paymentStepView();
    assert.equal(view.paid?.amount, "25.00");
    assert.equal(view.state, "paid");
    assert.equal(view.settledBy, "rail");
    assert.equal(view.trust, "role-attested");
    assert.ok(view.checks.some((check) => check.id === "rail-settlement" && check.status === "pass"));
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a transfer to somebody else records nothing, and the refusal names what was compared", async () => {
  const { studio, dir } = await job({ rpc: chain(25_000_000n, { to: `0x${"99".repeat(20)}` }) });
  try {
    await assert.rejects(async () => studio.settlePayment(TX), /does not settle this job[\s\S]*rail-settlement/);
  } finally {
    await studio.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * A helper that fails after it opens the studio still closes it.
 *
 * The rule is not decoration: the studio listens on a socket, and a file that leaves one open keeps its
 * own event loop alive, so the runner waits out the whole per-test timeout and reports the file instead
 * of the failure. Measured before this change, with the prover switched off so `job()` fails: five
 * servers were still listening three seconds later, and the file took 45038ms to be killed.
 */
test("a job helper that throws leaves no server listening behind it", async () => {
  // `_getActiveHandles` is the only way to ask the runtime what is keeping the loop alive, and it is
  // not in the type definitions.
  const activeHandles = (process as unknown as { _getActiveHandles?: () => Array<{ constructor?: { name?: string } }> })._getActiveHandles;
  const openServers = (): number => (activeHandles?.() ?? []).filter((handle) => handle?.constructor?.name === "Server").length;
  // A server handle is released a moment after its `close()` resolves, so the baseline is taken after
  // the file's earlier tests have drained rather than the instant this test starts.
  const drain = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 250));
  await drain();
  const before = openServers();
  const prover = process.env.SESHAT_TEST_PUP;
  const acknowledged = process.env.SESHAT_TEST_PUP_ACKNOWLEDGED;
  // With the stand-in switched off, creating the passport throws inside the helper.
  delete process.env.SESHAT_TEST_PUP;
  delete process.env.SESHAT_TEST_PUP_ACKNOWLEDGED;
  try {
    await assert.rejects(() => job(), /prover|pup/i);
  } finally {
    if (prover !== undefined) process.env.SESHAT_TEST_PUP = prover;
    if (acknowledged !== undefined) process.env.SESHAT_TEST_PUP_ACKNOWLEDGED = acknowledged;
  }
  await drain();
  const after = openServers();
  assert.equal(after, before, `the failed helper left ${String(after - before)} server(s) listening (before ${String(before)}, after ${String(after)})`);
});
