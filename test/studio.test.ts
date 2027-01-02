// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The studio, driven the way a thumb drives it: form posts over HTTP, and pages read back.
 *
 * Nothing here reaches into the Studio object to check a field. The test taps the same endpoints
 * the page posts to and reads the same HTML a person reads, so a step that works in the test works
 * on the phone, and a page that stops saying something fails here.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startStudioServer } from "../studio/server.js";
import { setAllowLocalRegistries } from "../src/federation.js";

// The studio verifies against a registry on 127.0.0.1, and a credential-supplied URL to a local address is refused
// by default (F1/G2). This process is a developer's, so it opens the same door `--allow-local-registries` opens.
setAllowLocalRegistries(true);
import type { JsonRpcCall } from "../src/index.js";

const RAIL = "x402:eip155:84532:usdc";
const ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const WORKER_ADDRESS = `0x${"22".repeat(20)}`;
const PAYER_ADDRESS = `0x${"11".repeat(20)}`;
const TX = `0x${"ab".repeat(32)}`;

/** A chain that reports one transfer of `value` base units from the payer to the worker. */
function chain(value: bigint): JsonRpcCall {
  const topic = (address: string): string => `0x${address.slice(2).padStart(64, "0")}`;
  return async (method) => {
    if (method === "eth_chainId") return "0x14a34";
    if (method === "eth_blockNumber") return "0x1f5";
    if (method === "eth_getTransactionReceipt") {
      return {
        blockNumber: "0x1f4",
        status: "0x1",
        logs: [{
          address: ASSET,
          topics: [
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            topic(PAYER_ADDRESS),
            topic(WORKER_ADDRESS),
          ],
          data: `0x${value.toString(16).padStart(64, "0")}`,
        }],
      };
    }
    throw new Error(`unexpected method ${method}`);
  };
}

async function tap(base: string, path: string, fields: Record<string, string> = {}): Promise<Response> {
  return await fetch(`${base}${path}`, {
    method: "POST",
    body: new URLSearchParams(fields),
    redirect: "manual",
  });
}

async function page(base: string, path = "/"): Promise<string> {
  const response = await fetch(`${base}${path}`);
  assert.equal(response.status, 200, `${path} answered ${response.status}`);
  return await response.text();
}

test("the whole job, from an empty page to a stranger's verdict", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-studio-"));
  const running = await startStudioServer({
    dir,
    port: 0,
    rpc: chain(450_000_000n),
    rail: {
      rail: RAIL,
      asset: ASSET,
      currency: "USDC",
      address: WORKER_ADDRESS,
      payer: PAYER_ADDRESS,
      cap: "500.00",
    },
  });
  try {
    const base = running.url;

    // 1. An empty page offers one thing to do.
    const first = await page(base);
    assert.match(first, /Step 1 of 6/);
    assert.match(first, /Create my passport/);
    assert.match(first, /run no scripts/);

    assert.equal((await tap(base, "/passport")).status, 303);
    const afterPassport = await page(base);
    assert.match(afterPassport, /Step 2 of 6/);
    // Three layers before the guild issues the capability, and the verdict says weak: C2 is
    // missing and C1 is the agent's own word about itself.
    // The verdict word on the page is the one the verification gave it. This passport names no home registry, so it
    // reads `valid-unchecked`, and the page says so rather than shortening it to `valid`. (SECURITY: F1, F5)
    // `weak` at this step because C2 is missing and C1 is the agent's own word; the three
    // third-party layers that are present are `role-attested`, from the attestations this registry
    // served when the studio registered the three parties in their roles (SPEC §18.3).
    assert.match(afterPassport, /valid-unchecked · weak · 3 layers · revocation: status-lists pass/);

    // 2. The limit is a real capability, and the passport answers for it.
    assert.equal((await tap(base, "/limit", { amount: "500.00", currency: "USDC" })).status, 303);
    assert.match(await page(base), /May pay up to 500\.00 USDC/);
    await tap(base, "/limit/ask", { value: "600.00" });
    assert.match(await page(base), /600\.00 USDC is above the passport's stated limit of 500\.00 USDC/);
    await tap(base, "/limit/ask", { value: "450.00" });
    const allowed = await page(base);
    assert.match(allowed, /Allowed/);
    // The capability arrived as a fourth layer, the DID did not move, and the passport is strong.
    // Unchecked for the same reason the first page is: no home registry, no binding. The strength and the layer
    // count are what this step is about and they are unchanged. (SECURITY: F1, F5)
    // `strong` because the three parties are registered with this registry in their roles and it
    // attests them, not because the studio wrote the cards. The assertion below takes the
    // attestations away and shows what the same passport is worth without them.
    assert.match(allowed, /valid-unchecked · strong · 4 layers · revocation: status-lists pass/);
    // And the page says the layers are `role-attested`, which under SPEC §18.3 only a registry's
    // signed attestation can make them: the studio's own cards, without those attestations, grade
    // `self-claimed-role`. So `strong` here rests on the registration the studio made, not on the
    // cards it wrote.
    assert.match(allowed, /role-attested/);

    // 3. A price above the limit is refused before anything is signed.
    await tap(base, "/terms", { title: "Translate a product sheet", price: "900.00", days: "3" });
    assert.match(await page(base), /allows up to 500\.00 USDC, and this job is 900\.00 USDC/);

    await tap(base, "/terms", { title: "Translate a product sheet", price: "450.00", days: "3" });
    const terms = await page(base);
    assert.match(terms, /Step 3 of 6/);
    assert.match(terms, /Sign these terms/);

    // 4. One signature is refused, two verify.
    await tap(base, "/sign/you");
    const half = await page(base);
    assert.match(half, /One signature is not an agreement/);
    assert.match(half, /the worker has not signed these terms yet/);
    assert.match(half, /Hand the phone over/);
    await tap(base, "/sign/them");
    const signed = await page(base);
    assert.match(signed, /Signed by both/);
    assert.match(signed, /Step 4 of 6/);

    // 5. The worker cannot vouch for itself; the client can.
    await tap(base, "/attest/self");
    assert.match(await page(base), /Tawq tried to vouch for itself, and was refused/);
    await tap(base, "/attest");
    const attested = await page(base);
    assert.match(attested, /peer-attested/);
    assert.match(attested, /verified completion/);
    assert.match(attested, /Step 5 of 6/);

    // 6. The payment step says what to pay, and records nothing until the chain says it was paid.
    const request = await page(base);
    assert.match(request, /Pay from your own wallet/);
    assert.match(request, /450\.00 USDC/);
    assert.match(request, new RegExp(WORKER_ADDRESS));
    assert.match(request, new RegExp(RAIL.replace(/[.:]/g, "\\$&")));
    assert.match(request, /up to 500\.00 USDC in one payment/);
    assert.match(request, /No tax line on this job/);
    assert.doesNotMatch(request, /VAT 14%/, "a USDC price carries no tax line");

    // A hash that is not a transaction is refused, and nothing is recorded.
    await tap(base, "/pay/settle", { transaction: "0x1234" });
    assert.match(await page(base), /not a transaction hash/);

    // The transaction the wallet produced settles it, because the page read the chain itself.
    await tap(base, "/pay/settle", { transaction: TX });
    const claim = await page(base);
    assert.match(claim, /settled by the rail/);
    assert.match(claim, /role-attested/);
    assert.match(claim, /rail-settlement/);
    assert.doesNotMatch(claim, /settled by both parties/);

    await tap(base, "/pay/agree");
    const settled = await page(base);
    assert.match(settled, /settled by both parties/);
    assert.match(settled, /Step 6 of 6/);
    // One word per meaning: the receipt says Paid and Owed against the price, and "net" is left to
    // the terms block where it means net of tax. A reversal row exists only when one was presented.
    assert.match(settled, /<div class="k">Paid<\/div>/);
    assert.match(settled, /<div class="k">Owed<\/div>/);
    assert.doesNotMatch(settled, /<div class="k">VAT 14%<\/div>/, "a token price has no tax line to show");
    assert.doesNotMatch(settled, /<div class="k">Net<\/div>[\s\S]{0,400}<div class="k">Paid/, "the receipt block must not be labelled Net");
    assert.doesNotMatch(settled, /Reversals/, "no reversal was presented, so there is no reversals row");

    // 7. The link, and the page a stranger opens.
    await tap(base, "/share");
    const shared = await page(base);
    const token = shared.match(/\/v\/([0-9a-f]{16})/)?.[1];
    assert.ok(token, "the page handed out no link");
    assert.match(shared, /Done/);

    const verdict = await page(base, `/v/${token}`);
    assert.match(verdict, /I believe this job happened/);
    assert.equal(verdict.match(/<span class="mark ok">/g)?.length, 7, "the verdict did not pass all seven checks");
    assert.match(verdict, /agreement …/);
    assert.match(verdict, /The payment covers the price/);
    assert.match(verdict, /450\.00 USDC paid against 450\.00 owed/);
    assert.match(verdict, /this link is published/i);

    // 8. A token nobody minted opens nothing.
    assert.equal((await fetch(`${base}/v/0123456789abcdef`)).status, 404);

    // 9. A form posted from another origin is refused: the page holds keys.
    const crossSite = await fetch(`${base}/pay`, {
      method: "POST",
      headers: { origin: "https://evil.example" },
      body: new URLSearchParams(),
      redirect: "manual",
    });
    assert.equal(crossSite.status, 403);

    // 10. A new job clears everything, including the link.
    assert.equal((await tap(base, "/new")).status, 303);
    assert.match(await page(base), /Step 1 of 6/);
    assert.equal((await fetch(`${base}/v/${token}`)).status, 404);
  } finally {
    await running.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
