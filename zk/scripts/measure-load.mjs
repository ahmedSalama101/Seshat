/**
 * What proving and verifying cost when more than one is in flight (R-047).
 *
 * `measure.mjs` reports one proof at a time. That is the right number for "how long does a claim take", and
 * it is not the number a bound is over: a network that verifies claims does it while other claims are being
 * proved, and a prover that serves an agent does it while the agent does something else. This runs a closed
 * loop at a stated concurrency and reports the distribution, the same way `scripts/loadtest.mjs` does for
 * the registry's routes.
 *
 * It is a data point and not a pass. The requirement is about the device a claim is meant to be proved on,
 * and this measures a server-class box. `docs/PERFORMANCE.md` says what the number is and what it is not.
 *
 *   node zk/scripts/measure-load.mjs --seconds 10 --concurrency 4
 */
import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proveClaim } from "../dist/src/prover.js";
import { closeVerifier, verifyClaim } from "../dist/src/verifier.js";

const args = new Map();
for (let index = 2; index < process.argv.length; index += 2) {
  args.set(process.argv[index]?.replace(/^--/, ""), process.argv[index + 1]);
}
const seconds = Number(args.get("seconds") ?? 10);
const concurrency = Number(args.get("concurrency") ?? 4);

const window = {
  entries: Array.from({ length: 8 }, (_unused, i) => ({ id: String(100 + i), kind: 1, severity: 0, time: 1700000100 + i * 60 })),
  start: 1700000000,
  end: 1700010000,
};
const statement = {
  claim: "no-P0-incident",
  issuerField: "12345",
  issuer: "did:seshat:measure",
  windowStart: 1700000000,
  windowEnd: 1700010000,
};

const cache = mkdtempSync(join(tmpdir(), "zk-measure-load-"));
process.env.SESHAT_ZK_CRS = cache;

function percentile(sorted, q) {
  if (sorted.length === 0) return 0;
  const at = Math.min(sorted.length - 1, Math.max(0, Math.ceil((q / 100) * sorted.length) - 1));
  return sorted[at];
}

// Warm the reference string and the wasm once, so the first call's cost is not charged to the loop.
const warm = await proveClaim(window, statement);
if (!(await verifyClaim(warm, { expectedRoot: warm.root })).verified) throw new Error("the warm-up proof did not verify");

const proveMs = [];
const verifyMs = [];
let errors = 0;
const deadline = Date.now() + seconds * 1000;

async function worker() {
  while (Date.now() < deadline) {
    try {
      const started = Date.now();
      const claim = await proveClaim(window, statement);
      proveMs.push(Date.now() - started);
      const verifying = Date.now();
      const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
      verifyMs.push(Date.now() - verifying);
      if (!verdict.verified) errors += 1;
    } catch {
      errors += 1;
    }
  }
}

await Promise.all(Array.from({ length: concurrency }, () => worker()));

function report(label, values) {
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((total, value) => total + value, 0);
  return {
    label,
    count: sorted.length,
    mean_ms: sorted.length === 0 ? 0 : Math.round((sum / sorted.length) * 10) / 10,
    p50_ms: percentile(sorted, 50),
    p95_ms: percentile(sorted, 95),
    p99_ms: percentile(sorted, 99),
    max_ms: sorted.at(-1) ?? 0,
  };
}

const crsBytes =
  statSync(join(cache, "bn254_g1_compressed.dat")).size + statSync(join(cache, "bn254_g2.dat")).size;

console.log(
  JSON.stringify(
    {
      seconds,
      concurrency,
      errors,
      crs_bytes_on_disk: crsBytes,
      proving: report("prove", proveMs),
      verification: report("verify", verifyMs),
      proved_per_second: Math.round((proveMs.length / seconds) * 100) / 100,
      verified_per_second: Math.round((verifyMs.length / seconds) * 100) / 100,
    },
    null,
    1,
  ),
);
await closeVerifier();
process.exit(0);
