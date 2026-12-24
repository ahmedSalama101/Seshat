import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proveClaim } from "../dist/src/prover.js";
import { closeVerifier, verifyClaim } from "../dist/src/verifier.js";
const window = { entries: Array.from({length: 8}, (_, i) => ({ id: String(100 + i), kind: 1, severity: 0, time: 1700000100 + i * 60 })), start: 1700000000, end: 1700010000 };
const statement = { claim: "no-P0-incident", issuerField: "12345", issuer: "did:seshat:measure", windowStart: 1700000000, windowEnd: 1700010000 };
const cache = mkdtempSync(join(tmpdir(), "zk-measure-"));
process.env.SESHAT_ZK_CRS = cache;
let t = Date.now();
const first = await proveClaim(window, statement);
const firstMs = Date.now() - t;
t = Date.now();
const verdict = await verifyClaim(first, { expectedRoot: first.root });
const firstVerifyMs = Date.now() - t;
const proves = [], verifies = [];
for (let i = 0; i < 3; i++) {
  const s = Date.now();
  const c = await proveClaim(window, statement);
  proves.push(Date.now() - s);
  const v = Date.now();
  const ok = await verifyClaim(c, { expectedRoot: c.root });
  verifies.push(Date.now() - v);
  if (!ok.verified) throw new Error("steady state failed");
}
console.log(JSON.stringify({ first_proof_incl_crs_seed_ms: firstMs, first_verify_ms: firstVerifyMs, verified: verdict.verified, proof_bytes: first.bytes, prove_ms: proves, verify_ms: verifies, crs_bytes_on_disk: statSync(join(cache, "bn254_g1_compressed.dat")).size + statSync(join(cache, "bn254_g2.dat")).size }, null, 1));
await closeVerifier();
process.exit(0);
