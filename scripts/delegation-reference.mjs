// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * R-088's reference path, walked end to end with the real modules (SPEC §12.42, §12.66).
 *
 * A principal issues a grant to a delegate; the delegate takes an action under it; a third party holding the
 * grant and the action says who acted and under what authority without asking the principal; the action goes
 * into a local hash-chained log; the log's head is anchored, and anyone holding the anchor can check the log
 * against it. Then four things go wrong on purpose and the run says which of them were caught.
 *
 * What this is not: a ledger the operator does not run, and a third party that orders the anchors. Both are
 * what R-088 waits on, and a script cannot supply either. It exercises the path; it does not close the row.
 *
 *   node scripts/delegation-reference.mjs --out /tmp/delegation-reference.json
 */

import { writeFileSync } from "node:fs";
import {
  generateAgentIdentity,
  issueActionLogAnchor,
  issueDelegatedAction,
  issueDelegationGrant,
  LocalActionLog,
  verifyActionLogAnchor,
  verifyDelegatedAction,
} from "../dist/src/index.js";

function argument(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name} needs a value`);
  return value;
}

const out = argument("out", "delegation-reference.json");

const NOW = new Date("2026-12-31T09:00:00.000Z");
const EXPIRY = new Date("2027-01-07T09:00:00.000Z");
const SCOPE = [
  { resource: "treasury", action: "read" },
  { resource: "contracts", action: "commit" },
];

function publicOf(jwk) {
  const { d: _d, ...rest } = jwk;
  return rest;
}

function party() {
  const identity = generateAgentIdentity();
  const privateKeyJwk = identity.keys.verification.privateKeyJwk;
  return {
    did: identity.did,
    keyId: identity.keys.verification.keyId,
    privateKeyJwk,
    publicKeyJwk: publicOf(privateKeyJwk),
    signer: { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk },
  };
}

const report = {
  at: new Date().toISOString(),
  steps: [],
  tamperings: [],
  caught: 0,
  missed: 0,
};

function step(name, ok, detail) {
  report.steps.push({ name, ok, detail });
  if (!ok) report.missed += 1;
}

const principal = party();
const delegate = party();

// 1. The grant.
const grant = await issueDelegationGrant({
  delegate: delegate.did,
  layer: "L3",
  scope: SCOPE,
  signer: principal.signer,
  now: NOW,
  expiresAt: EXPIRY,
});

// 2. An action inside the scope, and the verdict a third party reaches without asking the principal.
const inside = await issueDelegatedAction({
  grant,
  action: SCOPE[0],
  signer: delegate.signer,
  now: new Date("2026-12-31T09:05:00.000Z"),
});
const insideVerdict = await verifyDelegatedAction({
  action: inside,
  grant,
  principalKeyJwk: principal.publicKeyJwk,
  delegateKeyJwk: delegate.publicKeyJwk,
  now: new Date("2026-12-31T09:10:00.000Z"),
});
step(
  "an action inside the scope is attributable to the delegate and the grant",
  insideVerdict.valid === true && insideVerdict.claims?.iss === delegate.did,
  insideVerdict.valid ? `attributed to ${insideVerdict.claims?.iss} under ${insideVerdict.claims?.grant_hash.slice(0, 16)}` : insideVerdict.checks.filter((c) => c.status === "fail").map((c) => c.detail).join("; "),
);

// 3. An action outside it: scope creep is refused, and the refusal carries the suspension signal.
const outside = await issueDelegatedAction({
  grant,
  action: { resource: "treasury", action: "commit" },
  signer: delegate.signer,
  now: new Date("2026-12-31T09:06:00.000Z"),
});
const outsideVerdict = await verifyDelegatedAction({
  action: outside,
  grant,
  principalKeyJwk: principal.publicKeyJwk,
  delegateKeyJwk: delegate.publicKeyJwk,
  now: new Date("2026-12-31T09:10:00.000Z"),
});
step(
  "an action outside the scope does not verify and carries the suspension signal",
  outsideVerdict.valid === false && outsideVerdict.suspension_signal === true,
  outsideVerdict.checks.filter((c) => c.status === "fail").map((c) => c.detail).join("; "),
);

// 4. The log, and the anchor over its head.
const log = new LocalActionLog();
log.append({ action: SCOPE[0], actor: delegate.did, grant_hash: insideVerdict.claims.grant_hash, at: "2026-12-31T09:05:00.000Z" });
log.append({ action: SCOPE[1], actor: delegate.did, grant_hash: insideVerdict.claims.grant_hash, at: "2026-12-31T09:07:00.000Z" });
const chain = log.verify();
step("the log's own chain holds", chain.valid === true, chain.detail);

const anchor = await issueActionLogAnchor({
  entries: log.all(),
  did: principal.did,
  signer: principal.signer,
  now: new Date("2026-12-31T09:08:00.000Z"),
  ledger: null,
});
// A verifier that holds both parties' keys, so a wrong-subject anchor is refused by the subject check rather
// than by a missing key: holding the key is the weaker reason to refuse and it would hide the real one.
const resolveKey = (did) => {
  if (did === principal.did) return principal.publicKeyJwk;
  if (did === delegate.did) return delegate.publicKeyJwk;
  return null;
};
const anchored = await verifyActionLogAnchor({ anchor, entries: log.all(), did: principal.did, resolveKey });
report.anchored = { length: anchored.claims?.length ?? null, head: anchored.claims?.head ?? null, commitment: anchored.commitment };
step("the honest log verifies against its anchor", anchored.valid === true, anchored.valid ? `head ${anchored.claims?.head.slice(0, 16)}, ${anchored.claims?.length} entries, commitment ${anchored.commitment?.slice(0, 16)}` : anchored.errors.join("; "));

// 5. Four tamperings. Each one is refused, and the refusal is named, not just false.
async function tampering(name, entries) {
  const verdict = await verifyActionLogAnchor({ anchor, entries, did: principal.did, resolveKey });
  const detail = verdict.valid ? "accepted, which it should not be" : verdict.errors.join("; ");
  report.tamperings.push({ name, refused: verdict.valid === false, detail });
  if (verdict.valid === false) report.caught += 1;
  else report.missed += 1;
}

const rewritten = log.all().map((entry, index) => (index === 0 ? { ...entry, action: { resource: "treasury", action: "commit" } } : entry));
await tampering("an entry rewritten after the anchor", rewritten);
await tampering("the log shortened after the anchor", log.all().slice(0, 1));
const extended = [...log.all(), { action: SCOPE[0], actor: delegate.did, grant_hash: insideVerdict.claims.grant_hash, at: "2026-12-31T09:09:00.000Z", prev: log.head(), hash: "00" }];
await tampering("an entry added after the anchor", extended);

// A signature that is not the subject's: the same claims, signed by the delegate instead of the principal.
let foreignAnchorRefused = false;
let foreignDetail = "";
try {
  const foreign = await issueActionLogAnchor({ entries: log.all(), did: delegate.did, signer: delegate.signer, now: new Date("2026-12-31T09:08:00.000Z") });
  const verdict = await verifyActionLogAnchor({ anchor: foreign, entries: log.all(), did: principal.did, resolveKey });
  foreignAnchorRefused = verdict.valid === false;
  foreignDetail = verdict.errors.join("; ");
} catch (error) {
  foreignAnchorRefused = true;
  foreignDetail = error instanceof Error ? error.message : String(error);
}
report.tamperings.push({ name: "an anchor about another subject's log", refused: foreignAnchorRefused, detail: foreignDetail });
if (foreignAnchorRefused) report.caught += 1;
else report.missed += 1;

report.catch_rate = report.tamperings.length === 0 ? null : report.caught / report.tamperings.length;
report.not_measured = "a ledger the operator does not run, and a third party that orders the anchors: a script cannot supply either, so R-088 stays PARTIAL";

writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
process.exit(report.missed > 0 ? 1 : 0);
