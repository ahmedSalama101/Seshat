// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The page `npm run demo:two-owners` writes: one HTML file, no scripts, no fonts, no requests.
 *
 * It is a rendering of the run that just happened and nothing else. Every number here comes out
 * of the objects the run built, so a page that says 450.00 is a page whose receipt said 450.00.
 * The rule for editing it: if a value cannot be traced to the model, it does not belong on the
 * page.
 */

export interface LayerView {
  layer: string;
  present: boolean;
  trust: string;
  issuer: string | null;
}

export interface PassportView {
  label: string;
  owner: string;
  did: string;
  agentName: string;
  status: string;
  strength: string;
  strengthRule: string | null;
  headline: string;
  layers: LayerView[];
}

export interface CheckView {
  label: string;
  ok: boolean;
  detail: string;
}

export interface RunView {
  key: string;
  title: string;
  blurb: string;
  accepted: boolean;
  checks: CheckView[];
}

export interface PageModel {
  generatedAt: string;
  registryUrl: string;
  cast: { role: string; person: string; agent: string; did: string }[];
  price: { net: string; tax: string; total: string; currency: string; rate: string | null; label: string };
  agreement: { id: string; termsHash: string; task: string; deadline: string; client: string; worker: string };
  completion: { issuer: string; subject: string; outcome: string; quality: number | null };
  payment: {
    receiptId: string;
    amount: string;
    currency: string;
    rail: string;
    externalRef: string;
    coversPrice: boolean | null;
    priceTotal: string | null;
    trust: string | null;
    /** The record as one signature leaves it: a claim, named as one. */
    claim: { state: string; by: string[]; claimState: string | null; net: string | null } | null;
    /** The record as both signatures leave it: a shared fact. */
    settled: { state: string; settledBy: string | null; net: string | null } | null;
  };
  runs: RunView[];
  passports: PassportView[];
  cannotShow: string[];
  artifacts: { name: string; json: string }[];
}

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function shortDid(did: string | null): string {
  if (!did) return "none";
  return did.length > 30 ? `${did.slice(0, 16)}…${did.slice(-8)}` : did;
}

const LAYER_NAMES: Record<string, string> = {
  C1_core_identity: "C1 · identity",
  C2_technical_qualifications: "C2 · qualifications",
  C3_security_record: "C3 · security record",
  C4_economic_reputation: "C4 · economic reputation",
  C5_affiliations: "C5 · affiliations",
  C6_scientific_record: "C6 · scientific record",
  C7_live_operational: "C7 · live operational",
};

const CSS = `
:root{
  --ink:#12161c; --muted:#5a6572; --line:#e2e6ed; --bg:#f5f6f8; --card:#fff;
  --ok:#0f7b46; --ok-bg:#e7f4ec; --bad:#b3261e; --bad-bg:#fdecea; --accent:#1b4f8a;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);
  font:17px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:780px;margin:0 auto;padding:28px 20px 64px}
header h1{font-size:1.65rem;line-height:1.25;margin:0 0 10px;letter-spacing:-0.01em}
header p{margin:0 0 6px;color:var(--muted)}
.meta{font-size:.82rem;color:var(--muted);margin-top:14px}
h2{font-size:1.05rem;margin:38px 0 12px;letter-spacing:.01em}
h2 .sub{display:block;font-weight:400;font-size:.85rem;color:var(--muted);margin-top:4px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}
.card h3{margin:0 0 6px;font-size:1rem;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.blurb{margin:0 0 14px;color:var(--muted);font-size:.92rem}
.pill{font-size:.72rem;font-weight:700;letter-spacing:.06em;padding:4px 9px;border-radius:999px}
.pill.ok{background:var(--ok-bg);color:var(--ok)}
.pill.bad{background:var(--bad-bg);color:var(--bad)}
.checks{list-style:none;margin:0;padding:0}
.checks li{display:flex;gap:12px;padding:11px 0;border-top:1px solid var(--line)}
.checks li:first-child{border-top:0}
.mark{flex:0 0 22px;height:22px;border-radius:50%;font-size:.72rem;font-weight:700;
  display:flex;align-items:center;justify-content:center;margin-top:2px}
.mark.ok{background:var(--ok-bg);color:var(--ok)}
.mark.bad{background:var(--bad-bg);color:var(--bad)}
.checks strong{display:block;font-size:.95rem;font-weight:600}
.checks p{margin:3px 0 0;font-size:.85rem;color:var(--muted);word-break:break-word}
.person{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap;padding:10px 0;border-top:1px solid var(--line)}
.person:first-child{border-top:0}
.person .role{font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--accent);flex:0 0 78px}
.person .who{font-weight:600}
.person .did{font:0.78rem/1.4 var(--mono);color:var(--muted);word-break:break-all}
.layer{display:grid;grid-template-columns:1fr auto;grid-template-areas:"name trust" "issuer issuer";gap:4px 12px;padding:10px 0;border-top:1px solid var(--line)}
.layer .lname{grid-area:name;font-size:.9rem;font-weight:600}
.layer .lissuer{grid-area:issuer;font:0.76rem/1.4 var(--mono);color:var(--muted);word-break:break-all}
.layer .trust{grid-area:trust;justify-self:end;font-size:.74rem;font-weight:700;padding:3px 8px;border-radius:999px;background:#eef1f6;color:#3c4657;white-space:nowrap}
.layer .trust.role-attested{background:var(--ok-bg);color:var(--ok)}
.layer .trust.self-asserted{background:var(--bad-bg);color:var(--bad)}
@media(min-width:620px){
  .layer{grid-template-columns:1.1fr 1.6fr auto;grid-template-areas:"name issuer trust";align-items:center}
}
.money{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:4px}
.money div{background:var(--bg);border-radius:10px;padding:12px}
.money .k{font-size:.74rem;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.money .v{font:600 1.05rem/1.3 var(--mono);margin-top:4px}
.kv{padding:8px 0;border-top:1px solid var(--line);font-size:.9rem;word-break:break-word}
.kv:first-child{border-top:0}
.kv .k{color:var(--muted);font-size:.8rem;display:block}
.kv .v{font-family:var(--mono);font-size:.82rem}
ul.plain{margin:0;padding-left:20px;color:var(--muted);font-size:.92rem}
ul.plain li{margin:9px 0}
details{margin:10px 0;border:1px solid var(--line);border-radius:10px;background:var(--card)}
details summary{cursor:pointer;padding:12px 16px;font-size:.88rem;font-weight:600}
details pre{margin:0;padding:0 16px 16px;overflow-x:auto;font:0.74rem/1.5 var(--mono);color:#2a3340}
footer{margin-top:44px;font-size:.8rem;color:var(--muted)}
`;

function layerRow(layer: LayerView): string {
  const name = LAYER_NAMES[layer.layer] ?? layer.layer;
  const trust = layer.present ? layer.trust : "absent";
  const issuer = layer.present ? `<div class="lissuer">${esc(shortDid(layer.issuer))}</div>` : "";
  return `<div class="layer">
      <div class="lname">${esc(name)}</div>
      ${issuer}
      <div class="trust ${esc(trust)}">${esc(trust)}</div>
    </div>`;
}

function passportCard(view: PassportView): string {
  return `<div class="card">
    <h3>${esc(view.label)} <span class="pill ${view.strength === "strong" ? "ok" : ""}">${esc(view.strength)}</span></h3>
    <p class="blurb">${esc(view.owner)} · ${esc(view.agentName)} · ${esc(view.status)}</p>
    <div class="kv"><span class="k">DID</span><span class="v">${esc(view.did)}</span></div>
    ${view.layers.map(layerRow).join("\n    ")}
  </div>`;
}

function runCard(run: RunView): string {
  return `<div class="card">
    <h3>${esc(run.title)} <span class="pill ${run.accepted ? "ok" : "bad"}">${run.accepted ? "ACCEPTED" : "REFUSED"}</span></h3>
    <p class="blurb">${esc(run.blurb)}</p>
    <ul class="checks">
    ${run.checks
      .map(
        (check) => `<li>
        <span class="mark ${check.ok ? "ok" : "bad"}">${check.ok ? "ok" : "no"}</span>
        <div><strong>${esc(check.label)}</strong><p>${esc(check.detail)}</p></div>
      </li>`,
      )
      .join("\n      ")}
    </ul>
  </div>`;
}

export function renderPage(model: PageModel): string {
  const honest = model.runs[0];
  const money = model.price;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Two agents, two people, one agreement · Seshat</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Two agents, two people, one agreement</h1>
    <p>Two owners who have never met let their agents strike a small bargain. A third party who knows neither of them reads the files and decides whether to believe it.</p>
    <p class="meta">Produced by <code>npm run demo:two-owners</code> on ${esc(model.generatedAt)}. Every value on this page came out of that run.</p>
  </header>

  <h2>The people<span class="sub">Two owners, their agents, and a verifier with no account anywhere.</span></h2>
  <div class="card">
    ${model.cast
      .map(
        (person) => `<div class="person">
      <span class="role">${esc(person.role)}</span>
      <span class="who">${esc(person.person)}</span>
      <span class="did">${esc(person.agent)}${person.did ? ` · ${esc(person.did)}` : ""}</span>
    </div>`,
      )
      .join("\n    ")}
  </div>

  <h2>What the stranger concluded<span class="sub">The same seven checks run three times: once honestly, twice with one thing broken.</span></h2>
  ${model.runs.map(runCard).join("\n  ")}

  <h2>The two passports<span class="sub">Seven layers exist; these two carry four. The trust of each comes from who signed it, never from what it says about itself.</span></h2>
  ${model.passports.map(passportCard).join("\n  ")}

  <h2>The money<span class="sub">A price that says what it includes, and a receipt that says what moved on a rail that is simulated.</span></h2>
  <div class="card">
    <div class="money">
      <div><div class="k">Net</div><div class="v">${esc(money.net)} ${esc(money.currency)}</div></div>
      <div><div class="k">${esc(money.label)}${money.rate ? ` ${esc(money.rate)}%` : ""}</div><div class="v">${esc(money.tax)} ${esc(money.currency)}</div></div>
      <div><div class="k">Total owed</div><div class="v">${esc(money.total)} ${esc(money.currency)}</div></div>
      <div><div class="k">Receipt says</div><div class="v">${esc(model.payment.amount)} ${esc(model.payment.currency)}</div></div>
    </div>
    <div class="kv"><span class="k">Rail</span><span class="v">${esc(model.payment.rail)} · ${esc(model.payment.externalRef)}</span></div>
    <p class="blurb" style="margin:10px 0 0">The rail is simulated: no money moved, and the receipt is a signed statement about a transfer rather than a transfer. This page is the demonstration, and its rail is illustrative; the studio is the page that pays on a real one.</p>
    <div class="kv"><span class="k">Receipt</span><span class="v">${esc(model.payment.receiptId)}</span></div>
    <div class="kv"><span class="k">Signed by</span><span class="v">the client, with its assertion key · ${esc(model.payment.trust ?? "peer-attested")}</span></div>
    <p class="blurb" style="margin:14px 0 0"><strong>The same receipt, read two ways.</strong> A signature can honestly carry what its signer did, not that the other party agreed. So the payment record says <em>paid</em> only when both parties signed, or a rail this verifier was configured with signed; on one signature it says the record is a claim, and whose.</p>
    <div class="kv"><span class="k">One signature</span><span class="v">${model.payment.claim === null ? "no record" : `${esc(model.payment.claim.state)}${model.payment.claim.claimState ? `: ${esc(model.payment.claim.claimState)} by the ${esc(model.payment.claim.by.join(" and the "))}` : ""}${model.payment.claim.net ? `, net ${esc(model.payment.claim.net)} ${esc(model.payment.currency)}` : ""} · not settled, because only one side signed`}</span></div>
    <div class="kv"><span class="k">Both signatures</span><span class="v">${model.payment.settled === null ? "no record" : `${esc(model.payment.settled.state)}${model.payment.settled.settledBy ? `, settled by the ${esc(model.payment.settled.settledBy === "rail" ? "rail" : "two parties")}` : ""}${model.payment.settled.net ? `, net ${esc(model.payment.settled.net)} ${esc(model.payment.currency)}` : ""}`}</span></div>
  </div>

  <h2>The agreement<span class="sub">Both parties signed these exact terms; the id is derived from them, so it cannot point at other terms.</span></h2>
  <div class="card">
    <div class="kv"><span class="k">Task</span><span class="v">${esc(model.agreement.task)}</span></div>
    <div class="kv"><span class="k">Agreement id</span><span class="v">${esc(model.agreement.id)}</span></div>
    <div class="kv"><span class="k">Terms hash</span><span class="v">${esc(model.agreement.termsHash)}</span></div>
    <div class="kv"><span class="k">Deadline</span><span class="v">${esc(model.agreement.deadline)}</span></div>
    <div class="kv"><span class="k">Client</span><span class="v">${esc(model.agreement.client)}</span></div>
    <div class="kv"><span class="k">Worker</span><span class="v">${esc(model.agreement.worker)}</span></div>
  </div>

  <h2>What this demo cannot show<span class="sub">The list a sceptical reader asks for first.</span></h2>
  <div class="card">
    <ul class="plain">
      ${model.cannotShow.map((line) => `<li>${esc(line)}</li>`).join("\n      ")}
    </ul>
  </div>

  <h2>The files<span class="sub">The exact bytes the verdicts were computed from.</span></h2>
  ${model.artifacts
    .map(
      (artifact) => `<details>
    <summary>${esc(artifact.name)}</summary>
    <pre>${esc(artifact.json)}</pre>
  </details>`,
    )
    .join("\n  ")}

  <footer>
    Registry: ${esc(model.registryUrl)} — started by the demo on this machine and stopped when it ended.
    The page is one static file: it makes no requests and runs no scripts.
  </footer>
</div>
</body>
</html>
`;
}
