// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The two pages: the workbench a person taps through, and the verdict a stranger opens.
 *
 * Both are one HTML file each, with no scripts, no fonts and no requests: the phone's own browser
 * renders them and nothing else runs. Every number comes out of `state.ts`, which got it from the
 * library, so a page that says 450.00 is a page whose receipt said 450.00.
 *
 * The rules for editing: if a value cannot be traced to the model, it does not belong on the page;
 * and if something is simulated, the screen that shows it says so in the same breath. The payment rail
 * is not one of those things: the page holds no key, and it reads the chain before it records a
 * payment.
 */

import type { ArtifactView, CheckView, PaymentView, PersonView, StudioView, TermsView, VerdictView } from "./state.js";

const LAYER_NAMES: Record<string, string> = {
  C1_core_identity: "C1 · identity",
  C2_technical_qualifications: "C2 · qualifications",
  C3_security_record: "C3 · security record",
  C4_economic_reputation: "C4 · economic reputation",
  C5_affiliations: "C5 · affiliations",
  C6_scientific_record: "C6 · scientific record",
  C7_live_operational: "C7 · live operational",
};

const STEP_TITLES = [
  "A passport",
  "A spending limit",
  "Terms you both sign",
  "The work is done",
  "The payment",
  "A link for a stranger",
];

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function shortDid(did: string | null): string {
  if (!did) return "none";
  return did.length > 26 ? `${did.slice(0, 14)}…${did.slice(-6)}` : did;
}

function readableDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

const CSS = `
:root{
  --ink:#12161c; --muted:#5a6572; --line:#e2e6ed; --bg:#f5f6f8; --card:#fff;
  --ok:#0f7b46; --ok-bg:#e7f4ec; --bad:#b3261e; --bad-bg:#fdecea; --accent:#1b4f8a;
  --accent-ink:#ffffff; --soft:#eef1f6;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);
  font:17px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:720px;margin:0 auto;padding:18px 16px 56px}
.brand{font-size:.74rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--accent)}
h1{font-size:1.55rem;line-height:1.22;margin:8px 0 10px;letter-spacing:-0.01em}
.lede{margin:0;color:var(--muted);font-size:.95rem}
.progress{margin:18px 0 6px;display:flex;align-items:center;gap:10px}
.progress .bar{flex:1;height:5px;border-radius:999px;background:var(--line);overflow:hidden}
.progress .bar span{display:block;height:100%;background:var(--accent);border-radius:999px}
.progress .label{font-size:.78rem;font-weight:700;letter-spacing:.05em;color:var(--muted);white-space:nowrap}
h2{font-size:1.02rem;margin:26px 0 10px}
h2 .sub{display:block;font-weight:400;font-size:.84rem;color:var(--muted);margin-top:3px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}
.card > :first-child{margin-top:0}
.card > :last-child{margin-bottom:0}
.blurb{margin:0 0 12px;color:var(--muted);font-size:.9rem}
.pill{font-size:.7rem;font-weight:700;letter-spacing:.06em;padding:3px 8px;border-radius:999px;background:var(--soft);color:#3c4657;white-space:nowrap}
.pill.ok{background:var(--ok-bg);color:var(--ok)}
.pill.bad{background:var(--bad-bg);color:var(--bad)}
.pill.role-attested{background:var(--ok-bg);color:var(--ok)}
.pill.self-asserted{background:var(--bad-bg);color:var(--bad)}
.pill.peer-attested{background:#fff5e0;color:#8a5a00}

/* one step at a time: the phone shows what is done, what is next, and nothing else */
.step{border:1px solid var(--line);border-radius:14px;background:var(--card);margin:12px 0;overflow:hidden}
.step.current{border-color:#c9d6e6;box-shadow:0 1px 0 rgba(18,22,28,.04)}
.step.locked{background:#fbfbfc}
.step > summary{list-style:none;cursor:pointer;display:flex;gap:12px;align-items:flex-start;
  padding:15px 16px;min-height:56px}
.step > summary::-webkit-details-marker{display:none}
.step .num{flex:0 0 26px;height:26px;border-radius:50%;display:flex;align-items:center;justify-content:center;
  font-size:.78rem;font-weight:700;background:var(--soft);color:#3c4657;margin-top:1px}
.step.done .num{background:var(--ok-bg);color:var(--ok)}
.step.current .num{background:var(--accent);color:var(--accent-ink)}
.step .head{flex:1;min-width:0}
.step .title{display:block;font-weight:600;font-size:.98rem}
.step .fact{display:block;font-size:.84rem;color:var(--muted);margin-top:3px;word-break:break-word}
.step.locked .title,.step.locked .fact{color:#8b95a3}
.step .body{padding:0 16px 16px}
.step .body > :first-child{margin-top:0}
.step .chev{font-size:.8rem;color:#8b95a3;margin-top:3px}

/* the one thing to tap */
form{margin:0}
.field{margin:0 0 12px}
.field label{display:block;font-size:.82rem;font-weight:600;color:#3c4657;margin-bottom:6px}
input[type=text],input[type=number],textarea,select{
  width:100%;min-height:52px;padding:12px 14px;font-size:17px;font-family:inherit;color:var(--ink);
  background:#fff;border:1px solid #ccd3dd;border-radius:12px;appearance:none}
textarea{min-height:74px;resize:vertical;line-height:1.45}
input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:var(--accent)}
.row{display:grid;grid-template-columns:1fr 96px;gap:10px}
button{width:100%;min-height:52px;padding:13px 18px;font-size:17px;font-weight:600;font-family:inherit;
  color:var(--accent-ink);background:var(--accent);border:0;border-radius:12px;cursor:pointer}
button:active{transform:translateY(1px)}
button.secondary{background:#fff;color:var(--accent);border:1px solid #c9d6e6}
button.quiet{background:#fff;color:var(--muted);border:1px solid var(--line);font-weight:500}
.hint{margin:8px 0 0;font-size:.82rem;color:var(--muted)}
.hint.strong{color:#8a5a00}

/* facts, checks and money */
.kv{padding:9px 0;border-top:1px solid var(--line);font-size:.9rem;word-break:break-word}
.kv:first-child{border-top:0}
.kv .k{display:block;color:var(--muted);font-size:.78rem;letter-spacing:.02em}
.kv .v{font-family:var(--mono);font-size:.82rem;word-break:break-all}
.kv .v.plain{font-family:inherit;font-size:.9rem;line-height:1.5;word-break:normal}
.money{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.money div{background:var(--bg);border-radius:10px;padding:10px 12px}
.money .k{font-size:.7rem;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.money .v{font:600 1rem/1.3 var(--mono);margin-top:3px}
.checks{list-style:none;margin:0;padding:0}
.checks li{display:flex;gap:11px;padding:11px 0;border-top:1px solid var(--line)}
.checks li:first-child{border-top:0}
.mark{flex:0 0 22px;height:22px;border-radius:50%;font-size:.7rem;font-weight:700;
  display:flex;align-items:center;justify-content:center;margin-top:2px}
.mark.ok{background:var(--ok-bg);color:var(--ok)}
.mark.bad{background:var(--bad-bg);color:var(--bad)}
.checks strong{display:block;font-size:.93rem;font-weight:600}
.checks p{margin:3px 0 0;font-size:.83rem;color:var(--muted);word-break:break-word}
.refused{background:var(--bad-bg);border-radius:12px;padding:12px 14px;margin:12px 0 0}
.refused .k{font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--bad)}
.refused p{margin:6px 0 0;font-size:.86rem;color:#6d211c;word-break:break-word}
.note{background:var(--soft);border-radius:12px;padding:12px 14px;margin:12px 0 0;font-size:.86rem;color:#3c4657}
.note b{font-weight:600}
.answer{display:flex;gap:10px;align-items:center;margin:12px 0 0;padding:12px 14px;border-radius:12px;font-size:.88rem}
.answer.yes{background:var(--ok-bg);color:#0b5c34}
.answer.no{background:var(--bad-bg);color:#7d1d17}
.answer .who{font-weight:700;white-space:nowrap}
.linkbox{font-family:var(--mono);font-size:.8rem;word-break:break-all;background:var(--bg);
  border:1px dashed #c9d6e6;border-radius:12px;padding:12px 14px;margin:12px 0}
a.open{display:block;text-align:center;text-decoration:none;min-height:52px;line-height:26px;
  padding:13px 18px;border-radius:12px;background:#fff;border:1px solid #c9d6e6;color:var(--accent);font-weight:600}
.handoff{border:1px dashed #c9d6e6;border-radius:12px;padding:14px;margin:12px 0;background:#fbfcfe}
.handoff .k{font-size:.72rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--accent)}
.handoff p{margin:6px 0 12px;font-size:.88rem;color:#3c4657}
details.files{margin:10px 0;border:1px solid var(--line);border-radius:12px;background:var(--card)}
details.files summary{cursor:pointer;padding:14px 16px;min-height:48px;font-size:.86rem;font-weight:600}
details.files pre{margin:0;padding:0 16px 16px;overflow-x:auto;font:0.72rem/1.5 var(--mono);color:#2a3340}
ul.plain{margin:0;padding-left:19px;color:var(--muted);font-size:.9rem}
ul.plain li{margin:9px 0}
.person{display:flex;gap:9px;align-items:baseline;flex-wrap:wrap;padding:9px 0;border-top:1px solid var(--line)}
.person:first-child{border-top:0}
.person .role{font-size:.68rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--accent);flex:0 0 68px}
.person .who{font-weight:600}
.person .did{font:0.75rem/1.4 var(--mono);color:var(--muted);word-break:break-all}
.layer{display:grid;grid-template-columns:1fr auto;gap:3px 10px;padding:9px 0;border-top:1px solid var(--line)}
.layer .lname{font-size:.87rem;font-weight:600}
.layer .lissuer{grid-column:1/-1;font:0.72rem/1.4 var(--mono);color:var(--muted);word-break:break-all}
.layer .trust{justify-self:end;font-size:.7rem;font-weight:700;padding:3px 8px;border-radius:999px;background:var(--soft);color:#3c4657;white-space:nowrap}
footer{margin-top:34px;font-size:.78rem;color:var(--muted);line-height:1.6}
footer code{font-family:var(--mono);font-size:.76rem;word-break:break-all}
@media(min-width:640px){
  .wrap{padding:28px 20px 64px}
  h1{font-size:1.8rem}
}
`;

function pill(text: string, kind = ""): string {
  return `<span class="pill ${esc(kind)}">${esc(text)}</span>`;
}

function trustPill(trust: string): string {
  return `<span class="pill ${esc(trust)}">${esc(trust)}</span>`;
}

function personRow(person: PersonView, label: string): string {
  return `<div class="person">
      <span class="role">${esc(label)}</span>
      <span class="who">${esc(person.agentName)}</span>
      <span class="did">${esc(person.did)}</span>
    </div>`;
}

/** The last few characters of a long identifier, which is what a person compares by eye. */
function tail(value: string | null, length = 8): string {
  if (!value) return "none";
  return value.length > length ? `…${value.slice(-length)}` : value;
}

function layerRows(person: PersonView): string {
  return person.layers
    .filter((layer) => layer.present || layer.layer.startsWith("C1") || layer.layer.startsWith("C2") || layer.layer.startsWith("C3") || layer.layer.startsWith("C4"))
    .map(
      (layer) => `<div class="layer">
        <div class="lname">${esc(LAYER_NAMES[layer.layer] ?? layer.layer)}</div>
        <div class="trust">${esc(layer.present ? layer.trust : "absent")}</div>
        ${layer.present ? `<div class="lissuer">signed by ${esc(shortDid(layer.issuer))}</div>` : ""}
      </div>`,
    )
    .join("\n      ");
}

function checkList(checks: CheckView[]): string {
  return `<ul class="checks">
    ${checks
      .map(
        (check) => `<li>
        <span class="mark ${check.ok ? "ok" : "bad"}">${check.ok ? "ok" : "no"}</span>
        <div><strong>${esc(check.label)}</strong><p>${esc(check.detail)}</p></div>
      </li>`,
      )
      .join("\n    ")}
  </ul>`;
}

function artifactsBlock(artifacts: ArtifactView[]): string {
  if (artifacts.length === 0) return "";
  return artifacts
    .map(
      (artifact) => `<details class="files">
      <summary>${esc(artifact.name)}</summary>
      <pre>${esc(artifact.json)}</pre>
    </details>`,
    )
    .join("\n    ");
}

function cannotShowBlock(lines: string[]): string {
  return `<div class="card">
    <ul class="plain">
      ${lines.map((line) => `<li>${esc(line)}</li>`).join("\n      ")}
    </ul>
  </div>`;
}

/** The money, read two ways: what one signature says, and what two make shared. */
function paymentBlock(payment: PaymentView): string {
  const claim = payment.claim;
  const settledBy = payment.settled?.settledBy ?? null;
  const settled = payment.settled;
  // "Paid" and "Owed" against the price, never "net": the terms block above already uses "net" for
  // net of tax, and a receipt's net is net of reversals. Two meanings on one screen is a reader
  // deciding one of the numbers is wrong.
  return `<div class="money">
      <div><div class="k">Paid</div><div class="v">${esc(payment.amount)} ${esc(payment.currency)}</div></div>
      <div><div class="k">Owed</div><div class="v">${esc(payment.priceTotal ?? "?")} ${esc(payment.currency)}</div></div>
      ${payment.reversed === null ? "" : `<div><div class="k">Reversals</div><div class="v">${esc(payment.reversed)} ${esc(payment.currency)}</div></div>`}
    </div>
    <div class="kv"><span class="k">Rail</span><span class="v">${esc(payment.rail)} · ${esc(payment.externalRef)}</span></div>
    <p class="hint strong" style="margin-top:10px">${payment.settled?.settledBy === "rail"
      ? "This page read the transfer on the chain itself: the amount, and both addresses, against the wallet it was configured with. The chain names no DID, so which address is whose is this page's own claim."
      : "Nothing here has been read from a chain yet: the receipt is a signed statement about a transfer, not the transfer."}</p>
    <div class="kv"><span class="k">Receipt</span><span class="v">${esc(shortDid(payment.receiptId))}</span></div>
    <div class="kv"><span class="k">Signatures on it</span><span class="v plain">${payment.signatures}</span></div>
    <div class="kv"><span class="k">${settledBy === "rail" ? "The rail spoke" : "One signature"}</span><span class="v plain">${
      settledBy === "rail"
        ? `${esc(settled?.state ?? "?")}, settled by the rail on one signature, ${esc(settled?.net ?? "?")} ${esc(payment.currency)} after reversals · the worker has not signed, and does not have to for the money to have moved`
        : claim
          ? `${esc(claim.state)}: claimed by the ${esc(claim.by.join(" and the "))}, ${esc(claim.net)} ${esc(payment.currency)} after reversals · not settled, because only one side signed`
          : "no record"
    }</span></div>
    <div class="kv"><span class="k">Both signatures</span><span class="v plain">${
      settledBy === "both-parties"
        ? `${esc(settled?.state ?? "?")}, settled by both parties, ${esc(settled?.net ?? "?")} ${esc(payment.currency)} after reversals`
        : settledBy === "rail"
          ? "the payee's signature adds agreement, not the fact of the payment"
          : "not yet: the worker has not signed"
    }</span></div>`;
}

function termsBlock(terms: TermsView): string {
  return `<div class="money">
      <div><div class="k">Net</div><div class="v">${esc(terms.price.net)} ${esc(terms.currency)}</div></div>
      <div><div class="k">${esc(terms.price.treatment === "inclusive" && terms.price.rate ? `VAT ${terms.price.rate}%` : "Tax")}</div><div class="v">${esc(terms.price.tax)} ${esc(terms.currency)}</div></div>
    </div>
    <div class="kv"><span class="k">Total owed</span><span class="v">${esc(terms.price.total)} ${esc(terms.currency)}</span></div>
    <div class="kv"><span class="k">Deadline</span><span class="v">${esc(readableDate(terms.deadline))}</span></div>
    <div class="kv"><span class="k">Agreement id, derived from the terms</span><span class="v">${esc(terms.agreementId)}</span></div>
    <div class="kv"><span class="k">Terms hash</span><span class="v">${esc(terms.termsHash)}</span></div>`;
}

function stepShell(
  number: number,
  state: "done" | "current" | "locked",
  title: string,
  fact: string,
  body: string,
  open = false,
): string {
  const head = `<span class="num">${state === "done" ? "✓" : number}</span>
      <span class="head"><span class="title">${esc(title)}</span>${
        fact ? `<span class="fact">${esc(fact)}</span>` : ""
      }</span>${state === "done" ? `<span class="chev">${open ? "hide" : "show"}</span>` : ""}`;
  if (state === "done") {
    // The step just finished stays open: the answer to what you tapped is on it.
    return `<details class="step done" id="step-${number}"${open ? " open" : ""}><summary>${head}</summary><div class="body">${body}</div></details>`;
  }
  return `<div class="step ${state}" id="step-${number}"><div style="display:flex;gap:12px;align-items:flex-start;padding:15px 16px">${head}</div>${
    state === "current" ? `<div class="body">${body}</div>` : ""
  }</div>`;
}

function stepOneBody(view: StudioView): string {
  if (!view.you) {
    return `<p class="blurb">Your agent's keys are generated here, on this machine, and the private halves never leave it. The passport is what the agent shows anyone who asks who it is.</p>
      <form method="post" action="/passport">
        <button type="submit">Create my passport</button>
      </form>
      <p class="hint">Takes a second. It reserves one revocation bit, the switch that can cancel this passport later, with a registry this page started, and registers the passport there.</p>`;
  }
  const you = view.you;
  return `<div class="person">
      <span class="role">Agent</span>
      <span class="who">${esc(you.agentName)}</span>
      <span class="did">${esc(you.did)}</span>
    </div>
    <div class="kv"><span class="k">Verdict on the passport</span><span class="v plain">${esc(you.status ?? "?")} · ${esc(you.strength ?? "?")} · ${you.layers.filter((layer) => layer.present).length} layers · ${esc(you.revocation)}</span></div>
    ${layerRows(you)}
    <p class="hint">The verdict says ${esc(you.strength ?? "?")}: C1 is the agent's own word about itself, and C2 is not there yet. The next step is what changes that.</p>
    <p class="hint">Mishkat is the agent. The wire format names agents, not people, so the DID is the only identity here: the name on the screen is a label for you.</p>`;
}

function stepTwoBody(view: StudioView): string {
  if (!view.limit) {
    return `<p class="blurb">A passport says nothing about money until someone else signs a capability into it. The guild signs this one, and C2 is the layer the protocol gives the guild: your agent cannot widen its own limit.</p>
      <form method="post" action="/limit">
        <div class="field row">
          <div>
            <label for="amount">Most it may pay</label>
            <input id="amount" name="amount" type="text" inputmode="decimal" value="500.00" autocomplete="off">
          </div>
          <div>
            <label for="currency">Currency</label>
            <input id="currency" name="currency" type="text" value="EUR" autocomplete="off" maxlength="3">
          </div>
        </div>
        <button type="submit">Issue the limit</button>
      </form>
      <p class="hint">The layer carries <code>payments.pay</code> up to this amount. Your passport keeps its DID and gains a layer.</p>`;
  }
  const limit = view.limit;
  const answer = view.limitAsk;
  return `<div class="kv"><span class="k">What the passport allows</span><span class="v plain">payments.pay up to ${esc(limit.amount)} ${esc(limit.currency)}, signed by the guild</span></div>
    <p class="blurb" style="margin-top:12px">Ask it for an amount. The answer comes from the passport's own stated limit, not from this page.</p>
    <form method="post" action="/limit/ask">
      <div class="field">
        <label for="ask">An amount to try</label>
        <input id="ask" name="value" type="text" inputmode="decimal" value="600.00" autocomplete="off">
      </div>
      <button type="submit" class="secondary">Ask the passport</button>
    </form>
    ${
      answer
        ? `<div class="answer ${answer.allowed ? "yes" : "no"}"><span class="who">${answer.allowed ? "Allowed" : "Refused"}</span><span>${esc(answer.detail)}</span></div>`
        : ""
    }
    <p class="hint">Try 600 and then 450: the same passport answers both, and the limit decides.</p>
    <p class="hint">The passport is ${esc(view.you?.strength ?? "?")} now${view.you?.strength === "strong" ? ": someone other than the agent signed a layer, which is the whole difference" : ": the guild's signature on C2 is what a strong passport needs"}.</p>`;
}

function stepThreeBody(view: StudioView): string {
  const limit = view.limit;
  if (!view.terms) {
    return `<p class="blurb">Write the job once. Both people sign these exact bytes, and the agreement id is derived from them, so it cannot point at other terms later.</p>
      <form method="post" action="/terms">
        <div class="field">
          <label for="title">The job</label>
          <input id="title" name="title" type="text" value="Translate a 4-page product sheet, Arabic into English" autocomplete="off">
        </div>
        <div class="field">
          <label for="description">What counts as done</label>
          <textarea id="description" name="description">Keep the brand names, the units and the disclaimers exactly as written.</textarea>
        </div>
        <div class="field row">
          <div>
            <label for="price">Price</label>
            <input id="price" name="price" type="text" inputmode="decimal" value="450.00" autocomplete="off">
          </div>
          <div>
            <label for="days">Days</label>
            <input id="days" name="days" type="text" inputmode="numeric" value="3" autocomplete="off">
          </div>
        </div>
        <button type="submit">Write the terms</button>
      </form>
      <p class="hint">The price has to fit inside the limit${limit ? ` of ${esc(limit.amount)} ${esc(limit.currency)}` : ""}. If it does not, the agent refuses, and the page tells you which rule refused it.</p>`;
  }
  const terms = view.terms;
  let signing: string;
  if (terms.bothSigned) {
    signing = `<div class="answer yes"><span class="who">Signed by both</span><span>Two signatures over the same bytes. The agreement verifies.</span></div>`;
  } else if (!terms.signedByYou) {
    signing = `<form method="post" action="/sign/you">
        <button type="submit">Sign these terms</button>
      </form>
      <p class="hint">Your agent signs with its assertion key, the key it makes commitments with. One signature is not an agreement, and the page will show the verifier refusing it.</p>`;
  } else {
    signing = `<div class="refused">
        <span class="k">One signature is not an agreement</span>
        <p>The verifier refuses it: ${esc(terms.halfSignedDetail ?? "the other party has not signed")}</p>
      </div>
      <div class="handoff">
        <span class="k">Hand the phone over</span>
        <p>Nadia has her own agent and her own keys. On a real deployment she would sign on her own phone; here she signs on this one, and the signature is just as real.</p>
        <form method="post" action="/sign/them">
          <button type="submit">Nadia signs</button>
        </form>
      </div>`;
  }
  return `<div class="kv"><span class="k">The job</span><span class="v">${esc(terms.title)}</span></div>
    ${termsBlock(terms)}
    <div class="kv"><span class="k">Signed by</span><span class="v plain">${terms.signedByYou ? "you" : "nobody yet"}${terms.signedByThem ? " and Nadia" : ""}</span></div>
    <div style="margin-top:14px">${signing}</div>`;
}

function stepFourBody(view: StudioView): string {
  const attestation = view.attestation;
  const refused = attestation?.selfRefusal
    ? `<div class="refused">
        <span class="k">Tawq tried to vouch for itself, and was refused</span>
        <p>${esc(attestation.selfRefusal)}</p>
        ${attestation.selfRefusalRaw ? `<p style="margin-top:8px;font-family:var(--mono);font-size:.72rem;word-break:break-all;opacity:.85">the library's words: ${esc(attestation.selfRefusalRaw)}</p>` : ""}
      </div>`
    : "";
  if (!attestation?.issued) {
    return `<p class="blurb">The client says the work is done. Only the client can: a worker vouching for its own work is exactly what this protocol is built to catch.</p>
      <form method="post" action="/attest">
        <button type="submit">Mishkat says the work is done</button>
      </form>
      <form method="post" action="/attest/self" style="margin-top:10px">
        <button type="submit" class="quiet">Try to let Tawq vouch for itself</button>
      </form>
      <p class="hint">The second button is supposed to fail. It is here so you can watch it fail.</p>
      ${refused}`;
  }
  return `<div class="kv"><span class="k">Attested by</span><span class="v plain">${esc(view.you?.agentName ?? "the client")}, about ${esc(view.them?.agentName ?? "the worker")} · ${esc(attestation.trust ?? "?")}</span></div>
    <div class="kv"><span class="k">Outcome</span><span class="v plain">${esc(attestation.outcome ?? "?")} · quality ${attestation.quality ?? "?"}</span></div>
    <div class="kv"><span class="k">Is it the client's statement about the worker?</span><span class="v plain">${attestation.issuerIsClient && attestation.subjectIsWorker ? "yes" : "no"}</span></div>
    <p class="hint">Peer-attested means another party said it, not an authority: a client is not the registry, so this can never become C4. ${esc(view.them?.agentName ?? "Tawq")}'s passport now carries ${view.them?.work?.valid ?? 0} verified completion. Its strength, read from the verdict before and after: ${esc(attestation.strengthBefore ?? "?")} then ${esc(attestation.strengthAfter ?? "?")}.</p>
    ${refused}`;
}

function stepFiveBody(view: StudioView): string {
  const payment = view.payment;
  const step = view.paymentStep;
  if (!payment) {
    // Nothing has been paid yet. What the page can say depends on whether it was given a wallet: with
    // one it says exactly what to pay and where, and takes the transaction back; without one it says
    // what to set, because a page that cannot take a payment must not pretend it did.
    if (!step.request) {
      return `<p class="blurb">This page has no wallet, so it cannot take a payment. Nothing moves until one is configured.</p>
        <p class="hint">${esc(step.refusal ?? "")}</p>`;
    }
    const tax = view.price?.taxLine === null
      ? `<p class="hint">No tax line on this job: the price is in ${esc(step.request.currency)} and nothing here converts a fiat amount into a token amount. The two-owners demo is where the VAT mechanics are shown.</p>`
      : "";
    return `<p class="blurb">Pay from your own wallet. This page never holds the key: it tells you what to pay, and then reads the chain to check that you paid it.</p>
      ${tax}
      <div class="kv"><span class="k">Pay</span><span class="v plain">${esc(step.request.amount)} ${esc(step.request.currency)}</span></div>
      <div class="kv"><span class="k">To</span><span class="v plain">${esc(step.request.address)}</span></div>
      <div class="kv"><span class="k">Rail</span><span class="v plain">${esc(step.request.rail)}</span></div>
      <div class="kv"><span class="k">This page may take</span><span class="v plain">up to ${esc(step.request.cap)} ${esc(step.request.currency)} in one payment</span></div>
      <form method="post" action="/pay/settle" style="margin-top:14px">
        <label for="transaction">The transaction your wallet shows</label>
        <input id="transaction" name="transaction" placeholder="0x…" autocomplete="off" spellcheck="false">
        <button type="submit">Check that I paid</button>
      </form>
      <p class="hint">Nothing is recorded until the transfer is read from the chain and matches this job: the amount exactly, from your address to Nadia's.</p>`;
  }
  const settledBy = payment.settled?.settledBy ?? null;
  const coSign = payment.settled
    ? ""
    : `<form method="post" action="/pay/agree" style="margin-top:14px">
        <button type="submit">Nadia agrees the money arrived</button>
      </form>
      <p class="hint">${settledBy === "rail"
        ? "The rail spoke: this page read the transfer on the chain, so the record is already a shared fact. Nadia's signature adds her agreement, not the fact of the payment."
        : "One signature is the client's word. Two make the record a shared fact, and the block above changes from a claim to a settlement."}</p>`;
  // The checks the verdict came from, on the page: a reader deciding whether to trust the block above
  // should see what was compared rather than a summary of it.
  const railChecks = step.checks.length === 0
    ? ""
    : `<div class="kv"><span class="k">Read from the chain</span><span class="v plain">${step.checks
        .map((entry) => `${esc(entry.id)}: ${esc(entry.status)} · ${esc(entry.detail)}`)
        .join("<br>")}</span></div>`;
  return `${paymentBlock(payment)}${railChecks}${coSign}`;
}

function stepSixBody(view: StudioView): string {
  if (!view.shareToken) {
    return `<p class="blurb">The job is finished and settled. A link hands the files to someone who was not there.</p>
      <form method="post" action="/share">
        <button type="submit">Make the link</button>
      </form>
      <p class="hint">The page it opens runs every check again, from the files, for a reader who trusts neither party.</p>`;
  }
  const url = view.shareUrl ?? "";
  return `<div class="linkbox">${esc(url)}</div>
    <a class="open" href="${esc(url)}">Open the stranger's page</a>
    <p class="hint">It opens for anyone who can reach this machine, and for nobody else. Nothing is published to the internet.</p>`;
}

export function renderStudio(view: StudioView, error: string | null): string {
  const step = view.step;
  const facts: string[] = [
    view.you ? `${view.you.agentName} · ${shortDid(view.you.did)} · ${view.you.strength ?? "?"}` : "",
    view.limit ? `May pay up to ${view.limit.amount} ${view.limit.currency}` : "",
    view.terms
      ? `${view.terms.title} · ${view.terms.price.total} ${view.terms.currency} · ${view.terms.bothSigned ? "signed by both" : view.terms.signedByYou ? "you signed" : "not signed"}`
      : "",
    view.attestation?.issued
      ? `${view.you?.agentName ?? "The client"} says ${view.them?.agentName ?? "the worker"} completed it · ${view.attestation.trust ?? ""}`
      : "",
    view.payment
      ? `${view.payment.settled?.settledBy === "rail" ? "Settled by the rail" : view.payment.settled ? "Settled by both parties" : "One signature: a claim"} · ${view.payment.amount} ${view.payment.currency}`
      : "",
    view.shareToken ? "Anyone who can reach this machine" : "",
  ];
  const bodies = [
    () => stepOneBody(view),
    () => stepTwoBody(view),
    () => stepThreeBody(view),
    () => stepFourBody(view),
    () => stepFiveBody(view),
    () => stepSixBody(view),
  ];
  const steps = STEP_TITLES.map((title, index) => {
    const number = index + 1;
    const state: "done" | "current" | "locked" = number < step ? "done" : number === step ? "current" : "locked";
    const fact = state === "locked" ? "Needs the step above" : facts[index];
    return stepShell(number, state, title, fact, state === "locked" ? "" : bodies[index](), number === step - 1);
  }).join("\n  ");

  const done = Math.min(step - 1, STEP_TITLES.length);
  const percent = Math.round((done / STEP_TITLES.length) * 100);
  const finished = step > STEP_TITLES.length;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#f5f6f8">
<title>Two people, one job · Seshat</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">Seshat</div>
    <h1>Two people, one job</h1>
    <p class="lede">Your agent promises a price, someone else does the work, and a stranger can check the whole thing without asking either of you.</p>
    <div class="progress">
      <span class="label">${finished ? "Done" : `Step ${step} of ${STEP_TITLES.length}`}</span>
      <span class="bar"><span style="width:${percent}%"></span></span>
    </div>
  </header>

  ${
    error
      ? `<div class="refused" style="margin-top:14px"><span class="k">That did not work</span><p>${esc(error)}</p></div>`
      : ""
  }

  ${steps}

  ${
    view.you
      ? `<h2>The people<span class="sub">Two agents, two sets of keys, one registry this page started.</span></h2>
  <div class="card">
    ${personRow(view.you, "You")}
    ${view.them ? personRow(view.them, "Nadia") : ""}
  </div>`
      : ""
  }

  ${
    view.artifacts.length > 0
      ? `<h2>The files<span class="sub">The exact bytes the verdicts were computed from.</span></h2>
  <div class="card">
    ${artifactsBlock(view.artifacts)}
  </div>`
      : ""
  }

  <h2>What this page cannot show<span class="sub">The list a sceptical reader asks for first.</span></h2>
  ${cannotShowBlock(view.cannotShow)}

  <footer>
    Registry: <code>${esc(view.registryUrl)}</code><br>
    Started by this process, on this machine, and thrown away when it stops. Nothing outside is contacted.
    The pages run no scripts and make no requests after they load.
    <form method="post" action="/new" style="margin-top:16px">
      <button type="submit" class="quiet">Start a new job</button>
    </form>
  </footer>
</div>
</body>
</html>
`;
}

export function renderVerdict(view: VerdictView): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#f5f6f8">
<title>${view.accepted ? "Accepted" : "Refused"} · a stranger's verdict · Seshat</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">Seshat · a stranger's verdict</div>
    <h1>${view.accepted ? "I believe this job happened." : "I do not believe this job."}</h1>
    <p class="lede">You were sent a link. Nobody asked you to trust either party, and neither of them is here. Everything below is a signature or a status list, read from the files.</p>
    <div class="progress">
      <span class="label">${view.accepted ? "Accepted" : "Refused"}</span>
      <span class="bar"><span style="width:${view.accepted ? 100 : 35}%;background:${view.accepted ? "var(--ok)" : "var(--bad)"}"></span></span>
    </div>
  </header>

  <h2>The checks<span class="sub">Seven of them, run now, on this page's own copy of the files.</span></h2>
  <div class="card">
    ${checkList(view.checks)}
  </div>

  ${
    view.payment
      ? `<h2>The money<span class="sub">What one signature says, and what two make shared.</span></h2>
  <div class="card">
    ${paymentBlock(view.payment)}
  </div>`
      : ""
  }

  <h2>The two passports<span class="sub">Seven layers exist; these two carry four. The trust of each comes from who signed it.</span></h2>
  <div class="card">
    ${view.you ? personRow(view.you, "Client") : ""}
    ${view.you ? layerRows(view.you) : ""}
  </div>
  <div class="card">
    ${view.them ? personRow(view.them, "Worker") : ""}
    ${view.them ? layerRows(view.them) : ""}
  </div>

  ${
    view.terms
      ? `<h2>The agreement<span class="sub">Both parties signed these exact terms.</span></h2>
  <div class="card">
    <div class="kv"><span class="k">The job</span><span class="v">${esc(view.terms.title)}</span></div>
    <div class="kv"><span class="k">Agreement id</span><span class="v">${esc(view.terms.agreementId)}</span></div>
    <div class="kv"><span class="k">Terms hash</span><span class="v">${esc(view.terms.termsHash)}</span></div>
    <div class="kv"><span class="k">Deadline</span><span class="v">${esc(readableDate(view.terms.deadline))}</span></div>
  </div>`
      : ""
  }

  <h2>What this page cannot show<span class="sub">The same list the two parties saw, because it is still true here.</span></h2>
  ${cannotShowBlock(view.cannotShow)}

  <h2>The files<span class="sub">The exact bytes these verdicts were computed from.</span></h2>
  <div class="card">
    ${artifactsBlock(view.artifacts)}
  </div>

  <footer>
    Checked ${esc(readableDate(view.generatedAt))} against a registry on the sender's machine: <code>${esc(view.registryUrl)}</code><br>
    This page ran no scripts and made no requests. The registry it names answered on the sender's machine, not on this one.
  </footer>
</div>
</body>
</html>
`;
}
