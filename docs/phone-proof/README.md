# Measure one proof, in the browser

This directory is a static page. Opened on a phone, it fetches the circuit, proves one claim, verifies the proof, and
prints the times on the screen: device, browser, page load, proving, verification, and whether the proof verified.
It is the device measurement behind the proving and verification figures in `docs/PERFORMANCE.md`, for a reader who
has only a phone.

It sends nothing anywhere. There is no analytics, no logging, no storage, and no account. The only requests are for
the page's own files, from the same origin.

## Open it

The page is at `https://ahmedsalama101.github.io/Seshat/phone-proof/` once Pages is on.

Turning Pages on is one step: **Settings → Pages → Build and deployment → Source: GitHub Actions**. The `pages`
workflow (`.github/workflows/pages.yml`) then publishes this directory on the next push to `main`, or on
**Run workflow**.

## How it stays isolated

The proof system's wasm needs shared memory, and a browser only gives that to a cross-origin isolated page. A static
host cannot send `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy`, so `coi-serviceworker.js` adds both
to every same-origin response at the edge, and `coi.js` registers it and reloads the page once. The line the page
prints says `isolated yes` when that worked; if it says no, the button does not run.

## What is here, and what is generated

Committed: `index.html`, `page.js`, `coi.js`, `coi-serviceworker.js`, `serve.mjs`, this file.

Not committed: `vendor/`, `crs/`, `artifacts/`. They are assembled by

```bash
node scripts/prepare-phone-proof.mjs
```

from `zk/node_modules` and `zk/crs`, which is what the `pages` workflow does before it publishes. They are left out of
the repository because they are dependency bytes, not source, and the page must not take them from a vendor's CDN: the
reference string is the thing this repository pins by digest, and a proof against bytes from somewhere else proves
nothing.

## Check it locally

```bash
node scripts/prepare-phone-proof.mjs
node docs/phone-proof/serve.mjs        # http://127.0.0.1:8099/
```

`serve.mjs` sends no isolation headers on purpose, because a static host cannot send them either: what you test
locally is the same path the phone takes.
