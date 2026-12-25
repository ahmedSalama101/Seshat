// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A copy of the backup on a content-addressed store (R-098, KRS-017 §6.1).
 *
 * R-098 asks that a registry's records be backed up to L3 and to IPFS. The L3 half is built: the backup is one
 * file carrying the store, the anchors and the snapshots, with a sha3-256 per file (`src/backup.ts`). This
 * module is the IPFS half, and it is deliberately small, because what IPFS adds here is *where the bytes live*
 * and not *what they mean*.
 *
 * **What makes the copy checkable is the digest, not the store.** Every file in a backup carries its own
 * sha3-256, so a copy read back from any content-addressed store - this one, another pinning service, a
 * stranger's gateway - either matches the digest it was taken with or it does not. That is why the client here
 * verifies on the way back in rather than trusting the CID it asked for: a gateway that answers with different
 * bytes under a CID is answering about something else, and a restore built on it would be a restore of
 * something else.
 *
 * **What it cannot do.** It speaks the IPFS HTTP API, so it can pin to a node somebody runs. It cannot promise
 * that a node keeps the pin, and it cannot promise that the network keeps serving it: a pin is a promise by an
 * operator, which is the same limit every other operator promise in this build carries.
 */

import { sha3_256Hex } from "./canonical.js";
import type { BackupFile, RegistryBackup } from "./backup.js";
import { PassportError } from "./issue.js";

/** One request the client makes, as the caller's transport sees it. */
export interface IpfsRequest {
  url: string;
  method: "POST";
  body: Uint8Array;
  contentType: string;
}

export interface IpfsResponse {
  status: number;
  body: string;
}

/** The transport. Injected, so a test needs no node and an operator can set its own deadline and proxy. */
export type IpfsTransport = (request: IpfsRequest) => Promise<IpfsResponse>;

export interface IpfsClientOptions {
  /** The node's HTTP API, e.g. `http://127.0.0.1:5001`. Trailing slashes are trimmed. */
  apiUrl: string;
  transport: IpfsTransport;
}

export interface PinnedFile {
  name: string;
  cid: string;
  sha3_256: string;
  bytes: number;
}

export interface PinResult {
  /** The node's answer, one entry per file pinned. */
  pinned: PinnedFile[];
}

/** A multipart body with one file part, which is what `/api/v0/add` reads. */
function multipart(name: string, bytes: Uint8Array): { body: Uint8Array; contentType: string } {
  const boundary = "----seshat-ipfs-boundary";
  const head = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${name}"\r\nContent-Type: application/octet-stream\r\n\r\n`,
    "utf8",
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`, "utf8");
  return {
    body: new Uint8Array(Buffer.concat([head, Buffer.from(bytes), tail])),
    contentType: `multipart/form-data; boundary=${boundary}`,
  };
}

function apiBase(apiUrl: string): string {
  const trimmed = apiUrl.replace(/\/+$/, "");
  if (!/^https?:\/\/[^/]+/.test(trimmed)) {
    throw new PassportError(`an IPFS API URL is an http(s) URL, got ${JSON.stringify(apiUrl)}`);
  }
  return trimmed;
}

/**
 * Pin every file in a backup to a node, and return the CIDs it gave.
 *
 * The node's answer to `/api/v0/add` is one JSON object per line; the `Hash` is the CID. A file the node did
 * not answer for is a failure of the whole pin, because a backup half-pinned is a backup whose restore depends
 * on which half survived.
 */
export async function pinBackup(backup: RegistryBackup, options: IpfsClientOptions): Promise<PinResult> {
  const base = apiBase(options.apiUrl);
  const pinned: PinnedFile[] = [];
  for (const file of backup.files) {
    const bytes = Buffer.from(file.data, "base64");
    if (sha3_256Hex(bytes.toString("base64")) !== file.sha3_256) {
      throw new PassportError(`the backup's copy of ${file.name} does not hash to the digest it carries`);
    }
    const { body, contentType } = multipart(file.name, bytes);
    const answer = await options.transport({ url: `${base}/api/v0/add?pin=true`, method: "POST", body, contentType });
    if (answer.status !== 200) {
      throw new PassportError(`the IPFS node answered ${answer.status} for ${file.name}`, [
        answer.body.slice(0, 200),
      ]);
    }
    const line = answer.body.trim().split("\n").filter((entry) => entry.trim().length > 0).pop();
    let parsed: { Hash?: unknown };
    try {
      parsed = JSON.parse(line ?? "") as { Hash?: unknown };
    } catch {
      throw new PassportError(`the IPFS node's answer for ${file.name} is not JSON: ${(line ?? "").slice(0, 120)}`);
    }
    if (typeof parsed.Hash !== "string" || parsed.Hash.length === 0) {
      throw new PassportError(`the IPFS node's answer for ${file.name} carries no CID`);
    }
    pinned.push({ name: file.name, cid: parsed.Hash, sha3_256: file.sha3_256, bytes: bytes.byteLength });
  }
  return { pinned };
}

export interface FetchPinnedOptions extends IpfsClientOptions {
  /** The CIDs `pinBackup` returned, by file name. */
  pinned: readonly PinnedFile[];
}

export interface FetchPinnedResult {
  /** The files that came back matching their digests, ready to hand to a restore. */
  files: BackupFile[];
  /** The ones that did not, each with the reason. */
  refused: { name: string; cid: string; reason: string }[];
}

/**
 * Read a pinned backup back and check every file against the digest it was pinned with.
 *
 * This is the half that makes an IPFS copy worth having: a restore from a store somebody else serves is a
 * restore of whatever they served, unless the bytes are checked. A file that comes back different is refused
 * by name and by CID, and the caller gets the files that did match so a restore can say what it could not read.
 */
export async function fetchPinnedBackup(options: FetchPinnedOptions): Promise<FetchPinnedResult> {
  const base = apiBase(options.apiUrl);
  const files: BackupFile[] = [];
  const refused: { name: string; cid: string; reason: string }[] = [];
  for (const entry of options.pinned) {
    const answer = await options.transport({
      url: `${base}/api/v0/cat?arg=${encodeURIComponent(entry.cid)}`,
      method: "POST",
      body: new Uint8Array(0),
      contentType: "application/octet-stream",
    });
    if (answer.status !== 200) {
      refused.push({ name: entry.name, cid: entry.cid, reason: `the node answered ${answer.status}` });
      continue;
    }
    const bytes = Buffer.from(answer.body, "binary");
    const digest = sha3_256Hex(bytes.toString("base64"));
    if (digest !== entry.sha3_256) {
      refused.push({
        name: entry.name,
        cid: entry.cid,
        reason: `the bytes under ${entry.cid} hash to ${digest}, and the backup was pinned with ${entry.sha3_256}`,
      });
      continue;
    }
    files.push({ name: entry.name, bytes: bytes.byteLength, sha3_256: digest, data: bytes.toString("base64") });
  }
  return { files, refused };
}
