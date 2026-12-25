// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The IPFS half of R-098: a backup pinned to a content-addressed store, and read back only if it matches.
 *
 * The transport is injected, so these tests run a stub node rather than a real one. That is the point of the
 * design: the client's contract is the IPFS HTTP API, and what makes a copy from any store trustworthy is the
 * digest each file carries, not the store it came from.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { pinBackup, fetchPinnedBackup, type IpfsRequest } from "../src/index.js";
import type { RegistryBackup } from "../src/backup.js";

/** The digest a backup file carries: sha3-256 over its base64 encoding, which is what `backup.ts` writes. */
const SHA3 = (bytes: Uint8Array) => createHash("sha3-256").update(Buffer.from(bytes).toString("base64")).digest("hex");

function backupOf(files: Record<string, string>): RegistryBackup {
  return {
    format: "seshat-registry-backup-v1",
    created_at: "2026-12-25T20:00:00.000Z",
    registry_did: "did:seshat:" + "a".repeat(64),
    files: Object.entries(files).map(([name, body]) => {
      const bytes = Buffer.from(body, "utf8");
      return { name, bytes: bytes.byteLength, sha3_256: SHA3(bytes), data: bytes.toString("base64") };
    }),
  };
}

/** A stub IPFS node: `/add` stores by content id and answers the CID, `/cat` serves it back. */
function stubNode() {
  const store = new Map<string, Buffer>();
  let counter = 0;
  const transport = async (request: IpfsRequest) => {
    const url = new URL(request.url);
    if (url.pathname === "/api/v0/add") {
      // The file part is the bytes between the header's blank line and the closing boundary.
      const text = Buffer.from(request.body).toString("binary");
      const start = text.indexOf("\r\n\r\n") + 4;
      const end = text.lastIndexOf("\r\n--");
      const bytes = Buffer.from(text.slice(start, end), "binary");
      const cid = `bafy-test-${++counter}`;
      store.set(cid, bytes);
      return { status: 200, body: JSON.stringify({ Name: "file", Hash: cid, Size: String(bytes.byteLength) }) + "\n" };
    }
    if (url.pathname === "/api/v0/cat") {
      const cid = url.searchParams.get("arg") ?? "";
      const bytes = store.get(cid);
      if (bytes === undefined) return { status: 500, body: "no such block" };
      return { status: 200, body: bytes.toString("binary") };
    }
    return { status: 404, body: "no such route" };
  };
  return { store, transport };
}

test("a backup is pinned file by file and read back whole", async () => {
  const node = stubNode();
  const backup = backupOf({ "registry.json": "{\"records\":[]}", "registry.keys.json": "{\"keys\":1}" });
  const pinned = await pinBackup(backup, { apiUrl: "http://node.test/", transport: node.transport });
  assert.equal(pinned.pinned.length, 2);
  assert.deepEqual(pinned.pinned.map((entry) => entry.name), ["registry.json", "registry.keys.json"]);
  assert.ok(pinned.pinned.every((entry) => entry.cid.startsWith("bafy-test-")));

  const read = await fetchPinnedBackup({ apiUrl: "http://node.test", transport: node.transport, pinned: pinned.pinned });
  assert.equal(read.refused.length, 0, JSON.stringify(read.refused));
  assert.equal(read.files.length, 2);
  assert.deepEqual(read.files.map((file) => file.sha3_256), backup.files.map((file) => file.sha3_256));
});

test("bytes that come back different from the pin are refused, by name and by CID", async () => {
  const node = stubNode();
  const backup = backupOf({ "registry.json": "{\"records\":[]}" });
  const pinned = await pinBackup(backup, { apiUrl: "http://node.test", transport: node.transport });

  // A gateway that answers with something else under the CID the backup was pinned with.
  const tampered = async (request: IpfsRequest) =>
    request.url.includes("/api/v0/cat")
      ? { status: 200, body: "{\"records\":[\"forged\"]}" }
      : node.transport(request);
  const read = await fetchPinnedBackup({ apiUrl: "http://node.test", transport: tampered, pinned: pinned.pinned });
  assert.equal(read.files.length, 0);
  assert.match(read.refused[0]?.reason ?? "", /hash to .* and the backup was pinned with/);
  assert.equal(read.refused[0]?.cid, pinned.pinned[0]?.cid);
});

test("a node that refuses a pin fails the whole pin rather than half of it", async () => {
  const node = stubNode();
  const backup = backupOf({ "registry.json": "{}", "registry.sqlite": "db" });
  let calls = 0;
  const failing = async (request: IpfsRequest) => {
    calls += 1;
    return calls === 2 ? { status: 500, body: "the node is out of space" } : node.transport(request);
  };
  await assert.rejects(
    () => pinBackup(backup, { apiUrl: "http://node.test", transport: failing }),
    /the IPFS node answered 500 for registry.sqlite/,
  );
});

test("a backup whose own bytes do not match its digest is refused before anything is pinned", async () => {
  const node = stubNode();
  const backup = backupOf({ "registry.json": "{}" });
  const broken = { ...backup, files: [{ ...backup.files[0]!, sha3_256: "b".repeat(64) }] };
  await assert.rejects(
    () => pinBackup(broken, { apiUrl: "http://node.test", transport: node.transport }),
    /does not hash to the digest it carries/,
  );
  assert.equal(node.store.size, 0, "nothing reached the node");
});
