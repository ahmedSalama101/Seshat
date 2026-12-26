// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The single-server deployment: `deploy/compose.yml`, `deploy/cloud-init.yaml`, and the registry behind a proxy.
 *
 * The two containers themselves are not run here - the environment this was written in has no docker - so what this
 * file holds is everything that can be held without one: that the compose file passes the flags the image and
 * `docs/DEPLOYMENT.md` use, that it keeps the data on a volume, that the proxy is the only way in, that the cloud-init
 * pins a commit and opens the ports it needs, and that a registry started with exactly those flags answers behind a
 * proxy that terminates TLS the way Caddy does.
 *
 * The proxy is the load-bearing part of the design. The registry refuses a request that carries credentials over
 * plain HTTP unless it arrived on loopback, so Caddy and the registry have to share the host's network; this test
 * stands a proxy in for Caddy, on loopback, adding the header Caddy adds.
 */

import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import test from "node:test";

import { spawnSyncForTest as spawnSync, withinTestDeadline, waitForChildForTest } from "./fixtures/io.js";

const read = (name: string): string => readFileSync(join(process.cwd(), name), "utf8");

/**
 * The compose file runs `--db sqlite`, and the sqlite store is `node:sqlite`, which Node 20 does not have. The image is
 * `node:22-alpine`, so a server is not affected; a suite run on Node 20 is, and it says so instead of failing on a
 * registry that cannot start.
 */
const sqliteAvailable = await import("node:sqlite").then(() => true).catch(() => false);
const needsSqlite = sqliteAvailable ? false : "the sqlite store needs node:sqlite, which this runtime does not have";

/** The items of a YAML block sequence under `key:`, as they are written. */
function sequenceItems(yaml: string, key: string): string[] {
  const lines = yaml.split("\n");
  const start = lines.findIndex((line) => line.trim() === `${key}:`);
  assert.notEqual(start, -1, `${key} is in the file`);
  const items: string[] = [];
  for (const line of lines.slice(start + 1)) {
    const match = /^\s+-\s+(.*)$/.exec(line);
    if (match) items.push((match[1] as string).replace(/^["']|["']$/g, ""));
    // A comment between two items belongs to the item below it, and is not the end of the sequence.
    else if (line.trim() === "" || line.trim().startsWith("#")) continue;
    else break;
  }
  return items;
}

test("the compose file passes the flags the image and the deployment doc use, and keeps the data", () => {
  const compose = read(join("deploy", "compose.yml"));
  const command = sequenceItems(compose, "command");

  assert.deepEqual(command.slice(0, 2), ["registry", "serve"], "the command overrides the image's CMD with the same subcommand");
  for (const [flag, value] of [
    ["--dir", "/data"],
    ["--db", "sqlite"],
    ["--host", "127.0.0.1"],
    ["--port", "8082"],
    ["--public-url", "https://${REGISTRY_DOMAIN}"],
  ] as [string, string][]) {
    const at = command.indexOf(flag);
    assert.notEqual(at, -1, `${flag} is passed`);
    assert.equal(command[at + 1], value, `${flag} takes ${value}`);
  }
  assert.ok(command.includes("--require-https"), "the registry refuses a request that did not arrive through the proxy");
  assert.ok(command.includes("--log-json"), "the log is JSON lines, which is what the logging driver keeps");

  // The store is the only thing that has to survive the container.
  assert.match(compose, /-\s+registry-data:\/data/, "the store is on a named volume");
  assert.match(compose, /^volumes:\n(\s+.*\n)*?\s+registry-data:/m, "and that volume is declared");

  // Host networking, for the two reasons in the file: the proxy's hop has to arrive on loopback, and a published
  // container port would bypass ufw.
  assert.equal((compose.match(/network_mode: host/g) ?? []).length, 2, "both services share the host's network");
  assert.doesNotMatch(compose, /^\s+ports:/m, "nothing publishes a port, which would bypass the host firewall");

  // The probe follows the server: /ready on the port and host the container actually uses.
  assert.match(compose, /SESHAT_HEALTHCHECK_URL:\s*http:\/\/127\.0\.0\.1:8082\/ready/);
});

test("the proxy in the compose file is the only way in, and it says so with the header the registry trusts", () => {
  const compose = read(join("deploy", "compose.yml"));
  assert.match(compose, /caddyfile:\n\s+content: \|/, "the Caddyfile lives inside the compose file");
  const content = compose.slice(compose.indexOf("content: |"));
  assert.match(content, /\$\{REGISTRY_DOMAIN\} \{/, "Caddy serves the name the registry publishes");
  assert.match(content, /reverse_proxy 127\.0\.0\.1:8082/, "and proxies to the registry on loopback");
  assert.match(content, /header_up X-Forwarded-Proto https/, "and tells the registry the request arrived over TLS");
  // Nothing else may reach the registry: the bind is loopback, which the first test holds.
});

test("the cloud-init pins a commit, opens 80 and 443, and needs no step after boot", () => {
  const cloudInit = read(join("deploy", "cloud-init.yaml"));
  assert.match(cloudInit, /^#cloud-config$/m, "the file is cloud-init config");
  const commit = /^\s+COMMIT="([0-9a-f]{40})"$/m.exec(cloudInit)?.[1];
  assert.ok(commit, "the commit is pinned, not `main`");

  for (const port of ["22", "80", "443"]) {
    assert.match(cloudInit, new RegExp(`ufw allow ${port}/tcp`), `${port} is opened`);
  }
  assert.match(cloudInit, /git -C "\$APP" checkout --quiet "\$COMMIT"/, "the clone is moved to the pinned commit");
  assert.match(cloudInit, /docker compose -f "\$APP\/deploy\/compose\.yml" --env-file "\$APP\/deploy\/\.env" up -d --build/,
    "the same compose file is what runs");
  assert.match(cloudInit, /sslip\.io/, "the name comes from the address, so no domain is needed");
  assert.match(cloudInit, /http:\/\/127\.0\.0\.1:8082\/ready/, "the bootstrap waits for the registry to be able to take work");
  assert.match(cloudInit, /https:\/\/\$DOMAIN\/health/, "and for the public address to answer, which is the certificate");
  // The self-test is a registration, not a ping: a registry that answers /health and refuses a registration is not
  // a working registry.
  assert.match(cloudInit, /registry register/, "one agent is registered by the bootstrap");
  assert.match(cloudInit, /"registered": \*true/, "and the result is checked, not assumed");

  // The draft the self-test writes has to be a draft the issuer accepts.
  const draft = /printf "%s" "(\{.*?\})" > draft\.json/s.exec(cloudInit)?.[1];
  assert.ok(draft, "the self-test writes its own draft");
  const parsed = JSON.parse(draft.replace(/\\"/g, '"')) as { layers?: unknown };
  assert.deepEqual(parsed.layers, {}, "an empty layer set, which `issue` fills");
});

test("the README sends the reader to the two endpoints the acceptance test uses", () => {
  const readme = read(join("deploy", "README.md"));
  for (const path of ["/health", "/ready", "/pup/root"]) {
    assert.match(readme, new RegExp(`https://<ip>\\.sslip\\.io${path.replace(/\//g, "\\/")}`), `${path} is in the steps`);
  }
  assert.match(readme, /user data/i, "the cloud-init goes in the provider's user-data box");
  assert.match(readme, /docker.*is not available|not been run/i, "what has not been run is said, not implied");
});

test("a registry started with the compose file's flags answers behind a proxy, and refuses without one", { skip: needsSqlite }, async () => {
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const dir = mkdtempSync(join(tmpdir(), "seshat-deploy-"));
  // The compose file's own command, with the store moved to a temporary directory and the port left to the kernel.
  const command = sequenceItems(read(join("deploy", "compose.yml")), "command")
    .map((item, index, all) => (all[index - 1] === "--dir" ? dir : all[index - 1] === "--port" ? "0" : item));
  const child = spawn(process.execPath, [cli, ...command], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, SESHAT_ZK_ROOT: join(process.cwd(), "zk") },
  });
  child.on("error", () => undefined);

  let proxy: ReturnType<typeof createServer> | null = null;
  try {
    const banner = await withinTestDeadline("registry banner", new Promise<string>((resolve, reject) => {
      let seen = "";
      child.once("exit", () => reject(new Error(`the registry exited before printing its banner: ${seen}`)));
      child.stdout.on("data", (chunk: Buffer) => {
        seen += chunk.toString("utf8");
        if (seen.includes("(admin token)")) resolve(seen);
      });
    }), { abort: () => child.kill("SIGKILL") });
    const port = Number(/registry listening on http:\/\/127\.0\.0\.1:(\d+)/.exec(banner)?.[1]);
    assert.ok(port > 0, "the registry says which port it bound");

    const status = async (url: string): Promise<number> => (await fetch(url)).status;
    assert.equal(await status(`http://127.0.0.1:${port}/health`), 200, "the process is alive, and the probe path is open");

    // A proxy that terminates TLS the way Caddy does: on loopback, adding the header.
    proxy = createServer((incoming, outgoing) => {
      const upstream = httpRequest({
        host: "127.0.0.1",
        port,
        path: incoming.url,
        method: incoming.method,
        headers: { ...incoming.headers, "x-forwarded-proto": "https", "x-forwarded-for": "127.0.0.1" },
      }, (answer) => {
        outgoing.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(outgoing);
      });
      upstream.on("error", () => { outgoing.writeHead(502); outgoing.end(); });
      incoming.pipe(upstream);
    });
    const proxyPort = await withinTestDeadline("proxy listen", new Promise<number>((resolve) => {
      proxy?.listen(0, "127.0.0.1", () => {
        const address = proxy?.address();
        resolve(typeof address === "object" && address !== null ? address.port : 0);
      });
    }));

    // Without the proxy, the published surface is refused: /health is the one exception, because a container probe
    // has to be able to ask, and it carries nothing.
    assert.equal(await status(`http://127.0.0.1:${port}/pup/root`), 403, "a request that did not come through the proxy is refused");

    // Through it, the endpoints the acceptance test names answer.
    assert.equal(await status(`http://127.0.0.1:${proxyPort}/pup/root`), 200, "the register a client proves against");
    assert.equal(await status(`http://127.0.0.1:${proxyPort}/ready`), 200, "and the registry can take work");
    const root = (await (await fetch(`http://127.0.0.1:${proxyPort}/pup/root`)).json()) as { size?: number };
    assert.equal(root.size, 0, "a fresh registry has nobody registered");
  } finally {
    proxy?.close();
    child.kill("SIGTERM");
    await waitForChildForTest(child);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the flags the compose file passes are flags this build accepts", () => {
  // A typo in a compose file is a container that restarts for ever with the reason in a log nobody reads. The CLI
  // refuses an unknown flag by name, so asking it is cheap and says so at test time instead.
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const command = sequenceItems(read(join("deploy", "compose.yml")), "command");
  const refused = spawnSync(process.execPath, [cli, ...command, "--a-flag-that-does-not-exist"], {
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.match(refused.stderr, /unknown flag --a-flag-that-does-not-exist/, "the CLI reads the flags before it binds");
  assert.doesNotMatch(refused.stderr, /unknown flag --(db|host|port|public-url|require-https|log-json)/, "none of the deployment's flags is unknown");
});

test("one agent registers against the registry, and the record survives a restart", {
  // The proving system has to generate a proof of unique possession, which is the slowest thing in this suite; the
  // rest of the suite gates that work behind the same switch. CI proves a registration against a container in the
  // `compose` job, which needs docker; this proves it against the flags this deployment uses, which does not.
  skip: needsSqlite || (process.env.SESHAT_TEST_PUP !== "1" ? "SESHAT_TEST_PUP is not set" : false),
  timeout: 240_000,
}, async () => {
  const { writeFileSync } = await import("node:fs");
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const dir = mkdtempSync(join(tmpdir(), "seshat-deploy-register-"));
  const store = join(dir, "store");
  const command = sequenceItems(read(join("deploy", "compose.yml")), "command")
    .map((item, index, all) => (all[index - 1] === "--dir" ? store : all[index - 1] === "--port" ? "0" : item))
    // The proxy is what the test above holds; this one is about the client, the store and a restart. Without the flag
    // the client reaches the registry on loopback, which is the one hop the registry accepts credentials over plain
    // HTTP from.
    .filter((item) => item !== "--require-https");

  const startRegistry = async (): Promise<{ child: ReturnType<typeof spawn>; port: number }> => {
    const child = spawn(process.execPath, [cli, ...command], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, SESHAT_ZK_ROOT: join(process.cwd(), "zk") },
    });
    child.on("error", () => undefined);
    const banner = await withinTestDeadline("registry banner", new Promise<string>((resolve, reject) => {
      let seen = "";
      let problems = "";
      child.stderr.on("data", (chunk: Buffer) => { problems += chunk.toString("utf8"); });
      child.once("exit", () => reject(new Error(`the registry exited before printing its banner: ${seen}${problems}`)));
      child.stdout.on("data", (chunk: Buffer) => {
        seen += chunk.toString("utf8");
        if (seen.includes("(admin token)")) resolve(seen);
      });
    }), { abort: () => child.kill("SIGKILL") });
    return { child, port: Number(/registry listening on http:\/\/127\.0\.0\.1:(\d+)/.exec(banner)?.[1]) };
  };

  const first = await startRegistry();
  try {
    const url = `http://127.0.0.1:${first.port}`;

    // The registry loads its proving system lazily, so its own card can take a while to answer after a start. The
    // client's first call is for that card, so wait for it rather than timing out on a registry that is starting.
    const card = await withinTestDeadline("the registry card", (async () => {
      for (let attempt = 0; attempt < 60; attempt += 1) {
        try {
          const answer = await fetch(`${url}/card`);
          if (answer.status === 200) return answer.status;
        } catch {
          // not listening yet
        }
        await new Promise((done) => setTimeout(done, 1000));
      }
      throw new Error("the registry never served its card");
    })(), { abort: () => first.child.kill("SIGKILL") });
    assert.equal(card, 200);

    const keys = join(dir, "agent.keys.json");
    writeFileSync(join(dir, "draft.json"), JSON.stringify({
      agent_name: "Deployment test agent",
      agent_version: "1.0.0",
      creator_did: `did:seshat:${"0".repeat(64)}`,
      layers: {},
    }));
    const run = (args: string[]): string => {
      const result = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 180_000 });
      assert.equal(result.status, 0, `${args[0]} ${args[1] ?? ""} failed: ${result.stderr || result.stdout}`);
      return result.stdout;
    };
    run(["keygen", "--out", dir]);
    run(["registry", "status-entry", "--keys", keys, "--out", join(dir, "status.json"), "--url", url, "--allow-local-registries"]);
    run(["issue", "--keys", keys, "--draft", join(dir, "draft.json"), "--status", join(dir, "status.json"), "--out", join(dir, "passport.json")]);
    const registered = run(["registry", "register", "--keys", keys, "--url", url, "--passport", join(dir, "passport.json"), "--allow-local-registries"]);
    assert.match(registered, /"registered":\s*true/, "the registration is accepted through the proxy");

    const root = (await (await fetch(`${url}/pup/root`)).json()) as { size?: number; root?: string };
    assert.equal(root.size, 1, "the register holds the agent it just took");

    // The store is the volume: stop the process, start it again on the same directory, and the record is still there.
    first.child.kill("SIGTERM");
    await waitForChildForTest(first.child);
    const second = await startRegistry();
    try {
      const restarted = `http://127.0.0.1:${second.port}`;
      const again = (await (await fetch(`${restarted}/pup/root`)).json()) as { size?: number; root?: string };
      assert.equal(again.size, 1, "and after a restart the register still holds it");
      assert.equal(again.root, root.root, "with the same root");
    } finally {
      second.child.kill("SIGTERM");
      await waitForChildForTest(second.child);
    }
  } finally {
    first.child.kill("SIGTERM");
    await waitForChildForTest(first.child);
    rmSync(dir, { recursive: true, force: true });
  }
});
