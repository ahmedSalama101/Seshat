// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The image is built by the `image` job in `.github/workflows/ci.yml`, not here, so what a test can
 * do is hold the files that have to agree with each other in agreement: the Dockerfile's `COPY`
 * sources, `.dockerignore`, and the tsconfig the build stage compiles with.
 *
 * The first real build failed on exactly that disagreement:
 *
 *   failed to calculate checksum: "/test": not found
 *   CopyIgnoredFile: Attempting to Copy file "test" that is excluded by .dockerignore
 *
 * Nothing in the Dockerfile said so; the exclusion lives in `.dockerignore` and the compile set
 * lives in a tsconfig.
 */

import { spawnSyncForTest as spawnSync, spawnForTest as spawn, withinTestDeadline, waitForChildForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const read = (name: string): string => readFileSync(join(process.cwd(), name), "utf8");

/** The local sources of every `COPY` that does not come from another stage. */
function copySources(dockerfile: string): string[] {
  const sources: string[] = [];
  for (const line of dockerfile.split("\n")) {
    const match = /^COPY\s+(?!\s*--from)(.+)$/.exec(line.trim());
    if (!match) continue;
    const parts = (match[1] as string).trim().split(/\s+/);
    sources.push(...parts.slice(0, -1));
  }
  return sources;
}

test("the Dockerfile copies every directory the image build compiles", () => {
  const dockerfile = read("Dockerfile");
  // The build stage runs a package script, and that script names the tsconfig. Reading the pair
  // rather than a fixed filename is what keeps this honest when the image stops compiling the
  // tests the way the repository build does.
  const script = /^RUN npm run ([\w:-]+)/m.exec(dockerfile)?.[1];
  assert.ok(script, "the build stage runs a package script");
  const pkg = JSON.parse(read("package.json")) as { scripts: Record<string, string> };
  const command = pkg.scripts[script as string];
  assert.ok(command, `package.json has no script named ${script}`);
  const configPath = /-p\s+(\S+)/.exec(command as string)?.[1];
  assert.ok(configPath, `${script} does not name a tsconfig`);
  const config = JSON.parse(read(configPath as string)) as { extends?: string; include?: string[] };
  const base = config.extends ? (JSON.parse(read(config.extends)) as { include?: string[] }) : {};
  const includes = config.include ?? base.include ?? [];

  // The config itself has to be in the stage as well, and so does the file it extends: the second
  // real build failed on `error TS5058: The specified path does not exist: '/app/tsconfig.image.json'`
  // because the stage copied tsconfig.json and nothing else.
  const configFiles = [configPath as string, ...(config.extends ? [config.extends] : [])];
  for (const file of configFiles) {
    assert.ok(
      new RegExp(`^COPY [^\\n]*\\b${file.replace(/^\.\//, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "m").test(dockerfile),
      `the build stage never copies ${file}, which the build script reads: the compile stops before it starts`,
    );
  }

  const roots = [...new Set(includes.map((entry) => entry.split("/")[0]))];
  const missing = roots.filter((root) => !new RegExp(`^COPY ${root} `, "m").test(dockerfile));
  assert.deepEqual(missing, [], `the build stage does not copy ${missing.join(", ")}, which ${configPath} compiles`);
});

test("no COPY source in the Dockerfile is excluded by .dockerignore", () => {
  const dockerfile = read("Dockerfile");
  const ignored = read(".dockerignore")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#") && !line.includes("*") && !line.startsWith("!"));
  const sources = copySources(dockerfile);
  assert.ok(sources.length > 0, "the Dockerfile copies something");
  for (const source of sources) {
    assert.ok(existsSync(join(process.cwd(), source)), `COPY ${source}: no such path in the repository`);
    const top = source.replace(/^\.\//, "").split("/")[0] as string;
    assert.equal(
      ignored.includes(top),
      false,
      `COPY ${source} is excluded by .dockerignore: docker cannot resolve it, and the build stops there`,
    );
  }
});

test("the image healthcheck follows the port the server is told to use", () => {
  const dockerfile = read("Dockerfile");
  // The first run of the image served on 8443 over TLS while the probe fetched 8080, so the
  // container reported unhealthy for ever while it was answering. A hard-coded port in the probe
  // is that defect; the target has to come from the environment, with a default for the bare image.
  assert.match(dockerfile, /^ENV SESHAT_HEALTHCHECK_URL=\S+/m, "the probe target is a variable with a default");
  const probe = /^HEALTHCHECK[^\n]*\n\s*CMD node -e "([^"]+)"/m.exec(dockerfile)?.[1];
  assert.ok(probe, "the healthcheck runs a node probe");
  assert.match(probe as string, /process\.env\.SESHAT_HEALTHCHECK_URL/, "the probe reads the variable rather than a literal URL");
  assert.doesNotMatch(probe as string, /127\.0\.0\.1:\d+/, "and carries no port of its own");
});

test("the CI image job points the probe at the port it serves on", () => {
  const workflow = read(join(".github", "workflows", "ci.yml"));
  const port = /--port\s+(\d+)/.exec(workflow)?.[1];
  assert.ok(port, "the job serves on a port");
  const probe = /SESHAT_HEALTHCHECK_URL=(\S+)/.exec(workflow)?.[1];
  assert.ok(probe, "the job sets the probe target");
  assert.ok(
    (probe as string).includes(`:${port}/ready`),
    `the job serves on ${port} and probes ${probe}: the container would never report healthy`,
  );
  assert.ok((probe as string).startsWith("https://"), "and over TLS, because that is what the server is serving");
});

test("every flag the container files pass to the registry is a flag the command line takes", () => {
  // The first image that started refused to serve with
  //   unknown flag --host, --public-url: nothing reads it, so it would have had no effect
  // because the container files were written against flags the command line never had, and nothing
  // compared the two. This is that comparison, over the flags each file passes to `registry serve`
  // and nothing else: docker's own flags are not the registry's business.
  const source = read(join("src", "cli.ts"));
  const table = source.split("export const KNOWN_FLAGS: readonly string[] = [")[1]?.split("];")[0] ?? "";
  const known = new Set([...table.matchAll(/"([a-z-]+)"/g)].map((match) => match[1] as string));

  const serveFlags = (text: string): string[] => {
    const marker = text.indexOf("registry serve");
    if (marker === -1) return [];
    const tail = text.slice(marker + "registry serve".length);
    const stop = tail.search(/\n\s*(?:curl|docker rm|for |if |echo |\])/);
    const body = stop === -1 ? tail : tail.slice(0, stop);
    return [...body.matchAll(/(?:^|[\s"'])(--[a-z-]+)/g)].map((match) => (match[1] as string).slice(2));
  };

  const files = ["Dockerfile", "docker-compose.yml", join(".github", "workflows", "ci.yml")];
  const flags = files.flatMap((file) => serveFlags(read(file)));
  assert.ok(flags.length >= 6, `the container files pass flags to the registry: ${flags.join(", ")}`);
  const unknown = [...new Set(flags)].filter((flag) => !known.has(flag));
  assert.deepEqual(unknown, [], `the container passes ${unknown.join(", ")}, which the command line refuses: the registry exits at startup`);
});

test("the compose service, its port and its probe agree, and CI brings it up", () => {
  const compose = read("docker-compose.yml");
  const served = /-\s*"--port"\s*\n\s*-\s*"(\d+)"/.exec(compose)?.[1] ?? /--port[\s\S]{0,40}?"(\d+)"/.exec(compose)?.[1];
  assert.ok(served, "the compose command names a port");
  const published = /"(\d+):\d+"/.exec(compose)?.[1];
  assert.equal(published, served, `the service is published on ${published} and serves on ${served}`);
  const probe = /fetch\('(https?):\/\/127\.0\.0\.1:(\d+)\/ready'\)/.exec(compose);
  assert.ok(probe, "the compose healthcheck probes /ready");
  assert.equal(probe?.[2], served, `the probe fetches ${probe?.[2]} and the service serves ${served}`);
  assert.equal(probe?.[1], "https", "over TLS, because that is what the service serves");

  // And CI actually runs it: a file nothing executes is the caveat this replaced. The job calls the
  // proof script, so the script is what has to bring compose up and empty the volume; checking both
  // links is the difference between "CI mentions it" and "CI runs it".
  const workflow = read(join(".github", "workflows", "ci.yml"));
  assert.match(workflow, /scripts\/prove-compose-deployment\.sh/, "a CI job runs the compose proof");
  const proof = read(join("scripts", "prove-compose-deployment.sh"));
  assert.match(proof, /docker compose up -d --build/, "the proof brings compose up");
  assert.match(proof, /docker compose down -v/, "and empties the volume, which is how a restore is proved");
});

test("the compose healthcheck can trust the certificate it is mounted", () => {
  const compose = read("docker-compose.yml");
  // The probe fetches https://127.0.0.1:8443/ready. Node refuses a certificate it does not trust,
  // so a private CA makes the healthcheck fail for ever unless the CA is in the trust store.
  assert.match(compose, /https:\/\/127\.0\.0\.1:8443\/ready/, "the probe is over TLS");
  assert.match(compose, /NODE_EXTRA_CA_CERTS:\s*\/tls\/fullchain\.pem/, "and the mounted CA is trusted");
});

test("the image's own CMD and probe agree, and CI runs the image without overriding them", () => {
  // SECURITY-REVIEW-2 N7: every container job overrode the image's CMD and SESHAT_HEALTHCHECK_URL, so
  // the defaults the Dockerfile ships were never executed. A tree whose CMD said 8081 and whose ENV
  // said 8080 still passed every deployment test.
  const dockerfile = read("Dockerfile");
  const cmd = /^CMD \[(.*)\]$/m.exec(dockerfile)?.[1] ?? "";
  const served = /"--port",\s*"(\d+)"/.exec(cmd)?.[1];
  assert.ok(served, "the image's CMD names a port");
  const probe = /^ENV SESHAT_HEALTHCHECK_URL=(\S+)$/m.exec(dockerfile)?.[1];
  assert.ok(probe, "the image's probe target has a default");
  const probed = new URL(probe as string);
  assert.equal(probed.port, served, `the image serves on ${served} and its own probe fetches ${probed.port}`);
  assert.equal(probed.protocol, "http:", "and the default CMD serves plain HTTP, so the default probe does too");

  const workflow = read(join(".github", "workflows", "ci.yml"));
  const bare = /docker run -d --name \S+ -p (\d+):\d+ seshat-registry:ci\s*\n/.exec(workflow);
  assert.ok(bare, "a CI step runs the image with no command override, so the defaults are executed");
  assert.equal(bare?.[1], served, "and on the port the image's own CMD serves on");
});

test("a registry that requires TLS does not publish a cleartext URL, and says what it binds", async () => {
  // SECURITY-REVIEW-2 N4. Two defects in one place: `--public-url http://` was accepted beside
  // `--require-https`, so a registry could claim to require TLS while publishing cleartext status
  // and trust list identifiers; and the banner printed the published URL where a reader expects the
  // address it is listening on.

  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const dir = mkdtempSync(join(tmpdir(), "seshat-public-url-"));
  const refused = spawnSync(
    process.execPath,
    [cli, "registry", "serve", "--dir", dir, "--port", "0", "--public-url", "http://registry.example.org", "--require-https"],
    { encoding: "utf8", timeout: 30000 },
  );
  assert.equal(refused.status, 1, "the combination is refused before the server starts");
  assert.match(refused.stderr, /is cleartext and --require-https refuses cleartext/);

  // And the banner separates the two: a bind address, and the published URL when there is one.

  const child = spawn(
    process.execPath,
    [cli, "registry", "serve", "--dir", dir, "--port", "0", "--public-url", "https://registry.example.org"],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  child.on("error", () => undefined);
  const banner = await withinTestDeadline("registry CLI banner", new Promise<string>((resolve, reject) => {
    let seen = "";
    child.once("error", reject);
    child.once("exit", () => reject(new Error(`registry exited before printing its banner: ${seen}`)));
    child.stdout.on("data", (chunk: Buffer) => {
      seen += chunk.toString("utf8");
      if (seen.includes("(admin token)")) resolve(seen);
    });
  }), { abort: () => child.kill("SIGKILL") });
  child.kill("SIGTERM");
  await waitForChildForTest(child);
  assert.match(banner, /^registry listening on http:\/\/127\.0\.0\.1:\d+/m, "the bind address, not the published URL");
  assert.match(banner, /^public url\s+https:\/\/registry\.example\.org$/m, "and the published URL on its own line");
});

test("restore says whether it could check the store's DID, and can answer in JSON", async () => {
  // Q3, fourth pass: the documented command printed a line identical to a run where the comparison
  // happened, even on Node 20 where it cannot. A restore now says which of the two it did, and
  // --json carries the same fact.

  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const source = mkdtempSync(join(tmpdir(), "seshat-restore-cli-"));
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-cli-out-"));
  const did = `did:seshat:${"c".repeat(64)}`;
  writeFileSync(join(source, "registry.json"), JSON.stringify({ registry_did: did, records: {} }));
  writeFileSync(join(source, "registry.keys.json"), JSON.stringify({ did }));
  const backup = spawnSync(process.execPath, [cli, "registry", "backup", "--dir", source, "--out", join(source, "backup.json")], {
    encoding: "utf8",
    timeout: 30000,
  });
  assert.equal(backup.status, 0, backup.stderr);

  const plain = spawnSync(process.execPath, [cli, "registry", "restore", "--from", join(source, "backup.json"), "--dir", target], {
    encoding: "utf8",
    timeout: 30000,
  });
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stdout, /^identity\s+/m, "the line that says whether the store was checked");

  const json = spawnSync(
    process.execPath,
    [cli, "registry", "restore", "--from", join(source, "backup.json"), "--dir", target, "--json", "--force"],
    { encoding: "utf8", timeout: 30000 },
  );
  assert.equal(json.status, 0, json.stderr);
  const parsed = JSON.parse(json.stdout) as { identity_checked_against_store?: boolean };
  assert.equal(parsed.identity_checked_against_store, true, "and the machine-readable answer says the same");
});
