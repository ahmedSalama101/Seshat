# One server, from the phone

A registry that answers on `https://<ip>.sslip.io`, with a certificate, a persistent volume, and a self-test that
registers one agent before it calls itself done. Everything below happens in the browser on the phone: the provider's
console creates the server, and nothing is typed on the server afterwards.

## 1. Create the server

Any provider that has a **user data** or **cloud-init** box on the create-server screen. Ubuntu 24.04 LTS.

| | |
| --- | --- |
| vCPU / RAM | 2 vCPU, 4 GB. The image build is the heavy step and one core will do it in about ten minutes |
| Disk | 40 GB |
| Networking | a public IPv4 address, and ports 22, 80 and 443 open at the provider's firewall |

## 2. Paste the cloud-init

Open `deploy/cloud-init.yaml` from the repository, copy all of it, paste it into the provider's **user data** field, and
create the server. That file is the whole deployment: it updates the system, installs Docker, clones the repository at
a pinned commit, builds the image, starts the registry and Caddy, opens 80 and 443, waits for the certificate, and
registers one agent against the public address to prove the chain answers.

Nothing else is needed. No SSH, no terminal on the server, no DNS record: `<ip>.sslip.io` resolves to the address in
it, and Caddy gets a certificate for that name on its own.

## 3. Check it from the phone

Wait about ten to fifteen minutes on the first boot (the image build is most of it), then open:

- `https://<ip>.sslip.io/health` - the process is alive. Answers `{"status":"ok",...}`.
- `https://<ip>.sslip.io/ready` - the registry can take work.
- `https://<ip>.sslip.io/pup/root` - the register a client proves against. This is the endpoint a registration reads.

A padlock and JSON from the first two is the whole acceptance test from a phone. The self-test agent is registered by
the bootstrap itself, and its result is on the server at `/opt/seshat/deploy/selftest.txt`.

## If it does not come up

The provider's own browser console (every provider has one) is enough:

```bash
tail -50 /var/log/seshat-bootstrap.log                     # everything the bootstrap did
docker compose -f /opt/seshat/deploy/compose.yml ps        # are both containers up?
docker compose -f /opt/seshat/deploy/compose.yml logs -f caddy
```

The two failures worth knowing:

- **No certificate.** Caddy needs port 80 reachable from the internet for the challenge. If the provider's firewall
  blocks it, Caddy logs the challenge failure and the site never answers on 443.
- **`could not read this server's public address`.** The bootstrap asks three outside services and two metadata
  services. A provider that blocks all of them needs `REGISTRY_DOMAIN` written into `/opt/seshat/deploy/.env` by hand
  and the compose command re-run.

## What is on the server

| | |
| --- | --- |
| `/opt/seshat` | the repository, at the commit pinned in `deploy/cloud-init.yaml` |
| `/opt/seshat/deploy/.env` | `REGISTRY_DOMAIN`, written from the server's own public address |
| `/opt/seshat/deploy/selftest.txt` | the self-test registration, including the DID it registered |
| the `registry-data` volume | records, log, counters, the registry's keys and `admin.token`. **Losing this loses the registry's DID** |

The admin token is in the volume, and reading it needs one command on the server:

```bash
docker compose -f /opt/seshat/deploy/compose.yml exec registry cat /data/admin.token
```

Back up with `seshat registry backup --dir /data --out backup.json` inside the container; `docs/DEPLOYMENT.md` says
what that file holds and how a restore refuses a digest that does not match.

## What has been proved, and what has not

The registry side of this file is exercised: `deploy/compose.yml` passes the same flags the image and
`docs/DEPLOYMENT.md` use, and the acceptance test in `test/deploy-single-server.test.ts` starts the registry with them,
behind a proxy that terminates TLS the way Caddy does, and registers an agent through it.

What has not been run is the two containers themselves: `docker` is not available in the environment this was written
in. So the compose file and the cloud-init are checked for structure and for the flags they pass, and the first real
run on a server is the first time they run. Treat the first boot as a deployment to watch, not as a finished one.
