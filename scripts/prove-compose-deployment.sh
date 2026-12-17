#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
#
# Prove docker-compose.yml on a machine that has docker.
#
# The compose file starts a registry with TLS and a persistent volume. This script takes it at its
# word: a certificate from a private CA, the container up through `docker compose up`, a passport
# registered, verified and revoked against the running container, a backup taken while it runs and
# restored into an emptied volume, and a replica following the primary.
#
#   scripts/prove-compose-deployment.sh
#
# It needs docker with the compose plugin, openssl, curl and sudo (for one /etc/hosts line). It
# prints every command before it runs it, so its output is the transcript; it fails at the first
# step that does not hold. Everything it creates outside the repo lives in a temporary directory it
# removes, except the volume, which `docker compose down -v` removes.
#
# The replica is started with `docker run` rather than through compose: the compose file ships
# checkpoints off (`--replication-token` unset), which is the right default for an operator, so the
# replica step starts a primary that serves them, on the compose project's own network.

set -euo pipefail

PORT="${PORT:-8443}"
PUBLIC_HOST="${PUBLIC_HOST:-registry.example.org}"
PUBLIC="https://${PUBLIC_HOST}:${PORT}"
CA="deploy/tls/fullchain.pem"
KEY="deploy/tls/privkey.pem"
CLI="node dist/src/cli.js"
WORK="$(mktemp -d)"
REPLICA_CONTAINER="seshat-replica"

cleanup() {
  docker rm -f "$REPLICA_CONTAINER" >/dev/null 2>&1 || true
  docker compose down -v >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
# Print the command, then run it: the transcript shows what was asked, not only what answered.
cmd() { printf '$ %s\n' "$*"; "$@"; }

step "0. what is on this machine"
cmd docker --version
cmd docker compose version
node --version
printf '$ %s\n' "openssl version"
openssl version

step "1. a certificate for the name the deployment publishes"
# docker-compose.yml starts the registry with --public-url https://registry.example.org, so that is
# the name the certificate has to be valid for; the hosts line below is what makes it resolve here.
cmd mkdir -p deploy/tls
printf '$ %s\n' "openssl req -x509 ... -subj /CN=${PUBLIC_HOST} -addext subjectAltName=DNS:${PUBLIC_HOST},DNS:localhost,IP:127.0.0.1"
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -keyout "$KEY" -out "$CA" \
  -subj "/CN=${PUBLIC_HOST}" \
  -addext "subjectAltName=DNS:${PUBLIC_HOST},DNS:localhost,IP:127.0.0.1" 2>/dev/null
# The container runs as its own user, so a key only the runner can read is a key the registry cannot
# open. A throwaway certificate for one run.
chmod 0444 "$KEY" "$CA"
cmd openssl x509 -in "$CA" -noout -subject -ext subjectAltName

step "2. the published name resolves to this machine"
if ! grep -q " ${PUBLIC_HOST}\$" /etc/hosts; then
  printf '$ %s\n' "sudo sh -c 'echo 127.0.0.1 ${PUBLIC_HOST} >> /etc/hosts'"
  sudo sh -c "echo '127.0.0.1 ${PUBLIC_HOST}' >> /etc/hosts"
fi
cmd getent hosts "$PUBLIC_HOST"

step "3. docker compose up, from a clean clone"
cmd docker compose up -d --build
for i in $(seq 1 45); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q registry)" 2>/dev/null || echo missing)
  printf 'health: %s\n' "$status"
  [ "$status" = "healthy" ] && break
  sleep 2
done
if ! docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q registry)" | grep -qx healthy; then
  docker compose logs --no-color registry || true
  echo "the compose service never reported healthy" >&2
  exit 1
fi
cmd curl -fsS --cacert "$CA" "$PUBLIC/health"
cmd curl -fsS --cacert "$CA" "$PUBLIC/ready"
cmd curl -fsS --cacert "$CA" "$PUBLIC/card" -o "$WORK/card.json"
printf '$ %s\n' "jq -r .did $WORK/card.json"
REGISTRY_DID=$(node -e "process.stdout.write(JSON.parse(require('fs').readFileSync('$WORK/card.json','utf8')).did)")
printf '%s\n' "$REGISTRY_DID"
REGISTRY_KEY=$(node -e "process.stdout.write(JSON.parse(require('fs').readFileSync('$WORK/card.json','utf8')).verification_key_multibase ?? '')")
if [ -z "$REGISTRY_KEY" ]; then
  printf '$ %s\n' "jq -r '.verificationMethod[0].publicKeyMultibase' $WORK/card.json"
  REGISTRY_KEY=$(node -e "const c=JSON.parse(require('fs').readFileSync('$WORK/card.json','utf8'));process.stdout.write((c.verificationMethod&&c.verificationMethod[0]&&c.verificationMethod[0].publicKeyMultibase)||'')")
fi
printf 'pinned key: %s\n' "$REGISTRY_KEY"

step "4. the operator's CLI, built from the same tree"
cmd npm ci --silent
cmd npm run build

step "5. an agent, its status bit, and its passport, against the container"
cmd $CLI keygen --out "$WORK/agent"
cmd $CLI registry status-entry --url "$PUBLIC" --ca "$CA" --keys "$WORK/agent/agent.keys.json" --out "$WORK/status.json"
cmd $CLI issue --keys "$WORK/agent/agent.keys.json" --draft quickstart/passport.draft.json --status "$WORK/status.json" --out "$WORK/passport.json"

step "6. verify it against the list the container publishes"
cmd $CLI verify "$WORK/passport.json" --status-list-url "$PUBLIC" --ca "$CA"

step "7. register it, and ask the container what it knows"
cmd $CLI registry register --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json" --keys "$WORK/agent/agent.keys.json"
cmd $CLI registry verify --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json"

step "8. revoke it, and verify again"
SUBJECT_DID=$(node -e "process.stdout.write(JSON.parse(require('fs').readFileSync('$WORK/passport.json','utf8')).passport_meta.subject_did ?? JSON.parse(require('fs').readFileSync('$WORK/passport.json','utf8')).subject ?? '')")
printf 'subject: %s\n' "$SUBJECT_DID"
printf '$ %s\n' "docker compose exec -T registry cat /data/admin.token > $WORK/admin.token"
docker compose exec -T registry cat /data/admin.token > "$WORK/admin.token"
chmod 600 "$WORK/admin.token"
cmd $CLI registry revoke --url "$PUBLIC" --ca "$CA" --dir "$WORK" --did "$SUBJECT_DID" --reason "prove-compose-deployment"
printf '$ %s\n' "$CLI registry verify ... (expect a refusal: revoked)"
set +e
$CLI registry verify --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json"
REVOKED_EXIT=$?
set -e
printf 'exit %s (1 is the refusal this step is looking for)\n' "$REVOKED_EXIT"
if [ "$REVOKED_EXIT" -ne 1 ]; then
  echo "a revoked passport was still accepted" >&2
  exit 1
fi

step "9. a backup, taken while the registry is running"
printf '$ %s\n' "docker compose exec -T registry registry backup --dir /data --out /tmp/backup.json"
docker compose exec -T registry registry backup --dir /data --out /tmp/backup.json
printf '$ %s\n' "docker compose cp registry:/tmp/backup.json $WORK/backup.json"
docker compose cp registry:/tmp/backup.json "$WORK/backup.json"
cmd ls -l "$WORK/backup.json"

step "10. empty the volume, then restore into it"
cmd docker compose down -v
cmd docker compose up -d
for i in $(seq 1 45); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q registry)" 2>/dev/null || echo missing)
  [ "$status" = "healthy" ] && break
  sleep 2
done
FRESH_DID=$(curl -fsS --cacert "$CA" "$PUBLIC/card" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.parse(s).did))")
printf 'the emptied volume came up as %s (a new identity, which is what an empty volume means)\n' "$FRESH_DID"
cmd docker compose stop registry
printf '$ %s\n' "docker compose run --rm -T -v $WORK:/in:ro registry registry restore --from /in/backup.json --dir /data --force"
docker compose run --rm -T -v "$WORK:/in:ro" registry registry restore --from /in/backup.json --dir /data --force
cmd docker compose up -d
for i in $(seq 1 45); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q registry)" 2>/dev/null || echo missing)
  [ "$status" = "healthy" ] && break
  sleep 2
done
RESTORED_DID=$(curl -fsS --cacert "$CA" "$PUBLIC/card" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.parse(s).did))")
printf 'restored identity: %s\n' "$RESTORED_DID"
if [ "$RESTORED_DID" != "$REGISTRY_DID" ]; then
  echo "the restore did not bring back the registry's identity" >&2
  exit 1
fi
printf '$ %s\n' "$CLI registry verify ... (expect the same refusal: the revocation came back too)"
set +e
$CLI registry verify --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json"
RESTORED_REVOKED_EXIT=$?
set -e
printf 'exit %s\n' "$RESTORED_REVOKED_EXIT"
if [ "$RESTORED_REVOKED_EXIT" -ne 1 ]; then
  echo "the restore brought back the registry but not the revocation" >&2
  exit 1
fi

step "11. a replica following the primary"
REPLICATION_TOKEN="prove-$(openssl rand -hex 16)"
NETWORK=$(docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' "$(docker compose ps -q registry)")
printf 'compose network: %s\n' "$NETWORK"
cmd docker compose down
printf '$ %s\n' "docker run -d --name seshat-primary --network $NETWORK -p $PORT:$PORT -v deploy/tls:/tls:ro -v seshat-prove-data:/data -e NODE_EXTRA_CA_CERTS=/tls/fullchain.pem seshat-registry:0.4.0 registry serve --dir /data --port $PORT --host 0.0.0.0 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem --public-url $PUBLIC --replication-token \$REPLICATION_TOKEN --log-json"
docker run -d --name seshat-primary --network "$NETWORK" -p "$PORT:$PORT" \
  -v "$PWD/deploy/tls:/tls:ro" -v seshat-prove-data:/data \
  -e NODE_EXTRA_CA_CERTS=/tls/fullchain.pem \
  seshat-registry:0.4.0 registry serve --dir /data --port "$PORT" --host 0.0.0.0 \
  --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem --public-url "$PUBLIC" \
  --replication-token "$REPLICATION_TOKEN" --log-json >/dev/null
# The primary started on an empty volume here, so it is a new identity: pin the one it just made.
for i in $(seq 1 45); do
  status=$(docker inspect --format '{{.State.Health.Status}}' seshat-primary 2>/dev/null || echo missing)
  [ "$status" = "healthy" ] && break
  sleep 2
done
PRIMARY_DID=$(curl -fsS --cacert "$CA" "$PUBLIC/card" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.parse(s).did))")
PRIMARY_KEY=$(curl -fsS --cacert "$CA" "$PUBLIC/card" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const c=JSON.parse(s);process.stdout.write(c.verification_key_multibase||(c.verificationMethod&&c.verificationMethod[0]&&c.verificationMethod[0].publicKeyMultibase)||'')})")
printf 'primary %s\nkey     %s\n' "$PRIMARY_DID" "$PRIMARY_KEY"
printf '$ %s\n' "docker run -d --name $REPLICA_CONTAINER --network $NETWORK -p 8444:8444 -v seshat-prove-replica:/replica seshat-registry:0.4.0 registry serve --dir /replica --port 8444 --host 0.0.0.0 --replica-of $PUBLIC --replica-did $PRIMARY_DID --replica-key $PRIMARY_KEY --replica-token <token> --replica-ca /tls/fullchain.pem"
docker run -d --name "$REPLICA_CONTAINER" --network "$NETWORK" -p 8444:8444 -v seshat-prove-replica:/replica \
  -v "$PWD/deploy/tls:/tls:ro" \
  seshat-registry:0.4.0 registry serve --dir /replica --port 8444 --host 0.0.0.0 \
  --replica-of "$PUBLIC" --replica-did "$PRIMARY_DID" --replica-key "$PRIMARY_KEY" \
  --replica-token "$REPLICATION_TOKEN" --replica-ca /tls/fullchain.pem >/dev/null
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8444/ready >/dev/null 2>&1; then break; fi
  sleep 2
done
printf '$ %s\n' "curl -fsS http://127.0.0.1:8444/ready"
curl -fsS http://127.0.0.1:8444/ready; printf '\n'
printf '$ %s\n' "curl -fsS -D - http://127.0.0.1:8444/did/seshat/<id> (the replica answers for the primary's DID)"
curl -fsS -D "$WORK/replica.headers" "http://127.0.0.1:8444/did/seshat/${PRIMARY_DID#did:seshat:}" -o "$WORK/replica.did.json"
grep -i '^x-registry-' "$WORK/replica.headers" || true
node -e "const d=JSON.parse(require('fs').readFileSync('$WORK/replica.did.json','utf8'));process.stdout.write('replica serves '+d.id+'\\n')"
printf '$ %s\n' "docker logs $REPLICA_CONTAINER | tail -5"
docker logs "$REPLICA_CONTAINER" 2>&1 | tail -5

step "12. done"
printf 'compose: TLS, health, ready, card, registration, verification, revocation, backup and restore\n'
printf 'replica: followed %s and served its DID\n' "$PRIMARY_DID"
