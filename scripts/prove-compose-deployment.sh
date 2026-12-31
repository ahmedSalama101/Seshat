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
# removes, and it removes the volume with `docker compose down -v`.
#
# The replica step runs the primary through `docker compose run` with `--replication-token` added:
# the compose file ships checkpoints off, which is the right default for an operator, and this is
# the documented flag that turns them on.

set -euo pipefail

PORT="${PORT:-8443}"
PUBLIC_HOST="${PUBLIC_HOST:-registry.example.org}"
PUBLIC="https://${PUBLIC_HOST}:${PORT}"
CA="deploy/tls/fullchain.pem"
KEY="deploy/tls/privkey.pem"
CLI="node dist/src/cli.js"
WORK="$(mktemp -d)"
PRIMARY_CONTAINER="seshat-primary"
REPLICA_CONTAINER="seshat-replica"

cleanup() {
  docker rm -f "$REPLICA_CONTAINER" "$PRIMARY_CONTAINER" >/dev/null 2>&1 || true
  docker compose down -v >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
# Print the command, then run it: the transcript shows what was asked, not only what answered.
cmd() { printf '$ %s\n' "$*"; "$@"; }

# Read one value out of a JSON file, using the library this repository builds.
json() { node -e "const fs=require('fs');const j=JSON.parse(fs.readFileSync('$1','utf8'));process.stdout.write(String($2))"; }

step "0. what is on this machine"
cmd docker --version
cmd docker compose version
printf '$ node --version\n'
node --version
printf '$ openssl version\n'
openssl version

step "1. a certificate for the name the deployment publishes"
# docker-compose.yml starts the registry with --public-url, so that is the name the certificate has
# to be valid for; the hosts line below is what makes it resolve here. The third name is the
# service's own container name, which is how the replica reaches the primary inside the network.
cmd mkdir -p deploy/tls
printf '$ %s\n' "openssl req -x509 ... -subj /CN=${PUBLIC_HOST} -addext subjectAltName=DNS:${PUBLIC_HOST},DNS:${PRIMARY_CONTAINER},DNS:localhost,IP:127.0.0.1"
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -keyout "$KEY" -out "$CA" \
  -subj "/CN=${PUBLIC_HOST}" \
  -addext "subjectAltName=DNS:${PUBLIC_HOST},DNS:${PRIMARY_CONTAINER},DNS:localhost,IP:127.0.0.1" 2>/dev/null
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
for _ in $(seq 1 45); do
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
REGISTRY_DID=$(json "$WORK/card.json" "j.did")
printf 'registry did: %s\n' "$REGISTRY_DID"

step "4. the operator's CLI, built from the same tree, with the proving system"
cmd npm ci --silent
cmd npm run build
# Registering an agent carries a proof of unique possession (R-063), and the client proves it: the zk package is
# where the proving system is, and the CLI refuses to register without it rather than sending a registration a
# registry must refuse. This costs a few seconds per registration and needs the pinned reference string.
cmd bash -c 'cd zk && npm ci --silent && npm run build'

step "5. an agent, its status bit, and its passport, against the container"
cmd $CLI keygen --out "$WORK/agent"
cmd $CLI registry status-entry --url "$PUBLIC" --ca "$CA" --keys "$WORK/agent/agent.keys.json" --out "$WORK/status.json"
cmd $CLI issue --keys "$WORK/agent/agent.keys.json" --draft quickstart/passport.draft.json --status "$WORK/status.json" --out "$WORK/passport.json"
SUBJECT_DID=$(node -e "
const {decodeLayerCredential}=require('./dist/src/index.js');
const p=require('$WORK/passport.json');
process.stdout.write(decodeLayerCredential(p.credentials.C1_core_identity).sub);
")
printf 'subject: %s\n' "$SUBJECT_DID"

step "6. verify it against the list the container publishes"
# Exit 2, not 0: the container has not registered this DID yet, so no registry has bound its key to its identifier,
# and an unchecked verdict is not a pass. The list is reached and checked - that is the line under the verdict.
set +e
$CLI verify "$WORK/passport.json" --status-list-url "$PUBLIC" --ca "$CA" | tee "$WORK/verify-before-registration.txt"
verified=$?
set -e
if [ "$verified" -ne 2 ]; then
  echo "expected exit 2 (unchecked, the DID is not registered yet), got $verified"
  exit 1
fi
grep -q "VALID (not fully checked)" "$WORK/verify-before-registration.txt" || {
  echo "the verdict does not say it was not fully checked"
  exit 1
}

step "7. register it, and ask the container what it knows"
cmd $CLI registry register --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json" --keys "$WORK/agent/agent.keys.json"
cmd $CLI registry verify --url "$PUBLIC" --ca "$CA" --passport "$WORK/passport.json"

step "8. revoke it, and verify again"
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
# `docker compose exec` runs its command instead of the image's ENTRYPOINT, so the CLI has to be
# named here: `registry backup` alone is not a program in the image.
printf '$ %s\n' "docker compose exec -T registry node dist/src/cli.js registry backup --dir /data --out /tmp/backup.json"
docker compose exec -T registry node dist/src/cli.js registry backup --dir /data --out /tmp/backup.json
printf '$ %s\n' "docker compose cp registry:/tmp/backup.json $WORK/backup.json"
docker compose cp registry:/tmp/backup.json "$WORK/backup.json"
cmd ls -l "$WORK/backup.json"
# The backup is mode 0600 and owned by whoever took it out of the container, and the restore runs as
# the image's own user. A file it cannot read is a restore that fails with EACCES, which is what the
# first run of this step did.
chmod 0755 "$WORK"
chmod 0644 "$WORK/backup.json"

step "10. empty the volume, then restore into it"
cmd docker compose down -v
cmd docker compose up -d
for _ in $(seq 1 45); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q registry)" 2>/dev/null || echo missing)
  [ "$status" = "healthy" ] && break
  sleep 2
done
FRESH_DID=$(curl -fsS --cacert "$CA" "$PUBLIC/card" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.parse(s).did))")
printf 'the emptied volume came up as %s (a new identity, which is what an empty volume means)\n' "$FRESH_DID"
if [ "$FRESH_DID" = "$REGISTRY_DID" ]; then
  echo "the volume was not empty: this step proves nothing" >&2
  exit 1
fi
# That run wrote a new registry's keys into the volume, and restore refuses to overwrite another
# registry's identity — correctly. Empty it again, then restore into it: an empty directory is what
# a restore after a loss actually has.
cmd docker compose down -v
printf '$ %s\n' "docker compose run --rm -T -v $WORK:/in:ro registry registry restore --from /in/backup.json --dir /data"
docker compose run --rm -T -v "$WORK:/in:ro" registry registry restore --from /in/backup.json --dir /data
cmd docker compose up -d
for _ in $(seq 1 45); do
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
PRIMARY_KEY=$(node -e "
const fs=require('fs');
const {decodeLayerCredential}=require('./dist/src/index.js');
const card=JSON.parse(fs.readFileSync('$WORK/card.json','utf8'));
process.stdout.write(decodeLayerCredential(card.c1_credential).layer.cryptographic_keys.verification_key.public_key_multibase);
")
printf 'pinned key: %s\n' "$PRIMARY_KEY"
cmd docker compose stop registry
printf '$ %s\n' "docker compose run -d --name $PRIMARY_CONTAINER --service-ports registry registry serve --dir /data --port $PORT --host 0.0.0.0 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem --public-url $PUBLIC --replication-token <token> --log-json"
docker compose run -d --name "$PRIMARY_CONTAINER" --service-ports registry \
  registry serve --dir /data --port "$PORT" --host 0.0.0.0 \
  --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem --public-url "$PUBLIC" \
  --replication-token "$REPLICATION_TOKEN" --log-json >/dev/null
for _ in $(seq 1 45); do
  if curl -fsS --cacert "$CA" "$PUBLIC/ready" >/dev/null 2>&1; then break; fi
  sleep 2
done
printf '$ %s\n' "curl -fsS --cacert $CA $PUBLIC/replication/checkpoint -H 'Authorization: Bearer <token>' -o $WORK/checkpoint.jwt"
curl -fsS --cacert "$CA" "$PUBLIC/replication/checkpoint" -H "Authorization: Bearer $REPLICATION_TOKEN" -o "$WORK/checkpoint.jwt"
cmd ls -l "$WORK/checkpoint.jwt"

printf '$ %s\n' "docker run -d --name $REPLICA_CONTAINER --network $NETWORK -p 8444:8444 -v seshat-prove-replica:/data -v $PWD/deploy/tls:/tls:ro seshat-registry:1.0.0 registry serve --dir /data --port 8444 --host 0.0.0.0 --replica-of https://$PRIMARY_CONTAINER:$PORT --replica-did $REGISTRY_DID --replica-key <key> --replica-token <token> --replica-ca /tls/fullchain.pem"
docker run -d --name "$REPLICA_CONTAINER" --network "$NETWORK" -p 8444:8444 \
  -v seshat-prove-replica:/data -v "$PWD/deploy/tls:/tls:ro" \
  seshat-registry:1.0.0 registry serve --dir /data --port 8444 --host 0.0.0.0 \
  --replica-of "https://${PRIMARY_CONTAINER}:${PORT}" --replica-did "$REGISTRY_DID" \
  --replica-key "$PRIMARY_KEY" --replica-token "$REPLICATION_TOKEN" \
  --replica-ca /tls/fullchain.pem >/dev/null
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8444/ready >/dev/null 2>&1; then break; fi
  sleep 2
done
printf '$ %s\n' "curl -fsS http://127.0.0.1:8444/ready"
curl -fsS http://127.0.0.1:8444/ready; printf '\n'
# The registry's own DID is not a /did/seshat route: that route answers for registered subjects. The
# replica's card is where its identity shows, and the subject the primary registered is what shows it
# replicated the records rather than only the header.
printf '$ %s\n' "curl -fsS http://127.0.0.1:8444/card"
REPLICA_DID=$(curl -fsS http://127.0.0.1:8444/card | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.parse(s).did))")
printf 'the replica publishes the card of %s\n' "$REPLICA_DID"
if [ "$REPLICA_DID" != "$REGISTRY_DID" ]; then
  echo "the replica is serving a different registry" >&2
  exit 1
fi
printf '$ %s\n' "curl -fsS -D - http://127.0.0.1:8444/did/seshat/<the subject the primary registered>"
curl -fsS -D "$WORK/replica.headers" "http://127.0.0.1:8444/did/seshat/${SUBJECT_DID#did:seshat:}" -o "$WORK/replica.did.json"
grep -i '^x-registry-' "$WORK/replica.headers" || true
node -e "const d=JSON.parse(require('fs').readFileSync('$WORK/replica.did.json','utf8'));process.stdout.write('the replica serves '+d.id+'\n')"
printf '$ %s\n' "curl -fsS http://127.0.0.1:8444/statuslist -o /dev/null"
curl -fsS http://127.0.0.1:8444/statuslist -o "$WORK/replica.statuslist"
cmd ls -l "$WORK/replica.statuslist"
printf '$ %s\n' "docker logs $REPLICA_CONTAINER | tail -5"
docker logs "$REPLICA_CONTAINER" 2>&1 | tail -5

step "12. done"
printf 'compose: TLS, health, ready, card, registration, verification, revocation, backup and restore\n'
printf 'replica: followed %s and served its DID\n' "$REGISTRY_DID"
