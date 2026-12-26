#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
#
# Prove the deployment the compose file describes, without a container.
#
# This is the no-container path, for a machine without docker: what the container has to do is start
# a registry with TLS from files, on a persistent directory, serve over HTTPS, and survive a restart
# with the same identity and the same data. The container itself is proved separately, on a machine
# that has docker, by scripts/prove-compose-deployment.sh.
# This script does exactly that, from a clean directory, and fails loudly at the first step that
# does not hold.
#
#   scripts/prove-deployment.sh
#
# It needs openssl and curl. Everything it creates lives in a temporary directory it removes.

set -euo pipefail

PORT="${PORT:-8443}"
WORK="$(mktemp -d)"
trap 'kill "${PID:-}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

DATA="$WORK/data"
TLS="$WORK/tls"
mkdir -p "$DATA" "$TLS"

echo "== 1. a certificate, as deploy/tls would hold one"
openssl req -x509 -newkey rsa:2048 -sha256 -days 2 -nodes \
  -keyout "$TLS/privkey.pem" -out "$TLS/fullchain.pem" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 600 "$TLS/privkey.pem"
echo "   $TLS/fullchain.pem and privkey.pem (mode 600)"

echo "== 2. start it the way the compose file does: /data, TLS, json logs"
node dist/src/cli.js registry serve \
  --dir "$DATA" --port "$PORT" --host 127.0.0.1 \
  --tls-cert "$TLS/fullchain.pem" --tls-key "$TLS/privkey.pem" \
  --public-url "https://127.0.0.1:$PORT" --log-json > "$WORK/serve.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  if grep -q "registry listening on" "$WORK/serve.log" 2>/dev/null; then break; fi
  sleep 0.2
done
grep -q "registry listening on" "$WORK/serve.log" || { echo "the registry never started:"; cat "$WORK/serve.log"; exit 1; }
DID_FIRST="$(grep "registry did" "$WORK/serve.log" | awk '{print $3}')"
echo "   listening, did $DID_FIRST"

echo "== 3. it serves over HTTPS, with the certificate it was given"
health="$(curl -sS --cacert "$TLS/fullchain.pem" "https://127.0.0.1:$PORT/health")"
echo "$health" | grep -q '"ok": true' || { echo "health did not answer ok: $health"; exit 1; }
ready="$(curl -sS --cacert "$TLS/fullchain.pem" "https://127.0.0.1:$PORT/ready")"
echo "$ready" | grep -q '"ready": true' || { echo "ready did not answer ready: $ready"; exit 1; }
curl -sS --cacert "$TLS/fullchain.pem" "https://127.0.0.1:$PORT/statuslist" > "$WORK/statuslist.jws"
echo "   /health ok, /ready ready, /statuslist $(wc -c < "$WORK/statuslist.jws") bytes"

echo "== 4. plain HTTP to the TLS port is refused rather than downgraded"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/health" || true)"
[ "$code" = "000" ] || { echo "plain HTTP answered $code on the TLS port"; exit 1; }
echo "   plain HTTP refused"

echo "== 5. a request id comes back, and the log has one JSON object per request"
rid="$(curl -sS -D - -o /dev/null --cacert "$TLS/fullchain.pem" "https://127.0.0.1:$PORT/health" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-request-id"{print $2}')"
[ -n "$rid" ] || { echo "no x-request-id header"; exit 1; }
grep -q "\"request_id\":\"$rid\"" "$WORK/serve.log" || { echo "the log has no record for $rid"; exit 1; }
echo "   request id $rid is in the log"

echo "== 6. reserve a bit, so there is state that has to survive"
# The reservation route takes a self-signed C1 that binds the request to a key: an unsigned POST is refused, and
# rightly, because a bit anyone could reserve for any DID would let one party fill the list. So the client signs it,
# through the same command the README uses.
node dist/src/cli.js keygen --out "$WORK/agent" > /dev/null
node dist/src/cli.js registry status-entry \
  --url "https://127.0.0.1:$PORT" --keys "$WORK/agent/agent.keys.json" \
  --ca "$TLS/fullchain.pem" --out "$WORK/status.json" > "$WORK/status.log"
grep -q "^index    0$" "$WORK/status.log" || { echo "status-entry did not reserve index 0:"; cat "$WORK/status.log"; exit 1; }
AGENT_DID="$(awk '$1 == "did" {print $2}' "$WORK/status.log")"
echo "   reserved index 0 for $AGENT_DID"

echo "== 7. restart: same directory, same DID, same data"
kill -TERM "$PID"
wait "$PID" || true
grep -q "closed" "$WORK/serve.log" || { echo "the drain did not finish cleanly"; tail -5 "$WORK/serve.log"; exit 1; }
node dist/src/cli.js registry serve \
  --dir "$DATA" --port "$PORT" --host 127.0.0.1 \
  --tls-cert "$TLS/fullchain.pem" --tls-key "$TLS/privkey.pem" \
  --public-url "https://127.0.0.1:$PORT" --log-json > "$WORK/serve2.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  if grep -q "registry listening on" "$WORK/serve2.log" 2>/dev/null; then break; fi
  sleep 0.2
done
DID_SECOND="$(grep "registry did" "$WORK/serve2.log" | awk '{print $3}')"
[ "$DID_FIRST" = "$DID_SECOND" ] || { echo "the DID changed across the restart: $DID_FIRST -> $DID_SECOND"; exit 1; }
# The same key asks again: a reservation is one bit per DID, so the answer is the index it already holds. A
# registry that lost its state would hand out a different one, or refuse the DID it no longer knows.
node dist/src/cli.js registry status-entry \
  --url "https://127.0.0.1:$PORT" --keys "$WORK/agent/agent.keys.json" \
  --ca "$TLS/fullchain.pem" > "$WORK/status2.log"
grep -q "^index    0$" "$WORK/status2.log" || { echo "the reservation did not survive:"; cat "$WORK/status2.log"; exit 1; }
grep -q "^did      $AGENT_DID$" "$WORK/status2.log" || { echo "the registry answers for a different DID after the restart"; exit 1; }
echo "   same DID $DID_SECOND, reservation intact"

echo "== 8. backup, wipe, restore: the registry comes back as itself"
node dist/src/cli.js registry backup --dir "$DATA" --out "$WORK/backup.json" > /dev/null
kill -TERM "$PID"
wait "$PID" || true
mv "$DATA" "$WORK/data-old"
node dist/src/cli.js registry restore --from "$WORK/backup.json" --dir "$DATA" > "$WORK/restore.log"
grep -q "restored" "$WORK/restore.log" || { echo "restore failed"; cat "$WORK/restore.log"; exit 1; }
node dist/src/cli.js registry serve \
  --dir "$DATA" --port "$PORT" --host 127.0.0.1 \
  --tls-cert "$TLS/fullchain.pem" --tls-key "$TLS/privkey.pem" > "$WORK/serve3.log" 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  if grep -q "registry listening on" "$WORK/serve3.log" 2>/dev/null; then break; fi
  sleep 0.2
done
DID_THIRD="$(grep "registry did" "$WORK/serve3.log" | awk '{print $3}')"
[ "$DID_FIRST" = "$DID_THIRD" ] || { echo "the restored registry has a different DID: $DID_FIRST -> $DID_THIRD"; exit 1; }
echo "   restored registry is $DID_THIRD"

echo
echo "proved: TLS from files, a persistent directory, /health and /ready, a request id in the log,"
echo "a clean drain, the same DID and the same data across a restart, and a backup restored."
echo "not proved: docker compose up. CI builds the image and runs it with and without TLS, and waits"
echo "for its healthcheck, but nothing runs the compose file itself."
