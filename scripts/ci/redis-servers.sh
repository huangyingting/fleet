#!/usr/bin/env bash
# Redis servers for the gated tests: plain, with a password (AUTH), with
# an ACL user, and over TLS (a CA and a server certificate made here for
# localhost), all on 127.0.0.1. Writes the WAFI_TEST_REDIS_* variables the
# tests read to <dir>/env (and env.sh, with `export`s) and, on GitHub
# Actions, to $GITHUB_ENV; <dir>/auth.env has the AUTH server as a URL and
# a password apart.
#
#   scripts/ci/redis-servers.sh <dir>
#
# Ports 6379 (plain), 6380 (AUTH), 6381 (ACL), 6382 (TLS), or from
# REDIS_BASE_PORT on (a machine with its own Redis on 6379). Needs
# redis-server built with TLS (Debian's and Ubuntu's are) and openssl;
# installs redis-server with apt when missing.
set -euo pipefail
DIR=${1:?usage: scripts/ci/redis-servers.sh <dir>}
mkdir -p "$DIR"
cd "$DIR"
if ! command -v redis-server >/dev/null; then
  sudo apt-get update -qq && sudo apt-get install -y -qq redis-server >/dev/null
  sudo systemctl stop redis-server 2>/dev/null || true
fi

B=${REDIS_BASE_PORT:-6379}
PLAIN=$B AUTH=$((B + 1)) ACL=$((B + 2)) TLS=$((B + 3))
PASSWORD=$(openssl rand -hex 16)
ACL_PASSWORD=$(openssl rand -hex 16)

# A CA, and a certificate for localhost and 127.0.0.1 it signs.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=wafi test CA" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' >ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 2 -extfile ext.cnf -out server.pem 2>/dev/null

common=(--daemonize yes --bind 127.0.0.1 --save "" --appendonly no --dir "$DIR")
redis-server "${common[@]}" --port "$PLAIN" --logfile plain.log --pidfile "$DIR/plain.pid"
redis-server "${common[@]}" --port "$AUTH" --requirepass "$PASSWORD" --logfile auth.log --pidfile "$DIR/auth.pid"
redis-server "${common[@]}" --port "$ACL" --logfile acl.log --pidfile "$DIR/acl.pid"
redis-server "${common[@]}" --port 0 --tls-port "$TLS" --tls-cert-file server.pem \
  --tls-key-file server.key --tls-ca-cert-file ca.pem --tls-auth-clients no \
  --logfile tls.log --pidfile "$DIR/tls.pid"

up() { # redis-cli arguments
  for _ in $(seq 100); do
    [ "$(redis-cli "$@" ping 2>/dev/null)" = PONG ] && return 0
    sleep 0.1
  done
  echo "Redis ($*) did not come up" >&2
  return 1
}
up -p "$PLAIN"
up -p "$AUTH" -a "$PASSWORD" --no-auth-warning
up -p "$ACL"
up --tls --cacert ca.pem -h localhost -p "$TLS"
# An ACL user (as Entra users are on Azure Managed Redis), and the default
# user switched off.
redis-cli -p "$ACL" ACL SETUSER wafi on ">$ACL_PASSWORD" '~*' '&*' '+@all' >/dev/null
redis-cli -p "$ACL" ACL SETUSER default off >/dev/null

cat >"$DIR/env" <<VARS
WAFI_TEST_REDIS_URL=redis://127.0.0.1:$PLAIN
WAFI_TEST_REDIS_AUTH_URL=redis://:$PASSWORD@127.0.0.1:$AUTH
WAFI_TEST_REDIS_ACL_URL=redis://wafi:$ACL_PASSWORD@127.0.0.1:$ACL
WAFI_TEST_REDIS_TLS_URL=rediss://localhost:$TLS
WAFI_TEST_REDIS_CA=$DIR/ca.pem
VARS
# For tests that take a URL and a password apart (WAFI_TEST_REDIS_URL,
# WAFI_TEST_REDIS_PASSWORD): the AUTH server so.
cat >"$DIR/auth.env" <<VARS
WAFI_TEST_REDIS_URL=redis://127.0.0.1:$AUTH
WAFI_TEST_REDIS_PASSWORD=$PASSWORD
VARS
if [ -n "${GITHUB_ENV:-}" ]; then
  cat "$DIR/env" >>"$GITHUB_ENV"
fi
sed 's/^/export /' "$DIR/env" >"$DIR/env.sh"
echo "Redis: plain $PLAIN, AUTH $AUTH, ACL $ACL, TLS $TLS ($DIR/env; stop: kill \$(cat $DIR/*.pid))"
