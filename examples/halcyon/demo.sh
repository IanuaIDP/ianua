#!/usr/bin/env bash
# The Halcyon Freight demo on this machine.
#
#   demo.sh up       start everything, seeding Halcyon the first time
#   demo.sh stop     stop the platform, the gateway and the dashboard
#   demo.sh down     stop everything, keeping the data
#   demo.sh reset    stop everything, delete every record, and start again
#   demo.sh status   say what is running
#   demo.sh logs     follow the platform's and the gateway's logs
#   demo.sh code [owner|aisha.rahman|ethan.kowalski]   print a code for now
#
# The database, bus, cache and mail catcher run in Docker (compose.yml).
# The platform, its gateway, the dashboard and Halcyon's backend run from
# this checkout. Everything listens on loopback only. Nothing here
# needs the network once the first `up` has built and pulled what it uses.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
STATE="$HERE/.state"
LOGS="$STATE/logs"
PIDS="$STATE/pids"

API_PORT=57000
GATEWAY_PORT=57443
DASHBOARD_PORT=57300
DASHBOARD_PLAIN_PORT=57301
APPS_DOMAIN=apps.localhost
DASHBOARD_URL="https://app.localhost:$DASHBOARD_PORT"
MODEL_URL="${DEMO_MODEL_URL:-http://127.0.0.1:11434/v1}"
MODEL_NAME="${DEMO_MODEL_NAME:-halcyon-agent}"

export PATH="$HOME/.orbstack/bin:$PATH"

compose() {
  docker compose -f "$HERE/compose.yml" --env-file "$STATE/secrets.env" "$@"
}

say() {
  printf '\033[1m%s\033[0m\n' "$*"
}

fail() {
  printf 'demo: %s\n' "$*" >&2
  exit 1
}

key() {
  openssl rand -hex 32
}

make_secrets() {
  [ -f "$STATE/secrets.env" ] && return
  mkdir -p "$STATE"
  umask 077
  cat >"$STATE/secrets.env" <<EOF
POSTGRES_PASSWORD=$(key)
APP_DATABASE_PASSWORD=$(key)
AUDIT_PURGE_DATABASE_PASSWORD=$(key)
GATEWAY_DATABASE_PASSWORD=$(key)
HMAC_SECRET=$(key)
EVENT_SIGNING_SECRET=$(key)
ENCRYPTION_KEY=$(key)
EOF
}

make_certificates() {
  mkdir -p "$STATE/certs"
  command cp -f "$(mkcert -CAROOT)/rootCA.pem" "$STATE/certs/local-authority.pem"
  [ -f "$STATE/certs/localhost.pem" ] && return
  command -v mkcert >/dev/null || fail "mkcert is needed: brew install mkcert, then mkcert -install once"
  mkdir -p "$STATE/certs"
  mkcert -cert-file "$STATE/certs/apps.pem" -key-file "$STATE/certs/apps-key.pem" \
    "$APPS_DOMAIN" "*.$APPS_DOMAIN" >/dev/null 2>&1
  mkcert -cert-file "$STATE/certs/localhost.pem" -key-file "$STATE/certs/localhost-key.pem" \
    app.localhost localhost 127.0.0.1 >/dev/null 2>&1
}

# The agents' model: qwen2.5:14b with room for a whole run in its context
# (Ollama's default window is a few thousand tokens, and a run that
# outgrows it starts writing its tool calls as text) and a low temperature.
# Made once, from the model already pulled, with no download.
make_model() {
  [ "$MODEL_NAME" = "halcyon-agent" ] || return 0
  command -v ollama >/dev/null || fail "Ollama is needed: brew install ollama, then ollama pull qwen2.5:14b"
  ollama list | grep -q "^halcyon-agent" && return
  ollama create halcyon-agent -f "$HERE/model/Modelfile" >/dev/null
}

make_internal_pki() {
  [ -f "$STATE/pki/ca-cert.pem" ] && return
  "$ROOT/target/debug/ianua" internal-pki --gateway-name localhost --api-name localhost \
    --out "$STATE/pki" >/dev/null
}

build() {
  say "Building the platform and the gateway"
  (cd "$ROOT" && SQLX_OFFLINE=true cargo build --offline -p ianua-server -p ianua-zero --bins)
}

# Writes what the platform and the gateway read. The two share the keys,
# the bus, the cache, the apps domain and the networks upstreams may be on.
write_settings() {
  # shellcheck disable=SC1091
  source "$STATE/secrets.env"
  local db="127.0.0.1:55432/ianua"
  local pki="$STATE/pki"
  local shared
  shared=$(cat <<EOF
APP_ENV=development
LOG_LEVEL=info
DEPLOYMENT=self_hosted
APP_BASE_URL=$DASHBOARD_URL
PROXY_BASE_DOMAIN=$APPS_DOMAIN
PLATFORM_ADDRESSING=flat
PLATFORM_WILDCARD_TLS=true
UPSTREAM_NETWORKS=127.0.0.0/8,::1/128
BUS_URL=nats://127.0.0.1:54222
CACHE_URL=redis://127.0.0.1:56379
NAMESPACE=halcyon
HMAC_SECRET=$HMAC_SECRET
ENCRYPTION_KEY=$ENCRYPTION_KEY
WEBAUTHN_RP_ID=app.localhost
WEBAUTHN_RP_ORIGIN=$DASHBOARD_URL
EOF
)
  cat >"$STATE/platform.env" <<EOF
$shared
MODE=all
HOST=127.0.0.1
PORT=$API_PORT
INTERNAL_PORT=57001
RELAY_PORT=57002
CORS_ORIGIN=$DASHBOARD_URL
TRUSTED_PROXIES=127.0.0.1/32
DATABASE_URL=postgres://ianua_app:$APP_DATABASE_PASSWORD@$db
MIGRATION_DATABASE_URL=postgres://ianua:$POSTGRES_PASSWORD@$db
AUDIT_PURGE_DATABASE_URL=postgres://ianua_audit_purge:$AUDIT_PURGE_DATABASE_PASSWORD@$db
GATEWAY_DATABASE_URL=postgres://ianua_gateway:$GATEWAY_DATABASE_PASSWORD@$db
EVENT_SIGNING_SECRET=$EVENT_SIGNING_SECRET
FILES_DIR=$STATE/files
EMAIL_PROVIDER=smtp
EMAIL_FROM=ianua@halcyon.example.com
EMAIL_FROM_NAME="Halcyon Freight"
SMTP_HOST=127.0.0.1
SMTP_PORT=51025
SMTP_TLS=none
JOB_POLL_INTERVAL_SECONDS=1
RELAY_CA_FILE=$pki/ca-cert.pem
RELAY_TLS_CERT_FILE=$pki/relay-listener-cert.pem
RELAY_TLS_KEY_FILE=$pki/relay-listener-key.pem
GATEWAY_WORKFLOW_URL=https://localhost:57083
GATEWAY_WORKFLOW_CA_FILE=$pki/ca-cert.pem
GATEWAY_WORKFLOW_CLIENT_CERT_FILE=$pki/worker-cert.pem
GATEWAY_WORKFLOW_CLIENT_KEY_FILE=$pki/worker-key.pem
ALLOW_PRIVATE_MODEL_ENDPOINTS=127.0.0.0/8
OUTBOUND_DELIVERY_CA_FILE=$STATE/certs/local-authority.pem
AGENT_MODEL_TIMEOUT_SECONDS=120
DEMO_UPSTREAM_URL=http://127.0.0.1:57100
DEMO_MODEL_ENDPOINT=$MODEL_URL
DEMO_MODEL=$MODEL_NAME
EOF
  [ -f "$STATE/secrets/owner-authenticator" ] &&
    echo "DEMO_OWNER_AUTHENTICATOR_FILE=$STATE/secrets/owner-authenticator" >>"$STATE/platform.env"
  local agent_gateway=""
  [ -f "$STATE/agent-gateway" ] && agent_gateway="$(cat "$STATE/agent-gateway")"
  [ -n "$agent_gateway" ] && echo "AGENT_PROXY_BASE_URL=$agent_gateway" >>"$STATE/platform.env"
  cat >"$STATE/gateway.env" <<EOF
$shared
GATEWAY_DATABASE_URL=postgres://ianua_gateway:$GATEWAY_DATABASE_PASSWORD@$db
DATABASE_MAX_CONNECTIONS=5
API_INTERNAL_URL=https://localhost:57002
API_INTERNAL_CA_FILE=$pki/ca-cert.pem
API_INTERNAL_CLIENT_CERT_FILE=$pki/gateway-cert.pem
API_INTERNAL_CLIENT_KEY_FILE=$pki/gateway-key.pem
GATEWAY_LISTEN=[::]:$GATEWAY_PORT
GATEWAY_STATUS_LISTEN=127.0.0.1:57090
GATEWAY_TLS_CERT=$STATE/certs/apps.pem
GATEWAY_TLS_KEY=$STATE/certs/apps-key.pem
GATEWAY_WORKFLOW_LISTEN=127.0.0.1:57083
GATEWAY_WORKFLOW_CA_FILE=$pki/ca-cert.pem
GATEWAY_WORKFLOW_TLS_CERT_FILE=$pki/workflow-listener-cert.pem
GATEWAY_WORKFLOW_TLS_KEY_FILE=$pki/workflow-listener-key.pem
GATEWAY_SECRETS_DIR=$STATE/secrets
EOF
  mkdir -p "$STATE/files" "$STATE/secrets"
}

# Becomes a command with the settings in one file and nothing else from
# this shell, so the gateway never sees what only the platform holds. It
# runs in the state folder, whose empty `.env` keeps the processes from
# reading the checkout's own. It replaces the calling shell; call it in a
# subshell.
with_settings() {
  local file="$1"
  shift
  touch "$STATE/.env"
  cd "$STATE"
  exec env -i HOME="$HOME" PATH="$PATH" bash -c 'set -a; . "$0"; set +a; exec "$@"' "$file" "$@"
}

# Runs `ianua` with the platform's settings.
platform() {
  (with_settings "$STATE/platform.env" "$ROOT/target/debug/ianua" "$@")
}

start_in_background() {
  local name="$1"
  shift
  mkdir -p "$LOGS" "$PIDS"
  (
    trap '' HUP
    declare -F "$1" >/dev/null && "$@"
    exec "$@"
  ) >"$LOGS/$name.log" 2>&1 &
  echo $! >"$PIDS/$name"
}

running() {
  [ -f "$PIDS/$1" ] && kill -0 "$(cat "$PIDS/$1")" 2>/dev/null
}

wait_for() {
  local what="$1" url="$2"
  for _ in $(seq 1 90); do
    curl -ksf -o /dev/null "$url" && return
    sleep 1
  done
  fail "$what did not come up; see $LOGS"
}

start_platform() {
  running platform && return
  start_in_background platform with_settings "$STATE/platform.env" "$ROOT/target/debug/ianua"
  wait_for "the platform" "http://127.0.0.1:57001/health/live"
}

start_gateway() {
  running gateway && return
  start_in_background gateway with_settings "$STATE/gateway.env" "$ROOT/target/debug/ianua-zero"
  wait_for "the gateway" "http://127.0.0.1:57090/health/live"
}

start_dashboard() {
  running dashboard && return
  local app="$ROOT/dashboard"
  local api="http://127.0.0.1:$API_PORT/api/v1"
  if [ ! -f "$app/.next/BUILD_ID" ] || [ ! -f "$STATE/dashboard-built" ]; then
    say "Building the dashboard (once; needs the network for its icon font)"
    (cd "$app" && API_URL="$api" NEXT_PUBLIC_API_URL="$api" npm run build >"$LOGS/dashboard-build.log" 2>&1) ||
      fail "the dashboard did not build; see $LOGS/dashboard-build.log"
    touch "$STATE/dashboard-built"
  fi
  start_in_background dashboard env API_URL="$api" NEXT_PUBLIC_API_URL="$api" \
    "$app/node_modules/.bin/next" start "$app" --hostname 127.0.0.1 --port "$DASHBOARD_PLAIN_PORT"
  start_in_background dashboard-tls node "$HERE/tls-front.mjs" "$DASHBOARD_PORT" \
    "$DASHBOARD_PLAIN_PORT" "$STATE/certs/localhost.pem" "$STATE/certs/localhost-key.pem"
  wait_for "the dashboard" "$DASHBOARD_URL"
}

start_backend() {
  running backend && return
  start_in_background backend env PORT=57100 \
    HALCYON_JWKS_URL="http://127.0.0.1:$API_PORT/api/v1/organizations/halcyon-freight/tenants/production/.well-known/ianua-assertion-keys.json" \
    node "$HERE/backend/server.mjs"
  wait_for "Halcyon's backend" "http://127.0.0.1:57100/health"
}

# Seeds whatever of Halcyon is missing, then keeps the production
# tenant's address at the gateway from the seeder's report: agents' tool
# calls go there.
seed() {
  say "Seeding Halcyon Freight"
  (umask 077 && platform demo >"$STATE/seeded.txt")
  grep -v "otpauth://" "$STATE/seeded.txt"
  keep_owner_authenticator
  local host
  host=$(awk '$1 == "production" && $2 == "apps" { print $NF }' "$STATE/seeded.txt")
  [ -n "$host" ] || fail "the seeder named no address for the production tenant"
  echo "https://$host:$GATEWAY_PORT" >"$STATE/agent-gateway"
}

# Keeps the owner's authenticator link, which the first seeding prints
# once, so later runs can sign the owner in and the presenter can read the
# owner's codes with `demo.sh code`.
keep_owner_authenticator() {
  local whose link
  while read -r whose link; do
    (umask 077 && printf '%s' "$link" >"$STATE/secrets/$whose-authenticator")
    say "$whose's authenticator is kept in $STATE/secrets/$whose-authenticator"
  done < <(awk '$2 ~ /^otpauth:/ { print $1, $2 }' "$STATE/seeded.txt")
}

# Seeds again once the running platform's worker has set the tenants up:
# where people sign in to their apps waits for that.
seed_after_setup() {
  for _ in $(seq 1 30); do
    platform demo >"$STATE/seeded-again.txt" 2>&1 || fail "seeding again failed; see $STATE/seeded-again.txt"
    grep -q "still being set up" "$STATE/seeded-again.txt" || return 0
    sleep 2
  done
  fail "the tenants were not set up within a minute; see $LOGS/platform.log"
}

up() {
  mkdir -p "$LOGS"
  make_secrets
  make_certificates
  make_model
  [ -x "$ROOT/target/debug/ianua" ] || build
  make_internal_pki
  write_settings
  say "Starting the database, bus, cache and mail catcher"
  compose up -d --wait postgres nats redis mailpit
  say "Bringing the schema up to date"
  platform migrate
  seed
  write_settings
  start_platform
  seed_after_setup
  start_backend
  start_gateway
  start_dashboard
  status
}

stop_one() {
  running "$1" || return 0
  kill "$(cat "$PIDS/$1")" 2>/dev/null || true
  for _ in $(seq 1 30); do
    running "$1" || break
    sleep 1
  done
  rm -f "$PIDS/$1"
}

stop() {
  stop_one dashboard-tls
  stop_one dashboard
  stop_one gateway
  stop_one backend
  stop_one platform
}

down() {
  stop
  [ -f "$STATE/secrets.env" ] && compose down
}

reset() {
  stop
  [ -f "$STATE/secrets.env" ] && compose down -v
  rm -rf "$STATE/seeded.txt" "$STATE/agent-gateway" "$STATE/files" "$LOGS"
  up
}

status() {
  local line
  for name in platform gateway backend dashboard; do
    if running "$name"; then line="up"; else line="down"; fi
    printf '  %-10s %s\n' "$name" "$line"
  done
  echo
  echo "  Dashboard     $DASHBOARD_URL"
  echo "  API           http://127.0.0.1:$API_PORT/api/v1"
  echo "  Apps          https://<tenant address>:$GATEWAY_PORT"
  [ -f "$STATE/agent-gateway" ] && echo "  Production    $(cat "$STATE/agent-gateway")"
  echo "  Mail          http://127.0.0.1:58025"
  echo "  Backend       http://127.0.0.1:57100/_demo/arrivals"
  echo "  Logs          $LOGS"
}

logs() {
  tail -f "$LOGS/platform.log" "$LOGS/gateway.log"
}

# Prints the owner's (Olivia's) or an approver's authenticator code
# for now, for signing in or approving by hand.
code() {
  local whose="${1:-owner}"
  local file="$STATE/secrets/$whose-authenticator"
  [ -f "$file" ] || fail "no authenticator kept for the $whose; run demo.sh up first"
  node "$HERE/totp.mjs" "$file"
}

case "${1:-}" in
  up) up ;;
  stop) stop ;;
  down) down ;;
  reset) reset ;;
  status) status ;;
  logs) logs ;;
  code) code "${2:-owner}" ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
