#!/bin/sh
# Container entrypoint for the public demo: starts the API on localhost and the
# dashboard on $PORT. If no client key is supplied, a random one is generated
# for this boot and shared only between the two processes.
set -eu

API_DIR="${API_DIR:-/app/backend}"
WEB_DIR="${WEB_DIR:-/app/web}"
PY="${PY:-python}"
export PORT="${PORT:-3000}"
API_PORT="${API_PORT:-8000}"

if [ -z "${SENTINEL_API_KEYS:-}" ]; then
  SENTINEL_API_KEYS="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(32))')"
fi
export SENTINEL_API_KEYS
export SENTINEL_ENVIRONMENT="${SENTINEL_ENVIRONMENT:-production}"
export SENTINEL_TRUST_PROXY_HEADERS="${SENTINEL_TRUST_PROXY_HEADERS:-true}"
export SENTINEL_BENCHMARK_ON_STARTUP="${SENTINEL_BENCHMARK_ON_STARTUP:-true}"
export SENTINEL_LLM_PROVIDER="${SENTINEL_LLM_PROVIDER:-mock}"

cd "$API_DIR"
"$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$API_PORT" --no-access-log &
API_PID=$!

i=0
until "$PY" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${API_PORT}/api/v1/health', timeout=2)" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 60 ] || ! kill -0 "$API_PID" 2>/dev/null; then
    echo "SENTINEL API failed to start" >&2
    exit 1
  fi
  sleep 1
done

cd "$WEB_DIR"
export HOSTNAME=0.0.0.0
SENTINEL_API_URL="http://127.0.0.1:$API_PORT" SENTINEL_API_KEY="${SENTINEL_API_KEYS%%,*}" node server.js &
WEB_PID=$!

trap 'kill "$API_PID" "$WEB_PID" 2>/dev/null' INT TERM
# Exit (and let the platform restart us) if either process dies.
while kill -0 "$API_PID" 2>/dev/null && kill -0 "$WEB_PID" 2>/dev/null; do sleep 5; done
kill "$API_PID" "$WEB_PID" 2>/dev/null || true
exit 1
