#!/usr/bin/env bash
# One-command local launcher for SENTINEL AI (Linux, macOS, Windows Git Bash).
#   ./run.bash            install what is missing, start API + dashboard, open the browser
#   ./run.bash --test     also run the backend test suite first
#   ./run.bash --bench    also run the red-team benchmark (saved to backend/benchmark/results)
# Stop everything with Ctrl+C.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
API_PORT="${API_PORT:-8000}"
WEB_PORT="${WEB_PORT:-3000}"
RUN_TESTS=0; RUN_BENCH=0
for arg in "$@"; do
  case "$arg" in
    --test) RUN_TESTS=1 ;;
    --bench) RUN_BENCH=1 ;;
    -h|--help) sed -n 2,6p "$0"; exit 0 ;;
    *) echo "unknown option: $arg"; exit 2 ;;
  esac
done

say() { printf '\033[1;36m[sentinel]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[sentinel]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- backend
cd "$ROOT/backend"
PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || die "Python 3.11+ is required"
if [ ! -d .venv ]; then
  say "creating Python virtualenv"
  "$PY" -m venv .venv
fi
if [ -x .venv/Scripts/python.exe ]; then VPY=.venv/Scripts/python.exe; else VPY=.venv/bin/python; fi
if ! "$VPY" -c "import fastapi, sqlalchemy, anthropic" >/dev/null 2>&1; then
  say "installing backend dependencies"
  "$VPY" -m pip install -q --upgrade pip
  "$VPY" -m pip install -q -r requirements-dev.txt
fi
[ -f "$ROOT/.env" ] && { set -a; . "$ROOT/.env"; set +a; say "loaded .env"; }
export PYTHONIOENCODING=utf-8

if [ "$RUN_TESTS" = 1 ]; then say "running tests"; "$VPY" -m pytest -q; fi
if [ "$RUN_BENCH" = 1 ]; then say "running benchmark"; "$VPY" -m app.benchmark run; fi

# --------------------------------------------------------------- frontend
cd "$ROOT/frontend"
command -v npm >/dev/null || die "Node.js 20+ (npm) is required"
if [ ! -d node_modules ]; then
  say "installing dashboard dependencies"
  npm install --no-audit --no-fund
fi

# ------------------------------------------------------------------ start
PIDS=()
cleanup() {
  say "stopping"
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

say "starting API on http://localhost:$API_PORT (docs at /docs)"
( cd "$ROOT/backend" && exec "$VPY" -m uvicorn app.main:app --host 127.0.0.1 --port "$API_PORT" ) &
PIDS+=($!)

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$API_PORT/api/v1/health" >/dev/null 2>&1; then break; fi
  sleep 0.5
done
curl -fsS "http://127.0.0.1:$API_PORT/api/v1/health" >/dev/null 2>&1 || die "API did not start"

say "starting dashboard on http://localhost:$WEB_PORT"
( cd "$ROOT/frontend" && SENTINEL_API_URL="http://127.0.0.1:$API_PORT" exec npx next dev -p "$WEB_PORT" ) &
PIDS+=($!)

for _ in $(seq 1 120); do
  if curl -fsS "http://127.0.0.1:$WEB_PORT" >/dev/null 2>&1; then break; fi
  sleep 1
done

URL="http://localhost:$WEB_PORT"
[ -n "${NO_BROWSER:-}" ] || case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) start "" "$URL" ;;
  Darwin) open "$URL" ;;
  *) command -v xdg-open >/dev/null && xdg-open "$URL" >/dev/null 2>&1 || true ;;
esac
say "ready: dashboard $URL  |  API http://localhost:$API_PORT/docs  |  Ctrl+C to stop"
wait
