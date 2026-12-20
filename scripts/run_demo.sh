#!/usr/bin/env bash
#
# SecPulse one-command demo (Linux/macOS).
#
# Runs the full pipeline against the bundled vulnerable target, then retests
# against the patched variant:
#   recon -> pentest checks -> bug chaining -> PoC report -> SOC detection -> retest
#
# Everything is strictly local (127.0.0.1). No external systems are touched.
#
# Usage:
#   ./scripts/run_demo.sh            # local python+go orchestration (default)
#   TARGET_PORT=8090 ./scripts/run_demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PORT="${TARGET_PORT:-8080}"
TARGET="http://127.0.0.1:${PORT}"
PY="${PYTHON:-python3}"
LOGDIR="$ROOT/demo_target/logs"
LOGFILE="$LOGDIR/access.jsonl"
RECON_BIN="$ROOT/bin/secpulse-recon"

mkdir -p "$ROOT/bin" "$ROOT/reports" "$LOGDIR"
: > "$LOGFILE"

APP_PID=""
cleanup() { [ -n "$APP_PID" ] && kill "$APP_PID" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

wait_health() {
  for _ in $(seq 1 30); do
    if curl -fs "${TARGET}/health" >/dev/null 2>&1; then return 0; fi
    sleep 0.3
  done
  echo "demo target did not become healthy on ${TARGET}" >&2
  return 1
}

start_app() { # $1 = PATCHED value, $2 = logfile
  PATCHED="$1" LOG_FILE="$2" HOST=127.0.0.1 PORT="$PORT" "$PY" demo_target/app.py \
    >/tmp/secpulse_app.out 2>/tmp/secpulse_app.err &
  APP_PID=$!
}

stop_app() { [ -n "$APP_PID" ] && kill "$APP_PID" >/dev/null 2>&1 || true; APP_PID=""; sleep 1; }

# --- 0. Build the Go recon binary (optional; pipeline falls back to `go run`) --
if command -v go >/dev/null 2>&1; then
  log "Building Go recon binary"
  ( cd cmd/secpulse-recon && GOFLAGS=-mod=mod go build -o "$RECON_BIN" . )
else
  echo "go not found — recon will be skipped (Python pipeline still runs)."
  RECON_BIN=""
fi

# --- 1. Start the VULNERABLE target -------------------------------------------
log "Starting vulnerable demo target on ${TARGET}"
start_app "false" "$LOGFILE"
wait_health

# --- 2. Generate brute-force auth traffic (so the SOC rules have signal) ------
log "Generating brute-force login traffic"
for i in $(seq 1 7); do
  curl -s -o /dev/null -X POST "${TARGET}/login" \
    -H "Content-Type: application/json" -H "X-Forwarded-For: 203.0.113.9" \
    -d "{\"username\":\"admin\",\"password\":\"wrong${i}\"}" || true
done

# --- 3. Full scan: recon -> checks -> cloud -> chain -> report -> SOC -> triage
log "Running SecPulse full pipeline (vulnerable target)"
RECON_ARG=()
[ -n "$RECON_BIN" ] && RECON_ARG=(--recon-bin "$RECON_BIN")
"$PY" -m secpulse.cli --target "$TARGET" --logs "$LOGFILE" "${RECON_ARG[@]}"

stop_app

# --- 4. Start the PATCHED target and retest -----------------------------------
log "Starting PATCHED demo target for retest"
start_app "true" "$LOGDIR/patched.jsonl"
wait_health

log "Running SecPulse retest (patched target)"
set +e
"$PY" -m secpulse.cli --retest --target "$TARGET"
RETEST_RC=$?
set -e

stop_app

log "Done. Reports in ./reports/"
ls -1 reports/
echo
echo "Retest exit code: ${RETEST_RC} (0 = all previously-failing checks now fixed)"
