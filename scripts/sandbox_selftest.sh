#!/usr/bin/env bash
# Phase 1 exit check: a scratch app builds from the Dockerfile, serves on
# localhost, gets audited once, and tears down and recreates clean, all from
# scripts with logs written to disk.
#
# Usage: scripts/sandbox_selftest.sh
# Logs:  $RUNS_ROOT/_selftest/<UTC timestamp>/
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$RUNS_ROOT/_selftest/$STAMP"
NAME="selftest"
URL="http://127.0.0.1:${SANDBOX_HOST_PORT}"
mkdir -p "$OUT"

PASS=0 FAIL=0
check() { # description, actual, expected
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1"
  else FAIL=$((FAIL+1)); log "FAIL  $1 (got '$2', expected '$3')"; fi
}
hit() { curl -s --max-time 5 -X POST "$URL/hit" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hits"])'; }
cleanup() { "$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --quiet || true; }
trap cleanup EXIT

require_docker

# Work on a copy, with a planted stale database the build must strip.
APP="$OUT/app"
cp -R "$REPO_ROOT/audit/fixtures/scratch" "$APP"
python3 - "$APP/scratch.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT)")
c.executemany("INSERT INTO hits DEFAULT VALUES", [()] * 41)
c.commit()
PY

# --- cycle 1 -----------------------------------------------------------------
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$APP" --name "$NAME" --log-dir "$OUT/cycle1"
check "cycle1: sandbox healthy" "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["status"])' "$OUT/cycle1/sandbox.json")" "healthy"
check "cycle1: stale DB stripped from build (first hit = 1)" "$(hit)" "1"
check "cycle1: state persists within a run (second hit = 2)" "$(hit)" "2"

bind="$(docker port "$NAME" "${SANDBOX_CONTAINER_PORT}/tcp" | head -1)"
check "port bound to localhost only" "${bind%%:*}" "127.0.0.1"
check "container runs as non-root" "$(docker exec "$NAME" id -u)" "10001"

require_audit_python
"$AUDIT_PYTHON" "$REPO_ROOT/audit/run_audit.py" --target "$URL/" --out "$OUT/cycle1/audit" 2>/dev/null \
  && audit_rc=0 || audit_rc=$?
check "audit ran and wrote a summary" "$audit_rc:$(test -s "$OUT/cycle1/audit/summary.json" && echo yes)" "0:yes"

"$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --log-dir "$OUT/cycle1"
check "teardown removed container" "$(container_exists "$NAME" && echo present || echo gone)" "gone"
check "teardown removed image" "$(docker image inspect "$(image_name_for "$NAME")" >/dev/null 2>&1 && echo present || echo gone)" "gone"
check "teardown saved container logs" "$(test -f "$OUT/cycle1/run.log" && echo yes)" "yes"

# --- cycle 2: recreate must be clean -----------------------------------------
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$APP" --name "$NAME" --log-dir "$OUT/cycle2"
check "cycle2: recreated app starts clean (first hit = 1)" "$(hit)" "1"
"$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --log-dir "$OUT/cycle2"

# --- broken app must report a failure, not "healthy" -------------------------
BROKEN="$OUT/broken_app"
mkdir -p "$BROKEN"
printf 'Flask==3.1.2\n' > "$BROKEN/requirements.txt"
printf 'raise SystemExit("boom")\n' > "$BROKEN/app.py"
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$BROKEN" --name "$NAME" --log-dir "$OUT/broken" \
  && rc=0 || rc=$?
check "crashing app reported as start_failed (exit 3)" "$rc" "3"
"$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --quiet

printf 'pass=%s fail=%s\n' "$PASS" "$FAIL" > "$OUT/summary.txt"
log "self-test: $PASS passed, $FAIL failed (logs: $OUT)"
[ "$FAIL" -eq 0 ]
