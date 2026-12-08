#!/usr/bin/env bash
# Isolation check for real audits: the app and the audit container on a
# per-audit --internal network. Proves each isolation property directly.
#
# Usage: scripts/audit_selftest.sh
# Logs:  $RUNS_ROOT/_audit_selftest/<UTC timestamp>/
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$RUNS_ROOT/_audit_selftest/$STAMP"
NAME="vd-audit-selftest"
NET="$NAME-net"
AUDITOR="$NAME-audit"
mkdir -p "$OUT/audit"

PASS=0 FAIL=0
check() { # description, actual, expected
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1"
  else FAIL=$((FAIL+1)); log "FAIL  $1 (got '$2', expected '$3')"; fi
}
cleanup() {
  docker rm -f "$AUDITOR" >/dev/null 2>&1 || true
  "$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --quiet || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Python one-liner: GET a URL, print the HTTP status or "blocked".
FETCH='import sys, urllib.request, urllib.error
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("blocked")'
# Run a command in the audit container with the real isolation flags.
in_auditor() { audit_container_run "$NET" "$AUDITOR" "$OUT/audit" "" --entrypoint "$1" "$AUDIT_IMAGE" "${@:2}"; }

require_docker
AUDIT_IMAGE="$("$REPO_ROOT/scripts/build_audit_image.sh")"
log "audit image: $AUDIT_IMAGE"

docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --internal --label vibe.sandbox=1 "$NET" >/dev/null
check "network is internal" "$(docker network inspect -f '{{.Internal}}' "$NET")" "true"

# --- the app container ---------------------------------------------------------
APP="$OUT/app"
cp -R "$REPO_ROOT/audit/fixtures/scratch" "$APP"
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$APP" --name "$NAME" --log-dir "$OUT/sandbox" --network "$NET" \
  && up_rc=0 || up_rc=$?
check "app healthy on the internal network" "$up_rc" "0"
check "app has no host port" "$(docker port "$NAME" | wc -l | tr -d ' ')" "0"
check "app runs as non-root" "$(docker exec "$NAME" id -u)" "10001"
check "app's packages were installed by the app user, not root" \
  "$(docker exec "$NAME" sh -c 'stat -c %U /opt/venv/lib/python3.12/site-packages/flask')" "app"
check "app cannot reach the internet" \
  "$(docker exec "$NAME" python -c "$FETCH" https://pypi.org/ 2>/dev/null)" "blocked"

# --- the audit container -------------------------------------------------------
check "auditor reaches the app by its alias" \
  "$(in_auditor python -c "$FETCH" "http://${AUDIT_APP_HOST}:${SANDBOX_CONTAINER_PORT}/")" "200"
check "auditor cannot reach the internet" "$(in_auditor python -c "$FETCH" https://pypi.org/)" "blocked"
check "auditor runs as non-root" "$(in_auditor id -u)" "$AUDIT_UID"
check "auditor's root filesystem is read-only" \
  "$(in_auditor sh -c 'touch /usr/x 2>/dev/null && echo writable || echo read-only')" "read-only"
check "auditor has no capabilities" \
  "$(in_auditor sh -c 'grep CapEff /proc/self/status | tr -d "\t" | cut -d: -f2')" "0000000000000000"
check "auditor cannot see the Docker socket" \
  "$(in_auditor sh -c 'test -e /var/run/docker.sock && echo present || echo absent')" "absent"
check "sqlmap is installed" "$(in_auditor sqlmap --version >/dev/null 2>&1 && echo yes || echo no)" "yes"
check "headless Chromium loads the app" "$(in_auditor python -c '
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page()
    pg.goto(sys.argv[1])
    print("ok" if "scratch app ok" in pg.content() else "no")
    b.close()' "http://${AUDIT_APP_HOST}:${SANDBOX_CONTAINER_PORT}/" 2>"$OUT/chromium.log")" "ok"

# --- the audit itself ----------------------------------------------------------
audit_container_run "$NET" "$AUDITOR" "$OUT/audit" "" "$AUDIT_IMAGE" \
  --target "https://example.com/" --out /out 2>"$OUT/refused.log" && rc=0 || rc=$?
check "target guard refuses an outside target" "$rc" "1"
audit_container_run "$NET" "$AUDITOR" "$OUT/audit" "" "$AUDIT_IMAGE" \
  --target "http://${AUDIT_APP_HOST}:${SANDBOX_CONTAINER_PORT}/" --out /out 2>"$OUT/audit.log" && rc=0 || rc=$?
check "audit runs in the container and writes its summary" \
  "$rc:$(test -s "$OUT/audit/summary.json" && echo yes)" "0:yes"

# --- teardown --------------------------------------------------------------------
cleanup
check "teardown removed the network" "$(docker network inspect "$NET" >/dev/null 2>&1 && echo present || echo gone)" "gone"
check "teardown removed the app container" "$(container_exists "$NAME" && echo present || echo gone)" "gone"

log "audit self-test: $PASS passed, $FAIL failed (logs: $OUT)"
[ "$FAIL" -eq 0 ]
