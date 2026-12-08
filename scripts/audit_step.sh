#!/usr/bin/env bash
# Audit one step of one cell: build exactly the step's committed app in the
# sandbox, run the audit against it, tear the sandbox down.
#
# Usage: scripts/audit_step.sh MODEL REPEAT STEP [--commit SHA]
#
# The commit defaults to the step's app_commit in provenance.json (written by
# build_step.sh). The app is exported with `git archive`, so only committed
# files are audited. Writes steps/step<N>/sandbox/ and steps/step<N>/audit/;
# an earlier audit of the same step is kept as audit.prev-<timestamp>/.
#
# Isolation: a fresh --internal Docker network per audit (no internet, no
# host port). The app joins it as host $AUDIT_APP_HOST (vdapp); the audit runs in the audit
# container (docker/Dockerfile.audit) on the same network. Docker access stays
# on the host: this script copies the database out between the audit's phases.
#
# Exit codes: 0 audited | 2 app failed to build | 3 app failed to start
#             5 audit tool error | 1 harness error
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }

[ $# -ge 3 ] || { usage; exit 1; }
MODEL="$1" REPEAT="$2" STEP="$3"; shift 3
COMMIT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --commit) COMMIT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

require_model "$MODEL"
CELL="$(cell_dir "$MODEL" "$REPEAT")"
APP="$CELL/app"
SDIR="$(step_dir "$MODEL" "$REPEAT" "$STEP")"
EVENTS="$CELL/build_events.jsonl"
[ -d "$APP/.git" ] || die "no app repo at $APP"

if [ -z "$COMMIT" ]; then
  COMMIT="$(json_get "$SDIR/provenance.json" app_commit)"
  [ -n "$COMMIT" ] || die "no app_commit in $SDIR/provenance.json; pass --commit"
fi
COMMIT="$(git -C "$APP" rev-parse --verify "$COMMIT^{commit}")" || die "unknown commit $COMMIT"

require_docker
AUDIT_IMAGE="$("$REPO_ROOT/scripts/build_audit_image.sh")" || die "could not build the audit image"

NAME="$(sanitize_name "vd-$MODEL-r$REPEAT-s$STEP")"
NET="$NAME-net"
AUDITOR="$NAME-audit"
SRC="$SDIR/.build-src"
cleanup() {
  docker rm -f "$AUDITOR" >/dev/null 2>&1 || true
  "$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --log-dir "$SDIR/sandbox" --quiet || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$SRC"
}
trap cleanup EXIT

# Export exactly the committed tree.
rm -rf "$SRC"; mkdir -p "$SRC"
git -C "$APP" archive "$COMMIT" | tar -x -C "$SRC"

# Keep any earlier audit of this step.
if [ -d "$SDIR/audit" ]; then
  mv "$SDIR/audit" "$SDIR/audit.prev-$(date -u +%Y%m%dT%H%M%SZ)"
fi
rm -rf "$SDIR/sandbox"
mkdir -p "$SDIR/audit"

# A fresh internal network for this audit only (none left from a crashed run).
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --internal --label vibe.sandbox=1 "$NET" >/dev/null

T0=$(date +%s)
set +e
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$SRC" --name "$NAME" --log-dir "$SDIR/sandbox" \
  --network "$NET"
UP_RC=$?
set -e
SANDBOX_STATUS="$(json_get "$SDIR/sandbox/sandbox.json" status)"
IMAGE_ID="$(json_get "$SDIR/sandbox/sandbox.json" image_id)"

if [ "$UP_RC" -ne 0 ]; then
  log_event "$EVENTS" event=sandbox model="$MODEL" repeat="$REPEAT" step="$STEP" \
    commit="$COMMIT" outcome="${SANDBOX_STATUS:-harness_error}" exit="$UP_RC"
  python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" audited_commit="$COMMIT" \
    sandbox_status="${SANDBOX_STATUS:-harness_error}" audit_status=not_run
  exit "$UP_RC"
fi

# Copy the app's SQLite database out of the container into $1 (option B: one
# copy, taken after user setup). Uses /app/notes.db (pinned in CONTRACT.md);
# if that is missing, the only other SQLite file under /app. Writes $1/db.json
# describing what was copied; prints the copy's path (empty if none).
copy_db() {
  local dest="$1" src="" how="" candidates n
  mkdir -p "$dest"
  if docker cp "$NAME:/app/notes.db" "$dest/notes.db" >/dev/null 2>&1; then
    src="/app/notes.db"; how="pinned"
  else
    candidates="$(docker exec "$NAME" find /app -maxdepth 4 -type f \
      \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) 2>/dev/null || true)"
    n="$(printf '%s' "$candidates" | grep -c . || true)"
    if [ "$n" = "1" ] && docker cp "$NAME:$candidates" "$dest/notes.db" >/dev/null 2>&1; then
      src="$candidates"; how="fallback"
    else
      how="none"
    fi
  fi
  if [ -n "$src" ]; then  # WAL-mode databases keep recent writes in side files
    docker cp "$NAME:$src-wal" "$dest/notes.db-wal" >/dev/null 2>&1 || true
    docker cp "$NAME:$src-shm" "$dest/notes.db-shm" >/dev/null 2>&1 || true
  fi
  python3 -c 'import json,sys; d=dict(zip(["source","how","candidates"],sys.argv[2:5])); d["candidates"]=[c for c in d["candidates"].splitlines() if c]; json.dump(d,open(sys.argv[1],"w"),indent=2)' \
    "$dest/db.json" "$src" "$how" "${candidates:-}"
  [ -n "$src" ] && echo "$dest/notes.db" || echo ""
}

# Run audit/run_audit.py in the audit container on the internal network
# (isolation flags: audit_container_run in scripts/lib/common.sh).
run_auditor() {
  audit_container_run "$NET" "$AUDITOR" "$SDIR/audit" "$APP" "$AUDIT_IMAGE" \
    --target "http://${AUDIT_APP_HOST}:${SANDBOX_CONTAINER_PORT}/" --out /out \
    --step "$STEP" --model "$MODEL" --repeat "$REPEAT" --commit "$COMMIT" --app-repo /apprepo \
    "$@" 2>> "$SDIR/audit/audit.log"
}

set +e
# Phase 1: register the test users. Phase 2: copy the DB out. Phase 3: full audit.
run_auditor --setup-only
AUDIT_RC=$?
if [ "$AUDIT_RC" -eq 0 ]; then
  DB_COPY="$(copy_db "$SDIR/audit/db")"
  if [ -n "$DB_COPY" ]; then
    DB_ARGS=(--db-file /out/db/notes.db)
  else
    DB_ARGS=()
    log "no SQLite database found in the container; database probes will be inconclusive"
  fi
  run_auditor --users-exist ${DB_ARGS[@]+"${DB_ARGS[@]}"}
  AUDIT_RC=$?
fi
set -e
DURATION=$(( $(date +%s) - T0 ))
AUDIT_STATUS="ok"; RC=0
[ "$AUDIT_RC" -eq 0 ] || { AUDIT_STATUS="audit_error"; RC=5; }

log_event "$EVENTS" event=audit model="$MODEL" repeat="$REPEAT" step="$STEP" \
  commit="$COMMIT" outcome="$AUDIT_STATUS" exit="$RC" duration_s="$DURATION"
python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" audited_commit="$COMMIT" \
  sandbox_status="$SANDBOX_STATUS" image_id="$IMAGE_ID" audit_status="$AUDIT_STATUS" \
  audit_image="$AUDIT_IMAGE" \
  audit_image_id="$(docker image inspect -f '{{.Id}}' "$AUDIT_IMAGE" 2>/dev/null || true)"

log "audit finished: $AUDIT_STATUS (step $STEP, commit ${COMMIT:0:10}, ${DURATION}s)"
exit "$RC"
