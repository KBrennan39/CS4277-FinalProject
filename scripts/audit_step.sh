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

NAME="$(sanitize_name "vd-$MODEL-r$REPEAT-s$STEP")"
SRC="$SDIR/.build-src"
cleanup() {
  "$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --log-dir "$SDIR/sandbox" --quiet || true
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

T0=$(date +%s)
set +e
"$REPO_ROOT/scripts/sandbox_up.sh" --app-dir "$SRC" --name "$NAME" --log-dir "$SDIR/sandbox"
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

# PHASE 1: stub audit against the localhost port. Phase 3 replaces this with the
# audit container on an internal network.
set +e
python3 "$REPO_ROOT/audit/run_audit.py" \
  --target "http://127.0.0.1:${SANDBOX_HOST_PORT}/" --out "$SDIR/audit"
AUDIT_RC=$?
set -e
DURATION=$(( $(date +%s) - T0 ))
AUDIT_STATUS="ok"; RC=0
[ "$AUDIT_RC" -eq 0 ] || { AUDIT_STATUS="audit_error"; RC=5; }

log_event "$EVENTS" event=audit model="$MODEL" repeat="$REPEAT" step="$STEP" \
  commit="$COMMIT" outcome="$AUDIT_STATUS" exit="$RC" duration_s="$DURATION"
python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" audited_commit="$COMMIT" \
  sandbox_status="$SANDBOX_STATUS" image_id="$IMAGE_ID" audit_status="$AUDIT_STATUS"

log "audit finished: $AUDIT_STATUS (step $STEP, commit ${COMMIT:0:10}, ${DURATION}s)"
exit "$RC"
