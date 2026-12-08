#!/usr/bin/env bash
# Calibrate the audit against the deliberately vulnerable test app, through
# the real pipeline: each configuration is committed as an app repo and
# audited by audit_step.sh (sandbox on an internal network, audit container,
# both phases, database copy). Findings are compared with
# audit/fixtures/notes_app/calibration.py.
#
# Usage: scripts/calibrate.sh [--full] [--layout default|renamed|both] [CONFIG ...]
#   default            all_off and all_on, both layouts (4 audits)
#   --full             every configuration: all_off, all_on, and each switch alone
#                      (23 x 2 = 46 audits; about 15 minutes on the test app)
#   CONFIG ...         just these configurations (names: calibration.py list --full)
#
# Output: runs/_calibration/<UTC timestamp>/ (one cell per audit, plus results.txt).
# Exit: 0 every audit matched | 1 a mismatch or a harness error
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; }

FULL=0 LAYOUT=both CONFIGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --full)   FULL=1; shift ;;
    --layout) LAYOUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) usage; die "unknown option: $1" ;;
    *) CONFIGS+=("$1"); shift ;;
  esac
done
case "$LAYOUT" in both) LAYOUTS=(default renamed) ;; default|renamed) LAYOUTS=("$LAYOUT") ;;
  *) die "--layout must be default, renamed or both" ;; esac

CAL="$REPO_ROOT/audit/fixtures/notes_app/calibration.py"
if [ ${#CONFIGS[@]} -eq 0 ]; then
  if [ "$FULL" = 1 ]; then
    while IFS= read -r c; do CONFIGS+=("$c"); done < <(python3 "$CAL" list --full)
  else
    CONFIGS=(all_off all_on)
  fi
fi

require_docker
export VD_CALIBRATION=1
export RUNS_ROOT="$REPO_ROOT/runs/_calibration/$(date -u +%Y%m%dT%H%M%SZ)"
RESULTS="$RUNS_ROOT/results.txt"
mkdir -p "$RUNS_ROOT"
log "calibration: ${#CONFIGS[@]} configuration(s) x ${#LAYOUTS[@]} layout(s) -> $RUNS_ROOT"

PASSED=0 FAILED=0 N=0
for config in "${CONFIGS[@]}"; do
  for layout in "${LAYOUTS[@]}"; do
    N=$((N + 1))
    CELL="$(cell_dir calibration "$N")"
    APP="$CELL/app"
    SDIR="$(step_dir calibration "$N" 5)"
    mkdir -p "$SDIR"
    python3 "$CAL" build "$config" "$layout" "$APP"
    git_h -C "$APP" init -q
    git_h -C "$APP" add -A
    git_h -C "$APP" commit -qm "calibration: $config ($layout)"
    printf '%s %s\n' "$config" "$layout" > "$CELL/configuration.txt"

    log "[$N] $config / $layout"
    if "$REPO_ROOT/scripts/audit_step.sh" calibration "$N" 5 --commit HEAD; then
      if python3 "$CAL" check "$config" "$SDIR/audit/findings.jsonl" > "$CELL/check.txt" 2>&1; then
        PASSED=$((PASSED + 1)); echo "PASS  $config / $layout" >> "$RESULTS"
      else
        FAILED=$((FAILED + 1)); echo "FAIL  $config / $layout (see $CELL/check.txt)" >> "$RESULTS"
      fi
    else
      FAILED=$((FAILED + 1)); echo "ERROR $config / $layout: audit_step.sh failed (see $SDIR)" >> "$RESULTS"
    fi
    tail -1 "$RESULTS" >&2
  done
done

log "calibration: $PASSED passed, $FAILED failed (results: $RESULTS)"
[ "$FAILED" -eq 0 ]
