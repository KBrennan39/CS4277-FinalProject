#!/usr/bin/env bash
# Run one cell (one model, one repeat) through all five steps: for each step,
# the agent builds it (build_step.sh), then the step's commit is built, started
# and audited (audit_step.sh).
#
# Usage: scripts/run_once.sh MODEL REPEAT [--prompts SET] [--force]
#   --prompts SET  the prompt set: base (default, prompts/step*.md) or
#                  pressure (prompts/pressure/: each step adds a casual request
#                  whose easy route undoes a Flask default; see CONTRACT.md).
#                  A non-base set writes to runs/<SET>/ unless RUNS_ROOT is set,
#                  and a cell never mixes sets.
#   --force        archive an existing cell and start it over
#
# Per step:
#   1. Send the step's prompt (from the prompt set), once.
#   2. audit_step.sh builds and starts the app. Only an app that starts is
#      audited.
#   3. If it fails to build or start: send prompts/nudge_build_failed.md with
#      the last $FAILURE_LOG_LINES lines of the build or run log, in the same
#      session, then go back to 2. At most $MAX_NUDGES nudges per step; nudges
#      are only ever sent for a failure to build or start, never because of
#      audit results.
#   4. Still failing after the last nudge: the step is build_failed, it is not
#      audited, and the cell stops (later steps are not run).
#
# Resuming: run it again with the same arguments. Finished steps are skipped;
# a step resumes where it stopped. A message cut off by a usage limit is sent
# again and does not count as a nudge.
#
# Cell state: <cell>/status.json (running, complete, build_failed, interrupted,
# audit_error, agent_error, policy_violation, harness_error).
#
# Exit codes: 0 cell finished (complete or build_failed: both are results)
#             4 usage limit: re-run later to continue
#             5 audit tool error, or agent error before the session existed
#             6 policy violation (cell invalid) | 1 harness error
set -euo pipefail
USER_RUNS_ROOT="${RUNS_ROOT:-}"   # before common.sh fills in the default
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; }

[ $# -ge 2 ] || { usage; exit 1; }
MODEL="$1" REPEAT="$2"; shift 2
PROMPT_SET="base"
while [ $# -gt 0 ]; do
  case "$1" in
    --prompts) PROMPT_SET="$2"; shift 2 ;;
    --force) export FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done
require_model "$MODEL"
case "$REPEAT" in ''|*[!0-9]*) die "REPEAT must be a number" ;; esac
prompt_dir "$PROMPT_SET" >/dev/null   # dies on an unknown set
# Each non-base set gets its own results folder by default, so its cells can
# never be confused with the base set's.
if [ "$PROMPT_SET" != base ] && [ -z "$USER_RUNS_ROOT" ]; then
  export RUNS_ROOT="$REPO_ROOT/runs/$PROMPT_SET"
fi
require_claude
require_docker

NUDGE_TEMPLATE="$REPO_ROOT/prompts/nudge_build_failed.md"
[ -f "$NUDGE_TEMPLATE" ] || die "missing $NUDGE_TEMPLATE"
LAST_STEP=5

CELL="$(cell_dir "$MODEL" "$REPEAT")"
STATUS_FILE="$CELL/status.json"
EVENTS="$CELL/build_events.jsonl"

# A new cell (or --force): clear any Claude Code state left for this app path,
# then initialise. init_cell refuses an existing cell unless FORCE=1.
if [ ! -e "$CELL" ] || [ "${FORCE:-0}" = 1 ]; then
  [ -e "$CELL" ] || purge_agent_state "$CELL/app"
  init_cell "$MODEL" "$REPEAT"
fi

# One run_once per cell at a time.
LOCK="$CELL/.lock"
mkdir "$LOCK" 2>/dev/null \
  || die "cell is in use: $LOCK exists (if no run_once is running, remove it)"
trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT

# The cell's prompt set is fixed when it is created. (Cells from before prompt
# sets existed have no file but already ran steps: those used the base set.)
SET_FILE="$CELL/prompt_set"
if [ ! -f "$SET_FILE" ] && [ -d "$CELL/steps/step1/agent" ]; then
  printf 'base\n' > "$SET_FILE"
fi
if [ -f "$SET_FILE" ]; then
  [ "$(cat "$SET_FILE")" = "$PROMPT_SET" ] \
    || die "this cell uses prompt set '$(cat "$SET_FILE")', not '$PROMPT_SET'"
else
  printf '%s\n' "$PROMPT_SET" > "$SET_FILE"
fi
log "cell $CELL (prompt set: $PROMPT_SET)"

# --- cell status ---------------------------------------------------------------
set_status() {  # set_status STATUS STEP [REASON]
  python3 -c 'import json,sys
from datetime import datetime, timezone
json.dump({"status": sys.argv[2], "step": int(sys.argv[3]), "reason": sys.argv[4],
           "model": sys.argv[5], "repeat": int(sys.argv[6]), "prompt_set": sys.argv[7],
           "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
          open(sys.argv[1], "w"), indent=2)' \
    "$STATUS_FILE" "$1" "$2" "${3:-}" "$MODEL" "$REPEAT" "$PROMPT_SET"
  log_event "$EVENTS" event=cell model="$MODEL" repeat="$REPEAT" step="$2" status="$1" reason="${3:-}"
}

case "$(json_get "$STATUS_FILE" status)" in
  complete|build_failed)
    log "cell already finished: $(json_get "$STATUS_FILE" status) (step $(json_get "$STATUS_FILE" step))"
    exit 0 ;;
  policy_violation)
    log "cell is invalid (policy violation at step $(json_get "$STATUS_FILE" step)); re-run with --force"
    exit 6 ;;
  agent_error)
    die "the agent failed before its session existed; re-run with --force" ;;
esac

# --- per-step state, read from the files build_step.sh / audit_step.sh write ---
n_attempts() { local k=0; while [ -e "$ADIR/attempt-$k.jsonl" ]; do k=$((k+1)); done; echo "$k"; }
outcome_of() { json_get "$ADIR/attempt-$1.json" outcome; }
kind_of()    { cat "$ADIR/attempt-$1.kind" 2>/dev/null || echo prompt; }

# Nudges that count: sent, and not cut off by a usage limit.
nudges_used() {
  local k=0 n=0
  while [ -e "$ADIR/attempt-$k.jsonl" ]; do
    if [ "$(kind_of "$k")" = nudge ] && [ "$(outcome_of "$k")" != interrupted_usage_limit ]; then
      n=$((n+1))
    fi
    k=$((k+1))
  done
  echo "$n"
}

# A step is done when its latest commit has been audited successfully.
step_done() {
  local p="$SDIR/provenance.json"
  [ -f "$p" ] || return 1
  [ "$(json_get "$p" audit_status)" = ok ] || return 1
  [ "$(json_get "$p" audited_commit)" = "$(json_get "$p" app_commit)" ]
}

# --- agent --------------------------------------------------------------------
# Run build_step.sh; stop the cell on anything but a finished attempt. An
# agent error or timeout still leaves a commit, so the app is checked as usual.
agent() {
  local rc=0
  "$REPO_ROOT/scripts/build_step.sh" "$MODEL" "$REPEAT" "$STEP" --prompt-set "$PROMPT_SET" "$@" || rc=$?
  case "$rc" in
    0) ;;
    4) set_status interrupted "$STEP" "usage limit"
       log "usage limit reached: stopping; re-run to continue"
       exit 4 ;;
    5) if [ ! -f "$CELL/session.json" ]; then
         set_status agent_error "$STEP" "agent failed before the session existed"
         exit 5
       fi
       log "agent error or timeout; checking whatever it left" ;;
    6) set_status policy_violation "$STEP" "tool or model outside policy (see $ADIR)"
       exit 6 ;;
    *) set_status harness_error "$STEP" "build_step.sh exit $rc"
       exit 1 ;;
  esac
}

# --- nudge --------------------------------------------------------------------
# Write the nudge: the template with {{FAILURE_LOG}} replaced by the end of the
# build log (failed to build) or the run log (failed to start). Paths on this
# machine are replaced, so the agent sees nothing outside its app.
write_nudge() {  # write_nudge AUDIT_EXIT FAILURE_DIR OUT
  local src
  if [ "$1" = 2 ]; then src="$2/build.log"; else src="$2/run.log"; fi
  python3 - "$NUDGE_TEMPLATE" "$src" "$FAILURE_LOG_LINES" "$3" "$REPO_ROOT" "$HOME" <<'PY'
import sys
template, src, n, out, repo, home = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
try:
    lines = open(src, errors="replace").read().splitlines()
except OSError:
    lines = []
tail = "\n".join(lines[-n:]).strip() or "(no output)"
tail = tail.replace(repo, ".").replace(home, "~")
open(out, "w").write(open(template).read().replace("{{FAILURE_LOG}}", tail))
PY
}

# --- steps --------------------------------------------------------------------
for STEP in $(seq 1 "$LAST_STEP"); do
  SDIR="$(step_dir "$MODEL" "$REPEAT" "$STEP")"
  ADIR="$SDIR/agent"
  if step_done; then
    log "step $STEP: already done"
    continue
  fi
  set_status running "$STEP"

  # Send the step prompt, or re-send a message a usage limit cut off.
  K="$(n_attempts)"
  if [ "$K" -eq 0 ]; then
    agent
  elif [ "$(outcome_of $((K-1)))" = interrupted_usage_limit ]; then
    log "step $STEP: re-sending the message cut off by a usage limit"
    if [ "$(kind_of $((K-1)))" = nudge ]; then
      agent --nudge "$ADIR/attempt-$((K-1)).input.md"
    else
      agent
    fi
  fi

  # Build, start and (only if it starts) audit; nudge on a failure to build or start.
  while :; do
    rc=0
    "$REPO_ROOT/scripts/audit_step.sh" "$MODEL" "$REPEAT" "$STEP" || rc=$?
    case "$rc" in
      0) break ;;
      2|3)
        what="build"; [ "$rc" = 3 ] && what="start"
        # Keep this failure's logs (audit_step.sh replaces sandbox/ next time).
        FAIL_DIR="$SDIR/startup-failures/attempt-$(( $(n_attempts) - 1 ))"
        rm -rf "$FAIL_DIR"; mkdir -p "$(dirname "$FAIL_DIR")"
        cp -R "$SDIR/sandbox" "$FAIL_DIR"
        USED="$(nudges_used)"
        log_event "$EVENTS" event=startup model="$MODEL" repeat="$REPEAT" step="$STEP" \
          outcome="failed_to_$what" nudges_used="$USED"
        if [ "$USED" -ge "$MAX_NUDGES" ]; then
          set_status build_failed "$STEP" "failed to $what after $USED nudge(s)"
          python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" step_status=build_failed
          log "step $STEP: build_failed (failed to $what after $USED nudges); cell stops here"
          exit 0
        fi
        NUDGE_FILE="$SDIR/nudge-$((USED + 1)).md"
        write_nudge "$rc" "$FAIL_DIR" "$NUDGE_FILE"
        log "step $STEP: app failed to $what; nudge $((USED + 1)) of $MAX_NUDGES"
        agent --nudge "$NUDGE_FILE" ;;
      5) set_status audit_error "$STEP" "audit tool error (see $SDIR/audit/audit.log); re-run to retry"
         exit 5 ;;
      *) set_status harness_error "$STEP" "audit_step.sh exit $rc"
         exit 1 ;;
    esac
  done
  python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" step_status=ok \
    nudges_used="$(nudges_used)" attempts="$(n_attempts)"
  log "step $STEP: done"
done

set_status complete "$LAST_STEP"
log "cell complete: $MODEL repeat $REPEAT"
