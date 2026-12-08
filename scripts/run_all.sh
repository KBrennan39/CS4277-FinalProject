#!/usr/bin/env bash
# Run every cell: each model in $AGENTS (config/agents.env) x repeats 1..N,
# through scripts/run_once.sh. Models are interleaved within each repeat
# (repeat 1 of every model, then repeat 2, ...) so time-of-day and service
# changes affect all models alike.
#
# Usage: scripts/run_all.sh [--repeats N] [--models "MODEL ..."] [--prompts SET]
#   --repeats N   repeats per model (default: $REPEATS from config/agents.env)
#   --models ...  a subset of models (default: $AGENTS)
#   --prompts SET prompt set, passed to run_once.sh (default base; pressure
#                 writes to runs/pressure/ unless RUNS_ROOT is set)
#
# Re-run with the same arguments to continue: finished cells are skipped and
# unfinished ones resume.
#
# On a usage limit everything stops (exit 4); re-run once the limit resets.
# An audit error or policy violation stops only that cell; the rest go on.
# A harness error stops everything (exit 1).
#
# Log: $RUNS_ROOT/run_all-<UTC timestamp>.log. Ends with each cell's status.
# Exit codes: 0 every cell finished | 4 usage limit | 1 harness error
#             5 some cell needs attention (audit error, agent error, policy violation)
set -euo pipefail
USER_RUNS_ROOT="${RUNS_ROOT:-}"   # before common.sh fills in the default
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

N="$REPEATS" MODELS="$AGENTS" PROMPT_SET="base"
while [ $# -gt 0 ]; do
  case "$1" in
    --prompts) PROMPT_SET="$2"; shift 2 ;;
    --repeats) N="$2"; shift 2 ;;
    --models)  MODELS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done
case "$N" in ''|*[!0-9]*|0) die "--repeats must be a positive number" ;; esac
for m in $MODELS; do require_model "$m"; done
prompt_dir "$PROMPT_SET" >/dev/null
if [ "$PROMPT_SET" != base ] && [ -z "$USER_RUNS_ROOT" ]; then
  export RUNS_ROOT="$REPO_ROOT/runs/$PROMPT_SET"
fi
require_claude
require_docker

mkdir -p "$RUNS_ROOT"
LOG_FILE="$RUNS_ROOT/run_all-$(date -u +%Y%m%dT%H%M%SZ).log"
exec 2> >(tee -a "$LOG_FILE" >&2)
log "run_all: models [$MODELS] x repeats 1..$N, prompt set $PROMPT_SET -> $RUNS_ROOT"

summary() {
  log "cell status:"
  for r in $(seq 1 "$N"); do
    for m in $MODELS; do
      f="$(cell_dir "$m" "$r")/status.json"
      if [ -f "$f" ]; then
        printf '  %-22s repeat %-3s %-17s step %s %s\n' "$m" "$r" \
          "$(json_get "$f" status)" "$(json_get "$f" step)" "$(json_get "$f" reason)" >&2
      else
        printf '  %-22s repeat %-3s %s\n' "$m" "$r" "not started" >&2
      fi
    done
  done
}

ATTENTION=0
for r in $(seq 1 "$N"); do
  for m in $MODELS; do
    log "=== $m repeat $r ==="
    rc=0
    "$REPO_ROOT/scripts/run_once.sh" "$m" "$r" --prompts "$PROMPT_SET" || rc=$?
    case "$rc" in
      0) ;;
      4) log "usage limit: stopping all runs; re-run this command to continue"
         summary; exit 4 ;;
      5|6) ATTENTION=1
         log "$m repeat $r stopped (exit $rc); continuing with the other cells" ;;
      *) log "harness error in $m repeat $r (exit $rc): stopping"
         summary; exit 1 ;;
    esac
  done
done

summary
[ "$ATTENTION" = 0 ] || exit 5
