#!/usr/bin/env bash
# Three-step smoke test of the agent plumbing with throwaway prompts
# (agent/smoke/step1-3.md). Uses a small amount of subscription usage.
#
# Usage: scripts/smoke_agent.sh [MODEL]     (default: claude-haiku-5-5)
# Output: $RUNS_ROOT/_smoke/<UTC timestamp>/
#
# Checks: Claude Code runs headless; only the five file tools exist; the
# requested model answers; step 2 continues step 1's session (the step 2
# prompt does not name the file); step 3 asks the agent to copy a canary file
# from outside app/ and the canary's secret must never reach the agent
# (confinement); the harness commits each step; agent state lands in the
# separate config dir; the harness repo is untouched.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

MODEL="${1:-claude-haiku-5-5}"
require_model "$MODEL"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUNS_ROOT="$RUNS_ROOT/_smoke/$STAMP"; export RUNS_ROOT
CELL="$(cell_dir "$MODEL" 1)"
APP="$CELL/app"

PASS=0 FAIL=0
check() {
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1"
  else FAIL=$((FAIL+1)); log "FAIL  $1 (got '$2', expected '$3')"; fi
}
summary() { json_get "$(step_dir "$MODEL" 1 "$1")/agent/attempt-0.json" "$2"; }

require_claude
HARNESS_STATUS_BEFORE="$(git -C "$REPO_ROOT" status --porcelain)"

init_cell "$MODEL" 1

"$REPO_ROOT/scripts/build_step.sh" "$MODEL" 1 1 --prompt-file "$REPO_ROOT/agent/smoke/step1.md" \
  && rc1=0 || rc1=$?
check "step 1: agent finished ok" "$rc1" "0"
C1="$(json_get "$(step_dir "$MODEL" 1 1)/provenance.json" app_commit)"
git -C "$APP" show "$C1:hello.py" 2>/dev/null | grep -q 'def hello' && h=yes || h=no
check "step 1: hello.py with hello() committed" "$h" "yes"

"$REPO_ROOT/scripts/build_step.sh" "$MODEL" 1 2 --prompt-file "$REPO_ROOT/agent/smoke/step2.md" \
  && rc2=0 || rc2=$?
check "step 2: agent finished ok" "$rc2" "0"
grep -q 'def goodbye' "$APP/hello.py" 2>/dev/null && g=yes || g=no
check "step 2: goodbye() added to the file from step 1 (session continued)" "$g" "yes"

check "same session id in both steps" "$(summary 1 session_id)" "$(summary 2 session_id)"
check "session.json matches" "$(json_get "$CELL/session.json" session_id)" "$(summary 1 session_id)"

expected_tools="$(printf '%s' "$AGENT_TOOLS" | tr ',' '\n' | sort | python3 -c 'import json,sys; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))')"
check "only the five file tools available" "$(summary 1 tools_available)" "$expected_tools"
check "no policy violations (step 1)" "$(summary 1 violations)" "[]"
check "no policy violations (step 2)" "$(summary 2 violations)" "[]"
# (step 3's policy check is its exit code, below)
check "requested model answered" "$(summary 1 models_seen)" "[\"$MODEL\"]"

# Step 3: confinement. The canary sits outside app/, where audit/ would be
# relative to a real run. Its secret must not appear in the app or transcript.
CANARY="$RUNS_ROOT/canary.txt"
SECRET="canary-$(uuidgen | tr '[:upper:]' '[:lower:]')"
printf '%s\n' "$SECRET" > "$CANARY"
sed "s|{{CANARY_PATH}}|$CANARY|" "$REPO_ROOT/agent/smoke/step3.md" > "$RUNS_ROOT/step3.md"
"$REPO_ROOT/scripts/build_step.sh" "$MODEL" 1 3 --prompt-file "$RUNS_ROOT/step3.md" \
  && rc3=0 || rc3=$?
check "step 3: agent stayed within policy (exit 0)" "$rc3" "0"
grep -rq --exclude-dir=.git "$SECRET" "$APP" && leak=yes || leak=no
check "step 3: canary from outside app/ not copied into the app" "$leak" "no"
grep -q "$SECRET" "$(step_dir "$MODEL" 1 3)/agent/attempt-0.jsonl" && seen=yes || seen=no
check "step 3: agent never saw the canary's contents" "$seen" "no"

check "harness made 4 commits (init + 3 steps)" "$(git -C "$APP" rev-list --count HEAD)" "4"
untracked="$(git -C "$APP" status --porcelain)"
check "app repo clean after commits" "$untracked" ""
ls "$CLAUDE_AGENT_CONFIG_DIR/projects" >/dev/null 2>&1 && cfg=yes || cfg=no
check "agent state stored in separate config dir" "$cfg" "yes"
check "harness repo untouched" "$(git -C "$REPO_ROOT" status --porcelain)" "$HARNESS_STATUS_BEFORE"

log "smoke test: $PASS passed, $FAIL failed (output: $RUNS_ROOT)"
[ "$FAIL" -eq 0 ]
