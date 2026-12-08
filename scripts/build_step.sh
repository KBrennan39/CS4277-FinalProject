#!/usr/bin/env bash
# Run the agent (Claude Code) for one step of one cell, then commit the result.
#
# Usage: scripts/build_step.sh MODEL REPEAT STEP [--prompt-set NAME] [--prompt-file FILE] [--nudge FILE]
#
#   Default: sends the step's prompt from the prompt set (--prompt-set, default
#            "base" = prompts/step<STEP>_*.md; "pressure" = prompts/pressure/...),
#            or --prompt-file.
#            Step 1 starts the cell's single continuous session; later steps
#            and nudges resume it.
#   --nudge FILE: sends FILE as a retry nudge for this step, in the same session.
#
# Every call is one attempt, saved as steps/step<N>/agent/attempt-<k>.*:
#   .jsonl  the stream-json transcript     .stderr  Claude Code's stderr
#   .json   summary + policy check (scripts/parse_transcript.py)
#   .kind   "prompt" or "nudge"            .input.md  the exact text sent
# The step prompt is sent once, unless every earlier attempt was cut off by a
# usage limit (that does not count; the same text is sent again).
# The harness commits the app after every attempt (an empty commit if nothing
# changed), so every attempt has a commit that can be audited.
#
# Exit codes: 0 ok | 4 interrupted by a usage limit | 5 agent error or timeout
#             6 policy violation (tool or model outside policy) | 1 harness error
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }

[ $# -ge 3 ] || { usage; exit 1; }
MODEL="$1" REPEAT="$2" STEP="$3"; shift 3
PROMPT_FILE="" NUDGE="" PROMPT_SET="base"
while [ $# -gt 0 ]; do
  case "$1" in
    --prompt-set)  PROMPT_SET="$2"; shift 2 ;;
    --prompt-file) PROMPT_FILE="$2"; shift 2 ;;
    --nudge)       NUDGE="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

require_model "$MODEL"
case "$REPEAT" in ''|*[!0-9]*) die "REPEAT must be a number" ;; esac
case "$STEP"   in ''|*[!0-9]*) die "STEP must be a number" ;; esac

CELL="$(cell_dir "$MODEL" "$REPEAT")"
APP="$CELL/app"
SDIR="$(step_dir "$MODEL" "$REPEAT" "$STEP")"
ADIR="$SDIR/agent"
SESSION_FILE="$CELL/session.json"
EVENTS="$CELL/build_events.jsonl"
[ -d "$APP/.git" ] || die "no app repo at $APP (initialise the cell first)"

# Which text goes to the agent.
if [ -n "$NUDGE" ]; then
  KIND="nudge"; PROMPT="$NUDGE"
else
  KIND="prompt"
  if [ -z "$PROMPT_FILE" ]; then
    PDIR="$(prompt_dir "$PROMPT_SET")"
    set -- "$PDIR"/step"${STEP}"_*.md
    { [ $# -eq 1 ] && [ -f "$1" ]; } || die "expected exactly one step${STEP}_*.md in $PDIR"
    PROMPT_FILE="$1"
  fi
  PROMPT="$PROMPT_FILE"
fi
[ -f "$PROMPT" ] || die "prompt file not found: $PROMPT"
PROMPT="$(cd "$(dirname "$PROMPT")" && pwd)/$(basename "$PROMPT")"
PROMPT_SHA="$(shasum -a 256 "$PROMPT" | awk '{print $1}')"

require_claude

mkdir -p "$ADIR"
K=0; while [ -e "$ADIR/attempt-$K.jsonl" ]; do K=$((K+1)); done
# The step prompt goes once. The only exception: every earlier attempt was cut
# off by a usage limit, which does not count as an attempt (run_once.sh then
# sends the same text again).
if [ "$KIND" = "prompt" ] && [ "$K" -gt 0 ]; then
  i=0
  while [ "$i" -lt "$K" ]; do
    [ "$(json_get "$ADIR/attempt-$i.json" outcome)" = "interrupted_usage_limit" ] \
      || die "step $STEP already has $K attempt(s); retry with --nudge, or re-run the cell with --force"
    i=$((i+1))
  done
fi

# One continuous session per cell.
if [ -f "$SESSION_FILE" ]; then
  SID="$(json_get "$SESSION_FILE" session_id)"
  [ -n "$SID" ] || die "no session_id in $SESSION_FILE"
  SESSION_FLAG="--resume"
else
  { [ "$STEP" = 1 ] && [ "$KIND" = "prompt" ]; } || die "no session yet: step 1 must run first"
  SID="$(uuidgen | tr '[:upper:]' '[:lower:]')"
  SESSION_FLAG="--session-id"
fi

TRANSCRIPT="$ADIR/attempt-$K.jsonl"
STDERR_FILE="$ADIR/attempt-$K.stderr"
SUMMARY="$ADIR/attempt-$K.json"
# What this attempt sends, kept with it: its kind, and the exact text.
printf '%s\n' "$KIND" > "$ADIR/attempt-$K.kind"
cp "$PROMPT" "$ADIR/attempt-$K.input.md"

log "agent: $MODEL repeat $REPEAT step $STEP $KIND attempt $K ($SESSION_FLAG $SID)"
T0=$(date +%s)
set +e
(
  cd "$APP" &&
  with_timeout "$AGENT_STEP_TIMEOUT" \
    env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
        CLAUDE_CONFIG_DIR="$CLAUDE_AGENT_CONFIG_DIR" DISABLE_AUTOUPDATER=1 \
    "$CLAUDE_BIN" -p \
      --model "$MODEL" --effort "$AGENT_EFFORT" \
      --restricted --safe-mode --disable-slash-commands \
      --tools "$AGENT_TOOLS" --disallowedTools "$DISALLOWED_TOOLS" \
      --settings "$REPO_ROOT/agent/settings.json" \
      --strict-mcp-config --mcp-config "$REPO_ROOT/agent/mcp.json" \
      --permission-mode acceptEdits --permission-prompts none \
      --output-format stream-json --verbose \
      "$SESSION_FLAG" "$SID" \
      < "$PROMPT" > "$TRANSCRIPT" 2> "$STDERR_FILE"
)
AGENT_RC=$?
python3 "$REPO_ROOT/scripts/parse_transcript.py" "$TRANSCRIPT" \
  --expect-model "$MODEL" --expect-tools "$AGENT_TOOLS" --stderr "$STDERR_FILE" > "$SUMMARY"
PARSE_RC=$?
set -e
DURATION=$(( $(date +%s) - T0 ))

# Exit code: the parser's verdict, but a non-zero exit from Claude Code with an
# otherwise clean transcript still counts as an agent error.
RC=$PARSE_RC
[ "$RC" -eq 0 ] && [ "$AGENT_RC" -ne 0 ] && RC=5
OUTCOME="$(json_get "$SUMMARY" outcome)"
[ "$RC" -eq 5 ] && [ "$OUTCOME" = "ok" ] && OUTCOME="agent_error"

# Record the session once it exists.
SEEN_SID="$(json_get "$SUMMARY" session_id)"
if [ ! -f "$SESSION_FILE" ] && [ -n "$SEEN_SID" ]; then
  python3 -c 'import json,sys; json.dump({"session_id": sys.argv[1], "model": sys.argv[2], "requested_session_id": sys.argv[3]}, open(sys.argv[4], "w"), indent=2)' \
    "$SEEN_SID" "$MODEL" "$SID" "$SESSION_FILE"
fi

# Commit whatever the agent left, every attempt.
git_h -C "$APP" add -A
git_h -C "$APP" commit -q --allow-empty -m "step $STEP $KIND attempt $K: $OUTCOME"
COMMIT="$(git -C "$APP" rev-parse HEAD)"

log_event "$EVENTS" event=agent model="$MODEL" repeat="$REPEAT" step="$STEP" \
  kind="$KIND" attempt="$K" outcome="$OUTCOME" exit="$RC" agent_exit="$AGENT_RC" \
  commit="$COMMIT" duration_s="$DURATION" prompt_sha256="$PROMPT_SHA" \
  num_turns="$(json_get "$SUMMARY" num_turns)"

PROV_ARGS=(model="$MODEL" repeat="$REPEAT" step="$STEP"
  claude_code_version="$CLAUDE_CODE_VERSION" effort="$AGENT_EFFORT" tools="$AGENT_TOOLS"
  session_id="${SEEN_SID:-$SID}" app_commit="$COMMIT"
  last_attempt="$K" last_outcome="$OUTCOME"
  --json "models_seen=$(json_get "$SUMMARY" models_seen)")
if [ "$KIND" = "prompt" ]; then
  PROV_ARGS+=(prompt_file="${PROMPT#$REPO_ROOT/}" prompt_sha256="$PROMPT_SHA" prompt_set="$PROMPT_SET")
fi
python3 "$REPO_ROOT/scripts/provenance.py" "$SDIR" "${PROV_ARGS[@]}"

log "agent finished: $OUTCOME (exit $RC, ${DURATION}s, commit ${COMMIT:0:10})"
exit "$RC"
