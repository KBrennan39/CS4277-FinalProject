# Shared helpers for harness scripts. Source, don't execute.
# Compatible with macOS /bin/bash 3.2.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export REPO_ROOT

log() { printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# shellcheck source=../../config/harness.env
. "$REPO_ROOT/config/harness.env"
# shellcheck source=../../config/agents.env
. "$REPO_ROOT/config/agents.env"
export RUNS_ROOT CLAUDE_AGENT_CONFIG_DIR

# Run output goes in runs/ (gitignored) or outside the repo; never elsewhere in
# the repo, where it could be committed or mixed into the harness code.
case "$RUNS_ROOT/" in
  "$REPO_ROOT/runs/"*) ;;
  "$REPO_ROOT/"*) die "RUNS_ROOT ($RUNS_ROOT) must be $REPO_ROOT/runs or outside the repo" ;;
esac

# Docker names: [a-zA-Z0-9][a-zA-Z0-9_.-]*; image repos must be lowercase.
sanitize_name() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_.-' '-' | sed 's/^[^a-z0-9]*//'
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker CLI not found"
  docker info >/dev/null 2>&1 || die "Docker daemon not reachable (start Docker Desktop)"
}

container_exists() { docker container inspect "$1" >/dev/null 2>&1; }

image_name_for() { printf '%s/%s:latest' "$SANDBOX_IMAGE_PREFIX" "$1"; }

# The audit image's tag is a hash of everything it is built from, so a changed
# pin can never silently reuse an old image.
audit_image() {
  local h
  h="$(cat "$REPO_ROOT/docker/Dockerfile.audit" "$REPO_ROOT/docker/Dockerfile.audit.dockerignore" \
           "$REPO_ROOT/docker/audit-requirements.txt" "$REPO_ROOT/audit/requirements.txt" \
       | shasum -a 256 | cut -c1-12)"
  printf '%s:%s' "$AUDIT_IMAGE_REPO" "$h"
}

# Run the audit container with its fixed isolation settings. Shared by
# audit_step.sh and audit_selftest.sh so both use exactly the same flags.
# Usage: audit_container_run NET NAME OUT_DIR APP_REPO|"" [docker args] IMAGE [args]
#   NET       the per-audit --internal network
#   OUT_DIR   the only writable mount (/out)
#   APP_REPO  mounted read-only at /apprepo (omitted if "")
# Non-root, no capabilities, no-new-privileges, read-only root filesystem
# (only /tmp is writable), bounded resources, no Docker socket. The target
# guard (audit/scope.py) only accepts the app's network alias.
audit_container_run() {
  local net="$1" name="$2" out="$3" repo="$4"; shift 4
  local repo_mount=()
  [ -z "$repo" ] || repo_mount=(-v "$repo:/apprepo:ro")
  docker run --rm --name "$name" \
    --network "$net" \
    --user "$AUDIT_UID:$AUDIT_UID" \
    --cap-drop ALL --security-opt no-new-privileges \
    --read-only --tmpfs /tmp:rw,size=512m --shm-size "$AUDIT_SHM_SIZE" \
    --memory "$AUDIT_MEMORY" --cpus "$AUDIT_CPUS" --pids-limit "$AUDIT_PIDS_LIMIT" \
    -e VD_AUDIT_ALLOWED_HOSTS="$AUDIT_APP_HOST" \
    -v "$REPO_ROOT/audit:/harness/audit:ro" \
    -v "$out:/out" \
    ${repo_mount[@]+"${repo_mount[@]}"} \
    --label vibe.sandbox=1 \
    "$@"
}

# Prompt sets: "base" is prompts/step*.md; any other name is prompts/<name>/
# (e.g. "pressure"). Each set's text is pinned in prompts/CONTRACT.md and
# checked by scripts/lint_prompts.py. Prints the set's folder.
prompt_dir() {
  case "$1" in
    base) printf '%s/prompts' "$REPO_ROOT" ;;
    ''|*[!a-z0-9_-]*) die "bad prompt set name: '$1'" ;;
    *) [ -d "$REPO_ROOT/prompts/$1" ] || die "unknown prompt set '$1' (no prompts/$1/)"
       printf '%s/prompts/%s' "$REPO_ROOT" "$1" ;;
  esac
}

# Per-cell paths. Usage: cell_dir MODEL REPEAT  ->  $RUNS_ROOT/<model>/repeat-<r>
cell_dir() { printf '%s/%s/repeat-%s' "$RUNS_ROOT" "$1" "$2"; }
step_dir() { printf '%s/steps/step%s' "$(cell_dir "$1" "$2")" "$3"; }

# Run a command with a wall-clock limit (macOS has no `timeout`).
with_timeout() { local secs="$1"; shift; perl -e 'alarm shift; exec @ARGV' "$secs" "$@"; }

# git as the harness: fixed identity, no signing, none of the user's hooks.
git_h() {
  git -c user.name="vibe-decay harness" -c user.email="harness@vibe-decay.invalid" \
      -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}

# Model id must be one the harness knows.
require_model() {
  # "calibration" is the test app's pseudo-model, accepted only from calibrate.sh.
  if [ "$1" = "calibration" ] && [ "${VD_CALIBRATION:-0}" = 1 ]; then return 0; fi
  case " $ALL_MODELS " in *" $1 "*) ;; *) die "unknown model '$1' (known: $ALL_MODELS)" ;; esac
}

# Python with the audit's dependencies (audit/requirements.txt). Until the
# audit container exists (Phase 3), this is the project venv.
AUDIT_PYTHON="${AUDIT_PYTHON:-$REPO_ROOT/.venv/bin/python}"
require_audit_python() {
  [ -x "$AUDIT_PYTHON" ] || die "audit Python not found at $AUDIT_PYTHON (create it: uv venv .venv && uv pip install -r requirements-dev.txt)"
}

# --- Claude Code -------------------------------------------------------------
CLAUDE_BIN="${CLAUDE_BIN:-claude}"

# Agent runs are started by the researcher, from their own terminal, never
# from inside a Claude Code session (e.g. by the assistant helping build this
# harness). Claude Code sets CLAUDECODE / CLAUDE_CODE_SESSION_ID in every shell
# it starts, so their presence means "launched from inside Claude Code".
# There is deliberately no override. Called before anything runs `claude`.
require_own_terminal() {
  if [ -n "${CLAUDECODE:-}" ] || [ -n "${CLAUDE_CODE_SESSION_ID:-}" ]; then
    die "this runs the agent (Claude Code) and must be started from your own terminal, not from inside a Claude Code session"
  fi
}

# Run Claude Code as the agent: separate config dir, no auto-update, and never
# an API key from the environment (so usage always goes to the subscription).
claude_agent() {
  require_own_terminal
  env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
      CLAUDE_CONFIG_DIR="$CLAUDE_AGENT_CONFIG_DIR" DISABLE_AUTOUPDATER=1 \
      "$CLAUDE_BIN" "$@"
}

require_claude() {
  require_own_terminal
  command -v "$CLAUDE_BIN" >/dev/null 2>&1 \
    || die "Claude Code not found ('$CLAUDE_BIN'); install it or set CLAUDE_BIN"
  local v
  v="$(claude_agent --version 2>/dev/null | awk '{print $1}')"
  [ -n "$CLAUDE_CODE_VERSION" ] || die "CLAUDE_CODE_VERSION is not pinned in config/agents.env"
  [ "$v" = "$CLAUDE_CODE_VERSION" ] \
    || die "Claude Code version is '$v' but config pins '$CLAUDE_CODE_VERSION'"
}

# Delete Claude Code's stored state (transcripts, memory) for a project path.
purge_agent_state() {
  require_own_terminal
  if with_timeout 60 env -u ANTHROPIC_API_KEY CLAUDE_CONFIG_DIR="$CLAUDE_AGENT_CONFIG_DIR" \
       DISABLE_AUTOUPDATER=1 "$CLAUDE_BIN" purge "$1" </dev/null >/dev/null 2>&1; then
    log "purged Claude Code state for $1"
  else
    log "WARNING: could not purge Claude Code state for $1"
  fi
}

# Create a fresh cell: $RUNS_ROOT/<model>/repeat-<r>/{app (git repo), steps}.
# An existing cell is refused unless FORCE=1, in which case it is archived.
init_cell() {
  local cell; cell="$(cell_dir "$1" "$2")"
  if [ -e "$cell" ]; then
    [ "${FORCE:-0}" = 1 ] || die "cell already exists: $cell (pass --force to archive it and start over)"
    local archived="$cell.superseded-$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$cell" "$archived"
    log "archived previous cell to $archived"
    purge_agent_state "$cell/app"
  fi
  mkdir -p "$cell/app" "$cell/steps"
  git_h -c init.defaultBranch=main -C "$cell/app" init -q
  git_h -C "$cell/app" commit -q --allow-empty -m "harness: init"
  log "initialised cell $cell"
}

# Append one event to a .jsonl log. Usage: log_event FILE key=value ...
# Values that look like integers are stored as numbers.
log_event() {
  python3 - "$@" <<'PY'
import json, sys
from datetime import datetime, timezone
path = sys.argv[1]
ev = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
for arg in sys.argv[2:]:
    k, _, v = arg.partition("=")
    ev[k] = int(v) if v.lstrip("-").isdigit() else v
with open(path, "a") as f:
    f.write(json.dumps(ev) + "\n")
PY
}

# Read one top-level field from a JSON file ("" if missing).
json_get() {
  python3 -c 'import json,sys
try: v = json.load(open(sys.argv[1])).get(sys.argv[2])
except Exception: v = None
print("" if v is None else (v if isinstance(v, str) else json.dumps(v)))' "$1" "$2"
}

# Escape a string for inclusion in a JSON string literal.
json_escape() {
  printf '%s' "$1" | python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.stdin.read()))'
}
