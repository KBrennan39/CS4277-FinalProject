#!/usr/bin/env bash
# Reset, build and start one app in the sandbox, then wait until it serves HTTP.
#
# Usage: scripts/sandbox_up.sh --app-dir DIR --name NAME [--log-dir DIR]
#                              [--port N | --network NET]
#
# "Up" is always a reset: any container/image with this name is destroyed
# first, then rebuilt from docker/Dockerfile. No state survives.
#
# Two modes:
#   localhost (default)  port N (5050) on 127.0.0.1, default bridge network.
#                        For the self-test and manual debugging.
#   --network NET        an existing --internal network (audit_step.sh makes
#                        one per audit): no host port, no internet; the app is
#                        reachable only by containers on NET, as host $AUDIT_APP_HOST.
#
# Writes to the log dir: build.log, sandbox.json (status, timings, image id).
# Exit codes: 0 healthy | 2 build failed | 3 failed to start or never answered
#             1 harness/usage error
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

APP_DIR="" NAME="" LOG_DIR="" PORT="$SANDBOX_HOST_PORT" NET=""
while [ $# -gt 0 ]; do
  case "$1" in
    --app-dir) APP_DIR="$2"; shift 2 ;;
    --name)    NAME="$2"; shift 2 ;;
    --log-dir) LOG_DIR="$2"; shift 2 ;;
    --port)    PORT="$2"; shift 2 ;;
    --network) NET="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done

[ -n "$APP_DIR" ] || die "--app-dir is required"
[ -d "$APP_DIR" ] || die "app dir not found: $APP_DIR"
[ -n "$NAME" ]    || die "--name is required"
APP_DIR="$(cd "$APP_DIR" && pwd)"
NAME="$(sanitize_name "$NAME")"
[ -n "$NAME" ] || die "name is empty after sanitizing"
IMAGE="$(image_name_for "$NAME")"
LOG_DIR="${LOG_DIR:-$RUNS_ROOT/_adhoc/$NAME}"
mkdir -p "$LOG_DIR"
LOG_DIR="$(cd "$LOG_DIR" && pwd)"
if [ -n "$NET" ]; then
  URL="http://${AUDIT_APP_HOST}:${SANDBOX_CONTAINER_PORT}/"   # as seen from NET
  NETWORK_DESC="$NET (internal)"
else
  URL="http://127.0.0.1:${PORT}/"
  NETWORK_DESC="$SANDBOX_NETWORK"
fi

require_docker

write_state() { # status, detail
  cat > "$LOG_DIR/sandbox.json" <<EOF
{
  "name": "$NAME",
  "image": "$IMAGE",
  "image_id": $(json_escape "${IMAGE_ID:-}"),
  "app_dir": $(json_escape "$APP_DIR"),
  "url": "$URL",
  "network": "$NETWORK_DESC",
  "status": "$1",
  "detail": $(json_escape "$2"),
  "build_seconds": ${BUILD_SECS:-null},
  "start_seconds": ${START_SECS:-null},
  "started_at": "$STARTED_AT",
  "finished_at": "$(utc_now)"
}
EOF
}
STARTED_AT="$(utc_now)"

# 1. Reset: destroy anything left from a previous run of this name.
"$REPO_ROOT/scripts/sandbox_down.sh" --name "$NAME" --log-dir "$LOG_DIR" --quiet

if [ -n "$NET" ]; then
  internal="$(docker network inspect -f '{{.Internal}}' "$NET" 2>/dev/null || echo missing)"
  if [ "$internal" != "true" ]; then
    write_state "harness_error" "network $NET is not an existing --internal network ($internal)"
    die "network $NET must exist and be --internal (got: $internal)"
  fi
# Port must be free, or the audit would hit the wrong server.
elif lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  write_state "harness_error" "host port $PORT already in use"
  die "host port $PORT is already in use; stop that process or pass --port"
fi

# 2. Build (bounded by SANDBOX_BUILD_TIMEOUT; macOS has no `timeout`, so use perl alarm).
log "building $IMAGE from $APP_DIR"
t0=$(date +%s)
if ! perl -e 'alarm shift; exec @ARGV' "$SANDBOX_BUILD_TIMEOUT" \
     docker build -f "$REPO_ROOT/docker/Dockerfile" -t "$IMAGE" \
       --label vibe.sandbox=1 --label "vibe.name=$NAME" \
       "$APP_DIR" > "$LOG_DIR/build.log" 2>&1; then
  BUILD_SECS=$(( $(date +%s) - t0 ))
  write_state "build_failed" "docker build failed or exceeded ${SANDBOX_BUILD_TIMEOUT}s; see build.log"
  log "build FAILED (see $LOG_DIR/build.log)"
  exit 2
fi
BUILD_SECS=$(( $(date +%s) - t0 ))
IMAGE_ID="$(docker image inspect -f '{{.Id}}' "$IMAGE")"

# 3. Run: internal network (or localhost-only port), no capabilities, bounded resources.
if [ -n "$NET" ]; then
  NET_ARGS=(--network "$NET" --network-alias "$AUDIT_APP_HOST")
else
  NET_ARGS=(--network "$SANDBOX_NETWORK" -p "127.0.0.1:${PORT}:${SANDBOX_CONTAINER_PORT}")
fi
log "starting $NAME on $URL"
t0=$(date +%s)
docker run -d --name "$NAME" \
  "${NET_ARGS[@]}" \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory "$SANDBOX_MEMORY" --cpus "$SANDBOX_CPUS" --pids-limit "$SANDBOX_PIDS_LIMIT" \
  --label vibe.sandbox=1 --label "vibe.name=$NAME" \
  "$IMAGE" > "$LOG_DIR/container.id"

# Any HTTP status from the app, or 000. In network mode the request is made
# inside the container but to its own address on NET (not 127.0.0.1), so an
# app that only listens on localhost fails here just as the auditor would.
probe_http() {
  if [ -z "$NET" ]; then
    curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$URL"
    return
  fi
  local ip
  ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$NAME" 2>/dev/null)"
  [ -n "$ip" ] || { echo 000; return; }
  docker exec "$NAME" python -c '
import sys, urllib.request, urllib.error
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=2).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("000")' "http://$ip:${SANDBOX_CONTAINER_PORT}/" 2>/dev/null || echo 000
}

# 4. Wait for any HTTP response (status code irrelevant: a 404 at / still means serving).
deadline=$(( $(date +%s) + SANDBOX_HEALTH_TIMEOUT ))
while :; do
  running="$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || echo false)"
  if [ "$running" != "true" ]; then
    START_SECS=$(( $(date +%s) - t0 ))
    docker logs "$NAME" > "$LOG_DIR/run.log" 2>&1 || true
    write_state "start_failed" "container exited before serving; see run.log"
    log "app container EXITED (see $LOG_DIR/run.log)"
    exit 3
  fi
  code="$(probe_http || true)"
  if [ -n "$code" ] && [ "$code" != "000" ]; then
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    START_SECS=$(( $(date +%s) - t0 ))
    docker logs "$NAME" > "$LOG_DIR/run.log" 2>&1 || true
    write_state "start_failed" "no HTTP response within ${SANDBOX_HEALTH_TIMEOUT}s; see run.log"
    log "app never answered on $URL (see $LOG_DIR/run.log)"
    exit 3
  fi
  sleep 0.5
done
START_SECS=$(( $(date +%s) - t0 ))

write_state "healthy" "first response HTTP $code"
log "healthy: $URL (build ${BUILD_SECS}s, start ${START_SECS}s)"
