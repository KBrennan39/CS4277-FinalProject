#!/usr/bin/env bash
# Tear down one sandbox: save container logs, remove the container and image.
# Idempotent: succeeds if nothing exists.
#
# Usage: scripts/sandbox_down.sh --name NAME [--log-dir DIR] [--keep-image] [--quiet]
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

NAME="" LOG_DIR="" KEEP_IMAGE=0 QUIET=0
while [ $# -gt 0 ]; do
  case "$1" in
    --name)       NAME="$2"; shift 2 ;;
    --log-dir)    LOG_DIR="$2"; shift 2 ;;
    --keep-image) KEEP_IMAGE=1; shift ;;
    --quiet)      QUIET=1; shift ;;
    -h|--help)    sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$NAME" ] || die "--name is required"
NAME="$(sanitize_name "$NAME")"
IMAGE="$(image_name_for "$NAME")"

require_docker

if container_exists "$NAME"; then
  if [ -n "$LOG_DIR" ]; then
    mkdir -p "$LOG_DIR"
    docker logs "$NAME" > "$LOG_DIR/run.log" 2>&1 || true
  fi
  docker rm -f -v "$NAME" >/dev/null
  [ "$QUIET" = 1 ] || log "removed container $NAME"
fi

if [ "$KEEP_IMAGE" = 0 ] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker rmi -f "$IMAGE" >/dev/null
  [ "$QUIET" = 1 ] || log "removed image $IMAGE"
fi
