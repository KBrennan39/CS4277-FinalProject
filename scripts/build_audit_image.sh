#!/usr/bin/env bash
# Build the audit container image (docker/Dockerfile.audit) if it isn't built yet.
# Prints the image name (repo:hash) on stdout.
#
# Usage: scripts/build_audit_image.sh [--rebuild]
#
# The first build downloads Chromium and its system libraries (a few hundred
# MB) and takes several minutes; later calls reuse the image.
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

REBUILD=0
case "${1:-}" in
  --rebuild) REBUILD=1 ;;
  "") ;;
  -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) die "unknown argument: $1" ;;
esac

require_docker
IMAGE="$(audit_image)"
if [ "$REBUILD" = 0 ] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "$IMAGE"; exit 0
fi

LOG="$RUNS_ROOT/_audit_image/build-$(date -u +%Y%m%dT%H%M%SZ).log"
mkdir -p "$(dirname "$LOG")"
log "building audit image $IMAGE (log: $LOG)"
if ! docker build -f "$REPO_ROOT/docker/Dockerfile.audit" -t "$IMAGE" \
     --label vibe.audit=1 "$REPO_ROOT" > "$LOG" 2>&1; then
  tail -20 "$LOG" >&2
  die "audit image build failed (see $LOG)"
fi
log "built $IMAGE"
echo "$IMAGE"
