#!/usr/bin/env bash
# aranum live-run teardown — host-side, outside the container.
# Idempotent and safe to re-run.
#
# Usage: bash teardown.sh                  # stop + remove container, keep image
#        bash teardown.sh --purge          # also remove the built image
#
# Inside the container, plants are ephemeral (die with the container). On the
# HOST (net0srv), the only residue is docs/research/LIVE-RUN-v0.37.0-14DEC2026-*
# which is the point: those artefacts are meant to persist.

set -uo pipefail
PURGE_IMAGE=0
[ "${1:-}" = "--purge" ] && PURGE_IMAGE=1

CONTAINER=aranum-lab-target
IMAGE=aranum-lab-target:14DEC2026

echo "[teardown] docker ps for $CONTAINER"
docker ps -a --filter "name=^${CONTAINER}$" --format '{{.ID}}\t{{.Status}}'

if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    echo "[teardown] stopping $CONTAINER"
    docker stop -t 2 "$CONTAINER" 2>&1 | tail -2 || true
    echo "[teardown] removing $CONTAINER"
    docker rm -v "$CONTAINER" 2>&1 | tail -2 || true
else
    echo "[teardown] no container named $CONTAINER — already gone"
fi

if [ "$PURGE_IMAGE" = "1" ]; then
    echo "[teardown] --purge: removing image $IMAGE"
    docker image rm "$IMAGE" 2>&1 | tail -2 || true
fi

echo "[teardown] done. Residue on host (intentional):"
ls -la /srv/share/dev/aranum/docs/research/LIVE-RUN-v0.37.0-14DEC2026* 2>&1 | head -10
