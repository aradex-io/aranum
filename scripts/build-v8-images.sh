#!/usr/bin/env bash
# Build every locally-built real-daemon image referenced by
# `scripts/real-network-sweep-v8.py`.
#
# Dockerfiles are checked in at `docker/v8/<svc>/`; this script wraps
# `docker build -t aranum-v8-<svc>:lab` for each one.
#
# Exit codes:
#   0 — every image built successfully
#   non-0 — at least one build failed; that image's docker output is left on
#           stderr and the script continues so an operator sees the full map.
#
# Usage:
#   ./scripts/build-v8-images.sh            # build all images
#   ./scripts/build-v8-images.sh finger ssdp  # build only these
set -uo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
v8_root="$repo_root/docker/v8"

if [[ ! -d "$v8_root" ]]; then
    echo "[fatal] missing $v8_root" >&2
    exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[fatal] docker is not on PATH — install docker.io / docker-ce" >&2
    exit 2
fi

all_svcs=(finger telnet x11 ssdp mdns jsonrpc)

if [[ $# -gt 0 ]]; then
    svcs=("$@")
else
    svcs=("${all_svcs[@]}")
fi

fail=0
built=()
failed=()
for svc in "${svcs[@]}"; do
    ctx="$v8_root/$svc"
    if [[ ! -f "$ctx/Dockerfile" ]]; then
        echo "[skip] $svc — no Dockerfile at $ctx/Dockerfile" >&2
        failed+=("$svc")
        fail=1
        continue
    fi
    tag="aranum-v8-$svc:lab"
    echo "[build] $tag  (from $ctx)"
    if docker build -t "$tag" "$ctx" >/tmp/aranum-v8-build-$svc.log 2>&1; then
        echo "  → OK"
        built+=("$tag")
    else
        echo "  → FAIL (see /tmp/aranum-v8-build-$svc.log)" >&2
        failed+=("$svc")
        fail=1
    fi
done

echo
echo "built:   ${#built[@]} / ${#svcs[@]}"
for t in "${built[@]}"; do echo "  $t"; done
if (( ${#failed[@]} > 0 )); then
    echo "failed:  ${failed[*]}" >&2
fi

exit "$fail"
