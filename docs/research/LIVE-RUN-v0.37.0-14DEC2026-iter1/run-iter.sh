#!/usr/bin/env bash
# iter-1 driver — pipe each Linux collector into a running docker container
# via `docker exec bash -s`. No files land on the target; the script lives only
# in the exec session's bash memory. This matches the ADR-006 stdin-pipe design.
#
# Usage: bash run-iter.sh [--user NAME] [--out-tag TAG] <container-name> [<extra-collector-args...>]
#   e.g. bash run-iter.sh --user labuser --out-tag 1b aranum-lab-target
#
# --user      principal inside the container (default: root, which is wrong for
#             most collectors — pass --user labuser to match the oracle's
#             observing identity).
# --out-tag   suffix appended to the output dir so iter-1a/1b/... don't clash
#             (default: no suffix, overwrites previous run).
#
# Writes to  <this-dir>/<container>[-<tag>]/<collector>.{stdout,stderr,rc}  +  _summary.tsv
#
# Scope: READ-ONLY on the target. Collectors are enum-only per CLAUDE.md §9 (1).
# No target writes, no exfiltration, no persistence.

set -uo pipefail
umask 077

DRIVER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARANUM_ROOT="/srv/share/dev/aranum"
COLLECTORS_DIR="$ARANUM_ROOT/standalones/linux"

USER_IN=""
OUT_TAG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --user) USER_IN="$2"; shift 2 ;;
        --out-tag) OUT_TAG="$2"; shift 2 ;;
        --) shift; break ;;
        *) break ;;
    esac
done

CONTAINER="${1:-aranum-lab-target}"
shift || true
EXTRA_ARGS=( "$@" )

TAG_SUFFIX=""
[ -n "$OUT_TAG" ] && TAG_SUFFIX="-$OUT_TAG"
OUT_DIR="$DRIVER_DIR/linux-baseline/${CONTAINER}${TAG_SUFFIX}"
USER_ARGS=()
[ -n "$USER_IN" ] && USER_ARGS=( -u "$USER_IN" )
mkdir -p "$OUT_DIR"

SUMMARY="$OUT_DIR/_summary.tsv"
printf 'collector\trc\telapsed_ms\tstdout_bytes\tstderr_bytes\n' > "$SUMMARY"

echo "[iter-1] container=$CONTAINER  out=$OUT_DIR"
echo "[iter-1] docker inspect check"
if ! docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -qx true; then
    echo "[iter-1] ERROR: container '$CONTAINER' is not running"
    exit 2
fi

# Run each .sh collector (skip README).
for collector in "$COLLECTORS_DIR"/*.sh; do
    name="$(basename "$collector" .sh)"
    [ "$name" = "README" ] && continue

    stdout="$OUT_DIR/$name.stdout"
    stderr="$OUT_DIR/$name.stderr"
    rcfile="$OUT_DIR/$name.rc"

    t0=$(date +%s%N)
    # Pipe collector source via stdin. `bash -s --` so any downstream positional
    # args go to the piped script, not to bash itself.
    docker exec -i "${USER_ARGS[@]}" "$CONTAINER" bash -s -- "${EXTRA_ARGS[@]}" \
        < "$collector" \
        > "$stdout" 2> "$stderr"
    rc=$?
    t1=$(date +%s%N)
    elapsed_ms=$(( (t1 - t0) / 1000000 ))

    echo "$rc" > "$rcfile"
    stdout_bytes=$(wc -c < "$stdout" 2>/dev/null || echo 0)
    stderr_bytes=$(wc -c < "$stderr" 2>/dev/null || echo 0)

    printf '%s\t%d\t%d\t%d\t%d\n' \
        "$name" "$rc" "$elapsed_ms" "$stdout_bytes" "$stderr_bytes" \
        >> "$SUMMARY"

    printf '[iter-1] %-28s rc=%-3d  %5dms  %6dB stdout  %5dB stderr\n' \
        "$name" "$rc" "$elapsed_ms" "$stdout_bytes" "$stderr_bytes"
done

echo ""
echo "[iter-1] summary:"
column -t -s$'\t' "$SUMMARY"
