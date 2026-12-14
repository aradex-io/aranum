#!/usr/bin/env bash
# wrap-collector.sh - run ONE collector and record its execution-result envelope.
#
# Usage:  wrap-collector.sh --host <host> <slug> <timeout-secs> -- <collector-path> [collector-args...]
#
# Contract: docs/adr/ADR-008 + ADDENDUM-01/02/03 (record grammar = ADDENDUM-02 s3.1,
# env scrub = s3.3, host grammar = ADDENDUM-03 s3.5, host slug = ADDENDUM-03 s3.3,
# single Linux stream = ADDENDUM-03 s3.1 / s3.6).
#
# Env in:   ARANUM_RUN_DIR         (required) run directory. The evidence stream lives at
#                                  $ARANUM_RUN_DIR/<host-slug>/linenum.txt; per-invocation scratch
#                                  is a 0700 `.wrap-*` subdir of it. Nothing is written to /tmp.
#           ARANUM_INVOCATION_ID   (required) UUID minted by the driver; echoed as inv= in every record.
#           ARANUM_WRAPPER_HOST    (optional) fallback for --host; --host wins when both are set.
#           ARANUM_DIAG_FD         (optional) driver-owned fd that receives [WRAPPER-ERROR]/[WRAPPER-NOTE]/
#                                  [WRAPPER-META] lines. Any number is accepted; a value that collides with
#                                  a wrapper-reserved fd (3, 10, 11, 13) is relocated, never clobbered.
#           ARANUM_IMDS_PROBE, ARANUM_ALLOW_DOMAIN_READS, ARANUM_WRITE_ENABLED
#                                  collector feature gates: forwarded to the collector when non-empty.
#           ARANUM_SAFE_PATH       (optional) PATH handed to the collector.
#           ARANUM_WRAP_{KILL,DRAIN,STRAGGLER}_GRACE_SECS  (optional) tuning, defaults 5/10/2.
#
# Evidence stream (exactly one file, opened ONCE with `exec 3>>`; records never re-open the path):
#   [COLLECTOR-BEGIN] collector=<slug> inv=<uuid> host=<host> ts=<YYYY-MM-DDTHH:MM:SSZ>
#   --- collector=<slug> inv=<uuid> ---                  <- boundary line, before the child is spawned
#   <collector stdout + stderr bytes, verbatim, NUL-safe>
#   [RESULT] collector= status= rc= dur_ms= bytes_out= bytes_err= inv= record_version=1
#            [watchdog_fired=true] [oom_suspected=true]
# The collector is given no inherited descriptors beyond 0/1/2; fd 3 is the wrapper's alone. The
# wrapper's own stdout is empty; its stderr carries wrapper diagnostics only.
#
# status: completed (rc 0) | skipped_not_applicable (rc 77) | error (any other rc, never a deadline)
#         | timeout (deadline fired; rc is "-"; the ONLY source of `timeout`).
#
# exit   : 0   [RESULT] emitted. NOTE: a collector failure/timeout is exit 0 here - it lives in the record.
#          2   usage / environment error (bad args, bad or missing host/inv/run dir, invalid host slug);
#              nothing is written to the stream
#          70  wrapper failure (stream could not be opened/written, scratch alloc failed, a stream sink
#              failed, drain timed out, counts unavailable, process tree survived)
#          128+N  wrapper itself received signal N (collector tree killed, no [RESULT])
#
# Process containment claim (ADDENDUM-01 s3.10): descendants in the collector's process group are reaped
# by group kill (TERM, then KILL); escapees that hold the wrapper's pipes are reaped by the pipe-holder
# sweep. Escapees that do neither are NOT claimed (v0.38.0).
#
# Requires bash >= 4.3, GNU/busybox env+tee+wc+tail+od+mkfifo+stat+ls+awk, setsid (else `set -m`).
set -uo pipefail

readonly EX_ENV=2 EX_WRAPPER=70
KILL_GRACE_S=${ARANUM_WRAP_KILL_GRACE_SECS:-5}
DRAIN_GRACE_S=${ARANUM_WRAP_DRAIN_GRACE_SECS:-10}
STRAGGLER_GRACE_S=${ARANUM_WRAP_STRAGGLER_GRACE_SECS:-2}

# ---------------------------------------------------------------- state (set before any alloc)
slug="" tmo="" d="" diag_file="" diag_fd="" col_pid="" col_pgid="" col_live=0 wd_pid=""
inv="" host="" host_slug="" stream_dir="" stream_file=""
pump_pids=() exit_code=0 cleanup_done=0
cmd=()

# ---------------------------------------------------------------- usage / env validation
usage_die() { printf 'wrap-collector: %s\n' "$*" >&2; exit "$EX_ENV"; }
USAGE="usage: wrap-collector.sh --host <host> <slug> <timeout-secs> -- <collector> [args...]"

host_arg="" have_host=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --host)   [[ $# -ge 2 ]] || usage_die "--host needs a value"; host_arg=$2; have_host=1; shift 2 ;;
        --host=*) host_arg=${1#--host=}; have_host=1; shift ;;
        *) break ;;
    esac
done
[[ $# -ge 4 ]] || usage_die "$USAGE"
slug=$1 tmo=$2; shift 2
[[ ${1-} == -- ]] || usage_die "missing '--' separator before collector path"
shift
cmd=("$@")
# ADDENDUM-02 s3.1: slug = ALPHA *( ALPHA / DIGIT / "-" / "_" ), case-sensitive.
[[ $slug =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || usage_die "bad slug '$slug' (must start with a letter; letters, digits, '-', '_')"
[[ $tmo =~ ^[0-9]+(\.[0-9]+)?$ ]] || usage_die "bad timeout '$tmo'"
[[ $tmo != 0 && $tmo != 0.0 ]] || usage_die "timeout must be > 0"
[[ $KILL_GRACE_S =~ ^[0-9]+$ && $DRAIN_GRACE_S =~ ^[0-9]+$ && $STRAGGLER_GRACE_S =~ ^[0-9]+$ ]] \
    || usage_die "grace env vars must be integers"
[[ ${cmd[0]} != *=* ]] || usage_die "collector path may not contain '=' (would be read as an env assignment)"
[[ -n ${ARANUM_RUN_DIR:-} ]] || usage_die "ARANUM_RUN_DIR is unset; refusing to run (S2 no-write invariant)"
[[ -d $ARANUM_RUN_DIR && -w $ARANUM_RUN_DIR ]] || usage_die "ARANUM_RUN_DIR '$ARANUM_RUN_DIR' is not a writable directory"
UUID_RE='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
inv=${ARANUM_INVOCATION_ID:-}
[[ $inv =~ $UUID_RE ]] || usage_die "ARANUM_INVOCATION_ID must be set to a UUID (got '${inv:0:40}')"
if (( have_host )); then host=$host_arg; else host=${ARANUM_WRAPPER_HOST:-}; fi
[[ -n $host ]] || usage_die "--host <host> is required (or ARANUM_WRAPPER_HOST)"
env_bin=$(command -v env) || usage_die "env(1) not found"
diag_file=$ARANUM_RUN_DIR/wrapper-diag.log

# ARANUM_DIAG_FD may name ANY descriptor the driver chose. fd 3 (evidence stream) and 10/11 (byte-count
# pipes) are the wrapper's: a colliding diagnostic fd is duplicated to fd 14 BEFORE they are opened.
if [[ -n ${ARANUM_DIAG_FD:-} ]]; then
    [[ $ARANUM_DIAG_FD =~ ^[0-9]+$ ]] || usage_die "ARANUM_DIAG_FD must be an integer"
    diag_fd=$ARANUM_DIAG_FD
    case $diag_fd in
        3|10|11|13)
            if { exec 14>&"$diag_fd"; } 2>/dev/null; then diag_fd=14; else diag_fd=""; fi ;;
    esac
fi

# ---------------------------------------------------------------- host grammar + slug (ADDENDUM-03 s3.5, s3.3)
# host = ipv4-literal / ipv6-literal / domain-form / encoded-host. The ipv6 production is bracketed,
# colon-separated hex groups with an optional "%zone"; it cannot express "::" compression (a compressed
# address is passed percent-encoded, which the encoded-host production accepts).
HOST_KIND=""
classify_host() {
    local h=$1
    HOST_KIND=""
    if   [[ $h =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then HOST_KIND=ipv4
    elif [[ $h =~ ^\[[0-9A-Fa-f]+(:[0-9A-Fa-f]+)*(%[A-Za-z0-9]+)?\]$ ]]; then HOST_KIND=ipv6
    elif [[ $h =~ ^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$ ]]; then HOST_KIND=domain
    elif [[ $h =~ ^([A-Za-z0-9_.-]|%[0-9A-Fa-f]{2})+$ ]]; then HOST_KIND=encoded
    fi
    [[ -n $HOST_KIND ]]
}
# make_host_slug <host> <decode 0|1>: urllib.parse.quote(host, safe='').casefold() for an ASCII host.
# Percent-escapes in an already-encoded host are decoded first so the slug is canonical (identical to
# the driver's make_host_slug() of the raw host). Then ADDENDUM-03 s3.3 v2 rejections apply.
HOST_SLUG="" SLUG_ERR=""
make_host_slug() {
    local LC_ALL=C h=$1 decode=$2 i=0 n=${#1} ch v hx out="" stem
    HOST_SLUG="" SLUG_ERR=""
    while (( i < n )); do
        ch=${h:i:1}
        if [[ $decode == 1 && $ch == % ]]; then v=$(( 16#${h:i+1:2} )); i=$(( i + 3 ))
        else printf -v v '%d' "'$ch"; i=$(( i + 1 )); fi
        if   (( v >= 65 && v <= 90 )); then v=$(( v + 32 )); fi                                # casefold A-Z
        if   (( (v >= 97 && v <= 122) || (v >= 48 && v <= 57) || v == 45 || v == 46 || v == 95 || v == 126 )); then
            printf -v hx '%02x' "$v"; printf -v ch "\\x$hx"; out+=$ch                          # unreserved: kept as-is
        else printf -v ch '%%%02x' "$v"; out+=$ch; fi                                          # %hh (lowercase)
    done
    stem=${out%%.*}
    case $stem in
        con|nul|aux|prn|com[1-9]|lpt[1-9]) SLUG_ERR="reserved Windows device basename: $stem"; return 1 ;;
    esac
    if [[ -z $out || $out == . || $out == .. || $out == .* || $out == *. ]]; then SLUG_ERR="degenerate slug"; return 1; fi
    if [[ $out == *[/:\\]* ]]; then SLUG_ERR="invalid filesystem character in slug"; return 1; fi
    HOST_SLUG=$out
    return 0
}
classify_host "$host" || usage_die "host_slug_invalid: --host '${host:0:80}' matches no ADDENDUM-03 s3.5 host production"
make_host_slug "$host" "$([[ $HOST_KIND == ipv6 ]] && echo 0 || echo 1)" || usage_die "host_slug_invalid: $SLUG_ERR"
host_slug=$HOST_SLUG
stream_dir=$ARANUM_RUN_DIR/$host_slug
stream_file=$stream_dir/linenum.txt

# ---------------------------------------------------------------- clock (ms-precise)
CLOCK_SRC=""
if [[ -n ${EPOCHREALTIME-} ]]; then                         # bash >= 5.0, no fork
    CLOCK_SRC=epochrealtime
    now_ms() { local t=${EPOCHREALTIME/[.,]/}; NOW_MS=$(( 10#$t / 1000 )); }
elif _p=$(date +%s%3N 2>/dev/null) && [[ $_p =~ ^[0-9]{13,}$ ]]; then   # GNU date
    CLOCK_SRC=date-3N
    now_ms() { NOW_MS=$(date +%s%3N); }
else                                                          # busybox: 1 s resolution, flagged
    CLOCK_SRC=date-s-COARSE
    now_ms() { NOW_MS=$(( $(date +%s) * 1000 )); }
fi
iso_utc_s() {   # iso_utc_s <epoch-ms> -> $ISO_S   (YYYY-MM-DDTHH:MM:SSZ, second resolution, UTC)
    local s=$(( $1 / 1000 ))
    if ! TZ=UTC printf -v ISO_S '%(%Y-%m-%dT%H:%M:%SZ)T' "$s" 2>/dev/null; then
        ISO_S=$(date -u -d "@$s" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
    fi
}
iso_utc_ms() {  # iso_utc_ms <epoch-ms> -> $ISO   (diagnostic META line only)
    local s=$(( $1 / 1000 )) f=$(( $1 % 1000 ))
    if ! TZ=UTC printf -v ISO '%(%Y-%m-%dT%H:%M:%S)T.%03dZ' "$s" "$f" 2>/dev/null; then
        ISO="$(date -u -d "@$s" +%Y-%m-%dT%H:%M:%S 2>/dev/null).$(printf %03d "$f")Z"
    fi
}
if sleep 0.01 2>/dev/null; then TICK=0.05 TICKS_PER_S=20; else TICK=1 TICKS_PER_S=1; fi

# ---------------------------------------------------------------- diagnostics (multi-channel)
# Channels tried, in order: driver diag fd -> $ARANUM_RUN_DIR/wrapper-diag.log -> stderr. diag() returns 0
# if at least one channel took the line. The wrapper EXIT CODE is the channel of last resort.
sanitize() { local s=${1//[^A-Za-z0-9._:,\/-]/_}; printf '%s' "${s:0:200}"; }
diag() {      # diag <ERROR|NOTE> <code> [detail]
    local line ok=1
    line="[WRAPPER-$1] collector=$slug inv=$inv code=$2 detail=$(sanitize "${3-}")"
    if [[ -n $diag_fd ]]; then { printf '%s\n' "$line" >&"$diag_fd"; } 2>/dev/null && ok=0; fi
    { (umask 077; printf '%s\n' "$line" >>"$diag_file"); } 2>/dev/null && ok=0
    { printf '%s\n' "$line" >&2; } 2>/dev/null && ok=0
    return "$ok"
}
diag_err() { exit_code=$EX_WRAPPER; diag ERROR "$@"; }
diag_meta_fd() { [[ -n $diag_fd ]] && { printf '%s\n' "$1" >&"$diag_fd"; } 2>/dev/null; return 0; }

# ---------------------------------------------------------------- process-group helpers
group_alive() { [[ -n $1 ]] && kill -0 -- "-$1" 2>/dev/null; }
# terminate_group <pgid> <grace-s>: SIGTERM, poll, SIGKILL. returns 1 if SIGKILL was needed.
terminate_group() {
    local g=$1 grace=$2 i=0 max
    max=$(( grace * TICKS_PER_S ))
    kill -TERM -- "-$g" 2>/dev/null
    while (( i < max )) && kill -0 -- "-$g" 2>/dev/null; do sleep "$TICK"; i=$(( i + 1 )); done
    if kill -0 -- "-$g" 2>/dev/null; then kill -KILL -- "-$g" 2>/dev/null; return 1; fi
    return 0
}
# wait_gone <pid> <secs>: poll (never blocks forever, unlike `wait`). 0 = gone in time.
wait_gone() {
    local p=$1 i=0 max=$(( $2 * TICKS_PER_S ))
    while kill -0 "$p" 2>/dev/null; do
        (( i >= max )) && return 1
        sleep "$TICK"; i=$(( i + 1 ))
    done
    return 0
}
ancestor_is_me() {       # is pid a descendant of this wrapper? (walk /proc ppid chain)
    local p=$1 n=0 st rest
    while [[ $p =~ ^[0-9]+$ ]] && (( p > 1 && n < 64 )); do
        [[ $p == "$$" ]] && return 0
        { read -r st <"/proc/$p/stat"; } 2>/dev/null || return 1
        rest=${st##*) }; rest=${rest#* }; p=${rest%% *}     # fields after ") ": state ppid ...
        n=$(( n + 1 ))
    done
    return 1
}
# Processes OUTSIDE our tree that still hold our stdout/stderr FIFOs = escapees (setsid/double-fork).
kill_fifo_holders() {
    local pid killed=0
    [[ -d /proc/self/fd && -n $d ]] || return 0
    while read -r pid; do
        [[ $pid =~ ^[0-9]+$ ]] || continue
        ancestor_is_me "$pid" && continue
        kill -KILL "$pid" 2>/dev/null && killed=$(( killed + 1 ))
    done < <(ls -l /proc/[0-9]*/fd 2>/dev/null | awk -v a="$d/out.fifo" -v b="$d/err.fifo" '
        /^\/proc\/[0-9]+\/fd:$/ { split($0, h, "/"); pid = h[3]; next }
        index($0, "-> " a) || index($0, "-> " b) { print pid }' | sort -u)
    (( killed > 0 )) && diag NOTE escapees_killed "n=$killed"
    return 0
}

# ---------------------------------------------------------------- OOM evidence (best-effort)
# dmesg is root-only on hardened hosts; /proc/<pid>/status is gone once the child is reaped. The
# only unprivileged, race-free evidence is the kernel's oom_kill counters, sampled before/after:
#   1. cgroup v2 memory.events (our cgroup)   2. /proc/vmstat oom_kill (global, ambiguous)
cg_events=""
init_oom() {
    local line p
    [[ -r /proc/self/cgroup ]] || return 0
    while IFS= read -r line; do
        case $line in 0::*) p=${line#0::}; [[ -r /sys/fs/cgroup$p/memory.events ]] && cg_events=/sys/fs/cgroup$p/memory.events ;; esac
    done </proc/self/cgroup
}
read_oom() {   # -> OOM_CG, OOM_VM  (-1 = unavailable)
    local k v
    OOM_CG=-1 OOM_VM=-1
    if [[ -n $cg_events ]]; then
        while read -r k v; do [[ $k == oom_kill ]] && OOM_CG=$v; done <"$cg_events" 2>/dev/null
    fi
    if [[ -r /proc/vmstat ]]; then
        while read -r k v; do [[ $k == oom_kill ]] && OOM_VM=$v; done </proc/vmstat 2>/dev/null
    fi
}

# ---------------------------------------------------------------- child environment (ADDENDUM-02 s3.3)
# `env -i` starts from nothing; only an explicit allowlist is rebuilt. The five control-plane variables
# (ARANUM_INVOCATION_ID, ARANUM_RESULT_FD, ARANUM_DIAG_FD, ARANUM_RUN_DIR, ARANUM_WRAPPER_HOST) are never
# re-added. HOME is the caller's HOME only when it validates; otherwise /tmp with a diagnostic.
VALIDATED_HOME=/tmp
validate_home() {
    local h=${HOME:-} owner
    if   [[ -z $h ]];  then diag NOTE home_invalid "HOME unset; using /tmp"; return 0
    elif [[ ! -d $h ]]; then diag NOTE home_invalid "HOME not a directory; using /tmp"; return 0
    elif [[ ! -r $h ]]; then diag NOTE home_invalid "HOME not readable; using /tmp"; return 0
    fi
    owner=$(stat -c %u -- "$h" 2>/dev/null) || owner=$(stat -f %u -- "$h" 2>/dev/null) || owner=""
    if [[ $owner != "$EUID" ]]; then diag NOTE home_invalid "HOME not owned by the effective uid; using /tmp"; return 0; fi
    VALIDATED_HOME=$h
}
child_env=()
build_child_env() {
    validate_home
    child_env=(
        PATH="${ARANUM_SAFE_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
        HOME="$VALIDATED_HOME"
        LANG="${LANG:-C.UTF-8}"
        LC_ALL="${LC_ALL:-C.UTF-8}"
        USER="${USER:-$(id -un)}"
        SHELL="${SHELL:-/bin/sh}"
    )
    # Collector feature gates (set by the driver after the operator opted in). ARANUM_WRITE_ENABLED is
    # forwarded as well: it is a gate, not control-plane, and the driver sets it for --write (rev3 C13).
    [[ -n ${ARANUM_IMDS_PROBE:-} ]]          && child_env+=(ARANUM_IMDS_PROBE="$ARANUM_IMDS_PROBE")
    [[ -n ${ARANUM_ALLOW_DOMAIN_READS:-} ]]  && child_env+=(ARANUM_ALLOW_DOMAIN_READS="$ARANUM_ALLOW_DOMAIN_READS")
    [[ -n ${ARANUM_WRITE_ENABLED:-} ]]       && child_env+=(ARANUM_WRITE_ENABLED="$ARANUM_WRITE_ENABLED")
    return 0
}

# ---------------------------------------------------------------- cleanup + traps (armed BEFORE any alloc)
cleanup() {
    (( cleanup_done )) && return 0
    cleanup_done=1
    local p
    # S1-R B2 fix: if the signal reaches us before the setsid pgrp-form
    # window populated `col_pgid`, we still have `col_pid`. Kill it
    # directly so a TERM/KILL at that window cannot leave the collector
    # alive after the wrapper exits.
    if (( col_live )); then
        if [[ -n $col_pgid ]] && group_alive "$col_pgid"; then
            terminate_group "$col_pgid" 1
        elif [[ -n $col_pid ]] && kill -0 "$col_pid" 2>/dev/null; then
            kill -TERM "$col_pid" 2>/dev/null
            sleep "$TICK"
            kill -KILL "$col_pid" 2>/dev/null
        fi
    fi
    [[ -n $wd_pid ]] && kill -KILL "$wd_pid" 2>/dev/null
    for p in "${pump_pids[@]:-}"; do [[ -n $p ]] && kill -KILL "$p" 2>/dev/null; done
    exec 10>&- 11>&- 3>&-
    if [[ -n $d && -d $d ]]; then rm -rf -- "$d" 2>/dev/null || diag NOTE scratch_rm_failed "$d"; fi
    return 0
}
on_exit() { cleanup; }
on_signal() { diag ERROR wrapper_signalled "$1"; exit "$2"; }
trap on_exit EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP
trap 'on_signal PIPE 141' PIPE      # trapped (not ignored): children keep default SIGPIPE

# ---------------------------------------------------------------- evidence stream (opened ONCE)
now_ms; t_begin=$NOW_MS; iso_utc_s "$t_begin"; begin_ts=$ISO_S
begin_rec="[COLLECTOR-BEGIN] collector=$slug inv=$inv host=$host ts=$begin_ts"
boundary_rec="--- collector=$slug inv=$inv ---"
if ! { mkdir -p -- "$stream_dir"; } 2>/dev/null; then diag_err stream_open_failed "mkdir host dir"; exit "$EX_WRAPPER"; fi
if ! { exec 3>>"$stream_file"; } 2>/dev/null; then diag_err stream_open_failed "open linenum.txt"; exit "$EX_WRAPPER"; fi

# write_records <record>...: one write() so the lines stay adjacent; fd 3 is the only writer path.
write_records() { { printf '%s\n' "$@" >&3; } 2>/dev/null; }

emit_result() {   # emit_result <status> <rc_field> <dur_ms> <bytes_out> <bytes_err> [oom 0|1]
    local line lb="" prefix=""
    line="[RESULT] collector=$slug status=$1 rc=$2 dur_ms=$3 bytes_out=$4 bytes_err=$5 inv=$inv record_version=1"
    [[ $1 == timeout ]] && line+=" watchdog_fired=true"
    [[ ${6:-0} == 1 ]] && line+=" oom_suspected=true"
    # The stream's last byte decides whether [RESULT] would glue onto a partial line (a NUL last byte
    # reads back as nothing through bash, hence od). An injected LF is never counted in bytes_out/err.
    # Only a regular file can be read back; a FIFO or other non-regular sink must never be opened here
    # (it would block or consume the evidence), so there an LF is injected whenever bytes were written.
    if [[ -f $stream_file ]]; then
        lb=$(tail -c 1 -- "$stream_file" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    fi
    if [[ -n $lb && $lb != 0a ]] || { [[ -z $lb ]] && (( ${4:-0} + ${5:-0} > 0 )); }; then prefix=$'\n'; fi
    { printf '%s%s\n' "$prefix" "$line" >&3; } 2>/dev/null
    local wrc=$?
    if (( wrc != 0 )); then
        diag_err result_write_failed "would_be=$1/rc=$2"
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------- resolve collector (no alloc needed)
if ! command -v -- "${cmd[0]}" >/dev/null 2>&1; then
    diag NOTE collector_not_executable "${cmd[0]}"
    write_records "$begin_rec" "$boundary_rec" || { diag_err stream_write_failed "BEGIN"; exit "$EX_WRAPPER"; }
    emit_result error - 0 0 0
    exit "$exit_code"
fi

# ---------------------------------------------------------------- allocate per-invocation scratch
d=$(mktemp -d -- "$ARANUM_RUN_DIR/.wrap-$slug.XXXXXX" 2>/dev/null) || { d=""; diag_err scratch_alloc_failed "mktemp -d in run dir"; exit "$EX_WRAPPER"; }
# S1-R B2 fix: wrapper writes its own pid into the scratch dir so the
# driver's `sweep_wrap_dirs` can tell "orphan from an earlier run"
# (safe to remove) from "live wrapper" (removing arb/ would race the
# watchdog and leave the collector alive).
printf '%s\n' "$$" > "$d/wrapper.pid" 2>/dev/null || true
for f in out.fifo err.fifo out.cnt err.cnt out.n err.n wd.fifo; do
    mkfifo -m 600 -- "$d/$f" 2>/dev/null || { diag_err scratch_alloc_failed "mkfifo $f"; exit "$EX_WRAPPER"; }
done
# Arbitration points are PRE-created here so nothing needs a fresh inode mid-run (a post-hoc `ln -s`
# fails on an inode-exhausted FS after the collector already ran).
mkdir -m 700 -- "$d/arb" "$d/esc" 2>/dev/null || { diag_err scratch_alloc_failed "mkdir arb/esc"; exit "$EX_WRAPPER"; }
# RDWR opens never block and let us read each tiny reply with a timeout (no EOF dependence).
exec 10<>"$d/out.n" 11<>"$d/err.n" || { diag_err scratch_alloc_failed "open count fifos"; exit "$EX_WRAPPER"; }
build_child_env

# ---------------------------------------------------------------- BEGIN + boundary (before the child exists)
write_records "$begin_rec" "$boundary_rec" || { diag_err stream_write_failed "BEGIN"; exit "$EX_WRAPPER"; }

# ---------------------------------------------------------------- start stream pumps (readers first)
# Per stream:  collector -> $d/X.fifo -> tee --output-error=warn -> fd 3 (evidence stream)
#                                         \-> $d/X.cnt -> wc -c -> $d/X.n   (byte count)
# stdout and stderr are counted separately but land in the same stream. tee --output-error=warn keeps
# draining and counting even when the stream write fails (ENOSPC), so a sink failure is reported as a
# WRAPPER error (exit 70) and never perturbs the collector's own rc. No byte passes through a shell
# variable, so NUL/arbitrary bytes are preserved. Only the tee pumps hold fd 3; nothing else inherits it.
TEE_OPTS=(--output-error=warn)
tee --output-error=warn </dev/null >/dev/null 2>&1 || TEE_OPTS=()   # old coreutils: degrade, still detect via rc

wc -c <"$d/out.cnt" >&10 2>/dev/null 3>&- 11>&- & wc_out_pid=$!
wc -c <"$d/err.cnt" >&11 2>/dev/null 3>&- 10>&- & wc_err_pid=$!
tee ${TEE_OPTS[@]+"${TEE_OPTS[@]}"} "$d/out.cnt" <"$d/out.fifo" >&3 2>/dev/null 10>&- 11>&- & tee_out_pid=$!
tee ${TEE_OPTS[@]+"${TEE_OPTS[@]}"} "$d/err.cnt" <"$d/err.fifo" >&3 2>/dev/null 10>&- 11>&- & tee_err_pid=$!
pump_pids=("$wc_out_pid" "$wc_err_pid" "$tee_out_pid" "$tee_err_pid")

# ---------------------------------------------------------------- launch collector in its own session/pgrp
init_oom; read_oom; oom0_cg=$OOM_CG oom0_vm=$OOM_VM
now_ms; t_start=$NOW_MS
if command -v setsid >/dev/null 2>&1; then
    setsid "$env_bin" -i "${child_env[@]}" "${cmd[@]}" </dev/null >"$d/out.fifo" 2>"$d/err.fifo" 3>&- 10>&- 11>&- &
    col_pid=$!
else
    set -m
    "$env_bin" -i "${child_env[@]}" "${cmd[@]}" </dev/null >"$d/out.fifo" 2>"$d/err.fifo" 3>&- 10>&- 11>&- &
    col_pid=$!
    set +m
fi
col_live=1
for (( i = 0; i < 2 * TICKS_PER_S; i++ )); do          # wait (<=2 s) for setsid() to form the group
    if kill -0 -- "-$col_pid" 2>/dev/null; then col_pgid=$col_pid; break; fi
    kill -0 "$col_pid" 2>/dev/null || break
    sleep "$TICK"
done
[[ -n $col_pgid ]] || { kill -0 "$col_pid" 2>/dev/null && diag NOTE pgrp_unverified "pid=$col_pid"; }

# ---------------------------------------------------------------- watchdog (arbitrated by atomic rmdir)
# Whoever `rmdir`s $d/arb first wins: the WATCHDOG (deadline fired; collector is killed) or the
# WRAPPER (collector finished first; the watchdog must then NOT signal a possibly-recycled pgid).
# rmdir is atomic, allocates nothing (works on a full FS) and the loser sees ENOENT.
watchdog() {
    trap - EXIT INT TERM HUP PIPE          # default TERM/KILL = die at once; the parent's handlers must not run here
    # Timer is the `read -t` BUILTIN on an RDWR fifo: no `sleep` child, so killing this subshell can
    # never orphan a timer process.
    exec 13<>"$d/wd.fifo"
    read -r -t "$tmo" -u 13 _ 2>/dev/null
    if ! rmdir "$d/arb" 2>/dev/null; then
        [[ -e $d/arb ]] || exit 0        # ENOENT: wrapper already claimed it, collector finished in time
        :                                # rmdir failed for another reason: fail SAFE, still enforce deadline
    fi
    if [[ -n $col_pgid ]]; then
        terminate_group "$col_pgid" "$KILL_GRACE_S" || rmdir "$d/esc" 2>/dev/null
    else
        kill -TERM "$col_pid" 2>/dev/null
        wait_gone "$col_pid" "$KILL_GRACE_S" || { kill -KILL "$col_pid" 2>/dev/null; rmdir "$d/esc" 2>/dev/null; }
    fi
    exit 0
}
( watchdog ) </dev/null >/dev/null 2>&1 3>&- 10>&- 11>&- &
wd_pid=$!
# S1-R round-2 B2 fix: a SIGKILL to the wrapper cannot run EXIT traps, so the watchdog
# subshell can outlive the wrapper and keep arbitrating the deadline. The orchestrator
# reads wrapper.pid to decide when scratch has drained; if only wrapper.pid is known,
# the orphan watchdog goes undetected and can signal a recycled col_pgid. Write the
# watchdog pid immediately so _wrapper_pid_alive can see it too.
printf '%s\n' "$wd_pid" > "$d/watchdog.pid" 2>/dev/null || true

# ---------------------------------------------------------------- wait for collector; capture rc EXACTLY
# NO `!` negation and NO `if` wrapper: $? must be read on the very next statement.
{ wait "$col_pid"; } 2>/dev/null
rc=$?
now_ms; t_end=$NOW_MS
read_oom; oom1_cg=$OOM_CG oom1_vm=$OOM_VM

# ---------------------------------------------------------------- arbitrate: did the deadline fire?
if   rmdir "$d/arb" 2>/dev/null; then verdict=collector     # we claimed it first: collector beat the deadline
elif [[ ! -e $d/arb ]];            then verdict=watchdog      # watchdog claimed it: deadline fired
else                                    verdict=""            # rmdir failed but arb still exists
fi
case $verdict in
    collector)
        kill -TERM "$wd_pid" 2>/dev/null; { wait "$wd_pid"; } 2>/dev/null; wd_pid=""
        # Collector main pid is gone; anything still in its group is a straggler holding our pipes.
        if group_alive "$col_pgid"; then
            diag NOTE stragglers_killed "pgid=$col_pgid"
            terminate_group "$col_pgid" "$STRAGGLER_GRACE_S"
        fi
        ;;
    watchdog)
        { wait "$wd_pid"; } 2>/dev/null; wd_pid=""     # watchdog owns TERM -> KILL escalation
        ;;
    *)
        diag_err verdict_unavailable "arbitration rmdir failed; deadline state unknown"
        kill -TERM "$wd_pid" 2>/dev/null; { wait "$wd_pid"; } 2>/dev/null; wd_pid=""
        ;;
esac
if group_alive "$col_pgid"; then
    sleep "$TICK"
    group_alive "$col_pgid" && diag_err process_tree_survived "pgid=$col_pgid"
fi
col_live=0

# ---------------------------------------------------------------- drain pumps (bounded) + counts
# A slow sink is legitimate back-pressure, a stuck holder is not. So: give the pumps 1 s to hit EOF;
# if they have not, sweep for escapees (processes OUTSIDE our tree that still hold the pipes - safe to
# do at any time, it kills nothing if there are none), then allow up to DRAIN_GRACE for the sink.
if ! { wait_gone "$tee_out_pid" 1 && wait_gone "$tee_err_pid" 1; }; then
    kill_fifo_holders
    if ! { wait_gone "$tee_out_pid" "$DRAIN_GRACE_S" && wait_gone "$tee_err_pid" 1; }; then
        diag_err drain_timeout "pipes still open after ${DRAIN_GRACE_S}s (stuck sink or unkillable holder)"
        kill -KILL "$tee_out_pid" "$tee_err_pid" 2>/dev/null
    fi
fi
{ wait "$tee_out_pid"; } 2>/dev/null; tee_out_rc=$?
{ wait "$tee_err_pid"; } 2>/dev/null; tee_err_rc=$?
(( tee_out_rc == 0 )) || diag_err stdout_sink_write_failed "tee_rc=$tee_out_rc"
(( tee_err_rc == 0 )) || diag_err stderr_sink_write_failed "tee_rc=$tee_err_rc"

wait_gone "$wc_out_pid" 3 || diag_err count_unavailable "stdout counter stuck"
wait_gone "$wc_err_pid" 3 || diag_err count_unavailable "stderr counter stuck"
bytes_out="" bytes_err=""
read -r -t 1 -u 10 bytes_out; read -r -t 1 -u 11 bytes_err
[[ $bytes_out =~ ^[0-9]+$ ]] || { diag_err count_unavailable "bytes_out"; bytes_out=0; }
[[ $bytes_err =~ ^[0-9]+$ ]] || { diag_err count_unavailable "bytes_err"; bytes_err=0; }

# ---------------------------------------------------------------- classify
dur_ms=$(( t_end - t_start ))
if (( dur_ms < 0 )); then dur_ms=0; diag NOTE clock_went_backwards "wall clock stepped back during run"; fi
case $verdict in
    watchdog) status=timeout; rc_field=- ;;                          # ONLY source of `timeout`
    *)  case $rc in
            0)  status=completed;               rc_field=0 ;;
            77) status=skipped_not_applicable;  rc_field=77 ;;
            *)  status=error;                   rc_field=$rc ;;      # incl. 124 (own choice), 137, 139
        esac ;;
esac
# OOM evidence only annotates `error rc=137` (oom_suspected=true); the status is never `timeout`.
oom=0
if [[ $status == error && $rc == 137 ]]; then
    if   (( oom0_cg >= 0 && oom1_cg > oom0_cg )); then oom=1; diag NOTE oom_suspected "evidence:cgroup-memory.events,delta:$(( oom1_cg - oom0_cg ))"
    elif (( oom0_vm >= 0 && oom1_vm > oom0_vm )); then oom=1; diag NOTE oom_suspected "evidence:proc-vmstat-global,delta:$(( oom1_vm - oom0_vm )),ambiguous"
    fi
fi
[[ $verdict == watchdog && ! -e $d/esc ]] && diag NOTE sigkill_escalation "tree ignored SIGTERM for ${KILL_GRACE_S}s"

emit_result "$status" "$rc_field" "$dur_ms" "$bytes_out" "$bytes_err" "$oom"

iso_utc_ms "$t_start"; s_iso=$ISO; iso_utc_ms "$t_end"; e_iso=$ISO
diag_meta_fd "[WRAPPER-META] collector=$slug inv=$inv host_slug=$host_slug start_utc=$s_iso end_utc=$e_iso start_ms=$t_start end_ms=$t_end clock=$CLOCK_SRC verdict=${verdict:-none} pgid=${col_pgid:--} wrapper_exit=$exit_code"
exit "$exit_code"
