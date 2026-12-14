#!/usr/bin/env bash
# wrap-collector.sh - run ONE collector and emit the wrapper-authored [RESULT] record.
#
# Usage:  wrap-collector.sh <slug> <timeout-secs> -- <collector-path> [collector-args...]
#
# Env in:   ARANUM_RUN_DIR   (required) all scratch state lives in a per-invocation 0700
#                            subdir of it; nothing is ever written under /tmp or $TMPDIR.
#           ARANUM_DIAG_FD   (optional) driver-owned fd (pipe/file NOT on the run-dir
#                            filesystem) that receives [WRAPPER-ERROR]/[WRAPPER-NOTE]/
#                            [WRAPPER-META] lines.
#           ARANUM_RESULT_FD (optional) driver-owned fd that receives the [RESULT] line
#                            instead of stdout (closes the C-04 forgery surface).
#           ARANUM_WRAP_{KILL,DRAIN,STRAGGLER}_GRACE_SECS  (optional) tuning, defaults 5/10/2.
#
# stdout : collector stdout bytes (verbatim, NUL-safe), then "[RESULT] ..." (unless RESULT_FD).
# stderr : collector stderr bytes (verbatim).
# exit   : 0   [RESULT] emitted and every forward/accounting step succeeded. NOTE: a collector
#              failure/timeout is 0 here - it lives in the [RESULT] record.
#          2   usage / environment error (bad args, ARANUM_RUN_DIR unset or not a directory)
#          70  wrapper failure (scratch alloc failed, a stream sink failed, drain timed out,
#              counts unavailable, [RESULT] could not be written, process tree survived)
#          128+N  wrapper itself received signal N (collector tree killed, no [RESULT])
#
# Requires bash >= 4.3, GNU/busybox tee+wc+tail+od+mkfifo+ln+readlink, setsid (else `set -m`).
set -uo pipefail

readonly EX_ENV=2 EX_WRAPPER=70
KILL_GRACE_S=${ARANUM_WRAP_KILL_GRACE_SECS:-5}
DRAIN_GRACE_S=${ARANUM_WRAP_DRAIN_GRACE_SECS:-10}
STRAGGLER_GRACE_S=${ARANUM_WRAP_STRAGGLER_GRACE_SECS:-2}

# ---------------------------------------------------------------- state (set before any alloc)
slug="" tmo="" d="" diag_file="" col_pid="" col_pgid="" col_live=0 wd_pid=""
pump_pids=() exit_code=0 cleanup_done=0 res_fd=1
cmd=()

# ---------------------------------------------------------------- usage / env validation
usage_die() { printf 'wrap-collector: %s\n' "$*" >&2; exit "$EX_ENV"; }

[[ $# -ge 4 ]] || usage_die "usage: wrap-collector.sh <slug> <timeout-secs> -- <collector> [args...]"
slug=$1 tmo=$2; shift 2
[[ ${1-} == -- ]] || usage_die "missing '--' separator before collector path"
shift
cmd=("$@")
[[ $slug =~ ^[a-z0-9][a-z0-9-]*$ ]] || usage_die "bad slug '$slug' (lowercase, digits, dash)"
[[ $tmo =~ ^[0-9]+(\.[0-9]+)?$ ]] || usage_die "bad timeout '$tmo'"
[[ $tmo != 0 && $tmo != 0.0 ]] || usage_die "timeout must be > 0"
[[ $KILL_GRACE_S =~ ^[0-9]+$ && $DRAIN_GRACE_S =~ ^[0-9]+$ && $STRAGGLER_GRACE_S =~ ^[0-9]+$ ]] \
    || usage_die "grace env vars must be integers"
[[ -n ${ARANUM_RUN_DIR:-} ]] || usage_die "ARANUM_RUN_DIR is unset; refusing to run (S2 no-write invariant)"
[[ -d $ARANUM_RUN_DIR && -w $ARANUM_RUN_DIR ]] || usage_die "ARANUM_RUN_DIR '$ARANUM_RUN_DIR' is not a writable directory"
diag_file=$ARANUM_RUN_DIR/wrapper-diag.log
if [[ -n ${ARANUM_RESULT_FD:-} ]]; then
    [[ $ARANUM_RESULT_FD =~ ^[0-9]+$ ]] || usage_die "ARANUM_RESULT_FD must be an integer"
    res_fd=$ARANUM_RESULT_FD
fi
[[ -z ${ARANUM_DIAG_FD:-} || $ARANUM_DIAG_FD =~ ^[0-9]+$ ]] || usage_die "ARANUM_DIAG_FD must be an integer"

# ---------------------------------------------------------------- clock (ms-precise, ISO-8601 UTC)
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
iso_utc() {   # iso_utc <epoch-ms> -> $ISO
    local s=$(( $1 / 1000 )) f=$(( $1 % 1000 ))
    if ! TZ=UTC printf -v ISO '%(%Y-%m-%dT%H:%M:%S)T.%03dZ' "$s" "$f" 2>/dev/null; then
        ISO="$(date -u -d "@$s" +%Y-%m-%dT%H:%M:%S 2>/dev/null).$(printf %03d "$f")Z"
    fi
}
if sleep 0.01 2>/dev/null; then TICK=0.05 TICKS_PER_S=20; else TICK=1 TICKS_PER_S=1; fi

# ---------------------------------------------------------------- diagnostics (multi-channel)
# Channels tried, in order: ARANUM_DIAG_FD (driver pipe/file) -> $ARANUM_RUN_DIR/wrapper-diag.log
# -> stderr. diag() returns 0 if at least one channel took the line. The wrapper EXIT CODE is the
# channel of last resort and is always set for wrapper-level errors.
sanitize() { local s=${1//[^A-Za-z0-9._:,\/-]/_}; printf '%s' "${s:0:200}"; }
diag() {      # diag <ERROR|NOTE> <code> [detail]
    local line ok=1
    line="[WRAPPER-$1] collector=$slug code=$2 detail=$(sanitize "${3-}")"
    if [[ -n ${ARANUM_DIAG_FD:-} ]]; then { printf '%s\n' "$line" >&"$ARANUM_DIAG_FD"; } 2>/dev/null && ok=0; fi
    { (umask 077; printf '%s\n' "$line" >>"$diag_file"); } 2>/dev/null && ok=0
    { printf '%s\n' "$line" >&2; } 2>/dev/null && ok=0
    return "$ok"
}
diag_err() { exit_code=$EX_WRAPPER; diag ERROR "$@"; }
diag_meta_fd() { [[ -n ${ARANUM_DIAG_FD:-} ]] && { printf '%s\n' "$1" >&"$ARANUM_DIAG_FD"; } 2>/dev/null; return 0; }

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

# ---------------------------------------------------------------- cleanup + traps (armed BEFORE any alloc)
cleanup() {
    (( cleanup_done )) && return 0
    cleanup_done=1
    local p
    if (( col_live )) && [[ -n $col_pgid ]] && group_alive "$col_pgid"; then terminate_group "$col_pgid" 1; fi
    [[ -n $wd_pid ]] && kill -KILL "$wd_pid" 2>/dev/null
    for p in "${pump_pids[@]:-}"; do [[ -n $p ]] && kill -KILL "$p" 2>/dev/null; done
    exec 10>&- 11>&- 12>&-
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

# ---------------------------------------------------------------- resolve collector (no alloc needed)
emit_result() {   # emit_result <status> <rc_field> <dur_ms> <bytes_out> <bytes_err> [bol-fix-needed]
    local line
    line=$(printf '[RESULT] collector=%s status=%s rc=%s dur_ms=%d bytes_out=%d bytes_err=%d record_version=1' \
        "$slug" "$1" "$2" "$3" "$4" "$5")
    # shellcheck disable=SC2261  # >&N is a dup of an existing fd, not a competing stderr redirect
    { [[ ${6:-0} == 1 && $res_fd == 1 ]] && printf '\n'; printf '%s\n' "$line"; } >&"$res_fd" 2>/dev/null
    local wrc=$?
    if (( wrc != 0 )); then
        diag_err result_write_failed "would_be=$1/rc=$2"
        return 1
    fi
    return 0
}

if ! command -v -- "${cmd[0]}" >/dev/null 2>&1; then
    diag NOTE collector_not_executable "${cmd[0]}"
    emit_result error - 0 0 0 0
    exit "$exit_code"
fi

# ---------------------------------------------------------------- allocate per-invocation scratch
d=$(mktemp -d -- "$ARANUM_RUN_DIR/.wrap-$slug.XXXXXX" 2>/dev/null) || { d=""; diag_err scratch_alloc_failed "mktemp -d in run dir"; exit "$EX_WRAPPER"; }
for f in out.fifo err.fifo out.cnt err.cnt out.lb out.n err.n out.lbv wd.fifo; do
    mkfifo -m 600 -- "$d/$f" 2>/dev/null || { diag_err scratch_alloc_failed "mkfifo $f"; exit "$EX_WRAPPER"; }
done
# Arbitration points are PRE-created here so nothing needs a fresh inode mid-run (j2 found that a
# post-hoc `ln -s verdict` fails on an inode-exhausted FS after the collector already ran).
mkdir -m 700 -- "$d/arb" "$d/esc" 2>/dev/null || { diag_err scratch_alloc_failed "mkdir arb/esc"; exit "$EX_WRAPPER"; }
# RDWR opens never block and let us read each tiny reply with a timeout (no EOF dependence).
exec 10<>"$d/out.n" 11<>"$d/err.n" 12<>"$d/out.lbv" || { diag_err scratch_alloc_failed "open count fifos"; exit "$EX_WRAPPER"; }

# ---------------------------------------------------------------- start stream pumps (readers first)
# Per stream:  collector -> $d/X.fifo -> tee --output-error=warn -> real fd (sink)
#                                         \-> $d/X.cnt -> wc -c -> $d/X.n   (byte count)
#                                         \-> $d/out.lb -> tail -c1 -> $d/out.lbv (last byte: BOL fix)
# tee --output-error=warn keeps draining+counting even when the sink write fails (ENOSPC/EPIPE),
# so a sink failure is reported as a WRAPPER error and never perturbs the collector's own rc.
# No stream byte ever passes through a shell variable, so NUL/arbitrary bytes are preserved.
TEE_OPTS=(--output-error=warn)
tee --output-error=warn </dev/null >/dev/null 2>&1 || TEE_OPTS=()   # old coreutils: degrade, still detect via rc

wc -c <"$d/out.cnt" >&10 2>/dev/null & wc_out_pid=$!
wc -c <"$d/err.cnt" >&11 2>/dev/null & wc_err_pid=$!
tail -c 1 <"$d/out.lb" >&12 2>/dev/null & lb_pid=$!
tee ${TEE_OPTS[@]+"${TEE_OPTS[@]}"} "$d/out.cnt" "$d/out.lb" <"$d/out.fifo" 2>/dev/null 10>&- 11>&- 12>&- & tee_out_pid=$!
tee ${TEE_OPTS[@]+"${TEE_OPTS[@]}"} "$d/err.cnt" <"$d/err.fifo" >&2 2>/dev/null 10>&- 11>&- 12>&- & tee_err_pid=$!
pump_pids=("$wc_out_pid" "$wc_err_pid" "$lb_pid" "$tee_out_pid" "$tee_err_pid")

# ---------------------------------------------------------------- launch collector in its own session/pgrp
init_oom; read_oom; oom0_cg=$OOM_CG oom0_vm=$OOM_VM
now_ms; t_start=$NOW_MS
if command -v setsid >/dev/null 2>&1; then
    setsid "${cmd[@]}" </dev/null >"$d/out.fifo" 2>"$d/err.fifo" 10>&- 11>&- 12>&- &
    col_pid=$!
else
    set -m
    "${cmd[@]}" </dev/null >"$d/out.fifo" 2>"$d/err.fifo" 10>&- 11>&- 12>&- &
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
    # never orphan a timer process (case o found the external-sleep version leaked for up to $tmo s).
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
( watchdog ) </dev/null >/dev/null 2>&1 &
wd_pid=$!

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
wait_gone "$lb_pid" 3
bytes_out="" bytes_err="" lb=""
read -r -t 1 -u 10 bytes_out; read -r -t 1 -u 11 bytes_err
read -r -N 1 -t 0.2 -u 12 lb     # raw last byte; a NUL last byte reads back as "" (bash drops NUL)
[[ $bytes_out =~ ^[0-9]+$ ]] || { diag_err count_unavailable "bytes_out"; bytes_out=0; }
[[ $bytes_err =~ ^[0-9]+$ ]] || { diag_err count_unavailable "bytes_err"; bytes_err=0; }
bol_fix=0
# stdout non-empty and last byte != LF (incl. NUL) => [RESULT] would glue onto a partial line
if (( bytes_out > 0 )) && [[ $lb != $'\n' ]]; then bol_fix=1; fi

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
# OOM evidence is a NOTE only: status stays `error rc=137` (never `timeout`).
if [[ $status == error && $rc == 137 ]]; then
    if   (( oom0_cg >= 0 && oom1_cg > oom0_cg )); then diag NOTE oom_suspected "evidence:cgroup-memory.events,delta:$(( oom1_cg - oom0_cg ))"
    elif (( oom0_vm >= 0 && oom1_vm > oom0_vm )); then diag NOTE oom_suspected "evidence:proc-vmstat-global,delta:$(( oom1_vm - oom0_vm )),ambiguous"
    fi
fi
[[ $verdict == watchdog && ! -e $d/esc ]] && diag NOTE sigkill_escalation "tree ignored SIGTERM for ${KILL_GRACE_S}s"

emit_result "$status" "$rc_field" "$dur_ms" "$bytes_out" "$bytes_err" "$bol_fix"

iso_utc "$t_start"; s_iso=$ISO; iso_utc "$t_end"; e_iso=$ISO
diag_meta_fd "[WRAPPER-META] collector=$slug start_utc=$s_iso end_utc=$e_iso start_ms=$t_start end_ms=$t_end clock=$CLOCK_SRC verdict=${verdict:-none} pgid=${col_pgid:--} wrapper_exit=$exit_code"
exit "$exit_code"
