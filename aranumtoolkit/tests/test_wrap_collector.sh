#!/usr/bin/env bash
# test_wrap_collector.sh - exercises standalones/wrap-collector.sh against synthetic collectors.
#
# 34 cases, TAP on stdout (`ok N - tNN_id`, `not ok N - tNN_id`, `ok N - tNN_id # SKIP reason`), detail on
# stderr. Ported from the ADR-008 R1 prototype suite (28 cases a..z; the `s` case, ARANUM_RESULT_FD, is
# withdrawn because ADDENDUM-03 s3.1 puts BEGIN/RESULT in the single evidence stream) plus seven cases
# (t29..t35) for the BEGIN record, rc=-, env scrub, --host and HOME validation.
#
# Contract under test: ADDENDUM-02 s3.1 (ABNF), s3.3 (env scrub), ADDENDUM-03 s3.1/s3.3/s3.5 (single
# linenum.txt stream, host slug, host grammar). Python pytest/unittest wrapper: test_wrap_collector.py.
#
# Usage:  test_wrap_collector.sh [case-id ...]     e.g.  test_wrap_collector.sh t01 t29
# Env:    WRAP   path to the wrapper (default: <repo>/standalones/wrap-collector.sh)
#         ROOT   scratch root (default: a fresh mktemp -d, removed on exit)
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WRAP=${WRAP:-$REPO_ROOT/standalones/wrap-collector.sh}
ONLY=${*:-}
if [[ -z ${ROOT:-} ]]; then
    ROOT=$(mktemp -d "${TMPDIR:-/tmp}/aranum-wrap-collector.XXXXXX") || exit 2
    trap 'rm -rf "$ROOT"' EXIT
else
    rm -rf "$ROOT"; mkdir -p "$ROOT"
fi
mkdir -p "$ROOT/col"
[[ -x $WRAP ]] || { echo "Bail out! wrapper not executable: $WRAP"; exit 2; }

HOST=test-host.example          # --host used by every case that does not choose its own
HOST_SLUG=test-host.example     # make_host_slug(HOST)
UUID_RE='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
BEGIN_RE="^\[COLLECTOR-BEGIN\] collector=[A-Za-z][A-Za-z0-9_-]* inv=$UUID_RE host=[^ ]+ ts=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\$"
RESULT_RE="^\[RESULT\] collector=[A-Za-z][A-Za-z0-9_-]* status=(completed|skipped_not_applicable|error|timeout) rc=([0-9]+|-) dur_ms=[0-9]+ bytes_out=[0-9]+ bytes_err=[0-9]+ inv=$UUID_RE record_version=1( watchdog_fired=true)?( oom_suspected=true)?\$"

# ------------------------------------------------------------------ synthetic collectors
# The wrapper scrubs the environment (env -i + allowlist), so a collector learns its scratch locations from
# ARGUMENTS, never from the environment.
mk() { cat >"$ROOT/col/$1"; chmod +x "$ROOT/col/$1"; }
mk c-exit.sh      <<'EOF'
#!/usr/bin/env bash
echo "out-line"; echo "err-line" >&2; exit "${1:-0}"
EOF
mk c-kill9.sh     <<'EOF'
#!/usr/bin/env bash
echo "about to be killed"; kill -KILL $$
EOF
mk c-segv.sh      <<'EOF'
#!/usr/bin/env bash
echo "about to segv"; kill -SEGV $$
EOF
mk c-tree.sh      <<'EOF'
#!/usr/bin/env bash
# $1 = pid dir, $2 = child sleep seconds. parent + child; pids recorded for liveness assertions.
echo $$ >"$1/parent"; sleep "${2:-30}" & echo $! >"$1/child"; echo "tree up"; wait
EOF
mk c-tree-ignterm.sh <<'EOF'
#!/usr/bin/env bash
# $1 = pid dir. parent AND child ignore SIGTERM and inherit stdout/stderr: only SIGKILL (after grace) ends them.
trap '' TERM
echo $$ >"$1/parent"; (trap '' TERM; exec sleep 60) & echo $! >"$1/child"
echo "ignoring TERM"; echo "ignoring TERM (err)" >&2
while :; do sleep 1; done
EOF
mk c-binary.sh    <<'EOF'
#!/usr/bin/env bash
# $1 = reference stdout file, $2 = reference stderr file. Sequential (stdout, settle, stderr) so the
# single evidence stream holds out-bytes then err-bytes with no interleave.
cat "$1"; sleep 0.5; cat "$2" >&2
EOF
mk c-nonl.sh      <<'EOF'
#!/usr/bin/env bash
printf 'partial line with no newline'
EOF
mk c-straggler.sh <<'EOF'
#!/usr/bin/env bash
# $1 = pid dir. exits 0 immediately but leaves a background child in the group holding stdout/stderr.
sleep 30 & echo $! >"$1/child"
echo "collector done"; exit 0
EOF
mk c-escapee.sh   <<'EOF'
#!/usr/bin/env bash
# $1 = pid dir. daemonises a child into a NEW session (escapes the pgrp) that keeps stdout/stderr open.
setsid sleep 30 & echo $! >"$1/child"
echo "collector done (escapee left behind)"; exit 0
EOF
mk c-oom.sh       <<'EOF'
#!/usr/bin/env bash
echo "allocating" ; exec perl -e '$x = "a" x 600_000_000; print "survived\n"'
EOF
mk c-marker.sh    <<'EOF'
#!/usr/bin/env bash
: >"$1/ran"; echo hi
EOF
mk c-late-exit.sh <<'EOF'
#!/usr/bin/env bash
# ignores TERM, then exits 0 on its own ~1s after the deadline -> still `timeout` (deadline fired).
trap '' TERM; sleep 3; exit 0
EOF
mk c-env.sh       <<'EOF'
#!/usr/bin/env bash
# prints its whole environment, one NAME=value per line
env
EOF
mk c-big.sh       <<'EOF'
#!/usr/bin/env bash
head -c 200000 /dev/zero | tr '\0' 'x'; echo; echo "err-line" >&2
EOF
mk c-nul-last.sh <<'EOF'
#!/usr/bin/env bash
printf 'abc\0'
EOF
mk c-volume.sh <<'EOF'
#!/usr/bin/env bash
head -c 200000000 /dev/zero & head -c 50000000 /dev/urandom >&2; wait
EOF
mk c-edge.sh <<'EOF'
#!/usr/bin/env bash
sleep "${1:-1}"; exit 0
EOF
mk c-5mb.sh <<'EOF'
#!/usr/bin/env bash
head -c 5242880 /dev/zero | tr '\0' 'x'
EOF

# ------------------------------------------------------------------ mini framework (TAP out, detail to stderr)
PASS=0 FAIL=0 SKIP=0 N=0
CASE="" CASE_FAIL=0 CASE_SKIP=0 CASE_NOTES=()
want() { [[ -z $ONLY || " $ONLY " == *" ${1%%_*} "* ]]; }
say()  { printf '%s\n' "$*" >&2; }
begin() { CASE=$1; CASE_FAIL=0; CASE_SKIP=0; CASE_NOTES=(); say ""; say "=== case $1: $2"; }
eq()   { [[ "$2" == "$3" ]] || { CASE_FAIL=1; CASE_NOTES+=("expected $1=[$3] got [$2]"); }; }
ok()   { "${@:2}" || { CASE_FAIL=1; CASE_NOTES+=("check failed: $1"); }; }
skip() { CASE_SKIP=1; CASE_NOTES+=("$*"); }
end() {
    local n
    N=$((N+1))
    if (( CASE_SKIP )); then SKIP=$((SKIP+1)); printf 'ok %d - %s # SKIP %s\n' "$N" "$CASE" "${CASE_NOTES[*]}"
    elif (( CASE_FAIL )); then FAIL=$((FAIL+1)); printf 'not ok %d - %s\n' "$N" "$CASE"
    else PASS=$((PASS+1)); printf 'ok %d - %s\n' "$N" "$CASE"; fi
    for n in "${CASE_NOTES[@]:-}"; do [[ -n $n ]] && say "     - $n"; done
}
ms() { local t=${EPOCHREALTIME/[.,]/}; echo $(( 10#$t / 1000 )); }
uuid() { cat /proc/sys/kernel/random/uuid; }

# prep <case> : fresh case dir + per-case variables (RUN OUT ERR DIAGF PIDS INV STREAM)
prep() {
    CDIR=$ROOT/$1; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"
    RUN=$CDIR/run OUT=$CDIR/stdout ERR=$CDIR/stderr DIAGF=$CDIR/diag PIDS=$CDIR/pids; : >"$DIAGF"
    INV=$(uuid); STREAM=$RUN/$HOST_SLUG/linenum.txt
}
# run_w <case> <wrapper positional args: slug timeout -- collector ...> : sets W_RC W_MS RES
# ARANUM_DIAG_FD is deliberately fd 3 (the wrapper's own evidence-stream fd) in every case, so every case
# also proves a colliding diagnostic fd is relocated rather than clobbered.
run_w() {
    local name=$1 a; shift
    prep "$name"
    # @PIDS@ in the collector arguments names this case's pid directory (known only after prep).
    local -a args=(); for a in "$@"; do args+=("${a//@PIDS@/$PIDS}"); done
    set -- "${args[@]}"
    local t0; t0=$(ms)
    (   export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
        exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        "$WRAP" --host "$HOST" "$@" >"$OUT" 2>"$ERR" )
    W_RC=$?; W_MS=$(( $(ms) - t0 ))
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" 2>/dev/null | tail -n1)
}
rf() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<"$RES"; }
show() { say "  wrapper_exit=$W_RC wall=${W_MS}ms"; say "  ${RES:-<no [RESULT] line>}"; }
hdr_len() { head -n2 "$STREAM" | wc -c; }
payload_to() {        # payload_to <file>: exactly the collector's bytes (stdout+stderr), header/injected-LF/RESULT removed
    local bo be; bo=$(rf bytes_out); be=$(rf bytes_err)
    tail -c +$(( $(hdr_len) + 1 )) "$STREAM" | head -c $(( bo + be )) >"$1"
}
res_is_last_line() { [[ $(tail -n1 "$STREAM" | tr -d '\0') == "$RES" ]]; }
stream_accounting() { # stream = header + (bytes_out+bytes_err) + optional injected LF + RESULT line
    local size hl bo be extra
    size=$(stat -c %s "$STREAM"); hl=$(hdr_len); bo=$(rf bytes_out); be=$(rf bytes_err)
    extra=$(( size - hl - bo - be - ${#RES} - 1 ))
    (( extra == 0 )) && return 0
    (( extra == 1 )) && [[ $(head -c $(( size - ${#RES} - 1 )) "$STREAM" | tail -c 1 | od -An -tx1 | tr -d ' \n') == 0a ]]
}
leaked() {        # live wrapper-owned processes (other than us) whose environment still names this case's RUN_DIR
    local f pid
    for f in /proc/[0-9]*/environ; do
        pid=${f#/proc/}; pid=${pid%/environ}; [[ $pid == "$$" || $pid == "$BASHPID" ]] && continue
        { tr '\0' '\n' <"$f" | grep -qx "ARANUM_RUN_DIR=$RUN" && echo "$pid"; } 2>/dev/null
    done
}
clean_after() {   # C-06/C-07 invariants: no scratch left, no stray default-tmp writes, only allowed files in RUN
    local extra lk
    sleep 0.1; lk=$(leaked | tr '\n' ' ')
    ok "no wrapper process leaked from this case (pids: ${lk:-none})" test -z "$lk"
    ok "no .wrap-* scratch left in RUN_DIR" test -z "$(find "$RUN" -mindepth 1 -maxdepth 1 -name '.wrap-*' 2>/dev/null)"
    ok "nothing written to \$TMPDIR (default mktemp not used)" test -z "$(ls -A "$CDIR/faketmp")"
    extra=$(find "$RUN" -mindepth 1 -maxdepth 2 ! -name wrapper-diag.log ! -name linenum.txt ! -path "$RUN/$HOST_SLUG" 2>/dev/null)
    ok "RUN_DIR holds only wrapper-diag.log and <host-slug>/linenum.txt" test -z "$extra"
}
dead() { local p; p=$(cat "$PIDS/$1" 2>/dev/null) || return 1; [[ -n $p ]] && ! kill -0 "$p" 2>/dev/null; }
diag_has() { grep -aq -- "$1" "$DIAGF"; }
standard() {      # standard <exp-status> <exp-rc> -- uses last run
    show
    eq "wrapper_exit" "$W_RC" 0
    eq "status" "$(rf status)" "$1"; eq "rc" "$(rf rc)" "$2"
    ok "[RESULT] matches the strict ABNF" grep -aqE "$RESULT_RE" <<<"$RES"
    ok "[RESULT] is the last line of the evidence stream" res_is_last_line
    ok "stream = BEGIN + boundary + collector bytes + [LF] + RESULT, byte for byte" stream_accounting
    ok "wrapper stdout is empty (single stream)" test ! -s "$OUT"
}

# ================================================================== t01-t06: classification
if want t01; then begin t01_completed_rc0 "rc=0 -> completed rc=0; stdout+stderr land in the one stream"
    run_w t01 a 10 -- "$ROOT/col/c-exit.sh" 0; standard completed 0
    eq bytes_out "$(rf bytes_out)" 9; eq bytes_err "$(rf bytes_err)" 9
    ok "collector stdout in linenum.txt" grep -aq '^out-line$' "$STREAM"
    ok "collector stderr in linenum.txt" grep -aq '^err-line$' "$STREAM"
    ok "RESULT carries no watchdog_fired when status!=timeout" bash -c '[[ $1 != *watchdog_fired* ]]' _ "$RES"
    clean_after; end; fi
if want t02; then begin t02_error_rc1 "rc=1 -> error rc=1  (C-01: real rc preserved, no '!' negation)"
    run_w t02 b 10 -- "$ROOT/col/c-exit.sh" 1; standard error 1; clean_after; end; fi
if want t03; then begin t03_skipped_rc77 "rc=77 -> skipped_not_applicable rc=77"
    run_w t03 c 10 -- "$ROOT/col/c-exit.sh" 77; standard skipped_not_applicable 77; clean_after; end; fi
if want t04; then begin t04_error_rc124_own_choice "rc=124 by collector's own choice, deadline NOT fired -> error rc=124 (C-02)"
    run_w t04 d 10 -- "$ROOT/col/c-exit.sh" 124; standard error 124
    ok "finished fast (did not consume budget)" test "$W_MS" -lt 3000; clean_after; end; fi
if want t05; then begin t05_error_external_sigkill "external SIGKILL (not OOM, not watchdog) -> error rc=137 (C-02)"
    run_w t05 e 10 -- "$ROOT/col/c-kill9.sh"; standard error 137
    ok "no oom_suspected note (counters unchanged)" bash -c '! grep -aq oom_suspected "$1"' _ "$DIAGF"
    ok "no oom_suspected field" bash -c '[[ $1 != *oom_suspected* ]]' _ "$RES"
    clean_after; end; fi
if want t06; then begin t06_error_external_sigsegv "external SIGSEGV -> error rc=139"
    run_w t06 f 10 -- "$ROOT/col/c-segv.sh"; standard error 139; clean_after; end; fi

# ================================================================== t07,t08: watchdog + tree
if want t07; then begin t07_timeout_watchdog "watchdog fires at 2s on a 10s sleeper -> timeout rc=- watchdog_fired=true"
    run_w t07 g 2 -- "$ROOT/col/c-tree.sh" @PIDS@ 10; standard timeout -
    eq watchdog_fired "$(rf watchdog_fired)" true
    ok "dur_ms ~2s" bash -c '[[ $1 -ge 1900 && $1 -le 3500 ]]' _ "$(rf dur_ms)"
    ok "wall < 3.5s (TERM sufficed)" test "$W_MS" -lt 3500
    ok "collector parent dead" dead parent; ok "collector child dead" dead child
    clean_after; end; fi
if want t08; then begin t08_process_tree_killed "child sleeps 30s, watchdog at 2s -> BOTH dead when wrapper exits (P-03)"
    run_w t08 h 2 -- "$ROOT/col/c-tree.sh" @PIDS@ 30; standard timeout -
    ok "parent dead" dead parent; ok "child dead" dead child; clean_after; end; fi

# ================================================================== t09: binary / NUL
if want t09; then begin t09_binary_nul_exact_bytes "binary stdout+stderr incl. NUL, no trailing LF -> bytes preserved in the stream, counts exact (C-06 stream path)"
    mkdir -p "$ROOT/i-ref"
    { printf 'A\0B\0\0\xff\xfe\n'; head -c 1048576 /dev/urandom; printf '\0LAST-BYTE-NOT-LF\xff'; } >"$ROOT/i-ref/out.bin"
    { head -c 65536 /dev/urandom; printf '\0\0err-tail\0'; } >"$ROOT/i-ref/err.bin"
    run_w t09 i 20 -- "$ROOT/col/c-binary.sh" "$ROOT/i-ref/out.bin" "$ROOT/i-ref/err.bin"; standard completed 0
    osz=$(stat -c %s "$ROOT/i-ref/out.bin"); esz=$(stat -c %s "$ROOT/i-ref/err.bin")
    eq bytes_out "$(rf bytes_out)" "$osz"; eq bytes_err "$(rf bytes_err)" "$esz"
    payload_to "$CDIR/payload"; cat "$ROOT/i-ref/out.bin" "$ROOT/i-ref/err.bin" >"$CDIR/expect"
    ok "collector bytes in the stream are byte-identical (cmp)" cmp -s "$CDIR/payload" "$CDIR/expect"
    ok "[RESULT] begins at line start (last stream byte was NUL -> LF injected)" bash -c 'head -c $(( $(stat -c %s "$1") - $2 - 1 )) "$1" | tail -c 1 | od -An -tx1 | grep -q " 0a"' _ "$STREAM" "${#RES}"
    say "  sizes: out=$osz err=$esz  sha(out+err)=$(sha256sum <"$CDIR/expect" | cut -c1-12) stream=$(sha256sum <"$CDIR/payload" | cut -c1-12)"
    clean_after; end; fi

# ================================================================== t10-t12: wrapper-level failures
if want t10; then begin t10_stream_enospc_midrun "evidence stream hits EFBIG mid-run (RLIMIT_FSIZE) -> diag on driver channel + WRAPPER exit 70, collector rc untouched"
    prep t10
    (   export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
        exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        trap '' XFSZ; ulimit -f 8
        "$WRAP" --host "$HOST" j1 10 -- "$ROOT/col/c-big.sh" >"$OUT" 2>"$ERR" ); W_RC=$?; W_MS=0
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" 2>/dev/null | tail -n1); show
    eq wrapper_exit "$W_RC" 70
    ok "BEGIN made it into the stream before the failure" grep -aq '^\[COLLECTOR-BEGIN\] ' "$STREAM"
    ok "ERROR diag stdout_sink_write_failed on driver fd" diag_has 'code=stdout_sink_write_failed'
    ok "diag also in RUN_DIR/wrapper-diag.log" grep -aq stdout_sink_write_failed "$RUN/wrapper-diag.log"
    ok "RESULT could not be written and the wrapper said so" diag_has 'code=result_write_failed'
    say "  diag: $(grep -a stdout_sink "$DIAGF" | head -1)"
    clean_after; end; fi
if want t11; then begin t11_inode_exhaustion_every_point "run FS inode-exhausted at every possible point (real tmpfs ENOSPC) -> exit 70 or 0, collector NOT run on failure, no leaked scratch"
    mkdir -p "$ROOT/j2"
    if ! unshare -rm true 2>/dev/null; then skip "unshare -rm unavailable"; else
      cat >"$ROOT/j2/inner.sh" <<'EOF'
#!/usr/bin/env bash
# runs inside a private mount namespace; mounts a tmpfs with N inodes, runs the wrapper, reports.
N=$1; MNT=$2; WRAP=$3; COL=$4; D=$5
mkdir -p "$MNT"; mount -t tmpfs -o size=64k,nr_inodes=$N tmpfs "$MNT" || exit 99
rm -f "$D/ran"; : >"$D/diag.$N"
( export ARANUM_RUN_DIR=$MNT ARANUM_INVOCATION_ID=6f9619ff-8b86-d011-b42d-00c04fc964ff; exec 3>>"$D/diag.$N"; export ARANUM_DIAG_FD=3
  "$WRAP" --host h.example j2 5 -- "$COL" "$D" >"$D/out.$N" 2>"$D/err.$N" ); rc=$?
left=$(find "$MNT" -mindepth 1 -maxdepth 1 -name '.wrap-*' | wc -l)
ran=0; [[ -e $D/ran ]] && ran=1
echo "$N rc=$rc leftover_scratch=$left collector_ran=$ran diag=$(grep -ao 'code=[a-z_]* detail=[^ ]*' "$D/diag.$N" | head -1)"
EOF
      chmod +x "$ROOT/j2/inner.sh"; partial=0; allok=1
      for n in 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 20 24; do
          line=$(unshare -rm "$ROOT/j2/inner.sh" "$n" "$ROOT/j2/mnt" "$WRAP" "$ROOT/col/c-marker.sh" "$ROOT/j2" 2>&1)
          say "  inodes=$line"
          rc=$(sed -n 's/.* rc=\([0-9]*\).*/\1/p' <<<"$line")
          left=$(sed -n 's/.*leftover_scratch=\([0-9]*\).*/\1/p' <<<"$line")
          ran=$(sed -n 's/.*collector_ran=\([0-9]*\).*/\1/p' <<<"$line")
          [[ $left == 0 ]] || { allok=0; CASE_NOTES+=("N=$n leaked scratch"); }
          if [[ $rc == 70 ]]; then
              grep -aq '^\[WRAPPER-ERROR\]' "$ROOT/j2/diag.$n" || { allok=0; CASE_NOTES+=("N=$n rc=70 without driver-channel ERROR diag"); }
              if [[ $ran == 0 ]]; then
                  grep -aqE 'code=(scratch_alloc_failed|stream_open_failed|stream_write_failed)' "$ROOT/j2/diag.$n" || { allok=0; CASE_NOTES+=("N=$n pre-run failure not tagged"); }
                  grep -aq 'detail=mkfifo' "$ROOT/j2/diag.$n" && partial=$((partial+1))
              else allok=0; CASE_NOTES+=("N=$n: collector RAN and then wrapper failed (mid-run alloc) - design flaw"); fi
          elif [[ $rc != 0 ]]; then allok=0; CASE_NOTES+=("N=$n unexpected rc=$rc"); fi
      done
      eq "all N: exit 0 or (exit 70 + diag + no leak + collector not run)" "$allok" 1
      ok "at least one PARTIAL allocation (mkdir ok, later mkfifo failed) was cleaned up by the trap" test "$partial" -ge 1
    fi; end; fi
if want t12; then begin t12_stream_unwritable_collector_not_run "stream data blocks exhausted before BEGIN (RLIMIT_FSIZE=0) -> exit 70, collector never launched, no leak"
    prep t12
    (   export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
        # The driver diagnostic channel is a pipe whose reader was started BEFORE the file-size limit, so
        # the limit (which would also stop a plain-file diag fd) cannot swallow the diagnostic under test.
        exec 3> >(cat >>"$DIAGF"); export ARANUM_DIAG_FD=3
        trap '' XFSZ; ulimit -f 0
        "$WRAP" --host "$HOST" j3 5 -- "$ROOT/col/c-marker.sh" "$PIDS" >"$OUT" 2>"$ERR" ); W_RC=$?; W_MS=0; RES=""
    sleep 0.5
    say "  wrapper_exit=$W_RC"
    eq wrapper_exit "$W_RC" 70
    ok "ERROR diag stream_write_failed" diag_has 'code=stream_write_failed'
    ok "collector was never launched" test ! -e "$PIDS/ran"
    ok "no RESULT in the stream" bash -c '! grep -aq "^\[RESULT\]" "$1"' _ "$STREAM"
    clean_after; end; fi

# ================================================================== t13-t23: extra probes
if want t13; then begin t13_oom_cgroup_suspected "REAL cgroup OOM (systemd-run --user scope MemoryMax=64M, SwapMax=0) -> error rc=137 + oom_suspected=true, NOT timeout"
    if ! systemd-run --user --scope --quiet true 2>/dev/null || ! command -v perl >/dev/null; then skip "no systemd --user scope / perl"; else
      prep t13
      ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        systemd-run --user --scope --quiet -p MemoryMax=64M -p MemorySwapMax=0 -- "$WRAP" --host "$HOST" k 30 -- "$ROOT/col/c-oom.sh" >"$OUT" 2>"$ERR" ); W_RC=$?; W_MS=0
      RES=$(grep -a '^\[RESULT\] ' "$STREAM" 2>/dev/null | tail -n1); show; grep -a 'oom\|WRAPPER' "$DIAGF" | sed 's/^/  diag: /' >&2
      if [[ $(rf rc) == 0 ]]; then skip "INCONCLUSIVE: allocation succeeded, MemoryMax not enforced for user scope"
      else eq status "$(rf status)" error; eq rc "$(rf rc)" 137
           eq oom_suspected "$(rf oom_suspected)" true
           ok "oom_suspected note via cgroup" diag_has 'oom_suspected detail=evidence:cgroup'; fi
    fi; end; fi
if want t14; then begin t14_sigkill_escalation_ignoring_tree "tree that IGNORES SIGTERM (parent+child, inherited stdout) -> SIGKILL escalation at +5s, both dead, no hang (P-03)"
    run_w t14 l 2 -- "$ROOT/col/c-tree-ignterm.sh" @PIDS@; standard timeout -
    ok "parent dead" dead parent; ok "child dead" dead child
    ok "wall ~7s (2s deadline + 5s grace)" bash -c '[[ $1 -ge 6800 && $1 -le 9500 ]]' _ "$W_MS"
    ok "sigkill_escalation note" diag_has 'code=sigkill_escalation'; clean_after; end; fi
if want t15; then begin t15_collector_missing_error_rc_dash "collector path does not exist -> error rc=- (never ran), wrapper exit 0, BEGIN then RESULT, no scratch"
    run_w t15 m 5 -- "$ROOT/col/does-not-exist.sh"; standard error -; ok "diag note" diag_has collector_not_executable; clean_after; end; fi
if want t16; then begin t16_run_dir_unset_exit2 "ARANUM_RUN_DIR unset -> exit 2 + stderr diagnostic, nothing run"
    CDIR=$ROOT/t16; rm -rf "$CDIR"; mkdir -p "$CDIR"
    ( unset ARANUM_RUN_DIR; export ARANUM_INVOCATION_ID; ARANUM_INVOCATION_ID=$(uuid); "$WRAP" --host "$HOST" n 5 -- "$ROOT/col/c-marker.sh" "$CDIR" >"$CDIR/out" 2>"$CDIR/err" ); rc=$?
    say "  wrapper_exit=$rc  stderr: $(cat "$CDIR/err")"; eq exit "$rc" 2
    ok "stderr names ARANUM_RUN_DIR" grep -q ARANUM_RUN_DIR "$CDIR/err"; ok "collector not run" test ! -e "$CDIR/ran"; ok "stdout empty" test ! -s "$CDIR/out"; end; fi
if want t17; then begin t17_wrapper_sigterm_cleans_up "wrapper receives SIGTERM mid-run -> collector tree killed, scratch removed, exit 143, BEGIN but no [RESULT] (C-07 trap)"
    prep t17
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      exec "$WRAP" --host "$HOST" o 60 -- "$ROOT/col/c-tree.sh" "$PIDS" 30 >"$OUT" 2>"$CDIR/stderr" ) & wp=$!
    sleep 1.5; ls -A "$RUN" | sed 's/^/  mid-run RUN_DIR entry: /' >&2; kill -TERM "$wp"; wait "$wp"; W_RC=$?; sleep 0.3
    say "  wrapper_exit=$W_RC"; RES=""; eq exit "$W_RC" 143
    ok "parent dead" dead parent; ok "child dead" dead child
    ok "BEGIN is in the stream" grep -aq '^\[COLLECTOR-BEGIN\] ' "$STREAM"
    ok "no [RESULT] emitted" bash -c '! grep -aq "^\[RESULT\]" "$1"' _ "$STREAM"; ok "diag wrapper_signalled" diag_has wrapper_signalled; clean_after; end; fi
if want t18; then begin t18_no_trailing_newline_bol_fix "stdout ends WITHOUT newline -> [RESULT] still starts at BOL; bytes_out excludes injected LF"
    run_w t18 p 5 -- "$ROOT/col/c-nonl.sh"; standard completed 0; eq bytes_out "$(rf bytes_out)" 28
    payload_to "$CDIR/payload"; ok "collector bytes preserved verbatim" test "$(cat "$CDIR/payload")" = "partial line with no newline"
    ok "RESULT at BOL" grep -aq '^\[RESULT\] ' "$STREAM"; ok "no glued line" bash -c '! grep -aq "[^[:space:]]\[RESULT\]" "$1"' _ "$STREAM"
    clean_after; end; fi
if want t19; then begin t19_straggler_killed_no_hang "straggler: collector exits 0 but leaves a background child holding the pipes -> killed, no hang"
    run_w t19 q 10 -- "$ROOT/col/c-straggler.sh" @PIDS@; standard completed 0
    ok "child (straggler) dead" dead child; ok "wall < 6s (no 30s hang on pipe EOF)" test "$W_MS" -lt 6000
    ok "stragglers_killed note" diag_has stragglers_killed; clean_after; end; fi
if want t20; then begin t20_escapee_pipe_holder_swept "ESCAPEE: setsid'd descendant outside the pgrp holds stdout open -> holder sweep kills it, bounded wait, no hang"
    run_w t20 r 10 -- "$ROOT/col/c-escapee.sh" @PIDS@; show
    eq status "$(rf status)" completed
    ok "wall < 4s (early holder sweep, not the 10s drain bound)" test "$W_MS" -lt 4000
    ok "escapee dead (fifo-holder sweep)" dead child
    say "  diag: $(grep -a 'WRAPPER' "$DIAGF" | tr '\n' '|')"; p=$(cat "$PIDS/child" 2>/dev/null); [[ -n $p ]] && kill -KILL "$p" 2>/dev/null
    clean_after; end; fi
# t21 is withdrawn: it was ARANUM_RESULT_FD ([RESULT] to a driver fd). ADDENDUM-03 s3.1 moves BEGIN/RESULT
# into the single linenum.txt stream, so there is no RESULT channel to test. The single-stream property is
# asserted by standard() (wrapper stdout empty, RESULT last in the stream) in every case.
if want t22; then begin t22_deadline_authoritative_late_exit "deadline fired but collector exits 0 by itself after TERM-ignore + 3s -> still timeout (deadline is authoritative)"
    run_w t22 t 1 -- "$ROOT/col/c-late-exit.sh"; standard timeout -; eq watchdog_fired "$(rf watchdog_fired)" true; clean_after; end; fi
if want t23; then begin t23_no_setsid_fallback "no setsid binary on PATH -> falls back to set -m process group; timeout+tree-kill still work"
    mkdir -p "$ROOT/nosetsid"; for f in /usr/bin/*; do [[ ${f##*/} == setsid ]] || ln -sf "$f" "$ROOT/nosetsid/"; done
    PATH_SAVE=$PATH
    # shellcheck disable=SC2123  # PATH is deliberately replaced: the point is a PATH that lacks setsid
    PATH=$ROOT/nosetsid
    ok "setsid really absent" bash -c '! command -v setsid'
    run_w t23 u 2 -- "$ROOT/col/c-tree.sh" @PIDS@ 30; PATH=$PATH_SAVE
    standard timeout -; ok "parent dead" dead parent; ok "child dead" dead child; clean_after; end; fi

# ================================================================== t24-t28: robustness probes
if want t24; then begin t24_nul_last_byte_bol_fix "stdout's LAST byte is NUL -> [RESULT] still at BOL (read drops NUL; the wrapper reads the stream tail with od)"
    run_w t24 v 5 -- "$ROOT/col/c-nul-last.sh"; standard completed 0; eq bytes_out "$(rf bytes_out)" 4
    ok "byte before [RESULT] is LF" bash -c 'head -c $(( $(stat -c %s "$1") - $2 - 1 )) "$1" | tail -c 1 | od -An -tx1 | grep -q " 0a"' _ "$STREAM" "${#RES}"
    clean_after; end; fi
if want t25; then begin t25_volume_exact_counts "volume: 200 MB stdout + 50 MB stderr concurrently -> exact counts, no deadlock"
    run_w t25 w 120 -- "$ROOT/col/c-volume.sh"; standard completed 0
    eq bytes_out "$(rf bytes_out)" 200000000; eq bytes_err "$(rf bytes_err)" 50000000
    ok "stream holds >= 250000000 collector bytes" bash -c '[[ $(stat -c %s "$1") -ge 250000000 ]]' _ "$STREAM"; clean_after; end; fi
if want t26; then begin t26_race_deadline_sweep "RACE: collector duration swept 0.990..1.030s across a 1s deadline, 6 parallel -> every run self-consistent, no leaks, wrapper exit 0"
    bad=0; n_to=0; n_ok=0; mkdir -p "$ROOT/x"; i=0
    for _ in 1 2 3; do for dur in 0.990 0.994 0.998 1.000 1.002 1.004 1.006 1.008 1.010 1.014 1.020 1.030; do
        i=$((i+1))
        ( rd=$ROOT/x/r$i; mkdir -p "$rd/run" "$rd/faketmp"
          ARANUM_RUN_DIR=$rd/run ARANUM_INVOCATION_ID=$(uuid) TMPDIR=$rd/faketmp "$WRAP" --host "$HOST" x 1 -- "$ROOT/col/c-edge.sh" "$dur" >"$rd/out" 2>"$rd/err"; echo $? >"$rd/rc" ) &
        (( i % 6 == 0 )) && wait
    done; done; wait
    for k in $(seq 1 "$i"); do rd=$ROOT/x/r$k
        r=$(grep -a '^\[RESULT\]' "$rd/run/$HOST_SLUG/linenum.txt" | tail -1); st=$(sed -n 's/.* status=\([^ ]*\).*/\1/p' <<<"$r"); rcf=$(sed -n 's/.* rc=\([^ ]*\).*/\1/p' <<<"$r")
        okrun=1
        [[ $(cat "$rd/rc") == 0 ]] || okrun=0
        case $st in completed) [[ $rcf == 0 ]] || okrun=0; n_ok=$((n_ok+1));; timeout) [[ $rcf == - && $r == *" watchdog_fired=true" ]] || okrun=0; n_to=$((n_to+1));; *) okrun=0;; esac
        [[ -z $(find "$rd/run" -mindepth 1 ! -name wrapper-diag.log ! -path "$rd/run/$HOST_SLUG" ! -name linenum.txt) ]] || okrun=0
        (( okrun )) || { bad=$((bad+1)); say "  inconsistent: r$k rc=$(cat "$rd/rc") [$r]"; }
    done
    say "  runs=$i completed=$n_ok timeout=$n_to inconsistent=$bad"; eq inconsistent "$bad" 0
    ok "race actually exercised (both outcomes seen)" bash -c '[[ $1 -gt 0 && $2 -gt 0 ]]' _ "$n_ok" "$n_to"; end; fi
if want t27; then begin t27_slow_sink_backpressure "slow sink: evidence stream is a FIFO drained 2s late (back-pressure) -> no loss, exact count, no spurious timeout"
    prep t27; mkdir -p "$RUN/$HOST_SLUG"; mkfifo "$STREAM"
    { sleep 2; cat >"$CDIR/captured"; } <"$STREAM" & rdr=$!
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
      "$WRAP" --host "$HOST" y 20 -- "$ROOT/col/c-5mb.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    wait "$rdr"; RES=$(grep -a '^\[RESULT\] ' "$CDIR/captured" | tail -1); W_MS=0; show
    eq wrapper_exit "$W_RC" 0
    eq status "$(rf status)" completed; eq bytes_out "$(rf bytes_out)" 5242880
    ok "payload is 5242880 x's" bash -c '[[ $(tail -c +$(( $(head -n2 "$1" | wc -c) + 1 )) "$1" | head -c 5242880 | tr -d x | wc -c) == 0 ]]' _ "$CDIR/captured"; end; fi
if want t28; then begin t28_wrapper_sigkill_orphan_watchdog "wrapper SIGKILLed (untrappable) at 1s, deadline 3s -> orphaned watchdog STILL kills the tree; scratch dir orphaned (documented residual)"
    prep t28
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
      exec "$WRAP" --host "$HOST" z 3 -- "$ROOT/col/c-tree.sh" "$PIDS" 30 >"$CDIR/out" 2>"$CDIR/err" ) & wp=$!
    sleep 1; ok "collector alive before the kill (precondition)" bash -c 'kill -0 "$(cat "$1")"' _ "$PIDS/parent"
    kill -KILL "$wp"; wait "$wp" 2>/dev/null; sleep 0.3
    ok "tree still alive right after wrapper SIGKILL (no trap ran)" bash -c 'kill -0 "$(cat "$1")"' _ "$PIDS/parent"
    sleep 3.5
    ok "parent dead after deadline (watchdog enforced it)" dead parent; ok "child dead after deadline" dead child
    left=$(find "$RUN" -mindepth 1 -maxdepth 1 -name '.wrap-*' | wc -l); say "  orphaned scratch dirs after SIGKILL: $left (driver must sweep .wrap-* at run end)"
    ok "pumps self-terminated (no leaked process)" test -z "$(leaked)"; end; fi

# ================================================================== t29-t35: ADDENDUM-02/03 additions
if want t29; then begin t29_begin_record_emitted "BEGIN record per ADDENDUM-02 s3.1: first line of the stream, strict ABNF, inv/host/ts bound, boundary line follows, RESULT after BEGIN"
    t_before=$(date -u +%s); run_w t29 bk 10 -- "$ROOT/col/c-exit.sh" 0; t_after=$(date -u +%s); standard completed 0
    b=$(sed -n 1p "$STREAM"); bd=$(sed -n 2p "$STREAM")
    ok "line 1 matches the BEGIN ABNF" grep -aqE "$BEGIN_RE" <<<"$b"
    eq "begin.collector" "$(sed -n 's/.* collector=\([^ ]*\).*/\1/p' <<<"$b")" bk
    eq "begin.inv" "$(sed -n 's/.* inv=\([^ ]*\).*/\1/p' <<<"$b")" "$INV"
    eq "begin.host" "$(sed -n 's/.* host=\([^ ]*\).*/\1/p' <<<"$b")" "$HOST"
    eq "result.inv" "$(rf inv)" "$INV"
    eq "boundary line" "$bd" "--- collector=bk inv=$INV ---"
    ts=$(sed -n 's/.* ts=\([^ ]*\)$/\1/p' <<<"$b"); ts_s=$(date -u -d "${ts%Z}Z" +%s 2>/dev/null || echo 0)
    ok "ts is UTC second-resolution within the run window" bash -c '[[ $1 -ge $(( $2 - 1 )) && $1 -le $(( $3 + 1 )) ]]' _ "$ts_s" "$t_before" "$t_after"
    ok "exactly one BEGIN for this inv" bash -c '[[ $(grep -ac "^\[COLLECTOR-BEGIN\] .* inv=$2 " "$1") == 1 ]]' _ "$STREAM" "$INV"
    ok "BEGIN precedes RESULT" bash -c '[[ $(grep -an "^\[COLLECTOR-BEGIN\]" "$1" | head -1 | cut -d: -f1) -lt $(grep -an "^\[RESULT\]" "$1" | tail -1 | cut -d: -f1) ]]' _ "$STREAM"
    clean_after; end; fi
if want t30; then begin t30_rc_dash_on_timeout "timeout -> rc=- (never a number) and watchdog_fired=true as the trailing field; a run that finishes in time never carries watchdog_fired"
    run_w t30 to 2 -- "$ROOT/col/c-tree.sh" @PIDS@ 10; standard timeout -
    ok "RESULT fields in ABNF order, ends in watchdog_fired=true" grep -aqE ' rc=- dur_ms=[0-9]+ bytes_out=[0-9]+ bytes_err=[0-9]+ inv=[0-9a-f-]{36} record_version=1 watchdog_fired=true$' <<<"$RES"
    run_w t30b ok 10 -- "$ROOT/col/c-exit.sh" 0; standard completed 0
    ok "completed run has no watchdog_fired" bash -c '[[ $1 != *watchdog_fired* ]]' _ "$RES"
    clean_after; end; fi
if want t31; then begin t31_rc_dash_on_exec_failure "launch failure (missing and non-executable collector) -> status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0, BEGIN first"
    run_w t31 lf 5 -- "$ROOT/col/no-such-collector"; standard error -
    eq dur_ms "$(rf dur_ms)" 0; eq bytes_out "$(rf bytes_out)" 0; eq bytes_err "$(rf bytes_err)" 0
    ok "line 1 is the BEGIN" grep -aqE "$BEGIN_RE" <<<"$(sed -n 1p "$STREAM")"
    ok "no watchdog_fired on a launch failure" bash -c '[[ $1 != *watchdog_fired* ]]' _ "$RES"
    printf '#!/usr/bin/env bash\necho nope\n' >"$ROOT/col/not-executable.sh"; chmod 0644 "$ROOT/col/not-executable.sh"
    run_w t31b lf2 5 -- "$ROOT/col/not-executable.sh"; standard error -
    eq "non-executable dur_ms" "$(rf dur_ms)" 0
    clean_after; end; fi
if want t32; then begin t32_env_scrub_preserves_gate_vars "gate vars reach the collector (ARANUM_IMDS_PROBE, ARANUM_ALLOW_DOMAIN_READS, ARANUM_WRITE_ENABLED); unset gates stay absent; PATH/HOME/LANG/LC_ALL/USER/SHELL rebuilt"
    prep t32
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp ARANUM_IMDS_PROBE=1 ARANUM_ALLOW_DOMAIN_READS=1 ARANUM_WRITE_ENABLED=1
      "$WRAP" --host "$HOST" ev 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); W_MS=0; standard completed 0
    payload_to "$CDIR/env.out"
    ok "ARANUM_IMDS_PROBE=1 in the child" grep -aqx 'ARANUM_IMDS_PROBE=1' "$CDIR/env.out"
    ok "ARANUM_ALLOW_DOMAIN_READS=1 in the child" grep -aqx 'ARANUM_ALLOW_DOMAIN_READS=1' "$CDIR/env.out"
    ok "ARANUM_WRITE_ENABLED=1 in the child" grep -aqx 'ARANUM_WRITE_ENABLED=1' "$CDIR/env.out"
    for v in PATH HOME LANG LC_ALL USER SHELL; do ok "$v rebuilt in the child" grep -aq "^$v=" "$CDIR/env.out"; done
    ok "PATH is the safe default" grep -aqx 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$CDIR/env.out"
    run_w t32b ev2 10 -- "$ROOT/col/c-env.sh"; payload_to "$CDIR/env.out"
    ok "unset gates are not forwarded" bash -c '! grep -aq "^ARANUM_" "$1"' _ "$CDIR/env.out"
    clean_after; end; fi
if want t33; then begin t33_env_scrub_removes_control_plane_vars "all five control-plane vars seeded -> none reach the collector; nor does any other variable outside the allowlist (env -i)"
    prep t33
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
      export ARANUM_RESULT_FD=7 ARANUM_WRAPPER_HOST=ignored.example FOO_SECRET=hunter2 LD_PRELOAD=/nonexistent.so BASH_ENV=/nonexistent
      exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      "$WRAP" --host "$HOST" ev 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); W_MS=0; standard completed 0
    payload_to "$CDIR/env.out"
    for v in ARANUM_INVOCATION_ID ARANUM_RESULT_FD ARANUM_DIAG_FD ARANUM_RUN_DIR ARANUM_WRAPPER_HOST; do
        ok "$v absent from the child" bash -c '! grep -aq "^$2=" "$1"' _ "$CDIR/env.out" "$v"
    done
    ok "no ARANUM_ variable at all (no gates were seeded)" bash -c '! grep -aq "^ARANUM_" "$1"' _ "$CDIR/env.out"
    ok "FOO_SECRET / LD_PRELOAD / BASH_ENV dropped" bash -c '! grep -aqE "^(FOO_SECRET|LD_PRELOAD|BASH_ENV)=" "$1"' _ "$CDIR/env.out"
    names=$(sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$CDIR/env.out" | sort -u | tr '\n' ' ')
    say "  child env names: $names"
    ok "child names are the allowlist plus bash's own PWD/SHLVL/_/OLDPWD only" bash -c '
        for n in $1; do case $n in PATH|HOME|LANG|LC_ALL|USER|SHELL|PWD|SHLVL|_|OLDPWD) ;; *) echo "unexpected: $n" >&2; exit 1;; esac; done' _ "$names"
    ok "the secret value never appears in the evidence stream" bash -c '! grep -aq hunter2 "$1"' _ "$STREAM"
    clean_after; end; fi
if want t34; then begin t34_host_arg_binds_begin_record "--host binds BEGIN host= and the stream dir; env fallback; CLI wins; invalid hosts -> exit 2 and nothing written; slug == Python make_host_slug"
    # --- binding
    run_w t34 hb 5 -- "$ROOT/col/c-exit.sh" 0
    HOST_SAVE=$HOST HOST_SLUG_SAVE=$HOST_SLUG
    prep t34c; STREAM=$RUN/foo.example.com/linenum.txt
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
      "$WRAP" --host foo.example.com hb 5 -- "$ROOT/col/c-exit.sh" 0 >"$OUT" 2>"$ERR" ); W_RC=$?
    eq exit "$W_RC" 0
    eq "BEGIN host=" "$(sed -n 1p "$STREAM" | sed -n 's/.* host=\([^ ]*\) ts=.*/\1/p')" foo.example.com
    ok "stream dir is the slug" test -d "$RUN/foo.example.com"
    # --- env fallback, and CLI precedence
    prep t34d; STREAM=$RUN/from-env.example/linenum.txt
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp ARANUM_WRAPPER_HOST=from-env.example
      "$WRAP" hb 5 -- "$ROOT/col/c-exit.sh" 0 >"$OUT" 2>"$ERR" ); eq "env fallback exit" "$?" 0
    eq "env fallback host" "$(sed -n 1p "$STREAM" | sed -n 's/.* host=\([^ ]*\) ts=.*/\1/p')" from-env.example
    prep t34e; STREAM=$RUN/cli-wins.example/linenum.txt
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp ARANUM_WRAPPER_HOST=from-env.example
      "$WRAP" --host cli-wins.example hb 5 -- "$ROOT/col/c-exit.sh" 0 >"$OUT" 2>"$ERR" ); eq "cli wins exit" "$?" 0
    ok "CLI host beat the env host" test -s "$STREAM"
    ok "env host not used when --host given" test ! -e "$RUN/from-env.example"
    # --- ADDENDUM-03 s3.5 accepted productions: raw ipv4, bracketed ipv6, encoded-host; slug must equal Python's
    if command -v python3 >/dev/null 2>&1; then
        pyslug() { python3 -c 'import sys,urllib.parse as u; print(u.quote(sys.argv[1], safe="").casefold())' "$1"; }
        for h in 192.0.2.10 'Example.COM' 'a_b-c.d' 'host%20name' 'caf%C3%A9.example' '%5B%3A%3A1%5D' '[fe80:0:0:0:0:0:0:1]' '[fe80:0:0:0:0:0:0:1%eth0]' 'UP%41per'; do
            prep t34f
            # the driver slugs the RAW host: decode %HH for the encoded forms, keep ipv6 literals as typed
            case $h in \[*) raw=$h ;; *) raw=$(python3 -c 'import sys,urllib.parse as u; print(u.unquote(sys.argv[1]), end="")' "$h") ;; esac
            want_slug=$(pyslug "$raw")
            ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
              "$WRAP" --host "$h" hb 5 -- "$ROOT/col/c-exit.sh" 0 >"$OUT" 2>"$ERR" ); rc=$?
            got=$(find "$RUN" -mindepth 1 -maxdepth 1 -type d -name '[!.]*' -printf '%f' 2>/dev/null)
            say "  host=[$h] slug=[$got] python=[$want_slug] rc=$rc"
            eq "exit for accepted host $h" "$rc" 0; eq "slug parity for $h" "$got" "$want_slug"
            eq "BEGIN host= is as-given for $h" "$(sed -n 1p "$RUN/$got/linenum.txt" 2>/dev/null | sed -n 's/.* host=\([^ ]*\) ts=.*/\1/p')" "$h"
        done
    else skip "python3 absent: slug parity not checkable"; fi
    # --- rejected hosts: exit 2, no stream, no scratch, collector not run
    for h in '' 'bad host' '[::1]' 'a/b' 'a:b' '..' '.hidden' 'trail.' 'con' 'CON.txt' 'lpt1.example' 'nul' 'com9.example.org' 'http://x' 'a%zz'; do
        prep t34g
        ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
          "$WRAP" --host "$h" hb 5 -- "$ROOT/col/c-marker.sh" "$PIDS" >"$OUT" 2>"$ERR" ); rc=$?
        eq "exit for rejected host [$h]" "$rc" 2
        ok "nothing created under RUN_DIR for rejected host [$h]" test -z "$(ls -A "$RUN")"
        ok "collector not run for rejected host [$h]" test ! -e "$PIDS/ran"
    done
    prep t34h   # neither --host nor ARANUM_WRAPPER_HOST
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp
      "$WRAP" hb 5 -- "$ROOT/col/c-marker.sh" "$PIDS" >"$OUT" 2>"$ERR" ); eq "missing host exit" "$?" 2
    ok "usage names --host" grep -q -- '--host' "$ERR"
    prep t34i   # missing / malformed invocation id
    ( export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp; unset ARANUM_INVOCATION_ID
      "$WRAP" --host "$HOST_SAVE" hb 5 -- "$ROOT/col/c-marker.sh" "$PIDS" >"$OUT" 2>"$ERR" ); eq "missing inv exit" "$?" 2
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=not-a-uuid TMPDIR=$CDIR/faketmp
      "$WRAP" --host "$HOST_SAVE" hb 5 -- "$ROOT/col/c-marker.sh" "$PIDS" >"$OUT" 2>"$ERR" ); eq "malformed inv exit" "$?" 2
    HOST=$HOST_SAVE HOST_SLUG=$HOST_SLUG_SAVE
    end; fi
if want t35; then begin t35_home_validation_fallback "invalid HOME (missing / not a dir / foreign-owned) -> child gets HOME=/tmp + home_invalid diagnostic; a valid HOME is preserved"
    home_of() { grep -a '^HOME=' "$CDIR/env.out" | head -1; }
    # valid HOME (a directory we own)
    prep t35; mkdir -p "$CDIR/home"
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp HOME=$CDIR/home; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      "$WRAP" --host "$HOST" hm 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); W_MS=0; standard completed 0; payload_to "$CDIR/env.out"
    eq "valid HOME preserved" "$(home_of)" "HOME=$CDIR/home"
    ok "no home_invalid diag for a valid HOME" bash -c '! grep -aq home_invalid "$1"' _ "$DIAGF"
    # nonexistent HOME
    prep t35b
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp HOME=$CDIR/no/such/dir; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      "$WRAP" --host "$HOST" hm 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); standard completed 0; payload_to "$CDIR/env.out"
    eq "missing HOME falls back" "$(home_of)" "HOME=/tmp"
    ok "home_invalid NOTE on the driver channel" diag_has 'code=home_invalid'
    ok "home_invalid NOTE in wrapper-diag.log" grep -aq 'code=home_invalid' "$RUN/wrapper-diag.log"
    # HOME is a regular file
    prep t35c; : >"$CDIR/afile"
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp HOME=$CDIR/afile; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      "$WRAP" --host "$HOST" hm 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); standard completed 0; payload_to "$CDIR/env.out"
    eq "HOME that is a file falls back" "$(home_of)" "HOME=/tmp"
    # HOME unset
    prep t35d
    ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp; unset HOME; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      "$WRAP" --host "$HOST" hm 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); standard completed 0; payload_to "$CDIR/env.out"
    eq "unset HOME falls back" "$(home_of)" "HOME=/tmp"
    # directory owned by someone else (only checkable when we are not uid 0 and / is not ours)
    if [[ $EUID -ne 0 && $(stat -c %u /) != "$EUID" ]]; then
        prep t35e
        ( export ARANUM_RUN_DIR=$RUN ARANUM_INVOCATION_ID=$INV TMPDIR=$CDIR/faketmp HOME=/; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
          "$WRAP" --host "$HOST" hm 10 -- "$ROOT/col/c-env.sh" >"$OUT" 2>"$ERR" ); W_RC=$?
        RES=$(grep -a '^\[RESULT\] ' "$STREAM" | tail -n1); standard completed 0; payload_to "$CDIR/env.out"
        eq "foreign-owned HOME falls back" "$(home_of)" "HOME=/tmp"
        ok "owner-mismatch diag" diag_has 'code=home_invalid'
    else say "  (foreign-owner sub-check not applicable as uid $EUID)"; fi
    end; fi

say ""; say "================ SUMMARY ================"
say "pass=$PASS fail=$FAIL skip=$SKIP total=$N"
printf '1..%d\n' "$N"
(( FAIL == 0 ))
