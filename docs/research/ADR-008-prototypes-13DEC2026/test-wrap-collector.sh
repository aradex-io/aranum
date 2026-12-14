#!/usr/bin/env bash
# test-wrap-collector.sh - exercises wrap-collector.sh against synthetic collectors.
# Cases a-j are the 10 required by the ADR-008 brief; k-u are extra probes for C-02/C-07/P-03 gaps.
# The HARNESS may use /tmp/adr008-prep/work for its own files; the WRAPPER is pointed at a per-case
# ARANUM_RUN_DIR and given a per-case TMPDIR so any stray default-mktemp use is detected.
set -uo pipefail
WRAP=${WRAP:-/tmp/adr008-prep/wrap-collector.sh}
ROOT=${ROOT:-/tmp/adr008-prep/work/tests}
ONLY=${*:-}                                   # optional: case ids to run, e.g. "a b g"
rm -rf "$ROOT"; mkdir -p "$ROOT/col"

# ------------------------------------------------------------------ synthetic collectors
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
# parent + child; child sleeps $1 s. pids recorded for liveness assertions.
echo $$ >"$PIDDIR/parent"; sleep "${1:-30}" & echo $! >"$PIDDIR/child"; echo "tree up"; wait
EOF
mk c-tree-ignterm.sh <<'EOF'
#!/usr/bin/env bash
# parent AND child ignore SIGTERM and inherit stdout/stderr: only SIGKILL (after grace) ends them.
trap '' TERM
echo $$ >"$PIDDIR/parent"; (trap '' TERM; exec sleep 60) & echo $! >"$PIDDIR/child"
echo "ignoring TERM"; echo "ignoring TERM (err)" >&2
while :; do sleep 1; done
EOF
mk c-binary.sh    <<'EOF'
#!/usr/bin/env bash
cat "$REF_OUT"; cat "$REF_ERR" >&2
EOF
mk c-nonl.sh      <<'EOF'
#!/usr/bin/env bash
printf 'partial line with no newline'
EOF
mk c-straggler.sh <<'EOF'
#!/usr/bin/env bash
# exits 0 immediately but leaves a background child in the group holding stdout/stderr.
sleep 30 & echo $! >"$PIDDIR/child"
echo "collector done"; exit 0
EOF
mk c-escapee.sh   <<'EOF'
#!/usr/bin/env bash
# daemonises a child into a NEW session (escapes the pgrp) that keeps stdout/stderr open.
setsid sleep 30 & echo $! >"$PIDDIR/child"
echo "collector done (escapee left behind)"; exit 0
EOF
mk c-oom.sh       <<'EOF'
#!/usr/bin/env bash
echo "allocating" ; exec perl -e '$x = "a" x 600_000_000; print "survived\n"'
EOF
mk c-marker.sh    <<'EOF'
#!/usr/bin/env bash
: >"$PIDDIR/ran"; echo hi
EOF
mk c-late-exit.sh <<'EOF'
#!/usr/bin/env bash
# ignores TERM, then exits 0 on its own ~1s after the deadline -> still `timeout` (deadline fired).
trap '' TERM; sleep 3; exit 0
EOF

# ------------------------------------------------------------------ mini framework
declare -a SUMMARY=()
PASS=0 FAIL=0 SKIP=0
CASE="" CASE_FAIL=0 CASE_SKIP=0 CASE_NOTES=()
want() { [[ -z $ONLY || " $ONLY " == *" $1 "* ]]; }
begin() { CASE=$1; CASE_FAIL=0; CASE_SKIP=0; CASE_NOTES=(); printf '\n=== case %s: %s\n' "$1" "$2"; }
eq()   { [[ "$2" == "$3" ]] || { CASE_FAIL=1; CASE_NOTES+=("expected $1=[$3] got [$2]"); }; }
ok()   { "${@:2}" || { CASE_FAIL=1; CASE_NOTES+=("check failed: $1"); }; }
end() {
    local n
    if (( CASE_SKIP )); then SKIP=$((SKIP+1)); SUMMARY+=("SKIP  $CASE"); echo "  [SKIP] $CASE"
    elif (( CASE_FAIL )); then FAIL=$((FAIL+1)); SUMMARY+=("FAIL  $CASE"); echo "  [FAIL] $CASE"
    else PASS=$((PASS+1)); SUMMARY+=("PASS  $CASE"); echo "  [PASS] $CASE"; fi
    for n in "${CASE_NOTES[@]:-}"; do [[ -n $n ]] && echo "     - $n"; done
}
ms() { local t=${EPOCHREALTIME/[.,]/}; echo $(( 10#$t / 1000 )); }

# run_w <case> <wrapper args...> : sets RUN OUT ERR DIAGF PIDS W_RC W_MS
run_w() {
    local name=$1; shift
    CDIR=$ROOT/$name; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"
    RUN=$CDIR/run OUT=$CDIR/stdout ERR=$CDIR/stderr DIAGF=$CDIR/diag PIDS=$CDIR/pids; : >"$DIAGF"
    local t0; t0=$(ms)
    (   export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS
        exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        "$WRAP" "$@" >"$OUT" 2>"$ERR" )
    W_RC=$?; W_MS=$(( $(ms) - t0 ))
    RES=$(grep -a '^\[RESULT\] ' "$OUT" | tail -n1)
}
rf() { sed -n "s/.* $1=\([^ ]*\).*/\1/p" <<<"$RES"; }
show() { echo "  wrapper_exit=$W_RC wall=${W_MS}ms"; echo "  ${RES:-<no [RESULT] line>}"; }
res_is_last_line() { [[ $(tail -n1 "$OUT" | tr -d '\0') == "$RES" ]]; }
leaked() {        # live processes (other than us) whose environment still names this case's RUN_DIR
    local f pid
    for f in /proc/[0-9]*/environ; do
        pid=${f#/proc/}; pid=${pid%/environ}; [[ $pid == "$$" || $pid == "$BASHPID" ]] && continue
        { tr '\0' '\n' <"$f" | grep -qx "ARANUM_RUN_DIR=$RUN" && echo "$pid"; } 2>/dev/null
    done
}
clean_after() {   # C-06/C-07 invariants: no scratch left, no stray default-tmp writes, only allowed files in RUN
    local extra lk
    sleep 0.1; lk=$(leaked | tr '\n' ' ')
    ok "no process leaked from this case (pids: ${lk:-none})" test -z "$lk"
    ok "no .wrap-* scratch left in RUN_DIR" test -z "$(find "$RUN" -mindepth 1 -maxdepth 1 -name '.wrap-*' 2>/dev/null)"
    ok "nothing written to \$TMPDIR (default mktemp not used)" test -z "$(ls -A "$CDIR/faketmp")"
    extra=$(find "$RUN" -mindepth 1 -maxdepth 1 ! -name 'wrapper-diag.log' 2>/dev/null)
    ok "RUN_DIR holds only wrapper-diag.log" test -z "$extra"
}
dead() { local p; p=$(cat "$PIDS/$1" 2>/dev/null) || return 1; [[ -n $p ]] && ! kill -0 "$p" 2>/dev/null; }
diag_has() { grep -aq -- "$1" "$DIAGF"; }
standard() {      # standard <slug> <exp-status> <exp-rc> -- uses last run
    show
    eq "wrapper_exit" "$W_RC" 0
    eq "status" "$(rf status)" "$2"; eq "rc" "$(rf rc)" "$3"
    ok "[RESULT] is the last stdout line" res_is_last_line
}

# ================================================================== a-f: classification
if want a; then begin a "rc=0 -> completed rc=0"
    run_w a a 10 -- "$ROOT/col/c-exit.sh" 0; standard a completed 0
    eq bytes_out "$(rf bytes_out)" 9; eq bytes_err "$(rf bytes_err)" 9
    ok "stdout forwarded" grep -aq '^out-line$' "$OUT"; ok "stderr forwarded" grep -aq '^err-line$' "$ERR"
    clean_after; end; fi
if want b; then begin b "rc=1 -> error rc=1  (C-01: real rc preserved, no '!' negation)"
    run_w b b 10 -- "$ROOT/col/c-exit.sh" 1; standard b error 1; clean_after; end; fi
if want c; then begin c "rc=77 -> skipped_not_applicable rc=77"
    run_w c c 10 -- "$ROOT/col/c-exit.sh" 77; standard c skipped_not_applicable 77; clean_after; end; fi
if want d; then begin d "rc=124 by collector's own choice, deadline NOT fired -> error rc=124 (C-02)"
    run_w d d 10 -- "$ROOT/col/c-exit.sh" 124; standard d error 124
    ok "finished fast (did not consume budget)" test "$W_MS" -lt 3000; clean_after; end; fi
if want e; then begin e "external SIGKILL (not OOM, not watchdog) -> error rc=137 (C-02)"
    run_w e e 10 -- "$ROOT/col/c-kill9.sh"; standard e error 137
    ok "no oom_suspected note (counters unchanged)" bash -c '! grep -aq oom_suspected "$1"' _ "$DIAGF"
    clean_after; end; fi
if want f; then begin f "external SIGSEGV -> error rc=139"
    run_w f f 10 -- "$ROOT/col/c-segv.sh"; standard f error 139; clean_after; end; fi

# ================================================================== g,h: watchdog + tree
if want g; then begin g "watchdog fires at 2s on a 10s sleeper -> timeout rc=-"
    run_w g g 2 -- "$ROOT/col/c-tree.sh" 10; standard g timeout -
    ok "dur_ms ~2s" bash -c '[[ $1 -ge 1900 && $1 -le 3500 ]]' _ "$(rf dur_ms)"
    ok "wall < 3.5s (TERM sufficed)" test "$W_MS" -lt 3500
    ok "collector parent dead" dead parent; ok "collector child dead" dead child
    clean_after; end; fi
if want h; then begin h "process tree: child sleeps 30s, watchdog at 2s -> BOTH dead when wrapper exits (P-03)"
    run_w h h 2 -- "$ROOT/col/c-tree.sh" 30; standard h timeout -
    ok "parent dead" dead parent; ok "child dead" dead child; clean_after; end; fi

# ================================================================== i: binary / NUL
if want i; then begin i "binary stdout+stderr incl. NUL, no trailing LF -> unchanged, byte counts exact (C-06 stream path)"
    mkdir -p "$ROOT/i-ref"
    { printf 'A\0B\0\0\xff\xfe\n'; head -c 1048576 /dev/urandom; printf '\0LAST-BYTE-NOT-LF\xff'; } >"$ROOT/i-ref/out.bin"
    { head -c 65536 /dev/urandom; printf '\0\0err-tail\0'; } >"$ROOT/i-ref/err.bin"
    export REF_OUT=$ROOT/i-ref/out.bin REF_ERR=$ROOT/i-ref/err.bin
    run_w i i 20 -- "$ROOT/col/c-binary.sh"; standard i completed 0
    osz=$(stat -c %s "$REF_OUT"); esz=$(stat -c %s "$REF_ERR")
    eq bytes_out "$(rf bytes_out)" "$osz"; eq bytes_err "$(rf bytes_err)" "$esz"
    # stdout = payload + injected "\n" (stream did not end in LF) + [RESULT]\n. Strip the tail, cmp payload.
    tail_len=$(( 1 + ${#RES} + 1 ))
    head -c $(( $(stat -c %s "$OUT") - tail_len )) "$OUT" >"$CDIR/out.payload"
    ok "stdout payload byte-identical (cmp)" cmp -s "$CDIR/out.payload" "$REF_OUT"
    ok "stderr byte-identical (cmp)"         cmp -s "$ERR" "$REF_ERR"
    ok "[RESULT] begins at line start (BOL fix)" bash -c 'tail -c $(( $2 + 2 )) "$1" | head -c 1 | od -An -c | grep -q "\\\\n"' _ "$OUT" "${#RES}"
    echo "  sizes: out=$osz err=$esz  sha(out)=$(sha256sum <"$REF_OUT" | cut -c1-12) fwd=$(sha256sum <"$CDIR/out.payload" | cut -c1-12)"
    unset REF_OUT REF_ERR; clean_after; end; fi

# ================================================================== j: wrapper-level failures (filesystem full)
if want j1; then begin j1 "stderr forward hits ENOSPC (wrapper stderr = /dev/full) -> diag on driver channel + WRAPPER exit 70"
    CDIR=$ROOT/j1; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"
    RUN=$CDIR/run OUT=$CDIR/stdout ERR=/dev/full DIAGF=$CDIR/diag PIDS=$CDIR/pids; : >"$DIAGF"
    (   export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        "$WRAP" j1 10 -- "$ROOT/col/c-exit.sh" 0 >"$OUT" 2>/dev/full ); W_RC=$?; W_MS=0
    RES=$(grep -a '^\[RESULT\] ' "$OUT" | tail -n1); show
    eq wrapper_exit "$W_RC" 70
    eq status "$(rf status)" completed; eq bytes_err "$(rf bytes_err)" 9
    ok "ERROR diag on driver fd" diag_has 'code=stderr_sink_write_failed'
    ok "diag also in RUN_DIR/wrapper-diag.log" grep -aq stderr_sink_write_failed "$RUN/wrapper-diag.log"
    echo "  diag: $(grep -a stderr_sink "$DIAGF" | head -1)"
    clean_after; end; fi
if want j2; then begin j2 "scratch FS inode-exhausted at every possible point (real tmpfs ENOSPC) -> exit 70, collector NOT run, no leaked scratch"
    mkdir -p "$ROOT/j2"
    if ! unshare -rm true 2>/dev/null; then CASE_SKIP=1; CASE_NOTES+=("unshare -rm unavailable"); else
      cat >"$ROOT/j2/inner.sh" <<'EOF'
#!/usr/bin/env bash
# runs inside a private mount namespace; mounts a tmpfs with N inodes, runs the wrapper, reports.
N=$1; MNT=$2; WRAP=$3; COL=$4; D=$5
mkdir -p "$MNT"; mount -t tmpfs -o size=64k,nr_inodes=$N tmpfs "$MNT" || exit 99
rm -f "$D/ran"; : >"$D/diag.$N"
( export ARANUM_RUN_DIR=$MNT PIDDIR=$D; exec 3>>"$D/diag.$N"; export ARANUM_DIAG_FD=3
  "$WRAP" j2 5 -- "$COL" >"$D/out.$N" 2>"$D/err.$N" ); rc=$?
left=$(find "$MNT" -mindepth 1 -maxdepth 1 -name '.wrap-*' | wc -l)
ran=0; [[ -e $D/ran ]] && ran=1
echo "$N rc=$rc leftover_scratch=$left collector_ran=$ran diag=$(grep -ao 'code=[a-z_]* detail=[^ ]*' "$D/diag.$N" | head -1)"
EOF
      chmod +x "$ROOT/j2/inner.sh"; partial=0; allok=1
      for N in 2 3 4 5 6 7 8 9 10 11 12 13 14 16 20; do
          line=$(unshare -rm "$ROOT/j2/inner.sh" "$N" "$ROOT/j2/mnt" "$WRAP" "$ROOT/col/c-marker.sh" "$ROOT/j2" 2>&1)
          echo "  inodes=$line"
          rc=$(sed -n 's/.* rc=\([0-9]*\).*/\1/p' <<<"$line")
          left=$(sed -n 's/.*leftover_scratch=\([0-9]*\).*/\1/p' <<<"$line")
          ran=$(sed -n 's/.*collector_ran=\([0-9]*\).*/\1/p' <<<"$line")
          [[ $left == 0 ]] || { allok=0; CASE_NOTES+=("N=$N leaked scratch"); }
          if [[ $rc == 70 ]]; then
              grep -aq '^\[WRAPPER-ERROR\]' "$ROOT/j2/diag.$N" || { allok=0; CASE_NOTES+=("N=$N rc=70 without driver-channel ERROR diag"); }
              if [[ $ran == 0 ]]; then
                  grep -aq 'code=scratch_alloc_failed' "$ROOT/j2/diag.$N" || { allok=0; CASE_NOTES+=("N=$N pre-run failure not tagged scratch_alloc_failed"); }
                  grep -aq 'detail=mkfifo' "$ROOT/j2/diag.$N" && partial=$((partial+1))
              else allok=0; CASE_NOTES+=("N=$N: collector RAN and then wrapper failed (mid-run alloc) - design flaw"); fi
          elif [[ $rc != 0 ]]; then allok=0; CASE_NOTES+=("N=$N unexpected rc=$rc"); fi
      done
      eq "all N: exit 0 or (exit 70 + diag + no leak + collector not run)" "$allok" 1
      ok "at least one PARTIAL allocation (mkdir ok, later mkfifo failed) was cleaned up by the trap" test "$partial" -ge 1
    fi; end; fi
if want j3; then begin j3 "tmpfs DATA blocks 100% full (inodes free): wrapper still correct - proves no capture file is needed"
    if ! unshare -rm true 2>/dev/null; then CASE_SKIP=1; else
      mkdir -p "$ROOT/j3"
      cat >"$ROOT/j3/inner.sh" <<'EOF'
#!/usr/bin/env bash
MNT=$1; WRAP=$2; COL=$3; D=$4
mkdir -p "$MNT"; mount -t tmpfs -o size=32k tmpfs "$MNT" || exit 99
dd if=/dev/zero of="$MNT/fill" bs=4k 2>/dev/null; df -k "$MNT" | tail -1 | awk '{print "df: used%="$5}'
( export ARANUM_RUN_DIR=$MNT PIDDIR=$D; "$WRAP" j3 5 -- "$COL" 0 >"$D/out" 2>"$D/err" ); echo "wrapper_rc=$?"
EOF
      chmod +x "$ROOT/j3/inner.sh"
      out=$(unshare -rm "$ROOT/j3/inner.sh" "$ROOT/j3/mnt" "$WRAP" "$ROOT/col/c-exit.sh" "$ROOT/j3" 2>&1); echo "$out" | sed 's/^/  /'
      RES=$(grep -a '^\[RESULT\] ' "$ROOT/j3/out" | tail -1); echo "  $RES"
      eq wrapper_rc "$(sed -n 's/wrapper_rc=//p' <<<"$out")" 0; eq status "$(rf status)" completed
    fi; end; fi

# ================================================================== k-u: extra probes
if want k; then begin k "REAL cgroup OOM (systemd-run --user scope MemoryMax=64M, SwapMax=0) -> error rc=137 + oom_suspected note, NOT timeout"
    if ! systemd-run --user --scope --quiet true 2>/dev/null || ! command -v perl >/dev/null; then CASE_SKIP=1; CASE_NOTES+=("no systemd --user scope / perl"); else
      CDIR=$ROOT/k; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"
      RUN=$CDIR/run OUT=$CDIR/stdout ERR=$CDIR/stderr DIAGF=$CDIR/diag PIDS=$CDIR/pids; : >"$DIAGF"
      ( export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
        systemd-run --user --scope --quiet -p MemoryMax=64M -p MemorySwapMax=0 -- "$WRAP" k 30 -- "$ROOT/col/c-oom.sh" >"$OUT" 2>"$ERR" ); W_RC=$?; W_MS=0
      RES=$(grep -a '^\[RESULT\] ' "$OUT" | tail -n1); show; grep -a 'oom\|WRAPPER' "$DIAGF" | sed 's/^/  diag: /'
      if [[ $(rf rc) == 0 ]]; then CASE_SKIP=1; CASE_NOTES+=("INCONCLUSIVE: allocation succeeded, MemoryMax not enforced for user scope")
      else eq status "$(rf status)" error; eq rc "$(rf rc)" 137; ok "oom_suspected note via cgroup" diag_has 'oom_suspected detail=evidence:cgroup'; fi
    fi; end; fi
if want l; then begin l "tree that IGNORES SIGTERM (parent+child, inherited stdout) -> SIGKILL escalation at +5s, both dead, no hang (P-03)"
    run_w l l 2 -- "$ROOT/col/c-tree-ignterm.sh"; standard l timeout -
    ok "parent dead" dead parent; ok "child dead" dead child
    ok "wall ~7s (2s deadline + 5s grace)" bash -c '[[ $1 -ge 6800 && $1 -le 9500 ]]' _ "$W_MS"
    ok "sigkill_escalation note" diag_has 'code=sigkill_escalation'; clean_after; end; fi
if want m; then begin m "collector path does not exist -> error rc=- (never ran), wrapper exit 0, no scratch"
    run_w m m 5 -- "$ROOT/col/does-not-exist.sh"; standard m error -; ok "diag note" diag_has collector_not_executable; clean_after; end; fi
if want n; then begin n "ARANUM_RUN_DIR unset -> exit 2 + stderr diagnostic, nothing run"
    CDIR=$ROOT/n; mkdir -p "$CDIR"; ( unset ARANUM_RUN_DIR; PIDDIR=$CDIR "$WRAP" n 5 -- "$ROOT/col/c-marker.sh" >"$CDIR/out" 2>"$CDIR/err" ); rc=$?
    echo "  wrapper_exit=$rc  stderr: $(cat "$CDIR/err")"; eq exit "$rc" 2
    ok "stderr names ARANUM_RUN_DIR" grep -q ARANUM_RUN_DIR "$CDIR/err"; ok "collector not run" test ! -e "$CDIR/ran"; ok "stdout empty" test ! -s "$CDIR/out"; end; fi
if want o; then begin o "wrapper receives SIGTERM mid-run -> collector tree killed, scratch removed, exit 143, no [RESULT] (C-07 trap)"
    CDIR=$ROOT/o; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"; RUN=$CDIR/run PIDS=$CDIR/pids OUT=$CDIR/stdout DIAGF=$CDIR/diag; : >"$DIAGF"
    ( export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS; exec 3>>"$DIAGF"; export ARANUM_DIAG_FD=3
      exec "$WRAP" o 60 -- "$ROOT/col/c-tree.sh" 30 >"$OUT" 2>"$CDIR/stderr" ) & wp=$!
    sleep 1.5; ls -A "$RUN" | sed 's/^/  mid-run RUN_DIR entry: /'; kill -TERM "$wp"; wait "$wp"; W_RC=$?; sleep 0.3
    echo "  wrapper_exit=$W_RC"; RES=""; eq exit "$W_RC" 143
    ok "parent dead" dead parent; ok "child dead" dead child
    ok "no [RESULT] emitted" bash -c '! grep -aq "^\[RESULT\]" "$1"' _ "$OUT"; ok "diag wrapper_signalled" diag_has wrapper_signalled; clean_after; end; fi
if want p; then begin p "stdout ends WITHOUT newline -> [RESULT] still starts at BOL; bytes_out excludes injected LF"
    run_w p p 5 -- "$ROOT/col/c-nonl.sh"; standard p completed 0; eq bytes_out "$(rf bytes_out)" 28
    ok "RESULT at BOL" grep -aq '^\[RESULT\] ' "$OUT"; ok "no glued line" bash -c '! grep -aq "[^\n]\[RESULT\]" <(head -c -1 "$1" | tail -n1 | grep -av "^\[RESULT\]")' _ "$OUT"
    clean_after; end; fi
if want q; then begin q "straggler: collector exits 0 but leaves a background child holding the pipes -> killed, no hang"
    run_w q q 10 -- "$ROOT/col/c-straggler.sh"; standard q completed 0
    ok "child (straggler) dead" dead child; ok "wall < 6s (no 30s hang on pipe EOF)" test "$W_MS" -lt 6000
    ok "stragglers_killed note" diag_has stragglers_killed; clean_after; end; fi
if want r; then begin r "ESCAPEE: setsid'd descendant outside the pgrp holds stdout open -> holder sweep kills it, bounded wait, no hang"
    run_w r r 10 -- "$ROOT/col/c-escapee.sh"; show
    eq status "$(rf status)" completed
    ok "wall < 4s (early holder sweep, not the 10s drain bound)" test "$W_MS" -lt 4000
    ok "escapee dead (fifo-holder sweep)" dead child
    echo "  diag: $(grep -a 'WRAPPER' "$DIAGF" | tr '\n' '|')"; p=$(cat "$PIDS/child" 2>/dev/null); [[ -n $p ]] && kill -KILL "$p" 2>/dev/null
    clean_after; end; fi
if want s; then begin s "ARANUM_RESULT_FD: [RESULT] goes to driver fd, NOT into collector stdout (C-04 mitigation hook)"
    CDIR=$ROOT/s; rm -rf "$CDIR"; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"; RUN=$CDIR/run OUT=$CDIR/stdout DIAGF=$CDIR/diag PIDS=$CDIR/pids; : >"$DIAGF"
    ( export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS ARANUM_RESULT_FD=4; exec 4>"$CDIR/result-channel"; "$WRAP" s 5 -- "$ROOT/col/c-nonl.sh" >"$OUT" 2>/dev/null ); W_RC=$?
    W_MS=0; RES=$(cat "$CDIR/result-channel"); show; eq exit "$W_RC" 0; eq status "$(rf status)" completed
    ok "stdout has NO [RESULT]" bash -c '! grep -aq "\[RESULT\]" "$1"' _ "$OUT"
    ok "stdout is exactly the collector bytes" test "$(cat "$OUT")" = "partial line with no newline"; clean_after; end; fi
if want t; then begin t "deadline fired but collector exits 0 by itself after TERM-ignore + 3s -> still timeout (deadline is authoritative)"
    run_w t t 1 -- "$ROOT/col/c-late-exit.sh"; standard t timeout -; clean_after; end; fi
if want u; then begin u "no setsid binary on PATH -> falls back to set -m process group; timeout+tree-kill still work"
    mkdir -p "$ROOT/nosetsid"; for f in /usr/bin/*; do [[ ${f##*/} == setsid ]] || ln -sf "$f" "$ROOT/nosetsid/"; done
    PATH_SAVE=$PATH; PATH=$ROOT/nosetsid; ok "setsid really absent" bash -c '! command -v setsid'
    run_w u u 2 -- "$ROOT/col/c-tree.sh" 30; PATH=$PATH_SAVE
    standard u timeout -; ok "parent dead" dead parent; ok "child dead" dead child; clean_after; end; fi

# ================================================================== v-y: robustness probes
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
if want v; then begin v "stdout's LAST byte is NUL -> [RESULT] still at BOL (read -N1 drops NUL; covered by bytes_out>0 && lb!=LF)"
    run_w v v 5 -- "$ROOT/col/c-nul-last.sh"; standard v completed 0; eq bytes_out "$(rf bytes_out)" 4
    ok "byte before [RESULT] is LF" bash -c 'head -c $(( $(stat -c %s "$1") - $2 - 1 )) "$1" | tail -c 1 | od -An -tx1 | grep -q " 0a"' _ "$OUT" "${#RES}"
    clean_after; end; fi
if want w; then begin w "volume: 200 MB stdout + 50 MB stderr concurrently -> exact counts, no deadlock"
    run_w w w 120 -- "$ROOT/col/c-volume.sh"; standard w completed 0
    eq bytes_out "$(rf bytes_out)" 200000000; eq bytes_err "$(rf bytes_err)" 50000000
    ok "stdout file holds >= 200000000 bytes" bash -c '[[ $(stat -c %s "$1") -ge 200000000 ]]' _ "$OUT"; clean_after; end; fi
if want x; then begin x "RACE: collector duration swept 0.990..1.030s across a 1s deadline, 6 parallel -> every run self-consistent, no leaks, wrapper exit 0"
    bad=0; n_to=0; n_ok=0; mkdir -p "$ROOT/x"; i=0
    for rep in 1 2 3; do for dur in 0.990 0.994 0.998 1.000 1.002 1.004 1.006 1.008 1.010 1.014 1.020 1.030; do
        i=$((i+1))
        ( rd=$ROOT/x/r$i; mkdir -p "$rd/run" "$rd/faketmp" "$rd/pids"
          ARANUM_RUN_DIR=$rd/run TMPDIR=$rd/faketmp PIDDIR=$rd/pids "$WRAP" x 1 -- "$ROOT/col/c-edge.sh" "$dur" >"$rd/out" 2>"$rd/err"; echo $? >"$rd/rc" ) &
        (( i % 6 == 0 )) && wait
    done; done; wait
    for k in $(seq 1 "$i"); do rd=$ROOT/x/r$k
        r=$(grep -a '^\[RESULT\]' "$rd/out" | tail -1); st=$(sed -n 's/.* status=\([^ ]*\).*/\1/p' <<<"$r"); rcf=$(sed -n 's/.* rc=\([^ ]*\).*/\1/p' <<<"$r")
        okrun=1
        [[ $(cat "$rd/rc") == 0 ]] || okrun=0
        case $st in completed) [[ $rcf == 0 ]] || okrun=0; n_ok=$((n_ok+1));; timeout) [[ $rcf == - ]] || okrun=0; n_to=$((n_to+1));; *) okrun=0;; esac
        [[ -z $(find "$rd/run" -mindepth 1 ! -name wrapper-diag.log) ]] || okrun=0
        (( okrun )) || { bad=$((bad+1)); echo "  inconsistent: r$k rc=$(cat "$rd/rc") [$r]"; }
    done
    echo "  runs=$i completed=$n_ok timeout=$n_to inconsistent=$bad"; eq inconsistent "$bad" 0
    ok "race actually exercised (both outcomes seen)" bash -c '[[ $1 -gt 0 && $2 -gt 0 ]]' _ "$n_ok" "$n_to"; end; fi
if want y; then begin y "slow sink: wrapper stdout read 2s late by the driver (back-pressure) -> no loss, exact count, no spurious timeout"
    CDIR=$ROOT/y; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"
    ( export ARANUM_RUN_DIR=$CDIR/run TMPDIR=$CDIR/faketmp PIDDIR=$CDIR/pids
      "$WRAP" y 20 -- "$ROOT/col/c-5mb.sh" 2>/dev/null | { sleep 2; cat >"$CDIR/out"; } ); W_RC=$?
    RES=$(grep -a '^\[RESULT\] ' "$CDIR/out" | tail -1); OUT=$CDIR/out; W_MS=0; show
    eq status "$(rf status)" completed; eq bytes_out "$(rf bytes_out)" 5242880
    ok "forwarded payload is 5242880 x's" bash -c '[[ $(head -c 5242880 "$1" | tr -d x | wc -c) == 0 ]]' _ "$CDIR/out"; end; fi
if want z; then begin z "wrapper SIGKILLed (untrappable) at 1s, deadline 3s -> orphaned watchdog STILL kills the tree; scratch dir orphaned (documented residual)"
    CDIR=$ROOT/z; mkdir -p "$CDIR/run" "$CDIR/faketmp" "$CDIR/pids"; RUN=$CDIR/run PIDS=$CDIR/pids; : >"$CDIR/diag"
    ( export ARANUM_RUN_DIR=$RUN TMPDIR=$CDIR/faketmp PIDDIR=$PIDS
      exec "$WRAP" z 3 -- "$ROOT/col/c-tree.sh" 30 >"$CDIR/out" 2>"$CDIR/err" ) & wp=$!
    sleep 1; ok "collector alive after wrapper dies? (precondition: alive before kill)" bash -c 'kill -0 "$(cat "$1")"' _ "$PIDS/parent"
    kill -KILL "$wp"; wait "$wp" 2>/dev/null; sleep 0.3
    ok "tree still alive right after wrapper SIGKILL (no trap ran)" bash -c 'kill -0 "$(cat "$1")"' _ "$PIDS/parent"
    sleep 3.5
    ok "parent dead after deadline (watchdog enforced it)" dead parent; ok "child dead after deadline" dead child
    left=$(find "$RUN" -mindepth 1 -maxdepth 1 -name '.wrap-*' | wc -l); echo "  orphaned scratch dirs after SIGKILL: $left (driver must sweep .wrap-* at run end)"
    ok "pumps self-terminated (no leaked process)" test -z "$(leaked)"; end; fi

printf '\n================ SUMMARY ================\n'; printf '%s\n' "${SUMMARY[@]}"
echo "pass=$PASS fail=$FAIL skip=$SKIP"
(( FAIL == 0 ))
