# R1 - Linux collector wrapper prototype (ADR-008 section 2.6)

Date: 13DEC2026. Scope: close C-01, C-02, C-06, C-07, P-03 from the Codex round-1 review of ADR-007.
Prototype: `/tmp/adr008-prep/wrap-collector.sh` (363 lines, shellcheck clean at warning level).
Harness: `/tmp/adr008-prep/test-wrap-collector.sh`. Last full run: `/tmp/adr008-prep/full-run.log`
(**28 cases, 28 PASS, 0 FAIL, 0 SKIP**, ~2 min). Tested on bash 5.1.16, coreutils 8.32, util-linux 2.37.2, Linux 6.8 only.

## 1. Final design (after prototyping)

One invocation = one 0700 scratch dir `$ARANUM_RUN_DIR/.wrap-<slug>.XXXXXX` holding **only FIFOs and empty dirs**
(zero data blocks, no collector byte ever lands on disk, nothing under /tmp or $TMPDIR). `ARANUM_RUN_DIR` unset or not a
writable dir -> exit 2 with a stderr diagnostic, before anything is created.

* **Traps first.** `EXIT/INT/TERM/HUP/PIPE` handlers are armed *before* the first allocation; `cleanup` is idempotent,
  kills the collector group / watchdog / pumps and `rm -rf`s the scratch dir. (SIGPIPE is trapped, not ignored, so the
  collector keeps default SIGPIPE; bash runs the EXIT trap on SIGPIPE death anyway - verified - so the PIPE trap only adds a diag line and exit 141.)
* **Streams (no buffering, NUL-safe).** collector -> `X.fifo` -> `tee --output-error=warn` -> the real fd (sink). `tee`
  also feeds `wc -c` (byte count) and `tail -c1` (last byte, so `[RESULT]` always starts at a line start). Counts come back
  through RDWR-opened FIFOs read with `read -t`. `--output-error=warn` means a failing sink never perturbs the collector:
  the pump keeps draining and counting, and the failure is reported as a *wrapper* error.
* **Tree containment.** Collector launched `setsid` (own session+pgrp, also detaches the tty so `sudo` cannot prompt);
  fallback `set -m` if `setsid` is absent. Timeout = `kill -TERM -- -pgid`, poll 5 s, `kill -KILL -- -pgid`.
* **rc capture (C-01).** `{ wait "$pid"; } 2>/dev/null` followed by `rc=$?` on the very next statement. No `!`, no `if`.
* **Timeout classification (C-02).** A backgrounded watchdog (builtin `read -t` timer) and the wrapper race to `rmdir`
  a **pre-created** `arb` dir. Winner = watchdog -> `status=timeout rc=-`; winner = wrapper -> classify by rc only.
  `timeout` is derived from that single atomic fact and from nothing else. rc 124/137/139 are ordinary `error`.
  Signal contract: **rc is the shell-style wait status (128+N)**; `-` only for timeout and collector-never-ran.
  The watchdog never signals a pgid after the wrapper has claimed the verdict (pgid-recycle safety).
* **OOM.** `dmesg` is root-only here (verified "Operation not permitted") and `/proc/<pid>/status` vanishes at reap, so
  the unprivileged evidence is the kernel `oom_kill` counters sampled before/after: cgroup v2 `memory.events` (precise), else
  `/proc/vmstat` (global, flagged `ambiguous`). Result stays `error rc=137`; a `[WRAPPER-NOTE] code=oom_suspected` goes to the diag channel.
* **Post-exit sweeps.** After the collector's main pid exits: any survivor in its pgrp (straggler) gets TERM/KILL;
  if the pipes still do not hit EOF within 1 s, processes **outside** the tree that hold our FIFOs (setsid escapees)
  are found via `/proc/*/fd` and killed; hard drain bound 10 s (a slow sink is legitimate back-pressure).
* **Reliable driver channel (j).** Three channels, all best-effort, plus the exit code as channel of last resort:
  `ARANUM_DIAG_FD` (driver-owned pipe/file on a *different* FS) -> `$ARANUM_RUN_DIR/wrapper-diag.log` -> stderr.
  Lines: `[WRAPPER-ERROR] collector=<slug> code=<token> detail=<sanitised>`, `[WRAPPER-NOTE] ...`, and one
  `[WRAPPER-META] ... start_utc=<ISO-8601 .mmmZ> end_utc=... clock=<epochrealtime|date-3N|date-s-COARSE>` per run.
* **Exit codes.** 0 = `[RESULT]` emitted and all forwarding/accounting OK (collector failure/timeout is still 0 - it lives in
  the record); 2 = usage/env; 70 = wrapper failure; 128+N = wrapper itself signalled (tree killed, no `[RESULT]`).
* **Clock.** `$EPOCHREALTIME` (bash >= 5.0, no fork) -> `date +%s%3N` -> `date +%s` (1 s, flagged). ISO via `TZ=UTC printf '%(..)T'`.

## 2. Test results (ACTUAL observed)

| Case | Scenario | Observed `[RESULT]` / outcome | Verdict |
|---|---|---|---|
| a | rc=0 | `status=completed rc=0 dur_ms=55 bytes_out=9 bytes_err=9` | PASS |
| b | rc=1 | `status=error rc=1` (real rc survives; C-01) | PASS |
| c | rc=77 | `status=skipped_not_applicable rc=77` | PASS |
| d | rc=124 by choice | `status=error rc=124`, wall 154 ms (budget not consumed; C-02) | PASS |
| e | external `kill -9 $$` | `status=error rc=137`, no `oom_suspected` note | PASS |
| f | external SIGSEGV | `status=error rc=139` | PASS |
| g | 2 s deadline, 10 s sleeper | `status=timeout rc=- dur_ms=2058`, wall 2175 ms, parent+child dead | PASS |
| h | tree: child `sleep 30`, deadline 2 s | `status=timeout rc=-`; parent AND child dead at wrapper exit (P-03) | PASS |
| i | 1 MiB random + NULs out, 64 KiB err, no trailing LF | `bytes_out=1048602 bytes_err=65547`; `cmp` byte-identical both streams; sha256 equal; `[RESULT]` at BOL | PASS |
| j1 | stderr forward ENOSPC (`2>/dev/full`) | `wrapper_exit=70`; `[RESULT]` still correct (`completed`, `bytes_err=9`); `[WRAPPER-ERROR] code=stderr_sink_write_failed detail=tee_rc_1` on driver fd and in run-dir log | PASS |
| j2 | real tmpfs, `nr_inodes` = 2..20 | N<=12 (11 distinct failure points: 9 `mkfifo` + 2 `mkdir`): exit 70, `scratch_alloc_failed`, **collector not run, zero leaked scratch**; N>=13: full success | PASS |
| j3 | tmpfs data blocks 100% full | `wrapper_rc=0 status=completed` (no capture file exists to fail) | PASS |
| k | real cgroup OOM (`systemd-run --user --scope MemoryMax=64M`) | `status=error rc=137`; `oom_suspected detail=evidence:cgroup-memory.events,delta:1`; NOT timeout | PASS |
| l | tree ignores SIGTERM (parent+child) | `timeout rc=-`, wall 7341 ms (2+5 s), both dead via SIGKILL, `sigkill_escalation` note | PASS |
| m | collector path missing | `status=error rc=- dur_ms=0`, exit 0 | PASS |
| n | `ARANUM_RUN_DIR` unset | exit 2, stderr names the var, collector not run | PASS |
| o | wrapper gets SIGTERM mid-run | exit 143, tree dead, scratch removed, no `[RESULT]`, no leaked process | PASS |
| p, v | stdout ends without LF / with NUL | `[RESULT]` still at line start; `bytes_out` excludes the injected LF | PASS |
| q | exits 0 but leaves a bg child holding pipes | child killed, wall 201 ms, no 30 s hang, `stragglers_killed` note | PASS |
| r | `setsid` escapee holding stdout | holder sweep kills it, wall 1353 ms, `escapees_killed n_1` | PASS |
| s | `ARANUM_RESULT_FD` | `[RESULT]` on driver fd; stdout is exactly collector bytes | PASS |
| t | deadline fired, collector then exits 0 itself | `timeout rc=-` (deadline authoritative) | PASS |
| u | `setsid` removed from PATH | `set -m` fallback: `timeout rc=-`, tree dead | PASS |
| w | 200 MB out + 50 MB err concurrent | exact counts, no deadlock, 3.4 s | PASS |
| x | duration swept 0.990-1.030 s across 1 s deadline, 36 runs, 6 parallel | 33 completed / 3 timeout / **0 inconsistent** | PASS |
| y | driver reads stdout 2 s late (back-pressure) | no loss, exact `bytes_out=5242880` | PASS |
| z | wrapper `kill -9`ed (untrappable) | watchdog still kills tree at deadline; pumps self-exit; **1 orphaned `.wrap-*` dir** (residual) | PASS |

Overhead measured: ~90 ms wrapper cost per collector (wall 144 ms vs `dur_ms` 55 ms) -> ~3.5 s across 39 collectors.

## 3. Design decisions: what I tried, what broke, what I kept

1. **Capture files rejected.** The brief's test j assumes a stderr *capture file*. A capture file keeps raw collector output
   (secrets) at rest in the target run dir, grows without bound, and makes ENOSPC hit the *collector*. Streaming through
   FIFOs removes all three. So no capture file exists, and j is tested at the three failure points that do exist
   (j1 forward ENOSPC, j2 scratch inode exhaustion at every allocation point, j3 data blocks full).
2. **Symlink arbitration failed (found by j2).** First version claimed the verdict with `ln -s watchdog $d/verdict`. At
   `nr_inodes=10` the collector ran, then the claim needed a fresh inode and failed: wrapper could not tell if the
   deadline fired. Replaced with pre-created `arb`/`esc` dirs claimed by `rmdir` (atomic, frees an inode instead of using one).
3. **Orphaned timer (found by my own post-run process scan, NOT by the suite).** Watchdog used external `sleep "$tmo"`;
   cleanup SIGKILLs the watchdog subshell, orphaning the `sleep` for up to the full timeout. Fixed with a builtin
   `read -t` timer. Then added an automatic per-case process-leak assertion and **proved it can fail**: mutating the
   wrapper back to `sleep` makes case o FAIL with a leaked pid.
4. Caught in review before first run: `exec 10>&- 2>/dev/null` in cleanup would silence stderr permanently; a
   `( tail | od )` subshell pipeline creates grandchildren cleanup cannot reap (now single `tail -c1` + `read -N1`). (I also
   suspected a closed driver stdout would skip the EXIT trap via SIGPIPE; tested, it does not - bash runs it - so that was a non-issue.)
5. **Drain policy.** First version waited a flat 3 s before touching holders (escapee case = 4.4 s, and a slow sink could
   have been truncated). Now 1 s to EOF, then sweep holders (kills nothing when none), then up to 10 s for the sink.
6. Case x originally passed vacuously (collector always won the race by a few ms); rewritten as a duration sweep and
   now asserts both outcomes were actually seen.
7. A separate "OOM kill vs timeout" signal needs no wrapper-visible signal at all: the verdict is the only source of `timeout`.

## 4. ADR-008 section 2.6 should say...

```text
wrap-collector.sh <slug> <timeout-secs> -- <collector> [args...]
  env: ARANUM_RUN_DIR (required) ARANUM_DIAG_FD (rec.) ARANUM_RESULT_FD (opt.)
  exit: 0 [RESULT] emitted, all forwarding OK | 2 usage/env | 70 wrapper failure | 128+N wrapper signalled
        (a collector error/timeout is exit 0: it is carried by the [RESULT] record)

validate slug ^[a-z0-9][a-z0-9-]*$, timeout > 0; ARANUM_RUN_DIR unset/not writable dir -> stderr diag, exit 2
state init; arm traps EXIT INT TERM HUP PIPE -> cleanup()          # BEFORE any allocation
  cleanup(): [if collector live] TERM/KILL its pgrp; kill watchdog+pumps; close fds; rm -rf $scratch   # idempotent
collector not resolvable -> [RESULT] status=error rc=- dur_ms=0 ; exit 0
scratch = mktemp -d "$ARANUM_RUN_DIR/.wrap-$slug.XXXXXX"        # 0700; NEVER /tmp or $TMPDIR
mkfifo scratch/{out,err}.fifo {out,err}.cnt out.lb {out,err}.n out.lbv wd.fifo ; mkdir scratch/{arb,esc}
  (any alloc failure -> [WRAPPER-ERROR] scratch_alloc_failed on every diag channel; exit 70; collector NOT run)
open RDWR scratch/{out.n,err.n,out.lbv} on fds 10-12                # tiny replies, read with timeout
start readers, then pumps (no shell-variable buffering; NUL-safe):
  wc -c < out.cnt >&10 ; wc -c < err.cnt >&11 ; tail -c1 < out.lb >&12
  tee --output-error=warn out.cnt out.lb < out.fifo           # stdout -> real stdout
  tee --output-error=warn err.cnt        < err.fifo >&2       # stderr -> real stderr
sample oom_kill counters (cgroup-v2 memory.events, /proc/vmstat); t_start = wall ms
setsid <collector> </dev/null >out.fifo 2>err.fifo &  col=$!    # own session+pgrp; fallback: set -m
watchdog (bg subshell): read -t $timeout on wd.fifo (builtin timer, no child process)
    if rmdir scratch/arb succeeds (or fails while arb still exists):          # deadline fired
        kill -TERM -- -col ; poll <=5 s ; kill -KILL -- -col ; rmdir scratch/esc if SIGKILL was needed
    else exit                                                                  # wrapper won
{ wait $col; } 2>/dev/null ; rc=$?          # IMMEDIATELY. no '!' , no 'if'
t_end = wall ms
if   rmdir scratch/arb ; then verdict=collector     # collector beat the deadline
elif [ ! -e scratch/arb ]; then verdict=watchdog    # deadline fired
else verdict=unknown -> ERROR verdict_unavailable (exit 70)
verdict=collector : kill watchdog ; if pgrp still alive -> NOTE stragglers_killed, TERM/KILL pgrp
verdict=watchdog  : wait watchdog (it owns TERM -> 5 s -> KILL)
drain: pumps must hit EOF in 1 s, else kill processes OUTSIDE our tree holding the FIFOs (escapees),
       then allow <=10 s for the sink; else ERROR drain_timeout, kill pumps (exit 70)
tee rc != 0 -> ERROR {stdout,stderr}_sink_write_failed (exit 70; counts + [RESULT] are still produced)
read bytes_out/bytes_err; last byte of stdout != LF (or NUL) -> emit "\n" first (BOL guarantee; not counted)
classify:  verdict==watchdog -> timeout, rc "-"        # ONLY source of 'timeout'
           rc==0 -> completed ; rc==77 -> skipped_not_applicable ; else error, rc = shell-style wait status
           (124, 137, 139 are ordinary 'error'; signals are 128+N; '-' only for timeout / never-ran)
           error && rc==137 && oom_kill counter rose -> NOTE oom_suspected (evidence cgroup|vmstat-ambiguous)
emit one line to ARANUM_RESULT_FD (default stdout), single-space separated, record_version=1:
  [RESULT] collector=<slug> status=<s> rc=<int|-> dur_ms=<n> bytes_out=<n> bytes_err=<n> record_version=1
  write failure -> ERROR result_write_failed (exit 70)
diag channels, all best-effort, any success counts: ARANUM_DIAG_FD, $ARANUM_RUN_DIR/wrapper-diag.log, stderr
  [WRAPPER-ERROR|NOTE] collector=<slug> code=<token> detail=<[A-Za-z0-9._:,/-]{0,200}>
  [WRAPPER-META] ... start_utc=<YYYY-MM-DDTHH:MM:SS.mmmZ> end_utc=... clock=<src>   (diag fd only; not in [RESULT] v1)
exit $wrapper_exit      # trap removes scratch
```

Also required of the ADR text: replace "wrapper ALWAYS exits 0" (it conflicts with C-07); state that the *driver*
logs a non-zero wrapper exit and continues, so the outer composed-payload `exit 0` (bulk-enum-linux.sh:391) is untouched;
use a single space between fields in section 2.3 (the grammar shows two after `rc=`, the printf shows one).

## 5. Residual gaps the ADR must call out as open questions

1. **Signal vs exit code is indistinguishable** in bash: `exit 137` equals SIGKILL. Harmless for classification (both `error`), but rc must be specified as "shell-style wait status".
2. **OOM is evidence, not proof.** No cgroup memory controller -> only the global `/proc/vmstat` counter (ambiguous, could be another process). The v1 grammar has no reason field, so it is a diag-channel NOTE. Adding a `reason=` field means `record_version=2`.
3. **Escapees that `setsid` and do NOT hold our pipes** are untracked. Real containment needs a cgroup/PID namespace (`systemd-run --scope`, `unshare --pid`), which needs privilege or delegation.
4. **Wrapper SIGKILL** (case z): deadline still enforced by the orphaned watchdog, pumps self-exit, but one `.wrap-*` scratch dir is orphaned. Driver must sweep `.wrap-*` at run end.
5. **Back-pressure counts against the deadline** (a collector blocked on a full pipe is "running"), and a sink stalled >10 s after the collector exits loses data and exits 70.
6. **C-04 forgery** is only mitigated, not closed: `ARANUM_RESULT_FD` exists but `run-host-enum.sh` and `report.py` must actually consume it; on the default stdout path `[RESULT]` remains forgeable.
7. Without `ARANUM_DIAG_FD` a wrapper diag is only on stderr and `wrapper-diag.log`: on a genuinely full run-dir FS plus a bad stderr, the exit code alone survives.
8. When stdout does not end in LF, forwarded stdout is collector bytes plus one injected LF; `bytes_out` excludes it.
9. **Portability untested:** bash 4.x, busybox (`date` is 1 s resolution, flagged `date-s-COARSE`), coreutils < 8.24 (no `tee --output-error`: sink failure then SIGPIPEs the collector, still detected via tee rc and exit 70), and non-Linux. Needs `/proc` for the holder sweep and OOM sampling.
10. Not done (out of scope): `##COLLECTOR-CLAIM##` last-line retention (section 2.5); the PowerShell mirror (C-03 timing, process-tree on Windows).
11. Group-kill has a sub-millisecond window between fork and `setsid()`; a wrapper signalled inside it kills by pid only (`pgrp_unverified` note).
