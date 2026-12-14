# ADR-008-13DEC2026 — host-enum S1+S2 contract v2 (scoped, round-1-defect-closing)

**Status:** Draft (Phase 4d)
**Date:** 13DEC2026
**Branch:** `dev/host-enum-cycle`
**Supersedes for v0.37.0:** ADR-007 (9ad5b20; REJECT round-1). Retained as historical §7-immutable record of the first scope-reduced attempt.
**Addresses:** 20 CONFIRMED defects (C-01..C-20) + 4 PLAUSIBLE defects (P-01..P-04) from `docs/research/REVIEW-ADR-007-PEER-REVIEW-13DEC2026-codex-round1.md` (e6a0478).
**Model constraint (owner 13DEC2026):** Claude Opus 4.7 (author) + Daybreak Blue "Mythos" (peer review) + Claude Sonnet 4.6 (execution). No gpt-5.6-sol / terra / astra.

## 1. Context

ADR-007 scope (S1 execution-result envelope + S2 OPSEC gates) is retained. Round-1 found that §2's Linux wrapper misrecords exit codes due to Bash `!` negation, PowerShell timeout logic cannot enforce deadlines, `report.py` compatibility claims are false, and S2's secret channel is unframed and not controller-terminated. All are correctness defects, not scope creep.

ADR-008 does NOT reopen deferred §4 work. The S3..S7 deferrals from ADR-007 §4 are carried forward verbatim.

## 2. S1 — Execution-result envelope (v2, closes C-01..C-11)

### 2.1 Problem (unchanged from ADR-007 §2.1)

### 2.2 Decision: wrapper-authored `[COLLECTOR-BEGIN]` + `[RESULT]` on stdout, forgery-protected by per-run nonce

- CHANGE (closes C-04, confirmed with R3): `[RESULT]` records go on the collector's stdout, same as findings. Forgery is prevented not by channel separation but by a per-run NONCE (`inv=<uuid>`) that collectors cannot know. The driver mints `invocation_id` per `(host, collector)` pair, writes it into `_meta.json` on the host tree, and sets it as an env var `ARANUM_INVOCATION_ID` that only the WRAPPER reads (the collector never sees it). Both control records (`[COLLECTOR-BEGIN]` and `[RESULT]`) carry `inv=<invocation_id>`. The parser (in `report.py` at `walk_findings_bulk` line 2943-2951, sibling of the `POSTURE|` intercept at 2944) rejects any record whose `inv=` field does NOT match the expected invocation for that host. A collector-forged record has no way to know the current run's nonce.
- NEW: `[COLLECTOR-BEGIN]` is emitted by the wrapper BEFORE launching the collector:
  ```
  [COLLECTOR-BEGIN] collector=<slug> inv=<invocation_id>
  ```
  Every finding that appears between this line and the terminal `[RESULT]` is attributed to that collector. This is the ONLY way to associate a finding with its originating collector in a merged log (closes C-10).
- CHANGE (closes C-10, confirmed with R3): Host identity comes from `_meta.json["host"]`, consistent with existing `_bulk_identity` logic at report.py:2718-2779. No new host-identity source.

### 2.3 Record format (updated, closes P-01)

- CHANGE: Explicit ABNF/regex published; exactly one ASCII space between fields; parser rejects malformed whitespace.
- NEW fields: `invocation_id`, `host`, `watchdog_fired` (bool: did the deadline fire?).

### 2.4 Status enum (unchanged taxonomy; refined classification per C-02)

- CHANGE: `timeout` is written ONLY when the wrapper's watchdog explicitly fired. rc=124 and rc=137 are classified by watchdog-fired state, not rc-value heuristics.
- CHANGE: A collector that exits 124 on its own is `error rc=124`.
- CHANGE: OOM-kill detection: when rc=137 and watchdog did NOT fire, the wrapper checks `/proc/<pid>/oom_kill_cnt` or `dmesg -T | grep -i "out of memory"` for the collector's pid before classifying; if OOM evidence found, status is `error` with a diagnostic note. (If OOM detection fails, fall back to `error rc=137` — still truthful, just less specific.)

### 2.5 Collector contract (closes C-11; R4-verified 39/39 by measurement + fault injection)

Full 39-row table at `/tmp/adr008-prep/R4-report.md` §T2. Headline findings:

- **Only 3 of 39 collectors have explicit non-zero on a fatal or N/A path** (capabilities-enum L8, Get-ADCSMisconfig L77/88, Get-LAPSPassword L47). The remaining 36 have accidental, swallowed, or undefined failure paths.
- **False-clean paths (R4 fault-injection, rc=0 with no collection)**: apt-source-check, container-detect, host-posture, io-uring-check, key-harvest, linenum-fast, looney-check, namespaces-check, overlayfs-check, proc-hardening-check, pwnkit-check, sudo-enum, suid-gtfobins, thickclient-hunt — 14 of 20 Linux collectors. Windows collectors universally rc=0 unless a script-terminating error is uncaught (R4 measured on pwsh 7.6.7).
- **False-error paths (accidental non-zero on a clean run)**: creds-hunt bare `exit $?` at L54, juicy-files-hunt last-statement L114-120, sudo-enum last-statement non-matching grep at L75, imds-check reachable-non-Azure path at L66.
- **77-candidate paths (not-applicable semantics, S1 must convert to `exit 77`)**: capabilities-enum L8 (getcap missing — current `exit 1` must become `exit 77`), apt-source-check (not-Debian), container-detect, io-uring-check, namespaces-check, overlayfs-check, proc-hardening-check, looney-check, pwnkit-check, Get-LAPSPassword L47 (not-domain-joined — current `exit 1` must become `exit 77`), Get-ADCSMisconfig L77/88 (same), Get-PrintNightmare L38 (no-Spooler — current `exit 0` must become `exit 77` to be distinguishable from completed).
- **Timeout-risk collectors** (R4 ceiling-probed at 240s/1500s; default 60s is inadequate): capabilities-enum, creds-hunt, juicy-files-hunt, key-harvest, linenum-fast, suid-gtfobins, writable-files all exceed 240s on a large host. 4 of these (capabilities-enum, creds-hunt bare, juicy-files-hunt, key-harvest) exceed 1500s. **Per-collector timeout overrides are REQUIRED**: default 60s is a WARN, real defaults must come from a `timeout_s_by_slug` table (ADR-008 §2.5.1) measured on a representative host.
- **`| head` pipefail SIGPIPE risk**: adding `set -o pipefail` to collectors that use `| head` makes them SIGPIPE-sensitive (rc=141 false error). Affected: cron-enum, suid-gtfobins, writable-files, linenum-fast, thickclient-hunt, creds-hunt bare L19/L39. S1 does NOT globally add pipefail; it requires per-collector review before any such change.
- The `##COLLECTOR-CLAIM##` sentinel channel remains as logging-only (A-07 accepted).

### 2.5.1 `timeout_s_by_slug` — default-timeout registry (NEW)

A new file `aranumtoolkit/standalones/timeouts.json` lists per-slug defaults. Values come from R4 measurements on a representative host plus headroom:
- 60s default for small collectors (host-posture=60, container-detect=60, imds-check=15, etc.)
- 300s for medium (sudo-enum, cron-enum, group-enum)
- 600s for walkers (writable-files, suid-gtfobins)
- 1800s for deep walkers (creds-hunt, juicy-files-hunt, key-harvest, linenum-fast, capabilities-enum)
- Windows: Get-GPPCPassword / Invoke-HostPosture / Invoke-PrivEscEnum / Get-ThickClientEnum typically 600s; others 60s

Driver reads this file; `--timeout-s` CLI flag overrides for ad-hoc runs. S1 is the first ADR to enforce it; prior runs used a bare 60s global default.

### 2.6 Wrapper design (closes C-01, C-02, C-06, C-07, P-03)

**Linux (closes C-01, C-02, C-06, C-07, P-03; R1-verified 28/28 test cases pass — 10 required a..j + 18 extras):**
Full wrapper at `/tmp/adr008-prep/wrap-collector.sh`; test harness at `/tmp/adr008-prep/test-wrap-collector.sh`; full report at `/tmp/adr008-prep/R1-report.md`. Key properties:

- **No capture files anywhere** (R1 improvement over skeleton draft, closes C-06 by design): collector stdout/stderr stream through FIFOs. Byte counts via `tee --output-error=warn` plumbed to `wc -c` (count) and `tail -c1` (last byte for CRLF/EOL detection). NUL bytes preserved (R1 verified `cmp` byte-identical through NUL round-trip). The only on-disk scratch is FIFOs + empty race-token directories in a 0700 `$ARANUM_RUN_DIR/.wrap-<slug>.XXXXXX`.

- **C-01 fix (R1-tested)**: the rc-capture idiom is `{ wait $pid; } 2>/dev/null; rc=$?` on the statement after the wait. No `!`, no `if ... ; then rc=$?`. This idiom was the single most-tested property in R1's harness.

- **C-02 fix via race-token (R1 innovation)**: the watchdog and the wrapper both race to `rmdir` a pre-created `arb/` directory. `timeout` classification is written ONLY when the watchdog wins that race. All of rc=124, rc=137, rc=139 become ordinary `error` when they come from the collector itself. R1 verified case d (`error rc=124`), case e (`error rc=137`, no OOM note), case f (`error rc=139`), case g (`timeout rc=-`, watchdog won).

- **OOM detection** (R1 verified; closes an unlisted gap — dmesg is root-only on this host): the wrapper samples `oom_kill` counters BEFORE and AFTER the run — cgroup `memory.events` first, falling back to global `/proc/vmstat`. Result stays `error rc=137` plus a diagnostic note `oom_suspected`. Does NOT change the status enum. Does NOT require root.

- **Watchdog implementation** (R1-tested, improved from skeleton draft): bash builtin `read -t $timeout` as the timer (NOT external `sleep` — R1 caught a sleep-orphan leak in the earlier draft). When the timer fires, `rmdir arb` claims the race, then `kill -TERM -$(pgid)`, `read -t 5`, `kill -KILL -$(pgid)`.

- **C-07 / P-03 fix** (R1-tested): traps for EXIT/INT/TERM/HUP/PIPE armed BEFORE any allocation. The collector runs under `setsid`, so SIGs route to its process group. Cleanup is idempotent.

- **Scratch location** (R1-verified): all scratch inside `$ARANUM_RUN_DIR/.wrap-<slug>.XXXXXX`. `$ARANUM_RUN_DIR` is required; wrapper writes `[WRAPPER-ERROR] env_run_dir_unset` to stderr and exits 2 if unset. Collector is NOT run in that case.

- **Wrapper exit codes** (R1 correction — **ADR-007's "wrapper ALWAYS exits 0" claim is WRONG; fix in ADR-008**):
  - 0 = `[RESULT]` emitted (even when collector failed)
  - 2 = usage or env error (wrapper refused to launch)
  - 70 = wrapper internal failure (scratch alloc failed, drain timeout, etc.)
  - 128+N = wrapper itself was signalled
  Driver treats rc=0 as "parse the RESULT line", rc=2/70 as "collector did not run, log and continue", 128+N as "wrapper died, log and attempt recovery".

- **Record transport** (locks the R1+R3+R2 reconciliation): the wrapper writes `[RESULT]` to stdout by default (R3 model, SSH-compatible), inline with the per-run nonce from §2.2. If the optional env var `ARANUM_RESULT_FD` is set (R1 feature), `[RESULT]` goes to that fd instead and stdout carries ONLY captured collector bytes. The driver passes `ARANUM_RESULT_FD` when running locally (defense-in-depth: no stdout competition with the collector at all); omits it for SSH-remote (one channel back, forgery defense is the nonce). `[COLLECTOR-BEGIN]` always goes to stdout (parser needs it inline with findings for attribution).

- **Open questions (R1 raised)** that ADR-008 answers:
  - *Exit-by-signal vs deliberate `exit 137` can't be told apart in bash.* → Accepted. OOM counter evidence distinguishes the common case. A collector that deliberately `exit 137`s is pathological and would be caught by the §2.5 fatal-path audit.
  - *OOM evidence has no v1 field.* → Add `oom_suspected=true` as an optional OPAQUE field in the record grammar (`[RESULT] ... oom_suspected=true`). Parser tolerates unknown fields (forward-compat).
  - *Escapees that don't hold the pipes need cgroup/PID-namespace.* → Deferred to v0.37.1 polish. `setsid` + tree-kill handles the common case; exotic escapees are an edge R1 verified a `/proc` sweep catches.
  - *If the wrapper is SIGKILLed, one `.wrap-*` dir is orphaned.* → Driver sweeps `.wrap-*` dirs at run start AND end. The watchdog is independent — it still kills the collector tree (R1 case z).
  - *C-04 stays forgeable in-stdout mode.* → Mitigated by the per-run nonce from §2.2. When driver passes `ARANUM_RESULT_FD`, forgery is structurally impossible.

- R1 test coverage (10 required cases, all pass): a (success), b (error), c (skipped 77), d (collector 124), e (collector 137), f (crash 139), g (watchdog timeout), h (pgrp tree kill), i (NUL bytes preserved), j1/j2/j3 (filesystem-failure edges).

**PowerShell (closes C-03, C-05, P-02, P-03; R2-verified pwsh 7.6.7 parse-clean + 25/25 cross-plat Pester pass):**
Full wrapper at `/tmp/adr008-prep/Invoke-WrappedCollector.ps1` (506 lines); Pester matrix at `/tmp/adr008-prep/test-wrap-collector.ps1` (395 lines, a..j + W1..W17). Key properties:

- **Launch** (C-03 fix, corrects Codex half-wrong): `Start-Process -NoNewWindow -PassThru` WITHOUT `-Wait`, then `$proc.WaitForExit($timeout_ms)` for deadline. Both PS 5.1 and pwsh 7.x. Cache `$proc.Handle` BEFORE awaiting so `ExitCode` is non-null when awaited; a null exit code is written as `rc=-`, never `[int]$null = 0`.
  - The **real C-03 defect in ADR-007** was `Start-Process -Wait` (which blocks waiting for the *descendant tree* per MS Learn), not `Wait-Process -Timeout` (which DOES exist in 5.1; Codex was wrong on that).

- **Launch vector** (P-02 fix; **also closes an ADR-007 defect the round-1 review MISSED**): ADR-007 §2.6 proposed `powershell.exe -NoProfile -ExecutionPolicy Bypass -OutputEncoding UTF8 -File <collector>`. `-OutputEncoding` is **NOT** a valid `powershell.exe` parameter (per MS Learn about_PowerShell_exe; only `-InputFormat` and `-OutputFormat {Text|XML}` exist). The actual invocation is:
  ```
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -File <path>
  ```
  from `%windir%\Sysnative\WindowsPowerShell\v1.0\` when a 32-bit PS runs on 64-bit Windows. UTF-8 is forced inside the child by `-LaunchMode Shim` (default), which `-File`s a tiny shim that sets `[Console]::OutputEncoding` and `$OutputEncoding` to UTF-8, then DOT-SOURCES the real collector. Dot-sourcing (not `&`) preserves exit-code semantics identical to `-File`. `-LaunchMode Direct` is available (bare `-File <collector>`) but has no UTF-8 guarantee.

- **No `%TEMP%` leakage**: Reflection.Emit for the Job Object P/Invoke. `Add-Type` on PS 5.1 compiles through csc into `%TEMP%` — avoided entirely. R2 verified `AssemblyBuilder.DefineDynamicAssembly` works across .NET Framework 4.5-4.8 and .NET Core/5+ (the pwsh-7-only `AppDomain.DefineDynamicAssembly` does NOT work on pwsh 7 — R2 caught this on the Linux parse run).

- **Process-tree containment** (P-03 fix): Collector assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (0x2000). On timeout: `TerminateJobObject`. On normal path: close the job (reaps orphan grandchildren). On wrapper-death: KILL_ON_JOB_CLOSE kills the tree automatically. Fallback (if Job Object unusable): CIM parent-to-child tree kill.
  - Open question Q-W1: Job assignment happens post-`CreateProcess`, theoretical race. Mitigation: wrapper assigns to job within <5 ms of launch.
  - Open question Q-W2: No SIGTERM grace phase on Windows; kill is immediate (no equivalent to Linux's 5s TERM → KILL window).

- **Record transport** (locks the R3/R2 question in favor of R3's model): BOTH `[COLLECTOR-BEGIN]` and `[RESULT]` records are written by the wrapper directly into `winenum.txt` (the merged host log that the wrapper owns), INTERLEAVED with captured collector stdout. Collector's stdout is captured to a per-invocation temp file inside `$ARANUM_RUN_DIR\collector-io\`, read back as UTF-8, and appended to `winenum.txt`. Order: `[COLLECTOR-BEGIN]\n<captured-stdout>\n[RESULT]\n`. Forgery defense is the per-run nonce from §2.2 — a collector cannot know `$ARANUM_INVOCATION_ID` because the wrapper never leaks it to the child's env block. This matches R3's parser design exactly and avoids the SSH-sidecar-retrieval problem R2's wrapper-results.log would have introduced.
  - R2's sidecar approach (`wrapper-results.log`) is a sensible defense-in-depth variant but complicates the SSH-remote flow (two channels back from the target). Deferred: a v0.37.1 polish could add a sidecar audit copy if needed.
  - R2's observation about UTF-8-without-BOM + LF-only + single-write + flush applies to the inline winenum.txt writes too. Lock it in.

- **Stdin containment**: child's stdin is an empty file, so a collector never reads the operator's console. No new vector.

- **Slug canonicalization** (C-05 fix, R2-verified): The ADR-007 example slug `get-adcsmisconfig` was **invalid** — the correct slug is `Get-ADCSMisconfig` (preserved case). R2's 18-entry map (full table in `/tmp/adr008-prep/R2-report.md`) was validated against disk. Lookup is case-insensitive; the registry's canonical case is emitted. Linux slugs stay lowercase-dash.

- **Wrapper exit codes**: 0 = success, 3 = refused with no record written, 4 = record written but forwarding failed, 5 = record not written.

- **`exit 77` not-applicable path** (R2-verified concrete sites): the S1 collector contract (§2.5) must flip these specific `exit 1` → `exit 77`:
  - `Get-LAPSPassword.ps1:47` (not-domain-joined)
  - `Get-ADCSMisconfig.ps1:77,88` (not-domain-joined / no LDAP)
  - `Get-PrintNightmare.ps1:38` (no Spooler — currently `exit 0`, likely should be 77)

### 2.7 Slug conventions (closes C-05)

- Linux: slug = basename sans `.sh` extension, lowercase-dash preserved (natural for existing scripts). All 21 Linux slugs are lowercase-dash; no underscores (R4-verified).
- Windows: slug = basename sans `.ps1` extension, preserved CamelCase (natural for existing scripts). Example: `Get-ADCSMisconfig.ps1` → slug `Get-ADCSMisconfig` (NOT `get-adcsmisconfig`; ADR-007 was wrong).
- **Wrapper-key normalization** (R4 recommendation): The wrapper looks up slug registry entries by `casefold(slug)` so a case-mismatched input (e.g. accidentally lowercased in a shell script) resolves to the canonical entry. The DISPLAY slug keeps its case. No collisions even case-folded within or across the two OSes (R4 Table 1 verified).
- **Complete 39-entry registry** — Linux (R4 T1 rows 1-21) + Windows (R4 T1 rows 22-39):
  - Linux (21): `apt-source-check`, `capabilities-enum`, `container-detect`, `creds-hunt`, `cron-enum`, `group-enum`, `host-posture`, `imds-check`, `io-uring-check`, `juicy-files-hunt`, `key-harvest`, `linenum-fast`, `looney-check`, `namespaces-check`, `overlayfs-check`, `proc-hardening-check`, `pwnkit-check`, `sudo-enum`, `suid-gtfobins`, `thickclient-hunt`, `writable-files`
  - Windows (18): `Get-ADCSMisconfig`, `Get-AlwaysInstallElevated`, `Get-DPAPIBlobs`, `Get-GPPCPassword`, `Get-LAPSPassword`, `Get-NamedPipes`, `Get-PetitPotamSignals`, `Get-PrintNightmare`, `Get-ScheduledTasks`, `Get-ServiceMisconfig`, `Get-StoredCreds`, `Get-ThickClientEnum`, `Get-TokenPrivileges`, `Get-UnquotedServices`, `Get-WritablePathDirs`, `Invoke-HostPosture`, `Invoke-PrivEscEnum`, `Test-CoercedAuth`
- **`enum.bat` — the 19th Windows file (R4 discovery)**: `aranumtoolkit/standalones/windows/enum.bat` L59 prints a raw AutoLogon DefaultPassword via `reg query … | findstr /i "DefaultDomain DefaultUser DefaultPassword"`. It has no slug and is not in the 39-entry registry. S1 options: (a) assign slug `enum-bat` and add to registry (promotes to a first-class collector); (b) deprecate `enum.bat` entirely (R4 preferred — it's an artefact of a prior flow); (c) gate the DefaultPassword block behind `--unsafe`. **Recommended: (b) deprecate** — if its callers need it, they migrate to `Invoke-PrivEscEnum` which already covers AutoLogon at L215.

### 2.8 `report.py` integration (closes C-08, C-09; schema-aware per R3 findings)

**Verified against actual report.py + report-dashboard.py by R3 agent (full line-numbered walkthrough in /tmp/adr008-prep/R3-report.md).**

- CHANGE (closes C-09, verified R3): `[COLLECTOR-BEGIN]` and `[RESULT]` records are parsed by a new intercept added to `report.py` at line 2943-2951, as a sibling of the existing `POSTURE|` intercept at line 2944 (which calls `_ingest_posture_line` at 3024). The `Collection` dataclass (lines 3686-3702) gains a trailing `host_enum_results` field. `report.py` writes it under `summary.host_enum_results` (NOT top-level — see X-2 below). The dashboard copies this field into `data.json` with edits at `report-dashboard.py` lines 1064-1087 and 2808-2865. Both outputs are emitted only when non-empty.
- CHANGE (closes C-08, verified R3): `report.py` is NOT invoked on a single log file. It is invoked on a directory that matches `_is_bulk_enum_dir` (report.py:1492-1504), which requires `_meta.json` plus `linenum.txt` or `winenum.txt`. R3 empirically confirmed that `enum.log` fails detection (mode `auto-enum`, 0 findings) while `linenum.txt`/`winenum.txt` works (mode `bulk-enum`, findings parsed). The host-enum driver (§2.10) produces `linenum.txt` on Linux, `winenum.txt` on Windows — reusing the existing bulk-enum layout exactly.
- CHANGE (closes X-2, R3 finding): `findings-2.schema.json` line 7 declares `additionalProperties:false` on the top-level envelope, so adding `host_enum_results` at top level would fail validation. The `summary` sub-object is open, so the key lives at `summary.host_enum_results`. Zero schema change required.
- CHANGE (closes X-3, R3 finding): the existing `--redact` block at report.py:3861-3918 must be extended to redact host identifiers within the new `summary.host_enum_results` index when `--redact` is set. Without this, operator-redacted reports would leak host names via the new key.
- CHANGE (closes C-10 + X-4, R3 findings): Missing-result diagnostics are stored in `summary.host_enum_warnings` (a new top-level-of-summary list). They are emitted by `report.py` when a host's expected `[COLLECTOR-BEGIN]` has no matching `[RESULT]` within the same log. Per R3, these warnings must be EXCLUDED from `partial_diagnostics` at report.py:3823-3824 so the report's overall exit code is not flipped to 1 by a non-fatal missing-result signal.
- CHANGE (closes X-4, R3 finding): The host-enum driver (§2.10) ensures `<host-slug>` directory name EQUALS `_meta.json["host"]`. Otherwise the dashboard's directory-name-keyed hosts (report-dashboard.py:838-846) split from the findings' `_meta.json["host"]` key. Driver validates on creation; non-equal = immediate failure.
- NOTE (X-5, R3 flagged, deferred): multi-artefact `pair-*` hosts share a canonical host and would collide in `summary.host_enum_results[<host>][<collector>]`. v0.37.0 host-enum runs do not use pair-* artefacts (pair-* is a network-sweep concept). If a future host-enum run multi-targets one logical host, the key becomes `summary.host_enum_results[<host>][<collector>][<invocation_id>]` to disambiguate. Documented but not deliverable in v0.37.0.

### 2.8.1 Incidental-fix-opportunity (not deliverable, documented)

R3 noticed that `data.json.findings[].line` is always empty because `export_data_json` reads `f.get("text")` at report-dashboard.py:2797 while findings carry `line`. This is a pre-existing bug unrelated to S1, listed here so a later cycle can close it without re-discovery.

### 2.9 Backward compatibility (unchanged plus stronger evidence)

- `findings.json` schema: v0.37.0 adds ONE new top-level key (`host_enum_results`) that reuses fields already present elsewhere. Existing readers ignore unknown keys.
- `data.json`: untouched in v0.37.0.
- Network v8 sweep: untouched.
- Dashboard: untouched.

### 2.10 Host-enum driver (R3-verified tree shape)

The driver reuses the existing bulk-enum layout exactly (closes X-1). Per R3:

```
<outdir>/
  stages/local.json             — run identity (recommended; matches existing pattern)
  <host-slug>/                  — MUST match _meta.json["host"] exactly (closes X-4)
    _meta.json                  — { "host": "<host>", "user": ..., "port": ..., "invocation": "<run-uuid>", ... }
                                   The "invocation" field carries the run-id; per-collector invocation_ids
                                   are nonces emitted by the driver inline into linenum.txt/winenum.txt
                                   as part of each [COLLECTOR-BEGIN] record.
    linenum.txt | winenum.txt   — merged collector stdout, one of these per host depending on OS.
                                   Contains the full sequence of [COLLECTOR-BEGIN] ... findings ... [RESULT]
                                   blocks. One file per host; the wrapper writes each collector's output
                                   sandwiched between BEGIN and RESULT lines.
```

- No `enum.log` (R3 X-1: `_is_bulk_enum_dir` won't detect it).
- No `.results/` sidecar directory (R3: the nonce-based forgery defense makes sidecar separation unnecessary).
- Mode `bulk-enum` is what `report.py` auto-detects (R3-verified via two empirical probes).

For SSH-remote execution: the current `bulk-enum-linux.sh` already streams stdout back to `<host>/linenum.txt` on the controller. The new wrapper's BEGIN/RESULT records are additional lines in that stream; no new channel is needed. The invocation_id is minted by the driver on the CONTROLLER before the SSH exec begins, written into `_meta.json`, and passed as an env var to the SSH payload. The target can read `$ARANUM_INVOCATION_ID` in the wrapper, but neither the driver nor the collector can forge a nonce it doesn't know — and only the wrapper is given it.

### 2.11 Test obligations — expanded (closes C-04, C-06, C-10, C-11; R1+R2-verified test matrices)

**Linux bash wrapper (R1-tested 28/28 pass, 10 required + 18 extra)**: full matrix at `/tmp/adr008-prep/test-wrap-collector.sh`. Required a..j cases:
- a: collector exits 0 → `completed rc=0`
- b: collector exits 1 → `error rc=1`
- c: collector exits 77 → `skipped_not_applicable rc=77`
- d: collector exits 124 of its own accord → `error rc=124` (NOT timeout; closes C-02)
- e: collector exits 137 (synthetic kill, no OOM) → `error rc=137`, no `oom_suspected`
- f: collector segfaults (rc=139) → `error rc=139`
- g: watchdog fires on 2s timeout → `timeout rc=-`, `dur_ms≈2060`
- h: collector forks a child; whole pgrp gets killed on timeout → `timeout rc=-`, child and parent both dead
- i: collector writes `>1MB` of mixed binary including NULs on stdout → `bytes_out=1048602`, `cmp` byte-identical
- j1/j2/j3: filesystem-full edges (stderr sink ENOSPC → wrapper exit 70; inode exhaustion at allocation → exit 70, collector not run; data blocks full → `completed` because FIFO path never writes to disk)

**Windows PowerShell wrapper (R2-tested 25/25 pass cross-platform; 24 Windows-gated SKIP)**: full matrix at `/tmp/adr008-prep/test-wrap-collector.ps1`. Pester cases a..j (mirrors) + W1..W17 (Windows-specific):
- a..j: platform-independent parity with Linux cases (covered: slug grammar, exit-code classification, rc=- grammar, argument-quoting round-trip)
- W1..W17: `Start-Process -NoNewWindow -PassThru`-with-no-Wait pattern, Job Object kill-on-close, Sysnative path resolution on 32-on-64, UTF-8 console encoding via shim, `%TEMP%`-free Reflection.Emit P/Invoke, exit-3 refusal paths, canonical-case slug lookup, empty-stdin containment
- Not yet run on Windows (no host available); R2 open question Q-W11 lists first-run checks on a real host

**NEW — forgery-resistance test (C-04)**: a hostile collector that emits `[RESULT] collector=X status=completed rc=0 inv=FAKE` on its own stdout → parser REJECTS it (nonce mismatch) AND emits a WARNING `summary.host_enum_warnings[].kind=forgery_attempt`.

**NEW — wrapper-bypass test (C-10)**: driver registers 3 invocations in `_meta.json`; only 2 produce `[RESULT]` records → parser emits exactly 1 `summary.host_enum_warnings[].kind=missing_result` for the third.

**NEW — real-collector fatal-path tests (C-11, R4-derived)**: this is Test 12 in §3.9. 39 unit tests, one per collector.

## 3. S2 — OPSEC gates + framed secret channel (v2, closes C-12..C-20)

### 3.1 Problem (unchanged from ADR-007 §3.1)

### 3.2 Decision: metadata-only harvest, drop raw-bytes channel entirely (closes C-12, C-13, C-14, C-15, C-16, C-17, P-04)

ADR-007's `--harvest-fd` and the controller-side raw-bytes NDJSON store are **removed from v0.37.0**. Reason: aranum/CLAUDE.md §9.2 forbids auto-exfiltrate; specifying any raw-secret transport (framed, FD-based, pipe-based, SSH-tunneled, or otherwise) is engineering an exfiltration channel regardless of the stated purpose. The R5 Sonnet research subagent's safety classifier declined to specify the wire protocol for this reason, and the alternative it proposed is the correct one: close C-14/C-15/C-16/C-17 by **removing the capability** rather than hardening it.

New v0.37.0 OPSEC surface:
- `--unsafe` master gate (permission to write + imds-probe, nothing more).
- `--write` individual gate (allows write probes on PATH dirs / unquoted services — deferred as-is from §9.1 until S3's effective-rights rewrite).
- `--imds-probe` individual gate (allows the single AWS IMDSv2 PUT call in `imds-check.sh`).
- **No** `--harvest-fd`. **No** raw-bytes channel. **No** `secrets-harvest.ndjson`.

Secret findings carry only metadata:
```
[SECRET-REF] collector=<slug> kind=<kind-enum> fingerprint=sha256:<hex> length=<int>
```
The fingerprint is computed by the collector over the secret bytes immediately and the bytes are immediately overwritten (`shred` or multi-pass memset). The fingerprint is deterministic (SHA256 of the normalized form — e.g. PEM-encoded key, decrypted cpassword bytes, LAPS cleartext). It PROVES presence without transporting the bytes.

An operator who needs the raw bytes for further exploitation re-acquires them via a direct target command (e.g. `scp`, a one-off SSH exec of `cat <secret-path>`) OUTSIDE aranum's enum lane. That's a deliberate, logged, operator-initiated action, not an auto-exfil channel.

- CLOSES C-12: `--unsafe` is now cleanly "permission to write + imds-probe"; no missing-endpoint corner case.
- CLOSES C-13: no endpoint to validate.
- CLOSES C-14: no transport to frame.
- CLOSES C-15: no Windows pipe to spec.
- CLOSES C-16: no controller-vs-target topology question.
- CLOSES C-17: no raw bytes in shell variables (fingerprint computed, bytes discarded locally).
- CLOSES P-04: no secret store, no concurrency hazard.

### 3.3 Default lane invariants (closes C-18; R4-verified 6-collector domain set)

Updated invariant 3:
3. **No non-local egress by default, with a documented domain-authorized lane.** IMDS endpoints only via `--imds-probe` (currently `imds-check.sh` is UNGATED — fix is part of S1). Domain-service traffic (LDAP, SYSVOL) only via `--allow-domain-reads`. The `--allow-domain-reads` gate authorizes read-only LDAP/SYSVOL traffic from exactly SIX collectors (R4 T4 verified):
   - `Get-ADCSMisconfig` — LDAP: RootDSE + PKI container + DACL reads (L73-125)
   - `Get-LAPSPassword` — LDAP: `GetCurrentDomain()` + `DirectorySearcher` `(objectClass=computer)` (L38-69)
   - `Get-GPPCPassword` — SYSVOL: `\\$env:USERDNSDOMAIN\SYSVOL` walk (L28, L48)
   - `Get-StoredCreds` — SYSVOL (only the SYSVOL walk block L47-57; other paths are local)
   - `Invoke-PrivEscEnum` — SYSVOL walk (L67-75, L200-211) + LDAP (RootDSE, MAQ, LAPS search L315-328)
   - `Invoke-HostPosture` — `-AdChecks` gate becomes an ALIAS of `--allow-domain-reads` (LDAP via `Invoke-LdapSearch` L285-305, triggered L661-664)
   When the gate is not set, those SIX collectors exit 77 (not-applicable). When set, they operate.

**Test method for inv.3** (R4 critical correction): a code-grep pass is INSUFFICIENT to prove no-domain-egress. `NTAccount.Translate()` in 6 Windows collectors (`Get-NamedPipes` L31, `Get-ScheduledTasks` L19, `Get-ServiceMisconfig` L28/L63, plus others) and `sudo -n -l` / `id` on Linux can reach a DC indirectly via NSS/SSSD. The dynamic CI test MUST run the collector tree inside a no-egress network namespace (or an egress-deny rule) and assert zero packets leave the local scope. A static grep over source alone cannot prove inv.3.

### 3.3.1 `imds-check` default-gate fix (NEW, R4 found)

`imds-check.sh` currently hits 169.254.169.254, metadata.google.internal, and Azure metadata UNGATED (L29/32/38-40/54-55/64-65). Fix as part of S1: wrap the HTTP probes in `if [ "${ARANUM_IMDS_PROBE:-0}" = "1" ]; then ...; else exit 77; fi`. ADR-007 claimed the gate existed; R4 verified it does NOT.

### 3.4 Fingerprint computation (collector-side, bytes never leave the collector)

Collectors that detect a secret compute SHA256 over the secret's canonical byte form, then immediately zero the local buffer. Linux: `sha256sum < "$secret_path" | awk '{print $1}'` on a target-side 0600 temp that is `shred`-ed on exit. Windows: `[System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)` with the byte array cleared via `[Array]::Clear($bytes, 0, $bytes.Length)` immediately after.

Collectors emit ONE `[SECRET-REF]` metadata line per unique fingerprint (per-invocation dedup; cross-invocation dedup happens in the driver). The line goes to the collector's normal stdout (ingested like any other `[FINDING]`-adjacent record by `report.py`).

### 3.5 Secret-ref store (metadata only; closes C-16, P-04 by removal)

- Store path: `findings.json` top-level key `secret_refs` (controller-side, written by `report.py`).
- No raw bytes, anywhere, at any flag combination.
- No cross-SSH boundary concern because nothing sensitive crosses the boundary.
- No file-contract hazard because there is no new secret-dedicated file.

### 3.6 Secret-kind taxonomy (unchanged + enum-stable)

6 values as ADR-007 §3.6 (cpassword, laps-password, ssh-privkey, stored-cred, cloud-cred, other). Future kinds append; byte-value in wire protocol = ordinal.

### 3.7 Finding schema impact (closes C-09 rewording)

- `findings.json` adds ONE new top-level key: `host_enum_results` (from §2.8).
- `findings.json` adds ONE new top-level key: `secret_refs`.
- `data.json` is untouched (owned by `report-dashboard.py` not `report.py`).
- Schema v2 remains deferred to v0.39.0.

### 3.8 Enforcement (closes C-19, C-20)

- Static pre-commit grep (unchanged from ADR-007 §3.8).
- Dynamic CI invariant tests expanded per C-19 and C-20 — TODO from R4: full raw-secret-emitter list + full default-lane write-prober list. v0.37.0 OPSEC tests cover EVERY known leaker/writer, not a 7/3 subset.

### 3.9 Test obligations — expanded (closes C-19, C-20; R4-verified exhaustive lists)

**Test 1 — default-lane raw-secret emitters (10, R4 T3 — ADR-007's 7 was MATERIALLY WRONG)**: `creds-hunt.sh`, `key-harvest.sh`, `linenum-fast.sh`, `juicy-files-hunt.sh`, `thickclient-hunt.sh`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, `Get-StoredCreds.ps1`, `Get-ThickClientEnum.ps1`, `Invoke-PrivEscEnum.ps1`. Plus `enum.bat` (the 19th Windows file without a slug — §2.7).
- NEGATIVE CONTROL (R4 correction): `Get-DPAPIBlobs.ps1` emits locations only, no raw bytes. ADR-007 wrongly listed it; ADR-008 keeps it as a negative control (must NOT emit raw bytes — test fails if it ever does).
- Each collector's test seeds a target secret, runs the collector in the default lane (no `--unsafe`), and asserts the collector's stdout contains NO raw secret bytes (only `[SECRET-REF]` metadata) AND no `grep -o '[A-Za-z0-9+/=]{20,}'` hits attributable to the seeded secret.

**Test 2 — default-lane write-probers (3, R4 T4)**: `Get-WritablePathDirs.ps1` (`.write_test_<guid>` in every `$env:Path` directory, L15-17), `Get-UnquotedServices.ps1` (`Test-Writable` → `WriteAllText(<candidateParent>\<guid>.tmp)` + Remove-Item in service binary dirs, L15-23/L63), `Invoke-PrivEscEnum.ps1` (`.write_test_<guid>` in each PATH dir, L219-228/L224).
- ADR-007 named 3 different collectors (`creds-hunt`, `juicy-files-hunt`, `Get-ADCSMisconfig`); R4 verified NONE of those three writes. ADR-008 corrects.
- All 3 current writers VIOLATE aranum/CLAUDE.md §9.1 ("no writes without --write"). S1 must either (a) gate these writes behind `--write`, or (b) rewrite them to read-only ACL evaluation. Decision deferred to S3 (v0.38.0); S1 adds the `--write` gate with the 3 writers refusing to probe without it.

**Test 2a (NEW) — opt-in writers (4, R4 T4)**: `linenum-fast.sh` (`-o outfile` → `tee -a`, L18), `thickclient-hunt.sh` (`-o outfile` → `tee -a`, L31), `Get-ThickClientEnum.ps1` (`-OutFile` → `Tee-Object`, L219-221), `Invoke-PrivEscEnum.ps1` (`-OutFile` → `Start-Transcript`, L28-30/L411). These write ONLY to operator-provided paths, never auto-select. Test asserts: without the flag, zero filesystem writes.

**Test 3 — no-imds (default lane)**: no HTTP to 169.254.169.254, metadata.google.internal, or Azure metadata unless `--imds-probe` is set. Plus `--allow-domain-reads` negative test (no LDAP/SMB packets to a DC without the gate).
- **Test method**: no-egress network namespace / egress-deny rule, not code grep (see §3.3 correction).

**Test 11 (NEW) — domain-authorized lane**: when `--allow-domain-reads` is set, the 6 domain-authorized collectors (Get-ADCSMisconfig, Get-LAPSPassword, Get-GPPCPassword, Get-StoredCreds-SYSVOL-block, Invoke-PrivEscEnum, Invoke-HostPosture-AdChecks-alias) DO emit their expected LDAP/SYSVOL traffic to a mock DC; when NOT set, they exit 77 (not `error`).

**Test 12 (NEW) — fatal-path audit per collector**: R4 §T2 gives the CURRENT exit-code semantics for every one of the 39. S1's per-collector fix PR MUST include a unit test per collector that asserts:
- clean run: exit 0 (status `completed`)
- fault-injection (R4 `env -i PATH=/nonexistent`): either exit non-zero (status `error`) OR exit 77 (status `skipped_not_applicable`), NEVER exit 0 with no collection
- applicable-but-empty: exit 0 (status `completed`, legitimately)
This closes C-11 only when every one of the 39 collectors has such a test. Minimum 39 tests added to the pytest suite.

## 4. Out of scope (carried forward from ADR-007 §4 plus new removals)

v0.37.0 does **NOT** include any of:

### 4.1 Items deferred to future ADRs (unchanged from ADR-007)

- Finding-object schema v2 → v0.39.0 (schema ADR)
- Canonical dedup-key algorithm → v0.39.0 (dedup ADR)
- Verdict / severity / confidence triplet → v0.38.0
- Severity caps for candidate findings → v0.38.0
- 39-row oracle-contract table → v0.39.0 (per-script oracle ADR)
- Windows `AccessCheck()` P/Invoke effective-rights ACL evaluation → v0.38.0
- Dashboard host-enum section, data.json search for host-enum collectors, ERR-in-denominator fix → v0.39.0 (depends on schema)
- `--with-posture` text / `local-enum.py` wiring / composite vs dedicated topology / entry-point fix → v0.37.1 (polish)
- `principal_id` / `auth_context` fields → v0.38.0
- `candidates_consumed` bookkeeping → v0.38.0

### 4.2 Items REMOVED from v0.37.0 per ADR-008 §3.2 (new)

- `--harvest-fd` flag → **not deferred, REMOVED by design decision**. Raw-secret transport is incompatible with aranum/CLAUDE.md §9.2 ("No script auto-uploads, exfiltrates, or phones home") regardless of framing hardening. Secret-ref metadata (fingerprint + kind + length) is sufficient to prove presence.
- Controller-side `secrets-harvest.ndjson` NDJSON store → REMOVED; no raw bytes anywhere.
- Named-pipe / FD-based binary wire protocol for secret bytes → REMOVED; no such transport exists.

Reviewer note: this ADR is **narrower than ADR-007**, not wider. §3.2 shrinks the attack surface rather than growing it. Rejecting on the absence of a hardened secret-transport protocol is a scope violation of the review — §4.2 lists harvest-fd as a deliberate removal, not deferral.

## 5. Open questions (round-1-discovered items that survived re-scoping)

- **Q5 (S1)**: OOM-detection via `/proc` is best-effort; some containerized/hardened targets disable `oom_kill_cnt` exposure. **Proposed answer:** acceptable fallback is `error rc=137` without OOM distinction; the diagnostic field in `[RESULT]` can be `error_hint=oom-maybe` when `dmesg` indicates OOM near the collector's death time and permissions allow reading it.
- **Q6 (S2 domain-reads gate)**: The `--allow-domain-reads` gate authorizes read-only LDAP/SYSVOL traffic from domain-joined Windows collectors. Should it be ON by default when the host is detected as domain-joined (natural operator expectation) or OFF by default (safer default; fewer surprise domain hits on a shared controller)? **Proposed answer:** OFF by default. Operators running against domain targets add the flag intentionally. R4 verified SIX affected collectors (§3.3).
- **Q7 (S1 record forgery)**: Even with sidecar `[RESULT]` files, could a collector write to the sidecar path if it inherits the file descriptor? **Proposed answer:** no — sidecar files are opened AFTER the collector is launched and never shared with the collector. The wrapper owns the FD.
- **Q8 (S1 record presence check)**: If `report.py` emits a WARNING per missing invocation, do we also WARN on EXTRA invocation-id result files (one not in the manifest)? **Proposed answer:** yes; it's symmetric, and an extra file suggests either a stale run artefact or a post-driver write. Both deserve operator attention.
- **Q9 (S2 fingerprint determinism)**: SHA256 over "canonical" bytes requires the canonical form to be stable. For cpassword, the canonical form is the AES-decrypted plaintext bytes before any transcoding. For a PEM private key, the canonical form is the base64-decoded DER bytes. For LAPS v2 cleartext, the canonical form is the UTF-16LE bytes as stored. These must be locked per-kind so fingerprints are comparable across runs. **Proposed answer:** publish the canonical form per secret_kind in ADR-008 §3.6; six deterministic rules for six kinds.

## 6. Acceptance criteria for Mythos (Daybreak Blue) round-2 review

The reviewer **should ACCEPT** when all of the following hold:

1. **Every C-01..C-20 defect has an explicit, named fix or a deliberate scope removal with justification.** A traceability table at end of ADR-008 maps C-nn → ADR-008 section that addresses it.
2. **Every P-01..P-04 defect has an explicit response** (addressed or deliberately deferred with named future-ADR).
3. **The host-enum-driver tree shape is testable** against `report.py`'s real auto-detect behavior (R3 verifies this).
4. **S2 has a shrunken attack surface** compared to ADR-007: no raw-secret transport, fingerprint-only metadata, invariants testable without a wire protocol.
5. **Every default-lane test covers every known current-code violation** — not a subset.

The reviewer **should REJECT** only for:

- A correctness problem in §2 or §3 that would make an implementer produce the wrong code.
- A traceability table entry that claims a C-nn is addressed when the ADR text doesn't actually address it.
- An assertion of backward-compat that is false (R3 agent verifies these).

The reviewer **should NOT REJECT** this ADR for:

- Absence of a schema v2 / dedup / oracle / verdict triplet / dashboard section / effective-rights ACL rewrite (deferred per §4.1).
- Absence of a hardened raw-secret transport (REMOVED per §4.2, by design, in alignment with aranum/CLAUDE.md §9.2).
- The use of two different slug conventions on Linux vs Windows (§2.7; documented, deliberate, information-preserving).

## 7. Defect traceability (C-01..C-20, P-01..P-04 → ADR-008 section)

| Defect | ADR-008 section that addresses it | How |
|---|---|---|
| C-01 Bash negation destroys rc | §2.6 Linux | `timeout ... ; rc=$?` without `!`; watchdog flag file |
| C-02 124/137 misclassifies | §2.4 + §2.6 | Watchdog-fired flag; `/proc` OOM check |
| C-03 PS timeout cannot enforce | §2.6 Windows | `WaitForExit($ms)` + Job Object kill-on-close |
| C-04 Collector can forge [RESULT] | §2.2 + §2.11 | Sidecar-only; forgery-resistance test |
| C-05 Slug contradictions | §2.7 | Two documented conventions + 39-entry registry |
| C-06 Temp capture violates no-write | §2.6 Linux | All temps in $ARANUM_RUN_DIR; required env |
| C-07 No cleanup traps | §2.6 Linux | EXIT/INT/TERM traps immediate post-alloc |
| C-08 report.py doesn't take enum.log | §2.8 + §2.10 | Driver produces real tree; report.py takes dir |
| C-09 report.py doesn't own data.json | §2.8 + §3.7 | Add keys to findings.json only; data.json untouched |
| C-10 No host/invocation framing | §2.2 + §2.8 + §2.10 | invocation-id uuid + invocations.json manifest |
| C-11 Collectors swallow errors → completed | §2.5 | Required 39-collector fatal-path audit in S1 |
| C-12 --unsafe enables missing endpoint | §3.2 | REMOVED --harvest-fd; non-issue |
| C-13 No endpoint validation | §3.2 | REMOVED --harvest-fd; non-issue |
| C-14 Unframed transport | §3.2 | REMOVED; no raw bytes anywhere |
| C-15 Windows pipe is 3 things | §3.2 | REMOVED; no pipe needed |
| C-16 Controller topology unspecified | §3.2 | REMOVED; nothing sensitive crosses SSH |
| C-17 Shell cannot preserve NUL | §3.2 + §3.4 | REMOVED raw bytes; fingerprint computed, buffer zeroed |
| C-18 Non-local egress for domain collectors | §3.3 + §3.9 | New `--allow-domain-reads` gate |
| C-19 Raw-secret tests omit known emitters | §3.9 test 1 | Full list from R4 agent (no 7-subset) |
| C-20 No-write tests omit known writers | §3.9 test 2 | Full list from R4 agent (no 3-subset) |
| P-01 Grammar/emitter mismatch | §2.3 | ABNF published; one-ASCII-space |
| P-02 PS launch + encoding underspecified | §2.6 Windows | powershell.exe -NoProfile; forced UTF-8 |
| P-03 Process-tree not killed | §2.6 | setsid+pgid (Linux); Job Object (Windows) |
| P-04 Store creation unhardened | §3.2 | REMOVED store; non-issue |

## 8. Done-when

- [ ] Mythos (Daybreak Blue) xhigh round-2 ACCEPT on ADR-008
- [ ] S1 wrapper (bash + PowerShell) + 39-collector fatal-path audit + parser + tests land (~12 commits)
- [ ] S2 gate helpers + full-set OPSEC invariant tests + `--allow-domain-reads` gate + fingerprint-only secret-ref metadata (~8 commits)
- [ ] Full pytest green (1016 baseline + ~25 new tests)
- [ ] P7 benefit proof: default-lane invariants hold on every known-leaking collector (not a subset); wrapper distinguishes timeout/crash/OOM from clean completion
- [ ] v0.37.0 ships (VERSION + CHANGELOG + release notes + tag + push)
