# PLAN-007 Phase 5 — execution brief for Sonnet subagents (rev2)

**Date:** 14DEC2026
**Branch:** `dev/host-enum-cycle`
**Governing ADR:** ADR-008 (f7e1536) as amended by ADR-008 ADDENDUM-01-14DEC2026-mythos-round1-defect-closure
**Governing research:** ADR-008 R1..R4 artefacts (116aa51)
**Prereq gate:** Mythos (Daybreak Blue) round-2 ACCEPT on ADR-008 + ADDENDUM-01
**Target version:** v0.37.0
**Supersedes:** `PLAN-007-P5-EXECUTION-BRIEF-13DEC2026-sonnet-subagent-sequencing.md` (rev1 is retained §7-immutable as the dated artefact; rev2 is the binding plan from 14DEC2026 forward)

## Change summary vs rev1

- **Dropped** old S2 commits 16 and 17 (Linux + Windows fingerprint channels). Fingerprint-only secret-ref channel is DEFERRED to v0.38.0 per ADDENDUM-01 §2.1 — closes M-11 (OPSEC §9.1), M-12 (canonicalization), Q-04 (offline password verifier).
- **Changed** old S2 commit 15 (6 domain-reach collectors) to subcheck-level gating per ADDENDUM-01 §3.7. Four composites no longer exit 77 wholesale; local enumeration is preserved.
- **Changed** old S2 commit 19 (enum.bat deprecation) to deletion per ADDENDUM-01 §3.9.
- **Changed** old S2 commit 20 (OPSEC invariant suite) to drop fingerprint tests, add egress-mock test per ADDENDUM-01 §3.8, add `invocations[]` validation test, add dual-path parser test for Linux `linenum.txt` + Windows `wrapper-results.log`.
- **Enhanced** S1 commit 9 to populate `_meta.json["invocations"]` manifest per ADDENDUM-01 §3.3.
- **Enhanced** S1 commits 10-11 to use `summary.host_enum_results` + `summary.host_enum_warnings` per ADDENDUM-01 §3.6 (no top-level keys).
- **Enhanced** S1 commits 1 and 3 to env-scrub the collector environment per ADDENDUM-01 §3.2.
- **Enhanced** S1 commit 3 to keep the R2 **sidecar** evidence path (`wrapper-results.log`) per ADDENDUM-01 §3.5 — no direct `winenum.txt` block writes in v0.37.0.
- All `aranumtoolkit/standalones/` paths corrected to `standalones/` per ADDENDUM-01 §3.11.
- New total: **18 commits** (12 S1 + 6 S2).

## Routing

Per owner directive: **Opus + Mythos + Sonnet only.** No gpt-5.6-sol / terra / astra / fable.
- **Author (me):** Opus 4.7
- **Peer review:** Mythos (Daybreak Blue) `gpt-daybreak-blue-latest` via codex CLI, `--sandbox workspace-write`
- **Execution:** Sonnet 4.6 subagents, one per S1/S2 work-item

## Sonnet execution brief — commit sequence (18 commits target)

Each item is a **single Conventional Commit** per aranum/CLAUDE.md §3.
One logical change per commit. Every item lands with its CHANGELOG `[Unreleased]` update in the same commit.

### S1 — Execution-result envelope (12 commits)

1. **feat(linux)**: port R1's tested `wrap-collector.sh` to `standalones/wrap-collector.sh`. Make executable (0755). Start from the R1 prototype at `docs/research/ADR-008-prototypes-13DEC2026/wrap-collector.sh`, then APPLY the env-scrub pattern from ADDENDUM-01 §3.2: launch collector via `setsid env -i PATH="$ARANUM_SAFE_PATH" HOME=/tmp LANG=C.UTF-8 "${cmd[@]}" 0</dev/null 1>"$STDOUT_FIFO" 2>"$STDERR_FIFO" &`. The child environment is scrubbed of all `ARANUM_*` variables. Wrapper emits BEGIN per ADDENDUM-01 §3.1 ABNF before fork; emits RESULT after join. Remove any `ARANUM_RESULT_FD` paths.

2. **test(linux)**: port R1's 28-case test suite to `tests/standalones/test_wrap_collector.sh` + pytest wrapper `tests/standalones/test_wrap_collector.py`. Add 3 new cases: (a) child cannot read `ARANUM_INVOCATION_ID` from its environment; (b) a child writing a forged `[RESULT] ... inv=<FAKE_UUID>` is rejected by the parser (invocation not in `_meta.json["invocations"]`); (c) BEGIN record matches ADDENDUM-01 §3.1 ABNF grammar exactly. Full matrix green (28 original + 3 new = 31 cases) before this commit lands.

3. **feat(windows)**: port R2's tested `Invoke-WrappedCollector.ps1` to `standalones/Invoke-WrappedCollector.ps1`. Keep `-LaunchMode Shim` default. Start from the R2 prototype at `docs/research/ADR-008-prototypes-13DEC2026/Invoke-WrappedCollector.ps1`, then APPLY: (a) env-scrub per ADDENDUM-01 §3.2 (`$psi.EnvironmentVariables.Clear()`, then re-add non-`ARANUM_*` vars); (b) `CREATE_SUSPENDED`/`AssignProcessToJobObject`/`ResumeThread` sequence per ADDENDUM-01 §3.13; (c) keep the **sidecar** evidence path `wrapper-results.log` under `$ARANUM_RUN_DIR\<host-slug>\` per ADDENDUM-01 §3.5 (NO direct `winenum.txt` block writes); (d) emit BEGIN + captured stdout + RESULT as a serialized block per block atomic write with advisory file lock.

4. **test(windows)**: port R2's Pester matrix to `tests/standalones/test_wrap_collector.ps1`; pytest shim `tests/standalones/test_wrap_collector_ps.py` that `pwsh -File`s the Pester runner (if pwsh present) or SKIPs. Add tests: (a) child env does NOT contain `ARANUM_INVOCATION_ID`; (b) `CREATE_SUSPENDED` path confirmed via `Get-Process | Where-Object { $_.Id -eq $childPid } | Select-Object -ExpandProperty Threads | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }` before `ResumeThread` is called; (c) BEGIN record matches ADDENDUM-01 §3.1 ABNF.

5. **feat(repo)**: `standalones/timeouts.json` — per-slug default timeouts from ADR-008 §2.5.1. Full 39-entry table. Document the "policy ceiling" semantics per ADDENDUM-01 §3.15 (1800 s = slowest-measured + 20% headroom, floor 1800 s; `watchdog_fired=true` + `status=timeout` is expected, not a regression). Loader + tests at `tests/unit/test_timeouts.py`.

6. **fix(linux)**: convert false-clean `exit 0` paths to `exit 77` in the 8 Linux collectors flagged in ADR-008 §2.5:
   - `apt-source-check.sh` (not-Debian), `container-detect.sh`, `io-uring-check.sh`, `namespaces-check.sh`, `overlayfs-check.sh`, `proc-hardening-check.sh`, `looney-check.sh`, `pwnkit-check.sh`.
   Add unit test per collector asserting rc=77 (not rc=0).

7. **fix(linux)**: convert false-error `exit $?` / last-statement rc in 4 Linux collectors:
   - `creds-hunt.sh` L54 (`exit $?` → explicit `exit 0`), `juicy-files-hunt.sh` L114-120 (explicit `exit 0` at end), `sudo-enum.sh` L75 (explicit `exit 0` at end), `imds-check.sh` L66 (explicit `exit 0` after the probe or `exit 77` on not-applicable).

8. **fix(windows)**: flip `exit 1` → `exit 77` on not-applicable paths:
   - `Get-LAPSPassword.ps1:47` (not-domain-joined)
   - `Get-ADCSMisconfig.ps1:77,88` (not-domain-joined / no LDAP)
   - `Get-PrintNightmare.ps1:38` (no Spooler — `exit 0` → `exit 77`)
   - `capabilities-enum.sh:8` (getcap missing — `exit 1` → `exit 77`)

9. **feat(network)**: driver changes in `aranumtoolkit/network/local-enum.py` (or whichever driver runs bulk host-enum). Normative per ADDENDUM-01 §3.3:
   - Mint uuid4 `invocation_id` for each (host, collector) pair the driver intends to run.
   - Populate `_meta.json["invocations"]` array with one entry per pair, initial `status="pending"`, `watchdog_fired=false`.
   - Also populate `_meta.json["host_slug"]` with `urllib.parse.quote(host, safe='')` per ADDENDUM-01 §3.14; keep `_meta.json["host"]` as original.
   - Pass `ARANUM_INVOCATION_ID` as env to the wrapper (wrapper scrubs it before forking child, per commit 1 / 3).
   - After each wrapper exits, driver updates the corresponding `invocations[]` entry's `status` and `watchdog_fired`.
   - Driver sweeps `.wrap-*` dirs at run start AND end (R1 recommendation).

10. **feat(network)**: `report.py` parser intercept at line 2943-2951. Per ADDENDUM-01 §3.1 + §3.3 + §3.5:
    - Recognize BEGIN and RESULT records matching the §3.1 ABNF grammar exactly. Reject records with unknown fields or wrong order.
    - Parser reads BOTH `linenum.txt` (Linux) AND `wrapper-results.log` (Windows) as evidence sources; `_is_bulk_enum_dir` adds `wrapper-results.log` sibling-check.
    - Validate every BEGIN and RESULT `inv=` against `_meta.json["invocations"]`.
    - Emit `summary.host_enum_results` (NOT top-level) with per-host per-collector result objects. Attach attributions to findings via sibling-of-POSTURE intercept pattern at 2944.

11. **feat(network)**: `report.py` emit `summary.host_enum_warnings` (NOT top-level) per ADDENDUM-01 §3.3 + §3.6. Warning kinds:
    - `missing_begin` — `invocations[]` entry exists, no BEGIN record found
    - `missing_result` — BEGIN record found, no RESULT record found
    - `unknown_invocation` — BEGIN or RESULT whose `inv=` is NOT in `invocations[]` (forgery canary)
    - `extra_result` — more than one RESULT for a single `inv=`
    Also: EXCLUDE `summary.host_enum_warnings` from `partial_diagnostics` at 3823-3824 (R3 X-2 finding; else exit code flips to 1). Extend `--redact` block at 3861-3918 to redact host identifiers in the new `summary.host_enum_*` keys.

12. **feat(network)**: `report-dashboard.py` edits at 1064-1087 + 2808-2865 per ADDENDUM-01 §3.6. Copy `summary.host_enum_results` into `data.json` only if non-empty. No new top-level keys. Dashboard model gains a `host_enum_results` field; existing behavior otherwise unchanged. Test with a golden fixture.

### S2 — OPSEC gates (6 commits)

13. **feat(repo)**: add `--unsafe` / `--write` / `--imds-probe` / `--allow-domain-reads` to `aranumtoolkit/network/driver.sh` (or wherever the flags are owned). CLI parser + help text + CHANGELOG. No `--enable-fingerprint` flag (deferred to v0.38.0).

14. **sec(linux)**: wrap the IMDS probes in `imds-check.sh` behind `ARANUM_IMDS_PROBE=1` (ADR-008 §3.3.1 — currently UNGATED). Default lane: exit 77.

15. **sec(windows)**: implement subcheck-level gating per ADDENDUM-01 §3.7:
    - `Get-ADCSMisconfig` — whole-collector gate behind `ARANUM_ALLOW_DOMAIN_READS=1`; exit 77 without the flag (LDAP-dominant).
    - `Get-LAPSPassword` — whole-collector gate behind `ARANUM_ALLOW_DOMAIN_READS=1`; exit 77 without the flag (LDAP-dominant).
    - `Get-GPPCPassword` — **gate the SYSVOL block ONLY**; the **local Group Policy History cache** scan (`$env:ProgramData\Microsoft\Group Policy\History`) still runs. Collector exits 0 if local cache enumerated, 77 if NOT domain-joined AND no local cache.
    - `Get-StoredCreds` — **gate the SYSVOL walk (lines 47-57) ONLY**; local credential sources (Credential Manager, DPAPI, registry, LSA, browser stores) still run. Collector exits 0 unless all local sources are also inapplicable.
    - `Invoke-PrivEscEnum` — **gate the SYSVOL (lines 67-75, 200-211) AND LDAP (lines 315-328) blocks ONLY**; all other local priv-esc checks still run. Collector exits 0.
    - `Invoke-HostPosture` — rename existing `-AdChecks` param to `-AllowDomainReads` (old name retained as alias for v0.37.0, removed in v0.38.0). Gate the AD subchecks only; local posture checks still run. Collector exits 0 and emits `NA` for gated subchecks.
    Unit test per collector asserts correct behavior in both default and `--allow-domain-reads` lanes.

16. **sec(windows)**: gate the 3 default-lane WRITE probers behind `--write`:
    - `Get-WritablePathDirs.ps1:15-17` (`.write_test_<guid>` in every $env:Path dir)
    - `Get-UnquotedServices.ps1` `Test-Writable` at L15-23 + call at L63
    - `Invoke-PrivEscEnum.ps1:219-228` (same pattern in each PATH dir)
    Without `--write`, these exit 77 or skip the write-probe path and report read-only inference.

17. **chore(windows)**: **DELETE** `standalones/windows/enum.bat` per ADDENDUM-01 §3.9. Migrate any caller to `Invoke-PrivEscEnum` (already covers AutoLogon at L215). CHANGELOG under `Removed`. If any test or doc references `enum.bat`, update to `Invoke-PrivEscEnum`.

18. **test(repo)**: full OPSEC invariant suite at `tests/opsec/`:
    - **test 1 (updated):** all **12** raw-secret emitters (per ADDENDUM-01 §3.9) emit NO raw bytes in default lane. 12 emitters = original 10 + `cron-enum.sh` + `Get-ScheduledTasks.ps1`. Uses `grep -Eo '[A-Za-z0-9+/=]{20,}'` (extended mode, NOT basic). Negative control: `Get-DPAPIBlobs.ps1` still emits SHA256 metadata (expected).
    - **test 2:** the 3 default-write probers refuse to probe without `--write` (ADR-008 §3.9 test 2).
    - **test 2a:** the 4 opt-in writers write ZERO files without their `-o`/`-OutFile` flag (§3.9 test 2a).
    - **test 3 (changed per ADDENDUM-01 §3.8):** egress test via mock DNS/LDAP/SMB/IMDS endpoints inside a network namespace. Assert `attempt_count == 0` across each mock endpoint for each of the **39 collectors** in the default lane. Secondary `tcpdump` outside the namespace retained as backup.
    - **test 11:** `--allow-domain-reads` positive test — the 6 gated collectors (per ADDENDUM-01 §3.7) emit the expected LDAP/SYSVOL traffic to the mock endpoints.
    - **test 15 (new):** `_meta.json["invocations"]` validation — parser correctly classifies `missing_begin`, `missing_result`, `unknown_invocation`, `extra_result` cases. Fixture: a bulk-enum tree with each condition seeded.
    - **test 16 (new):** dual-path parser — `_is_bulk_enum_dir` accepts both `_meta.json`+`linenum.txt` (Linux) and `_meta.json`+`wrapper-results.log` (Windows) trees; ABNF grammar is enforced in both.
    - **test 17 (new):** no `[SECRET-REF]` lines in any emitter output across all 12 emitters, default OR `--unsafe` lanes. Confirms v0.37.0 ships no fingerprint channel (per ADDENDUM-01 §2.1).

## P6 regression + new-behavior tests

After the 18 commits land:
- Full pytest green: baseline 1016 tests + new tests from each S1/S2 commit (~30 new tests target: 3 wrap-collector.sh env-scrub + 3 Pester env-scrub + 10 collector exit-code + 6 subcheck-gate + 1 enum.bat removal + 7 OPSEC invariant tests).
- No GitHub CI — run locally per memory `no-github-ci-local-unit-tests-only`.
- Record result in a dated artefact under `docs/research/REGRESSION-v0.37.0-DDDEC2026.md`.

**P6 gate:** Mythos round-2 ACCEPT on ADR-008 + ADDENDUM-01 MUST land before P5 execution begins. If round-2 REJECTs, a new ADDENDUM-02 (not ADR-009) is required.

## P7 benefit proof

Measure:
1. **Wrapper distinguishes `timeout` vs `error-rc137-OOM` vs `error-rc137-synthetic`** on a real target — use the R1 test harness's case e + z.
2. **Pre-fix raw-secret leak → post-fix NO leak, no fingerprint replacement.** Seed a secret into one of the 12 emitters, confirm raw-secret bytes reach stdout pre-fix, confirm raw-secret bytes do NOT reach stdout post-fix, AND confirm no `[SECRET-REF]` line references the secret (fingerprint channel is deferred, not shipped).
3. **Forgery canary:** inject a child that writes `[RESULT] ... inv=<fake-uuid>` to stdout. Confirm parser emits `summary.host_enum_warnings[]` with `kind="unknown_invocation"` and the finding is attributed correctly, not to the fake inv.

## P8 ship

- VERSION bump: 0.36.31 → 0.37.0
- CHANGELOG: roll `[Unreleased]` into `[v0.37.0] — 2026-12-DD`
- Release notes: `docs/release-notes/RELEASE-NOTES-v0.37.0-DDDEC2026.md` with the §3 convention. Note scope reduction: fingerprint-only secret-ref channel deferred to v0.38.0.
- Tag + push

## Sonnet routing per commit

Each commit above is a single Sonnet subagent task. Sonnet receives:
1. The exact commit number from this brief (e.g. "P5-C7").
2. The ADR-008 section reference AND the ADDENDUM-01 section reference (both are authoritative; ADDENDUM-01 overrides ADR-008 on all points cited in its §§2 and 3).
3. The research artefact (R1 bash prototype, R2 PS prototype, R3 line numbers, R4 T2/T3/T4 rows) that gives the ground truth.
4. The per-collector line numbers from R4 T2 for the collector changes.
5. Instruction to produce ONE conventional commit, run the per-commit unit test, and surface rc.

Sonnet never makes design judgement — this brief is the plan, and the ADR + ADDENDUM is the contract. Any ambiguity → surface to Opus, don't guess.

## Open before P5 can start

- **Mythos round-2 ACCEPT on ADR-008 + ADDENDUM-01.** If REJECT, a round-3 addendum (ADR-008 ADDENDUM-02) is required before P5 begins. ADR-009 is NOT the path per owner's 16NOV2026 "failure is a design problem to hack" directive.
- The `--write` vs read-only decision for S2 commit 16 remains a v0.38.0 S3 conversation (the right long-term fix is ACL evaluation via `AccessCheck()`). v0.37.0 ships the gate; v0.38.0 S3 replaces the write-probe path.
- The **fingerprint-only secret-ref channel** is DEFERRED to v0.38.0 per ADDENDUM-01 §2.1. v0.37.0 ships with no `[SECRET-REF]` channel.
- The **universal fatal-path test** is DEFERRED to v0.38.0 S3 per ADDENDUM-01 §2.2. v0.37.0 relies on R4's inventory as ground truth.
- **Direct in-band Windows `winenum.txt` writes** are DEFERRED to v0.38.0 pending measured atomicity proof per ADDENDUM-01 §3.5. v0.37.0 ships the R2 sidecar path (`wrapper-results.log`).
- The **`/proc` sweep for process-group escapees** is DEFERRED to v0.38.0 per ADDENDUM-01 §3.10. v0.37.0 claims only common process-group reap, not unconditional containment.
