# PLAN-007 Phase 5 — execution brief rev3 (Sonnet subagents)

**Date:** 14DEC2026
**Branch:** `dev/host-enum-cycle`
**Governing contract:** ADR-008 (f7e1536) + ADDENDUM-01 (f40daf4) + ADDENDUM-02 (this cycle)
**Prereq gate:** Mythos (Daybreak Blue) round-3 ACCEPT on the three-document contract
**Target version:** v0.37.0
**Supersedes:** PLAN-007 P5 brief rev2 (9f21285)

## Routing

Per 13DEC2026 owner directive: **Opus + Mythos + Sonnet only.** No gpt-5.6-sol / terra / astra / fable.

- **Author (me):** Opus 4.7
- **Peer review:** Mythos (Daybreak Blue) `gpt-daybreak-blue-latest` via `/llm-bridge codex` file-handoff, `--sandbox workspace-write`
- **Execution:** Sonnet 5 subagents, one Conventional Commit per subagent task

## Delta from rev2 → rev3

| Change | Driver |
|---|---|
| S1-C1 extended with §3.1 full-ABNF BEGIN + RESULT emit + §3.3 narrow env-scrub (preserve `ARANUM_IMDS_PROBE` and `ARANUM_ALLOW_DOMAIN_READS`) + §3.9-6 `--host` CLI arg | ADDENDUM-02 §3.1, §3.3, §3.9-1/§3.9-2 |
| S1-C3 extended with §3.1 ABNF + §3.3 narrow scrub + §3.2 single-FileStream sidecar + §3.9-3 CREATE_SUSPENDED plumbing + §3.9-4 test hook + §3.9-6 `--host` | ADDENDUM-02 §3.1, §3.2, §3.3, §3.9-3, §3.9-4 |
| S1-C6 split into C6a (8 Linux N/A), C6b (4 Linux false-error), C6c (1 Linux capability) | ADDENDUM-02 §3.9-5 |
| Old S1-C8 split into C7 (3 Windows N/A) + C6c (above) | ADDENDUM-02 §3.9-8 |
| S1-C9 (manifest mint) gains §3.7 extended host-slug construction with reserved-name rejection + status update from sidecar RESULT, not wrapper exit | ADDENDUM-02 §3.7, §3.9-7 |
| S1-C10 report.py parser now reads two Windows files (sidecar + findings) joined on `inv=` per §3.2 | ADDENDUM-02 §3.2 |
| S1-C13 driver gains explicit `local-enum.py` path + flag plumbing per §3.9-6 | ADDENDUM-02 §3.9-6 |
| S2-C15 `Get-StoredCreds` edit now uses split code shape per §3.8 | ADDENDUM-02 §3.8 |
| New S2-R sprint: 14 silencer commits + 1 redact-helper commit, lands BEFORE invariant test | ADDENDUM-02 §3.5 |
| S2-20 invariant test renumbered to S2-32 (after the 15 S2-R commits) | — |
| Rev2 S2-16, S2-17 (fingerprint channel) DROPPED — not in v0.37.0 | ADDENDUM-01 §2.1 |
| Platform-split egress tests (Linux netns + Windows VM) replace single egress test | ADDENDUM-02 §3.4 |

Total: **32 commits** (rev2 was 18; +14 silencer, +3 split-commit granularity, −3 fingerprint).

## Commit sequence

Each item is a single Conventional Commit per aranum CLAUDE.md §3 (`<type>(<scope>): <subject>` + body + `Refs:` footer). Every item lands with its CHANGELOG `[Unreleased]` update in the same commit. Sonnet subagents receive this brief + the ADR trio + the referenced R1/R2/R3/R4 prototype files; no design judgement by Sonnet — ambiguity routes back to Opus.

### S1 — Execution-result envelope (14 commits)

**C1. `feat(linux)`:** port R1 prototype to `aranumtoolkit/standalones/wrap-collector.sh` **THEN APPLY**:
- ADDENDUM-02 §3.1 BEGIN record: emit `[COLLECTOR-BEGIN] collector=<slug> inv=<uuid> host=<host> ts=<iso8601Z>` (none of these fields are in the R1 prototype — add them).
- §3.1 full RESULT record fields: `collector`, `status`, `rc` (with `-` for timeout / launch-failure), `dur_ms`, `bytes_out`, `bytes_err`, `inv`, `record_version=1`, conditional `watchdog_fired`, optional `oom_suspected`.
- §3.3 narrow env-scrub: `env -i PATH=... HOME=$ARANUM_VALIDATED_HOME LANG=C.UTF-8 LC_ALL=C.UTF-8 USER=... SHELL=... ${ARANUM_IMDS_PROBE:+ARANUM_IMDS_PROBE=...} ${ARANUM_ALLOW_DOMAIN_READS:+ARANUM_ALLOW_DOMAIN_READS=...} "${cmd[@]}"`.
- §3.3 `ARANUM_VALIDATED_HOME`: validate original `$HOME` (exists / dir / owner-UID matches / readable); fall back to `/tmp` with diagnostic on failure.
- §3.9-6 `--host <host>` CLI arg (required) feeding `host=` in BEGIN; `ARANUM_WRAPPER_HOST` env var accepted as fallback and then scrubbed.
- Scrub set: `ARANUM_INVOCATION_ID`, `ARANUM_RESULT_FD`, `ARANUM_DIAG_FD`, `ARANUM_RUN_DIR`, `ARANUM_WRAPPER_HOST`.
- Open `linenum.txt` ONCE at wrapper start: `exec 3>>"$ARANUM_RUN_DIR/<slug>/linenum.txt"`; redirect child stdout `>&3`.
- Boundary line `--- collector=<slug> inv=<uuid> ---` written directly to findings stream before child spawn.
- Sidecar `wrapper-results.log` opened once with its own FD; BEGIN/RESULT written there, never via re-open.
- Make executable (0755).

**C2. `test(linux)`:** port R1's 28-case suite to `tests/standalones/test_wrap_collector.sh`, adapt for the new BEGIN record + full RESULT fields + env-scrub list + `--host` arg. Add 6 new cases:
- `t29_begin_record_emitted`
- `t30_rc_dash_on_timeout`
- `t31_rc_dash_on_exec_failure`
- `t32_env_scrub_preserves_gate_vars` (seed `ARANUM_IMDS_PROBE=1`; assert child env contains it)
- `t33_env_scrub_removes_control_plane_vars` (seed all 5; assert child env has none)
- `t34_host_arg_binds_begin_record` (pass `--host foo.example.com`; assert BEGIN carries `host=foo.example.com`)
- `t35_home_validation_fallback` (seed an invalid HOME; assert fallback to `/tmp` + diagnostic emitted).

Pytest wrapper `tests/standalones/test_wrap_collector.py` parses the `[TAP]` output. All 34 cases GREEN before this commit lands.

**C3. `feat(windows)`:** port R2 prototype to `aranumtoolkit/standalones/Invoke-WrappedCollector.ps1` **THEN APPLY**:
- ADDENDUM-02 §3.1 BEGIN + §3.1 full RESULT (same field set as Linux).
- §3.2 single-FileStream sidecar: `New-Object IO.FileStream($path, Append, Write, Read)` → `StreamWriter` with `UTF8Encoding($false)` + `AutoFlush=$true`, held for wrapper lifetime, closed on exit via `try/finally` `.Dispose()`.
- §3.2 boundary-line `--- collector=X inv=Y ---` written to `winenum.txt` via short-lived `[IO.File]::AppendAllText` BEFORE child spawn; child stdout redirected into a second long-lived `FileStream` on `winenum.txt`.
- §3.3 narrow env-scrub: start from `[System.Environment]::GetEnvironmentVariables()`, `.Remove()` the 5 control-plane names, preserve `ARANUM_IMDS_PROBE`, `ARANUM_ALLOW_DOMAIN_READS` (and all other vars).
- §3.9-3 CreateProcessW plumbing (replaces R2's `Start-Process`):
  - P/Invoke `CreateProcessW`, `AssignProcessToJobObject`, `ResumeThread`, `CloseHandle`, `WaitForSingleObject`, `GetExitCodeProcess`, `SetHandleInformation`, `CreatePipe`.
  - `STARTUPINFOW` + `PROCESS_INFORMATION` structs `[StructLayout(Sequential)]`.
  - Flags: `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_BREAKAWAY_FROM_JOB`.
  - Env block: UTF-16 double-NUL terminated `char[]`.
  - Redirected handles: `CreatePipe` → `SetHandleInformation(HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)` on child-end → `STARTUPINFOW.hStdOutput`/`hStdError`.
  - Sequence: `CreateProcessW(CREATE_SUSPENDED)` → `AssignProcessToJobObject` → emit `child-suspended inv=<uuid>` diagnostic to sidecar → `ResumeThread` → `WaitForSingleObject(timeout_ms)`.
- §3.9-6 `-Host <host>` param (required).
- Default `-LaunchMode Shim` retained (no behavior change for existing callers).

**C4. `test(windows)`:** port R2's Pester matrix + add Windows-specific cases:
- `t_begin_record` (BEGIN emitted per §3.1).
- `t_rc_dash_on_timeout` + `t_rc_dash_on_launch_failure`.
- `t_env_scrub_preserves_gate_vars` + `t_env_scrub_removes_control_plane` (parent-side verification via wrapper diagnostics).
- `t_child_suspended_before_resume` (§3.9-4 hook): assert sidecar line `child-suspended inv=<uuid>` precedes `[RESULT] ... inv=<uuid>`; confirm Suspended ThreadState at the moment the diagnostic fired.
- `t_single_filestream_sidecar` (open the file-handle table during the wrapper's lifetime; confirm sidecar handle is open exactly once).
- `t_boundary_line_before_child` (findings stream has `--- collector=X inv=Y ---` before any child output).
- `t_create_breakaway_from_job` (child inherits exactly one job object).
Pytest shim `tests/standalones/test_wrap_collector_ps.py` runs `pwsh -File` on the Pester harness; SKIP (reason=pwsh-missing) on hosts without pwsh — never silent.

**C5. `feat(repo)`:** `aranumtoolkit/standalones/timeouts.json` — 39-entry per-slug default timeouts table per ADR-008 §2.5.1. Loader + per-timeout unit test `tests/unit/test_timeouts.py`.

**C6a. `fix(linux)`:** 8 N/A paths flipped to `exit 77` (ADDENDUM-02 §3.9-5). Scripts: `apt-source-check.sh`, `container-detect.sh`, `io-uring-check.sh`, `namespaces-check.sh`, `overlayfs-check.sh`, `proc-hardening-check.sh`, `looney-check.sh`, `pwnkit-check.sh`. Per-script test asserting `rc == 77` on N/A path.

**C6b. `fix(linux)`:** 4 false-error paths → explicit `exit 0` / `exit 77` (ADDENDUM-02 §3.9-5). Scripts: `creds-hunt.sh:54`, `juicy-files-hunt.sh:114-120`, `sudo-enum.sh:75`, `imds-check.sh:66`. Per-script test.

**C6c. `fix(linux)`:** `capabilities-enum.sh:8` `exit 1` → `exit 77` on missing `getcap` (ADDENDUM-02 §3.9-5). Unit test.

**C7. `fix(windows)`:** 3 Windows N/A paths → `exit 77` (ADDENDUM-02 §3.9-5). Scripts: `Get-LAPSPassword.ps1:47`, `Get-ADCSMisconfig.ps1:77,88`, `Get-PrintNightmare.ps1:38`. Per-script test.

**C9. `feat(network)`:** `aranumtoolkit/network/local-enum.py` (driver) changes:
- §3.7 extended host-slug construction (`make_host_slug()` helper); emit `summary.host_enum_warnings[]` with `host_slug_invalid` on reserved/degenerate; continue the sweep.
- Mint per-collector `invocation_id = uuid.uuid4()`; write to `_meta.json["invocations"][]` as `{host, collector, invocation_id, status: "pending"}` BEFORE wrapper spawn.
- Pass `--host <host>` and `ARANUM_INVOCATION_ID=<uuid>` to wrapper spawn environment.
- `.wrap-*` dir sweep at run-start AND run-end (R1 R1 reco).
- Post-wrapper-exit: §3.9-7 status update from sidecar RESULT, not from wrapper exit-code:
  - Parse `wrapper-results.log` for `[RESULT] … inv=<id>` for each pending invocation.
  - On found: `status = result.status`.
  - On missing + wrapper rc≠0: `status = "error"`, `wrapper_crashed = true`.
  - On missing + wrapper rc==0: `status = "error"`, `missing_result = true`.
  - `watchdog_fired=true` set ONLY from RESULT's own field.

**C10. `feat(network)`:** `report.py` parser intercept at L2943-2951 — recognize §3.1 ABNF BEGIN + RESULT. For Windows hosts, join across `wrapper-results.log` (control records) + `winenum.txt` (findings segmented by boundary lines); for Linux, single `linenum.txt`. Reject records with mismatched/missing `inv=` or `inv=` absent from `_meta.json["invocations"][]`. Attach attributions to findings. Emit `summary.host_enum_results` (R3 sibling-of-POSTURE pattern).

**C11. `feat(network)`:** `report.py` emit `summary.host_enum_warnings[]` for `missing_result`, `forged_result` (inv not in manifest), `duplicate_begin`, `orphan_result`, `host_slug_invalid` conditions. EXCLUDE from `partial_diagnostics` at L3823-3824 (R3 X-2 finding). Extend `--redact` block at L3861-3918 to redact host identifiers in the new keys.

**C12. `feat(network)`:** `report-dashboard.py` edits at L1064-1087 + L2808-2865 — copy `summary.host_enum_results` into `data.json` only when non-empty. No new top-level keys. Golden-fixture test.

**C13. `feat(repo)`:** CLI flag plumbing in `aranumtoolkit/network/local-enum.py`:
- Parse `--unsafe`, `--write`, `--imds-probe`, `--allow-domain-reads`.
- `--imds-probe` → `env["ARANUM_IMDS_PROBE"] = "1"` for wrapper spawn.
- `--allow-domain-reads` → `env["ARANUM_ALLOW_DOMAIN_READS"] = "1"`.
- `--write` → `env["ARANUM_WRITE_ENABLED"] = "1"`.
- `--unsafe` master gate: required alongside any of the above. CLI parser rejects `--imds-probe` / `--write` / `--allow-domain-reads` without `--unsafe` (exit 2, usage text).
- Help text + CHANGELOG.

**C14. `chore(windows)`:** delete `enum.bat`; migrate any caller to `Invoke-PrivEscEnum` (already covers AutoLogon at L215). CHANGELOG under `Removed`.

### S2 — OPSEC gates (5 commits, no fingerprint channel)

**C15. `sec(linux)`:** `imds-check.sh` wraps all IMDS HTTP probes behind `[ "$ARANUM_IMDS_PROBE" = "1" ] || exit 77` (ADR-008 §3.3.1 — currently UNGATED). Default lane: `exit 77` with diagnostic. Unit test (default = exit 77; with `ARANUM_IMDS_PROBE=1` in a netns = probes attempted).

**C16. `sec(windows)`:** gate 6 Windows domain-reach collectors behind `$env:ARANUM_ALLOW_DOMAIN_READS -eq "1"` (ADDENDUM-02 §3.8 code shape for the split):
- `Get-ADCSMisconfig.ps1` — LDAP/SYSVOL block gated.
- `Get-LAPSPassword.ps1` — LDAP block gated.
- `Get-GPPCPassword.ps1` — SYSVOL block gated.
- `Get-StoredCreds.ps1` **split-code shape** (§3.8): SYSVOL block gated (L47-57 pattern); LOCAL GPP cache block (`C:\ProgramData\Microsoft\Group Policy\History`) unconditional.
- `Invoke-PrivEscEnum.ps1`: SYSVOL walk at L198-211 gated; LDAP ADSI at L306-329 gated. `Get-SysvolRoot` helper at L67-75 unchanged.
- `Invoke-HostPosture.ps1` at L27-30: rename `-AdChecks` → `-AllowDomainReads`, retain `-AdChecks` deprecated alias for one release; update dispatcher L818-830, NA emitter L659-667.

Per-script test: without the env var, LDAP/SYSVOL paths emit `exit 77` or the NA-block; with the env var, they attempt the operation.

**C17. `sec(windows)`:** gate 3 default-lane WRITE probers behind `$env:ARANUM_WRITE_ENABLED -eq "1"`:
- `Get-WritablePathDirs.ps1:15-17` (`.write_test_<guid>` probe in every `$env:Path` dir) — without gate, infer read-only writability from ACL (`Get-Acl`), do NOT touch disk.
- `Get-UnquotedServices.ps1` `Test-Writable` at L15-23 + call at L63 — same treatment.
- `Invoke-PrivEscEnum.ps1:219-228` — same PATH-dir write probe, same treatment.

Per-script test: without gate, confirm ZERO writes (process tracing or fixture-dir mtime unchanged); with gate, writes attempted.

### S2-R — Raw-secret silencer sprint (15 commits — ADDENDUM-02 §3.5)

**C18. `feat(repo)`:** `standalones/_lib/redact.sh` (POSIX sed `obfuscate_secrets()` helper) + `standalones/_lib/redact.ps1` (PowerShell `obfuscate_secrets` filter). Patterns per ADDENDUM-02 §3.5:
- `[A-Za-z0-9+/=]{20,}` → `[REDACTED]`
- `cpassword="[^"]+"` → `cpassword="[REDACTED]"`
- `<AdmPwd>[^<]+</AdmPwd>` → `<AdmPwd>[REDACTED]</AdmPwd>`
- `AKIA[0-9A-Z]{16}` → `[REDACTED-AWS]`
- `AIza[0-9A-Za-z_\-]{35}` → `[REDACTED-GOOGLE]`
- `ghp_[A-Za-z0-9]{36}` → `[REDACTED-GITHUB]`
- `xoxb-[A-Za-z0-9\-]+` → `[REDACTED-SLACK]`
- `(?i)password[":=\s]+\S+` → `password=[REDACTED]`

Unit tests covering each pattern + an allowlist for well-known public hashes (bootstrap SSH known_hosts, well-known base64 placeholders).

**C19..C32. `sec(linux|windows)` (14 commits — one per raw-secret emitter):**

| # | Commit scope | Target |
|---|---|---|
| C19 | `sec(linux): redact creds-hunt output` | `creds-hunt.sh` → pipe raw emit through `obfuscate_secrets` |
| C20 | `sec(linux): redact key-harvest output` | `key-harvest.sh` → pipe through `obfuscate_secrets` |
| C21 | `sec(linux): redact linenum-fast output` | `linenum-fast.sh` → pipe through `obfuscate_secrets` |
| C22 | `sec(linux): redact juicy-files-hunt output` | `juicy-files-hunt.sh` → pipe through `obfuscate_secrets` |
| C23 | `sec(linux): redact thickclient-hunt output` | `thickclient-hunt.sh` → pipe through `obfuscate_secrets` |
| C24 | `sec(linux): finding-trigger cron-enum` | `cron-enum.sh:6-26` → option (b): emit `[FINDING] cron-secret-shaped file=<path> digest=<sha256> matches=<n>` instead of raw `cat` |
| C25 | `sec(linux): finding-trigger sudo-enum` | `sudo-enum.sh:50-55` → option (b): emit `[FINDING] sudo-policy-secret-shaped user=<u> matches=<n>` instead of raw `sudo -l` |
| C26 | `sec(windows): redact Get-GPPCPassword` | `Get-GPPCPassword.ps1` → pipe raw emit through `obfuscate_secrets` |
| C27 | `sec(windows): redact Get-LAPSPassword` | `Get-LAPSPassword.ps1` → pipe through `obfuscate_secrets` |
| C28 | `sec(windows): redact Get-StoredCreds` | `Get-StoredCreds.ps1` (both SYSVOL + local-cache blocks) → pipe through `obfuscate_secrets` |
| C29 | `sec(windows): redact Get-ThickClientEnum` | `Get-ThickClientEnum.ps1` → pipe through `obfuscate_secrets` |
| C30 | `sec(windows): redact Invoke-PrivEscEnum` | `Invoke-PrivEscEnum.ps1` → pipe through `obfuscate_secrets` |
| C31 | `sec(windows): finding-trigger Get-ScheduledTasks` | `Get-ScheduledTasks.ps1:33-56` → option (b): emit `[FINDING] task-args-secret-shaped TaskPath=<p> matches=<n>` instead of raw `Format-List` |
| C32 | `sec(windows): finding-trigger Get-UnquotedServices` | `Get-UnquotedServices.ps1:57-59` → keep unquoted-path finding; redact PathName args via `obfuscate_secrets` |

Each silencer commit ships:
- The edited emitter.
- A `tests/sec/test_<name>.{sh|ps1}` that seeds a known secret into a fixture, runs the emitter, asserts the seeded secret value does NOT appear in stdout AND entropy grep `[A-Za-z0-9+/=]{20,}` matches zero non-allowlisted strings.
- CHANGELOG entry under `Security`.

### S2 invariant test (1 commit — renumbered to C33)

**C33. `test(repo)`:** full OPSEC invariant suite at `tests/opsec/`:
- **test 1 — raw-secret shutout:** All 14 raw-secret emitters emit NO raw bytes in default lane (iterate over `_SCRIPTS` list; re-run each with seeded secret; assert `grep -c '<seeded-secret>' == 0`).
- **test 2 — default-lane write refusal:** The 3 default-write probers refuse to probe without `--write` (write-probe fixture dir mtime unchanged).
- **test 2a — opt-in writer silence:** The 4 opt-in writers write ZERO files without their `-o`/`-OutFile` flag.
- **test 3-linux — Linux no-egress:** `tests/opsec/egress_linux.py` runs 21 Linux collectors in `aranum-noeg` netns; default lane = 0 attempts at DNS/LDAP/SMB/IMDS/forbidden-port counters.
- **test 3-windows — Windows no-egress:** `tests/opsec/egress_windows.ps1` runs 18 Windows collectors in `winvm` fixture; default lane = 0 attempts; SKIP (reason=winvm-fixture-missing) on hosts without libvirt+QEMU/KVM.
- **test 11-a — `--imds-probe` positive:** `ARANUM_IMDS_PROBE=1` lane in netns → IMDS counter > 0.
- **test 11-b — `--allow-domain-reads` positive:** `ARANUM_ALLOW_DOMAIN_READS=1` lane → LDAP/SMB attempts tolerated for the 6 collectors.
- **test 12 — fatal-path per collector:** 39 tests (one per collector) from R4 T2/T3/T4 asserting fatal paths return ADR-008 §3.9-prescribed rc.

## P6 regression + new-behavior tests

After the 32 commits land:
- Full pytest green: baseline 1016 tests + new tests from each S1/S2/S2-R/C33 commit (~70 new tests target).
- No GitHub CI — run locally per memory `no-github-ci-local-unit-tests-only`.
- Record result in dated artefact `docs/research/REGRESSION-v0.37.0-14DEC2026.md`.

## P7 benefit proof

- Wrapper distinguishes `timeout` vs `error-rc137-OOM` vs `error-rc137-synthetic` on a real target — reuse R1 test harness cases e + z. Report in `docs/research/BENEFIT-PROOF-v0.37.0-14DEC2026.md`.
- Seeded-bug catch rate: seed one secret into a fixture target for each of the 14 raw-secret emitters; run pre-patch (git stash the silencer commits) and post-patch; assert seeded secret escapes in ≥1 emitter pre-patch and in ZERO post-patch.

## P8 ship

- VERSION bump: 0.36.31 → 0.37.0.
- CHANGELOG: roll `[Unreleased]` → `[v0.37.0] — 2026-12-DD`.
- Release notes: `docs/release-notes/RELEASE-NOTES-v0.37.0-DDDEC2026.md` per repo convention.
- Tag + push.

## Sonnet routing per commit

Each commit above is one Sonnet subagent task. Sonnet receives:

1. Commit number from this brief (e.g. `P5-C17`).
2. ADR + ADDENDUM section references for the change.
3. Research artefact pointers (R1/R2/R3/R4 + any `docs/research/ADR-008-prototypes-13DEC2026/*` file).
4. Per-collector line numbers from R4 T2.
5. Instruction to produce ONE Conventional Commit, run the per-commit unit test, surface rc.
6. Explicit prohibition on design judgement — ambiguity → surface to Opus.

## Open before P5 can start

- **Mythos round-3 ACCEPT** on ADR-008 + ADDENDUM-01 + ADDENDUM-02. If REJECT, ADDENDUM-03 is drafted; this brief is §7-immutable and corrections flow into rev4.
- The `--write` vs `AccessCheck()`-based read-only inference decision for S2 commits 17 remains a v0.38.0 S3 item. v0.37.0 ships the gate.
- Platform-split egress test fixtures (`tests/opsec/egress_linux.py` + `tests/fixtures/winvm/`) provisioned locally; CI gating OUT OF SCOPE.
