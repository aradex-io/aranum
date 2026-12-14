# PLAN-007 Phase 5 — execution brief for Sonnet subagents

**Date:** 13DEC2026
**Branch:** `dev/host-enum-cycle`
**Governing ADR:** ADR-008 (f7e1536) + ADR-008 research artefacts (116aa51)
**Prereq gate:** Mythos (Daybreak Blue) round-2 ACCEPT on ADR-008
**Target version:** v0.37.0

## Routing

Per 13DEC2026 owner directive: **Opus + Mythos + Sonnet only.** No gpt-5.6-sol / terra / astra / fable.
- **Author (me):** Opus 4.7
- **Peer review:** Mythos (Daybreak Blue) `gpt-daybreak-blue-latest` via codex CLI, `--sandbox workspace-write` (NOT read-only — ADR-007 round-1 hit that trap)
- **Execution:** Sonnet 4.6 subagents, one per S1/S2 work-item

## Sonnet execution brief — commit sequence (20 commits target)

Each item is a **single Conventional Commit** per aranum/CLAUDE.md §3.
One logical change per commit. Every item lands with its CHANGELOG `[Unreleased]` update in the same commit.

### S1 — Execution-result envelope (12 commits)

1. **feat(linux)**: port R1's tested `wrap-collector.sh` to `aranumtoolkit/standalones/wrap-collector.sh`. Make executable (0755). Match the R1 prototype exactly; the prototype has 28/28 test cases. Copy the R1 prototype from `docs/research/ADR-008-prototypes-13DEC2026/wrap-collector.sh`.
2. **test(linux)**: port R1's 28-case test suite to `tests/standalones/test_wrap_collector.sh` + a pytest wrapper `tests/standalones/test_wrap_collector.py` that invokes the bash suite and parses its `[TAP]` output. Full matrix green before this commit lands.
3. **feat(windows)**: port R2's tested `Invoke-WrappedCollector.ps1` to `aranumtoolkit/standalones/Invoke-WrappedCollector.ps1`. Keep `-LaunchMode Shim` default. Copy the R2 prototype from `docs/research/ADR-008-prototypes-13DEC2026/Invoke-WrappedCollector.ps1`.
4. **test(windows)**: port R2's Pester matrix to `tests/standalones/test_wrap_collector.ps1`; add a pytest shim `tests/standalones/test_wrap_collector_ps.py` that `pwsh -File`s the Pester runner (if pwsh present) or SKIPs.
5. **feat(repo)**: `aranumtoolkit/standalones/timeouts.json` — per-slug default timeouts from ADR-008 §2.5.1. Full 39-entry table. Loader + tests at `tests/unit/test_timeouts.py`.
6. **fix(linux)**: convert false-clean `exit 0` paths to `exit 77` in the 8 Linux collectors flagged in ADR-008 §2.5:
   - `apt-source-check.sh` (not-Debian), `container-detect.sh`, `io-uring-check.sh`, `namespaces-check.sh`, `overlayfs-check.sh`, `proc-hardening-check.sh`, `looney-check.sh`, `pwnkit-check.sh`.
   Add unit test per collector asserting FI rc=77 (not rc=0).
7. **fix(linux)**: convert false-error `exit $?` / last-statement rc in 4 Linux collectors:
   - `creds-hunt.sh` L54 (`exit $?` → explicit `exit 0`), `juicy-files-hunt.sh` L114-120 (explicit `exit 0` at end), `sudo-enum.sh` L75 (explicit `exit 0` at end), `imds-check.sh` L66 (explicit `exit 0` after the probe or `exit 77` on not-applicable).
8. **fix(windows)**: flip `exit 1` → `exit 77` on not-applicable paths:
   - `Get-LAPSPassword.ps1:47` (not-domain-joined)
   - `Get-ADCSMisconfig.ps1:77,88` (not-domain-joined / no LDAP)
   - `Get-PrintNightmare.ps1:38` (no Spooler — `exit 0` → `exit 77`)
   - `capabilities-enum.sh:8` (getcap missing — `exit 1` → `exit 77`)
9. **feat(network)**: driver changes in `aranumtoolkit/network/local-enum.py` (or whichever driver runs bulk host-enum) — mint per-collector `invocation_id` uuid4, write into `_meta.json`, pass as env `ARANUM_INVOCATION_ID` to the wrapper. Add driver-side sweep of `.wrap-*` dirs at run start AND end (R1 recommendation).
10. **feat(network)**: `report.py` parser intercept at line 2943-2951 — recognize `[COLLECTOR-BEGIN] collector=X inv=Y` and `[RESULT] collector=X status=... rc=... dur_ms=... bytes_out=... bytes_err=... inv=Y record_version=1`. Reject records with mismatched or missing `inv=`. Attach attributions to findings. Emit `summary.host_enum_results` (R3's exact integration — sibling of `POSTURE|` intercept at 2944).
11. **feat(network)**: `report.py` emit `summary.host_enum_warnings` for missing-result + forgery-attempt + extra-result conditions. EXCLUDE from `partial_diagnostics` at 3823-3824 (R3 X-2 finding; else exit code flips to 1). Extend `--redact` block at 3861-3918 to redact host identifiers in the new keys.
12. **feat(network)**: `report-dashboard.py` edits at 1064-1087 + 2808-2865 — copy `summary.host_enum_results` into `data.json` only if non-empty. No new top-level keys. Test with a golden fixture.

### S2 — OPSEC gates + fingerprint-only secret-ref channel (8 commits)

13. **feat(repo)**: add `--unsafe` / `--write` / `--imds-probe` / `--allow-domain-reads` to `aranumtoolkit/network/driver.sh` (or wherever the flags are owned). CLI parser + help text + CHANGELOG.
14. **sec(linux)**: wrap the IMDS probes in `imds-check.sh` behind `ARANUM_IMDS_PROBE=1` (ADR-008 §3.3.1 — currently UNGATED). Default lane: exit 77.
15. **sec(windows)**: wrap the 6 domain-reach collectors behind `ARANUM_ALLOW_DOMAIN_READS=1`:
    - `Get-ADCSMisconfig`, `Get-LAPSPassword`, `Get-GPPCPassword` — gate the LDAP/SYSVOL blocks
    - `Get-StoredCreds` — gate the SYSVOL-walk block (L47-57) ONLY; local paths remain
    - `Invoke-PrivEscEnum` — gate the SYSVOL (L67-75, L200-211) + LDAP (L315-328) blocks
    - `Invoke-HostPosture` — rename existing `-AdChecks` param to `-AllowDomainReads` (alias retained for one release)
16. **sec(linux)**: implement the fingerprint-only secret-ref channel in `creds-hunt`, `key-harvest`, `linenum-fast`, `juicy-files-hunt`, `thickclient-hunt`. SHA256 over canonical bytes per ADR-008 §3.6, buffer zeroed immediately via `shred` of the on-disk temp (0600 inside `$ARANUM_RUN_DIR/<invocation-id>/`). Emit `[SECRET-REF]` metadata lines, NOT raw bytes.
17. **sec(windows)**: implement the fingerprint-only secret-ref channel in `Get-GPPCPassword`, `Get-LAPSPassword`, `Get-StoredCreds`, `Get-ThickClientEnum`, `Invoke-PrivEscEnum`. Use `[System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)` + `[Array]::Clear($bytes, 0, $bytes.Length)`.
18. **sec(windows)**: gate the 3 default-lane WRITE probers behind `--write`:
    - `Get-WritablePathDirs.ps1:15-17` (`.write_test_<guid>` in every $env:Path dir)
    - `Get-UnquotedServices.ps1` `Test-Writable` at L15-23 + call at L63
    - `Invoke-PrivEscEnum.ps1:219-228` (same pattern in each PATH dir)
    Without `--write`, these exit 77 or skip the write-probe path and report read-only inference.
19. **chore(windows)**: deprecate `enum.bat` — delete the file; migrate any caller to `Invoke-PrivEscEnum` (which already covers AutoLogon at L215). CHANGELOG under `Removed`.
20. **test(repo)**: full OPSEC invariant suite at `tests/opsec/`:
    - test 1: all 10 raw-secret emitters emit NO raw bytes in default lane (ADR-008 §3.9 test 1)
    - test 2: the 3 default-write probers refuse to probe without `--write` (§3.9 test 2)
    - test 2a: the 4 opt-in writers write ZERO files without their `-o`/`-OutFile` flag (§3.9 test 2a)
    - test 3: no-imds + no-domain-reads network-namespace tests (§3.9 test 3, inv.3 test-method correction)
    - test 11: `--allow-domain-reads` positive test (§3.9 test 11)
    - test 12: 39 fatal-path tests (one per collector) — R4-derived (§3.9 test 12)

## P6 regression + new-behavior tests

After the 20 commits land:
- Full pytest green: baseline 1016 tests + new tests from each S1/S2 commit (~25 new tests target).
- No GitHub CI — run locally per memory `no-github-ci-local-unit-tests-only`.
- Record result in a dated artefact under `docs/research/REGRESSION-v0.37.0-13DEC2026.md`.

## P7 benefit proof

Measure that the wrapper distinguishes `timeout` vs `error-rc137-OOM` vs `error-rc137-synthetic` on a real target — use the R1 test harness's case e + z. Measure that at least one of the 10 raw-secret emitters is caught leaking a seeded secret pre-fix and NOT caught post-fix.

## P8 ship

- VERSION bump: 0.36.31 → 0.37.0
- CHANGELOG: roll `[Unreleased]` into `[v0.37.0] — 2026-12-DD`
- Release notes: `docs/release-notes/RELEASE-NOTES-v0.37.0-DDDEC2026.md` with the §3 convention
- Tag + push

## Sonnet routing per commit

Each commit above is a single Sonnet subagent task. Sonnet receives:
1. The exact commit number from this brief (e.g. "P5-C7").
2. The ADR-008 section reference for the change.
3. The research artefact (R1 bash prototype, R2 PS prototype, R3 line numbers, R4 T2/T3/T4 rows) that gives the ground truth.
4. The per-collector line numbers from R4 T2 for the collector changes.
5. Instruction to produce ONE conventional commit, run the per-commit unit test, and surface rc.

Sonnet never makes design judgement — this brief is the plan, and the ADR is the contract. Any ambiguity → surface to Opus, don't guess.

## Open before P5 can start

- **Mythos round-2 ACCEPT on ADR-008**. If REJECT, a round-3 ADR (ADR-009) is required before P5 begins.
- The `--write` vs read-only decision for S2 commit 18 remains a S3 conversation (the right long-term fix is ACL evaluation via `AccessCheck()`). v0.37.0 ships the gate; v0.38.0 S3 replaces the write-probe path.
