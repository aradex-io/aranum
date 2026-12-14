VERDICT: FIX-FIRST

## Per-item verdicts (round 1)

| Item | Verdict | Evidence |
|---|---|---|
| B1-Linux-IMDS | PASS | `standalones/linux/imds-check.sh:15-18` exits 77 before any metadata request unless `ARANUM_IMDS_PROBE=1`. |
| B1-Windows-gates | PASS | `standalones/windows/Invoke-PrivEscEnum.ps1:203`, `:231`, and `:345` gate SYSVOL, writable-PATH probes, and LDAP respectively at their callsites. |
| B1-alias | PASS | `aranumtoolkit/network/local-enum.py:1818-1823` maps `--ad` to `allow_domain_reads` before enforcing the `--unsafe` master gate. |
| B2-drain-race | FAIL | `aranumtoolkit/network/local-enum.py:1266-1268` and `:1311-1314` treat scratch as drained immediately after the wrapper PID dies, although the watchdog and collector at `standalones/wrap-collector.sh:422-445` can remain alive after an untrappable SIGKILL and interleave output with the next invocation. |
| HIGH-self-host-timeout | PASS | `aranumtoolkit/network/local-enum.py:1746-1750` defaults the self budget to unlimited, and `:1583-1587` passes that separate budget while retaining registry deadlines. |
| CD-1-contract | PARTIAL | `aranumtoolkit/network/report.py:3093-3106` now exposes `not_run`, but `docs/adr/ADR-008-ADDENDUM-01-14DEC2026-mythos-round1-defect-closure.md:155-156` still mandates `missing_begin` and `missing_result`, with no successor amendment defining `not_run_without_records`. |

## New BLOCKER/HIGH only

None.