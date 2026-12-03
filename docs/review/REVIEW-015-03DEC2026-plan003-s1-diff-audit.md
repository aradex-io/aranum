# REVIEW-015 — PLAN-003 S1 (`aranum sweep`) independent diff audit (03DEC2026)

**Author (implementer):** Codex `gpt-daybreak-blue-latest` (Daybreak Blue).
**Auditor (independent, different model):** Codex `gpt-5.6-sol` (`xhigh`), read-only, file
handoff. **Lead verification:** me (Opus) — manual §9/scope read + full regression.
**Verdict:** FIX-FIRST → fixes dispatched to Codex (Daybreak). Raw:
`/tmp/codex-out/s1-audit_20261203_024045_2255037.md`.

## Findings (all accepted; fix brief `.interop/S1-fix-brief.md`)
| # | Sev | Location | Problem | Fix |
|---|-----|----------|---------|-----|
| A1 | BLOCKER | `sweep_discover.py` `_custom_scan_args` | `--nmap-args` only denylisted `-o*`; still permitted target-writing NSE (`--script http-put`), evasion (`-D`/`-f`/`-S`/`--data*`/`--spoof-mac`/`--proxies`), and scope escape (`-iR`/`-iL`/`--resume`/stray positionals) — §9 violations. | Replace with a **value-aware read-only allowlist**; reject scripts/`-A`, evasion, alternate target sources, resume, output flags, and bare positionals; rejection tests. |
| A2 | HIGH | `aranum.py` `_run_sweep` | `--dry-run --serve` on nmap-file input still reached `_run_report_chain(serve=True)`, binding a dashboard TCP server — violates "open no network connection". | Under `--dry-run`, never serve (plan-only / reject `--dry-run --serve`); test the socket path is unreached. |
| A3 | HIGH | `sweep_discover.py` `discover` | A failed scan could reuse a pre-existing `discovery/scan.xml`; nonzero nmap with zero-host XML continued as success → stale targets to the access layer. | Scan to a **fresh per-run temp XML**, promote only it; on nonzero nmap require **≥1 parsed host**; zero-exit empty stays the valid "no services" rc 0. Stale/empty tests. |

## Passed (auditor + lead)
- Reuse/exit chain: `_session_dirs`, `build_command("local", …)`, `_run_report_chain`,
  `_chain_exit_code` reused correctly; **no chain reimplementation**.
- Missing nmap → loud exit 2; no secret echo; argv lists prevent shell injection; **no
  S2/S3 scope creep**.
- Tests: 17 new pass; base-SHA RED genuine (`unknown command: sweep` at `19beab7`).
- **Full regression (lead, authoritative pre-fix):** 689 passed / 5 skipped / 0 failed vs
  baseline 672/5/1 — 672 retained + 17 new; PRE-2 (flaky winrm) passed this run; no
  pass→fail/skip/missing. Raw: `docs/test-strategy/raw/sweep-s1-head/pytest-verbose.txt`.
  **Re-run after the fix is the authoritative gate for the committed S1.**
