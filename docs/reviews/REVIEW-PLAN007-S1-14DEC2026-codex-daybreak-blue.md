VERDICT: FIX-FIRST

## Correctness defects

- **BLOCKER — gates are advertised but not enforced.** [local-enum.py:1319](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/local-enum.py:1319), [Invoke-PrivEscEnum.ps1:200](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/windows/Invoke-PrivEscEnum.ps1:200), [Invoke-PrivEscEnum.ps1:223](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/windows/Invoke-PrivEscEnum.ps1:223), [imds-check.sh:29](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/linux/imds-check.sh:29). C13 only places gate variables into the child environment. The default Windows self-scan still runs `Invoke-PrivEscEnum`, which performs SYSVOL/LDAP reads and creates `.write_test_*` files without consulting those variables. `imds-check.sh` likewise makes metadata requests without checking `ARANUM_IMDS_PROBE`. `--ad` remains an independent route to LDAP rather than an alias for the unsafe-gated domain lane. Thus `--self` without `--write` can write locally, and domain/IMDS collectors do not remain shut by default as documented. Fix by gating the actual write, SYSVOL, LDAP, and IMDS callsites; make `--ad` a compatibility alias for the same unsafe-gated authorization; add an early `exit 77` on wholly inapplicable gated collectors.

- **BLOCKER — Linux wrapper death can leave a collector alive and corrupt the next invocation’s evidence.** [wrap-collector.sh:295](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/wrap-collector.sh:295), [wrap-collector.sh:388](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/wrap-collector.sh:388), [wrap-collector.sh:409](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/wrap-collector.sh:409), [local-enum.py:1412](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/local-enum.py:1412), [local-enum.py:1830](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/local-enum.py:1830). After SIGKILL, the design intentionally leaves the watchdog, pumps, and collector alive until the collector deadline. The driver nevertheless releases the host lock and may launch the next wrapper immediately, allowing old output to land after the new boundary and be attributed to the wrong collector. Worse, the driver’s final `.wrap-*` sweep can remove `arb/` before the orphan watchdog fires; the watchdog then interprets the missing directory as “wrapper already completed” and exits without killing the collector. A TERM/KILL before `col_pgid` is populated also escapes cleanup. Fix by treating missing-RESULT wrapper death as a host-fatal scheduling event, reaping or waiting for the supervisor tree before cleanup, never deleting live watchdog state, and adding a PID/handshake-based recovery path.

- **HIGH — the default host budget defeats the required deep-walker defaults.** [local-enum.py:1401](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/local-enum.py:1401), [local-enum.py:1681](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/local-enum.py:1681), [timeouts.json:30](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/standalones/timeouts.json:30). A normal `--self` run defaults to a 600-second host budget, so after posture the 1800-second `linenum-fast` registry value is clamped to roughly 540 seconds. This reproduces the premature timeout class the registry was introduced to close; R4 specifically found deep walkers exceeding 1500 seconds. Use an unlimited or registry-derived default for the self-scan while retaining explicit operator host caps, or introduce a separate self-scan budget. Test the real argparse defaults, not a fixture whose `host_timeout` defaults to zero.

## Contract compliance

The envelope grammar, status mapping, pre-spawn manifest, summary placement, dashboard projection, timeout registry, exit-code fixes, and `enum.bat` deletion are substantially implemented. The three defects above prevent overall compliance.

For the two requested interpretations:

- **`kind` versus `warning`: emitting both is safe and schema-compatible.** `summary` is open, and no warning-object schema forbids the alias. Existing ADDENDUM-01 consumers can read `kind`; ADDENDUM-02’s `host_slug_invalid` shape can read `warning`. Keep both equal for v0.37.0, document `kind` as the canonical discriminator and `warning` as a compatibility alias. This is not a lurking schema break.

- **`not_run: true` is not exempt under the specified contract.** ADDENDUM-01 §3.3 requires every manifest invocation to produce exactly one BEGIN and RESULT, with `missing_begin`/`missing_result` otherwise; ADDENDUM-02 does not supersede that requirement. [report.py:3090](/srv/share/dev/aranum/.claude/worktrees/agent-ab794eb2ccbaac224/aranumtoolkit/network/report.py:3090) silently skips both warnings. Because the driver pre-minted the invocation as intended work, it must remain visible. Emit the required missing warnings now, or formally amend the contract to introduce a distinct `not_run` warning. Silent exemption should not merge.

The 15 commits are conventionally named, logically separated across C6a/b/c/C7, and update the changelog; no high-severity §3 history defect changes this verdict.

## OPSEC §9

1. **No target writes without an explicit flag — FAIL.** `Invoke-PrivEscEnum` still creates probe files without `ARANUM_WRITE_ENABLED`. The CLI gate does not control the writer.

2. **No upload/exfiltration/phone-home — PASS for the changed wrapper/driver.** No raw-secret channel or auto-upload was added. Domain and IMDS traffic still violate ADR default-lane requirements, but there is no new exfiltration transport.

3. **Outputs only under the operator path — PASS.** Linux and Windows evidence and scratch paths are rooted under `ARANUM_RUN_DIR`, which C9 derives from `-o`. No global loot path was introduced.

4. **No persistence — PASS.** No cron, service, autorun, or equivalent mechanism was added. The orphan-process defect is lifecycle failure, not an installed persistence mechanism, but remains merge-blocking.

5. **No detection evasion — PASS.** No AMSI bypass, ETW patch, EDR unhooking, or comparable behavior appears.

The environment boundary itself is sound: C9 removes ambient control-plane and gate variables; each wrapper strips its five authority variables from the collector; only CLI-selected gates are reintroduced. The failure is downstream: collectors do not honor them.

## Exit-code regressions

The C6a/b/c and C7 edits do not replace a valid happy-path `0` with `77`:

- C6a changes only documented inapplicable paths; measured negative/applicable paths remain `0`.
- C6b correctly adds explicit `0` after completed enumeration, eliminating leaked final-command statuses.
- C6c changes only missing `getcap` from error to not-applicable.
- C7 changes unresolved domain/LDAP contexts and absent Spooler only, exactly as the ADR directs.

No high-severity happy-path exit-code regression was found.

## Test coverage gaps

- Gate tests verify argument refusal and environment propagation, but never run the real write, domain, or IMDS callsites and prove they stay inactive without their gates.
- No driver-level two-invocation test kills wrapper A, runs the cleanup sweep, and proves A is dead before wrapper B opens its segment.
- The timeout tests substitute `host_timeout=0`; none exercises the production default of 600 against the 1800-second registry tier.
- The native Windows `CreateProcessW`/Job Object path remains explicitly unexecuted on Windows; the skipped cases cover the most security-sensitive launch and containment decisions.
- The `not_run` test asserts the contract divergence rather than detecting it.

## Conclusion

PR #18 must fix gate enforcement, Linux wrapper-crash recovery, and the ineffective deep-walker default before merge.