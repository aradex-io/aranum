# R2 - PowerShell collector wrapper (ADR-008 s2.6 Windows mirror)

Artifacts: `Invoke-WrappedCollector.ps1` (wrapper), `test-wrap-collector.ps1` (Pester 5), `r2-work/` (scratch checks).

## Design summary

`Start-Process -NoNewWindow -PassThru` (no `-Wait`), keep the `Process`, deadline = `$proc.WaitForExit(ms)`. The child is
`<abs path>\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -File <shim> -ArCollector <collector>`.
The shim forces UTF-8 inside the child, then dot-sources the collector, so exit codes match a bare `-File <collector>`
(`exit N` -> N, normal end -> 0, uncaught error -> 1). `-LaunchMode Direct` is the literal `-File <collector>` form.
The child is assigned to a Job Object (`KILL_ON_JOB_CLOSE`). Timeout = `TerminateJobObject`; the job is also closed on the
normal path to reap orphans. Fallback is a CIM parent-child walk. `timeout` comes only from `$watchdogFired`, so a
collector's own 124/137 is `error`. stdin is an empty file, and stdout and stderr are per-invocation files in
`$ARANUM_RUN_DIR\collector-io`, removed in `finally`. The `[RESULT]` line is appended to the sidecar
`$ARANUM_RUN_DIR\wrapper-results.log`, never to collector output. Streams are forwarded byte-exact.
Wrapper exit codes: 0 ok, 3 refused (no record), 4 forward failed, 5 record not written.

## Corrections to the brief and to ADR-007

| Claim | Finding |
|---|---|
| `-OutputEncoding` flag | Not a `powershell.exe` parameter (only `-InputFormat`/`-OutputFormat {Text\|XML}`, about_PowerShell_exe). UTF-8 is forced in the child by the shim (`[Console]::OutputEncoding`, `$OutputEncoding`). |
| "5.1 emits UTF-16LE" | Only `>` and `Out-File` do. A redirected child's stdout is the console OEM code page, which is lossy for non-OEM characters, so UTF-8 must be forced in the child. |
| `Wait-Process -Timeout` absent in 5.1 | It exists in 5.1 (non-terminating error, does not stop the process). The real C-03 defect is `Start-Process -Wait`, which blocks and (per docs) waits for the whole descendant tree. |
| `AppDomain.DefineDynamicAssembly` | Does not exist on pwsh 7 (found by running). The static `AssemblyBuilder.DefineDynamicAssembly` is listed for .NET Framework 4.5-4.8 and .NET Core/5+, so one code path serves both. |
| `Add-Type` for the P/Invoke | On 5.1 it compiles through csc into `%TEMP%`, which would violate the no-write invariant. Reflection.Emit is used instead. |
| ADR-007 s2.11 has "10 cases" | It has 11. #10 and #11 are `report.py` and stay in pytest. The Pester file maps a..j plus W1..W17. |
| Slug example `get-adcsmisconfig` | Invalid on Windows. Canonical is `Get-ADCSMisconfig`. |

## 18-entry Windows basename -> slug map (C-05)

Slug = preserved-case basename sans `.ps1`. Lookup is case-insensitive and the registry value is emitted.
An unregistered but charset-valid basename passes through unchanged. Linux slugs stay lowercase-dash.
Union charset for the parser: `^[A-Za-z0-9][A-Za-z0-9._-]*$`.

| basename | slug |
|---|---|
| Get-ADCSMisconfig.ps1 | Get-ADCSMisconfig |
| Get-AlwaysInstallElevated.ps1 | Get-AlwaysInstallElevated |
| Get-DPAPIBlobs.ps1 | Get-DPAPIBlobs |
| Get-GPPCPassword.ps1 | Get-GPPCPassword |
| Get-LAPSPassword.ps1 | Get-LAPSPassword |
| Get-NamedPipes.ps1 | Get-NamedPipes |
| Get-PetitPotamSignals.ps1 | Get-PetitPotamSignals |
| Get-PrintNightmare.ps1 | Get-PrintNightmare |
| Get-ScheduledTasks.ps1 | Get-ScheduledTasks |
| Get-ServiceMisconfig.ps1 | Get-ServiceMisconfig |
| Get-StoredCreds.ps1 | Get-StoredCreds |
| Get-ThickClientEnum.ps1 | Get-ThickClientEnum |
| Get-TokenPrivileges.ps1 | Get-TokenPrivileges |
| Get-UnquotedServices.ps1 | Get-UnquotedServices |
| Get-WritablePathDirs.ps1 | Get-WritablePathDirs |
| Invoke-HostPosture.ps1 | Invoke-HostPosture |
| Invoke-PrivEscEnum.ps1 | Invoke-PrivEscEnum |
| Test-CoercedAuth.ps1 | Test-CoercedAuth |

Checked against `standalones/windows/*.ps1`: exactly these 18, all unique case-insensitively. `enum.bat` is not wrapped.

## 5.1 vs 7.x compatibility

| API | 5.1 | 7.x | Note |
|---|---|---|---|
| `Start-Process -NoNewWindow -PassThru -Redirect*` (no `-Wait`) | yes | yes | `-ArgumentList` is passed as ONE pre-quoted string (docs: "for the best results"). `ConvertTo-ArWinArg` follows CommandLineToArgvW rules and round-trips 11+ vectors. |
| `$null = $proc.Handle` | needed | needed | Caches the handle, otherwise `ExitCode` can read `$null` (SO answer; PowerShell issue 20400 for 7.4+). `[int]$null` would be 0, so `Get-ArCollectorStatus` treats null as `error rc=-`. |
| `Process.WaitForExit(int)` | yes | yes | Returns `false` on timeout (MS Learn). Async-redirect lag is covered by `Wait-ArFileSettle`. |
| Job Object via Reflection.Emit P/Invoke | yes | yes | Static `AssemblyBuilder.DefineDynamicAssembly`, no csc, no temp files (verified on pwsh 7). |
| `Get-CimInstance Win32_Process` (fallback) | yes | yes | Needs the CimCmdlets module. |
| `[Console]::OutputEncoding`, `SetOut` | yes | yes | Set inside the child; the wrapper restores the shared console code page afterward. |
| `FileStream.Flush($true)`, `Stream.CopyTo`, `ConvertTo-Json -Compress` | yes | yes | .NET 4 / PS 3+. |
| Child host | `Sysnative` path when a 32-bit PowerShell runs on 64-bit Windows | same | Avoids WOW64 registry redirection. |

## Job Object kill-on-close (normative pseudocode)

```
job  = CreateJobObjectW(NULL, NULL)                          ; unnamed
info = zeroed JOBOBJECT_EXTENDED_LIMIT_INFORMATION           ; 144 B x64 / 112 B x86
info.BasicLimitInformation.LimitFlags = 0x2000               ; JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                                                             ; MUST NOT set BREAKAWAY_OK (0x800) / SILENT_BREAKAWAY_OK (0x1000)
SetInformationJobObject(job, 9 /*JobObjectExtendedLimitInformation*/, &info, sizeof(info))
proc = Start-Process ... -PassThru          ; no -Wait
touch proc.Handle                           ; cache
ok = AssignProcessToJobObject(job, proc.Handle)   ; handle needs PROCESS_SET_QUOTA|PROCESS_TERMINATE
                                                  ; Win8/2012+: nested jobs allowed. Win7: ERROR_ACCESS_DENIED if already in a job
if WaitForExit(timeout_ms) == false:
    watchdog_fired = true
    if ok: TerminateJobObject(job, 1)       ; atomic: every member dies
    else : kill CIM parent->child tree, leaves first (PID-reuse guard: child.CreationDate >= parent.CreationDate)
    WaitForExit(5000)
CloseHandle(job)                            ; ALWAYS - last handle closed => any survivor is terminated
                                            ; (also fires if the wrapper itself dies: no orphans)
```

## ADR-008 s2.6 (Windows mirror) should say

```
Invoke-WrappedCollector(slug_or_path, timeout_secs, params):
  require RUN_DIR = $env:ARANUM_RUN_DIR exists  (else REFUSE: exit 3, no record; never fall back to %TEMP%)
  slug = REGISTRY[basename(path)]  (case-insensitive lookup, canonical-case value; unregistered => basename if charset-valid)
  files = RUN_DIR\collector-io\<slug>.<utc-ts>.<rand8>.{stdout,stderr,stdin(empty),shim.ps1,params.json}
  deadline_fired = false
  t0 = now()
  proc = Start-Process <abs>\powershell.exe
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -File <shim> -ArCollector <path> [-ArParamsFile <json>]"
            -NoNewWindow -PassThru -RedirectStandardInput/Output/Error <files>        # NO -Wait
  cache proc.Handle ; assign proc to KILL_ON_JOB_CLOSE job (see Job Object block)
  if !proc.WaitForExit(timeout_secs*1000): deadline_fired = true; TerminateJobObject (or CIM tree kill); WaitForExit(5000)
  CloseHandle(job)                                   # reaps orphans on every path
  dur_ms = now() - t0 ; settle files (<=1 s) ; bytes_out/err = file lengths
  if   launch_failed        : status=error   rc=-
  elif deadline_fired       : status=timeout rc=-          # the ONLY route to timeout; collector 124/137 => error
  elif proc.ExitCode == null: status=error   rc=-
  else rc = unsigned32(ExitCode); 0=>completed ; 77=>skipped_not_applicable ; else error
  forward stdout then stderr byte-exact (unless -NoForward)
  append  "[RESULT] collector=<slug> status=<s> rc=<rc> dur_ms=<n> bytes_out=<n> bytes_err=<n> record_version=1\n"
          to RUN_DIR\wrapper-results.log   (UTF-8 no BOM, LF, one write, flush-to-disk)   # wrapper-only sidecar (C-04)
  last "##COLLECTOR-CLAIM## " stderr line -> RUN_DIR\wrapper-claims.log (logging only)
  finally: delete per-invocation files ; restore console code page
  exit 0 if record written ; 3 refused ; 4 forward failed ; 5 record not written
```

## Windows-specific gaps for ADR-008 open questions

| # | Gap | Proposed handling |
|---|---|---|
| Q-W1 | Job assignment is after `CreateProcess` (not suspended), so there is a theoretical race. | Negligible because PS startup is >50 ms. Hardening = P/Invoke `CreateProcess(CREATE_SUSPENDED)`, which conflicts with the `Start-Process` mandate. |
| Q-W2 | Windows has no SIGTERM grace phase; the kill is immediate. | State the deviation. The "timeout + 6 s" bound still holds. |
| Q-W3 | The ADR's dur_ms +/-50 ms is not credible for a PowerShell wrapper. | Test uses <=250 ms overhead after warm-up; calibrate on a host. |
| Q-W4 | rc range. | Define `rc = - \| [0-9]+`. Windows is unsigned 32-bit (NTSTATUS crash 0xC0000005 -> 3221225477) and `-` stays unambiguous. Same regex covers Linux. |
| Q-W5 | GPO-enforced execution policy beats `-ExecutionPolicy Bypass`. CLM/WDAC/AppLocker may block `.ps1` or the .NET calls. | Collectors then fail as `error` (truthful). Consider a driver preflight of `Get-ExecutionPolicy -List` and `LanguageMode`. |
| Q-W6 | UTF-8 forcing changes the shared console code page, and legacy natives (sc.exe, reg.exe, icacls) run under CP 65001. No-console contexts (WinRM) rely on the unverified `SetOut` fallback. | The wrapper restores the code page. `Test-ArChildUtf8` preflight must pass before a sweep. |
| Q-W7 | Sidecar defeats data-vs-control forgery (C-04) only. A same-user collector can still write the file. | State the threat model (collectors are repo-owned). RunDir ACL (current user + SYSTEM) is a driver contract. No HMAC. |
| Q-W8 | OPSEC: one `powershell.exe -ExecutionPolicy Bypass -File` child per collector (4688/Sysmon 1/4104), about 0.3-0.5 s each. | Document it. A shim file is written inside RunDir only. |
| Q-W9 | The 60 s default is likely too short for PrivEscEnum, HostPosture, ThickClientEnum, GPPCPassword (SYSVOL walk). | Add a per-collector timeout column after Windows measurement. |
| Q-W10 | The S1 `exit 77` conversions: `Get-LAPSPassword.ps1:47` and `Get-ADCSMisconfig.ps1:77,88` currently `exit 1` on "not domain-joined/no LDAP", which is the not-applicable case. | Convert to `exit 77`. `Get-PrintNightmare.ps1:38` `exit 0` on "no Spooler" is arguably 77 too. |
| Q-W11 | Never executed on Windows. | First-run checklist: `-NoNewWindow`+redirect+`WaitForExit(ms)` on 5.1 and 7.x; handle caching; `Assign` access rights; Emit P/Invoke binding; effect of `[Console]::OutputEncoding` on redirected stdout. |

## Verification status (Linux pwsh 7.6.7, nothing launched on Windows)

AST parse is clean and both files are ASCII-only. A Pester 5.6.1 run of the platform-independent group gave 25 passed, 0 failed, 24 Windows-gated skipped. That group covers the 18-entry registry vs disk, the status matrix incl. null ExitCode, quote round-trip, grammar, AST guards (no `-Wait`/`Wait-Process`/`Add-Type`/`%TEMP%`), and Emit type creation without temp files.
Manual script-mode runs confirmed the missing-collector record (`error rc=-`, LF-only), exit 3 refusals, and canonical-case slugs.
