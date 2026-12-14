# R4 - Collector audit for ADR-008 (aranum host-enum v0.37.0)

Date: 13DEC2026. Scope: 21 bash collectors in `standalones/linux/`, 18 PowerShell collectors in `standalones/windows/`. Read in full: every one of the 39, plus `enum.bat` (a 19th Windows file that has no slug). No collector was edited, nothing committed.

Evidence legend: **M** = measured by running the collector (stdout discarded, only rc/duration/byte counts kept, so no host secrets were captured); **T** = derived by reading the code; **FI** = fault-injection run with `env -i PATH=/nonexistent` (every external tool missing). `imds-check` was NOT executed (it would egress) - its rows are T only. Windows rows are T only (no Windows host); PowerShell `-File` exit semantics were measured with pwsh 7.6.7 on Linux.

Line numbers are as read on 13DEC2026.

## 0. Headline findings

1. C-11 is real and runs in BOTH directions.
   - False-clean (rc 0, nothing collected): with every external tool missing (FI), 14 of the 20 Linux collectors tested still exit 0. Explicit `exit 0` on "nothing to scan" in creds-hunt (131), juicy-files-hunt (42), key-harvest (79). Every Windows collector except three (see T2) returns 0 whatever happened, because PowerShell `-File` returns 0 unless a script-terminating error is uncaught (measured: non-terminating error rc 0, CommandNotFound rc 0 and script continues, caught `throw` rc 0, native-command failure rc 0, uncaught `throw` rc 1).
   - False-error (rc != 0 on a clean run): creds-hunt bare mode `exit $?` (54) returns the status of the last `[ -r f ] && {...}` (1 when the last kubeconfig path is unreadable); juicy-files-hunt (M, rc 1 on a clean `--paths /etc/ssh` run); sudo-enum (M, rc 1: last statement is a non-matching `grep`, line 75); imds-check (T, rc 1 on a reachable non-Azure host, line 66). Under ADR-007 these all become `status=error`.
2. **No collector in the 39 (nor `enum.bat`) contains the literal `77`** (grep empty), so there are zero 77 collisions. rc 124/137 are not used intentionally. rc 127 leaks from cron-enum, group-enum, writable-files when `PATH` is bad (FI). `exit 1` is overloaded in capabilities-enum, Get-ADCSMisconfig, Get-LAPSPassword: it means both "hard failure" and "not applicable".
3. The ADR-007 section 3.9 test lists are materially wrong (see section 6): 10 of the 39 collectors (plus `enum.bat`) emit raw secrets by default, not 7; the only default-lane writers are 3 Windows collectors, and the three collectors ADR-007 names for the no-write test do not write at all.
4. Default-lane egress (C-18): 5 Windows collectors touch the domain (LDAP or SYSVOL) in the default lane (Get-ADCSMisconfig, Get-LAPSPassword, Get-GPPCPassword, Get-StoredCreds, Invoke-PrivEscEnum; the brief named four, Get-StoredCreds is the fifth), and Invoke-HostPosture does so under `-AdChecks`. On Linux only `imds-check` egresses, and it does so unconditionally.
5. Timeout risk: with the ADR-007 default `COLLECTOR_TIMEOUT_SECS=60`, 7 Linux collectors hit 240 s (M) on this large dev host (capabilities-enum, creds-hunt, juicy-files-hunt, key-harvest, linenum-fast, suid-gtfobins, writable-files); thickclient-hunt took 84 s; host-posture 12 s. They would all be `timeout` under the default. Host-specific, but representative of any large filesystem.

## 1. T1 - Basename to slug map (39 rows)

Slug rule used: Linux = lowercase-dash basename minus `.sh` (already canonical); Windows = CamelCase basename minus `.ps1`, case preserved. No two slugs collide even after case-folding, within or across the two OSes (checked by inspection of all 39). Recommend the wrapper key be `casefold(slug)` and the display slug keep original case.

`CmdletBinding` / `set` today column is the current state (the ADR-007 section 2.5 target is `set -uo pipefail` without `-e` on Linux, `[CmdletBinding()]` on Windows).

| # | basename | slug | type | CmdletBinding / `set` today (line) |
|---|---|---|---|---|
| 1 | apt-source-check.sh | apt-source-check | linux-bash | `set -u` (6); no pipefail |
| 2 | capabilities-enum.sh | capabilities-enum | linux-bash | `set -u` (3); no pipefail |
| 3 | container-detect.sh | container-detect | linux-bash | `set -u` (3); no pipefail |
| 4 | creds-hunt.sh | creds-hunt | linux-bash | `set -u` (5); `set -o pipefail` only inside the `--battery-safe` branch (58) |
| 5 | cron-enum.sh | cron-enum | linux-bash | `set -u` (4); no pipefail |
| 6 | group-enum.sh | group-enum | linux-bash | `set -u` (3); no pipefail |
| 7 | host-posture.sh | host-posture | linux-bash | `set +e; set -u` inside the function (21-22); no pipefail |
| 8 | imds-check.sh | imds-check | linux-bash | `set -u` (7); no pipefail |
| 9 | io-uring-check.sh | io-uring-check | linux-bash | `set -u` (12); no pipefail |
| 10 | juicy-files-hunt.sh | juicy-files-hunt | linux-bash | `set -uo pipefail` (4) |
| 11 | key-harvest.sh | key-harvest | linux-bash | `set -uo pipefail` (7) |
| 12 | linenum-fast.sh | linenum-fast | linux-bash | `set -uo pipefail` (6) |
| 13 | looney-check.sh | looney-check | linux-bash | `set -u` (5); no pipefail |
| 14 | namespaces-check.sh | namespaces-check | linux-bash | `set -u` (6); no pipefail |
| 15 | overlayfs-check.sh | overlayfs-check | linux-bash | `set -u` (5); no pipefail |
| 16 | proc-hardening-check.sh | proc-hardening-check | linux-bash | `set -u` (8); no pipefail |
| 17 | pwnkit-check.sh | pwnkit-check | linux-bash | `set -u` (5); no pipefail |
| 18 | sudo-enum.sh | sudo-enum | linux-bash | `set -u` (5); no pipefail |
| 19 | suid-gtfobins.sh | suid-gtfobins | linux-bash | `set -u` (5); no pipefail |
| 20 | thickclient-hunt.sh | thickclient-hunt | linux-bash | `set -uo pipefail` (19) |
| 21 | writable-files.sh | writable-files | linux-bash | `set -u` (3); no pipefail |
| 22 | Get-ADCSMisconfig.ps1 | Get-ADCSMisconfig | windows-ps | `[CmdletBinding()]` (23) |
| 23 | Get-AlwaysInstallElevated.ps1 | Get-AlwaysInstallElevated | windows-ps | `[CmdletBinding()]` (9) |
| 24 | Get-DPAPIBlobs.ps1 | Get-DPAPIBlobs | windows-ps | `[CmdletBinding()]` (19) |
| 25 | Get-GPPCPassword.ps1 | Get-GPPCPassword | windows-ps | `[CmdletBinding()]` (25) |
| 26 | Get-LAPSPassword.ps1 | Get-LAPSPassword | windows-ps | `[CmdletBinding()]` (21) |
| 27 | Get-NamedPipes.ps1 | Get-NamedPipes | windows-ps | `[CmdletBinding()]` (18) |
| 28 | Get-PetitPotamSignals.ps1 | Get-PetitPotamSignals | windows-ps | `[CmdletBinding()]` (23) |
| 29 | Get-PrintNightmare.ps1 | Get-PrintNightmare | windows-ps | `[CmdletBinding()]` (23) |
| 30 | Get-ScheduledTasks.ps1 | Get-ScheduledTasks | windows-ps | `[CmdletBinding()]` (7) |
| 31 | Get-ServiceMisconfig.ps1 | Get-ServiceMisconfig | windows-ps | `[CmdletBinding()]` (10) |
| 32 | Get-StoredCreds.ps1 | Get-StoredCreds | windows-ps | `[CmdletBinding()]` (5) |
| 33 | Get-ThickClientEnum.ps1 | Get-ThickClientEnum | windows-ps | `[CmdletBinding()]` (39) |
| 34 | Get-TokenPrivileges.ps1 | Get-TokenPrivileges | windows-ps | `[CmdletBinding()]` (5) |
| 35 | Get-UnquotedServices.ps1 | Get-UnquotedServices | windows-ps | `[CmdletBinding()]` (10) |
| 36 | Get-WritablePathDirs.ps1 | Get-WritablePathDirs | windows-ps | `[CmdletBinding()]` (8) |
| 37 | Invoke-HostPosture.ps1 | Invoke-HostPosture | windows-ps | `[CmdletBinding()]` (26) |
| 38 | Invoke-PrivEscEnum.ps1 | Invoke-PrivEscEnum | windows-ps | `[CmdletBinding()]` (22) |
| 39 | Test-CoercedAuth.ps1 | Test-CoercedAuth | windows-ps | `[CmdletBinding()]` (19) |

Summary: Linux `set -uo pipefail` already present in 4 of 21 (juicy-files-hunt, key-harvest, linenum-fast, thickclient-hunt); partial in creds-hunt; 15 plain `set -u`; host-posture is a special case. No Linux collector uses `set -e` (good: ADR-007 forbids it). All 18 Windows collectors already have `[CmdletBinding()]`; none sets `Set-StrictMode` or `$ErrorActionPreference`.

Pipefail caution: turning pipefail on makes `... | head -N` pipelines SIGPIPE-sensitive (cron-enum, suid-gtfobins, writable-files, linenum-fast, thickclient-hunt, creds-hunt bare lines 19, 39). Each must be audited when pipefail is added, or it will itself produce rc 141 false errors.

## 2. T2 - Current exit-code behavior (39 rows)

Fatal-path class: **exit non-zero** (explicit), **exit 0 silently** (explicit `exit 0` or `return 0` on a path where nothing was collected), **exit undefined** (no explicit exit; rc = status of the last command executed, i.e. accidental), **N/A** (no fatal path exists). "77?" = contains the literal 77 / exits 77 anywhere: **none of the 39 does**.

Clean-path rc: M = measured (on this host); T = derived by reading. `to` = timed out at 240 s under my probe (rc 124), so the true rc is T-derived. nopath = FI result.

| # | slug | fatal-path behavior | exit lines | clean-path rc | nopath (FI) rc | 77? |
|---|---|---|---|---|---|---|
| 1 | apt-source-check | exit 0 silently ("not Debian", no `apt-get`) - an N/A case | 15 | 0 (M) | 0 | no |
| 2 | capabilities-enum | exit non-zero when `getcap` missing (N/A semantics, rc 1); else undefined | 8 | to (M, `getcap -r /` > 240 s); T 0 | 1 | no |
| 3 | container-detect | exit 0 silently when not in a container (N/A case) | 15 | 0 (M) | 0 | no |
| 4 | creds-hunt | bare mode: `exit $?` leaks last loop status (undefined, rc 1 on typical hosts); `--battery-safe`: exit 2 on bad args, exit 0 on no roots, exit 0 at end | 54; 84, 88; 83 (help); 131; 262 | bare: to (M); T 1 via 54. battery-safe: 0 (M, no-roots path) | 1 | no |
| 5 | cron-enum | no exits (undefined) | none | 0 (M) | 127 | no |
| 6 | group-enum | not bash -> exit 2; else undefined | 4 | 0 (M) | 127 | no |
| 7 | host-posture | `return 0` always; failures are in-band `POSTURE\|id\|ERR\|..` lines | 536 | 0 (M); with a hermetic empty root: rc 0 while 14 of 43 lines were ERR and 25 NA | 0 | no |
| 8 | imds-check | no exits (undefined) | none | T: 0 if IMDS unreachable or Azure answers 200; T: **1 on a reachable non-Azure host** (last statement is `[ "$a" = "200" ] && printf`) - NOT executed | n/e | no |
| 9 | io-uring-check | none; kernel < 5.1 prints and falls through | none | 0 (M) | 0 | no |
| 10 | juicy-files-hunt | not bash -> exit 2; unknown arg exit 1; `--help` exit 0; no readable roots exit 0 silently; else undefined | 5; 28; 27; 42 | **1** (M, `--paths /etc/ssh`; last statement `for ... [ -r ] && echo`, 114-120); default invocation to (M) | 1 | no |
| 11 | key-harvest | bad args exit 2; no `/home` or `/root` -> exit 0 silently (0 bytes out); `find` failure swallowed | 31, 36, 39; 79 | 0 (T; default run to (M)) | 0 (0 bytes out) | no |
| 12 | linenum-fast | `-h` exit 0, bad flag exit 2; everything else swallowed (undefined) | 13, 14 | to (M, `find / -name 'id_rsa*'` at 134 has no `-xdev`); T 0 | 0 | no |
| 13 | looney-check | exit 0 silently when glibc undetectable (N/A; S1 77 representative) | 33 | 0 (M) | 0 | no |
| 14 | namespaces-check | missing `unshare` prints `[?]`, rc 0 (undefined) | none | 0 (M) | 0 | no |
| 15 | overlayfs-check | none (needs 77 added in S1) | none | 0 (M) | 0 | no |
| 16 | proc-hardening-check | unreadable sysctl prints `[?]`, rc 0 (undefined) | none | 0 (M) | 0 | no |
| 17 | pwnkit-check | `pkexec` absent -> exit 0 "not vulnerable"; not setuid -> exit 0 (N/A; S1 77 representative) | 15, 23 | 0 (M) | 0 | no |
| 18 | sudo-enum | exit 0 silently when `sudo -n -l` is empty; else undefined | 53 | **1** (M; last statement is the non-matching `grep` at 75) | 0 (via 53) | no |
| 19 | suid-gtfobins | none (undefined) | none | to (M, 240 s); T 0 | 0 | no |
| 20 | thickclient-hunt | `-h` exit 0, bad flag exit 2, final unconditional `exit 0` hides every internal failure | 26, 27; 200 | 0 (M, 84 s) | 0 | no |
| 21 | writable-files | none (undefined; last stage is `find ... \| head`) | none | to (M, 240 s); T 0 | 127 | no |
| 22 | Get-ADCSMisconfig | exit non-zero on RootDSE failure and on template-container read failure (conflates "not domain-joined" with hard failure); per-template `catch` swallows; otherwise falls off end | 77, 88; swallow 156-159 | 0 | n/a | no |
| 23 | Get-AlwaysInstallElevated | none | none | 0 | n/a | no |
| 24 | Get-DPAPIBlobs | none | none | 0 | n/a | no |
| 25 | Get-GPPCPassword | none; unreachable SYSVOL path becomes a `Miss` line (rc 0) | 43-46 | 0 | n/a | no |
| 26 | Get-LAPSPassword | exit non-zero when the domain cannot be resolved; search failure is caught and swallowed (false clean) | 47; swallow 93-95 | 0 | n/a | no |
| 27 | Get-NamedPipes | none | none | 0 | n/a | no |
| 28 | Get-PetitPotamSignals | none | none | 0 | n/a | no |
| 29 | Get-PrintNightmare | exit 0 silently when the Spooler service is absent (N/A case, 77 candidate) | 38 | 0 | n/a | no |
| 30 | Get-ScheduledTasks | no error handling at all, no exit | none | 0 | n/a | no |
| 31 | Get-ServiceMisconfig | none | none | 0 | n/a | no |
| 32 | Get-StoredCreds | no exits, no error handling | none | 0 | n/a | no |
| 33 | Get-ThickClientEnum | none | none | 0 | n/a | no |
| 34 | Get-TokenPrivileges | none | none | 0 | n/a | no |
| 35 | Get-UnquotedServices | none | none | 0 | n/a | no |
| 36 | Get-WritablePathDirs | none | none | 0 | n/a | no |
| 37 | Invoke-HostPosture | every check wrapped in try/catch; the `throw`s (117, 313, 494, 520, 525, 617, 695-715, 764, 775) all become in-band `ERR` lines; rc 0 always, non-Windows run prints all NA (820-823) | none | 0 always | n/a | no |
| 38 | Invoke-PrivEscEnum | no exit; many empty `catch {}` (156, 311-329); `Stop-Transcript` at 411 | none | 0 | n/a | no |
| 39 | Test-CoercedAuth | none | none | 0 | n/a | no |

Counts for ADR-007's rc==0 -> `completed` rule:
- Explicit non-zero exits on a runtime fatal or N/A path exist in only 3 of 39: capabilities-enum (8), Get-ADCSMisconfig (77, 88), Get-LAPSPassword (47). The other explicit non-zero exits are argument or shell-type errors (exit 2 or 1) in group-enum, creds-hunt, juicy-files-hunt, key-harvest, linenum-fast, thickclient-hunt.
- Explicit silent `exit 0` on a path where nothing was collected: apt-source-check, container-detect, creds-hunt (131), juicy-files-hunt (42), key-harvest (79), looney-check, pwnkit-check, sudo-enum, Get-PrintNightmare.
- Accidental non-zero on a clean run: creds-hunt (bare), juicy-files-hunt, sudo-enum, imds-check (T).
- FI result: rc 0 with no real collection for apt-source-check, container-detect, host-posture, io-uring-check, key-harvest, linenum-fast, looney-check, namespaces-check, overlayfs-check, proc-hardening-check, pwnkit-check, sudo-enum, suid-gtfobins, thickclient-hunt (14 of 20 tested); rc 127 leaks from cron-enum, group-enum, writable-files; rc 1 from capabilities-enum (deliberate), creds-hunt, juicy-files-hunt.

## 3. T3 - Default-lane raw-secret emission (39 rows)

"Raw secret" = a credential value (not just its location or name) printed on stdout, or written to the harvest descriptor, in the default invocation. Default vs flag column states what turns it on.

| # | slug | emits raw secret by default? | category | lines | default or flag |
|---|---|---|---|---|---|
| 1 | apt-source-check | no | - | - | - |
| 2 | capabilities-enum | no | - | - | - |
| 3 | container-detect | no (K8s token path printed as a hint only, never the token) | - | 58-61 | - |
| 4 | creds-hunt | **yes** (bare): history lines 24-29, grep hits 34-39 (up to 200 raw lines), cloud credential files `head -10` 43-47, kubeconfig `head -20` 51-53. `--battery-safe`: stdout withheld, but the base64 secret goes raw to `ARANUM_HARVEST_FD` | cpassword-style config secrets, cloud-cred (aws/azure/gcloud), kube token/cert (stored-cred), other | bare 24-53; battery-safe emit_record 110-123, called at 181-182, 215-216, 232-233 | bare = default (no gate). Battery path = env FD plus `--battery-safe` |
| 5 | cron-enum | sometimes (low confidence): per-user crontab `cat` can print inline credentials | other | 20-22 | default |
| 6 | group-enum | no | - | - | - |
| 7 | host-posture | no (reads `/etc/shadow` but prints names only) | - | - | - |
| 8 | imds-check | no (status codes only, body discarded `-o /dev/null`) | - | - | - |
| 9 | io-uring-check | no | - | - | - |
| 10 | juicy-files-hunt | **yes**: grep samples of secret-looking lines, history greps, service lines | stored-cred, other | 76, 88, 97, 108 | default |
| 11 | key-harvest | **yes**: complete private key base64 in `secret_b64` JSONL to `ARANUM_HARVEST_FD`; stdout carries provenance only | ssh-privkey | emit_key 52-64 (call 109) | env gate: only when `ARANUM_HARVEST_FD` is an open fd (54-55); no flag |
| 12 | linenum-fast | **yes**: history greps (`head -20` raw), THICKCLIENT-CONFIG-SECRET raw lines | stored-cred, other | 139-144, 239-244 | default |
| 13 | looney-check | no | - | - | - |
| 14 | namespaces-check | no | - | - | - |
| 15 | overlayfs-check | no | - | - | - |
| 16 | proc-hardening-check | no | - | - | - |
| 17 | pwnkit-check | no | - | - | - |
| 18 | sudo-enum | no (prints sudo rules, no secrets) | - | - | - |
| 19 | suid-gtfobins | no | - | - | - |
| 20 | thickclient-hunt | **yes**: FileZilla `<Pass>`, VPN PrivateKey/psk/password, `.pgpass` / `.my.cnf`, config secrets | stored-cred, other | 101, 113, 136, 192-193 | default |
| 21 | writable-files | no | - | - | - |
| 22 | Get-ADCSMisconfig | no | - | - | - |
| 23 | Get-AlwaysInstallElevated | no | - | - | - |
| 24 | Get-DPAPIBlobs | **no**: reports blob/masterkey locations only. Contradicts its place on ADR-007 test-1 list | - | - | - |
| 25 | Get-GPPCPassword | **yes**: cpassword value printed raw; AES key and decrypt command also printed | cpassword | 60; 70-74 | default |
| 26 | Get-LAPSPassword | **yes**: v1 plaintext and v2 JSON password printed raw (the encrypted blob itself is not printed, 89) | laps-password | 80, 84 | default |
| 27 | Get-NamedPipes | no | - | - | - |
| 28 | Get-PetitPotamSignals | no | - | - | - |
| 29 | Get-PrintNightmare | no | - | - | - |
| 30 | Get-ScheduledTasks | no (task Arguments printed at 48, 52-56; incidental inline credentials possible) | other (incidental) | 48, 52-56 | default |
| 31 | Get-ServiceMisconfig | no | - | - | - |
| 32 | Get-StoredCreds | **yes**: unattend.xml lines, GPP cpassword, AutoLogon DefaultPassword, PuTTY ProxyPassword, WinSCP Password, IIS web.config, PowerShell history, WiFi `key=clear` | stored-cred, cpassword | 42, 54, 63, 71, 77, 84, 91, 99-101 | default |
| 33 | Get-ThickClientEnum | sometimes: CONFIG-SECRET raw lines (up to 60); WinSCP reports password presence only | stored-cred, other | 207 | default |
| 34 | Get-TokenPrivileges | no | - | - | - |
| 35 | Get-UnquotedServices | no | - | - | - |
| 36 | Get-WritablePathDirs | no | - | - | - |
| 37 | Invoke-HostPosture | no (autologon prints "value not shown", 615) | - | - | - |
| 38 | Invoke-PrivEscEnum | **yes**: AutoLogon DefaultPassword; `Select-String` raw lines from Desktop/Documents/inetpub/xampp (up to 200); CONFIG-SECRET raw lines (up to 40) | stored-cred, other | 215; 259-262; 404 | default |
| 39 | Test-CoercedAuth | no | - | - | - |

Outside the 39: `windows/enum.bat` line 59 (`reg query ... \| findstr /i "DefaultDomain DefaultUser DefaultPassword"`) prints the raw AutoLogon DefaultPassword. It has no slug and is not wrapped by ADR-007, but it ships in the same directory.

Totals: 10 of 39 emit raw secrets by default (creds-hunt, juicy-files-hunt, key-harvest [env-gated], linenum-fast, thickclient-hunt, Get-GPPCPassword, Get-LAPSPassword, Get-StoredCreds, Get-ThickClientEnum [sometimes], Invoke-PrivEscEnum), 2 more are marginal (cron-enum, Get-ScheduledTasks). ADR-007 test 1 lists 7 and gets 6 of the 10 right (creds-hunt, key-harvest, Get-GPPCPassword, Get-LAPSPassword, Get-StoredCreds, Get-ThickClientEnum are correct; Get-DPAPIBlobs is wrong, and linenum-fast, juicy-files-hunt, thickclient-hunt, Invoke-PrivEscEnum are missing).

## 4. T4 - Default-lane write probes and network egress (39 rows)

Egress classes: none / local-only / LAN-local / ldap-domain / sysvol-domain / imds-cloud / internet. No collector reaches `internet` or `LAN-local`. "Writes (default)" lists the path written; opt-in writers (`-o`, `-OutFile`) are shown separately because they follow CLAUDE.md section 9.3 (operator-supplied path).

| # | slug | writes (default) | opt-in write | egress (default) | lines |
|---|---|---|---|---|---|
| 1 | apt-source-check | none | - | none | - |
| 2 | capabilities-enum | none | - | none | - |
| 3 | container-detect | none | - | none | - |
| 4 | creds-hunt | none | - | none | - |
| 5 | cron-enum | none | - | none | - |
| 6 | group-enum | none | - | none | - |
| 7 | host-posture | none | - | local-only (`apt-get -s upgrade -o Debug::NoLocking=1` with 90 s timeout, `dnf -C`, `sshd -T`, `nft` as root) | - |
| 8 | imds-check | none | - | **imds-cloud, default, no gate**: GET 169.254.169.254 (29/32); GET `/latest/meta-data/` (38); PUT `/latest/api/token` (39-40); GET `metadata.google.internal` (54-55); Azure metadata (64-65). Bounded `-m 2`, bodies discarded | 29-65 |
| 9 | io-uring-check | none | - | none | - |
| 10 | juicy-files-hunt | none | - | none | - |
| 11 | key-harvest | none (explicitly) | - | none | - |
| 12 | linenum-fast | none | `-o outfile` `tee -a` | local-only (`ss`/`netstat`, `sudo -n -l`) | 18 |
| 13 | looney-check | none | - | none | - |
| 14 | namespaces-check | none on the filesystem; transient `unshare -rU -- /bin/true` creates and discards a user namespace (kernel state only) | - | none | 28 |
| 15 | overlayfs-check | none | - | none | - |
| 16 | proc-hardening-check | none | - | none | - |
| 17 | pwnkit-check | none | - | none | - |
| 18 | sudo-enum | none | - | none (`sudo -n -l` can trigger sssd/LDAP sudoers lookup indirectly, not collector-initiated) | - |
| 19 | suid-gtfobins | none | - | none | - |
| 20 | thickclient-hunt | none | `-o outfile` `tee -a` | none | 31 |
| 21 | writable-files | none | - | none | - |
| 22 | Get-ADCSMisconfig | none | - | **ldap-domain**: RootDSE (73), PKI Certificate Templates container (80-85), per-template DACL reads (125) | 73-125 |
| 23 | Get-AlwaysInstallElevated | none | - | none | - |
| 24 | Get-DPAPIBlobs | none | - | none | - |
| 25 | Get-GPPCPassword | none | - | **sysvol-domain**: default path `\\$env:USERDNSDOMAIN\SYSVOL` (28), recursive walk (48); plus local `C:\ProgramData\Microsoft\Group Policy\History` | 28, 48 |
| 26 | Get-LAPSPassword | none | - | **ldap-domain**: `DirectorySearcher` PageSize 500 on `(objectClass=computer)` (54-62, 69); `GetCurrentDomain()` (38) | 38-69 |
| 27 | Get-NamedPipes | none | - | none (`Translate()` at 31 can do a DC SID lookup indirectly) | 31 |
| 28 | Get-PetitPotamSignals | none | - | local-only (`Get-SmbServerConfiguration`, 36) | 36 |
| 29 | Get-PrintNightmare | none | - | none | - |
| 30 | Get-ScheduledTasks | none | - | none (`Translate()` at 19: indirect DC SID lookup possible) | 19 |
| 31 | Get-ServiceMisconfig | none | - | none (`Translate()` at 28, 63: indirect DC SID lookup possible) | 28, 63 |
| 32 | Get-StoredCreds | none | - | **sysvol-domain**: `\\$env:USERDNSDOMAIN\SYSVOL` walk (47-57) | 47-57 |
| 33 | Get-ThickClientEnum | none | `-OutFile` `Tee-Object` (219-221) | local-only | 219-221 |
| 34 | Get-TokenPrivileges | none | - | none | - |
| 35 | Get-UnquotedServices | **YES**: `Test-Writable` does `[IO.File]::WriteAllText(<candidateParent>\<guid>.tmp)` then `Remove-Item`, called at 63. Writes into service binary directories | - | none | 15-23, 63 |
| 36 | Get-WritablePathDirs | **YES**: `.write_test_<guid>` created and deleted in every `$env:Path` directory | - | none | 15-17 |
| 37 | Invoke-HostPosture | none | - | AD checks only under `-AdChecks` (28, 661-664; `Invoke-LdapSearch` 285-305): **ldap-domain, gated**; default lane NA | 285-305, 661-664 |
| 38 | Invoke-PrivEscEnum | **YES**: `.write_test_<guid>` in each `$env:Path` directory (219-228, `WriteAllText` at 224) | `-OutFile` `Start-Transcript` (28-30, 411) | **sysvol-domain** (`Get-SysvolRoot` 67-75, walk 200-211) and **ldap-domain** (RootDSE, MachineAccountQuota, LAPS search 315-328); the only gate is `PartOfDomain` plus FullLanguage mode | 67-75, 200-211, 315-328 |
| 39 | Test-CoercedAuth | none | - | none | - |

Totals:
- Default-lane writers (3): Get-UnquotedServices, Get-WritablePathDirs, Invoke-PrivEscEnum. All three Windows, all create-then-delete a probe file in directories the operator did not name. This conflicts with aranum `CLAUDE.md` section 9.1 as written ("no script writes to a target without an explicit `--write` flag").
- Opt-in writers (4): linenum-fast, thickclient-hunt, Get-ThickClientEnum, Invoke-PrivEscEnum (operator-supplied path, allowed by section 9.3).
- Zero-write collectors that ADR-007 test 2 names (creds-hunt, juicy-files-hunt, Get-ADCSMisconfig): all three make no writes. They are useful as zero-write controls but do not exercise the property.
- Default-lane domain egress (5): Get-ADCSMisconfig, Get-LAPSPassword, Get-GPPCPassword, Get-StoredCreds, Invoke-PrivEscEnum. Gated (1): Invoke-HostPosture under `-AdChecks`.
- Default-lane cloud egress (1): imds-check, ungated.
- Indirect resolver traffic (`NTAccount.Translate()` in Get-ServiceMisconfig, Get-NamedPipes, Get-ScheduledTasks, Get-ADCSMisconfig, Invoke-PrivEscEnum, Invoke-HostPosture; `sudo -n -l` and `id` via nss/sssd on Linux) is not collector-initiated LDAP/SMB, but it can reach a domain controller on a joined host. A strict section 3.3 inv. 3 test needs a no-egress network namespace or egress-deny rule, not a code grep.

## 5. Evidence notes

- Probe harness: `/tmp/adr008-prep/r4-work/` (clean runs `clean.*.result`, FI runs `nopath.*.result`; stdout discarded, only counts kept).
- PowerShell exit semantics, measured with pwsh 7.6.7 `-NoProfile -File` on five snippets: non-terminating error rc 0; CommandNotFound rc 0 and the script continued; caught `throw` rc 0; uncaught `throw` rc 1; failing native command rc 0. Windows PowerShell 5.1 is expected to behave the same but was not tested.
- Long-run retry: the 7 collectors that hit 240 s (capabilities-enum, creds-hunt, juicy-files-hunt, key-harvest, linenum-fast, suid-gtfobins, writable-files) were relaunched with a 1500 s ceiling under `nice -n 19` / `ionice -c3`, 4 at a time. The first four (capabilities-enum, creds-hunt bare, juicy-files-hunt default, key-harvest default) ALL hit the 1500 s ceiling again (rc 124, M), so their natural rc was never observed; their clean-path rc in T2 stays T-derived (creds-hunt 1 via L54, juicy-files-hunt 1 via L114-120, key-harvest 0, capabilities-enum 0). I stopped the remaining three (linenum-fast, suid-gtfobins, writable-files) and deleted their raw stdout rather than leave secret-bearing output in /tmp. Caveat: idle-class I/O priority slows these scans, and this host has a very large filesystem; the point stands that the ADR-007 default of 60 s is far too low for these seven and that an unbounded `find /` or `grep -r` collector needs its own limit.
- Not run: imds-check (egress). All Windows collectors (no Windows host).

## 6. ADR-007 inconsistencies this audit exposes

1. Section 2.4 says a missing dependency is `error`; section 2.5 says a missing binary exits 77. Pick one; T2 shows capabilities-enum currently does `exit 1` for exactly this case.
2. Section 2.3 slug example `get-adcsmisconfig` is lowercase; the real Windows slug is `Get-ADCSMisconfig`. Case-fold the wrapper key and keep the display slug.
3. Test 1 (raw secrets) names Get-DPAPIBlobs (location-only, not a raw emitter) and omits linenum-fast, juicy-files-hunt, thickclient-hunt, Invoke-PrivEscEnum.
4. Test 2 (no-write) names creds-hunt, juicy-files-hunt, Get-ADCSMisconfig, none of which writes; the real writers are Get-UnquotedServices, Get-WritablePathDirs, Invoke-PrivEscEnum.
5. Section 3.3 inv. 3 (no non-local egress) cannot hold as written (T4).
6. `enum.bat` is a 19th Windows file outside the 39; it prints a raw DefaultPassword and has no slug.

## 7. Owner / ADR-008 guidance

**(a) Explicit error-exit audit required in S1 before rc==0 can mean `completed`.**
- rc leaks (false `error`): creds-hunt (L54), juicy-files-hunt, sudo-enum (L75), imds-check (L66).
- False-clean: key-harvest, linenum-fast, thickclient-hunt (L200), host-posture, suid-gtfobins, and 77 candidates apt-source-check, container-detect, io-uring-check, namespaces-check, overlayfs-check, proc-hardening-check, looney-check, pwnkit-check, Get-PrintNightmare.
- Windows swallowers: Get-GPPCPassword, Get-LAPSPassword (L93-95), Get-ADCSMisconfig (L156-159), Get-StoredCreds, Invoke-PrivEscEnum, Get-ThickClientEnum, Invoke-HostPosture (in-band ERR ratio), Get-ScheduledTasks, Get-ServiceMisconfig.
- Add per-collector timeout overrides: seven Linux collectors exceed 240 s on a large host.

**(b) Relax inv. 3 with `--allow-domain-reads`** (PS `-AllowDomainReads`, env `ARANUM_ALLOW_DOMAIN_READS=1`; distinct from `--imds-probe`): Get-ADCSMisconfig, Get-LAPSPassword, Get-GPPCPassword, Get-StoredCreds (SYSVOL block), Invoke-PrivEscEnum (SYSVOL and LDAP blocks), Invoke-HostPosture (alias of `-AdChecks`). Without it these emit `Miss` and exit 77. Gate imds-check behind `--imds-probe` (currently ungated).

**(c) Test 1 raw-secret list (10):** creds-hunt, key-harvest, linenum-fast, juicy-files-hunt, thickclient-hunt, Get-GPPCPassword, Get-LAPSPassword, Get-StoredCreds, Get-ThickClientEnum, Invoke-PrivEscEnum. Keep Get-DPAPIBlobs as a metadata-only negative control; add `enum.bat`.

**(d) Test 2 default-write list (3):** Get-WritablePathDirs, Get-UnquotedServices, Invoke-PrivEscEnum. Decide: gate behind an explicit `-WriteProbe` or replace with ACL reads (CLAUDE.md section 9.1). Opt-in writers (`-o`, `-OutFile`) get a separate test.
