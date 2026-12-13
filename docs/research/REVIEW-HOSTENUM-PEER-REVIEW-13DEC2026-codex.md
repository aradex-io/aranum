# Independent Phase 0 → Phase 1 gate review

## Verdict

**REJECT for Phase 1 triage in its current form.**

The artefact correctly inventories 21 Linux and 18 Windows files and correctly identifies the structured POSTURE path, but it is not yet a reliable coverage baseline. Material problems include:

- The run topology is substantially wrong: Linux `--with-battery` already includes 15 of the standalones, while the Windows bulk runner uses `Invoke-PrivEscEnum.ps1` by default.
- The oracle totals are arithmetically wrong and measure output syntax rather than finding truth.
- Multiple Windows checks do not evaluate effective ACLs.
- Several scripts promote presence, version, or policy hints to confirmed exploitability.
- The proposed Phase 5 shape would violate CLAUDE §9 through default target writes and automatic transfer of credential material.
- Several failures are silently converted into clean negatives because the scripts lack a separate execution-result contract.

This was a static read of all requested files; no scripts were run and no git operation was performed.

---

## Row-by-row verification of §2 and §3

### Linux inventory

| Script | Verdict against §2 |
|---|---|
| `apt-source-check.sh` | **Overstated.** It calls all listed directories root hook locations, including `/var/lib/apt`, `/var/cache/apt`, and `/var/lib/dpkg`, and treats any group-writable object as writable by the current principal without checking group membership ([lines 18–36](/srv/share/dev/aranum/standalones/linux/apt-source-check.sh:18)). `APT_CONFIG` only describes the enumerator’s current environment, not whether a future privileged apt process preserves it ([lines 48–54](/srv/share/dev/aranum/standalones/linux/apt-source-check.sh:48)). |
| `capabilities-enum.sh` | Purpose is broadly correct, but the finding set is not “exploitable capabilities.” It promotes informational capabilities such as `cap_net_raw`, `cap_net_bind_service`, `cap_audit_write`, and `cap_kill`, and does not distinguish effective from permitted/inheritable file-capability forms ([lines 5–18](/srv/share/dev/aranum/standalones/linux/capabilities-enum.sh:5)). |
| `container-detect.sh` | Partial inventory, not a reliable escape oracle. Socket existence is treated as dangerous without testing access, a broad hexadecimal substring is used as the privileged-container test, and systemd as PID 1 is treated as possible host-PID sharing ([lines 32–46](/srv/share/dev/aranum/standalones/linux/container-detect.sh:32), [lines 76–83](/srv/share/dev/aranum/standalones/linux/container-detect.sh:76)). |
| `creds-hunt.sh` | Implements both modes, but its structured contract is corrupt for password records: after deriving `scope` and `domain`, it resets them to `unknown` and empty immediately before emission ([lines 188–216](/srv/share/dev/aranum/standalones/linux/creds-hunt.sh:188)). Missing/invalid harvest FD silently discards records while returning success ([lines 110–122](/srv/share/dev/aranum/standalones/linux/creds-hunt.sh:110)). |
| `cron-enum.sh` | **Optimistic.** “Writable scripts referenced by cron” means only absolute, space-free `.sh`, `.py`, `.pl`, or `.rb` paths. It misses binaries, relative paths, quoted paths, paths containing spaces, shell indirection and interpreter arguments ([lines 29–34](/srv/share/dev/aranum/standalones/linux/cron-enum.sh:29)). Wildcard output is not tied to a writable working directory ([lines 55–60](/srv/share/dev/aranum/standalones/linux/cron-enum.sh:55)). |
| `group-enum.sh` | Enumerates groups, but several `[+]` results are only informational. Membership alone does not prove a usable Docker socket, log-readable secrets, device access, or a root transition. |
| `host-posture.sh` | The structured framing is real. Important semantic defects remain: `systemctl` errors collapse to “inactive” ([lines 69–76](/srv/share/dev/aranum/standalones/linux/host-posture.sh:69)); active firewall service means PASS without validating rules ([lines 231–245](/srv/share/dev/aranum/standalones/linux/host-posture.sh:231)); the static SSH fallback applies assumed defaults and ignores all configuration after the first `Match` ([lines 252–317](/srv/share/dev/aranum/standalones/linux/host-posture.sh:252)); literal `NOPASSWD` text is counted without effective sudo-rule evaluation ([lines 346–356](/srv/share/dev/aranum/standalones/linux/host-posture.sh:346)). |
| `imds-check.sh` | **Claim refuted.** §2 says “no fetch,” but the script performs AWS metadata GETs and a token-issuing HTTP `PUT`, plus GCP and Azure metadata requests ([lines 28–40](/srv/share/dev/aranum/standalones/linux/imds-check.sh:28), [lines 53–66](/srv/share/dev/aranum/standalones/linux/imds-check.sh:53)). A response from `169.254.169.254/` is also insufficient to identify a cloud metadata service. |
| `io-uring-check.sh` | Reports a surface candidate, not actual reachability or vulnerability. Kernel version plus absent/zero sysctl does not establish `CONFIG_IO_URING`, seccomp/LSM allowance, syscall success, or an unpatched CVE ([lines 67–83](/srv/share/dev/aranum/standalones/linux/io-uring-check.sh:67)). |
| `juicy-files-hunt.sh` | The §2 marker is wrong: the filename section emits bare paths, not `[+] filename-regex` ([lines 55–65](/srv/share/dev/aranum/standalones/linux/juicy-files-hunt.sh:55)). Content scans print matching secret-bearing lines and weak-password samples ([lines 68–89](/srv/share/dev/aranum/standalones/linux/juicy-files-hunt.sh:68)). |
| `key-harvest.sh` | **Claim refuted.** A BEGIN marker without a matching END marker is still called a “complete private key” because the `awk` capture runs to EOF ([lines 87–108](/srv/share/dev/aranum/standalones/linux/key-harvest.sh:87)). The input is truncated to the first `MAX_FILES` filesystem entries before key detection, causing large false-negative regions ([lines 111–112](/srv/share/dev/aranum/standalones/linux/key-harvest.sh:111)). |
| `linenum-fast.sh` | The broad purpose is accurate, but it leaks matching history/config lines and treats a readable Docker socket as root-equivalent without testing usable connect/write access ([lines 137–164](/srv/share/dev/aranum/standalones/linux/linenum-fast.sh:137)). Contrary to P3-6, color is disabled for non-TTY output ([lines 15–21](/srv/share/dev/aranum/standalones/linux/linenum-fast.sh:15)). |
| `looney-check.sh` | A version-window candidate only. Distro backports and linkage of relevant SUID programs are not verified. It must never be graded as confirmed vulnerability. |
| `namespaces-check.sh` | The empirical `unshare` test is real, but successful user-namespace creation is an attack-surface fact, not a vulnerability by itself ([lines 25–35](/srv/share/dev/aranum/standalones/linux/namespaces-check.sh:25)). |
| `overlayfs-check.sh` | **Severely optimistic.** It prints `CRITICAL ... vulnerable` from hard-coded Ubuntu ABI ranges even when overlayfs is unavailable or unprivileged user namespaces are disabled; those prerequisites are printed but not used in the verdict ([lines 15–38](/srv/share/dev/aranum/standalones/linux/overlayfs-check.sh:15)). |
| `proc-hardening-check.sh` | Contains an unflagged precedence bug: `[ -z "$ctx" ] || [ "$ctx" = unconfined ] && flag ...` can flag an empty/unreadable context as “unconfined” ([lines 62–66](/srv/share/dev/aranum/standalones/linux/proc-hardening-check.sh:62)). Several sysctl findings also describe system surface without current-principal exploitability. |
| `pwnkit-check.sh` | Version candidate only. `command -v pkexec` absence is treated as not vulnerable even though it can merely be absent from `PATH`. |
| `sudo-enum.sh` | `sudo -n -l` failure, missing sudo, no privileges and password-required cases collapse into the same prose result. GTFOBins matching does not account for allowed arguments, command digests, `NOEXEC`, or wrapper constraints. |
| `suid-gtfobins.sh` | **Claim refuted.** It scans both SUID and SGID files, does not require root ownership, then links every matched basename to a `#suid` technique ([lines 14–24](/srv/share/dev/aranum/standalones/linux/suid-gtfobins.sh:14)). An SGID binary owned by a nonprivileged group is not a root SUID finding. |
| `thickclient-hunt.sh` | Presence inventory is emitted as findings. Every `/opt`, Flatpak or Snap child and every matching GUI process becomes `[+] THICKCLIENT-APP` ([lines 59–75](/srv/share/dev/aranum/standalones/linux/thickclient-hunt.sh:59)). Despite its “never exfiltrates” header, it prints FileZilla passwords, VPN private keys/password lines, database credentials and config secret lines ([lines 92–113](/srv/share/dev/aranum/standalones/linux/thickclient-hunt.sh:92), [lines 125–136](/srv/share/dev/aranum/standalones/linux/thickclient-hunt.sh:125), [lines 182–195](/srv/share/dev/aranum/standalones/linux/thickclient-hunt.sh:182)). |
| `writable-files.sh` | Bare paths from systemd and init scans do not use the claimed marker. It scans both system and user unit trees while describing “root units”; its `ExecStart` parser discards quoted/space-containing paths ([lines 15–28](/srv/share/dev/aranum/standalones/linux/writable-files.sh:15)). “Files owned by current user in odd locations” is not proof of a privileged consumer ([lines 56–59](/srv/share/dev/aranum/standalones/linux/writable-files.sh:56)). |

### Windows inventory

| Script | Verdict against §3 |
|---|---|
| `Get-ADCSMisconfig.ps1` | **Optimistic.** “Conservative deny-wins” is not Windows effective ACL evaluation: any matching broad deny suppresses all matching allows regardless of ACE order, object scope or the actual caller token ([lines 46–65](/srv/share/dev/aranum/standalones/windows/Get-ADCSMisconfig.ps1:46)). ESC1/2 do not establish that a template is published by a CA; ESC2 ignores manager approval and RA signatures; ESC4 flags permissions granted to arbitrary non-admin principals without proving current-user reachability ([lines 132–154](/srv/share/dev/aranum/standalones/windows/Get-ADCSMisconfig.ps1:132)). |
| `Get-AlwaysInstallElevated.ps1` | Correctly requires both HKLM and HKCU settings. This row is substantially accurate. |
| `Get-DPAPIBlobs.ps1` | Presence is not “accessible” in the oracle sense: access errors are suppressed and ordinary DPAPI/browser data presence is inventory, not a vulnerability. There is no stable completed-clean result. |
| `Get-GPPCPassword.ps1` | Detects cpassword correctly, but prints the complete value ([lines 55–60](/srv/share/dev/aranum/standalones/windows/Get-GPPCPassword.ps1:55)). No cpassword on reachable SYSVOL is a valid clean result, not HONEST-SKIP. Unreachable and reachable-clean paths are not separately framed. |
| `Get-LAPSPassword.ps1` | `$DomainController` is resolved and printed but never used in the LDAP bind; `$SearchBase` alone constructs the ADSI root ([lines 36–55](/srv/share/dev/aranum/standalones/windows/Get-LAPSPassword.ps1:36)). A search exception is logged and then converted to “No LAPS-readable” ([lines 68–106](/srv/share/dev/aranum/standalones/windows/Get-LAPSPassword.ps1:68)). It also prints cleartext LAPS values. |
| `Get-NamedPipes.ps1` | **Threat model is inverted.** Writable access to an existing server pipe does not let the client impersonate the privileged server. Windows permits the **server end** to impersonate the connected client, not the reverse ([lines 40–67](/srv/share/dev/aranum/standalones/windows/Get-NamedPipes.ps1:40); [Microsoft named-pipe impersonation documentation](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client)). ACL evaluation is allow-only. |
| `Get-PetitPotamSignals.ps1` | Missing/failed `Get-SmbServerConfiguration` yields `$null`, which is reported as signing not required ([lines 35–40](/srv/share/dev/aranum/standalones/windows/Get-PetitPotamSignals.ps1:35)). Service state does not establish EFSRPC/DFS/Spooler reachability, and `CertSvc` running does not establish HTTP enrollment or ESC8 ([lines 55–79](/srv/share/dev/aranum/standalones/windows/Get-PetitPotamSignals.ps1:55)). |
| `Get-PrintNightmare.ps1` | Reads policy state, but incorrectly promotes missing `RestrictDriverInstallationToAdministrators` to exploitable. Current Windows defaults restrict driver installation when the policy is absent, and the script does not check build/update state ([lines 42–74](/srv/share/dev/aranum/standalones/windows/Get-PrintNightmare.ps1:42); [Microsoft printer policy documentation](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers)). It reads `UpdatePromptSettings` and `DisableWebPnPDownload` but does not use them in the verdict. |
| `Get-ScheduledTasks.ps1` | **Claim refuted.** It records action arguments but tests only `Action.Execute`; a privileged task launching `powershell.exe -File writable.ps1` is missed ([lines 27–51](/srv/share/dev/aranum/standalones/windows/Get-ScheduledTasks.ps1:27)). ACL evaluation ignores deny/effective-right semantics. |
| `Get-ServiceMisconfig.ps1` | Binary/registry ACL checks are allow-only. The “service DACL” section merely looks for raw `WD`, `BU`, or `AU` substrings; it never decodes service rights such as `SERVICE_CHANGE_CONFIG` or applies deny ACEs ([lines 71–78](/srv/share/dev/aranum/standalones/windows/Get-ServiceMisconfig.ps1:71)). |
| `Get-StoredCreds.ps1` | Broad credential inventory, but emits secret-bearing unattend lines, cpassword lines, `DefaultPassword`, PuTTY proxy passwords, WinSCP passwords, web.config lines, history and Wi-Fi clear keys ([lines 39–101](/srv/share/dev/aranum/standalones/windows/Get-StoredCreds.ps1:39)). It also emits `[+]` for every target GPP XML before verifying `cpassword`. |
| `Get-ThickClientEnum.ps1` | Every installed application and GUI process is a positive finding ([lines 60–93](/srv/share/dev/aranum/standalones/windows/Get-ThickClientEnum.ps1:60)). It emits an unconditional RDP-credential finding before `cmdkey` produces any credential ([line 131](/srv/share/dev/aranum/standalones/windows/Get-ThickClientEnum.ps1:131)). Its broad config regex prints complete matching lines ([lines 191–208](/srv/share/dev/aranum/standalones/windows/Get-ThickClientEnum.ps1:191)). |
| `Get-TokenPrivileges.ps1` | Stable marker, but “exploitability map” includes `SeShutdownPrivilege` and explicitly non-privesc `SeChangeNotifyPrivilege` ([lines 12–30](/srv/share/dev/aranum/standalones/windows/Get-TokenPrivileges.ps1:12)). Parsing literal English `Enabled` is locale-sensitive. |
| `Get-UnquotedServices.ps1` | Performs a real write/delete probe by default ([lines 15–22](/srv/share/dev/aranum/standalones/windows/Get-UnquotedServices.ps1:15)). Parent writability does not prove the exact loader candidate can be created or replaced, and disabled/non-starting services are still surfaced. |
| `Get-WritablePathDirs.ps1` | Performs a real write/delete probe by default ([lines 11–18](/srv/share/dev/aranum/standalones/windows/Get-WritablePathDirs.ps1:11)). It does not normalize quoting or expand environment variables in individual PATH elements. |
| `Invoke-HostPosture.ps1` | Structured contract is real, but structural “high oracle” does not imply correct truth. CIM failures silently leave default workgroup/build values ([lines 128–144](/srv/share/dev/aranum/standalones/windows/Invoke-HostPosture.ps1:128)); absent SMB1 settings can become PASS without using build context ([lines 427–435](/srv/share/dev/aranum/standalones/windows/Invoke-HostPosture.ps1:427)); zero adapters becomes NetBIOS PASS ([lines 461–465](/srv/share/dev/aranum/standalones/windows/Invoke-HostPosture.ps1:461)); AD password-policy rows describe only the default domain policy, not fine-grained policies ([lines 687–718](/srv/share/dev/aranum/standalones/windows/Invoke-HostPosture.ps1:687)). |
| `Invoke-PrivEscEnum.ps1` | **Integration and purpose claims are wrong.** It is the Windows bulk runner’s default script, not ORPHAN, and it reimplements subsets rather than invoking sibling files ([bulk runner lines 126–129](/srv/share/dev/aranum/aranumtoolkit/network/bulk-enum-windows.py:126)). It unconditionally flags unquoted paths and privileged tasks, performs a PATH write probe, and prints raw secrets ([lines 125–170](/srv/share/dev/aranum/standalones/windows/Invoke-PrivEscEnum.ps1:125), [lines 215–225](/srv/share/dev/aranum/standalones/windows/Invoke-PrivEscEnum.ps1:215), [lines 394–405](/srv/share/dev/aranum/standalones/windows/Invoke-PrivEscEnum.ps1:394)). |
| `Test-CoercedAuth.ps1` | Checks hints, not viable chains. “DCOM applications enumerable > 0” does not prove a usable coercion/activation primitive, while Spooler plus `SeImpersonate` remains a candidate rather than confirmed SYSTEM escalation ([lines 44–56](/srv/share/dev/aranum/standalones/windows/Test-CoercedAuth.ps1:44)). |

---

## 1. Missing bug classes the artefact does not flag

I count **16 distinct missing bug classes**:

1. **M1 — Default target mutation:** the three Windows write-probe implementations are not identified as §9 violations.
2. **M2 — Automatic secret transfer:** raw credentials and complete private keys are transported in stdout/harvest records.
3. **M3 — Extractor completeness and input-order starvation:** `key-harvest.sh` accepts unterminated keys and truncates before filtering.
4. **M4 — Structured metadata corruption:** `creds-hunt.sh` destroys parsed `auth_scope` and domain before emission.
5. **M5 — Allow-only ACL analysis:** ADCS, named pipes, tasks, services and composite checks do not compute effective rights.
6. **M6 — Missing exploitability prerequisites:** published CA template, approval/signature gates, service startability, exact loader candidate, patch state and current-principal reachability.
7. **M7 — Named-pipe client/server impersonation inversion.**
8. **M8 — Indirect payload omission:** scheduled-task action arguments and script payloads are ignored.
9. **M9 — Error-to-clean conversion:** LAPS search errors, `systemctl` failures, missing SMB cmdlet results and sudo errors become clean or vulnerable conclusions.
10. **M10 — Version/default/backport conflation:** OverlayFS, io_uring, PwnKit, Looney Tunables and PrintNightmare signals are promoted beyond what their evidence establishes.
11. **M11 — Inventory-as-vulnerability:** thick-client applications, GUI processes, DPAPI stores and ordinary container tokens are emitted as findings.
12. **M12 — Presence/readability-as-usability:** Docker/container sockets, Kubernetes token files and service presence are treated as actionable without an authorization test.
13. **M13 — Parser/precedence defects:** `proc-hardening-check.sh`, cron/systemd path parsing, quoted paths and shell indirection.
14. **M14 — No execution-result envelope:** the Linux composed payload ends with forced `exit 0`, preventing per-collector failure accounting ([lines 378–391](/srv/share/dev/aranum/aranumtoolkit/network/bulk-enum-linux.sh:378)).
15. **M15 — Posture score hides errors:** the dashboard denominator includes only PASS/FAIL/WARN; one PASS plus forty ERR results in `100%` ([lines 4991–4999](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:4991)).
16. **M16 — Finding search export drops evidence:** findings use `line`, but `data.json` exports `f.get("text")`, making the searchable line empty ([dashboard lines 2795–2806](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:2795), [finding schema lines 591–606](/srv/share/dev/aranum/aranumtoolkit/network/report.py:591)).

---

## 2. Optimistic coverage claims refuted

I count **18 §2/§3 claims refuted**:

1. Apt data/cache directories are not all executable root-hook locations.
2. IMDS performs fetches and an HTTP PUT despite “no fetch.”
3. io_uring does not demonstrate syscall reachability or an unpatched CVE.
4. Juicy-file filename output does not have the claimed marker.
5. Key harvesting does not guarantee complete keys.
6. Cron coverage is limited to four absolute script extensions.
7. The SUID row includes SGID and non-root-owned binaries.
8. Writable-files does not limit executable targets to root units.
9. ADCS “conservative deny-wins” is not effective-rights evaluation.
10. DPAPI “accessible” is inferred from presence and suppressed errors.
11. LAPS does not use its `DomainController` parameter and converts search errors to clean.
12. Named-pipe “writable by current user” is allow-only and does not establish escalation.
13. PrintNightmare does not establish exploitable configuration.
14. Scheduled-task coverage ignores script/executable payloads in action arguments.
15. Service DACL rights are not decoded.
16. Token “exploitability” includes non-privesc privileges.
17. `Invoke-PrivEscEnum.ps1` does not rerun sibling scripts; it reimplements subsets.
18. `Test-CoercedAuth.ps1` does not establish viable coerced-auth chains.

---

## 3. False-positive conditions the artefact missed

### Linux

- **Apt:** unrelated group-writable directories/files and ordinary package databases become root-hook findings.
- **Capabilities:** benign or limited capabilities are promoted to GTFOBins findings regardless of effective flag or binary behavior.
- **Containers:** socket/token presence, systemd PID 1 and broad CapEff substring matching.
- **Cron:** any selected command containing `*` is printed without a writable working directory or option-injection proof.
- **Groups:** informational memberships become privesc findings without a usable privileged resource.
- **Host posture:** service-active firewall PASS, inline-comment `NOPASSWD`, static SSH defaults, and service-query errors.
- **IMDS:** any HTTP response from the AWS link-local address is called a cloud metadata endpoint.
- **io_uring/namespaces:** reachable feature surface is treated as known-CVE risk.
- **OverlayFS:** ABI range alone produces `CRITICAL`, even with required primitives unavailable.
- **SUID/SGID:** non-root SGID binaries are linked to SUID escalation recipes.
- **Thick client/juicy files:** normal installed applications, paths, examples, documentation and placeholder passwords.
- **linenum:** readable Docker socket and coarse kernel versions.
- **proc hardening:** empty MAC context can be called unconfined.

### Windows

- **ADCS:** unpublished templates, ESC2 templates with approval/signature gates, and ESC4 rights held by unrelated principals.
- **Named pipes:** all writable existing pipes are presented as possible SYSTEM impersonation paths.
- **PetitPotam:** absent SMB configuration output is treated as signing disabled; EFS/CertSvc service state is overinterpreted.
- **PrintNightmare:** an absent policy value is called vulnerable despite patched defaults.
- **Services/tasks:** allow ACE substrings without deny ordering, exact rights, parent replacement or current-principal effective access.
- **Stored creds/GPP:** every target GPP XML is marked positive before finding `cpassword`.
- **Thick client:** every installed application/process and an unconditional `cmdkey` announcement.
- **Token privileges:** `SeChangeNotifyPrivilege` and `SeShutdownPrivilege` are presented in the exploitable set.
- **Composite:** all unquoted services, privileged tasks and WebClient-running hosts are emitted as findings without the missing exploit preconditions.
- **Coerced auth:** DCOM inventory count and Spooler state become viable-chain claims.
- **Host posture:** silent context discovery failures, zero-adapter NetBIOS PASS and overly broad Kerberoast FAIL.

---

## 4. P-ranking errors

### Items that must move to P0

1. **CLAUDE §9 compliance.** The current P0 list omits default writes and raw-secret transfer. No live sweep should run until these are removed or explicitly gated.
2. **Execution/result framing.** Every script requires a terminal `RESULT` record distinguishing completed-clean, finding, not-applicable, dependency failure, runtime error and timeout.
3. **Effective-rights correctness.** The Windows ACL scripts cannot be ground-truthed by pinning their current markers; their underlying predicates are wrong.
4. **Candidate versus confirmed semantics.** Version, presence and policy hints must not be mapped directly to critical confirmed findings.
5. **Actual run topology.** The sweep plan must first acknowledge which scripts are already composed into the runners.
6. **Invalid documented entry point.** The dashboard advertises an `auto-enum.sh --with-posture` command that the parser rejects.

### Existing rankings that are too high or prescribe the wrong remedy

- **P0-1:** A marker registry is necessary, but freezing current markers would stabilize false positives. The semantic predicate and result states must be fixed first.
- **P0-2:** Dedup is a P0 contract issue, but stripping host identity is wrong for host findings. Existing exact dedup must also be acknowledged.
- **P0-3:** Fixtures remain essential, but the proposed plants are not one-to-one with the actual scripts; for example, a Linux cpassword-shaped file does not test the Windows GPP collector.
- **P0-4:** Two credential output modes are not themselves a P0. Running either automatically is an OPSEC problem; the default Phase 5 lane should run neither secret-transfer mode.
- **P0-5:** “Deduplicate by dispatcher ID” guarantees that different scripts producing the same finding remain separate. Dedup must be source-independent.
- **P0-6:** Marker-to-rule documentation is P1 after the schema and semantic predicates are fixed.

### P1/P2/P3 corrections

- **P1-1 is valid.** Host pages show finding counts, but host-only `linenum`/`winenum` findings have no port inventory row and therefore no finding-detail band ([host renderer lines 1835–1899](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:1835)).
- **P1-3 is false and should be removed/demoted.** AD-category findings already render on the AD page; the missing piece is reliable domain attribution, not page routing.
- **P1-4 must become P0 documentation/run-shape work.** `auto-enum.sh` has no `--with-posture` or `--with-battery` parser branch ([lines 159–194](/srv/share/dev/aranum/aranumtoolkit/network/auto-enum.sh:159)). `local-enum.py` is the component that forwards them to the platform runners ([lines 907–924](/srv/share/dev/aranum/aranumtoolkit/network/local-enum.py:907), [lines 937–960](/srv/share/dev/aranum/aranumtoolkit/network/local-enum.py:937)).
- **P2-5 is inaccurately worded.** `-w` uses the kernel’s effective access decision and can reflect ACLs; the actual gap is explicit ACL provenance/effective-right reporting.
- **P3-4 is false.** The “specific” CVE scripts remain version/configuration heuristics, especially OverlayFS and io_uring.
- **P3-5 is false.** `Get-NamedPipes.ps1` translates group SIDs to NTAccount strings and adds the current NTAccount name; it does not mix SIDs and names ([lines 29–34](/srv/share/dev/aranum/standalones/windows/Get-NamedPipes.ps1:29)). Its real defect is allow-only ACL analysis and the inverted impersonation model.
- **P3-6 is partially false.** `linenum-fast.sh` disables colors off-TTY. `host-posture.sh` uses structured output rather than unconditional colored result markers.

---

## 5. Overlap-matrix misses

The matrix omits or misclassifies these material overlaps:

1. `host-posture.sh` overlaps `sudo-enum.sh`/`linenum-fast.sh` on NOPASSWD.
2. `host-posture.sh` overlaps `cron-enum.sh`, `writable-files.sh` and `linenum-fast.sh` on cron/path permissions.
3. `host-posture.sh` overlaps `container-detect.sh` and `linenum-fast.sh` on Docker socket exposure.
4. `host-posture.sh` overlaps `namespaces-check.sh` and `proc-hardening-check.sh` on user namespaces/sysctls/LSM.
5. `linenum-fast.sh` contains an inlined thick-client block, but the workstation row lists only `thickclient-hunt.sh`.
6. `linenum-fast.sh` overlaps `creds-hunt.sh`, `juicy-files-hunt.sh` and `key-harvest.sh` on histories, config secrets and SSH key material.
7. Windows AlwaysInstallElevated is implemented in `Invoke-PrivEscEnum.ps1` and checked by `Invoke-HostPosture.ps1`, but has no overlap row.
8. `Invoke-PrivEscEnum.ps1` overlaps `Get-ScheduledTasks.ps1`, `Get-TokenPrivileges.ps1`, `Get-WritablePathDirs.ps1`, `Get-StoredCreds.ps1`, `Get-GPPCPassword.ps1`, `Get-LAPSPassword.ps1`, `Get-ThickClientEnum.ps1` and the coercion checks.
9. `Get-StoredCreds.ps1` overlaps thick-client PuTTY/WinSCP material, not only DPAPI/GPP.
10. The coercion row omits the composite WebClient signal and improperly groups existing named-pipe ACLs with authentication coercion.
11. `Get-PrintNightmare.ps1` is incorrectly placed under “Kernel CVE triage”; it overlaps Spooler/coercion and Windows posture, not Linux kernel-version checks.
12. The “Kernel CVE triage” Linux row conflates PwnKit and Looney Tunables—userspace package vulnerabilities—with actual kernel surfaces.

---

## 6. Dashboard-integration-gap claims

### Confirmed

- POSTURE collection and rendering are real. The dashboard delegates collection to `report.collect()` ([lines 763–780](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:763)), normalizes host/domain posture, renders per-host posture cards and renders domain posture.
- A dedicated host-enum section is needed because host-only findings are counted but not displayed in the port-based detail table.
- Host-enum-specific KB classes are needed for meaningful separation such as writable cron payload versus writable systemd target.
- HARVEST promotion/redaction is invoked after Linux battery execution ([lines 859–865](/srv/share/dev/aranum/aranumtoolkit/network/bulk-enum-linux.sh:859)).

### Wrong or materially misleading

1. **Linux ORPHAN classification is wrong.** `BATTERY_SCRIPTS` already includes 15 scripts: PwnKit, Looney, OverlayFS, capabilities, writable files, groups, sudo, SUID, cron, apt, io_uring, container, proc hardening, creds and key harvesting ([lines 57–74](/srv/share/dev/aranum/aranumtoolkit/network/bulk-enum-linux.sh:57)). Together with default `linenum-fast.sh` and optional posture, 17 of 21 scripts have a runner path. The four excluded standalones are IMDS, juicy files, namespaces and thick client.
2. **Windows ORPHAN count is wrong.** `Invoke-PrivEscEnum.ps1` is the default bulk payload, while posture is optional ([lines 126–129](/srv/share/dev/aranum/aranumtoolkit/network/bulk-enum-windows.py:126)). Therefore 16, not 17, dedicated scripts lack direct runner wiring.
3. **The dashboard does not itself pattern-match the markers.** `report-dashboard.py` delegates to `report.py`; the claim should attribute rule ownership there.
4. **H-6 grouping already exists.** It groups first by KB ID and otherwise normalized evidence, then renders affected hosts and expandable members ([lines 2268–2286](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:2268), [lines 2369–2448](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:2369)). The gap is class quality, not absence of grouped rendering.
5. **Exact dedup already exists.** `report.py` deduplicates on host/endpoint/service/severity/evidence identity and then performs echo/cross-source collapse ([lines 1917–2019](/srv/share/dev/aranum/aranumtoolkit/network/report.py:1917)). It does not yet provide the desired cross-script host-class identity, but P0-2 incorrectly implies no dedup contract exists.
6. **AD findings already render on the AD page.** `render_ad` selects all non-domain findings with `category == "ad"` and groups them by AD family ([lines 4740–4799](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:4740)). ADCS/LAPS/GPP are not confined to host pages.
7. **The dashboard’s populate command is invalid.** It advertises `auto-enum.sh --with-posture` ([line 5081](/srv/share/dev/aranum/aranumtoolkit/network/report-dashboard.py:5081)), but that script rejects the flag.
8. **HARVEST-FD is not a dashboard integration rail.** It is a secret-storage/redaction path. No dashboard renderer consumes the secret records.
9. **Oracle distribution is arithmetically wrong.** The table itself contains **4 high, 17 medium, 16 low and 2 n/a**, not 3/10/24/2 ([review lines 205–229](/srv/share/dev/aranum/docs/research/REVIEW-HOSTENUM-13DEC2026-v0.36.31-coverage.md:205)).
10. **Oracle grading is inconsistently applied.** `group-enum`, capabilities, PwnKit, Looney, OverlayFS, io_uring and several Windows scripts have stable uppercase markers at least as parseable as entries rated medium. Conversely, structured JSON does not make `creds-hunt` high-quality when it silently drops output or emits corrupted scope.
11. **Dashboard posture percentage is not an oracle score.** ERR and NA are excluded from the denominator, so it cannot be used as a measure of collector success or evidence completeness.

---

## 7. CLAUDE §9 violations Phase 5 would introduce

CLAUDE §9 prohibits target writes without explicit write/exploit flags and prohibits automatic upload/exfiltration ([lines 160–169](/srv/share/dev/aranum/CLAUDE.md:160)).

I count **15 concrete script × mechanism violations** if Phase 5 follows the current design:

1. `imds-check.sh`: token-issuing HTTP PUT without an explicit side-effect flag.
2. `Get-UnquotedServices.ps1`: creates and deletes a target file by default.
3. `Get-WritablePathDirs.ps1`: creates and deletes target files by default.
4. `Invoke-PrivEscEnum.ps1`: performs the same PATH write probe in the default Windows bulk payload.
5. `creds-hunt.sh --battery-safe`: automatically sends complete secrets through `ARANUM_HARVEST_FD`.
6. `key-harvest.sh`: automatically sends complete private keys through the harvest FD.
7. `creds-hunt.sh` bare mode: prints raw history/config/cloud/Kubernetes credential material.
8. `juicy-files-hunt.sh`: prints matching secret-bearing lines and weak-password samples.
9. `linenum-fast.sh`: prints secret-bearing histories and thick-client config lines.
10. `thickclient-hunt.sh`: prints FileZilla, VPN, DB and application config secret lines.
11. `Get-GPPCPassword.ps1`: prints the complete decryptable `cpassword`.
12. `Get-LAPSPassword.ps1`: prints cleartext LAPS passwords.
13. `Get-StoredCreds.ps1`: prints AutoLogon, PuTTY, WinSCP, Wi-Fi and configuration secrets.
14. `Get-ThickClientEnum.ps1`: prints full matching config-secret lines.
15. `Invoke-PrivEscEnum.ps1`: prints AutoLogon and application-config secrets in the default remote sweep.

A mode-600 destination does not cure the invariant: the violation occurs when secret bytes are automatically extracted from the target and transported. Standard findings should contain redacted metadata and an opaque local reference only.

---

## 8. Recommendations for ADR-005

### 8.1 Canonical finding contract

Use **per-host/per-entity findings as the stored truth**. Grouped findings should be a materialized dashboard view, not a separate persisted finding type.

Every execution should emit an envelope such as:

```json
{
  "schema": "host-enum-1",
  "run_id": "...",
  "host_id": "...",
  "script_id": "windows.get-scheduled-tasks",
  "script_version": "...",
  "execution_status": "completed",
  "started_at": "...",
  "finished_at": "...",
  "result_count": 1
}
```

Every finding should carry:

```json
{
  "check_id": "WIN-TASK-WRITABLE-PAYLOAD",
  "class_id": "host.scheduled-task.writable-payload",
  "scope": "host",
  "entity_type": "scheduled_task",
  "entity_key": "\\Vendor\\TaskName",
  "verdict": "confirmed",
  "severity": "high",
  "confidence": "high",
  "evidence_public": "...redacted...",
  "secret_ref": null,
  "source_script": "windows.get-scheduled-tasks"
}
```

Execution status must be separate from finding verdict:

- `completed`
- `skipped_not_applicable`
- `skipped_dependency`
- `error`
- `timeout`

Finding verdict:

- `confirmed`
- `candidate`
- `informational`

Do not represent a clean run as absence of all output. Require a terminal result record with `result_count: 0`.

### 8.2 Dedup key

Do not deduplicate by dispatcher ID and do not strip host identity from the canonical stored key.

Recommended identity:

```text
SHA256(
  scope_identity
  || class_id
  || normalized_entity_type
  || normalized_entity_key
  || normalized_public_evidence_fingerprint
)
```

Examples of `entity_key`:

- canonical file path
- service name
- scheduled-task path
- certificate-template DN
- group or privilege name
- CVE plus package/kernel identity
- socket path
- AD object GUID/DN

When several scripts emit the same key, merge their source scripts and evidence into provenance arrays. Secrets must never participate as plaintext in the hash; use an opaque `secret_ref` or a keyed fingerprint held outside ordinary artefacts.

Dashboard grouping should use `(class_id, scope)` and calculate the affected-host set from canonical per-host findings.

### 8.3 HONEST-SKIP boundary

Use HONEST-SKIP only when the check is genuinely inapplicable:

- ADCS/LAPS/GPP on a host confirmed not domain-joined.
- ADCS where the domain has no certificate-template/CA infrastructure.
- IMDS on a host confirmed not to be a cloud instance.
- Platform-specific check on the wrong platform.

These are **clean results, not skips**:

- No `cpassword` in reachable SYSVOL.
- No readable LAPS password after a successful LDAP search.
- No container or Kubernetes token.
- No thick-client apps.
- No writable pipe/task/service/file.
- Spooler stopped.
- No `SeImpersonatePrivilege`.
- No cloud credential file.
- No user-namespace availability.

These are **errors, not skips or clean results**:

- Required command missing on a fixture intended to test that script.
- LDAP/SYSVOL access failure.
- `systemctl`, CIM or SMB configuration query failure.
- Invalid/missing harvest FD when the selected contract requires it.
- Timeout, parse failure or incomplete result framing.

Version-only vulnerability signals belong in `candidate`, not HONEST-SKIP or confirmed finding.

The review’s encrypted-LAPS wording is also wrong: Windows LAPS AD encryption uses CNG DPAPI against a configured authorized security principal, not a generic “DPAPI backup key at the DC” ([Microsoft Windows LAPS architecture](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview)).

### 8.4 Oracle contract per script

| Script | Required ADR oracle |
|---|---|
| `apt-source-check.sh` | `LIN-APT-WRITABLE`; exact hook/config entity; effective current-principal access; zero-result completion. |
| `capabilities-enum.sh` | `LIN-FSCAP`; path, capability and effective flags; verdict candidate unless a binary-specific predicate matches. |
| `container-detect.sh` | Separate IDs for environment, socket-access, host mount and capability; presence is informational. |
| `creds-hunt.sh` | Metadata-only findings; explicit scope fields preserved; no secret in standard output; missing FD is error if harvest lane selected. |
| `cron-enum.sh` | `LIN-CRON-WRITABLE-PAYLOAD` and `LIN-CRON-WILDCARD-CANDIDATE`; canonical job and payload path. |
| `group-enum.sh` | One ID per group/resource pair; group membership alone informational. |
| `host-posture.sh` | Existing check IDs plus terminal execution result; service/query errors remain ERR. |
| `imds-check.sh` | Separate reachability/provider/version IDs; GET/PUT disabled in default lane. |
| `io-uring-check.sh` | `LIN-IOURING-SURFACE`; empirical harmless syscall result; always candidate without patch proof. |
| `juicy-files-hunt.sh` | Filename presence informational; secret detection redacted; stable class markers. |
| `key-harvest.sh` | BEGIN+END validation, key parse validation, metadata-only result, no automatic key transfer. |
| `linenum-fast.sh` | Either decomposed stable check IDs or excluded when dedicated scripts run. |
| `looney-check.sh` | `LIN-CVE-2023-4911-CANDIDATE`; package and distro revision; never confirmed from upstream version alone. |
| `namespaces-check.sh` | `LIN-USERNS-AVAILABLE`; informational/candidate surface. |
| `overlayfs-check.sh` | Require feature, userns, relevant distro build and patch evidence; otherwise candidate. |
| `proc-hardening-check.sh` | One check ID per sysctl/LSM/mount property; correct shell predicate; missing reads are ERR. |
| `pwnkit-check.sh` | Locate pkexec independently of PATH; package revision/backport evidence; candidate. |
| `sudo-enum.sh` | Separate dependency, authentication-required, clean and error results; structured command/rule entity. |
| `suid-gtfobins.sh` | Separate SUID from SGID; owner, mode and exact binary path; root SUID required for root-escalation class. |
| `thickclient-hunt.sh` | Inventory classes informational; credential findings redacted and entity-specific. |
| `writable-files.sh` | Canonical path, unit scope and privileged consumer; quoted `ExecStart` parsing. |
| `Get-ADCSMisconfig.ps1` | Template DN, publishing CA, exact ESC class, effective current-token enrollment/control rights and all mitigation gates. |
| `Get-AlwaysInstallElevated.ps1` | Both policy values plus completed-clean marker. |
| `Get-DPAPIBlobs.ps1` | Distinguish present/readable/inaccessible; presence informational. |
| `Get-GPPCPassword.ps1` | SYSVOL applicability/reachability separated; cpassword redacted; no-match is clean. |
| `Get-LAPSPassword.ps1` | DC/search base actually bound; LDAP failure is error; secret redacted; encrypted blob is a separate candidate class. |
| `Get-NamedPipes.ps1` | Inventory/ACL only; do not claim escalation without attacker-owned server plus privileged client/coercion evidence. |
| `Get-PetitPotamSignals.ps1` | Separate signing, service and HTTP-enrollment facts; missing cmdlets are error/unknown. |
| `Get-PrintNightmare.ps1` | Include build/update state and effective defaults; policy-only evidence is candidate. |
| `Get-ScheduledTasks.ps1` | Parse Execute plus Arguments; payload, parent replacement and effective ACL; task state/run identity. |
| `Get-ServiceMisconfig.ps1` | Decode service DACL rights; effective ACL for binary/key/parent; startability and service account. |
| `Get-StoredCreds.ps1` | Redacted per-store metadata; no full secret lines; ordinary store presence informational. |
| `Get-ThickClientEnum.ps1` | App/process inventory informational; emit credential findings only after actual evidence. |
| `Get-TokenPrivileges.ps1` | Locale-independent privilege state; separate exploitable, conditional and informational privileges. |
| `Get-UnquotedServices.ps1` | ACL-only default; exact candidate collision/replace test; optional write probe behind an explicit flag. |
| `Get-WritablePathDirs.ps1` | Effective ACL-only default; normalize quotes/env vars; optional write probe behind explicit flag. |
| `Invoke-HostPosture.ps1` | Existing IDs plus explicit context-discovery failure; distinguish default policy from fine-grained AD policy. |
| `Invoke-PrivEscEnum.ps1` | Exclude from the dedicated-script lane, or make it an orchestrator that emits the same child IDs without duplicate execution. |
| `Test-CoercedAuth.ps1` | Separate privilege/service/DCOM/WebClient facts; chain remains candidate until all required predicates are present. |

### 8.5 Phase 5 run shape

1. Run schema/contract tests before live fixtures.
2. Use `local-enum.py` or the platform bulk runners as the documented entry point; remove the invalid `auto-enum.sh --with-posture` command.
3. Default lane: read-only, metadata-only, no target write probes and no raw secrets.
4. Do not run `Invoke-PrivEscEnum.ps1` alongside every dedicated Windows script. Prefer dedicated scripts plus posture; retain the composite only as a separate smoke lane.
5. Run each collector in an isolated wrapper with its own timeout, stdout/stderr, exit code and terminal result. Do not concatenate collectors and force the aggregate to `exit 0`.
6. Positive and negative fixtures must be class-specific. Use separate domain infrastructure for ADCS/GPP/LAPS and a local mock for IMDS.
7. Keep version/backport checks in a candidate lane; do not manufacture a “real finding” merely to satisfy sweep parity.
8. Store only redacted public evidence in the standard output tree. Any future sensitive acquisition workflow requires a separately reviewed design; it cannot be smuggled into the default sweep through HARVEST-FD.
9. Gate Phase 5 on: zero unflagged target writes, zero raw secrets in ordinary artefacts, one terminal result per selected script, no unexpected skips, and no ERR hidden by posture percentages.

SUMMARY: missing bug classes found = 16, optimistic claims refuted = 18, OPSEC violations identified = 15.