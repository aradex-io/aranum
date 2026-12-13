---
title: Host-enum coverage review (PLAN-007 Phase 0)
version: v0.36.31
date: 13DEC2026
status: PHASE-0-GATE (Codex xhigh peer review pending)
---

# Host-enum coverage review — v0.36.31 (13DEC2026)

PLAN-007 (v0.37.0 host-enum full cycle) Phase 0: inventory the 21 Linux +
18 Windows host-enum standalones, grade each against the existing network-v8
sweep rig as the template, and rank the gaps the sweep rig has to close
before Phase 1 triage opens.

## 1. Scope and method

- **In scope.** Every `.sh` under `standalones/linux/` and every `.ps1` under
  `standalones/windows/`. The two wiki landing pages (`wiki/linux.md`,
  `wiki/windows.md`). The host-enum-touching surfaces of
  `aranumtoolkit/network/report-dashboard.py`,
  `aranumtoolkit/network/bulk-enum-linux.sh`,
  `aranumtoolkit/network/bulk-enum-windows.py`,
  `aranumtoolkit/network/local-enum.py`, `aranumtoolkit/network/manifest.py`,
  `aranumtoolkit/network/auto-enum.sh`.
- **Out of scope.** `vuln-research/`, `vendor/`, `build/`, `graphify-out/`,
  `outputs/`; wiki pages other than the two landing pages; any live run.
- **Method.** Read each script in full. Extract: header one-liner, output
  format (markers, framing), oracle-ability (can a sweep harness grade it
  without manual review?), dependencies, env knobs, HONEST-SKIP conditions,
  dashboard integration. Classify each script as **INTEGRATED** (dashboard
  knows how to render its output), **BATTERY-ONLY** (fed through the sweep
  battery FD), **BUNDLED** (part of the default `--with-battery` payload,
  stdout-regex-ingested), or **ORPHAN** (operator runs it, no sweep
  contract). Cross-check with `report-dashboard.py` to confirm the
  integration verdict is grounded in a function call, not a mention.
- **Read-only.** No git ops, no script edits, no runs. Verbatim from
  CLAUDE.md §9 invariants: no `--write`/`--exploit`/`--rce` without flag,
  no exfil, no persistence, no detection-evasion.

Grading rubric mirrors the network-v8 sweep rig verdicts:

- **LIVE-REAL-FINDING** — produced an expected signal against a real daemon
  (here: a host fixture) and the sweep rig graded it green.
- **HONEST-SKIP** — the probe cannot run in this environment (missing
  dependency, missing hardware, no domain); the rig records a skip with
  the specific reason instead of a false PASS.
- **ORACLE-UNGRADABLE** — the script produced output, but there is no
  stable machine-readable contract for the rig to grade it. Appears only
  in this Phase 0 doc; v8 did not have this verdict (dispatchers all had
  known regex contracts in `dispatcher_validation.json`).

## 2. Linux inventory (21 scripts)

LOC is `wc -l`; marker column is the stdout prefix a grader would key on.
Integration column: **POSTURE** = emits `POSTURE|<id>|<status>|<detail>`
that `report-dashboard.py:_normalize_posture` + `render_host_posture_card`
render; **BATTERY** = default payload of `bulk-enum-linux.sh` without a
dashboard contract; **HARVEST-FD** = emits JSONL to `ARANUM_HARVEST_FD`
only in `--battery-safe` mode; **ORPHAN** = no sweep wiring.

| Script | LOC | Purpose | Marker | Integration |
|---|---:|---|---|---|
| `apt-source-check.sh` | 60 | writable apt hooks + `APT_CONFIG` env | `[+] WRITABLE:` | ORPHAN |
| `capabilities-enum.sh` | 34 | `getcap -r /` + `/proc/self/status` caps | `[+]` + GTFObins URL | ORPHAN |
| `container-detect.sh` | 84 | docker/k8s container + escape surface | `[+]`, `[!!]` | ORPHAN |
| `creds-hunt.sh` | 262 | FS regex sweep + cloud/k8s creds; `--battery-safe` JSONL | `[+]` prose + `schema:harvest-1` JSONL | HARVEST-FD |
| `cron-enum.sh` | 64 | system+user cron + writable scripts + wildcard-injection | `[+] WRITABLE:` | ORPHAN |
| `group-enum.sh` | 35 | dangerous group membership via assoc array | `[+] <group> —` | ORPHAN |
| `host-posture.sh` | 538 | 40+ `LIN-*` hardening checks with structured framing | `POSTURE|<id>|...` | **POSTURE** |
| `imds-check.sh` | 67 | AWS/Azure/GCP metadata reachability (no fetch) | `[!] <cloud> reachable` | ORPHAN |
| `io-uring-check.sh` | 84 | kernel version + sysctl gate + CAP_SYS_ADMIN | `[+] HIGH:` | ORPHAN |
| `juicy-files-hunt.sh` | 120 | high-value filename + content sweep | `[+]` filename-regex | ORPHAN |
| `key-harvest.sh` | 112 | bounded base64 extract of complete private keys | `[+]` prose + `schema:harvest-1` JSONL | HARVEST-FD |
| `linenum-fast.sh` | 249 | all-in-one no-dep privesc enumerator | `[+]`, `[!]`, `[?]` prose | BATTERY (default payload) |
| `looney-check.sh` | 57 | CVE-2023-4911 glibc version signal | `[+] HIGH:` | ORPHAN |
| `namespaces-check.sh` | 36 | unprivileged userns creation (empirical `unshare`) | `[+] HIGH:` | ORPHAN |
| `overlayfs-check.sh` | 44 | CVE-2023-0386 Ubuntu HWE kernel ranges | `[+] CRITICAL:` | ORPHAN |
| `proc-hardening-check.sh` | 77 | sysctl + LSM + hidepid `HARDENING:` lines | `[!] HARDENING:` | ORPHAN (overlaps POSTURE) |
| `pwnkit-check.sh` | 54 | CVE-2021-4034 pkexec version + setuid | `[+] HIGH:` | ORPHAN |
| `sudo-enum.sh` | 75 | `sudo -l` + 5 CVE version signals + GTFObins match | `[!!]`, `[+]` | ORPHAN |
| `suid-gtfobins.sh` | 32 | SUID binaries × curated GTFObins subset | `[+]` + GTFObins URL | ORPHAN |
| `thickclient-hunt.sh` | 200 | workstation saved sessions, VPN profiles, DB clients | `[+] THICKCLIENT-<class>:` | ORPHAN (report.py cred rule) |
| `writable-files.sh` | 59 | /etc sensitive + systemd unit targets + PATH + WW | `[+] WRITABLE:` | ORPHAN |

## 3. Windows inventory (18 scripts)

Marker is the PS stdout prefix. Integration: **POSTURE** via
`bulk-enum-windows.py --with-posture`; **ORPHAN** for the rest.
`Invoke-PrivEscEnum.ps1` is a composite that re-runs many of the specific
checks from a single harness, so each specific script has a sibling path
inside the composite.

| Script | LOC | Purpose | Marker | Integration |
|---|---:|---|---|---|
| `Get-ADCSMisconfig.ps1` | 165 | ESC1/ESC2/ESC4 via ADSI; conservative deny-wins | `[+] ESC{1,2,4} (Vulnerable):` | ORPHAN |
| `Get-AlwaysInstallElevated.ps1` | 24 | HKLM+HKCU installer policy check | `[+] AlwaysInstallElevated ENABLED` | ORPHAN |
| `Get-DPAPIBlobs.ps1` | 71 | enumerate DPAPI master keys + browser blob paths | `[+] <Type>` | ORPHAN |
| `Get-GPPCPassword.ps1` | 75 | SYSVOL `cpassword=` sweep + decrypt hint | `[+] GPP cpassword=` | ORPHAN |
| `Get-LAPSPassword.ps1` | 107 | LDAP read of `ms-Mcs-AdmPwd` / `msLAPS-Password` | `[+] READABLE (LAPSv{1,2})` | ORPHAN |
| `Get-NamedPipes.ps1` | 68 | pipe ACL audit, writable-by-current-user | `[+] WRITABLE PIPE:` | ORPHAN |
| `Get-PetitPotamSignals.ps1` | 89 | SMB/LDAP signing + coerce-vector services | `[!]` + service names | ORPHAN |
| `Get-PrintNightmare.ps1` | 75 | spooler + PointAndPrint policy state | `[!] CRITICAL:` / `[+] MITIGATED:` | ORPHAN |
| `Get-ScheduledTasks.ps1` | 59 | tasks running as SYSTEM with writable payloads | `[+] WRITABLE+PRIVILEGED:` | ORPHAN |
| `Get-ServiceMisconfig.ps1` | 79 | service DACL + binary perms + registry perms | `[+] <svc> \| binary=...` | ORPHAN |
| `Get-StoredCreds.ps1` | 103 | cmdkey + Credman + unattend + GPP + autologon + WiFi | `[+]` mixed prose | ORPHAN (heavy overlap) |
| `Get-ThickClientEnum.ps1` | 223 | installed apps + PuTTY/WinSCP/RDP/VPN/browser/Electron | `[+] THICKCLIENT-<class>:` | ORPHAN |
| `Get-TokenPrivileges.ps1` | 34 | `whoami /priv` + exploitability map | `[ENABLED] Se<Priv>` | ORPHAN |
| `Get-UnquotedServices.ps1` | 69 | unquoted-path + writable intermediate dir | `[+] WRITABLE CANDIDATE PARENT:` | ORPHAN |
| `Get-WritablePathDirs.ps1` | 22 | writable dirs in `%PATH%` (write-probe) | `[+] WRITABLE:` | ORPHAN |
| `Invoke-HostPosture.ps1` | 830 | 41 `WIN-*` + 15 `AD-*` posture checks, structured framing | `POSTURE|<id>|...` | **POSTURE** (`-AdChecks` opt-in) |
| `Invoke-PrivEscEnum.ps1` | 411 | all-in-one composite privesc sweep | `[+]` mixed prose | ORPHAN (re-runs other scripts in-process) |
| `Test-CoercedAuth.ps1` | 66 | SeImpersonate + Spooler/DCOM/WebDAV preconditions | `[+] CRITICAL:` | ORPHAN |

## 4. Overlap matrix

Bug-class rows × script coverage. Overlap matters because the sweep rig
has to dedup by `(kb_class, canonicalized_evidence_hash)`; the same
finding emitted by three scripts triples the row count without the key.

| Bug class | Linux scripts | Windows scripts |
|---|---|---|
| SUID / GTFObins | `suid-gtfobins.sh`, `linenum-fast.sh` | (n/a) |
| sudo rules + CVEs | `sudo-enum.sh`, `linenum-fast.sh` | (n/a) |
| Writable system files/paths | `writable-files.sh`, `linenum-fast.sh`, `apt-source-check.sh` | `Get-WritablePathDirs.ps1`, `Get-ServiceMisconfig.ps1`, `Get-UnquotedServices.ps1` |
| Cron / scheduled tasks | `cron-enum.sh`, `linenum-fast.sh` | `Get-ScheduledTasks.ps1` |
| Capabilities / token privs | `capabilities-enum.sh`, `linenum-fast.sh` | `Get-TokenPrivileges.ps1`, `Test-CoercedAuth.ps1` |
| Credentials at rest | `creds-hunt.sh`, `juicy-files-hunt.sh`, `thickclient-hunt.sh`, `key-harvest.sh` | `Get-StoredCreds.ps1`, `Get-DPAPIBlobs.ps1`, `Get-GPPCPassword.ps1`, `Get-ThickClientEnum.ps1` |
| GPP cpassword | (n/a) | `Get-GPPCPassword.ps1`, `Get-StoredCreds.ps1` |
| LAPS | (n/a) | `Get-LAPSPassword.ps1` |
| ADCS | (n/a) | `Get-ADCSMisconfig.ps1` |
| Coercion/relay signals | (n/a) | `Get-PetitPotamSignals.ps1`, `Test-CoercedAuth.ps1`, `Get-NamedPipes.ps1` |
| Containers / namespaces | `container-detect.sh`, `namespaces-check.sh` | (n/a) |
| Cloud metadata | `imds-check.sh` | (n/a) |
| Kernel CVE triage | `looney-check.sh`, `pwnkit-check.sh`, `overlayfs-check.sh`, `io-uring-check.sh`, `linenum-fast.sh` kernel-hints | `Get-PrintNightmare.ps1` |
| Service misconfig | (n/a) | `Get-ServiceMisconfig.ps1`, `Get-UnquotedServices.ps1`, `Invoke-PrivEscEnum.ps1` |
| Hardening posture | `host-posture.sh`, `proc-hardening-check.sh` | `Invoke-HostPosture.ps1` |
| Group privesc | `group-enum.sh`, `linenum-fast.sh` | (n/a) |
| Workstation / thick client | `thickclient-hunt.sh` | `Get-ThickClientEnum.ps1` |

Three overlap hotspots to resolve before the rig runs:

- **Linux "writable sensitive files" fires three times** — `writable-files.sh`
  + `linenum-fast.sh` hardened block + `apt-source-check.sh` for apt-specific
  paths. Same bug class, three evidence shapes, no shared canonical key.
- **Windows credentials at rest emit from four scripts** —
  `Get-StoredCreds.ps1` duplicates `Get-DPAPIBlobs.ps1`'s DPAPI block AND
  `Get-GPPCPassword.ps1`'s cpassword block, and `Get-ThickClientEnum.ps1`
  duplicates its PuTTY/WinSCP block. A sweep rig that runs all four lists
  the same cpassword hit twice.
- **Posture vs ad-hoc hardening** — `host-posture.sh`'s structured
  `POSTURE|LIN-SYSCTL-PTRACE|...` is the canonical version of what
  `proc-hardening-check.sh` emits as `[!] HARDENING: ptrace_scope=0`.
  Only the first has a dashboard renderer.

## 5. Dashboard-integration gap

Two integration rails exist today:

1. **POSTURE rail.** `host-posture.sh` and `Invoke-HostPosture.ps1` emit
   `POSTURE|<id>|<PASS|FAIL|WARN|INFO|NA|ERR>|<detail>` lines that
   `report.py` collects into `posture.json` (manifest schema `posture-1`)
   and `report-dashboard.py` renders via `_normalize_posture`,
   `render_host_posture_card` and the domain-posture card. Wiring is
   `bulk-enum-linux.sh --with-posture` (points at `host-posture.sh` at
   line 55), `bulk-enum-windows.py --with-posture` (points at
   `Invoke-HostPosture.ps1` at `POSTURE_SCRIPT`, line 129),
   `local-enum.py` (LIN_POSTURE and WIN_POSTURE constants at lines 62/64),
   and `auto-enum.sh --with-posture` (quoted on
   `report-dashboard.py:5081`).
2. **HARVEST-FD rail.** `creds-hunt.sh --battery-safe` and `key-harvest.sh`
   emit JSONL (`schema:"harvest-1"`) to the caller-opened descriptor
   `ARANUM_HARVEST_FD`. The sweep battery owns that descriptor and routes
   secret material to a mode-600 store, redacting it from ordinary
   artefacts. `bulk-enum-linux.sh --with-battery` is the entry point.

Everything outside those two rails is an **ORPHAN**: 19 of 21 Linux scripts
(creds-hunt has a foot in POSTURE-adjacent harvest rail; host-posture is the
only full POSTURE citizen) and 17 of 18 Windows scripts. `report.py` does
pattern-match many ORPHAN markers (`[+]` lines containing `password`,
`cpassword`, `WRITABLE`, `ESC1`, etc.) via its generic cred/winenum/linenum
rules, but there is **no per-script finding-id contract**, so:

- Two scripts emitting the same bug class produce two unrelated finding
  rows on the dashboard (see §4 overlap hotspots).
- A marker rename in a script silently reclassifies or drops the finding
  without a test tripping (prior-art: v0.36.11's `UNREACHABLE` rework).
- Grouped-by-class rollup (the H-6 severity page) can't surface host-enum
  classes with the same fidelity as network-sweep classes because the
  classes themselves aren't codified.

The host-enum sweep rig therefore needs, **at minimum**, a per-script
`validation.json`-equivalent registry — a `host_dispatchers.json` mirror
of `aranumtoolkit/network/dispatcher_validation.json` — listing per script:
expected markers, their KB class mapping, and the HONEST-SKIP conditions.
Without it the rig cannot grade LIVE-REAL-FINDING vs HONEST-SKIP
determnistically; everything collapses to ORACLE-UNGRADABLE.

## 6. Oracle-ability matrix

Grading per script of what a sweep rig can decide **without a human**:
**high** = structured line with stable id (POSTURE | HARVEST JSON); **med**
= UPPERCASE prefix (e.g. `THICKCLIENT-`, `ESC1`) plus stable text;
**low** = prose-only, regex-fuzzy; **n/a** = composite/BATTERY wrapper.

| Linux script | Oracle | Windows script | Oracle |
|---|---|---|---|
| host-posture.sh | **high** | Invoke-HostPosture.ps1 | **high** |
| creds-hunt.sh (--battery-safe) | **high** | — | — |
| key-harvest.sh | **high** | — | — |
| thickclient-hunt.sh | med | Get-ThickClientEnum.ps1 | med |
| proc-hardening-check.sh | med (`HARDENING:`) | Get-ADCSMisconfig.ps1 | med (`ESC1/2/4 (Vulnerable):`) |
| suid-gtfobins.sh | med | Get-GPPCPassword.ps1 | med (`GPP cpassword=`) |
| apt-source-check.sh | med (`WRITABLE:`) | Get-UnquotedServices.ps1 | med (`WRITABLE CANDIDATE PARENT:`) |
| cron-enum.sh | med | Get-WritablePathDirs.ps1 | med |
| writable-files.sh | med | Get-NamedPipes.ps1 | med (`WRITABLE PIPE:`) |
| group-enum.sh | low | Get-ScheduledTasks.ps1 | med (`WRITABLE+PRIVILEGED:`) |
| sudo-enum.sh | low (CVE prose) | Get-ServiceMisconfig.ps1 | low |
| capabilities-enum.sh | low | Get-TokenPrivileges.ps1 | med (`[ENABLED] Se<Priv>`) |
| container-detect.sh | low | Get-AlwaysInstallElevated.ps1 | med |
| imds-check.sh | low | Get-LAPSPassword.ps1 | med (`READABLE (LAPSv*)`) |
| io-uring-check.sh | low | Get-PetitPotamSignals.ps1 | low |
| looney-check.sh | low | Get-PrintNightmare.ps1 | med (`CRITICAL:` / `MITIGATED:`) |
| namespaces-check.sh | low | Get-StoredCreds.ps1 | low |
| overlayfs-check.sh | low | Get-DPAPIBlobs.ps1 | low |
| pwnkit-check.sh | low | Test-CoercedAuth.ps1 | low |
| juicy-files-hunt.sh | low (many false-positive candidates) | Invoke-PrivEscEnum.ps1 | n/a (composite) |
| linenum-fast.sh | n/a (BATTERY) | — | — |

Distribution: 3 high, 10 med, 24 low across 39 scripts (2 composites
excluded). The sweep rig's integrity hinges on moving as many **low**
scripts to **med** as cheaply possible by freezing their UPPERCASE marker
prefixes and pinning them in the dispatcher validation file.

## 7. HONEST-SKIP boundary

A sweep rig against the libvirt Win2022-Core VM + a Linux fixture host
cannot ground-truth every script. The following HONEST-SKIP conditions
apply by construction; the rig must record them, not silently pass.

| Script / block | HONEST-SKIP trigger |
|---|---|
| `Get-ADCSMisconfig.ps1` | not domain-joined; no AD CS templates container |
| `Get-LAPSPassword.ps1` | not domain-joined; no LAPS schema |
| `Get-GPPCPassword.ps1` | no SYSVOL reach; no Groups.xml with `cpassword=` |
| `Get-PetitPotamSignals.ps1` | signaling checks run, but no relay precondition exists on a stand-alone VM |
| `Test-CoercedAuth.ps1` | needs an interactive high-value user (service account) to produce a positive SeImpersonate |
| `Invoke-HostPosture.ps1 -AdChecks` | not domain-joined |
| `Get-LAPSPassword.ps1` encrypted v2 | requires DPAPI backup key at the DC |
| `creds-hunt.sh` cloud block | no `~/.aws/credentials` on a clean VM |
| `imds-check.sh` | no cloud 169.254.169.254 reachability on a lab host |
| `looney-check.sh` / `pwnkit-check.sh` / `overlayfs-check.sh` | distro backported the fix without bumping the upstream version — the scripts themselves emit "version-only signal; CONFIRM distro patch revision"; the rig cannot promote any of these to LIVE-REAL-FINDING without a PoC run, which §9 forbids by default |
| `io-uring-check.sh` | kernel < 5.1 or `io_uring_disabled=2` |
| `container-detect.sh` | host runs no containers |
| `thickclient-hunt.sh` / `Get-ThickClientEnum.ps1` | Core VM / minimal Linux fixture carries no GUI apps |
| `Get-NamedPipes.ps1` | Core VM has far fewer pipes than a workstation; short "writable=0" list is not a FAIL |
| `Get-PrintNightmare.ps1` | Spooler service deliberately disabled on Server Core by MS default — the script already treats this as `MITIGATED`, not vulnerable |

The rig's integrity hack mirrors the network-v8 pattern: a falsifier-plant
fixture asserts the **positive** direction (script must detect the planted
condition), and a clean fixture asserts the **negative** direction
(script must not false-positive). A HONEST-SKIP is only valid when the
negative control also matches — a script that "skips" but would have
mis-fired on the plant is not a skip, it's a bug.

## 8. Gap ranking (P0..P3)

### P0 — blocks sweep rig correctness

- **P0-1.** 24 of 39 scripts emit low-oracle prose (§6). The rig cannot
  grade them LIVE-REAL-FINDING vs HONEST-SKIP without a dispatcher
  validation file. **Action:** add
  `aranumtoolkit/host/host_dispatcher_validation.json` mirroring
  `aranumtoolkit/network/dispatcher_validation.json`: per script, pin
  marker regex + KB class + HONEST-SKIP triggers.
- **P0-2.** Dedup key `(kb_class, canonicalized_evidence_hash)` is not
  defined for host-enum classes. §4 overlap hotspots produce N×
  duplicates without it. **Action:** extend `report.py`'s evidence-hash
  canonicaliser to strip per-host IP/hostname AND per-script marker
  prefix before hash compare, and add a `host_enum` family to the KB.
- **P0-3.** Falsifier-plant fixtures for the Linux side don't exist
  (libvirt Win2022-Core VM is PLAN-007's §2 D-item; Linux side has no
  parallel). **Action:** build a scripted Debian 12 stage-1 fixture that
  plants: a NOPASSWD sudo rule, a writable cron script, a cap_setuid
  binary, a cpassword-shaped file, a vulnerable sudo version pin, a
  world-writable /tmp-landed fake-shadow — one plant per scripted class.
- **P0-4.** `creds-hunt.sh` has **two** output modes (bare stdout vs
  `--battery-safe` FD). The rig must pick one for grading or it grades
  two disjoint evidence shapes. **Action:** sweep rig calls
  `--battery-safe` with a captured FD and grades the JSONL, not stdout.
- **P0-5.** Two writers hazard — `linenum-fast.sh` re-emits sudo/cron/
  writable-file hits that the dedicated scripts also emit. **Action:**
  when both `linenum-fast.sh` and a dedicated script are in the payload,
  the dedicated script's output is the source of truth; the rig
  deduplicates by dispatcher ID, not by marker text.
- **P0-6.** `report.py` generic cred/winenum/linenum regexes already
  pattern-match some ORPHAN markers, but no documentation ties "this
  regex matches this script's `[+]` line" to a KB class. A rename in a
  script silently drops the finding. **Action:** emit a Phase-0 content
  audit linking each script marker to its report.py matching rule;
  gaps become P1 integration work.

### P1 — blocks per-host + grouped findings correctness

- **P1-1.** The dashboard per-host page (`host_<safe-ip>.html`) renders
  POSTURE via `render_host_posture_card`, but ORPHAN script findings
  show up only as generic severity rows with no "host-enum" band.
  **Action:** add a `render_host_enum_card(host)` section grouping by
  the §4 bug-class table; takes the sweep rig's classification.
- **P1-2.** Grouped-by-class rollup (H-6 severity page) groups by KB
  class but has no class for "Linux writable cron" distinct from
  "writable systemd unit". **Action:** add 10–15 host-enum KB classes to
  `finding-kb.json`, each with the expected marker regex and a host-list
  rollup column.
- **P1-3.** The AD-* checks in `Invoke-HostPosture.ps1` already render
  into the Domain posture table (`report-dashboard.py:4747` /
  `render_domain_posture`). ADCS/LAPS/GPP findings do **not** —
  `Get-ADCSMisconfig.ps1`'s `[+] ESC1 (Vulnerable): <tmpl>` lands on the
  per-host page, not a domain-scope AD page. **Action:** route
  ADCS/LAPS/GPP findings to the Domain posture page via a
  `host_enum_family` field = "ad-privesc".
- **P1-4.** `auto-enum.sh --with-posture` is quoted in dashboard copy
  (`report-dashboard.py:5081`) and referenced by both
  `bulk-enum-linux.sh` and `bulk-enum-windows.py`, but
  `auto-enum.sh` itself needs grep-verification that it forwards
  `--with-posture` AND `--with-battery` to both bulk wrappers. (Not
  grepped during this Phase 0 pass.)

### P2 — coverage gap

- **P2-1.** No Kubernetes RBAC probe. `container-detect.sh` reaches the
  SA-token file but doesn't `kubectl auth can-i --list`.
- **P2-2.** No SELinux/AppArmor policy escape surface (unconfined
  profiles, writable policy dirs). `proc-hardening-check.sh` and
  `host-posture.sh` only report enforcement state.
- **P2-3.** No Windows Defender ATP / MDE agent state probe.
- **P2-4.** No systemd-userdbd / machinectl / portabled check (Debian 12+
  surface).
- **P2-5.** No `getfacl` / POSIX ACL sweep (only mode-bit based writable-
  files checks).
- **P2-6.** No Linux `pam.d` audit (misconfigured `nullok`, module
  injection surface).
- **P2-7.** No fscaps/mount-propagation probe for container escape via
  bind mounts.
- **P2-8.** No WSL / WSL2 probe for a Windows host with WSL installed.

### P3 — quality nits

- **P3-1.** `capabilities-enum.sh` uses `set -u` only, not
  `set -uo pipefail` (project §8 convention). Mixed project style.
- **P3-2.** Older PS scripts (`Get-StoredCreds.ps1`,
  `Get-ServiceMisconfig.ps1`, `Get-TokenPrivileges.ps1`,
  `Invoke-PrivEscEnum.ps1`) use `Write-Host` for data; the newer
  `Get-ThickClientEnum.ps1` explicitly comments "Write-Output (data
  stream) so report.py ingests stdout". Ingestion depends on whether
  `Write-Host` output is captured by the bulk-enum wrapper — needs
  verification.
- **P3-3.** `creds-hunt.sh` and `thickclient-hunt.sh` both carry a
  per-run secret-pattern regex; they drift. Move to a shared
  `creds_patterns.sh` include.
- **P3-4.** `linenum-fast.sh` kernel-hint `case` statement is a coarse
  signal; the specific-CVE scripts (`looney`, `pwnkit`, `overlayfs`,
  `io-uring`) are precise. Operators get doubled warnings.
- **P3-5.** `Get-NamedPipes.ps1` uses a broad `$mySids` build that mixes
  NTAccount strings and SIDs, so `-contains $id` can mismatch. Logic
  nit, not a correctness blocker for the sweep rig.
- **P3-6.** Several scripts (`apt-source-check`, `imds-check`,
  `looney-check`, `pwnkit-check`, `overlayfs-check`,
  `proc-hardening-check`) do guard colors with `[ -t 1 ] || C_HIT=""`;
  a handful of others (`writable-files`, `cron-enum`, `linenum-fast`,
  `host-posture`) always emit `\033[1;32m`. Colour leaks into capture
  files from the ones without the guard — a grep nuisance, not a bug.

## 9. Open questions (PLAN-007 Phase 1 must resolve)

- **Q1.** Does `auto-enum.sh` forward `--with-posture` and
  `--with-battery` to both bulk wrappers? (Grep deferred to Phase 1.)
- **Q2.** What is the Linux falsifier-plant fixture's host (libvirt?
  bwrap? an ad-hoc Debian 12 container)? Does the containment match
  `host-posture.sh`'s `ARANUM_POSTURE_ROOT` hermetic mode, or must the
  plant run on a real rootfs?
- **Q3.** For the HONEST-SKIP conditions in §7 that are distro-patch-
  revision dependent (looney / pwnkit / overlayfs), is "version-only
  candidate + distro package revision check" good enough for the rig,
  or does the rig need to drop these to a third verdict,
  CANDIDATE-UNVERIFIABLE?
- **Q4.** Is `Invoke-PrivEscEnum.ps1` in scope for the sweep rig at all,
  or only its 15 constituent sibling scripts? Running both doubles
  evidence and complicates the two-writers dedupe rule (P0-5).
- **Q5.** The POSTURE-KB coverage gate keeps `host-posture.sh` /
  `Invoke-HostPosture.ps1` check-ids in sync with
  `finding-kb.json`'s `checks`. What's the parallel gate for the
  ORPHAN scripts once they move to the host dispatcher validation file?
- **Q6.** Are the HARVEST-FD JSONL records in `creds-hunt.sh --battery-safe`
  / `key-harvest.sh` flowing to a dashboard surface yet, or only to the
  mode-600 secret store? (The dashboard integration surface is unclear
  from the files read.)
- **Q7.** Per-host vs grouped-by-class dashboard split — the owner's
  12DEC2026 directive is both views. Which of §4's overlap hotspots
  belong grouped-by-class (writable sensitive file → one row, many
  hosts) vs per-host (sudo NOPASSWD rule → one row per host)?
- **Q8.** `thickclient-hunt.sh` and `Get-ThickClientEnum.ps1` use the
  same `THICKCLIENT-<class>` marker family. Should these share a KB
  class or stay platform-specific? The network-side precedent is one
  dispatcher per protocol; here one class per surface across both
  platforms might match operator mental model better.
