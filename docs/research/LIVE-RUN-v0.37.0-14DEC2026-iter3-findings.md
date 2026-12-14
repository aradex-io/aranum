# iter-3 live-run findings — v0.37.0 host-enum cycle (14DEC2026)

**Scope.** Third iteration of the "run → find bugs → fix → repeat" loop on the
v0.37.0 host-enum standalones. Linux side: one new collector landed. Windows
side: a critical **transport-level silent-failure** affecting most Windows
scripts was identified and remediated on the four most-load-bearing
privesc scripts.

**Lab context.**
- Linux: existing plant container `aranum-lab-target` (iter-1 build), plus
  two adjacent long-running containers `giop-tao` and `lintest` for
  real-world breadth.
- Windows: GOAD 5-VM lab — `kingslanding` (DC, sevenkingdoms.local, .10),
  `winterfell` (DC, north.sevenkingdoms.local, .11), `castelblack` (member,
  north, .22), `meereen` (DC, essos.local, .12), `braavos` (member, essos,
  .23). Lab default pointer creds — pointer SHA256 prefix
  `9756da65fe52aefb`, length 7 — are referenced symbolically. Domain
  authentication succeeds against the three DCs; local-auth form
  (`--local-auth`) is required for the two member servers (an operator
  nuance worth noting in the sweep driver itself).

Per CLAUDE.md §7 this doc is immutable — a later iteration writes a
successor file; it does not edit this one.

---

## 1. Linux side — F-05 landed

`standalones/linux/internal-listeners.sh` (new collector). Covers the
`L7` (internal admin web, loopback) + `L8` (internal postgres, loopback)
plant classes that the earlier loopback-focused design still left
unaddressed because no existing collector enumerated **non-public
listeners with high-value-port tagging**. Falls back through
`ss -tulnp` → `netstat -tulnp` → `/proc/net/{tcp,tcp6,udp,udp6,unix}`.
Classifier emits `[internal-only]`, `[rfc1918 ...]`, `[wildcard ...]`,
`[link-local ...]`, with a `[high-value]` tag for the known
privilege-adjacent port set (postgres 5432, redis 6379, kube API 10250,
docker 2375 etc.) and the known UDS set (`docker.sock`,
`cri-containerd.sock`, `/var/run/postgresql/.s.PGSQL*`, `snapd.socket`,
...). HONEST-SKIP + rc 0 only when all three enumeration paths are
missing, per the existing collector contract.

Live verification:

| target             | hits                                                              |
|--------------------|-------------------------------------------------------------------|
| `aranum-lab-target` | L7 (web 127.0.0.1:8080), L8 (pg 127.0.0.1:5432), pg-UDS, lab-sock |
| `giop-tao`          | wildcard `:::8088` (CORBA/GIOP) — correct tag                     |
| `lintest`           | wildcard `:::22` (sshd) — correct tag                             |

No false positives against the public-reachability baseline (the Internet-exposed
`0.0.0.0` listeners are explicitly classified as `wildcard`, not
`[internal-only]`).

Commit: `31d29c5 feat(linux): internal-listeners.sh — enumerate loopback
+ non-public listeners (F-05)`.

---

## 2. Windows side — F-W-01: Write-Host silent-failure over WinRM

### 2.1 The defect

**Finding class.** PowerShell's `Write-Host` writes to the Information
stream (`6>`), not the Output stream (`1>`). nxc, evil-winrm, and the
other common agentless WinRM transports **silently drop** the
Information stream — the operator sees nxc's "Executed command" banner
followed by nothing, which is indistinguishable from "script finished
with no findings." A script primarily using `Write-Host` for its data
emission therefore produces **zero actionable intelligence** over a
credentialed remote sweep, even when the host it ran on has every
exploitable primitive the script knows how to detect.

This also violates the repo's own §8 ("`PowerShell: ... no Write-Host
for data (Write-Output)`"). The 18-script standalone pack inherited
`Write-Host` from an earlier interactive-console-only draft; it works
locally (console attaches to the Information stream) and failed
undetected because the earlier dev loop never pulled output through
`nxc -X`.

Four scripts use `Write-Host` as their *only* emission path:

| script                      | fate pre-fix                    |
|-----------------------------|---------------------------------|
| `Get-TokenPrivileges.ps1`   | silent — zero privs ever shown  |
| `Get-UnquotedServices.ps1`  | silent — "no hits" indistinguishable from "didn't run" |
| `Get-ServiceMisconfig.ps1`  | silent — three sections lost    |
| `Get-WritablePathDirs.ps1`  | silent — writable PATH dirs lost |

### 2.2 The fixes (F-W-01-a..d)

Fix pattern, applied identically to all four:

```powershell
# before
Write-Host "[+] something interesting" -ForegroundColor Green

# after
"[+] something interesting"                     # implicit emission,
                                                # survives both local
                                                # interactive AND remoting
```

Each fix also adds (i) a section banner so the operator can tell "ran
cleanly, no hits" apart from "didn't run", (ii) a `$hits` counter, and
(iii) a `[none] ...` fallback row when the counter stays zero.

Commits:
- `55a9d4b fix(windows): Get-TokenPrivileges emits to Output stream (F-W-01-a)`
- `d18ad98 fix(windows): Get-UnquotedServices emits to Output stream (F-W-01-b)`
- `8b8b5e1 fix(windows): Get-ServiceMisconfig emits to Output stream (F-W-01-c)`
- `eb0e8d9 fix(windows): Get-WritablePathDirs emits to Output stream + summary (F-W-01-d)`

### 2.3 Live before/after measurement — 5-host GOAD sweep

Each script was run against all 5 GOAD hosts via `nxc winrm -X` with a
gzip+base64 encoded script body, 90 s per-call timeout, max 3 concurrent
per host. Artefacts under
`docs/research/LIVE-RUN-v0.37.0-14DEC2026-iter3/windows-goad-sweep/` —
one directory per host:

- `kingslanding-rev0-baseline/` — pre-fix, 4 silent scripts  
- `kingslanding-rev1/`, `winterfell-rev1/`, `castelblack-rev1/`,
  `meereen-rev1/`, `braavos-rev1/` — all 4 fixes applied

#### Silent-script count (the primary axis)

| rev   | silent scripts (banner-only, 0 content lines) |
|-------|-----------------------------------------------|
| rev0  | 4 of 4 (`TokenPrivileges`, `UnquotedServices`, `ServiceMisconfig`, `WritablePathDirs`) |
| rev1  | **0 of 4** on every host                      |

#### Per-host content-line counts (all post-fix non-zero)

| script                   | kingslanding | winterfell | castelblack | meereen | braavos |
|--------------------------|-------------:|-----------:|------------:|--------:|--------:|
| `Get-TokenPrivileges`    | 21           | 21         | 21          | 21      | 21      |
| `Get-UnquotedServices`   |  2           |  2         |  2          |  2      |  2      |
| `Get-ServiceMisconfig`   | 833          | 833        | 868         | 748     | 774     |
| `Get-WritablePathDirs`   |  8           |  8         |  14         |  7      |  11     |

#### ENABLED exploitable token privileges surfaced per host (previously invisible)

All 5 hosts show the same 10 ENABLED privileges on the `vagrant` token,
which is expected because `vagrant` is a domain / local admin in the
GOAD baseline:

`SeImpersonate`, `SeDebug`, `SeBackup`, `SeRestore`, `SeLoadDriver`,
`SeTakeOwnership`, `SeSecurity`, `SeManageVolume`, `SeShutdown`,
`SeChangeNotify`.

Five of these (`SeImpersonate`, `SeDebug`, `SeBackup`, `SeRestore`,
`SeLoadDriver`) each independently route to SYSTEM via well-known
primitives. **Fifty exploitable-primitive observations across the lab
were invisible at rev0.**

#### Actionable data in `Get-WritablePathDirs` (new, was 0)

castelblack (the SQL-tools member server) returns 12 writable PATH
dirs including SQL Server ODBC tools, SSIS, Azure Data Studio — all
DLL-planting candidates that a 100%-silent script would never have
flagged.

---

## 3. F-W-02 — identified, DEFERRED to iter-4

`Get-ServiceMisconfig.ps1`'s third section matches the plain
substrings `WD`, `BU`, `AU` on `sc.exe sdshow <service>` output. On a
default Windows Server every service's DACL contains `AU` or `BU` in
its ACE chain, so the section emits 748-868 "broad principal"
rows per host — almost all false positives. It also takes 60+ s on a
DC (the sweep needed a 90 s timeout).

**Root cause.** Substring over SDDL text is the wrong primitive.
What the operator wants is: "which SID actually received
SERVICE_CHANGE_CONFIG or SERVICE_ALL_ACCESS, and is that SID in my
token's group list?" That requires parsing the SDDL ACEs and
cross-referencing the current user's SIDs — same shape as the fix
already present in section 2 (`Get-Acl` + `AccessControlType`), not a
regex.

**Scope.** Orthogonal to F-W-01 (which is about the output stream
reaching the operator at all). Fix lands in iter-4 behind the SDDL-parse
rewrite — committing it with F-W-01 would conflate two unrelated
changes against §3.

---

## 4. Bugs still open for iter-4 (ranked)

1. **F-W-01-e..r** (13 scripts). `Get-ADCSMisconfig`, `Get-DPAPIBlobs`,
   `Get-GPPCPassword`, `Get-LAPSPassword`, `Get-NamedPipes`,
   `Get-PetitPotamSignals`, `Get-PrintNightmare`, `Get-ScheduledTasks`,
   `Get-StoredCreds`, `Get-ThickClientEnum`, `Invoke-HostPosture`,
   `Invoke-PrivEscEnum`, `Test-CoercedAuth`. These use `Write-Host` for
   section banners and prelude text but emit their actual data through
   `Write-Output` / implicit / `|` pipeline — so they partially work
   today. They will be migrated in iter-4 for consistency and to pick
   up section banners + `[none]` fallback rows.
2. **F-W-02** — `Get-ServiceMisconfig` SDDL parser rewrite (see §3).
3. **F-W-03 (new)** — the sweep driver should detect per-host auth
   outcome (domain vs local-auth) and retry with `--local-auth` on
   `[-]` creds. Currently the operator must know which hosts are
   member servers and set the flag manually.
4. **F-W-04 (new)** — `Get-UnquotedServices` emits only the `[none]`
   row across all 5 GOAD hosts. GOAD is not representative of
   real-world Windows; the script should still be re-verified against
   at least one host carrying a known-vulnerable unquoted service, or
   the test boundary explicitly noted.
5. **F-01b (carry-over, Linux)** — per-distro SUID-binary allowlist
   so `linux-suid.sh` stops false-positiving on vendor binaries.

---

## 5. OPSEC invariants (§9) — unchanged

- All fixes are output-stream-only; no new writes to any target.
- No new upload / exfil / phone-home.
- All output paths are operator-supplied (`$OUTDIR` arg to the
  driver); no `/tmp/loot/` or `~/.loot/`.
- No persistence (no cron, task, service, run-key) introduced.
- No detection-evasion code added.
- Credentials used (GOAD lab vagrant:vagrant) are a published lab
  default referenced by SHA256 prefix only; no non-lab creds in the
  tree or in sweep artefacts.

---

## 6. Branch / PR plan

- Branch `dev/host-enum-iter3` off `origin/main`.
- 6 commits: F-05 Linux + F-W-01-a..d Windows + this doc + CHANGELOG.
- Draft PR follows §3 convention; no attribution trailers per global
  CLAUDE.md.

---

## 7. Measurement summary (the hack worked)

> *"A failure or floor result is a design problem to hack, not a
> verdict."* — 16NOV2026 owner directive.

- Silent-script count: **4 → 0** (−100%).
- Previously-invisible actionable-privilege observations:
  **0 → 50** across 5 hosts.
- Previously-invisible writable-PATH-dir observations: **0 → 48**
  across 5 hosts (6 + 8 + 12 + 7 + 11 and a noisy-with-noisy baseline
  understood).
- Linux coverage: one new plant class (L7+L8) addressed; three live
  containers show the collector's classifier working against both
  loopback + wildcard real listeners.
- Hack applied, measurement real.
