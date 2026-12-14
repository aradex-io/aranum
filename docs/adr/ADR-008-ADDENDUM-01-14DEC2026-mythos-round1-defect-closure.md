# ADR-008 ADDENDUM-01 — Mythos round-1 defect closure

**Date:** 14DEC2026
**Branch:** `dev/host-enum-cycle`
**Parent ADR:** ADR-008-13DEC2026-host-enum-s1-s2-contract-v2 (f7e1536)
**Governing review:** `docs/research/REVIEW-ADR-008-PEER-REVIEW-13DEC2026-mythos-round1.md` (cfe65a6)
**Target version:** v0.37.0
**Status:** §7-immutable once published

## 1. Context

Mythos (Daybreak Blue, Tier-2 cyber peer) round-1 review of ADR-008 returned **REJECT** with 14 CONFIRMED defects (M-01..M-14) and 5 PLAUSIBLE defects (Q-01..Q-05), plus one newly introduced CLAUDE.md §9.1 violation in ADR-008 §3.4 (ungated target-side 0600 temp for fingerprinting). Per owner's 16NOV2026 directive — "a failure or floor result is a design problem to hack, not a verdict" — this addendum reframes rather than iterating to a 5th lock-down ADR (ADR-009), specifying defect-closing corrections for M-01..M-14 and Q-01..Q-05 that remain in scope and reducing v0.37.0 scope for the two defects whose fix is "defer, not patch." This addendum amends ADR-008 f7e1536 and is §7-immutable once published; any further correction happens in ADR-008 ADDENDUM-02.

## 2. Scope reductions

### 2.1 DROP §3.4 fingerprint channel entirely from v0.37.0

**Rationale:** closes M-11 (new OPSEC §9.1 violation — target-side 0600 temp written without `--write`), M-12 (per-kind canonicalization rules absent/inconsistent, `other` kind has no universal canonical form), and Q-04 (unsalted SHA256 over low-entropy LAPS/cpassword secrets is an offline password verifier and makes `[SECRET-REF]` more sensitive than ADR-008 asserts).

**Normative action:** raw-secret emitters are silenced per ADR-008 §4.2's removal-only stance. **No fingerprint replacement ships in v0.37.0.** The 10-emitter list (expanded to 12 in §3.9 of this addendum) stops emitting raw bytes — no fingerprint, no metadata line, no derived hash. The `[SECRET-REF]` concept from ADR-008 §3.4–§3.6 is removed from v0.37.0 entirely.

**Deferred to v0.38.0:** a fingerprint-only secret-ref channel may ship in v0.38.0 as its own ADR, which MUST (a) compute hashes in memory without touching the target filesystem, (b) use a run-scoped keyed digest (HMAC-SHA256 with a per-run key, not bare SHA256) to prevent offline password verification, (c) publish stable per-kind canonicalization rules for all kinds including `other`, and (d) carry a separate Mythos review before merge.

### 2.2 DROP universal PATH-clearing fatal-path test from §3.9 Test 12

**Rationale:** closes M-07. A single `env -i PATH=/nonexistent` injection does not exercise LDAP permission/transport failures, PowerShell cmdlet terminating vs non-terminating errors, filesystem traversal errors, or the collector-specific fatal paths R4 inventoried. Clearing PATH does not even fault Windows built-in cmdlets. The obligation accepts either nonzero or 77 for the injected failure, so it does not distinguish an execution failure from inapplicability.

**Normative action:** the R4 inventory (`docs/research/RESEARCH-ADR-008-R4-13DEC2026-collector-audit.md` T2) remains the ground truth for exit-code behavior. v0.37.0 ships the 8 Linux + 4 Linux + 4 Windows exit-code fixes (ADR-008 §2.5) with per-collector unit tests asserting the specific not-applicable rc=77 result. **No universal fatal-path test** is required to gate v0.37.0.

**Deferred to v0.38.0 S3:** a per-collector fatal-path audit (one normative failure-mode test per collector, tailored to that collector's fatal path) is an explicit v0.38.0 obligation.

## 3. Design corrections

### 3.1 (M-01, P-01) Publish ABNF for BEGIN and RESULT records

**Normative grammar** (ABNF per RFC 5234):

```abnf
BEGIN-record  = "[COLLECTOR-BEGIN]" SP "collector=" slug
                SP "inv=" uuid
                SP "host=" host
                SP "ts=" iso8601
                LF

RESULT-record = "[RESULT]" SP "collector=" slug
                SP "status=" status
                SP "rc=" int
                SP "dur_ms=" int
                SP "bytes_out=" int
                SP "bytes_err=" int
                SP "inv=" uuid
                SP "record_version=1"
                [ SP "watchdog_fired=" bool ]
                [ SP "oom_suspected=" bool ]
                LF

slug    = 1*63(ALPHA / DIGIT / "-" / "_")   ; casefold match
uuid    = 8HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 12HEXDIG
host    = 1*253(ALPHA / DIGIT / "." / "-" / ":" / "/" / "_")
          ; URL-encoded per §3.14 when used as directory slug
iso8601 = 4DIGIT "-" 2DIGIT "-" 2DIGIT "T" 2DIGIT ":" 2DIGIT ":" 2DIGIT "Z"
status  = "completed" / "skipped_not_applicable" / "error" / "timeout"
bool    = "true" / "false"
int     = 1*DIGIT
SP      = %x20
LF      = %x0A
```

**Parser rules:**
- Parser REJECTS any record with an unknown field name; the "tolerate unknown fields" wording of ADR-008 §2.6 is superseded.
- Parser REJECTS any record whose field order differs from the grammar above.
- Parser REJECTS any RESULT whose `inv=` value is not in the `_meta.json["invocations"]` manifest for the running host (see §3.3).

**Supersedes:** ADR-008 §2.3 "ABNF/regex is published" (which gave no grammar), §2.6 "record tolerates unknown fields" (contradicts strict grammar).

### 3.2 (M-02) Env-scrub the collector environment

**Linux wrapper normative pattern:**

```bash
# Mint nonce in wrapper parent before setsid.
local inv="$ARANUM_INVOCATION_ID"   # read, then do NOT export to child
local safe_path="${ARANUM_SAFE_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"

# Launch collector with COMPLETELY scrubbed environment.
setsid env -i \
  PATH="$safe_path" \
  HOME=/tmp \
  LANG=C.UTF-8 \
  "${cmd[@]}" \
  0</dev/null \
  1>"$STDOUT_FIFO" \
  2>"$STDERR_FIFO" &
```

The collector receives **NO** `ARANUM_INVOCATION_ID`, **NO** `ARANUM_RESULT_FD`, **NO** `ARANUM_DIAG_FD`, **NO** `ARANUM_RUN_DIR`. The wrapper's parent process holds the nonce; the child cannot forge a record because it cannot discover the nonce from its own environment.

**Windows wrapper normative pattern:**

```powershell
# Build scrubbed environment dictionary for Start-Process.
$childEnv = @{}
foreach ($pair in [System.Environment]::GetEnvironmentVariables().GetEnumerator()) {
    if ($pair.Key -notlike 'ARANUM_*') {
        $childEnv[$pair.Key] = $pair.Value
    }
}

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName  = $CollectorHost
$psi.Arguments = $CollectorArgs
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError  = $true
$psi.CreateNoWindow = $true
$psi.EnvironmentVariables.Clear()
foreach ($k in $childEnv.Keys) { $psi.EnvironmentVariables[$k] = $childEnv[$k] }
```

The wrapper is the **sole authority** on BEGIN/RESULT records. BEGIN and RESULT are emitted by the wrapper itself to the evidence file (Linux: `linenum.txt`/`winenum.txt`; Windows: `wrapper-results.log` per §3.5). The collector writes only to its captured stdout/stderr, which the wrapper reads and wraps.

**Supersedes:** ADR-008 §2.2 (which claimed the child does not see the nonce without specifying env scrubbing) and §2.6's sidecar/in-band ambiguity.

### 3.3 (M-03, C-10) Add `_meta.json["invocations"]` manifest

**Normative `_meta.json` shape addition:**

```json
{
  "run_id": "...",
  "host": "...",
  "invocation": { ... existing run-level invocation ... },
  "invocations": [
    {
      "host":          "<host>",
      "collector":     "<slug>",
      "invocation_id": "<uuid4>",
      "started_at":    "<iso8601>",
      "status":        "pending|completed|skipped_not_applicable|error|timeout",
      "watchdog_fired": false
    }
    // ...one entry per (host, collector) combination the driver intends to run
  ]
}
```

**Driver obligations:**
1. Populate `invocations` BEFORE spawning any wrapper for the host.
2. Each entry's `invocation_id` is a fresh uuid4.
3. Each entry's initial `status` is `"pending"`; the driver updates it after the wrapper exits (or marks it `"error"` with `watchdog_fired=true` if the wrapper itself crashed).

**Parser obligations:**
1. For each entry in `invocations`, require exactly ONE BEGIN record with matching `inv=invocation_id` in the evidence file.
2. For each entry in `invocations`, require exactly ONE RESULT record with matching `inv=invocation_id` in the evidence file.
3. Any `invocations[]` entry missing a BEGIN → emit `summary.host_enum_warnings[]` entry with `kind="missing_begin"`.
4. Any `invocations[]` entry missing a RESULT → emit `summary.host_enum_warnings[]` entry with `kind="missing_result"`.
5. Any BEGIN or RESULT whose `inv=` is NOT in `invocations[]` → emit `summary.host_enum_warnings[]` with `kind="unknown_invocation"`; these are the forgery canary.

**Closes:** the ADR-007 C-10 bypass case (a wrapper killed before BEGIN) is now detectable via `missing_begin`. The ADR-008 §2.11 "registers 3 invocations in `_meta.json`" promise is now concretely defined.

**Supersedes:** ADR-008 §2.10 (which showed only a run-level `invocation` object) and §2.11's reference to nonexistent `invocations.json`.

### 3.4 (M-04) Remove `ARANUM_RESULT_FD` mode entirely

**Normative:** there is exactly ONE in-band evidence file per bulk run per host. All BEGIN and RESULT records flow through it:
- Linux: `linenum.txt`
- Windows: `wrapper-results.log` (per §3.5; the Windows wrapper does NOT write to `winenum.txt` in v0.37.0)

**Removed:** `ARANUM_RESULT_FD` environment variable, local-FD mode, any wrapper code path that writes RESULT to a file descriptor outside the evidence file.

**Rationale:** M-04 identified that `report.py` has only one in-band parser model; a second local-FD path with no parser consumer generates false `missing_result` warnings on every successful local run.

**Supersedes:** ADR-008 §2.6's "local execution passes `ARANUM_RESULT_FD`" clause.

### 3.5 (M-05) Windows wrapper reverts to R2 sidecar design for v0.37.0

**Normative Windows evidence path:** wrapper writes a serialized block `BEGIN\n<captured stdout>\nRESULT\n` to `wrapper-results.log` under `$ARANUM_RUN_DIR\<host-slug>\` (R2's existing sidecar path). Each block is written in a single atomic `[System.IO.File]::AppendAllText` call with an advisory file lock (`[System.IO.File]::Open` with `[System.IO.FileShare]::Read`) held for the duration of the write. Concurrent collectors on the same host serialize at the lock.

**Parser normative:** `_classify_line` intercept at `report.py:2943-2951` treats BOTH:
- `linenum.txt` (Linux evidence file) AND
- `wrapper-results.log` (Windows evidence file)

as valid BEGIN/RESULT sources. `winenum.txt` is read as collector stdout only (same as `linenum.txt` on Linux when records are inline). `_is_bulk_enum_dir` already accepts `linenum.txt`/`winenum.txt`; add `wrapper-results.log` sibling-check only.

**Deferred to v0.38.0:** direct in-band writes to `winenum.txt` on Windows require a measured atomicity proof (NTFS append-serialization behavior under concurrent writers across PowerShell, non-PowerShell shells, and Windows Server vs Windows 10/11). Not normative in v0.37.0.

**Supersedes:** ADR-008 §2.6's "Windows wrapper writes BEGIN + captured stdout + RESULT directly to `winenum.txt`" clause. The R2 prototype's sidecar path is preserved.

### 3.6 (M-06, C-09, X-2) Make `summary.*` placement authoritative everywhere

**Normative findings-file shape:**

```json
{
  ... existing top-level fields unchanged ...,
  "summary": {
    ... existing summary fields ...,
    "host_enum_results":  [ /* per-host result objects */ ],
    "host_enum_warnings": [ /* warning objects per §3.3 */ ]
  }
}
```

**Explicitly NO top-level keys:**
- NO top-level `host_enum_results`
- NO top-level `host_enum_warnings`
- NO top-level `secret_refs`

The findings-2 envelope is `additionalProperties:false`, which would reject them. The `summary` object is `additionalProperties:true`, which accepts them.

**Normative `data.json` projection:** `report-dashboard.py` copies `summary.host_enum_results` into `data.json` ONLY if non-empty, at the exact edit sites `report-dashboard.py:1064-1087` and `report-dashboard.py:2808-2865`. Dashboard model gains a `host_enum_results` field; the model's existing behavior is otherwise unchanged.

**Supersedes:** ADR-008 §§2.9 and 3.7 statements that `findings.json` gets a top-level key and that `data.json` and the dashboard are untouched. The traceability-table row "findings.json only; data.json untouched" is also superseded — `data.json` DOES get the projection, but no new top-level key.

### 3.7 (M-08, C-18) Subcheck-level gating for `--allow-domain-reads`

The "exit 77 without the flag" rule is correct for pure-domain collectors but wrong for composites. Per-collector normative behavior:

| Collector | Behavior without `--allow-domain-reads` |
|---|---|
| `Get-ADCSMisconfig` | Whole-collector exit 77. Rationale: entire collector is LDAP-dominant. |
| `Get-LAPSPassword` | Whole-collector exit 77. Rationale: entire collector is LDAP-dominant. |
| `Get-GPPCPassword` | Gate the SYSVOL block; still scan the **local Group Policy History cache** (`$env:ProgramData\Microsoft\Group Policy\History`). Collector exits 0 if local cache enumerated, 77 if NOT domain-joined AND no local cache. |
| `Get-StoredCreds` | Gate the SYSVOL walk (lines 47-57) ONLY. All other local credential sources (Windows Credential Manager, DPAPI blobs, registry, LSA secrets, browser stores) still run. Collector exits 0 unless local sources are also all inapplicable. |
| `Invoke-PrivEscEnum` | Gate the SYSVOL (lines 67-75, 200-211) AND the LDAP (lines 315-328) blocks. All other local priv-esc checks (services, scheduled tasks, AlwaysInstallElevated, UAC, autologon, token privileges, etc.) still run. Collector exits 0. |
| `Invoke-HostPosture` | Gate the AD subchecks (existing `-AdChecks` param renames to `-AllowDomainReads`, old name retained as alias for v0.37.0; removed in v0.38.0). Local posture checks still run. Collector exits 0 and emits `NA` for the gated AD subchecks (existing behavior). |

**Supersedes:** ADR-008 §3.3 line 256 and Test 11 behavior (wholesale exit 77 for all six).

### 3.8 (M-09) Egress test method change

**Normative test setup:**

1. **Primary test:** run each collector inside a Linux network namespace that contains:
   - A mock DNS resolver (listening on 127.0.0.1:53 inside the namespace, counting every A/AAAA/SRV query).
   - A mock LDAP endpoint (listening on 127.0.0.1:389 and 127.0.0.1:636 inside the namespace, counting every bind/search attempt).
   - A mock SMB/CIFS endpoint (listening on 127.0.0.1:445 inside the namespace, counting every session-setup attempt).
   - A mock IMDS endpoint (listening on 127.0.0.1:80 inside the namespace, counting every request to `/latest/meta-data/`).
2. **Assertion for each collector:** `attempt_count == 0` for each mock endpoint across each non-gated collector run in the default lane (no `--allow-domain-reads`, no `--imds-probe`, no `--unsafe`).
3. **Secondary (retained):** `tcpdump` outside the namespace for any packet leaving the namespace's veth; assert zero packets. Secondary check backs up the primary; the primary is what distinguishes "attempted but DROPed" from "never attempted."

**Coverage:** test MUST run against all 39 collectors, not only the six direct LDAP/SYSVOL ones. The indirect-egress paths (`NTAccount.Translate`, `id`, `sudo`, NSS/SSSD) are all covered by the universal mock surface.

**Supersedes:** ADR-008 §3.9 Test 3 (which used a DROP namespace with only "zero packets" assertion — a vacuous pass).

### 3.9 (M-10, C-19) Raw-secret list expansion and grep fix

**Normative raw-secret emitter list (12 total, NOT 10):**

Linux (6):
1. `standalones/linux/creds-hunt.sh`
2. `standalones/linux/key-harvest.sh`
3. `standalones/linux/linenum-fast.sh`
4. `standalones/linux/juicy-files-hunt.sh`
5. `standalones/linux/thickclient-hunt.sh`
6. `standalones/linux/cron-enum.sh` **(ADDED — prints `/etc/crontab`, `/etc/cron.d/*`, user crontabs, anacrontab verbatim at lines 6-26)**

Windows (6):
7. `standalones/windows/Get-GPPCPassword.ps1`
8. `standalones/windows/Get-LAPSPassword.ps1`
9. `standalones/windows/Get-StoredCreds.ps1`
10. `standalones/windows/Get-ThickClientEnum.ps1`
11. `standalones/windows/Invoke-PrivEscEnum.ps1`
12. `standalones/windows/Get-ScheduledTasks.ps1` **(ADDED — prints action `Arguments` verbatim at lines 33-56; a password/token placed in a task argument reaches stdout)**

**Negative control:** `standalones/windows/Get-DPAPIBlobs.ps1` emits only blob SHA256s + metadata, not raw blob bytes (existing behavior). Remains in the §3.9 test suite as the negative control.

**`enum.bat` normative disposition:** **DELETE** the file in v0.37.0. Any caller migrates to `Invoke-PrivEscEnum` (which already covers AutoLogon at line 215). CHANGELOG under `Removed`. Resolves the "three options plus a recommendation" ambiguity.

**Secondary grep fix:** the ADR-008 §3.9 Test 1 secondary check used `grep -o '[A-Za-z0-9+/=]{20,}'`, which silently finds nothing in basic-mode because unescaped `{20,}` is literal. **Normative:** use `grep -Eo '[A-Za-z0-9+/=]{20,}'` (extended mode) OR `grep -o '[A-Za-z0-9+/=]\{20,\}'` (escaped BRE). The test suite uses the `-E` form.

**Supersedes:** ADR-008 §3.9 Test 1 emitter list (was 10, now 12), §2.7 `enum.bat` discovery options (now binding delete), §3.9 Test 1 secondary grep expression.

### 3.10 (M-13, P-03) Narrow P-03 closure claim

**Updated traceability wording for P-03:**

> Common process-group descendants are reaped by the wrapper's process-group kill (Linux: SIGTERM then SIGKILL to the negative-pid; Windows: Job Object kill-on-close). Descendants that escape the process group AND do not hold the wrapper FIFOs are **explicitly deferred to v0.38.0** pending a `/proc` sweep spec that enumerates PIDs by wrapper-signature ancestry and reaps them.

The R1 fixture happens to catch escapees because the fixture keeps the wrapper FIFO open; this is coincidence, not a general guarantee. v0.37.0 does NOT claim unconditional process-tree containment.

**Supersedes:** ADR-008's unconditional "Process-tree not killed → addressed" P-03 row.

### 3.11 (M-14) Repository-path corrections

All occurrences of `aranumtoolkit/standalones/` in ADR-008 are **errata** and MUST be read as `standalones/`. The repository's actual collector root is `standalones/`.

**Binding paths for implementation:**
- `standalones/timeouts.json` (per-slug default timeouts registry; ADR-008 §2.5.1)
- `standalones/wrap-collector.sh` (Linux wrapper; ADR-008 §2.6)
- `standalones/Invoke-WrappedCollector.ps1` (Windows wrapper; ADR-008 §2.6)
- `standalones/windows/enum.bat` → **DELETED** (per §3.9)

**Supersedes:** every `aranumtoolkit/standalones/` prefix in ADR-008.

### 3.12 (Q-01) Same-UID /proc exposure threat note

**Explicit threat boundary statement:**

> The nonce is not a defense against a same-UID attacker with /proc read access to the wrapper. The wrapper is the sole writer to the evidence file; a same-UID attacker with write access to that file is out of scope of the in-band contract and is addressed by evidence-dir 0700 + wrapper-fd-only writes.

**Normative mitigations:**
1. `$ARANUM_RUN_DIR` is created with mode 0700, owner matches the wrapper's EUID.
2. The evidence file (`linenum.txt`/`winenum.txt`/`wrapper-results.log`) is created with mode 0600 inside that 0700 dir.
3. The wrapper opens the evidence file O_APPEND and writes only via its own fd; no path-based re-opens.
4. On systems with `hidepid=2` or stricter, the /proc exposure is reduced; v0.37.0 does NOT make `hidepid` a hard requirement but documents its benefit.

**Supersedes:** ADR-008's implicit "nonce is a defense against the hostile-collector threat" model. The in-band contract now has an explicit threat boundary.

### 3.13 (Q-02) Windows Job Object pre-assignment race

**Normative Windows wrapper launch sequence:**

```powershell
# 1. Create the Job Object with kill-on-close.
$jobHandle = [Win32.Kernel32]::CreateJobObject([IntPtr]::Zero, $null)
$limitInfo = ... # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE flag set
[Win32.Kernel32]::SetInformationJobObject($jobHandle, ...)

# 2. Create the child SUSPENDED. Main thread does not run yet.
$procInfo = New-Object PROCESS_INFORMATION
$startupInfo = New-Object STARTUPINFO
[Win32.Kernel32]::CreateProcessW(
    $CollectorHost,
    $CollectorArgs,
    [IntPtr]::Zero, [IntPtr]::Zero,
    $true,                                 # bInheritHandles
    0x00000004,                            # CREATE_SUSPENDED
    $childEnv,
    $workingDir,
    $startupInfo, $procInfo
)

# 3. Assign the suspended process to the job BEFORE resuming it.
[Win32.Kernel32]::AssignProcessToJobObject($jobHandle, $procInfo.hProcess)

# 4. NOW resume the main thread. The process has never executed instruction 1
#    outside the job, so it cannot have spawned any descendants.
[Win32.Kernel32]::ResumeThread($procInfo.hThread)
```

**Rationale:** the ADR-008 `AssignProcessToJobObject` race (child spawns and exits between `CreateProcess` and `AssignProcessToJobObject`) is now impossible: with `CREATE_SUSPENDED`, the main thread never runs until after assignment. The claimed "<5 ms" mitigation is replaced by a structural guarantee.

**Supersedes:** ADR-008's time-bounded Job Object assignment assertion.

### 3.14 (Q-03) Host-identity character contract

**Normative directory-name rule:**

```python
import urllib.parse
host_slug = urllib.parse.quote(host, safe='')
# Escapes ':' (used by IPv6), '/' (used nowhere valid in hosts but possible in corrupt input),
# and any Windows-filesystem-unsafe character (<, >, |, *, ?, ", \\, control chars).
```

**Normative `_meta.json` rule:**
- `_meta.json["host"]` retains the original (unescaped) host string.
- `_meta.json["host_slug"]` carries the URL-encoded form used as the directory name.

**Normative equality check:**
```python
# Directory name compared to meta host, after URL-decoding.
decoded_slug = urllib.parse.unquote(host_slug_dir_name)
assert decoded_slug == meta["host"]
```

Resolves the IPv6 `:` collision (IPv6 address `fe80::1` → dir name `fe80%3A%3A1`, meta host `fe80::1`, decoded slug `fe80::1` → equality holds).

**Supersedes:** ADR-008 §2.10's bare `<host-slug> == _meta.json["host"]` requirement.

### 3.15 (Q-05) Deep-walker timeout policy

**Normative wording:**

> The 1800-second deep-walker timeout is a **policy ceiling**, not a measurement claim. The policy is "slowest-measured + 20% headroom, floor 1800 s." R4 observed that several collectors exceeded a 1500 s censored ceiling without a reported completion time; the completion-time measurement is an open task deferred to v0.38.0 measurement work. In the meantime, collectors that reach 1800 s are logged with `watchdog_fired=true` and classified `status=timeout`, not `status=error`. A `status=timeout` with `watchdog_fired=true` is a known-expected outcome for the deep walkers; it is NOT a regression.

**Supersedes:** ADR-008 §2.5.1's characterization of 1800 s as "measurements plus headroom."

## 4. What this addendum does NOT change

This addendum amends only the sections of ADR-008 cited in §§2 and 3 above.

**Preserved verbatim from ADR-008 §4.1 (deferred items):**
- Finding schema v2
- Canonical finding dedup
- verdict/severity/confidence triplet
- Dashboard host-enum section/search
- effective-rights ACL rewrite
- `principal_id`
- `auth_context`
- `candidates_consumed`

**Preserved verbatim from ADR-008 §4.2 (removed items), with addition:**
- Raw-secret transport (removed; ADR-007 C-14/C-15/C-16/C-17/P-04 closure stands)
- Any Windows pipe raw-channel design (removed)
- SSH raw-topology design (removed)
- Bash NUL round-trip (removed)
- **ADDITIONAL (this addendum §2.1):** fingerprint-only secret-ref channel (removed from v0.37.0; may ship in v0.38.0 as its own ADR)

## 5. Updated reviewer acceptance criteria (Mythos round-2)

Mythos round-2 reviewer MUST verify, against ADR-008 **as amended by this addendum**:

1. **M-01/P-01 closed.** The §3.1 ABNF grammar is concrete, unambiguous, and consistent with the wrapper prototypes' emitter sequences (after the wrapper prototypes are updated to emit BEGIN per the addendum).
2. **M-02 closed.** The §3.2 env-scrub patterns on Linux (`env -i` with explicit allowlist) and Windows (scrubbed `ProcessStartInfo.Environment`) are correct and the child cannot discover `ARANUM_INVOCATION_ID`.
3. **M-03/C-10 closed.** The §3.3 `invocations[]` manifest is sufficient to detect a wrapper killed before BEGIN.
4. **M-04 closed.** The §3.4 removal of `ARANUM_RESULT_FD` eliminates the parser-consumer gap.
5. **M-05 closed.** The §3.5 Windows sidecar path is actually what the R2 prototype implements AND the parser accepts it.
6. **M-06/C-09/X-2 closed.** The §3.6 `summary.*` placement is schema-valid (passes `additionalProperties:false` at the envelope).
7. **M-07 deferred.** The §2.2 PATH-clearing test drop is an acceptable scope reduction (R4 inventory remains ground truth).
8. **M-08/C-18 closed.** The §3.7 subcheck-level gating preserves local work on the four composites.
9. **M-09 closed.** The §3.8 egress test now observes attempts via mock endpoints, not just drops.
10. **M-10/C-19 closed.** The §3.9 list is 12 emitters (not 10), `enum.bat` is deleted (not deprecated), grep uses `-Eo`.
11. **M-11/M-12/Q-04 closed.** The §2.1 fingerprint drop removes all three OPSEC concerns. v0.37.0 ships with no `[SECRET-REF]` channel.
12. **M-13/P-03 narrowed.** The §3.10 wording is honest about the escapee case.
13. **M-14 closed.** The §3.11 path errata are listed and the binding paths are unambiguous.
14. **Q-01 closed.** The §3.12 threat boundary is explicit; same-UID /proc exposure is acknowledged, not denied.
15. **Q-02 closed.** The §3.13 `CREATE_SUSPENDED` pattern is a structural guarantee, not a race window.
16. **Q-03 closed.** The §3.14 URL-encoded host-slug rule handles IPv6.
17. **Q-05 closed.** The §3.15 policy wording no longer overclaims measurement.

If any of the 17 points remains open, the review returns **REJECT**. Otherwise, **ACCEPT**.

## 6. Updated traceability table

| ID | Original Mythos verdict | Closure site | Status after addendum |
|---|---|---|---|
| C-01 | Addressed (stale wording) | ADR-008 §2.6 as-is | **Closed** |
| C-02 | Addressed (inconsistent wording) | ADR-008 §2.6 cgroup `memory.events` wins | **Closed** |
| C-03 | Addressed at core timeout | ADR-008 §2.6 Windows + §3.5 of addendum | **Closed** |
| C-04 | Not addressed | Addendum §3.2 env scrub + §3.3 manifest | **Closed** |
| C-05 | Addressed | ADR-008 §2.7 as-is | **Closed** |
| C-06 | Addressed (fingerprint temp was distinct regression) | Addendum §2.1 drops fingerprint | **Closed** |
| C-07 | Addressed | ADR-008 §2.6 as-is | **Closed** |
| C-08 | Addressed | ADR-008 §2.10 as-is | **Closed** |
| C-09 | Not addressed | Addendum §3.6 `summary.*` authoritative | **Closed** |
| C-10 | Not addressed | Addendum §3.3 `invocations[]` manifest | **Closed** |
| C-11 | Under-addressed | Addendum §2.2 defers universal test to v0.38.0 | **Deferred** |
| C-12..C-17 | Addressed by removal | ADR-008 §4.2 | **Closed** |
| C-18 | Not addressed | Addendum §3.7 subcheck gating | **Closed** |
| C-19 | Not addressed | Addendum §3.9 (12 emitters, delete `enum.bat`, `-Eo` grep) | **Closed** |
| C-20 | Addressed for current writers, regressed by ADR | Addendum §2.1 drops the regression | **Closed** |
| P-01 | Not addressed | Addendum §3.1 publishes ABNF | **Closed** |
| P-02 | Addressed in design | ADR-008 §2.6 as-is | **Closed** |
| P-03 | Under-addressed | Addendum §3.10 narrows closure claim | **Narrowed, Partial** |
| P-04 | Addressed by removal | ADR-008 §4.2 | **Closed** |
| M-01..M-14 | See §§3.1..3.11 above | | **Closed or Deferred** |
| Q-01 | PLAUSIBLE | Addendum §3.12 | **Closed** |
| Q-02 | PLAUSIBLE | Addendum §3.13 | **Closed** |
| Q-03 | PLAUSIBLE | Addendum §3.14 | **Closed** |
| Q-04 | PLAUSIBLE | Addendum §2.1 (fingerprint drop) | **Closed** |
| Q-05 | PLAUSIBLE | Addendum §3.15 | **Closed** |

## 7. Done-when

1. This ADDENDUM-01 is committed to `dev/host-enum-cycle`.
2. `PLAN-007-P5-EXECUTION-BRIEF-14DEC2026-sonnet-subagent-sequencing-rev2.md` (the rebase of the P5 brief to this addendum's reduced scope) is committed.
3. Mythos round-2 is launched via `/llm-bridge codex` with `--sandbox workspace-write` against ADR-008 **as amended by this addendum** (both files visible).
4. Mythos round-2 returns **ACCEPT**.
5. Only on ACCEPT: P5 execution may begin per the rev2 brief.

If Mythos round-2 returns **REJECT**, this addendum is §7-immutable; corrections flow into ADR-008 ADDENDUM-02, not into this file.
