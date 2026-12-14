# ADR-008 ADDENDUM-02 — Mythos round-2 defect closure

**Date:** 14DEC2026
**Status:** Normative amendment to ADR-008 and ADDENDUM-01 for v0.37.0 host-enum
**Supersedes:** ADDENDUM-01 §3.2, §3.5, §3.8, §3.12, §3.14 (see per-section markers below)
**§7-immutable:** once published, this file is not amended; corrections land in ADDENDUM-03

---

## 1. Context

This addendum amends ADR-008 (f7e1536) and ADDENDUM-01 (f40daf4) per the Mythos round-2 REJECT (ff322c7), which carried the trajectory from 20 → 14 → 10 open defects with zero new OPSEC violations. The round-2 review validated the fingerprint-channel drop as the correct scope reduction and left ten specific contract-level defects, all point-for-point addressable without new scope reductions. This addendum is §7-immutable once published; any residual corrections flow into ADDENDUM-03, not into this file.

## 2. Scope

**No new scope reductions.** All v0.37.0 reductions from ADDENDUM-01 stand:

- §3.4 fingerprint channel remains dropped (M-11 / M-12 / Q-04 closed).
- §3.9 universal PATH-clearing fatal-path test remains dropped; C-11 per-collector audit remains a v0.38.0 S3 deferral.
- All §4.1 and §4.2 scope statements from ADDENDUM-01 remain in force.

This addendum **expands** §4.1 with two acknowledged v0.38.0 deferrals (C-11 indirect-traffic classes and Q-01 privilege-boundary scope) and tightens the §3.x corrections below.

## 3. Design corrections

### 3.1 (M-01, P-01) Corrected ABNF — full wire grammar

The record grammar is republished as RFC 5234 ABNF. This supersedes the informal §2.3 BEGIN/RESULT examples in ADR-008 and the partial grammar in ADDENDUM-01 §3.1.

```
begin-record  = "[COLLECTOR-BEGIN]" SP "collector=" slug SP "inv=" uuid
                SP "host=" host SP "ts=" iso8601 LF

result-record = "[RESULT]" SP "collector=" slug SP "status=" status
                SP "rc=" rc-value SP "dur_ms=" int SP "bytes_out=" int
                SP "bytes_err=" int SP "inv=" uuid SP "record_version=1"
                [SP "watchdog_fired=" bool]
                [SP "oom_suspected=" bool] LF

rc-value      = int / "-"                      ; "-" REQUIRED when status=timeout
                                               ;    or status=error from launch-failure
status        = "completed" / "skipped_not_applicable" / "error" / "timeout"
slug          = ALPHA *( ALPHA / DIGIT / "-" / "_" )
                                               ; MUST start with ALPHA; case-sensitive
uuid          = 8HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 12HEXDIG
host          = 1*( ALPHA / DIGIT / "-" / "_" / "." / "%" )
                                               ; URL-encoded host-slug per §3.7
iso8601       = 4DIGIT "-" 2DIGIT "-" 2DIGIT "T" 2DIGIT ":" 2DIGIT ":" 2DIGIT "Z"
                                               ; second-resolution; wrapper emits UTC Zulu
int           = 1*DIGIT
bool          = "true" / "false"
ALPHA         = %x41-5A / %x61-7A              ; A-Z / a-z
DIGIT         = %x30-39
HEXDIG        = DIGIT / %x41-46 / %x61-66
SP            = %x20
LF            = %x0A
```

Normative rules:

1. **Case-sensitivity.** Field names (`collector`, `inv`, `host`, `ts`, `status`, `rc`, `dur_ms`, `bytes_out`, `bytes_err`, `record_version`, `watchdog_fired`, `oom_suspected`) and enum values (`completed`, `skipped_not_applicable`, `error`, `timeout`, `true`, `false`) are **case-sensitive** at both emitter and parser.
2. **`watchdog_fired` required when `status=timeout`.** When `status=timeout` the record MUST include `watchdog_fired=true`. When `status≠timeout` the field is optional and, if present, MUST be `false`.
3. **`oom_suspected` optional.** When present, MUST be `true` or `false`. Omission is equivalent to `false`.
4. **One BEGIN per `inv=`.** A BEGIN record is emitted exactly once per `invocation_id`. Duplicate BEGINs for the same `inv=` MUST be rejected by the parser as `duplicate_begin` warning.
5. **Ordering.** The RESULT record MUST follow its matching BEGIN in the evidence stream. A RESULT without a prior BEGIN with the same `inv=` MUST be rejected as `orphan_result`.
6. **Canonical host input.** The wrapper receives the canonical host via `--host <host>` CLI arg OR via the `ARANUM_WRAPPER_HOST` environment variable. `ARANUM_WRAPPER_HOST` is a wrapper-config variable; it is scrubbed from the child environment (see §3.3) so that the child never sees it. The CLI arg takes precedence when both are set.
7. **Prototype emitter updates.** Both R1 (`wrap-collector.sh`) and R2 (`Invoke-WrappedCollector.ps1`) prototypes MUST be updated to emit BEGIN per this grammar (ADDENDUM-01 R1/R2 prototypes do not). The RESULT emitter MUST be updated to include `inv`, `record_version=1`, and the status-conditional `watchdog_fired`/`oom_suspected` fields.
8. **Launch-failure rc.** When the wrapper cannot launch the child (exec failure, spawn error), it MUST emit `status=error rc=- dur_ms=0 bytes_out=0 bytes_err=0 inv=<uuid> record_version=1`.

### 3.2 (M-05) Windows evidence topology — Option A binding

**Supersedes ADDENDUM-01 §3.5 and §3.12.** The round-2 contradiction between "exactly one in-band evidence file" and "winenum.txt plus wrapper-results.log" is resolved by binding **Option A**:

- `wrapper-results.log` under `$ARANUM_RUN_DIR\<host-slug>\` is the **control-record sidecar**. It carries ONLY BEGIN and RESULT lines (plus optional wrapper-diagnostic lines for the test hook in §3.9). It carries NO collector stdout.
- `winenum.txt` under `$ARANUM_RUN_DIR\<host-slug>\` is the **findings stream**. It carries collector captured stdout verbatim.
- The wrapper opens `wrapper-results.log` ONCE at wrapper-start:

  ```csharp
  var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
  var sw = new StreamWriter(fs, new UTF8Encoding(false)) { AutoFlush = true };
  ```

  The wrapper holds the `FileStream` + `StreamWriter` for its lifetime. Each record is written via `sw.WriteLine(record)` — **no `AppendAllText` by path, no re-open per record**. On wrapper-exit the stream is closed (via `using` / `IDisposable`).
- The parallel Linux wrapper opens `linenum.txt` ONCE at wrapper-start with `exec 3>>"$path"` (bash) and writes with `printf '%s\n' "$record" >&3`. Records never re-open the path.
- The parser joins records across the two Windows files on `inv=`:
  1. For each `invocations[]` entry (host, collector, invocation_id), locate the BEGIN/RESULT pair in `wrapper-results.log` by `inv=<id>`.
  2. In `winenum.txt`, segment the stream by **boundary lines**. Before launching each child, the wrapper writes a single line

     ```
     --- collector=<slug> inv=<uuid> ---
     ```

     directly into `winenum.txt` via a short-lived `File.AppendAllText` on the findings-stream path (NOT the sidecar). This boundary line is the ONE case where a short-lived append-by-path is allowed, because `winenum.txt` is append-only per host and the boundary write happens before any child stdout is captured. After the boundary, the wrapper redirects the child's stdout directly into `winenum.txt` (via `StreamWriter` on a second, long-lived `FileStream`, opened the same way as the sidecar).
  3. Collector stdout is slurped from `winenum.txt` between its own `--- collector=<slug> inv=<uuid> ---` boundary and the next boundary (or EOF).
- **Explicit non-contradiction:** the "exactly one in-band evidence file per bulk run per host" clause from ADDENDUM-01 §3.4 is reinterpreted as "exactly one in-band evidence file **for findings**". The sidecar is a control-record file, not an in-band findings stream. ADDENDUM-01 §3.4 is amended to this reading by this addendum.
- **Concurrent-write contract:** because `wrapper-results.log` is append-only and held open by the wrapper for its lifetime, concurrent wrappers serializing writes to the same `wrapper-results.log` are safe on NTFS (append writes to a file opened with `FileAccess.Write | FileShare.Read` do not interleave sub-line). `winenum.txt` receives collector stdout which the wrapper fully owns for the collector's run; concurrent wrappers write to per-host `winenum.txt` files and never share one. No cross-wrapper locking is needed.

### 3.3 (M-08, C-18, rev2 plan-item-2) Gate-variable propagation — narrow env-scrub

**Supersedes ADDENDUM-01 §3.2.** The all-`ARANUM_*` scrub stripped the authorized gate variables (`ARANUM_IMDS_PROBE`, `ARANUM_ALLOW_DOMAIN_READS`). The scrub is narrowed to the wrapper-control-plane authority set only.

Normative:

- **Scrub set (removed from child environment):**

  ```
  ARANUM_INVOCATION_ID
  ARANUM_RESULT_FD
  ARANUM_DIAG_FD
  ARANUM_RUN_DIR
  ARANUM_WRAPPER_HOST
  ```

  These five are the wrapper's control-plane. A future control-plane variable is added to this list by name.

- **Preserved set (passed through to child):**

  All other environment variables, which includes the collector feature gates:

  ```
  ARANUM_IMDS_PROBE
  ARANUM_ALLOW_DOMAIN_READS
  ```

  and ordinary user-process state (`PATH`, `HOME`, `LANG`, `USER`, `SHELL`, `LC_*`, etc., subject to the sanitization below).

- **Linux implementation:**

  ```bash
  env -i \
      PATH="${ARANUM_SAFE_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}" \
      HOME="${ARANUM_VALIDATED_HOME}" \
      LANG="${LANG:-C.UTF-8}" \
      LC_ALL="${LC_ALL:-C.UTF-8}" \
      USER="${USER:-$(id -un)}" \
      SHELL="${SHELL:-/bin/sh}" \
      ${ARANUM_IMDS_PROBE:+ARANUM_IMDS_PROBE="$ARANUM_IMDS_PROBE"} \
      ${ARANUM_ALLOW_DOMAIN_READS:+ARANUM_ALLOW_DOMAIN_READS="$ARANUM_ALLOW_DOMAIN_READS"} \
      "${cmd[@]}"
  ```

  `env -i` starts from an empty environment and the explicit list rebuilds a minimal, safe child environment. The five control-plane variables are NEVER re-added.

- **Windows implementation:** build the child environment from the parent's `System.Environment.GetEnvironmentVariables()` dictionary, then `.Remove("ARANUM_INVOCATION_ID")`, `.Remove("ARANUM_RESULT_FD")`, `.Remove("ARANUM_DIAG_FD")`, `.Remove("ARANUM_RUN_DIR")`, `.Remove("ARANUM_WRAPPER_HOST")`. Pass the resulting block to `CreateProcessW` via `CREATE_UNICODE_ENVIRONMENT` as a double-NUL-terminated UTF-16 string.

- **`HOME=/tmp` removed.** ADDENDUM-01 §3.2's `HOME=/tmp` is REPLACED. The wrapper reads the calling user's original `HOME` from its own environment, validates:
  1. The path exists.
  2. The path is a directory.
  3. The path's owner UID matches the calling process's effective UID.
  4. The path is readable.

  If validation passes, `ARANUM_VALIDATED_HOME=$HOME` is set in the child. If validation fails, the wrapper emits a diagnostic warning and sets `ARANUM_VALIDATED_HOME=/tmp` as a safe fallback (the user is notified that `HOME`-dependent collectors may not find expected files). This preserves `creds-hunt.sh`, `linenum-fast.sh`, and `thickclient-hunt.sh` semantics on normal operator-run flows.

### 3.4 (M-09) Platform-split egress proof

**Supersedes ADDENDUM-01 §3.8.** The round-1 "no-egress namespace" and ADDENDUM-01 "mock DNS/LDAP in a Linux netns" approaches both fail to exercise the 18 Windows collectors in their real environment. The proof is split by platform.

Normative:

- **Linux proof (`tests/opsec/egress_linux.py`):**
  - Setup: `ip netns add aranum-noeg`; mount a slim rootfs with only standard CLI tools; launch per-protocol counted loopback listeners (DNS on `127.0.0.1:53`, LDAP on `127.0.0.1:389`, SMB on `127.0.0.1:445`, IMDS on `169.254.169.254:80` via `ip addr add 169.254.169.254/32 dev lo`).
  - Redirect: `iptables -t nat -A OUTPUT -p udp --dport 53 -j DNAT --to 127.0.0.1:53` + equivalent `-p tcp --dport 389|445|80` rules + a catch-all `-A OUTPUT -j DNAT --to 127.0.0.1:65535` that forwards any other outbound to a "forbidden-port" counter.
  - Runs: each of the 21 Linux collectors, once with default lane (no gate vars) and once with `ARANUM_ALLOW_DOMAIN_READS=1` where applicable.
  - Assert: for each non-gated Linux collector, attempt-count == 0 across all counters (DNS, LDAP, SMB, IMDS, forbidden-port). For each gated Linux collector run WITHOUT its gate, attempt-count == 0. WITH its gate, attempts are tolerated at the specific counter(s) relevant to the collector.

- **Windows proof (`tests/opsec/egress_windows.ps1`):**
  - Setup: Windows VM fixture at `tests/fixtures/winvm/` (minimal Windows Server 2022 image, snapshot-based). On boot, the VM runs a `winvm-egress-counter` service that binds counted listeners to `127.0.0.1` (DNS, LDAP/389, SMB/445, IMDS/80) via the Windows `hosts` file + `netsh advfirewall` rules that `DNAT` DNS/LDAP/SMB/IMDS traffic to loopback. The counter service exposes a `/count?proto=<x>` HTTP endpoint on `127.0.0.1:65500`.
  - Runs: each of the 18 Windows collectors, once with default lane and once with `$env:ARANUM_ALLOW_DOMAIN_READS=1` where applicable.
  - Assert: for each non-gated Windows collector, GET `/count` returns 0 across all protocols. For gated collectors without the gate, the same holds. With the gate, attempts are tolerated at the specific counter(s) relevant to the collector.
  - Fixture provisioning: `tests/fixtures/winvm/README.md` documents how to build the snapshot (base ISO path, provisioning script, cached snapshot location). CI gating is OUT OF SCOPE (per `no-github-ci-local-unit-tests-only`); the proof is run locally on developer hosts that have libvirt + QEMU/KVM available. Hosts without the VM fixture skip the Windows egress test with a loud `SKIP (reason=winvm-fixture-missing)` — this is **not** a silent skip.

- **Deferred indirect-traffic classes (added to §4.1 of this addendum):**
  - `NTAccount.Translate()` (Windows): triggers LSA/NetrLogonSamLogon traffic
  - NSS/SSSD-driven `id`, `getent passwd` (Linux): triggers LDAP/AD lookups transparently
  - `sudo -n -l` (Linux): triggers NSS + sudoers evaluation
  - `NetUse`, `Test-Path \\server\share` (Windows): triggers SMB/CIFS traffic

  These classes are acknowledged as NOT prevented by any v0.37.0 design step. They are deferred to v0.38.0 S3 as part of the per-collector indirect-traffic audit (ADDENDUM-02 §4.1).

### 3.5 (M-10, C-19, rev2 plan-item-1) Raw-secret list → 14 emitters + silencer commits

**Supersedes ADDENDUM-01 §3.9 raw-secret emitter list.** The 12-emitter list is incomplete.

Normative 14-emitter list:

| # | Script | Raw-emit lines | Secret class |
|---|---|---|---|
| 1 | `standalones/linux/creds-hunt.sh` | existing raw emit | ssh keys, dotfile tokens |
| 2 | `standalones/linux/key-harvest.sh` | existing raw emit | ssh keys, PEMs |
| 3 | `standalones/linux/linenum-fast.sh` | existing raw emit | world-readable creds |
| 4 | `standalones/linux/juicy-files-hunt.sh` | existing raw emit | arbitrary juicy files |
| 5 | `standalones/linux/thickclient-hunt.sh` | existing raw emit | embedded creds |
| 6 | `standalones/linux/cron-enum.sh` | L6-26 cats crontab bodies | cron command args |
| 7 | `standalones/linux/sudo-enum.sh` | **L50-55** prints `sudo -l` policy text | sudo command args (NEW) |
| 8 | `standalones/windows/Get-GPPCPassword.ps1` | existing raw emit | cpassword |
| 9 | `standalones/windows/Get-LAPSPassword.ps1` | existing raw emit | LAPS cleartext |
| 10 | `standalones/windows/Get-StoredCreds.ps1` | existing raw emit | stored creds |
| 11 | `standalones/windows/Get-ThickClientEnum.ps1` | existing raw emit | embedded creds |
| 12 | `standalones/windows/Invoke-PrivEscEnum.ps1` | existing raw emit | mixed |
| 13 | `standalones/windows/Get-ScheduledTasks.ps1` | L33-56 prints action Arguments | task arg secrets |
| 14 | `standalones/windows/Get-UnquotedServices.ps1` | **L57-59** prints service command line + arguments | service arg secrets (NEW) |

**NEW P5 sprint S2-R (silencer-rewrite):** 14 `sec(linux|windows)` commits (one per emitter) land **BEFORE** the invariant-test commit. Each commit modifies its emitter to either:

- **(a) Redact via `obfuscate_secrets()`** — a new helper in `standalones/_lib/redact.sh` (POSIX `sed` regex replace) and `standalones/_lib/redact.ps1` (`-replace` on a `regex` array). The helper masks substrings matching:

  ```
  [A-Za-z0-9+/=]{20,}            # generic high-entropy string
  cpassword=\"[^\"]+\"            # GPP cpassword
  <AdmPwd>[^<]+</AdmPwd>          # LAPS cleartext
  AKIA[0-9A-Z]{16}                # AWS access key
  AIza[0-9A-Za-z_\-]{35}          # Google API key
  ghp_[A-Za-z0-9]{36}             # GitHub token
  xoxb-[A-Za-z0-9\-]+             # Slack bot token
  (?i)password[\":=\s]+\S+        # key=value password pattern
  ```

  with `[REDACTED]`. Replaces each raw-emit code path's output pipe with `| obfuscate_secrets`.

- **(b) Finding-trigger only** — when (a) would redact so much that the finding becomes meaningless (e.g. `cron-enum.sh` cat'ing a whole crontab body), the emitter emits only the finding trigger: the file path + a SHA256 digest of the body + a count of redaction-pattern matches. The parser treats the finding-trigger line as "cron file contains secret-shaped content; manual review required with --write authorization". Specific option-(b) scripts:
  - `cron-enum.sh`: emit `[FINDING] cron-secret-shaped file=<path> digest=<sha256> matches=<n>` instead of `cat`.
  - `sudo-enum.sh`: emit `[FINDING] sudo-policy-secret-shaped user=<u> matches=<n>` instead of raw `sudo -l`.
  - `Get-ScheduledTasks.ps1`: emit `[FINDING] task-args-secret-shaped TaskPath=<p> matches=<n>` instead of raw Arguments.
  - `Get-UnquotedServices.ps1`: keep unquoted-path finding but redact the arg portion of `PathName` via `obfuscate_secrets`.

Each of the 14 silencer commits ships with:

- The edited emitter.
- A `sec` test under `tests/sec/` that seeds a known secret into a fixture target the emitter would scrape, runs the emitter, and asserts the seeded secret value does NOT appear in stdout (`grep -c '<seeded-secret>' == 0`), AND that the secondary raw-entropy grep `grep -Eo '[A-Za-z0-9+/=]{20,}'` returns no high-entropy strings outside allowlisted hashes.
- CHANGELOG entry under `Security`.

The S2-R sprint is 14 commits + 1 `feat(repo)` for the `redact` helper (`standalones/_lib/redact.sh` + `standalones/_lib/redact.ps1`) = **15 commits**, landing between S2 commit 17 (enum.bat deletion) and S2 invariant-test commit (renumbered S2-32).

### 3.6 (Q-01, C-04) Threat model clarification

**Supersedes ADDENDUM-01 §3.12.** The hostile-collector threat scope is explicit:

**IN SCOPE for v0.37.0 wrapper-authority boundary:**

- A collector that emits forged `[RESULT] … inv=<FAKE_UUID>` records to its stdout/stderr, attempting to make the parser attribute the forgery to a different `(host, collector)` in `invocations[]`.
- A collector that emits forged `[COLLECTOR-BEGIN]` records trying to open an attribution slot.
- A collector that emits garbage, binary, or malformed records trying to corrupt the parser.

**Mitigations (all present in ADR-008 + ADDENDUM-01 + this addendum):**

- Pre-spawn `_meta.json["invocations"][]` manifest: parser rejects any record whose `inv=` is not in the manifest.
- Wrapper, not collector, writes BEGIN and RESULT to `wrapper-results.log` (Windows) or `linenum.txt` (Linux) via a wrapper-held FD. Collector stdout goes to `winenum.txt`/`linenum.txt` findings stream but is segmented by wrapper-written boundaries (§3.2), so any `[COLLECTOR-BEGIN]`/`[RESULT]` lines in collector stdout are inside a collector's segment and do not open a new attribution slot.
- Wrapper validates: for each `inv=` in the manifest, exactly one BEGIN and one RESULT appear in the control sidecar.

**OUT OF SCOPE for v0.37.0 (acknowledged, deferred to v0.38.0 S4):**

- A same-UID attacker that reads the wrapper's `/proc/<pid>/environ` to extract the nonce.
- A same-UID attacker that writes to `wrapper-results.log` or `linenum.txt` via same-UID filesystem permissions.
- A same-UID attacker that inspects wrapper memory via `ptrace`.
- A same-UID attacker that races the pre-assignment window on Windows (closed in-design by `CREATE_SUSPENDED` per ADDENDUM-01 §3.13, but the race-free property is contingent on the implementation actually using `CREATE_SUSPENDED` from the start, not retrofitted).
- A same-UID attacker that opens the sidecar path directly (mode 0600 does not isolate same-UID access).

These cases REQUIRE a privilege boundary (user-split under separate UIDs, container isolation, or seccomp-based sandboxing) that v0.37.0 does not provide. They are formally deferred to **v0.38.0 S4** as a separate ADR ("ADR-010: wrapper privilege boundary"). Their presence in the threat model is documented here, not denied.

C-04 is therefore **narrowed-closed**: the stdout/stderr forgery vector is closed by the manifest + wrapper-only BEGIN/RESULT writing. The privilege-boundary vector is explicitly deferred.

### 3.7 (Q-03) Extended host-slug contract

**Supersedes ADDENDUM-01 §3.14.** The URL-encoding rule is kept but extended with case-folding and a forbidden-name set.

Normative host-slug construction (driver-side):

```python
def make_host_slug(host: str) -> str:
    # Step 1: URL-encode and case-fold
    slug = urllib.parse.quote(host, safe='').lower()
    # Step 2: Reject reserved Windows device names
    reserved = {'con', 'nul', 'aux', 'prn',
                'com1','com2','com3','com4','com5','com6','com7','com8','com9',
                'lpt1','lpt2','lpt3','lpt4','lpt5','lpt6','lpt7','lpt8','lpt9'}
    if slug in reserved:
        raise HostSlugInvalid(f"reserved Windows device name: {slug}")
    # Step 3: Reject degenerate names
    if slug in ('.', '..', '') or slug.endswith('.'):
        raise HostSlugInvalid(f"degenerate slug: {slug}")
    return slug
```

If `HostSlugInvalid` is raised, the driver:

1. Does NOT spawn the wrapper for that host.
2. Writes an entry to `summary.host_enum_warnings[]`:

   ```json
   {"host": "<original>", "warning": "host_slug_invalid", "reason": "<reason>"}
   ```

3. Continues with the next host in the sweep (invalid slug does not abort the run).

`_meta.json["host"]` continues to carry the original un-slugged host string. Equality check for directory-to-meta validation: `urllib.parse.unquote(slug_from_dir) == meta["host"].lower()`.

### 3.8 (M-08 Get-StoredCreds split) Explicit code shape for composite gating

The P5 S2-C15 edit to `Get-StoredCreds.ps1` MUST use the split code shape below. The single `$gppPaths = @("\\$env:USERDNSDOMAIN\SYSVOL","C:\ProgramData\...")` array that wraps SYSVOL and local-cache in one loop is replaced with two separate blocks:

```powershell
# --- SYSVOL (remote, gated) ---------------------------------------
if ($env:ARANUM_ALLOW_DOMAIN_READS -eq "1") {
    $sysvolPath = "\\$env:USERDNSDOMAIN\SYSVOL"
    if ($env:USERDNSDOMAIN -and (Test-Path $sysvolPath)) {
        Get-ChildItem $sysvolPath -Recurse -ErrorAction SilentlyContinue `
            -Include 'Groups.xml','Services.xml','Scheduledtasks.xml',
                     'DataSources.xml','Printers.xml','Drives.xml' |
            ForEach-Object {
                Write-Host "[+] $($_.FullName)" -ForegroundColor Green
                Select-String -Path $_.FullName -Pattern 'cpassword' `
                              -ErrorAction SilentlyContinue |
                    obfuscate_secrets
            }
    }
}

# --- LOCAL GPP cache (always runs) --------------------------------
$cachePath = "C:\ProgramData\Microsoft\Group Policy\History"
if (Test-Path $cachePath) {
    Get-ChildItem $cachePath -Recurse -ErrorAction SilentlyContinue `
        -Include 'Groups.xml','Services.xml','Scheduledtasks.xml',
                 'DataSources.xml','Printers.xml','Drives.xml' |
        ForEach-Object {
            Write-Host "[+] $($_.FullName)" -ForegroundColor Green
            Select-String -Path $_.FullName -Pattern 'cpassword' `
                          -ErrorAction SilentlyContinue |
                obfuscate_secrets
        }
}
```

Same split pattern applies to:

- `Invoke-PrivEscEnum.ps1`: SYSVOL walk at **L198-211** gated behind `$env:ARANUM_ALLOW_DOMAIN_READS`; LDAP ADSI at **L306-329** gated behind `$env:ARANUM_ALLOW_DOMAIN_READS`. The `Get-SysvolRoot` helper at L67-75 is a pure function definition — no gating needed at the helper; the gate is at the USE sites (L198-211).
- `Invoke-HostPosture.ps1`: rename parameter `-AdChecks` → `-AllowDomainReads` at **L27-30**; update the dispatch call at **L818-830** to key off the new parameter; rename the NA-emitter block at **L659-667** accordingly. Retain `-AdChecks` as a deprecated alias for one release (v0.37.0 ships both; v0.38.0 removes `-AdChecks`).
- The SYSVOL walk in `Invoke-PrivEscEnum.ps1` is the ONLY remote-domain subcheck; the LDAP ADSI path is a second remote-domain subcheck. All other `Invoke-PrivEscEnum.ps1` checks are local and run unconditionally.

### 3.9 (rev2 plan-items 3-9) Rev2 brief corrections

These fixes land in the P5 rev3 execution brief. Each is cross-referenced here for the ADR contract.

1. **BEGIN host input.** Rev3 C1 (Linux wrapper) and C3 (Windows wrapper) expose `--host <host>` as a required CLI arg. Rev3 C9 (driver) passes it when spawning each wrapper. Alternatively the driver may set `ARANUM_WRAPPER_HOST=<host>` in the wrapper's own environment; `ARANUM_WRAPPER_HOST` is scrubbed from the child per §3.3.

2. **RESULT field parity.** Rev3 C1 and C3 emit RESULT with full §3.1 ABNF fields: `collector`, `status`, `rc`, `dur_ms`, `bytes_out`, `bytes_err`, `inv`, `record_version=1`, `watchdog_fired` (when `status=timeout`), `oom_suspected` (when applicable). Both prototypes currently emit only a subset; rev3 explicitly requires the additions.

3. **Windows C3 CreateProcessW plumbing.** Rev3 C3 expands the port-from-R2-prototype step to include:
   - P/Invoke signatures for `CreateProcessW`, `AssignProcessToJobObject`, `ResumeThread`, `CloseHandle`, `WaitForSingleObject`, `GetExitCodeProcess`.
   - `STARTUPINFOW` + `PROCESS_INFORMATION` structs defined with `[StructLayout(LayoutKind.Sequential)]`.
   - Flag combination: `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_BREAKAWAY_FROM_JOB`.
   - Environment-block serialization as a double-NUL-terminated UTF-16 `char[]`.
   - Redirected-handle inheritance: use `CreatePipe` for stdout/stderr, set `HANDLE_FLAG_INHERIT` via `SetHandleInformation` on the child-end handles, pass them in `STARTUPINFOW.hStdOutput`/`hStdError`.
   - Sequence: `CreateProcessW(…, CREATE_SUSPENDED, …)` → `AssignProcessToJobObject(job, pi.hProcess)` → write `child-suspended inv=<uuid>` to the diagnostic channel → `ResumeThread(pi.hThread)` → `WaitForSingleObject(pi.hProcess, timeout_ms)`.

4. **Suspended-before-resume test hook.** Rev3 C4 adds: before calling `ResumeThread`, the Windows wrapper writes `child-suspended inv=<uuid>` to `wrapper-results.log` (the sidecar). Test C4b reads the sidecar and asserts the `child-suspended inv=<uuid>` line precedes the `[RESULT] … inv=<uuid>` line AND confirms the child was in Suspended state at the moment the diagnostic was written (`Get-Process -Id $childPid | Select-Object -ExpandProperty Threads | Where-Object ThreadState -eq 'Wait' -and WaitReason -eq 'Suspended'`).

5. **C6 split.** Rev3 splits the old C6/C7/C8 "exit 77" fixes by language and category:
   - **C6a** (Linux N/A → `exit 77`, 8 scripts): `apt-source-check.sh`, `container-detect.sh`, `io-uring-check.sh`, `namespaces-check.sh`, `overlayfs-check.sh`, `proc-hardening-check.sh`, `looney-check.sh`, `pwnkit-check.sh`.
   - **C6b** (Linux false-error → explicit `exit 0`/`exit 77`, 4 scripts): `creds-hunt.sh` L54, `juicy-files-hunt.sh` L114-120, `sudo-enum.sh` L75, `imds-check.sh` L66.
   - **C6c** (Linux capability → `exit 77`, 1 script): `capabilities-enum.sh` L8 (`exit 1` → `exit 77` when `getcap` missing).
   - **C7** (Windows N/A → `exit 77`, 3 scripts): `Get-LAPSPassword.ps1:47`, `Get-ADCSMisconfig.ps1:77,88`, `Get-PrintNightmare.ps1:38`.

   Preserves aranum CLAUDE.md §3 "one logical change per commit" and matches the actual 13 Linux + 3 Windows count (not the "8+4+4" wording in ADDENDUM-01 §2.2, which was incorrect).

6. **Driver path binding.** Rev3 C13 names `aranumtoolkit/network/local-enum.py` explicitly as the flag-owning CLI. Flag plumbing:
   - `--unsafe`, `--write`, `--imds-probe`, `--allow-domain-reads` are parsed by `local-enum.py` argparse.
   - `--imds-probe` → `env["ARANUM_IMDS_PROBE"] = "1"` in the wrapper's spawn environment.
   - `--allow-domain-reads` → `env["ARANUM_ALLOW_DOMAIN_READS"] = "1"` in the wrapper's spawn environment.
   - `--write` → `env["ARANUM_WRITE_ENABLED"] = "1"` (gates write-prober collectors).
   - `--unsafe` → master gate; required alongside `--write` / `--imds-probe` / `--allow-domain-reads` for any destructive or network-touching lane.

7. **Manifest status update source of truth.** Rev3 C9 driver updates `invocations[<id>].status` on wrapper-exit by **parsing the RESULT record from the sidecar**:
   - Read `wrapper-results.log` for the host.
   - Find the `[RESULT] … inv=<id>` record for the invocation.
   - Set `invocations[<id>].status = result.status`.
   - If no RESULT is present and wrapper exit-code ≠ 0, set `invocations[<id>].status = "error"` and `invocations[<id>].wrapper_crashed = true` (NOT `watchdog_fired=true`).
   - If no RESULT is present and wrapper exit-code == 0, set `invocations[<id>].status = "error"` and `invocations[<id>].missing_result = true`.
   - `watchdog_fired=true` in the manifest is set ONLY from the RESULT's own `watchdog_fired=true` field. Watchdog truth is the deadline-fired signal and the wrapper owns it.

8. **Commit 8 split.** Old ADDENDUM-01 S1 C8 mixed Windows and Linux fixes in one `fix(windows)` commit. Rev3 splits into:
   - C7 (Windows N/A → 77): 3 Windows scripts (`fix(windows)` scope).
   - C6c (Linux capability → 77): 1 Linux script (`fix(linux)` scope).

   Clean scopes per aranum CLAUDE.md §3.

### 3.10 Summary of per-defect closure in this addendum

| Defect ID | ADDENDUM-01 verdict | This addendum § | Expected round-3 verdict |
|---|---|---|---|
| M-01 / P-01 | STILL OPEN | §3.1 | CLOSED |
| M-05 | STILL OPEN | §3.2 | CLOSED |
| M-08 / C-18 | PARTIALLY | §3.3 + §3.8 | CLOSED |
| M-09 | STILL OPEN | §3.4 (NSS/sudo deferred to §4.1) | CLOSED for v0.37.0 scope |
| M-10 / C-19 | STILL OPEN | §3.5 | CLOSED |
| Q-01 / C-04 | STILL OPEN | §3.6 (narrow + defer) | NARROWED-CLOSED |
| Q-03 | PARTIALLY | §3.7 | CLOSED |
| Rev2 plan-items 1-9 | — | §3.9 | Addressed in P5 rev3 |

Zero new OPSEC violations expected (no new target-side writes, no new exfil paths, no new persistence, no new global paths, no new evasion).

## 4. Scope & deferrals

### 4.1 Items deferred to v0.38.0 (updated)

The following items are explicit v0.38.0 deferrals. ADDENDUM-01 §4.1 is extended with:

- **C-11 per-collector fatal-path audit** (unchanged from ADDENDUM-01).
- **C-11 indirect-traffic classes** (NEW): `NTAccount.Translate`, NSS/SSSD-driven `id` + `getent passwd`, `sudo -n -l`, `Test-Path \\server\share`, `NetUse`. These are acknowledged as NOT prevented by v0.37.0's egress proof; they belong in v0.38.0 S3 per-collector indirect-traffic audit.
- **Q-01 privilege-boundary scope** (NEW): same-UID attackers against the wrapper's authority (sidecar writes, nonce exfiltration via /proc/environ, ptrace of wrapper memory, pre-assignment race) are deferred to v0.38.0 S4 as "ADR-010: wrapper privilege boundary".
- **Dedicated fingerprint channel for secret-refs** (unchanged from ADDENDUM-01 §2.1): deferred to v0.38.0 S3 with HMAC + in-memory-only requirements.
- **Universal fatal-path PATH-clearing test** (unchanged from ADDENDUM-01 §2.2): deferred to v0.38.0 S3.
- **Direct in-band Windows `winenum.txt` block writes** (unchanged from ADDENDUM-01 §3.5): deferred to v0.38.0 pending measured atomicity proof. v0.37.0 ships the sidecar (this addendum §3.2 Option A).
- **`/proc`-sweep for process-group escapees** (unchanged from ADDENDUM-01 §3.10): deferred to v0.38.0.

### 4.2 Items REMOVED from v0.37.0

No change from ADDENDUM-01 §4.2. The §3.4 fingerprint channel remains removed.

## 5. Reviewer acceptance criteria (round-3)

Mythos round-3 reviews ADR-008 as amended by **both** ADDENDUM-01 and ADDENDUM-02. Accept criteria:

1. Each of M-01, M-05, M-08, M-09, M-10 verdict is CLOSED.
2. Each of Q-01, Q-03 verdict is CLOSED (Q-01 via explicit scope narrowing).
3. Each of C-04, C-18, C-19 verdict is CLOSED or NARROWED-CLOSED.
4. C-11 remains explicitly deferred (not falsely-closed).
5. P-01 verdict is CLOSED; P-03 remains PARTIALLY CLOSED with honest scope.
6. No new CLAUDE.md §9 violation introduced.
7. ADR-008 + ADDENDUM-01 + ADDENDUM-02 together form a coherent, non-contradictory contract (reviewer checks the §3.1 ABNF against prototype inputs, §3.2 sidecar vs findings-stream, §3.3 scrub list vs gate lane, §3.5 silencer list vs invariant test).
8. P5 rev3 brief is consistent with the amended contract (reviewer checks each commit against §§3.1–3.9).

## 6. Traceability table (M / Q / C / P → sections)

| Defect | ADR-008 § | ADDENDUM-01 § | ADDENDUM-02 § | Round-3 target |
|---|---|---|---|---|
| M-01 | §2.3 | §3.1 | **§3.1 (full ABNF)** | CLOSED |
| M-02 | §2.2, §2.6 | §3.2 | §3.3 (narrowed) | CLOSED |
| M-03 | — | §3.3 | — | CLOSED |
| M-04 | §2.6 | §3.4 | — | CLOSED |
| M-05 | §2.6 | §3.5 | **§3.2 (Option A binding)** | CLOSED |
| M-06 | §2.8 | §3.6 | — | CLOSED |
| M-07 | §3.9 | §2.2 (dropped) | — | CLOSED |
| M-08 | §3.3 | §3.7 | **§3.3 + §3.8** | CLOSED |
| M-09 | §3.3 | §3.8 | **§3.4 (platform-split)** | CLOSED for scope |
| M-10 | §3.9 | §3.9 | **§3.5 (14 emitters + silencer)** | CLOSED |
| M-11 | §3.4 (dropped) | §2.1 | — | CLOSED |
| M-12 | §3.4 (dropped) | §2.1 | — | CLOSED |
| M-13 | — | §3.10 | — | CLOSED |
| M-14 | — | §3.11 | — | CLOSED |
| Q-01 | §9 | §3.12 | **§3.6 (narrow + defer)** | NARROWED-CLOSED |
| Q-02 | — | §3.13 | §3.9 (prototype change) | CLOSED |
| Q-03 | — | §3.14 | **§3.7 (extended slug)** | CLOSED |
| Q-04 | §3.4 (dropped) | §2.1 | — | CLOSED |
| Q-05 | — | §3.15 | — | CLOSED |
| C-01..C-03 | §2.6 | — | — | CLOSED |
| C-04 | §2.2 | §3.2 | §3.6 | NARROWED-CLOSED |
| C-05 | §2.7 | — | — | CLOSED |
| C-06 | §2.6 | — | — | CLOSED |
| C-07 | §2.6 | — | — | CLOSED |
| C-08 | §2.10 | — | — | CLOSED |
| C-09 | §2.8 | §3.6 | — | CLOSED |
| C-10 | §2.11 | §3.3 | — | CLOSED |
| C-11 | §3.9 | §2.2 (deferred) | §4.1 (deferred) | DEFERRED |
| C-12..C-17 | §4.2 | — | — | CLOSED by removal |
| C-18 | §3.3 | §3.7 | §3.3 + §3.4 + §3.8 | CLOSED |
| C-19 | §3.9 | §3.9 | §3.5 | CLOSED |
| C-20 | §3.1 | — | — | CLOSED |
| P-01 | §2.3 | §3.1 | §3.1 | CLOSED |
| P-02 | §2.6 | §3.13 | §3.9 | CLOSED |
| P-03 | §2.6 | §3.10 | — | PARTIALLY CLOSED (honest) |
| P-04 | §4.2 | — | — | CLOSED by removal |

## 7. Done-when

1. ADDENDUM-02 committed to `dev/host-enum-cycle`.
2. P5 rev3 brief committed to `dev/host-enum-cycle`.
3. Mythos round-3 review launched via `/llm-bridge codex` with `gpt-daybreak-blue-latest` + `xhigh` + `workspace-write` against ADR-008 as amended by ADDENDUM-01 **and** ADDENDUM-02 (all three files visible).
4. Mythos round-3 returns **ACCEPT**.
5. Only on ACCEPT: P5 execution may begin per the rev3 brief (32 commits, Sonnet subagents).

If Mythos round-3 returns **REJECT**, this addendum is §7-immutable; corrections flow into ADDENDUM-03, not into this file.
